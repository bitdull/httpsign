from collections.abc import Mapping
from dataclasses import dataclass, field
from time import time
from typing import cast

from .component import Component, ComponentParameter
from .constants import DEFAULT_SIGNATURE_LABEL, STRUCTURED_FIELD_KEY_PATTERN
from .content_digest import (
    _ContentDigestFormatError,
    _ContentDigestMismatchError,
    _validate_content_digest,
)
from .exceptions import (
    ContentDigestError,
    InvalidSignatureError,
    PolicyViolationError,
    ReplayDetectedError,
    SignatureFormatError,
    SignatureInputError,
    VerificationError,
    VerificationInputError,
)
from .message import HTTPRequest, HTTPResponse
from .message_components import _component_available, _component_context, _validate_component_context
from .message_context import HTTPRequestContext, MessageContext, _create_message_context
from .policy_verify import VerificationPolicy
from .replay_cache import ReplayCache, ReplayCacheExpiredError
from .signature_base import _build_signature_base
from .signature_fields import (
    SignatureParameters,
    _parse_signature_fields,
    _parse_signature_parameters,
    _validate_algorithm,
    _validate_key_id,
)
from .verifier import Verifier


@dataclass(frozen=True)
class VerificationResult:
    """Verified signature metadata and canonicalised values of covered components."""

    label: str
    parameters: SignatureParameters
    components: Mapping[Component, str] = field(repr=False)


def verify(
    message: HTTPRequest | HTTPResponse,
    verifier: Verifier,
    *,
    replay_cache: ReplayCache | None,
    policy: VerificationPolicy | None = None,
    label: str | None = DEFAULT_SIGNATURE_LABEL,
) -> VerificationResult:
    """Verify a message using a trusted verifier and verification policy.

    Return a VerificationResult on success and raise VerificationError for a rejected message.
    Configuration and operational backend failures raise their original exceptions.
    A nonce is claimed when present and a replay cache is supplied. The
    default policy requires both a nonce and a replay cache.
    """
    # Validate signature label.
    if label is not None and (not isinstance(label, str) or not STRUCTURED_FIELD_KEY_PATTERN.fullmatch(label)):
        raise ValueError(f"Invalid signature label: {label!r}. Labels must be valid Structured Field dictionary keys.")

    if not isinstance(message, (HTTPRequest, HTTPResponse)):
        raise TypeError("Unsupported message type")

    context = _create_message_context(message)

    if policy is not None and not isinstance(policy, VerificationPolicy):
        raise TypeError("Invalid verification policy")

    if policy is None:
        policy = (
            VerificationPolicy.default_request()
            if isinstance(context, HTTPRequestContext)
            else VerificationPolicy.default_response()
        )

    if policy.require_nonce and replay_cache is None:
        raise ValueError("Replay cache required by verification policy")

    key_id = _validate_key_id(verifier.key_id)
    signature_algorithm = _validate_algorithm(verifier.algorithm)

    # Validate policy component applicability before handling received signature errors,
    # so a misconfigured policy raises ValueError rather than VerificationError.
    for component in policy.required_components + policy.required_if_present:
        _validate_component_context(component, context)

    try:
        label, component_identifiers, raw_parameters, signature = _parse_signature_fields(context, label=label)

        # Bound work on untrusted coverage before resolving any component.
        if len(component_identifiers) > policy.max_components:
            raise PolicyViolationError(f"Signature covers more than {policy.max_components} components")

        # -------- Validate covered components --------

        components: list[Component] = []
        covered_components: set[Component] = set()

        for name, component_parameters in component_identifiers:
            # Unlike locally configured components, received field identifiers
            # must already be lowercase (RFC 9421, Section 2.1).
            if not name.startswith("@") and name != name.lower():
                raise SignatureFormatError(f"HTTP field component identifiers must be lowercase: {name!r}")

            # Component validates the parsed parameter names and types at runtime.
            component = Component(
                name,
                cast(tuple[ComponentParameter, ...], tuple(component_parameters.items())),
            )
            _validate_component_context(component, context)

            if component in covered_components:
                raise SignatureFormatError(f"Duplicate covered component: {component}")

            covered_components.add(component)
            components.append(component)

        for component in policy.required_components:
            if component not in covered_components:
                raise PolicyViolationError(f"Required component not covered by signature: {component}")

        # Validate the target URI or status even if not covered by the signature.
        if isinstance(context, HTTPRequestContext):
            _ = context.parsed_url
        else:
            _ = context.status_code

        for component in policy.required_if_present:
            available = _component_available(component, context=context)
            if available and component not in covered_components:
                raise PolicyViolationError(f"Component present but not covered by signature: {component}")

        for component in components:
            if not _component_available(component, context=context):
                raise SignatureFormatError(f"Covered component not present in message: {component}")

        # -------- Validate signature parameters --------

        signature_parameters = _parse_signature_parameters(raw_parameters)
    except _ContentDigestFormatError as exc:
        raise ContentDigestError(str(exc)) from exc
    except VerificationError:
        raise
    except ValueError as exc:
        raise SignatureFormatError(str(exc)) from exc

    for name, required, value in (
        ("created", policy.require_created, signature_parameters.created),
        ("expires", policy.require_expires, signature_parameters.expires),
        ("nonce", policy.require_nonce, signature_parameters.nonce),
        ("keyid", policy.require_keyid, signature_parameters.key_id),
        ("alg", policy.require_alg, signature_parameters.algorithm),
        ("tag", policy.tag is not None, signature_parameters.tag),
    ):
        if required and value is None:
            raise PolicyViolationError(f"Missing required signature parameter: {name}")

    now = int(time())
    expires_at: int | None = None

    if signature_parameters.created is not None:
        if signature_parameters.created > now + policy.clock_skew:
            raise PolicyViolationError("Signature created in the future")

        if policy.max_age is not None:
            expires_at = signature_parameters.created + policy.max_age + policy.clock_skew
            if now > expires_at:
                raise PolicyViolationError("Signature exceeds maximum age")

    if signature_parameters.expires is not None:
        signature_expires_at = signature_parameters.expires + policy.clock_skew
        if now > signature_expires_at:
            raise PolicyViolationError("Signature has expired")

        if signature_parameters.created is not None and signature_parameters.expires <= signature_parameters.created:
            raise PolicyViolationError("Signature expires must be later than created")

        # Use the earlier of the maximum age and the explicit expiry.
        expires_at = signature_expires_at if expires_at is None else min(expires_at, signature_expires_at)

    if signature_parameters.key_id is not None and signature_parameters.key_id != key_id:
        raise PolicyViolationError("Signature keyid does not match verifier key ID")

    if signature_parameters.algorithm is not None and signature_parameters.algorithm != signature_algorithm:
        raise PolicyViolationError("Signature alg does not match verifier algorithm")

    if policy.tag is not None and signature_parameters.tag != policy.tag:
        raise PolicyViolationError("Signature tag does not match verification policy")

    if signature_parameters.nonce == "":
        raise PolicyViolationError("Signature nonce must not be empty")

    # -------- Reconstruct the signature base --------

    try:
        signature_base, _, component_values = _build_signature_base(
            context,
            components=components,
            signature_parameters=raw_parameters,
        )
    except _ContentDigestFormatError as exc:
        raise ContentDigestError(str(exc)) from exc
    except (ValueError, KeyError) as exc:
        raise SignatureFormatError(str(exc)) from exc

    # -------- Verify the cryptographic signature --------

    try:
        verified = verifier.verify(signature_base, signature)
    except SignatureInputError as exc:
        raise VerificationInputError(str(exc)) from exc
    if type(verified) is not bool:
        raise TypeError("Verifier must return a boolean")
    if not verified:
        raise InvalidSignatureError("Invalid cryptographic signature")

    # -------- Validate covered content digests --------

    digest_components = [component for component in components if component.name == "content-digest"]

    for from_request in (False, True):
        covered_digests = [component for component in digest_components if component.from_request == from_request]
        if covered_digests:
            source = _component_context(covered_digests[0], context)
            _validate_covered_content_digests(source, covered_digests, policy)

    # -------- Replay protection --------

    # Signature and content verification may have taken time to complete.
    if expires_at is not None and int(time()) > expires_at:
        raise PolicyViolationError("Signature expired during verification")

    if signature_parameters.nonce is not None and replay_cache is not None:
        if expires_at is None:
            raise PolicyViolationError("Replay protection requires a bounded signature validity window")

        try:
            claimed = replay_cache.claim(key_id, signature_parameters.nonce, expires_at=expires_at)
        except ReplayCacheExpiredError as exc:
            raise PolicyViolationError("Signature expired during verification") from exc
        if type(claimed) is not bool:
            raise TypeError("Replay cache must return a boolean")
        if not claimed:
            raise ReplayDetectedError("Replay detected: signature nonce has already been claimed")

    return VerificationResult(label=label, parameters=signature_parameters, components=component_values)


def _validate_covered_content_digests(
    context: MessageContext,
    components: list[Component],
    policy: VerificationPolicy,
) -> None:
    """Validate the covered digest algorithms for one message's content."""
    try:
        header_digests = context.content_digests
    except ValueError as exc:
        raise ContentDigestError(str(exc)) from exc

    if any(component.dictionary_key is None for component in components):
        # A covered field without a key parameter protects the whole dictionary.
        covered_algorithms = set(header_digests)
    else:
        covered_algorithms = {
            component.dictionary_key for component in components if component.dictionary_key is not None
        }

    algorithms = [algorithm for algorithm in policy.content_digest_algorithms if algorithm in covered_algorithms]
    if not algorithms:
        raise ContentDigestError("No covered Content-Digest algorithms permitted by verification policy")

    for algorithm in algorithms:
        try:
            _validate_content_digest(context.body, algorithm, header_digests[algorithm][0])
        except _ContentDigestMismatchError as exc:
            raise ContentDigestError(str(exc)) from exc
