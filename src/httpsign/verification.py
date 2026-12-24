from time import time
from typing import cast

from .component import Component, ComponentParameter
from .constants import DEFAULT_SIGNATURE_LABEL, LABEL_PATTERN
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
from .policy_verify import VerificationPolicy
from .replay_cache import ReplayCache, ReplayCacheExpiredError
from .request_components import _request_component_available
from .request_context import HTTPRequestContext
from .signature_base import _build_request_signature_base
from .signature_fields import _parse_signature_fields, _parse_signature_parameters
from .verifier import Verifier


def verify(
    message: HTTPRequest | HTTPResponse,
    verifier: Verifier,
    *,
    replay_cache: ReplayCache | None,
    policy: VerificationPolicy | None = None,
    label: str | None = DEFAULT_SIGNATURE_LABEL,
) -> None:
    """Verify a message using a trusted verifier and verification policy.

    Return None on success and raise VerificationError for a rejected request.
    Configuration and operational backend failures raise their original exceptions.
    A nonce is claimed when present and a replay cache is supplied. The
    default policy requires both a nonce and a replay cache.
    """
    # Validate signature label.
    if label is not None and (not isinstance(label, str) or not LABEL_PATTERN.fullmatch(label)):
        raise ValueError(f"Invalid signature label: {label!r}. Labels must be valid Structured Field dictionary keys.")

    if not isinstance(message, (HTTPRequest, HTTPResponse)):
        raise TypeError("Unsupported message type")

    if isinstance(message, HTTPResponse):
        raise NotImplementedError("Verification of HTTP responses is not yet implemented")

    context = HTTPRequestContext(message)

    if policy is not None and not isinstance(policy, VerificationPolicy):
        raise TypeError("Invalid verification policy")

    return _verify_request(
        context,
        verifier,
        replay_cache=replay_cache,
        policy=policy,
        label=label,
    )


def _verify_request(
    context: HTTPRequestContext,
    verifier: Verifier,
    *,
    replay_cache: ReplayCache | None,
    policy: VerificationPolicy | None = None,
    label: str | None,
) -> None:
    if policy is None:
        policy = VerificationPolicy.default_request()

    if policy.require_nonce and replay_cache is None:
        raise ValueError("Replay cache required by verification policy")

    for component in policy.required_components + policy.required_if_present:
        _validate_request_component(component)

    try:
        label, component_identifiers, parameters, signature = _parse_signature_fields(context.message, label=label)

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
            _validate_request_component(component)

            if component in covered_components:
                raise SignatureFormatError(f"Duplicate covered component: {component}")

            covered_components.add(component)
            components.append(component)

        for component in policy.required_components:
            if component not in covered_components:
                raise PolicyViolationError(f"Required component not covered by signature: {component}")

        # Validate the target URI even if no derived component requires it.
        _ = context.parsed_url

        for component in policy.required_if_present:
            if (
                _request_component_available(
                    component,
                    context=context,
                )
                and component not in covered_components
            ):
                raise PolicyViolationError(f"Component present but not covered by signature: {component}")

        for component in components:
            if not _request_component_available(
                component,
                context=context,
            ):
                raise SignatureFormatError(f"Covered component not present in request: {component}")

        # -------- Validate signature parameters --------

        metadata = _parse_signature_parameters(parameters)
    except _ContentDigestFormatError as exc:
        raise ContentDigestError(str(exc)) from exc
    except VerificationError:
        raise
    except ValueError as exc:
        raise SignatureFormatError(str(exc)) from exc

    for name, required, value in (
        ("created", policy.require_created, metadata.created),
        ("expires", policy.require_expires, metadata.expires),
        ("nonce", policy.require_nonce, metadata.nonce),
        ("keyid", policy.require_keyid, metadata.key_id),
        ("alg", policy.require_alg, metadata.algorithm),
        ("tag", policy.tag is not None, metadata.tag),
    ):
        if required and value is None:
            raise PolicyViolationError(f"Missing required signature parameter: {name}")

    now = int(time())
    expires_at: int | None = None

    if metadata.created is not None:
        if metadata.created > now + policy.clock_skew:
            raise PolicyViolationError("Signature created in the future")

        if policy.max_age is not None:
            expires_at = metadata.created + policy.max_age + policy.clock_skew
            if now > expires_at:
                raise PolicyViolationError("Signature exceeds maximum age")

    if metadata.expires is not None:
        signature_expires_at = metadata.expires + policy.clock_skew
        if now > signature_expires_at:
            raise PolicyViolationError("Signature has expired")

        if metadata.created is not None and metadata.expires <= metadata.created:
            raise PolicyViolationError("Signature expires must be later than created")

        # Use the earlier of the maximum age and the explicit expiry.
        expires_at = signature_expires_at if expires_at is None else min(expires_at, signature_expires_at)

    if metadata.key_id is not None and metadata.key_id != verifier.key_id:
        raise PolicyViolationError("Signature keyid does not match verifier key ID")

    if metadata.algorithm is not None and metadata.algorithm != verifier.algorithm:
        raise PolicyViolationError("Signature alg does not match verifier algorithm")

    if policy.tag is not None and metadata.tag != policy.tag:
        raise PolicyViolationError("Signature tag does not match verification policy")

    if metadata.nonce == "":
        raise PolicyViolationError("Signature nonce must not be empty")

    # -------- Reconstruct the signature base --------

    try:
        signature_base, _ = _build_request_signature_base(
            context,
            components=components,
            signature_parameters=parameters,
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

    if digest_components:
        try:
            header_digests = context.content_digests
        except ValueError as exc:
            raise ContentDigestError(str(exc)) from exc

        if any(component.dictionary_key is None for component in digest_components):
            # A covered field without a key parameter protects the whole dictionary.
            covered_algorithms = set(header_digests)
        else:
            covered_algorithms = {
                component.dictionary_key for component in digest_components if component.dictionary_key is not None
            }

        # An explicitly required dictionary member must itself be validatable.
        for component in policy.required_components + policy.required_if_present:
            if (
                component.name == "content-digest"
                and component in covered_components
                and component.dictionary_key is not None
                and component.dictionary_key not in policy.content_digest_algorithms
            ):
                raise ValueError(
                    f"Required Content-Digest algorithm not permitted by verification policy: "
                    f"{component.dictionary_key}"
                )

        algorithms = [algorithm for algorithm in policy.content_digest_algorithms if algorithm in covered_algorithms]
        if not algorithms:
            raise ContentDigestError("No covered Content-Digest algorithms permitted by verification policy")

        for algorithm in algorithms:
            try:
                _validate_content_digest(context.body, algorithm, header_digests[algorithm][0])
            except _ContentDigestMismatchError as exc:
                raise ContentDigestError(str(exc)) from exc

    # -------- Replay protection --------

    # Signature and content verification may have taken time to complete.
    if expires_at is not None and int(time()) > expires_at:
        raise PolicyViolationError("Signature expired during verification")

    if metadata.nonce is not None and replay_cache is not None:
        if expires_at is None:
            raise PolicyViolationError("Replay protection requires a bounded signature validity window")

        try:
            claimed = replay_cache.claim(verifier.key_id, metadata.nonce, expires_at=expires_at)
        except ReplayCacheExpiredError as exc:
            raise PolicyViolationError("Signature expired during verification") from exc
        if type(claimed) is not bool:
            raise TypeError("Replay cache must return a boolean")
        if not claimed:
            raise ReplayDetectedError("Replay detected: signature nonce has already been claimed")

    return None


def _validate_request_component(component: Component) -> None:
    if component.from_request:
        raise ValueError(f"Invalid request component: {component}")
    if component.from_trailer:
        raise ValueError(f"Trailer components are not supported: {component}")
    if component.name == "@status":
        raise ValueError(f"Invalid request component: {component}")
