import secrets
import time
from dataclasses import replace

from http_sf import ser as http_sf_ser
from http_sf.types import DictionaryType as HttpSfDictionaryType
from http_sf.types import ParamsType as HttpSfParamsType

from .algorithms import DigestAlgorithm
from .component import Component
from .constants import DEFAULT_SIGNATURE_LABEL, STRUCTURED_FIELD_KEY_PATTERN
from .content_digest import _validate_content_digest
from .hashing import _calculate_digest
from .message import HeaderField, HeaderFields, HTTPRequest, HTTPResponse
from .message_components import _component_available
from .message_context import HTTPRequestContext, HTTPResponseContext, MessageContext
from .policy_sign import SigningPolicy
from .signature_base import _build_signature_base
from .signer import Signer


def _create_message_context(message: HTTPRequest | HTTPResponse) -> MessageContext:
    if isinstance(message, HTTPRequest):
        return HTTPRequestContext(message)
    return HTTPResponseContext(message)


def sign(
    message: HTTPRequest | HTTPResponse,
    signer: Signer,
    *,
    policy: SigningPolicy | None = None,
    label: str = DEFAULT_SIGNATURE_LABEL,
    nonce: str | None = None,
) -> HeaderFields:
    """Return all signed headers without modifying the supplied message."""

    # Validate signature label.
    if not isinstance(label, str) or not STRUCTURED_FIELD_KEY_PATTERN.fullmatch(label):
        raise ValueError(f"Invalid signature label: {label!r}. Labels must be valid Structured Field dictionary keys.")

    if not isinstance(message, HTTPRequest | HTTPResponse):
        raise TypeError("Unsupported message type")

    if policy is not None and not isinstance(policy, SigningPolicy):
        raise TypeError("Invalid signing policy")

    context = _create_message_context(message)

    if context.header_values("Signature-Input") or context.header_values("Signature"):
        raise ValueError("Message already contains a signature")

    if nonce is not None:
        if not isinstance(nonce, str):
            raise TypeError("Nonce must be a string")
        if nonce == "":
            raise ValueError("Nonce must not be empty")

    if isinstance(context, HTTPRequestContext):
        if policy is None:
            policy = SigningPolicy.default_request()
        _ = context.parsed_url
    else:
        if policy is None:
            policy = SigningPolicy.default_response()
        _ = context.status_code

    headers = list(context.headers)

    # -------- Content Digests --------

    # Copy the cached declarations before adding newly calculated digests.
    header_digests = dict(context.content_digests)

    # Include configured algorithms and any supported digests already present.
    algorithms = list(policy.content_digest_algorithms)

    for algorithm in DigestAlgorithm:
        if algorithm in header_digests and algorithm not in algorithms:
            algorithms.append(algorithm)

    # Calculate and validate digests.
    for algorithm in algorithms:
        if algorithm not in DigestAlgorithm:
            raise ValueError(f"Invalid content digest algorithm: {algorithm}")
        # If the digest for this algorithm is already present, check it matches.
        if algorithm in header_digests:
            _validate_content_digest(context.body, algorithm, header_digests[algorithm][0])
        else:
            digest = _calculate_digest(context.body, algorithm)
            header_digests[algorithm] = (digest, {})

    if header_digests:
        headers = [h for h in headers if not h.matches("Content-Digest")]
        digest_members: HttpSfDictionaryType = {**header_digests}
        headers.append(HeaderField("Content-Digest", http_sf_ser(digest_members)))
        # Generated digests belong to a new immutable message, not the caller's.
        context = _create_message_context(replace(context.message, headers=tuple(headers)))

    # -------- Validate components to include in the base signature  --------

    components_we_will_sign: list[Component] = []

    for component in policy.required_components + policy.optional_components:
        present = _component_available(
            component,
            context=context,
        )

        if present:
            components_we_will_sign.append(component)
        elif component in policy.required_components:
            raise ValueError(f"Missing required component: {component}")

    # -------- Construct the signature parameters --------

    created = int(time.time())

    signature_parameters: HttpSfParamsType = {
        "created": created,
        "keyid": signer.key_id,
    }

    if policy.include_alg:
        signature_parameters["alg"] = signer.algorithm

    if policy.lifetime is not None:
        signature_parameters["expires"] = created + policy.lifetime

    if nonce is not None:
        signature_parameters["nonce"] = nonce
    elif policy.require_nonce:
        signature_parameters["nonce"] = secrets.token_urlsafe(32)

    if policy.tag is not None:
        signature_parameters["tag"] = policy.tag

    # -------- Construct the signature base --------

    signature_base, signature_params, _ = _build_signature_base(
        context,
        components=components_we_will_sign,
        signature_parameters=signature_parameters,
    )

    # -------- Sign and add the signature header  --------

    signature = signer.sign(signature_base)
    if not isinstance(signature, bytes):
        raise TypeError("Signer must return signature bytes")
    if not signature:
        raise ValueError("Signer returned an empty signature")

    return (
        *headers,
        HeaderField("Signature-Input", f"{label}={signature_params}"),
        HeaderField("Signature", http_sf_ser({label: signature})),
    )
