
from http_sf import ser
from .message import HTTPRequest, HTTPResponse, HeaderField, HeaderFields
from .signer import Signer
from .policy_signing import SigningPolicy
from .component import Component
from .algorithms import DigestAlgorithm
from ._hasing import _calculate_digest
import secrets

import re

# RFC 8941, Section 3.1.2: Structured Field keys must begin
# with a lowercase ASCII letter or an asterisk.
LABEL_PATTERN = re.compile(r"[a-z*][a-z0-9_.*-]*")

def sign(
        message: HTTPRequest | HTTPResponse,
        signer: Signer,
        *,
        policy: SigningPolicy | None = None,
        label: str = "sig1",
        nonce: str | None = None,
) -> HeaderFields:

    # Validate signature label.
    if not isinstance(label, str) or not LABEL_PATTERN.fullmatch(label):
        raise ValueError(
            f"Invalid signature label: {label!r}. "
            "Labels must be valid Structured Field dictionary keys."
        )

    # ---

    if isinstance(message, HTTPRequest):
        return _sign_request(message, signer, policy=policy, label=label, nonce=nonce)
    elif  isinstance(message, HTTPResponse):
        raise NotImplementedError("Signing of HTTP responses is not yet implemented")
    else:
        raise TypeError("Unsupported message type")


def _sign_request(
        message: HTTPRequest,
        signer: Signer,
        *,
        policy: SigningPolicy | None = None,
        label: str,
        nonce: str | None,
) -> HeaderFields:
    if policy is None:
        policy = SigningPolicy.default_request()

    required_content_digests: set[Component] = set()

    for component in policy.required_components + policy.optional_components:
        if component.from_request:
            raise ValueError(f"Component {component} is not from the request")
        if component.from_trailer:
            raise ValueError(f"Trailer components are not supported: {component}")
        if component.name == "content-digest":
            required_content_digests.add(component)

    if nonce is None and policy.require_nonce:
        nonce = secrets.token_urlsafe(16)

    # -------- Content Digests --------

    header_digests: dict[str, bytes] = {}

    # Get any existing Content-Digest headers.
    for header in message.headers:
        if header.matches("Content-Digest"):
            for algorithm, (digest, _) in header.as_dictionary().items():
                if algorithm in header_digests:
                    raise ValueError(f"Duplicate Content-Digest header: {header.as_item()}")
                header_digests[algorithm] = digest

    # Calculate digests required by the policy.
    for algorithm in policy.content_digest_algorithms:
        if algorithm not in DigestAlgorithm:
            raise ValueError(f"Invalid content digest algorithm: {algorithm}")
        digest = _calculate_digest(message.body, algorithm)

        # If the digest for this algorithm is already present, check it matches.
        if algorithm in header_digests:
            if header_digests[algorithm] != digest:
                raise ValueError(
                    f"Content digest mismatch for algorithm {algorithm}: "
                    f"existing digest {header_digests[algorithm]}, "
                    f"calculated digest {digest}"
                )

        header_digests[algorithm] = digest

    # Remove all existing Content-Digest headers.
    headers = [h for h in message.headers if not h.matches("Content-Digest")]

    if header_digests:
        headers.append(HeaderField("Content-Digest", ser(header_digests)))

    message.headers = headers

    # --------

    print("Hello, world!")


