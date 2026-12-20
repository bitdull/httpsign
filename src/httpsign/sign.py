
from urllib.parse import parse_qsl, quote, urlsplit

from http_sf import parse, ser
from .message import HTTPRequest, HTTPResponse, HeaderField, HeaderFields
from .signer import Signer
from .policy_signing import SigningPolicy
from .component import Component
from .algorithms import DigestAlgorithm
from ._hasing import _calculate_digest
import secrets
import time
import re

# RFC 8941, Section 3.1.2: Structured Field keys must begin
# with a lowercase ASCII letter or an asterisk.
LABEL_PATTERN = re.compile(r"[a-z*][a-z0-9_.*-]*")

def _reject_duplicate_key(key: str, context: str) -> None:
    raise ValueError(f"Duplicate structured field key {key!r} in {context}")

def sign(
        message: HTTPRequest | HTTPResponse,
        signer: Signer,
        *,
        policy: SigningPolicy | None = None,
        label: str = "sig1",
        nonce: str | None = None,
) -> HeaderFields:
    """Return all signed headers without modifying the supplied message."""

    # Validate signature label.
    if not isinstance(label, str) or not LABEL_PATTERN.fullmatch(label):
        raise ValueError(
            f"Invalid signature label: {label!r}. "
            "Labels must be valid Structured Field dictionary keys."
        )

    # ---

    if not isinstance(message, HTTPRequest | HTTPResponse):
        raise TypeError("Unsupported message type")

    # We won't support signing of HTTP responses at the moment.
    if isinstance(message, HTTPResponse):
        raise NotImplementedError("Signing of HTTP responses is not yet implemented")

    if any(
        header.matches("Signature-Input") or header.matches("Signature")
        for header in message.headers
    ):
        raise ValueError("Message already contains a signature")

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

    # The message must contain the actual, absolute HTTP target URI.
    url = urlsplit(message.url)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or "#" in message.url
        or any(not 33 <= ord(char) <= 126 for char in message.url)
        or re.search(r'[<>"\\^\x60{|}]|%(?![0-9A-Fa-f]{2})', message.url)
    ):
        raise ValueError("Invalid target URI: expected an absolute HTTP(S) URI without a fragment or userinfo")
    port = url.port

    headers = list(message.headers)

    required_content_digests: set[Component] = set()

    for component in policy.required_components + policy.optional_components:
        if component.from_request:
            raise ValueError(f"Component {component} is not from the request")
        if component.from_trailer:
            raise ValueError(f"Trailer components are not supported: {component}")
        if component.name == "content-digest":
            required_content_digests.add(component)

    # -------- Content Digests --------

    header_digests = {}

    # Get any existing Content-Digest headers.
    for header in headers:
        if header.matches("Content-Digest"):
            members = parse(
                header.value.encode("ascii"),
                tltype="dictionary",
                on_duplicate_key=_reject_duplicate_key,
            )
            for algorithm, (digest, parameters) in members.items():
                if algorithm in header_digests:
                    raise ValueError(f"Duplicate Content-Digest algorithm: {algorithm}")
                if not isinstance(digest, bytes):
                    raise ValueError(f"Content digest for {algorithm} must be a byte sequence")
                header_digests[algorithm] = (digest, parameters)

    # Include configured algorithms and any supported digests already present.
    algorithms = list(policy.content_digest_algorithms)

    for algorithm in DigestAlgorithm:
        if algorithm in header_digests and algorithm not in algorithms:
            algorithms.append(algorithm)

    # Calculate and validate digests.
    for algorithm in algorithms:
        if algorithm not in DigestAlgorithm:
            raise ValueError(f"Invalid content digest algorithm: {algorithm}")
        digest = _calculate_digest(message.body, algorithm)

        # If the digest for this algorithm is already present, check it matches.
        if algorithm in header_digests:
            if header_digests[algorithm][0] != digest:
                raise ValueError(
                    f"Content digest mismatch for algorithm {algorithm}: "
                    f"existing digest {header_digests[algorithm][0]}, "
                    f"calculated digest {digest}"
                )

        else:
            header_digests[algorithm] = (digest, {})

    if header_digests:
        headers = [h for h in headers if not h.matches("Content-Digest")]
        headers.append(HeaderField("Content-Digest", ser(header_digests)))


    # -------- Validate components to include in the base signature  --------

    components: list[Component] = []

    for component in policy.required_components + policy.optional_components:
        match component.name:
            case "@method":
                present = bool(message.method)

            case "@status":
                present = False

            case "@authority":
                present = bool(url.netloc)

            case "@scheme":
                present = bool(url.scheme)

            case "@query-param":
                names = [
                    quote(name, safe="*").replace("~", "%7E")
                    for name, _ in parse_qsl(url.query, keep_blank_values=True)
                ]
                count = names.count(component.query_param_name)
                if count > 1:
                    raise ValueError(f"Repeated query parameter: {component.query_param_name}")
                present = count == 1

            case _ if component.is_derived:
                # An empty path or query is still a valid derived component.
                present = bool(message.url)

            case _:
                values = [h.value for h in headers if h.matches(component.name)]
                present = bool(values)
                if present and component.dictionary_key is not None:
                    members = parse(", ".join(values).encode("ascii"), tltype="dictionary")
                    present = component.dictionary_key in members

        if present:
            components.append(component)
        elif component in policy.required_components:
            raise ValueError(f"Missing required component: {component}")


    # -------- Construct the signature parameters --------

    created = int(time.time())

    signature_parameters = {
        "created": created,
        "keyid": signer.key_id,
    }

    if policy.include_alg:
        signature_parameters["alg"] = signer.algorithm

    if policy.lifetime is not None:
        signature_parameters["expires"] = created + policy.lifetime

    if nonce is not None:
        if not isinstance(nonce, str):
            raise TypeError("Nonce must be a string")
        signature_parameters["nonce"] = nonce
    elif policy.require_nonce:
        signature_parameters["nonce"] = secrets.token_urlsafe(32)

    if policy.tag is not None:
        signature_parameters["tag"] = policy.tag

    # -------- Add components to the base signature  --------

    signature_base_lines: list[str] = []
    component_identifiers = [
        (component.name, dict(component.parameters)) for component in components
    ]

    for component, identifier in zip(components, component_identifiers):
        match component.name:
            case "@method":
                value = message.method

            case "@target-uri":
                value = message.url
                if not url.path and message.method not in {"OPTIONS", "CONNECT"}:
                    # Origin-form requests use "/" for an empty path.
                    # Preserve the original scheme, authority and query spelling.
                    target, separator, query = value.partition("?")
                    value = f"{target}/{separator}{query}"

            case "@authority":
                if url.hostname is None:
                    raise ValueError("Missing hostname in target URI")
                value = url.hostname.lower()
                if ":" in value:
                    value = f"[{value}]"
                if port is not None and port != {"http": 80, "https": 443}.get(url.scheme):
                    value += f":{port}"

            case "@scheme":
                value = url.scheme.lower()

            case "@request-target":
                # The request model provides a URI, not the original request line.
                if message.method == "CONNECT":
                    raise ValueError("CONNECT request-target is not supported")
                value = url.path or "/"
                if "?" in message.url:
                    value += "?" + url.query

            case "@path":
                value = url.path or "/"

            case "@query":
                value = "?" + url.query

            case "@query-param":
                value = next(
                    quote(v, safe="*").replace("~", "%7E")
                    for name, v in parse_qsl(url.query, keep_blank_values=True)
                    if quote(name, safe="*").replace("~", "%7E") == component.query_param_name
                )

            case _ if component.is_derived:
                raise ValueError(f"Unsupported request component: {component}")

            case _:
                values = [
                    re.sub(r"\r\n[ \t]+", " ", header.value.strip(" \t"))
                    for header in headers if header.matches(component.name)
                ]
                if any(re.search(r"[\x00-\x08\x0a-\x1f\x7f]", v) for v in values):
                    raise ValueError(f"Invalid HTTP field value for component: {component}")

                if component.byte_sequence:
                    value = ser([v.encode("latin-1") for v in values])
                else:
                    value = ", ".join(values)
                    if component.dictionary_key is not None:
                        members = parse(value.encode("ascii"), tltype="dictionary")
                        # A single-member list serialises an Item or Inner List without
                        # its dictionary key, preserving member parameters.
                        value = ser([members[component.dictionary_key]])
                    elif component.strict_serialisation:
                        # Digest and signature fields are dictionaries; http_sf knows
                        # the types of additional registered/retrofit fields.
                        tltype = "dictionary" if component.name in {
                            "content-digest", "repr-digest", "want-content-digest",
                            "want-repr-digest", "signature", "signature-input",
                            "accept-signature",
                        } else None
                        value = ser(parse(value.encode("ascii"), name=component.name, tltype=tltype))

        if component.is_derived and (
            value != value.strip() or any(not 32 <= ord(c) <= 126 for c in value)
        ):
            raise ValueError(f"Invalid derived component value: {component}")

        signature_base_lines.append(f"{ser(identifier)}: {value}")

    signature_params = ser([(component_identifiers, signature_parameters)])
    signature_base_lines.append(f'"@signature-params": {signature_params}')
    signature_base = "\n".join(signature_base_lines).encode("ascii")

    # -------- Sign and add the signature header  --------

    signature = signer.sign(signature_base)
    if not isinstance(signature, bytes):
        raise TypeError("Signer must return signature bytes")
    if not signature:
        raise ValueError("Signer returned an empty signature")

    return (
        *headers,
        HeaderField("Signature-Input", f"{label}={signature_params}"),
        HeaderField("Signature", ser({label: signature})),
    )


