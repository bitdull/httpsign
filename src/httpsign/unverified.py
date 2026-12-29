from .constants import DEFAULT_SIGNATURE_LABEL
from .message import HTTPRequest, HTTPResponse
from .message_context import _create_message_context
from .signature_fields import (
    SignatureParameters,
    _parse_dictionary_header,
    _parse_signature_parameters,
    _select_signature_input,
)


def get_unverified_parameters(
    message: HTTPRequest | HTTPResponse,
    *,
    label: str | None = DEFAULT_SIGNATURE_LABEL,
) -> SignatureParameters:
    """Extract standard metadata from the selected Signature-Input member.

    The default label is DEFAULT_SIGNATURE_LABEL. Pass None explicitly to
    select the sole signature input, rejecting ambiguous selections.
    Each absent parameter is returned as None. Extension parameters and
    the list of covered components are not included in the returned object.

    The returned values are untrusted. The key and its permitted algorithm
    must be determined from trusted configuration. This function does not
    verify the signature or require the corresponding Signature header.
    """
    if not isinstance(message, (HTTPRequest, HTTPResponse)):
        raise TypeError("Unsupported message type")
    if label is not None and not isinstance(label, str):
        raise TypeError("label must be a string or None")

    signatures = _parse_dictionary_header(_create_message_context(message), "Signature-Input")
    _, _, parameters = _select_signature_input(signatures, label)

    return _parse_signature_parameters(parameters)
