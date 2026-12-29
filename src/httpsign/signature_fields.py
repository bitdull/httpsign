from dataclasses import dataclass

from http_sf import parse as http_sf_parse
from http_sf.types import DictionaryType as HttpSfDictionaryType
from http_sf.types import ParamsType as HttpSfParamsType

from .message_context import MessageContext


@dataclass(frozen=True)
class SignatureParameters:
    """Standard signature metadata parameters without covered components."""

    created: int | None = None
    expires: int | None = None
    nonce: str | None = None
    algorithm: str | None = None
    key_id: str | None = None
    tag: str | None = None


def _validate_key_id(key_id: object) -> str:
    """Validate the configured provider's key ID as a Structured Field String."""
    if not isinstance(key_id, str):
        raise TypeError("Key ID must be a string")
    if any(not 32 <= ord(char) <= 126 for char in key_id):
        raise ValueError("Key ID may only contain printable ASCII characters")
    return key_id


def _validate_algorithm(algorithm: object) -> str:
    """Validate the configured provider's algorithm as a non-empty Structured Field String."""
    if not isinstance(algorithm, str):
        raise TypeError("Algorithm must be a string")
    if not algorithm:
        raise ValueError("Algorithm must not be empty")
    if any(not 32 <= ord(char) <= 126 for char in algorithm):
        raise ValueError("Algorithm may only contain printable ASCII characters")
    return algorithm


def _reject_duplicate_key(key: str, context: str) -> None:
    raise ValueError(f"Duplicate structured field key {key!r} in {context}")


def _parse_dictionary_header(
    context: MessageContext,
    name: str,
) -> HttpSfDictionaryType:
    values = context.normalised_header_values(name)
    if not values:
        raise ValueError(f"Missing {name} header")

    dictionary = http_sf_parse(
        ", ".join(values).encode("ascii"),
        tltype="dictionary",
        on_duplicate_key=_reject_duplicate_key,
    )
    if not isinstance(dictionary, dict):
        raise ValueError(f"{name} must be a dictionary")

    return dictionary


def _select_signature_input(
    signatures: HttpSfDictionaryType,
    label: str | None,
) -> tuple[str, list[tuple[str, HttpSfParamsType]], HttpSfParamsType]:
    if not signatures:
        raise ValueError("No signature inputs found")

    if label is None:
        if len(signatures) != 1:
            raise ValueError("Multiple signature inputs found; specify a label")
        label = next(iter(signatures))

    if label not in signatures:
        raise ValueError(f"Signature input not found for label: {label!r}")

    member = signatures[label]
    if not isinstance(member, tuple) or not isinstance(member[0], list):
        raise ValueError("Signature-Input member must be an Inner List")

    components, parameters = member
    covered_components: list[tuple[str, HttpSfParamsType]] = []
    for component in components:
        if not isinstance(component, tuple) or not isinstance(component[0], str):
            raise ValueError("Signature-Input component identifiers must be strings")
        covered_components.append((component[0], component[1]))

    return label, covered_components, parameters


def _parse_signature_fields(
    context: MessageContext,
    *,
    label: str | None,
) -> tuple[str, list[tuple[str, HttpSfParamsType]], HttpSfParamsType, bytes]:
    """Extract the selected signature, preserving component and parameter order."""
    signature_inputs = _parse_dictionary_header(context, "Signature-Input")
    label, components, parameters = _select_signature_input(signature_inputs, label)

    signatures = _parse_dictionary_header(context, "Signature")
    # RFC 9421, Section 4: both fields must contain the same labels.
    if signature_inputs.keys() != signatures.keys():
        raise ValueError("Signature and Signature-Input labels do not match")

    member = signatures[label]
    if not isinstance(member, tuple) or not isinstance(member[0], bytes):
        raise ValueError("Signature member must be a Byte Sequence")

    signature = member[0]
    if not signature:
        raise ValueError("Signature must not be empty")

    return label, components, parameters, signature


def _parse_signature_parameters(parameters: HttpSfParamsType) -> SignatureParameters:
    """Extract and type-check the standard signature parameters."""
    created = parameters.get("created")
    if created is not None and type(created) is not int:
        raise ValueError("created must be an integer")

    expires = parameters.get("expires")
    if expires is not None and type(expires) is not int:
        raise ValueError("expires must be an integer")

    nonce = parameters.get("nonce")
    if nonce is not None and not isinstance(nonce, str):
        raise ValueError("nonce must be a string")

    algorithm = parameters.get("alg")
    if algorithm is not None and not isinstance(algorithm, str):
        raise ValueError("alg must be a string")

    key_id = parameters.get("keyid")
    if key_id is not None and not isinstance(key_id, str):
        raise ValueError("keyid must be a string")

    tag = parameters.get("tag")
    if tag is not None and not isinstance(tag, str):
        raise ValueError("tag must be a string")

    return SignatureParameters(
        created=created,
        expires=expires,
        nonce=nonce,
        algorithm=algorithm,
        key_id=key_id,
        tag=tag,
    )
