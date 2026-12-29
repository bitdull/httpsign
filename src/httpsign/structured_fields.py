from http_sf import parse as http_sf_parse
from http_sf.retrofit import retrofit
from http_sf.types import DictionaryType as HttpSfDictionaryType

from .component import Component

# Digest and signature fields have defined dictionary types, even if they are
# not listed in http_sf's registry of recognised field types.
_DICTIONARY_FIELDS = frozenset(
    {
        "content-digest",
        "repr-digest",
        "want-content-digest",
        "want-repr-digest",
        "signature",
        "signature-input",
        "accept-signature",
    }
)


def _structured_field_type(name: str, *, default: str | None = None) -> str:
    """Resolve the known top-level type of a Structured Field."""
    if name in _DICTIONARY_FIELDS:
        return "dictionary"
    field_type = retrofit.get(name, default)
    if field_type not in ("dictionary", "dict", "list", "item"):
        raise ValueError(f"Unknown Structured Field type for {name!r}")
    return field_type


def _validate_structured_field_component(component: Component) -> None:
    if component.dictionary_key is not None:
        # An application can identify an unknown field as a Dictionary using
        # key, but cannot override the type of a known List or Item.
        if _structured_field_type(component.name, default="dictionary") not in ("dictionary", "dict"):
            raise ValueError(f"key requires a Dictionary Structured Field: {component.name!r}")
    elif component.strict_serialisation:
        _structured_field_type(component.name)


def _parse_dictionary(value: str) -> HttpSfDictionaryType:
    """Parse an ASCII Structured Field dictionary, keeping the last of any duplicate keys."""
    members = http_sf_parse(value.encode("ascii"), tltype="dictionary")
    if not isinstance(members, dict):
        raise ValueError("Structured field must be a dictionary")
    return members
