from http_sf import parse as http_sf_parse
from http_sf.types import DictionaryType as HttpSfDictionaryType


def _parse_dictionary(value: str) -> HttpSfDictionaryType:
    """Parse an ASCII Structured Field dictionary, keeping the last of any duplicate keys."""
    members = http_sf_parse(value.encode("ascii"), tltype="dictionary")
    if not isinstance(members, dict):
        raise ValueError("Structured field must be a dictionary")
    return members
