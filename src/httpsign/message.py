from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import BinaryIO, NamedTuple, cast

from http_sf import parse as http_sf_parse
from http_sf.types import DictionaryType as HttpSfDictionaryType
from http_sf.types import ItemType as HttpSfItemType
from http_sf.types import ListType as HttpSfListType

from .structured_fields import _parse_dictionary


class HeaderField(NamedTuple):
    name: str
    value: str

    def matches(self, name: str) -> bool:
        return self.name.lower() == name.lower()

    def as_dictionary(self) -> HttpSfDictionaryType:
        return _parse_dictionary(self.value)

    def as_list(self) -> HttpSfListType:
        return cast(HttpSfListType, http_sf_parse(self.value.encode("ascii"), tltype="list"))

    def as_item(self) -> HttpSfItemType:
        return cast(HttpSfItemType, http_sf_parse(self.value.encode("ascii"), tltype="item"))


# -------------------------------------------------

# Header lines stay in order, even when a name repeats. For example:
# (("Set-Cookie", "theme=dark"), ("Set-Cookie", "lang=en"))
type HeaderFields = tuple[HeaderField, ...]

# -------------------------------------------------


@dataclass(frozen=True)
class HTTPRequest:
    """Request with the actual target URI and ordered, uncombined HTTP fields."""

    method: str
    url: str = field(repr=False)
    headers: Sequence[HeaderField] = field(repr=False)
    body: bytes | BinaryIO | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", tuple(self.headers))


# -------------------------------------------------


@dataclass(frozen=True)
class HTTPResponse:
    """Response with optional original request context for req components."""

    status_code: int
    headers: Sequence[HeaderField] = field(repr=False)
    body: bytes | BinaryIO | None = field(default=None, repr=False)
    request: HTTPRequest | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", tuple(self.headers))
