from collections.abc import Sequence
from dataclasses import dataclass
from typing import BinaryIO
from typing import NamedTuple
from http_sf import parse

class HeaderField(NamedTuple):
    name: str
    value: str

    def matches(self, name: str) -> bool:
        return self.name.lower() == name.lower()

    def as_dictionary(self):
        return parse(self.value.encode("ascii"), tltype="dictionary")

    def as_list(self):
        return parse(self.value.encode("ascii"), tltype="list")

    def as_item(self):
        return parse(self.value.encode("ascii"), tltype="item")


# -------------------------------------------------

# Header lines stay in order, even when a name repeats. For example:
# (("Set-Cookie", "theme=dark"), ("Set-Cookie", "lang=en"))
type HeaderFields = tuple[HeaderField, ...]

# -------------------------------------------------

@dataclass(frozen=True)
class HTTPRequest:
    """Request with the actual target URI and ordered, uncombined HTTP fields."""

    method: str
    url: str
    headers: Sequence[HeaderField]
    body: bytes | BinaryIO | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", tuple(self.headers))

# -------------------------------------------------

@dataclass(frozen=True)
class HTTPResponse:
    """Response with optional original request context for req components."""

    status_code: int
    headers: Sequence[HeaderField]
    body: bytes | BinaryIO | None = None
    request: HTTPRequest | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", tuple(self.headers))
