import re
from collections.abc import Sequence
from functools import cached_property
from typing import BinaryIO
from urllib.parse import SplitResult, parse_qsl, urlsplit

from http_sf.types import DictionaryType as HttpSfDictionaryType
from http_sf.types import ParamsType as HttpSfParamsType

from .content_digest import _parse_content_digest
from .message import HeaderField, HTTPRequest, HTTPResponse
from .query_encoding import _encode_query_parameter
from .structured_fields import _parse_dictionary


class HTTPMessageContext[MessageT: (HTTPRequest, HTTPResponse)]:
    """Lazy, operation-local view of one immutable HTTP message."""

    def __init__(self, message: MessageT) -> None:
        self._message: MessageT = message
        self._normalised_headers: dict[str, tuple[str, ...]] = {}
        self._dictionaries: dict[str, HttpSfDictionaryType] = {}

    @property
    def message(self) -> MessageT:
        return self._message

    @property
    def headers(self) -> Sequence[HeaderField]:
        return self.message.headers

    @property
    def body(self) -> bytes | BinaryIO | None:
        return self.message.body

    @cached_property
    def _header_index(self) -> dict[str, tuple[str, ...]]:
        values: dict[str, list[str]] = {}
        for header in self.headers:
            values.setdefault(header.name.lower(), []).append(header.value)
        return {name: tuple(items) for name, items in values.items()}

    def header_values(self, name: str) -> tuple[str, ...]:
        return self._header_index.get(name.lower(), ())

    def normalised_header_values(self, name: str) -> tuple[str, ...]:
        name = name.lower()
        if name not in self._normalised_headers:
            values = tuple(_normalise_header_value(value) for value in self.header_values(name))
            if any(re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value) for value in values):
                raise ValueError(f"Invalid HTTP field value for component: {name}")
            self._normalised_headers[name] = values
        return self._normalised_headers[name]

    def header_dictionary(self, name: str) -> HttpSfDictionaryType:
        name = name.lower()
        if name not in self._dictionaries:
            self._dictionaries[name] = _parse_dictionary(", ".join(self.normalised_header_values(name)))
        return self._dictionaries[name]

    @cached_property
    def content_digests(self) -> dict[str, tuple[bytes, HttpSfParamsType]]:
        """Parse declared Content-Digest fields without validating the body."""
        return _parse_content_digest(self.normalised_header_values("Content-Digest"))


class HTTPRequestContext(HTTPMessageContext[HTTPRequest]):
    """Request-specific data in addition to the common message data."""

    @property
    def method(self) -> str:
        return self.message.method

    @property
    def url(self) -> str:
        return self.message.url

    @cached_property
    def parsed_url(self) -> SplitResult:
        return _parse_request_url(self.url)

    @cached_property
    def _query_parameters(self) -> dict[str, tuple[str, ...]]:
        return _parse_query_parameters(self.parsed_url.query)

    def query_parameter_values(self, name: str) -> tuple[str, ...]:
        """Return all values, preserving the distinction between empty and absent."""
        return self._query_parameters.get(name, ())


class HTTPResponseContext(HTTPMessageContext[HTTPResponse]):
    """Response data and a separate view of its originating request, if supplied."""

    @property
    def status_code(self) -> int:
        status = self.message.status_code
        if not isinstance(status, int) or not 100 <= status <= 599:
            raise ValueError("Invalid HTTP response status code: expected an integer from 100 to 599")
        return int(status)

    @cached_property
    def request(self) -> HTTPRequestContext | None:
        if self.message.request is None:
            return None
        if not isinstance(self.message.request, HTTPRequest):
            raise TypeError("Originating request must be an HTTPRequest")
        return HTTPRequestContext(self.message.request)


type MessageContext = HTTPRequestContext | HTTPResponseContext


def _create_message_context(message: HTTPRequest | HTTPResponse) -> MessageContext:
    if isinstance(message, HTTPRequest):
        return HTTPRequestContext(message)
    return HTTPResponseContext(message)


def _normalise_header_value(value: str) -> str:
    # Start matching at CRLF to avoid repeatedly scanning long whitespace runs.
    # Strip whitespace immediately before each fold, then trim the field edges.
    parts = re.split(r"\r\n[ \t]+", value)
    return " ".join(part.rstrip(" \t") for part in parts).strip(" \t")


def _parse_request_url(target_uri: str) -> SplitResult:
    # The message must contain the actual, absolute HTTP target URI.
    url = urlsplit(target_uri)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or "#" in target_uri
        or any(not 33 <= ord(char) <= 126 for char in target_uri)
        or re.search(r'[<>"\\^\x60{|}]|%(?![0-9A-Fa-f]{2})', target_uri)
    ):
        raise ValueError("Invalid target URI: expected an absolute HTTP(S) URI without a fragment or userinfo")
    # Accessing the port also rejects invalid or out-of-range port values.
    _ = url.port
    return url


def _parse_query_parameters(query: str) -> dict[str, tuple[str, ...]]:
    """Decode and canonicalise UTF-8 form parameters for @query-param."""
    try:
        parameters = parse_qsl(query, keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Query parameters must be valid UTF-8") from exc

    result: dict[str, list[str]] = {}
    for name, value in parameters:
        encoded_name = _encode_query_parameter(name)
        encoded_value = _encode_query_parameter(value)
        result.setdefault(encoded_name, []).append(encoded_value)
    return {name: tuple(values) for name, values in result.items()}
