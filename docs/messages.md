# HTTP messages

The library operates on a description of the actual HTTP message. It does not
send requests, integrate with a specific web framework or own the transport.

```python
from httpsign import HeaderField, HTTPRequest

request = HTTPRequest(
    method="POST",
    url="https://example.com/items?limit=10",
    headers=(
        HeaderField("Content-Type", "application/json"),
        HeaderField("X-Example", "one"),
        HeaderField("X-Example", "two"),
    ),
    body=b'{"name":"example"}',
)
```

## Method, URL and headers

- Provide the actual HTTP method and absolute HTTP(S) target URI, without user
  credentials or a fragment. Preserve path and query spelling and escaping.
- Supply individual field lines as a sequence of `HeaderField` instances.
  Repeated fields and their original ordering matter; a dictionary may lose
  information.
- The field name may have mixed case; `HeaderField.matches()` performs
  case-insensitive name matching.
- Include relevant headers added by the HTTP client or gateway. Preserve the
  original external URI at the receiver when behind a trusted reverse proxy.
  Do not blindly trust client-supplied forwarding headers when reconstructing it.

`HTTPRequest` is a frozen dataclass and snapshots the header sequence into a
tuple. That does not freeze or copy the contents of a mutable body stream.
Keep the message stable until signing or verification and transport are complete.

## Bodies

Use bytes, a seekable binary stream or `None` for empty content.
Encode text before signing or verification; the library does not assume an
encoding for strings. Content digest calculation raises `TypeError` for
unsupported body types.
For a stream, content digest calculation reads the complete stream from the
beginning and restores its previous position. It does not automatically
rewind the stream for sending. Ensure that the complete hashed content is sent.
See [Content digests](content-digests.md).

## Response model

`HTTPResponse` includes `status_code`, ordered headers, an optional body
and an optional originating request. Supply a valid three-digit HTTP status
code (100–599) and the actual response content. The response is immutable
in the same way as a request. Supply the original request when signing or
verifying components with the `req` parameter, retaining its actual final
headers and body when its Content-Digest is covered during verification.

Responses use the same `sign()` and `verify()` functions as requests.
See [Signing HTTP messages](signing.md) and
[Verifying HTTP messages](verification.md).

## Logging

Default request and response representations omit URLs, headers, bodies and
nested requests to reduce accidental disclosure. Explicit access to those
attributes, serialisation or logging individual header values can still
expose sensitive information.
