# Covered components

Each `Component` identifies either an HTTP field or a derived value
defined by RFC 9421. A signature proves integrity only for the selected
components and its signature parameters.

```python
from httpsign import Component

method = Component("@method")
content_type = Component("Content-Type")
query = Component("@query-param", (("name", "limit"),))
digest = Component("content-digest", (("key", "sha-512"),))
```

Header component names are normalised to lowercase in locally configured
policies. Received signature field identifiers must already be lowercase.
Parameters are immutable tuples of name/value pairs; component equality
ignores parameter order, but signature-base construction preserves the
actual order.

## Derived request components

| Name | Meaning |
| --- | --- |
| `@method` | Actual HTTP method. |
| `@scheme` | Lowercase URI scheme. |
| `@authority` | Lowercase host, with non-default port if present. |
| `@path` | URI path, or `/` for an empty path. |
| `@query` | Raw query prefixed with `?`, including when empty. |
| `@query-param` | A selected decoded query parameter, using the required `name` parameter. |
| `@target-uri` | Absolute target URI; ordinary requests get `/` for an empty path, otherwise spelling is preserved. |
| `@request-target` | HTTP/1.1 origin-form path and query only. |

`@query-param` requires valid UTF-8 form encoding and rejects repeated
occurrences of the selected name. Use `@query` to bind the raw query without
decoding it. `@target-uri` preserves the supplied URI for OPTIONS and CONNECT
when the path is empty. CONNECT authority-form, proxy absolute-form and
asterisk-form targets are outside the supported `@request-target` scope.
`@status` is a response component, not a supported request component.

## Field component parameters

| Parameter | Meaning |
| --- | --- |
| `sf` | Strict Structured Field serialisation. |
| `key` | Select a dictionary member by name. |
| `bs` | Wrap normalised individual field values as byte sequences. |
| `tr` | HTTP trailer field (not supported). |
| `req` | Related request component in a response signature (not supported). |
| `name` | Required for `@query-param`. |

The boolean parameters are passed as boolean values in the parameter tuples.
Use `True` to include a flag; omit the parameter when not needed.
The `bs` parameter cannot be combined with `sf` or `key`.

Ordinary repeated fields are resolved in order; use structured field
parameters only for fields with the appropriate representation. The library
does not attempt to infer application-specific equivalence between distinct
paths, query encodings or arbitrary header values.
