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
| `@query-param` | A selected query parameter, identified by its canonically encoded `name`. |
| `@target-uri` | Absolute target URI; ordinary requests get `/` for an empty path, otherwise spelling is preserved. |
| `@request-target` | HTTP/1.1 origin-form path and query only. |

`@query-param` requires valid UTF-8 form encoding and rejects repeated
occurrences of the selected name. Supply the `name` in the canonical
percent-encoded form defined by RFC 9421 Section 2.2.8, for example
`user%20id` rather than `user id` or `user+id`, and `a%7Eb` rather than `a~b`.
Percent escapes use uppercase hexadecimal digits. Non-canonical names are
rejected when constructing a `Component`. Use `@query` to bind the raw
query without decoding it. `@target-uri` preserves the supplied URI for
OPTIONS and CONNECT when the path is empty. CONNECT authority-form, proxy
absolute-form and asterisk-form targets are outside the supported
`@request-target` scope. The library rejects `@request-target` for CONNECT
and for OPTIONS when the supplied URI has no path; an explicit origin-form
OPTIONS path such as `/` is supported.

## Derived response component

`@status` identifies the three-digit HTTP response status code, without the
reason phrase. It cannot be used with `req`.

Request-derived components can be covered by a response signature only
with the `req` parameter.

## Field component parameters

| Parameter | Meaning |
| --- | --- |
| `sf` | Strict Structured Field serialisation. |
| `key` | Select a dictionary member by its valid Structured Field key. |
| `bs` | Wrap normalised individual field values as byte sequences. |
| `tr` | HTTP trailer field (not supported). |
| `req` | Select a component from the originating request when signing or verifying a response. |
| `name` | Canonically encoded query parameter name required for `@query-param`. |

The boolean parameters are passed as boolean values in the parameter tuples.
Use `True` to include a flag; omit the parameter when not needed.
Explicit `False` flags (including received `;sf=?0` and similar parameters)
are rejected rather than treated as enabled or silently removed.
The `bs` parameter cannot be combined with `sf` or `key`.
Dictionary keys must begin with a lowercase ASCII letter or `*`, followed by
zero or more lowercase ASCII letters, digits, `_`, `-`, `.`, or `*`.
Invalid keys such as `Admin` are rejected rather than normalised.

Ordinary repeated fields are combined in order using a comma and space.
This is required by RFC 9421 but can give a single field containing commas
and multiple field lines the same signature-base value. Applications must
reject invalid repeated single-value fields and validate the values they
consume, independently of signature verification (RFC 9421, Section 7.5.6).

When an application needs to preserve individual field boundaries, require a
binary-wrapped component, for example:

```python
authorization = Component("authorization", (("bs", True),))
```

Configure the same `bs` component in the signing and verification policies.
It protects the boundaries of the normalised field values, but cannot recover
boundaries already lost by the HTTP framework or an intermediary. It also
does not make invalid field repetitions valid.

Use structured field parameters only for fields with the appropriate
representation. Whole-field strict serialisation (`sf` without `key`) is
supported only for known field types: the explicitly recognised digest and
signature fields and those recognised by `http_sf`. Policies using `sf` with
an unknown field type are rejected at construction. A received signature
covering such a field cannot be verified, even if that field is not required
by the policy. Custom Structured Field types cannot currently be configured.

The `key` parameter identifies a Dictionary field and can be used with
custom Dictionary fields whose type is not known to HTTPSign. It cannot
override a known List or Item type, even when the field's value could also
be parsed as a Dictionary. Such components are rejected in configured
policies and received signatures, whether or not `sf` is also present.

The library does not attempt to infer
application-specific equivalence between distinct paths, query encodings or
arbitrary header values.


## Related request components

For response signing and verification, set `HTTPResponse.request` to the
original `HTTPRequest`. For example:

```python
method = Component("@method", (("req", True),))
request_digest = Component("content-digest", (("req", True), ("key", "sha-512")))
response_digest = Component("content-digest")
```

The two digest components refer to separate messages, even though their
field names are the same. Other component parameters work as usual with
`req`. Missing required or covered request components cause signing or
verification to fail. A policy or received signature using `req` requires
the original request, even when determining availability for conditional
coverage. The verifier never falls back to identically named response
components. The original request is not modified.

During verification, covered request digests are independently checked
against the request content. See [Content digests](content-digests.md).
