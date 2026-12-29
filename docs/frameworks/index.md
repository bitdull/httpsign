# Web framework integrations

Verify an incoming request before its content is trusted or used for an
application operation. The framework receives the HTTP message; httpsign
verifies it independently of the framework.

```{toctree}
:maxdepth: 1

flask
fastapi
django
```

## The integration pattern

1. Read the received method, original target URI, ordered headers and raw body.
2. Construct an `HTTPRequest` from those values.
3. Verify it against an independently trusted verifier and a replay cache.
4. Reject invalid signatures and process only verified requests.

The examples accept a configured verifier for a single trusted key, as in the
[Quickstart](../quickstart.md). For multiple keys, use the trusted-key selection
pattern in [Verifying HTTP requests](../verification.md). A service still
needs an authorisation decision after verifying a signature.

## Preserve the original request

The examples assume a service with one configured public origin (scheme and
authority, with no trailing slash, path or query) and no path rewriting. The
deployment must accept only that external origin and pass the original
origin-form request target to the application. Validate the host and scheme
at the trusted ingress; do not construct the origin from untrusted forwarding
headers. If an intermediary rewrites a path or query, preserve or verify the
original target at that boundary.

WSGI frameworks cannot portably recover the exact raw target or repeated
header field lines. The WSGI examples require a server that exposes the raw
target as `RAW_URI`, and a trusted ingress that rejects ambiguous or repeated
covered fields. ASGI exposes raw headers and, when available, the raw path.
If the required original information cannot be obtained, reject the request
rather than guessing.

Reject repeated single-value fields (such as Authorization and Content-Type)
before accepting a request. Ordinary signed fields are combined with a comma
and space, so different arrangements of field lines can produce the same
signature even when the application interprets them differently. Validate
field syntax and cardinality independently of signature verification. WSGI
requires this check at the trusted ingress; the ASGI example checks the raw
header lines directly. Where intentionally repeated fields must retain their
boundaries, consider requiring the `bs` component parameter in both policies.

Read the body before decoding, parsing or decompressing it. Configure body
and header size limits at the server or ingress before buffering content.

## Replay protection and failures

The examples create an in-memory replay cache once per application or view,
not per request. For multiple workers or instances, replace it with a
[shared replay cache](../replay-protection.md).

Return a generic rejection on `VerificationError`. Configuration and backend
failures must also fail closed, but should be handled as operational errors
rather than reported as an invalid client signature.

The examples are deliberately limited to verification and do not implement a
complete authentication, authorisation or request-handling system.
