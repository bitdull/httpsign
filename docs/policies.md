# Signing and verification policies

Signing and verification are intentionally independent. The sender chooses
what to cover and what metadata to include; the receiver imposes its own
security requirements. It does not automatically trust the sender's choices.

## Default request policies (v1)

`SigningPolicy.default_request()` and `VerificationPolicy.default_request()`
currently select version 1. The unversioned factories may change default
policy version only in a major library release. Pin
`default_request_v1()` to retain its explicit settings.

| Setting | v1 signing | v1 verification |
| --- | --- | --- |
| Required components | `@method`, `@scheme`, `@authority`, `@path`, `@query`, `content-digest` | Same |
| If present | `content-type`, `content-encoding`, `authorization` | Same |
| Creation time | Always included | Required |
| Expiration | 20 seconds | Required |
| Maximum age | — | 20 seconds |
| Clock skew | — | 4 seconds |
| Nonce | Generated if absent | Required, with cache |
| Key ID | Always included | Required |
| Algorithm | Included | Optional; checked if present |
| Tag | Absent | Not required |
| Content digest algorithms | SHA-512 (also validate existing supported digests) | SHA-256 or SHA-512 |
| Component count limit | — | 64 per selected signature |

These defaults cover the target and content and bind relevant authentication
and content metadata when present, but may not cover every security-sensitive
header for your application.

## Default response signing policy (v1)

`SigningPolicy.default_response()` selects `default_response_v1()`. This
policy shares the request signing defaults for creation time, expiration,
nonce, key ID, algorithm and content digest generation, but covers
`@status` and `content-digest` instead of the request target. It includes
`content-type` and `content-encoding` when present.

The default does not bind a response to its originating request. To do so,
extend the policy with required `req` components appropriate to the
application, as shown in [Signing HTTP responses](signing.md).
Response verification policies are not yet implemented.

## Custom policies

Use `dataclasses.replace()` to derive compatible policies while retaining
the defaults for the other settings. This example additionally binds a
required application-specific tenant field and a signature tag:

```python
from dataclasses import replace

from httpsign import Component, SigningPolicy, VerificationPolicy

signing = SigningPolicy.default_request_v1()
verification = VerificationPolicy.default_request_v1()

signing = replace(
    signing,
    required_components=(*signing.required_components, Component("x-tenant-id")),
    tag="orders-v1",
)
verification = replace(
    verification,
    required_components=(
        *verification.required_components,
        Component("x-tenant-id"),
    ),
    tag="orders-v1",
)
```

Using these policies requires that the actual request contain
`X-Tenant-Id`; authorise the authenticated signing key for that tenant
separately. A signature is not proof that its claims are authorised.

### Signing settings

The policy's `required_components` and `optional_components` must be tuples
of unique Component instances. At least one required component is necessary.
`lifetime` controls the expiration timestamp (positive integer seconds or
`None`). `require_nonce` controls automatic nonce generation,
`include_alg` controls the algorithm parameter, `tag` binds a printable
ASCII application identifier, and `content_digest_algorithms` selects
digests to generate.

### Verification settings

`required_components` must always be covered;
`required_if_present` must be covered if available in the message.
The `require_*` flags control required signature parameters; present
creation/expiry timestamps, key IDs and algorithms are checked even if
not required. `tag` requires a matching tag if configured.
`clock_skew` permits a bounded clock discrepancy. `max_age` is a positive
integer in seconds or `None`, and when set requires `require_created=True`.
`max_components` bounds covered-component work; set HTTP message size limits
separately. `content_digest_algorithms` controls which covered algorithms
are accepted, not which signature algorithm to use. A required or
required-if-present keyed Content-Digest component must name a permitted
algorithm; incompatible settings are rejected when the policy is constructed.

Avoid disabling freshness, target or content checks merely for convenience.
If a nonce is checked, there must be a finite acceptance deadline. Coordinate
policy changes with replay-cache retention across all verifiers.
