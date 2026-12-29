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

(options-request-targets)=
### OPTIONS request targets

RFC 9421 normalises an empty `@path` to `/`. Consequently, the v1 request
policies do not distinguish server-wide `OPTIONS *` (whose reconstructed
target URI has an empty path) from resource-specific `OPTIONS /` when the
remaining covered components are identical. Replay protection does not bind
the signature to one of these two target forms.

Reject unsupported target forms at ingress. If your application supports
both forms and needs to distinguish them, add `@target-uri` to
`required_components` in both policies. HTTPSign preserves empty paths
for OPTIONS in that component, so the original URIs must be reconstructed
faithfully by both parties (for example, `https://example.com` for
`OPTIONS *` and `https://example.com/` for `OPTIONS /`). If your
integration cannot preserve this distinction, do not accept both forms.

The `@request-target` component currently supports origin form only and
cannot be used to sign or verify an asterisk-form request.

(default-response-policies-v1)=
## Default response policies (v1)

`SigningPolicy.default_response()` and `VerificationPolicy.default_response()`
select `default_response_v1()` on their respective classes. These policies
share the request defaults for metadata, freshness, replay protection and
content digest algorithms, but differ in component coverage:

| Setting | v1 signing | v1 verification |
| --- | --- | --- |
| Required components | `@status`, `content-digest` | Same |
| If present | `content-type`, `content-encoding` | Same |

The defaults do not bind a response to its originating request. To do so,
extend both policies with required `req` components appropriate to the
application, as shown in [Signing HTTP responses](signing.md) and
[Verifying HTTP responses](verification.md#verifying-http-responses).
A unique, covered request identifier can distinguish otherwise identical
requests.

## Custom policies

Use `dataclasses.replace()` to derive compatible policies while retaining
the defaults for the other settings. This example additionally binds a
required application-specific tenant field and a signature tag. Use the
configured signer, verifier and replay cache from the [Quickstart](quickstart.md).

```{testsetup} custom_policies
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpsign import InMemoryReplayCache
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

key = Ed25519PrivateKey.generate()
signer = CryptoSigner(key, algorithm="ed25519", key_id="example")
verifier = CryptoVerifier(key.public_key(), algorithm="ed25519", key_id="example")
replay_cache = InMemoryReplayCache()
```

```{testcode} custom_policies
from dataclasses import replace

from httpsign import Component, HeaderField, HTTPRequest, SigningPolicy, VerificationPolicy, sign, verify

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

request = HTTPRequest(
    "POST",
    "https://api.example.com/orders",
    (HeaderField("X-Tenant-Id", "tenant-1"),),
    b'{"product":"book"}',
)
signed = replace(request, headers=sign(request, signer, policy=signing))
result = verify(signed, verifier, policy=verification, replay_cache=replay_cache)
assert result.components[Component("x-tenant-id")] == "tenant-1"
assert result.parameters.tag == "orders-v1"
```

```{testcode} custom_policies
:hide:

from httpsign import PolicyViolationError

try:
    verify(
        signed, verifier,
        policy=replace(verification, tag="another-service"),
        replay_cache=InMemoryReplayCache(),
    )
except PolicyViolationError:
    pass
else:
    raise AssertionError("Signature accepted with the wrong tag")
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
