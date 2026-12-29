# Replay protection

A valid signature proves integrity and authenticity but can be captured
and reused before it expires. By default HTTPSign requires fresh timestamps,
a nonce and a replay cache.

## In-memory cache

```python
from httpsign import InMemoryReplayCache, verify

# Create once per process, not once per request.
replay_cache = InMemoryReplayCache(max_entries=100_000, min_retention=60)

# Use the same cache for subsequent requests.
verify(request, verifier, replay_cache=replay_cache)
```

The cache is thread-safe, but its state is not shared between instances,
processes or restarts. It removes expired entries on later claims and never
evicts an unexpired claim to admit a new one. The default maximum is
100,000 live entries and the minimum retention is 60 seconds.

Multiple processes, containers or hosts need a shared, atomic replay cache.
Capacity exhaustion raises `ReplayCacheFullError`; rate limiting and
monitoring are application responsibilities.

## Cache contract

The `ReplayCache` protocol requires an atomic operation:

```python
def claim(key_id: str, nonce: str, *, expires_at: int) -> bool:
    ...
```

- Use the trusted signing identity (`key_id`) and nonce as a single logical
  key, encoded unambiguously. Return `True` only on the first successful
  registration; return `False` for an existing unexpired claim.
- `expires_at` is an **inclusive** Unix timestamp in seconds. A nonce must
  remain reserved until the final acceptable second has elapsed.
- If the deadline has already passed when the claim is made, raise
  `ReplayCacheExpiredError` without recording it. This becomes a
  `PolicyViolationError` at the verification boundary.
- Report capacity errors with `ReplayCacheFullError` and other failures with
  exceptions; never return success on a failed write. Do not implement a
  distributed claim as separate non-atomic read and write operations.

The key ID must consistently and uniquely identify the trusted signing
identity within the cache. Use the same logical replay namespace for
verifiers that accept the same signatures; key aliases, multiple cache
instances or inconsistent identifiers can undermine replay protection.

## Expiry and retention

The verifier claims a nonce only after cryptographic and applicable
content-digest checks pass. It uses the earlier of explicit `expires`
and `created + max_age`, where both apply, plus clock tolerance. It checks
the deadline again before claiming.

The requested expiry is a minimum, not a maximum. If multiple verifier
policies share a replay namespace, retain claims for the longest potentially
accepted period. With maximum age at most 120 seconds and clock skew at
most 4 seconds across participating policies, set `min_retention=128`
(120 + 4 for future creation + 4 for expiry tolerance). The in-memory
cache never shortens the requested expiry or refreshes duplicate claims.

Estimate capacity from signing rate and retention. One busy client can
consume shared capacity; apply per-client limits separately if needed.
With no common finite age bound, a fixed minimum retention is insufficient
to protect across all policies.

## Making nonces optional

A custom verification policy may set `require_nonce=False`. You still
explicitly pass `replay_cache` to `verify()` (a cache or `None`). If a nonce
is present and a cache supplied, it is checked; if either is absent, no
nonce claim is performed. Deliberately removing this protection needs a
separate application threat model. Timestamps alone do not stop replays
within the permitted validity window.

The same mechanism applies when verifying responses. A replay cache can detect
repeated acceptance of a signature within its scope, but it cannot establish
that a valid response belongs to a specific outstanding request. Require
appropriate originating request components, including a unique request
identifier where needed, to establish that association. See
[Verifying HTTP responses](verification.md#verifying-http-responses).
