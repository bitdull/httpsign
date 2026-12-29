# Custom backends

Use your own cryptographic implementation or key service without changing
the HTTP signature construction. `Signer` and `Verifier` are structural
Python protocols; a compatible object need not inherit from either.

A provider exposes an `algorithm` string and `key_id` string, plus
`sign(signature_base: bytes) -> bytes` and/or
`verify(signature_base: bytes, signature: bytes) -> bool`.

The key ID and algorithm must be Structured Field Strings (printable ASCII
characters), and the algorithm must not be empty. Both `sign()` and
`verify()` validate them before processing the message, for built-in and
custom providers alike, even when the signature does not include `alg`. A
non-string value raises `TypeError`; invalid characters or an empty algorithm
raise `ValueError`. Neither value is normalised, and custom algorithm
identifiers are not restricted to the built-in enum.

The input is the complete unmodified RFC 9421 signature base. Providers are
responsible for algorithm-specific hashing, other input preparation and the
exact signature encoding. The signature is raw bytes, not Base64 text.
The verification method must return a literal boolean.

## Example: HMAC using the standard library

The following implements both protocols for the RFC's hmac-sha256 algorithm
without the optional cryptography extra.

```{testcode} custom

import hashlib
import hmac
import secrets

from httpsign import (
    HTTPRequest,
    InMemoryReplayCache,
    Signer,
    Verifier,
    sign,
    verify,
)
from dataclasses import replace


class HmacKey:
    algorithm = "hmac-sha256"

    def __init__(self, secret: bytes, key_id: str) -> None:
        if not secret:
            raise ValueError("HMAC requires a non-empty secret")
        self.secret = secret
        self.key_id = key_id

    def sign(self, signature_base: bytes) -> bytes:
        return hmac.digest(self.secret, signature_base, hashlib.sha256)

    def verify(self, signature_base: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(signature_base), signature)


key = HmacKey(secrets.token_bytes(32), "example")
signer: Signer = key
verifier: Verifier = key
request = HTTPRequest("GET", "https://example.com/", ())
signed = replace(request, headers=sign(request, signer))
verify(signed, verifier, replay_cache=InMemoryReplayCache())
```

Use trusted, securely distributed key material outside this demonstration.
An HMAC verifier can also sign because it holds the same secret.

If provider-specific input constraints are violated, raise
`SignatureInputError`; the top-level verification function translates
this to `VerificationInputError`. Invalid cryptographic signatures return
`False`. Configuration errors and operational failures raise their original
exceptions rather than being confused with signature rejection.

Custom replay-cache providers implement a separate
[ReplayCache contract](../replay-protection.md).
