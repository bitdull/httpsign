# Local cryptography

Install `httpsign[crypto]` to sign and verify with local key material using
the cryptography library.

```python
from cryptography.hazmat.primitives.asymmetric import ed25519
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

private_key = ed25519.Ed25519PrivateKey.generate()
signer = CryptoSigner(private_key, algorithm="ed25519", key_id="example")
verifier = CryptoVerifier(
    private_key.public_key(), algorithm="ed25519", key_id="example"
)
```

Pass `signer` to `httpsign.sign()` and `verifier` to
`httpsign.verify()`. In practice, load a securely stored private key and
configure the receiver with a trusted corresponding public key. Both
the key ID and permitted algorithm are trusted application configuration.

## Algorithms

| Identifier | Key material |
| --- | --- |
| `rsa-pss-sha512` | RSA key; PSS with SHA-512, MGF1(SHA-512), 64-byte salt |
| `rsa-v1_5-sha256` | RSA key; PKCS#1 v1.5 with SHA-256 |
| `ecdsa-p256-sha256` | NIST P-256 EC key |
| `ecdsa-p384-sha384` | NIST P-384 EC key |
| `ed25519` | Ed25519 key |
| `hmac-sha256` | Non-empty secret bytes |
| `ml-dsa-44` | ML-DSA-44 key |
| `ml-dsa-65` | ML-DSA-65 key |
| `ml-dsa-87` | ML-DSA-87 key |

Use `SignatureAlgorithm` members or their string values. ECDSA signatures
are represented as fixed-width concatenated integers as required by the
HTTP Message Signatures algorithm, not DER.

For asymmetric algorithms, the signer consumes a private key and
the verifier consumes a public key. With HMAC they both require the same
secret; a verifier with the secret can also produce signatures.
Use RSA keys of at least 2048 bits and generate high-entropy HMAC secrets
(e.g. 32 random bytes for HMAC-SHA256) using a secure random source. Keep
secrets out of the source repository.

## Failure behaviour

The backend constructors reject incompatible key types, RSA key sizes,
curves, ML-DSA variants and empty HMAC secrets. The RSA size check ensures
compatibility with the selected algorithm, not a minimum security strength. Backend verification returns `False` for an
invalid signature and raises for operational failures. The top-level `verify()`
converts invalid signature results to `InvalidSignatureError` and performs
the remaining HTTP-level checks. Do not call the backend directly as a
substitute for `httpsign.verify()`.

See the [backend API reference](../reference/backends.md).
