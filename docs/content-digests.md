# Content digests

An HTTP signature covers components of the message, not the body directly.
RFC 9530 defines `Content-Digest` to bind body bytes to a digest. Cover that
field (or an allowed dictionary member) in the signature and verify the
digest against the actual content.

## Supported algorithms

`DigestAlgorithm.SHA_256` and `DigestAlgorithm.SHA_512` represent `sha-256`
and `sha-512`. These are content digest algorithms, independent of the
signature algorithm.

By default signing generates SHA-512; verification accepts either SHA-256
or SHA-512. Signers validate existing supported digest values, even if an
algorithm is not in the policy's generation list, and generate missing
configured digests. Other digest dictionary members are preserved but not
calculated or validated by the library. Duplicate dictionary keys and invalid
digest formats are rejected.

Verifiers check permitted algorithms that are covered by the selected
signature. If the whole dictionary is covered, all present permitted
algorithms are validated; if only specific dictionary members are covered,
only those permitted members are validated. A covered Content-Digest must
provide at least one algorithm accepted by the verification policy. An
unsigned digest is not proof of integrity.

## Multiple digests

```python
from dataclasses import replace

from httpsign import DigestAlgorithm, SigningPolicy

policy = replace(
    SigningPolicy.default_request_v1(),
    content_digest_algorithms=(
        DigestAlgorithm.SHA_256,
        DigestAlgorithm.SHA_512,
    ),
)
```

## Empty bodies and streams

An empty body still has a digest. `None` and `b""` represent empty content.
For a seekable binary stream, the library hashes the entire stream in
64 KiB chunks and restores its current position. Non-seekable streams are
not supported. The caller must send all the hashed bytes and ensure the body
does not change between hashing and transport.

Hash the actual content bytes after content encoding on the sender and
before content decoding on the receiver. Do not reserialise JSON or another
body format and assume it produces the same bytes. HTTP transfer framing is
not application content.
