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

During response signing, `content-digest;req` covers the declared request
digest without revalidating the request body. Digest validation, generation
and consolidation during signing apply only to the outgoing response, not the
original request.

During response verification, the library checks covered response digests
against response content and covered request digests (`content-digest;req`)
against the original request content, independently. Each message with a
covered digest must have at least one covered, permitted algorithm, and all
such digests must match its own content. An accepted digest on one message
cannot compensate for missing or invalid coverage on the other.

Retain the actual request body when the response signature covers its digest.
`None` means empty content, not an unavailable body. If only the request
digest is covered by a custom policy, the response body is not authenticated.
A response signature does not independently verify the request's own
signature.

## Unsupported digest algorithms

Suppose an application supplies a SHA3-256 digest of the body `b"hello"`, using
`sha3-256` as the dictionary key. The library does not support this algorithm:

```text
Content-Digest: sha3-256=:Mzi+aU9QxfM4gUmGzfBoZFOoiLhPQk15KvS5ICOY85I=:
```

Using the default signing policy, the existing SHA3-256 digest is preserved
and a SHA-512 digest is calculated and added:

```text
Content-Digest: sha3-256=:Mzi+aU9QxfM4gUmGzfBoZFOoiLhPQk15KvS5ICOY85I=:, sha-512=:m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==:
```

When the signature covers the entire `Content-Digest` field, both digest
values are authenticated by the signature. However, the library has not
checked whether the SHA3-256 value matches the body.

During verification, the SHA-512 digest is validated against the received
body. The unsupported SHA3-256 digest is not used as evidence of body
integrity. If the signature covers only an unsupported digest, verification
fails because no covered, permitted digest algorithm is present.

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
before content decoding on the receiver. This includes empty response content,
such as a response to HEAD; representation metadata such as Content-Length
does not supply content bytes. Do not reserialise JSON or another
body format and assume it produces the same bytes. HTTP transfer framing is
not application content.
