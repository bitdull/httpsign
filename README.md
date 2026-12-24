# httpsign

HTTP Message Signatures (RFC 9421) for Python.

**Development release:** This library is under active development. Its API may change, and it is not yet suitable for production use.

## Current scope and limitations

The library currently supports signing and verifying HTTP requests. Response signing and verification are not yet implemented. Verification requires a caller-supplied `Verifier` configured with trusted key material; the optional built-in backends support local cryptographic keys and AWS KMS.

- **Existing signatures:** when signing, requests containing a `Signature` or `Signature-Input` header field are rejected. Adding further signatures to an already signed message is not supported.
- **Trailers:** signing or verifying components from HTTP trailer fields is not supported. Signatures are generated as header fields before the message is sent.
- **Request bodies:** bodies must be bytes, seekable binary streams or `None` for empty content. A stream is hashed from its beginning and its original position is restored. The caller must ensure that the complete hashed content is what is subsequently sent. Non-seekable streams are not supported.
- **Query parameters:** `@query-param` requires valid UTF-8 form-encoded query parameters and rejects repeated occurrences of a selected name. The raw `@query` component does not decode the query.
- **Request targets:** the `@request-target` component supports only the HTTP/1.1 origin form (path and query). Absolute-form proxy requests, CONNECT authority-form targets and asterisk-form targets are not supported by this component.
- **Actual outgoing request:** the supplied URI must be the absolute HTTP(S) target URI without a fragment or user credentials. The caller must supply the actual method, URI, header fields and body that will be sent, including any content encoding applied to the body. Sign the request after preparation and use the complete set of header fields returned by `sign()`; the original request is not modified. Subsequent changes to covered components or the content may invalidate the signature.

## Public API

The supported API is the names exported from `httpsign`, plus `httpsign.backends.crypto` and `httpsign.backends.aws` for the optional backends. Other modules are implementation details and may change without notice.

```python
from httpsign import HTTPRequest, sign, verify
```

The default string representations of `HTTPRequest` and `HTTPResponse` omit
URLs, headers, bodies and nested requests to reduce accidental disclosure in
logs. Explicit access to these fields and serialisation still expose the
original data.

## Default request signing policy

The default policy covers `@method`, `@scheme`, `@authority`, `@path`, `@query` and `content-digest`. The individual URI components use the canonicalisation rules defined in RFC 9421.

A custom policy can still cover `@target-uri`. For ordinary origin-form requests, an empty path is normalised to `/`; the original scheme, authority and query spelling are otherwise preserved. For OPTIONS and CONNECT requests the supplied target URI is preserved because an empty path may be intentional.

### Policy versioning

`SigningPolicy.default_request()` and `VerificationPolicy.default_request()` select the current default request policy version, initially v1. To pin an application to a particular set of policy settings, use `SigningPolicy.default_request_v1()` and `VerificationPolicy.default_request_v1()` explicitly. The unversioned methods will only move to a new policy version in a major library release. Versioned factories retain their explicit policy settings.

The v1 verification policy mirrors the signing policy's required components and requires its optional components to be covered if present. It requires creation and expiration timestamps, a nonce and a key identifier, with a maximum age of 20 seconds and 4 seconds of clock skew. It accepts SHA-256 or SHA-512 content digests. Verification limits each selected signature to 64 covered components by default; applications with a legitimate need for larger signatures can set `VerificationPolicy.max_components` explicitly. This bounds component-resolution work in addition to any HTTP server request-size limits.

## Cryptographic backend

Install with `pip install 'httpsign[crypto]'` to use the optional `cryptography` backend. `CryptoSigner` takes a private key (or HMAC secret), while `CryptoVerifier` takes the corresponding public key (or the same HMAC secret). Both support the algorithms in `SignatureAlgorithm`, including RSA, ECDSA, Ed25519, HMAC-SHA256 and ML-DSA.

```python
from cryptography.hazmat.primitives.asymmetric import ed25519

from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

private_key = ed25519.Ed25519PrivateKey.generate()
signer = CryptoSigner(private_key, algorithm="ed25519", key_id="example")
verifier = CryptoVerifier(private_key.public_key(), algorithm="ed25519", key_id="example")
```

The application is responsible for selecting a trusted key and its algorithm independently of the received signature parameters. The backend returns `False` for invalid signatures, and raises exceptions for incompatible keys or other operational errors.

## AWS KMS backend

Install with `pip install 'httpsign[aws]'` to sign and verify directly using
AWS KMS. The AWS backend does not require `cryptography`; its ECDSA
encoding uses the pure-Python `pyasn1` package. `KmsKey` implements both the
`Signer` and `Verifier` protocols and supports all algorithms in
`SignatureAlgorithm`, subject to AWS KMS key and regional availability.

```python
import boto3

from httpsign.backends.aws import KmsKey

# A supplied client can use any boto3 session, region or configuration.
client = boto3.client("kms", region_name="eu-west-2")
kms_key = KmsKey(
    kms_key_id="alias/http-signing",
    algorithm="ecdsa-p256-sha256",
    key_id="my-signing-key",
    client=client,
)
```

Pass the same instance to `sign()` and/or `verify()`. The operations are
independent and the supplied client's IAM/key-policy permissions determine
which operations it is authorised to perform.

If no client is passed, the backend creates one with `boto3.client("kms")`,
using boto3's normal credential and region configuration.

The HTTP signature `key_id` is independent of the AWS `kms_key_id`, which
can be a key ID, key ARN or alias accepted by KMS. Both must come from trusted
application configuration. On construction, each `KmsKey` calls
`DescribeKey` to check the key's type and usage, then uses the resolved key
ARN for subsequent operations. Reuse the configured instance: aliases are
resolved at construction, so create a new instance when an alias is rotated.

The required IAM/key-policy permissions are `kms:DescribeKey` and:

- `kms:Sign` for signing and/or `kms:Verify` for verifying asymmetric signatures.
- `kms:GenerateMac` for signing and/or `kms:VerifyMac` for verifying HMAC-SHA256.
- `kms:GetPublicKey` for ML-DSA or when explicitly retrieving any asymmetric
  public key.

RSA and ECDSA hash the complete signature base locally and send the digest to
KMS; ECDSA signatures are converted between KMS DER encoding and the RFC's
fixed-width representation. ML-DSA always uses the FIPS 204 external message
representative, calculated locally using `mldsa-mu` with the public key retrieved
once per backend instance. HMAC-SHA256 and pure Ed25519 have an AWS KMS limit
of 4,096 bytes on the signature base (not the HTTP body). An empty or oversized
signature base raises `SignatureInputError` (a subclass of `ValueError`) from
the backend and from `sign()`; the public `verify()` function translates it
into `VerificationInputError`. The backend never substitutes a pre-hash variant
of these algorithms. Verification is always performed by KMS, not locally.

Invalid signatures return `False` from the backend; mismatched key specs,
permissions, network failures and other operational failures raise exceptions
rather than being treated as invalid signatures. Use `sign()` and `verify()`
as with any other backend.

### Retrieving the public key

`KmsKey` exposes `get_public_key()`, which returns
the KMS public key as DER-encoded SubjectPublicKeyInfo bytes. It retrieves
the key lazily and caches it per backend instance, also sharing that cache
with ML-DSA input preparation. For HMAC, the method raises `ValueError`
because a symmetric key has no public key.

Applications that want to verify locally can independently install the
`crypto` extra and load the exported key:

```python
from cryptography.hazmat.primitives.serialization import load_der_public_key

from httpsign.backends.crypto import CryptoVerifier

public_key = load_der_public_key(kms_key.get_public_key())
local_verifier = CryptoVerifier(
    public_key,
    algorithm=kms_key.algorithm,
    key_id=kms_key.key_id,
)
```

Retrieving a public key does not change the behaviour of the KMS backend.
Local verification, if desired, is a separate application decision.

## Request verification and replay protection

`verify()` takes the received request and a trusted `Verifier`. It returns `None` only after the signature, configured policy, covered content digests and applicable replay checks all pass. Rejected requests raise `VerificationError` (a subclass of `ValueError`, importable from `httpsign`). Caller configuration errors and operational backend failures retain their original exception types. The caller must provide the actual request URI, method, headers and complete received body (before any content decoding), and must decide which verification keys to trust for the request.

For more specific handling, `httpsign` provides these subclasses of `VerificationError`:

- `SignatureFormatError`: missing or malformed signature fields, invalid signature parameter types or components that cannot be resolved or canonicalised.
- `PolicyViolationError`: insufficient component coverage, missing required parameters, invalid signature validity window, or key ID, algorithm or tag mismatch.
- `InvalidSignatureError`: cryptographic signature verification failed.
- `VerificationInputError`: the configured verifier cannot accept the supplied signature input.
- `ContentDigestError`: malformed covered content digest, digest mismatch or no covered algorithm permitted by policy.
- `ReplayDetectedError`: the replay cache rejected an already claimed nonce.

Catch `VerificationError` to reject requests regardless of the reason. Avoid returning detailed verification errors directly to untrusted clients.

The default verification policy requires a replay cache. When a nonce and cache are supplied, the verifier claims the nonce for the trusted verifier's key ID only after the signature and content have been validated. The verifier requests an expiry at the earlier of `expires` and `created + max_age` when both are applicable, plus the configured clock tolerance. Replay protection requires at least one finite expiry bound. If nonce inclusion is optional, an absent nonce is not claimed, and a nonce supplied without a cache is not checked for replay.

`InMemoryReplayCache` is thread-safe within a single process and defaults to a capacity of 100,000 unexpired entries. Use a shared, atomic replay cache for multiple workers or instances. Cache failures and capacity exhaustion fail verification rather than allowing the request through.

The `expires_at` supplied to the replay cache is the minimum required expiry for that verification operation. When verifiers share a signing identity and replay-cache namespace but use different validity policies, retain nonces for the longest period any participating verifier could accept a signature. For example, where all policies have a maximum age of at most 120 seconds and clock skew of at most 4 seconds, configure `InMemoryReplayCache(min_retention=128)` (120 + 4 + 4 seconds, accounting for both future creation and expiry tolerance). The optional `min_retention` is a non-negative integer in seconds and defaults to 60 seconds (set zero to disable the minimum). It never shortens the verifier's requested expiry or refreshes a duplicate claim. A longer retention period requires more cache capacity. Shared cache implementations must enforce an equivalent retention guarantee. If policies have no common finite maximum age, a fixed minimum retention alone cannot guarantee replay protection across those policies.

Replay cache implementations must raise `ReplayCacheExpiredError` if a claim
deadline passes before the nonce is registered. `verify()` reports this as a
`PolicyViolationError` rather than an operational cache failure. Other cache
errors retain their original exception types.

Capacity is shared between all keys, so one client sending many validly signed requests can cause other clients' requests to be rejected. Applications that need per-client limits should apply rate limiting or provide their own `ReplayCache`; `claim()` receives the key ID for this purpose.

With `max_age=None`, the signer's `expires` value plus clock tolerance determines the expiry requested by the verifier. Keep `max_age` set unless signers are trusted to choose reasonable expiry times.

## Development

Run the pytest suite, including the optional cryptographic backend tests, with:

```sh
uv run --extra crypto --extra aws pytest
```

Lint, format and type check with:

```sh
uv run ruff check .
uv run ruff format .
uv run --extra crypto --extra aws mypy
```

The pytest, Ruff and mypy dependencies are development-only. CI runs the lint,
format and type checks, and runs the test suite against the built wheel with
no optional backends, with each extra independently, and with both extras
together for interoperability tests. AWS tests use botocore stubs and do not
require AWS credentials.
