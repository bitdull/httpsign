# Signing HTTP requests

Use `sign(message, signer, *, policy=None, label="sig1", nonce=None)` with a
prepared `HTTPRequest` and a configured [signing backend](backends/custom.md).

```python
from httpsign import SigningPolicy, sign

headers = sign(
    request,
    signer,
    policy=SigningPolicy.default_request_v1(),
    label="sig1",
)
```

Here `request` is the prepared `HTTPRequest` and `signer` is the configured
backend, as demonstrated in the [Quickstart](quickstart.md).

The function returns the complete ordered set of header fields, including the
original fields (with any Content-Digest updates) and the two signature fields.
It does not modify the request and does not return a new message object.

## What signing does

1. Validate the request URI and check that the message is not already signed.
2. Validate existing supported content digests and generate missing configured
   digests.
3. Select required and available optional components in policy order.
4. Construct the signature parameters, including creation time, key ID and
   configured expiry, nonce, algorithm and tag.
5. Construct the RFC 9421 signature base and delegate cryptographic signing.
6. Return the headers with `Signature-Input` and `Signature`.

A missing required component, invalid digest, unsupported component or malformed
input causes signing to fail rather than silently weaken the signature.

## Signature labels and nonces

The label identifies a member of the signature field dictionaries. It is not
a key identifier. The default is `sig1`; custom labels must be valid Structured
Field dictionary keys. Choose the corresponding label when verifying.

A nonce is generated with Python's cryptographically secure `secrets` module
if required by the signing policy and none is supplied. Passing a non-empty
nonce explicitly includes it even when the policy does not require one.
Generate unique nonces for every signature. Do not confuse a replay nonce with
an application idempotency key.

`created` and `keyid` are always included. `expires` is included if a lifetime
is set; `alg` and `tag` are controlled by the policy.

## Send precisely what was signed

Sign after preparing the request; use the returned headers, identical method
and target URI, and the exact body bytes (including any applied content
encoding). Changes to covered components invalidate verification. Automatic
redirects, retries or changes by intermediaries may require preparing and
signing a fresh request.

Messages already containing either signature field are rejected. Remove stale
signature fields when deliberately preparing a **new** signing operation.
Appending additional signatures and HTTP trailer signing are not supported.

For examples of preparing and sending a signed request, see
[HTTP client integrations](clients/index.md).
