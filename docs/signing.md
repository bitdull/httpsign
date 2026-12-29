# Signing HTTP messages

Use `sign(message, signer, *, policy=None, label="sig1", nonce=None)` with a
prepared `HTTPRequest` or `HTTPResponse` and a configured [signing backend](backends/custom.md).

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
It does not modify the message and does not return a new message object.

## What signing does

1. Validate the provider's key ID and algorithm, the request URI or response
   status and check that the message is not already signed.
2. Validate existing supported content digests and generate missing configured
   digests for the outgoing message.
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

Sign after preparing the message; use the returned headers, identical request
method and target URI or response status, and the exact body bytes (including
any applied content encoding). Changes to covered components invalidate
verification. Automatic redirects, retries or changes by intermediaries may require preparing and
signing a fresh request.

Messages already containing either signature field are rejected. Remove stale
signature fields when deliberately preparing a **new** signing operation.
Appending additional signatures and HTTP trailer signing are not supported.

For examples of preparing and sending a signed request, see
[HTTP client integrations](clients/index.md).


## Signing HTTP responses

The same signing function uses the response default policy when given an
`HTTPResponse`:

```python
from httpsign import HeaderField, HTTPResponse, sign

response = HTTPResponse(
    status_code=200,
    headers=(HeaderField("Content-Type", "application/json"),),
    body=b'{"message": "Hello, Alice!"}',
)

headers = sign(response, signer)
```

Use the returned headers when sending the response. The default covers
`@status`, `content-digest`, and the content type and encoding if present.

(covering-the-originating-request)=
### Covering the originating request

A response signature can also bind selected components of the request that
triggered it, as defined in RFC 9421 Section 2.4. Supply the original request
and an explicit policy. In this example, `original_request` is the actual
received request, which already includes a Content-Digest and a unique
X-Request-Id supplied by the client. `server_signer` is Bob's configured
signer.

```{literalinclude} examples/response_binding.py
:language: python
:start-after: Response signing
:end-before: Response verification
```

This binds the status and content of the response to the request method,
target URI, declared digest and request identifier. The unique identifier
allows the client to distinguish otherwise identical requests. Use the same
required request components in the verification policy.

If covering `content-digest;req`, the request must already contain that
field. Signing covers the declared digest without checking the request body,
which need not be available. Signing never calculates missing digests for the
original request or changes its headers. The default policy does not bind the
originating request; applications choose the necessary request coverage.
For a signed request, RFC 9421 recommends covering its relevant signed
components directly, rather than signing the request's Signature or
Signature-Input fields.

Response signature creation does not verify or authenticate the originating
request; that remains the application's responsibility.
See [Verifying HTTP responses](verification.md#verifying-http-responses)
for the corresponding verification workflow and original request retention requirements.
