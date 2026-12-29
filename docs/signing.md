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

1. Validate the request URI or response status and check that the message is
   not already signed.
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
verification. Automatic
redirects, retries or changes by intermediaries may require preparing and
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

### Covering the originating request

A response signature can also bind selected components of the request that
triggered it, as defined in RFC 9421 Section 2.4. Supply the original request
and an explicit policy:

```python
from dataclasses import replace

from httpsign import Component, SigningPolicy

response = replace(response, request=request)
default = SigningPolicy.default_response_v1()
policy = replace(
    default,
    required_components=(
        *default.required_components,
        Component("@method", (("req", True),)),
        Component("@scheme", (("req", True),)),
        Component("@authority", (("req", True),)),
        Component("@path", (("req", True),)),
        Component("@query", (("req", True),)),
    ),
)

headers = sign(response, signer, policy=policy)
```

This binds the status and content of the response to the request method and
target. It does not distinguish two requests with identical covered
components. For per-request binding, consider covering a unique
application request identifier from the original request.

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
Response verification with `httpsign.verify()` is not yet supported.
