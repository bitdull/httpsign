# HTTP client integrations

Use httpsign with the HTTP client you already use. No client-specific adapter
or middleware is required.

Follow the [Quickstart](../quickstart.md) to configure a signer, then choose your
client below. Each example accepts that configured signer and the destination
URL and sends a small JSON request using the default signing policy.

```{toctree}
:maxdepth: 1

requests
httpx
aiohttp
urllib3
urllib-request
```

## The integration pattern

1. Prepare the final method, URL, headers and body bytes.
2. Describe that request with `HTTPRequest`.
3. Call `sign()` with your signer.
4. Apply the **complete** returned headers and send the same request.

Prepare authentication headers and content encoding before signing. Do not let
the client re-encode the body or alter signed components afterwards.

The examples use buffered bytes, single-valued ASCII headers and an absolute
HTTP(S) URL without a fragment or credentials. They assume no middleware or
transport changes covered components. Clients may add transport headers that
the default policy does not cover; for custom policies, ensure any additional
covered headers have their final values before signing.

Disable automatic redirects and retries. When deliberately sending a new
request, prepare and sign it again with a fresh nonce. A fresh signature is not
a substitute for application-level idempotency.

For asynchronous clients, a synchronous signing backend may block the event
loop. The asynchronous examples move signing into a worker thread; ensure your
chosen signer is safe to use in that context.

See [Signing HTTP requests](../signing.md) for the signing API.

To verify a signed response, retain the original request if the response
signature covers request components. Construct an `HTTPResponse` from the
actual status, individual response header fields and body bytes, before
content decoding. Many clients automatically decompress responses by
default; use their raw content access when verifying a covered
Content-Digest. See the [Requests response verification example](requests.md#verify-a-signed-response)
for a concrete implementation, and [Verifying HTTP responses](../verification.md#verifying-http-responses)
for the verification API and request correlation requirements.
