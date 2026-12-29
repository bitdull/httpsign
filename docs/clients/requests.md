# Requests

[Requests](https://requests.readthedocs.io/en/latest/) provides a
`PreparedRequest` containing the request after session settings and body
encoding have been applied. Sign that object rather than the original request.

```shell
pip install httpsign requests
```

Configure a signer using the [Quickstart](../quickstart.md) or a
[cryptographic backend](../backends/custom.md).

## Sign and send

```python
import requests
from requests.structures import CaseInsensitiveDict

from httpsign import HeaderField, HTTPRequest, Signer, sign


def send_order(signer: Signer, url: str) -> requests.Response:
    with requests.Session() as session:
        prepared = session.prepare_request(
            requests.Request(
                "POST",
                url,
                data=b'{"product":"book"}',
                headers={"Content-Type": "application/json"},
            )
        )

        message = HTTPRequest(
            method=prepared.method,
            url=prepared.url,
            headers=tuple(HeaderField(*item) for item in prepared.headers.items()),
            body=prepared.body,
        )
        prepared.headers = CaseInsensitiveDict(sign(message, signer))

        return session.send(prepared, allow_redirects=False, timeout=10)
```

Call `send_order(signer, "https://api.example.com/orders?limit=10")` with
your configured signer.

(verify-a-signed-response)=
## Verify a signed response

For a service that signs its responses, retain the **final signed request**,
including its generated Content-Digest. Configure a trusted server verifier,
a shared replay cache, and the agreed response verification policy independently
of response metadata. The following example supplies a unique request identifier
so the server can use the [request-binding policy](../verification.md#verifying-http-responses).

Use `stream=True` to prevent Requests from automatically consuming and decoding
the response body. Read from `response.raw` with `decode_content=False`, and
preserve repeated fields from the underlying urllib3 headers rather than the
combined `response.headers` mapping.

```{testcode} requests_response
from dataclasses import replace
from uuid import uuid4

import requests
from requests.structures import CaseInsensitiveDict

from httpsign import (
    HeaderField,
    HTTPRequest,
    HTTPResponse,
    ReplayCache,
    Signer,
    VerificationPolicy,
    VerificationResult,
    Verifier,
    sign,
    verify,
)


def send_order_and_verify(
    signer: Signer,
    verifier: Verifier,
    replay_cache: ReplayCache,
    url: str,
    *,
    response_policy: VerificationPolicy,
) -> tuple[HTTPResponse, VerificationResult]:
    with requests.Session() as session:
        prepared = session.prepare_request(
            requests.Request(
                "POST",
                url,
                data=b'{"product":"book"}',
                headers={
                    "Content-Type": "application/json",
                    "X-Request-Id": str(uuid4()),
                },
            )
        )
        message = HTTPRequest(
            method=prepared.method,
            url=prepared.url,
            headers=tuple(HeaderField(*item) for item in prepared.headers.items()),
            body=prepared.body,
        )
        signed_headers = sign(message, signer)
        prepared.headers = CaseInsensitiveDict(signed_headers)
        original_request = replace(
            message,
            headers=tuple(HeaderField(*item) for item in prepared.headers.items()),
        )

        with session.send(
            prepared, stream=True, allow_redirects=False, timeout=10
        ) as received:
            if received.is_redirect:
                raise ValueError("Unexpected redirect response")

            response = HTTPResponse(
                status_code=received.status_code,
                headers=tuple(
                    HeaderField(name, value)
                    for name, value in received.raw.headers.iteritems()
                ),
                body=received.raw.read(decode_content=False),
                request=original_request,
            )
            result = verify(
                response, verifier, policy=response_policy, replay_cache=replay_cache,
            )
            return response, result
```

Pass the configured client signer, trusted server verifier and a replay cache
reused across calls, together with the agreed response policy. For the server
and client in the [complete response example](../verification.md#verifying-http-responses),
pass its `verification` policy as `response_policy`. Choose
`VerificationPolicy.default_response_v1()` only when request correlation is not
needed.

The function returns only after verification succeeds. The body remains in its
original content encoding, so if it is gzip-compressed, decompress it only
after verification, before parsing the application data. As with requests,
use only authenticated fields where authenticity matters. Set appropriate
response-size limits before buffering content in production.

```{testcode} requests_response
:hide:

import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpsign import Component, InMemoryReplayCache, SigningPolicy
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

client_key = Ed25519PrivateKey.generate()
server_key = Ed25519PrivateKey.generate()
client_signer = CryptoSigner(client_key, algorithm="ed25519", key_id="alice")
client_verifier = CryptoVerifier(client_key.public_key(), algorithm="ed25519", key_id="alice")
server_signer = CryptoSigner(server_key, algorithm="ed25519", key_id="bob")
server_verifier = CryptoVerifier(server_key.public_key(), algorithm="ed25519", key_id="bob")
request_cache = InMemoryReplayCache()
response_cache = InMemoryReplayCache()
req = (("req", True),)
additional_components = (
    Component("@method", req),
    Component("@target-uri", req),
    Component("content-digest", req),
    Component("x-request-id", req),
    Component("x-example", (("bs", True),)),
)
signing = SigningPolicy.default_response_v1()
signing = replace(signing, required_components=(*signing.required_components, *additional_components))
verification = VerificationPolicy.default_response_v1()
verification = replace(
    verification, required_components=(*verification.required_components, *additional_components)
)
encoded_body = gzip.compress(b'{"message":"Hello, Alice!"}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        request = HTTPRequest(
            self.command,
            f"http://127.0.0.1:{self.server.server_port}{self.path}",
            tuple(HeaderField(*item) for item in self.headers.raw_items()),
            self.rfile.read(int(self.headers["Content-Length"])),
        )
        verify(request, client_verifier, replay_cache=request_cache)
        response = HTTPResponse(
            200,
            (
                HeaderField("Content-Type", "application/json"),
                HeaderField("Content-Encoding", "gzip"),
                HeaderField("X-Example", "one"),
                HeaderField("X-Example", "two"),
            ),
            encoded_body,
            request=request,
        )
        headers = sign(response, server_signer, policy=signing)
        self.send_response(response.status_code)
        for header in headers:
            self.send_header(header.name, header.value)
        self.send_header("Content-Length", str(len(encoded_body)))
        self.end_headers()
        self.wfile.write(encoded_body)


with HTTPServer(("127.0.0.1", 0), Handler) as server:
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        response, result = send_order_and_verify(
            client_signer,
            server_verifier,
            response_cache,
            f"http://127.0.0.1:{server.server_port}/orders?limit=10",
            response_policy=verification,
        )
    finally:
        server.shutdown()
        thread.join()

assert response.body == encoded_body
assert gzip.decompress(response.body) == b'{"message":"Hello, Alice!"}'
assert [h.value for h in response.headers if h.matches("X-Example")] == ["one", "two"]
assert result.components[Component("x-request-id", req)] == next(
    h.value for h in response.request.headers if h.matches("X-Request-Id")
)
```

## Things to watch for

- `Session.prepare_request()` applies session headers, cookies and authentication
  before signing. Do not apply authentication again afterwards.
- For form data, supply bytes before preparing the request, for example
  `urlencode(fields).encode("ascii")` (from `urllib.parse`), with
  `Content-Type: application/x-www-form-urlencoded`. Requests may otherwise
  produce a string body. HTTPSign does not choose an encoding for text; sign
  the exact bytes that will be sent.
- Requests uses a case-insensitive header mapping; it cannot preserve repeated
  field lines in the outgoing request. Use a client that can represent them if
  your policy requires them.
- Do not configure automatic retries or hooks that resend or modify signed
  requests.

See the [Requests prepared request guide](https://requests.readthedocs.io/en/latest/user/advanced/#prepared-requests).
