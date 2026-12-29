# Quickstart

Suppose your application sends a JSON order to an API using Requests.
To sign the request, prepare it first, pass it to httpsign and then send it
with Requests as usual.

The following example shows signing and verification without running an HTTP
server. You can use httpsign with any HTTP client or web framework.

```{admonition} See it working
The [Docker-based HTTP Message Signatures example](https://github.com/nsmithuk/http-message-signatures-example)
runs a Flask server and a Python client in separate containers, demonstrating
ML-DSA-65 signing, verification, replay protection and tampering detection.
```

## Install httpsign

Install httpsign with its optional local cryptography backend:

```shell
pip install 'httpsign[crypto]'
```

If necessary, see [Installation](installation.md) for pre-release versions
and other cryptographic backends.

This example uses Requests as the HTTP client. Install it separately if you
want to follow along and do not already have it:

```shell
pip install requests
```

**Requests is not required by httpsign.** It is only needed for this example.

## Sign and verify a request

The script below demonstrates the entire flow, from generating an Ed25519
key to signing a prepared Requests request and verifying the signed message.

```{testcode} quickstart
from dataclasses import replace

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from requests.structures import CaseInsensitiveDict

from httpsign import HeaderField, HTTPRequest, InMemoryReplayCache, sign, verify
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

# 1. Generate a key pair and configure the sender's signer.
private_key = Ed25519PrivateKey.generate()
public_key = private_key.public_key()
signer = CryptoSigner(private_key, algorithm="ed25519", key_id="client-1")

# 2. Prepare the request using the HTTP client.
with requests.Session() as session:
    prepared = session.prepare_request(
        requests.Request(
            "POST", "https://api.example.com/orders", json={"product": "book"}
        )
    )

    message = HTTPRequest(
        method=prepared.method,
        url=prepared.url,
        headers=tuple(HeaderField(*item) for item in prepared.headers.items()),
        body=prepared.body,
    )

    # Sign the prepared message and apply the complete returned headers.
    signed_headers = sign(message, signer)
    prepared.headers = CaseInsensitiveDict(signed_headers)

    # Optionally send the signed request to a real API.
    # response = session.send(prepared, allow_redirects=False, timeout=10)

# 3. Configure the receiver with the trusted public key and a replay cache.
verifier = CryptoVerifier(public_key, algorithm="ed25519", key_id="client-1")
replay_cache = InMemoryReplayCache()

# Simulate the received message and verify its signature.
received = replace(message, headers=signed_headers)
result = verify(received, verifier, replay_cache=replay_cache)
print("Signature verified")
```

```{testoutput} quickstart
Signature verified
```

Run the script as shown without an HTTP server. To actually send a request,
replace the URL before preparing the request with the address of an API
configured to verify your signatures, and uncomment the send call.

In a real application:

- The sender uses an existing private key and signs after the HTTP client
  has prepared the request. Send the complete returned headers and do not
  change signed components afterwards.
- The receiver independently configures the trusted public key, constructs
  the `HTTPRequest` from the actual received request, and reuses its replay
  cache across requests. Use a shared cache for multiple processes or instances.
- `verify()` returns a `VerificationResult` on success and raises `VerificationError` on
  verification failure. Only process the request after successful
  verification and application authorisation.

```{testcode} quickstart
:hide:

from httpsign import ReplayDetectedError

assert all(name in prepared.headers for name in (
    "Content-Digest", "Signature-Input", "Signature"
))
try:
    verify(received, verifier, replay_cache=replay_cache)
except ReplayDetectedError:
    print("Replay rejected")
else:
    raise AssertionError("Replay was accepted")
```

```{testoutput} quickstart
:hide:

Replay rejected
```

## Signed responses

The default response policies authenticate the response status, content and
applicable content metadata, but do not establish that the response belongs
to a particular request. Where that association matters, require related
request components (`req`) and supply the original request as sent in
`HTTPResponse.request`. See [Verifying HTTP responses](verification.md#verifying-http-responses)
for an example.

## Next steps

- [HTTP client integrations](clients/index.md) show how to sign requests
  using your existing client.
- [Web framework integrations](frameworks/index.md) show how to verify actual
  received requests in a server.
- [Policies](policies.md), [replay protection](replay-protection.md) and
  [cryptographic backends](backends/custom.md) explain how to configure httpsign
  for your application.
