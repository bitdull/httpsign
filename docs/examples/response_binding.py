from dataclasses import replace
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from httpsign import (
    Component,
    HeaderField,
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    SigningPolicy,
    VerificationPolicy,
    sign,
    verify,
)
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

# For this demonstration, generate separate client and server keys.
# In an application, configure each party with the appropriate trusted keys.
client_key = Ed25519PrivateKey.generate()
server_key = Ed25519PrivateKey.generate()
client_signer = CryptoSigner(client_key, algorithm="ed25519", key_id="alice")
server_signer = CryptoSigner(server_key, algorithm="ed25519", key_id="bob")
server_verifier = CryptoVerifier(server_key.public_key(), algorithm="ed25519", key_id="bob")
replay_cache = InMemoryReplayCache()

# Alice prepares her request with a unique request identifier and signs it.
request_id = str(uuid4())
request = HTTPRequest(
    method="POST",
    url="https://api.example.com/orders",
    headers=(
        HeaderField("Content-Type", "application/json"),
        HeaderField("X-Request-Id", request_id),
    ),
    body=b'{"product":"book"}',
)
original_request = replace(request, headers=sign(request, client_signer))

# Response signing
# Bob binds his response to the actual received request.
response = HTTPResponse(
    status_code=200,
    headers=(HeaderField("Content-Type", "application/json"),),
    body=b'{"message":"Hello, Alice!"}',
    request=original_request,
)

req = (("req", True),)
signing = SigningPolicy.default_response_v1()
signing = replace(
    signing,
    required_components=(
        *signing.required_components,
        Component("@method", req),
        Component("@target-uri", req),
        Component("content-digest", req),
        Component("x-request-id", req),
    ),
)
signed_headers = sign(response, server_signer, policy=signing)

# Response verification
# Alice reconstructs the response with the request she retained locally.
received = HTTPResponse(
    status_code=response.status_code,
    headers=signed_headers,
    body=response.body,
    request=original_request,
)
req = (("req", True),)
verification = VerificationPolicy.default_response_v1()
verification = replace(
    verification,
    required_components=(
        *verification.required_components,
        Component("@method", req),
        Component("@target-uri", req),
        Component("content-digest", req),
        Component("x-request-id", req),
    ),
)
result = verify(received, server_verifier, policy=verification, replay_cache=replay_cache)
verified_request_id = result.components[Component("x-request-id", req)]
assert verified_request_id == request_id
print("Response verified")
