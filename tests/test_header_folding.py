import hashlib
import hmac
from dataclasses import replace
from unittest.mock import Mock

import pytest
from http_sf import ser as http_sf_ser

from httpsign import (
    Component,
    ContentDigestError,
    DigestAlgorithm,
    HeaderField,
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    SignatureFormatError,
    SigningPolicy,
    VerificationPolicy,
    get_unverified_parameters,
    sign,
    verify,
)

BODY = b"hello world"
DIGESTS = http_sf_ser({"sha-256": hashlib.sha256(BODY).digest(), "sha-512": hashlib.sha512(BODY).digest()})


@pytest.fixture
def providers():
    key = b"test key material"
    signer = Mock(key_id="key-a", algorithm="hmac-sha256")
    signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
    verifier = Mock(key_id="key-a", algorithm="hmac-sha256")
    verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
        hmac.digest(key, base, "sha256"), signature
    )
    return signer, verifier


@pytest.mark.parametrize("response", (False, True))
def test_sign_and_verify_equivalently_folded_digest_fields(response, providers):
    signer, verifier = providers
    folded = DIGESTS.replace(", ", ",\r\n\t", 1)
    headers = (HeaderField("Content-Digest", folded),)
    message = (
        HTTPResponse(200, headers, BODY) if response else HTTPRequest("POST", "https://example.com/", headers, BODY)
    )
    signed_headers = sign(message, signer)
    assert all("\r" not in header.value and "\n" not in header.value for header in signed_headers)
    assert next(h.value for h in signed_headers if h.matches("Content-Digest")) == DIGESTS

    received_headers = tuple(HeaderField(h.name, folded) if h.matches("Content-Digest") else h for h in signed_headers)
    verify(replace(message, headers=received_headers), verifier, replay_cache=InMemoryReplayCache())
    verifier.verify.assert_called_once()


def test_folded_related_request_digest(providers):
    signer, verifier = providers
    request = HTTPRequest("POST", "https://example.com/", (HeaderField("Content-Digest", DIGESTS),), BODY)
    message = HTTPResponse(200, (), request=request)
    component = Component("content-digest", (("req", True),))
    signing = SigningPolicy.default_response()
    verification = VerificationPolicy.default_response()
    signing = replace(signing, required_components=(*signing.required_components, component))
    verification = replace(verification, required_components=(*verification.required_components, component))
    signed = replace(message, headers=sign(message, signer, policy=signing))
    folded_request = replace(request, headers=(HeaderField("Content-Digest", DIGESTS.replace(", ", ",\r\n ")),))
    verify(replace(signed, request=folded_request), verifier, policy=verification, replay_cache=InMemoryReplayCache())


@pytest.mark.parametrize("separator", ("\r\n", "\n ", "\r ", "\x00"))
def test_invalid_digest_line_breaks_rejected(separator, providers):
    signer, verifier = providers
    message = HTTPRequest("POST", "https://example.com/", (), BODY)
    policy = replace(
        SigningPolicy.default_request(), content_digest_algorithms=(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512)
    )
    signed_headers = sign(message, signer, policy=policy)
    invalid = DIGESTS.replace(", ", "," + separator, 1)
    received = replace(
        message,
        headers=tuple(HeaderField(h.name, invalid) if h.matches("Content-Digest") else h for h in signed_headers),
    )
    with pytest.raises(ContentDigestError, match="Invalid HTTP field value"):
        verify(received, verifier, replay_cache=InMemoryReplayCache())
    verifier.verify.assert_not_called()
    with pytest.raises(ValueError, match="Invalid HTTP field value"):
        sign(replace(message, headers=(HeaderField("Content-Digest", invalid),)), signer)


def test_folded_signature_fields(providers):
    signer, verifier = providers
    message = HTTPRequest("GET", "https://example.com/", ())
    signed = replace(message, headers=sign(message, signer))
    # Fold between Inner List items and between Dictionary members. The
    # selected signature and its canonicalised parameters are unchanged.
    combined_input = signed.headers[-2].value.replace('" "', '"\r\n "', 1) + ',\r\n other=("@method")'
    combined_signature = signed.headers[-1].value + ",\r\n other=:YWJj:"
    headers = (
        *signed.headers[:-2],
        HeaderField("Signature-Input", combined_input),
        HeaderField("Signature", combined_signature),
    )
    received = replace(signed, headers=headers)
    assert get_unverified_parameters(received) == get_unverified_parameters(signed)
    verify(received, verifier, replay_cache=InMemoryReplayCache())


@pytest.mark.parametrize("name", ("Signature", "Signature-Input"))
def test_invalid_signature_field_line_break_rejected(name, providers):
    signer, verifier = providers
    message = HTTPRequest("GET", "https://example.com/", ())
    signed = replace(message, headers=sign(message, signer))
    received = replace(
        signed,
        headers=tuple(
            HeaderField(h.name, h.value + "\r\nother=:YWJj:") if h.matches(name) else h for h in signed.headers
        ),
    )
    with pytest.raises(SignatureFormatError, match="Invalid HTTP field value"):
        verify(received, verifier, replay_cache=InMemoryReplayCache())
    verifier.verify.assert_not_called()


def test_signing_rejects_duplicate_folded_digest(providers):
    signer, _ = providers
    first_digest = DIGESTS.split(", ", 1)[0]
    message = HTTPRequest(
        "POST", "https://example.com/", (HeaderField("Content-Digest", f"{first_digest},\r\n {first_digest}"),), BODY
    )
    with pytest.raises(ValueError, match="Duplicate"):
        sign(message, signer)
    signer.sign.assert_not_called()
