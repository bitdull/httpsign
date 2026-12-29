import hashlib
from base64 import b64encode
from dataclasses import replace
from http import HTTPStatus
from io import BytesIO
from unittest.mock import Mock, patch

import pytest

from httpsign import Component, HeaderField, HTTPRequest, HTTPResponse, SigningPolicy, sign
from httpsign.algorithms import DigestAlgorithm

REQ = (("req", True),)


@pytest.fixture
def signer():
    signer = Mock(algorithm="ed25519", key_id="bob")
    signer.sign.return_value = b"test signature"
    return signer


def digest_field(body, algorithm="sha-512"):
    digest = hashlib.new(algorithm.replace("-", ""), body).digest()
    encoded = b64encode(digest).decode("ascii")
    return HeaderField("Content-Digest", f"{algorithm}=:{encoded}:")


def test_default_response_policy():
    assert SigningPolicy.default_response() == SigningPolicy.default_response_v1()
    assert SigningPolicy.default_response_v1() == SigningPolicy(
        required_components=(Component("@status"), Component("content-digest")),
        optional_components=(Component("content-type"), Component("content-encoding")),
        lifetime=20,
        require_nonce=True,
        include_alg=True,
        content_digest_algorithms=(DigestAlgorithm.SHA_512,),
    )


@patch("httpsign.signing.time.time", return_value=123)
def test_sign_response_default_policy(_time, signer):
    response = HTTPResponse(
        HTTPStatus.OK,
        (HeaderField("Content-Type", "application/json"), HeaderField("Content-Encoding", "gzip")),
        b"encoded content",
    )
    original_headers = response.headers
    digest = digest_field(response.body)
    headers = sign(response, signer, nonce="response-nonce")
    params = (
        '("@status" "content-digest" "content-type" "content-encoding");created=123;keyid="bob";alg="ed25519"'
        ';expires=143;nonce="response-nonce"'
    )
    base = (
        '"@status": 200\n'
        f'"content-digest": {digest.value}\n'
        '"content-type": application/json\n'
        '"content-encoding": gzip\n'
        f'"@signature-params": {params}'
    )
    signer.sign.assert_called_once_with(base.encode("ascii"))
    assert response.headers is original_headers
    assert headers[:-2] == (*original_headers, digest)
    assert headers[-2] == HeaderField("Signature-Input", f"sig1={params}")
    assert headers[-1].as_dictionary() == {"sig1": (b"test signature", {})}


def test_empty_response(signer):
    response = HTTPResponse(204, ())
    headers = sign(response, signer)
    assert headers[0] == digest_field(b"")
    assert signer.sign.call_args.args[0].startswith(b'"@status": 204\n')


@pytest.mark.parametrize("status", (0, 99, 600, -1, "200", 200.0, True))
def test_invalid_status_is_rejected(signer, status):
    with pytest.raises(ValueError, match="Invalid HTTP response status code"):
        sign(HTTPResponse(status, ()), signer)
    signer.sign.assert_not_called()


@pytest.mark.parametrize("field", ("Signature", "signature-input"))
def test_existing_response_signature_rejected(signer, field):
    with pytest.raises(ValueError, match="already contains a signature"):
        sign(HTTPResponse(200, (HeaderField(field, ""),)), signer)
    signer.sign.assert_not_called()


def test_response_existing_digests_validated_and_merged(signer):
    body = b"response"
    digest_256 = digest_field(body, "sha-256")
    response = HTTPResponse(200, (digest_256,), body)
    headers = sign(response, signer)
    assert headers[0].as_dictionary() == {
        "sha-256": (hashlib.sha256(body).digest(), {}),
        "sha-512": (hashlib.sha512(body).digest(), {}),
    }
    assert response.headers == (digest_256,)

    signer.sign.reset_mock()
    with pytest.raises(ValueError, match="Content digest mismatch"):
        sign(replace(response, body=b"changed"), signer)
    signer.sign.assert_not_called()


def test_related_request_components_use_separate_context(signer):
    request = HTTPRequest(
        "POST",
        "https://EXAMPLE.com:443/items?q=Alice",
        (
            HeaderField("Content-Type", "text/plain"),
            HeaderField("X-Dict", "a=1"),
            HeaderField("X-Dict", "b=2"),
            HeaderField("X-Test", " a "),
            HeaderField("X-Test", " b "),
            HeaderField("Signature", "client=:YWJj:"),
        ),
    )
    response = HTTPResponse(
        201,
        (HeaderField("Content-Type", "application/json"), HeaderField("X-Dict", "b=3")),
        b"response",
        request,
    )
    policy = replace(
        SigningPolicy.default_response(),
        required_components=(
            Component("@status"),
            Component("@method", REQ),
            Component("@scheme", REQ),
            Component("@authority", REQ),
            Component("@path", REQ),
            Component("@query", REQ),
            Component("@target-uri", REQ),
            Component("@request-target", REQ),
            Component("@query-param", (("name", "q"), *REQ)),
            Component("content-type"),
            Component("content-type", REQ),
            Component("x-dict", (("key", "b"),)),
            Component("x-dict", (*REQ, ("key", "b"))),
            Component("x-test", (*REQ, ("bs", True))),
        ),
        optional_components=(Component("x-missing", REQ),),
    )
    original_request_headers = request.headers
    headers = sign(response, signer, policy=policy)
    base = signer.sign.call_args.args[0].decode("ascii")
    assert base.splitlines()[:-1] == [
        '"@status": 201',
        '"@method";req: POST',
        '"@scheme";req: https',
        '"@authority";req: example.com',
        '"@path";req: /items',
        '"@query";req: ?q=Alice',
        '"@target-uri";req: https://EXAMPLE.com:443/items?q=Alice',
        '"@request-target";req: /items?q=Alice',
        '"@query-param";name="q";req: Alice',
        '"content-type": application/json',
        '"content-type";req: text/plain',
        '"x-dict";key="b": 3',
        '"x-dict";req;key="b": 2',
        '"x-test";req;bs: :YQ==:, :Yg==:',
    ]
    assert request.headers is original_request_headers
    assert response.request is request
    assert not any(h.value == "client=:YWJj:" for h in headers)


def test_cover_both_content_digests_and_preserve_stream_positions(signer):
    request_body = BytesIO(b"request")
    request_body.seek(2)
    request_digest = digest_field(request_body.getvalue(), "sha-256")
    request = HTTPRequest("POST", "https://example.com/", (request_digest,), request_body)
    response_body = BytesIO(b"response")
    response_body.seek(3)
    response = HTTPResponse(200, (), response_body, request)
    policy = replace(
        SigningPolicy.default_response(),
        required_components=(
            Component("@status"),
            Component("content-digest"),
            Component("content-digest", (*REQ, ("key", "sha-256"))),
        ),
    )
    headers = sign(response, signer, policy=policy)
    base = signer.sign.call_args.args[0].decode("ascii")
    assert f'"content-digest": {digest_field(response_body.getvalue()).value}\n' in base
    assert f'"content-digest";req;key="sha-256": {request_digest.value.split("=", 1)[1]}\n' in base
    assert headers[0] == digest_field(response_body.getvalue())
    assert request.headers == (request_digest,)
    assert response.headers == ()
    assert request_body.tell() == 2
    assert response_body.tell() == 3

    signer.sign.reset_mock()
    request_body.seek(0)
    request_body.write(b"changed")
    sign(response, signer, policy=policy)
    base = signer.sign.call_args.args[0].decode("ascii")
    assert f'"content-digest";req;key="sha-256": {request_digest.value.split("=", 1)[1]}\n' in base
    assert request_body.tell() == 7
    assert response_body.tell() == 3


def test_cover_request_digest_without_request_body(signer):
    request_digest = digest_field(b"request")
    request = HTTPRequest("POST", "https://example.com/", (request_digest,))
    response = HTTPResponse(200, (), b"response", request)
    policy = replace(
        SigningPolicy.default_response(),
        required_components=(Component("@status"), Component("content-digest", REQ)),
    )
    sign(response, signer, policy=policy)
    base = signer.sign.call_args.args[0].decode("ascii")
    assert f'"content-digest";req: {request_digest.value}\n' in base


def test_request_digest_is_not_generated_retroactively(signer):
    request = HTTPRequest("POST", "https://example.com/", (), b"request")
    response = HTTPResponse(200, (), b"response", request)
    policy = replace(
        SigningPolicy.default_response(),
        required_components=(Component("@status"), Component("content-digest", REQ)),
    )
    with pytest.raises(ValueError, match="Missing required component"):
        sign(response, signer, policy=policy)
    assert request.headers == ()
    assert response.headers == ()
    signer.sign.assert_not_called()


@pytest.mark.parametrize("optional", (True, False))
@pytest.mark.parametrize(
    "component,match",
    (
        (Component("@method", REQ), "Originating request required"),
        (Component("x-test", REQ), "Originating request required"),
        (Component("@method"), "requires req"),
        (Component("x-test", (("tr", True),)), "Trailer components"),
    ),
)
def test_invalid_response_component_context(signer, optional, component, match):
    policy = SigningPolicy(
        required_components=(Component("@status"),) if optional else (component,),
        optional_components=(component,) if optional else (),
    )
    with pytest.raises(ValueError, match=match):
        sign(HTTPResponse(200, (HeaderField("X-Test", "value"),)), signer, policy=policy)
    signer.sign.assert_not_called()


@pytest.mark.parametrize(
    "url,match", (("/relative", "Invalid target URI"), ("https://example.com/?x=1&x=2", "Repeated query parameter"))
)
def test_invalid_related_request_component(signer, url, match):
    request = HTTPRequest("GET", url, ())
    response = HTTPResponse(200, (), request=request)
    policy = SigningPolicy(required_components=(Component("@query-param", (*REQ, ("name", "x"))),))
    with pytest.raises(ValueError, match=match):
        sign(response, signer, policy=policy)
    signer.sign.assert_not_called()


def test_request_components_never_fall_back_to_response_fields(signer):
    request = HTTPRequest("GET", "https://example.com/", ())
    response = HTTPResponse(200, (HeaderField("X-Test", "response-only"),), request=request)
    policy = SigningPolicy(required_components=(Component("x-test", REQ),))
    with pytest.raises(ValueError, match="Missing required component"):
        sign(response, signer, policy=policy)
    signer.sign.assert_not_called()


def test_request_without_req_components_is_not_used(signer):
    response = HTTPResponse(200, (), request=HTTPRequest("GET", "/ignored", ()))
    sign(response, signer)
    signer.sign.assert_called_once()
