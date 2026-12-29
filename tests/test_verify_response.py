import hashlib
import hmac
from dataclasses import replace
from http import HTTPStatus
from io import BytesIO
from unittest.mock import Mock, patch

import pytest
from http_sf import ser as http_sf_ser

from httpsign import (
    Component,
    ContentDigestError,
    HeaderField,
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    InvalidSignatureError,
    PolicyViolationError,
    ReplayDetectedError,
    SignatureFormatError,
    SigningPolicy,
    VerificationPolicy,
    VerificationResult,
    sign,
    verify,
)
from httpsign.algorithms import DigestAlgorithm
from httpsign.replay_cache import ReplayCache

REQ = (("req", True),)
STATUS = Component("@status")
DIGEST = Component("content-digest")
REQUEST_DIGEST = Component("content-digest", REQ)
REQUEST_METHOD = Component("@method", REQ)
REQUEST_ID = Component("x-request-id", REQ)


def digest_field(body, algorithm="sha-512"):
    digest = hashlib.new(algorithm, body).digest()
    return HeaderField("Content-Digest", http_sf_ser({algorithm: digest}))


def related_policies(*components, optional=()):
    signing = SigningPolicy.default_response()
    verification = VerificationPolicy.default_response()
    return (
        replace(
            signing,
            required_components=(*signing.required_components, *components),
            optional_components=(*signing.optional_components, *optional),
        ),
        replace(
            verification,
            required_components=(*verification.required_components, *components),
            required_if_present=(*verification.required_if_present, *optional),
        ),
    )


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    monkeypatch.setattr("httpsign.signing.time.time", lambda: 1000)
    monkeypatch.setattr("httpsign.verification.time", lambda: 1000)
    monkeypatch.setattr("httpsign.replay_cache.time", lambda: 1000)


@pytest.fixture
def backends():
    key = b"response test key"
    signer = Mock(algorithm="hmac-sha256", key_id="bob")
    signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
    verifier = Mock(algorithm="hmac-sha256", key_id="bob")
    verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
        hmac.digest(key, base, "sha256"), signature
    )
    return signer, verifier


@pytest.fixture
def cache():
    cache = Mock(spec=ReplayCache)
    cache.claim.return_value = True
    return cache


@pytest.fixture
def request_message():
    body = b"Hello, Bob!"
    return HTTPRequest(
        "POST",
        "https://example.com/messages?to=bob",
        (
            HeaderField("Content-Type", "text/plain"),
            HeaderField("X-Request-Id", "request-a"),
            digest_field(body, "sha-256"),
        ),
        body,
    )


@pytest.fixture
def response_message():
    return HTTPResponse(
        HTTPStatus.OK,
        (HeaderField("Content-Type", "application/json"),),
        b'{"message": "Hello, Alice!"}',
    )


def signed_response(response, signer, policy=None, *, label="sig1"):
    return replace(response, headers=sign(response, signer, policy=policy, label=label, nonce="response-nonce"))


def test_default_response_round_trip(backends, cache, response_message):
    signer, verifier = backends
    response = signed_response(response_message, signer)
    original_headers = response.headers

    with patch.object(VerificationPolicy, "default_response", wraps=VerificationPolicy.default_response) as default:
        result = verify(response, verifier, replay_cache=cache)
        default.assert_called_once_with()
    assert isinstance(result, VerificationResult)
    assert result.label == "sig1"
    assert result.parameters.key_id == "bob"
    assert result.parameters.nonce == "response-nonce"
    assert result.components[STATUS] == "200"
    assert result.components[Component("content-type")] == "application/json"
    assert result.components[DIGEST] == digest_field(response.body).value
    assert response.headers is original_headers
    verifier.verify.assert_called_once()
    assert verifier.verify.call_args.args[0] == signer.sign.call_args.args[0]
    cache.claim.assert_called_once_with("bob", "response-nonce", expires_at=1024)


@pytest.mark.parametrize("label", ("response", None))
def test_custom_response_label_and_policy(backends, response_message, label):
    signer, verifier = backends
    policy = SigningPolicy(required_components=(STATUS,), lifetime=20, require_nonce=False)
    response = signed_response(response_message, signer, policy, label="response")
    verification = VerificationPolicy(required_components=(STATUS,), require_nonce=False)
    with patch.object(VerificationPolicy, "default_response") as default:
        result = verify(response, verifier, policy=verification, replay_cache=None, label=label)
        default.assert_not_called()
    assert result.label == "response"
    assert result.components == {STATUS: "200"}


@pytest.mark.parametrize("status, method", ((204, "GET"), (304, "GET"), (200, "HEAD")))
@pytest.mark.parametrize("body", (None, b""))
def test_empty_content(backends, cache, status, method, body):
    signer, verifier = backends
    request = HTTPRequest(method, "https://example.com/", ())
    response = signed_response(HTTPResponse(status, (), body, request), signer)
    result = verify(response, verifier, replay_cache=cache)
    assert result.components[DIGEST] == digest_field(b"").value
    assert result.components[STATUS] == str(status)


@pytest.mark.parametrize("status", (0, 99, 600, "200", 200.0, True))
def test_invalid_status_rejected_even_when_not_covered(backends, cache, response_message, status):
    signer, verifier = backends
    component = Component("content-type")
    response = signed_response(response_message, signer, SigningPolicy(required_components=(component,), lifetime=20))
    policy = VerificationPolicy(required_components=(component,))
    with pytest.raises(SignatureFormatError, match="Invalid HTTP response status code"):
        verify(replace(response, status_code=status), verifier, policy=policy, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


def test_unsigned_response_rejected(backends, cache, response_message):
    _, verifier = backends
    with pytest.raises(SignatureFormatError, match="Missing Signature-Input"):
        verify(response_message, verifier, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


@pytest.mark.parametrize("header", ("Content-Type", "Content-Encoding"))
def test_default_policy_rejects_unsigned_content_metadata(backends, cache, header):
    signer, verifier = backends
    response = signed_response(HTTPResponse(200, (), b"content"), signer)
    response = replace(response, headers=(*response.headers, HeaderField(header, "value")))
    with pytest.raises(PolicyViolationError, match="Component present but not covered"):
        verify(response, verifier, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


def test_default_policy_requires_status_and_content_digest(backends, cache, response_message):
    signer, verifier = backends
    for component in (STATUS, DIGEST):
        policy = SigningPolicy(
            required_components=(component,),
            lifetime=20,
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )
        response = signed_response(response_message, signer, policy)
        with pytest.raises(PolicyViolationError, match="Required component not covered"):
            verify(response, verifier, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


@pytest.mark.parametrize("field", ("Content-Type", "Content-Encoding"))
def test_covered_response_header_tampering(backends, cache, response_message, field):
    signer, verifier = backends
    headers = (*response_message.headers, HeaderField("Content-Encoding", "gzip"))
    response = signed_response(replace(response_message, headers=headers), signer)
    tampered = tuple(HeaderField(h.name, "changed") if h.matches(field) else h for h in response.headers)
    with pytest.raises(InvalidSignatureError):
        verify(replace(response, headers=tampered), verifier, replay_cache=cache)
    cache.claim.assert_not_called()


def test_status_and_response_body_tampering(backends, cache, response_message):
    signer, verifier = backends
    response = signed_response(response_message, signer)
    with pytest.raises(InvalidSignatureError):
        verify(replace(response, status_code=201), verifier, replay_cache=cache)
    with pytest.raises(ContentDigestError, match="Content digest mismatch"):
        verify(replace(response, body=b"changed"), verifier, replay_cache=cache)
    cache.claim.assert_not_called()


@pytest.mark.parametrize(
    "component, error",
    (
        (Component("@method"), "requires req"),
        (Component("x-test", (("tr", True),)), "Trailer components are not supported"),
    ),
)
@pytest.mark.parametrize("policy_field", ("required_components", "required_if_present"))
def test_invalid_policy_components_are_configuration_errors(
    backends, cache, response_message, component, error, policy_field
):
    signer, verifier = backends
    response = signed_response(response_message, signer)
    policy = replace(VerificationPolicy.default_response(), **{policy_field: (component,)})
    with pytest.raises(ValueError, match=error) as exc:
        verify(response, verifier, policy=policy, replay_cache=cache)
    assert type(exc.value) is ValueError
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


@pytest.mark.parametrize(
    "identifier, error",
    (
        ('"@method"', "requires req"),
        ('"@status";req', "cannot reference a request"),
        ('"x-test";tr', "Trailer components are not supported"),
        ('"Content-Type"', "must be lowercase"),
        ('"content-type" "content-type"', "Duplicate covered component"),
    ),
)
def test_invalid_received_components_raise_signature_format_error(backends, cache, identifier, error):
    _, verifier = backends
    response = HTTPResponse(
        200,
        (
            HeaderField(
                "Signature-Input", f'sig1=("@status" {identifier});created=1000;expires=1020;nonce="n";keyid="bob"'
            ),
            HeaderField("Signature", "sig1=:YWJj:"),
        ),
    )
    policy = VerificationPolicy(required_components=(STATUS,))
    with pytest.raises(SignatureFormatError, match=error):
        verify(response, verifier, policy=policy, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


@pytest.mark.parametrize(
    "field, value, related_request",
    (
        ("cache-status", "mycache", False),
        ("x-content-type-options", "nosniff", False),
        ("accept-encoding", "gzip", True),
    ),
)
@pytest.mark.parametrize("strict", (False, True))
def test_received_keyed_non_dictionary_is_rejected(
    backends, cache, response_message, request_message, field, value, related_request, strict
):
    _, verifier = backends
    # These List and Item values are syntactically valid Dictionary keys.
    identifier = f'"{field}";key="{value}"'
    if strict:
        identifier += ";sf"
    if related_request:
        identifier += ";req"
        request_message = replace(request_message, headers=(*request_message.headers, HeaderField(field, value)))
        response_message = replace(response_message, request=request_message)
    else:
        response_message = replace(response_message, headers=(*response_message.headers, HeaderField(field, value)))

    response = replace(
        response_message,
        headers=(
            *response_message.headers,
            HeaderField(
                "Signature-Input", f'sig1=("@status" {identifier});created=1000;expires=1020;nonce="n";keyid="bob"'
            ),
            HeaderField("Signature", "sig1=:YWJj:"),
        ),
    )
    policy = VerificationPolicy(required_components=(STATUS,))
    with pytest.raises(SignatureFormatError, match="key requires a Dictionary Structured Field"):
        verify(response, verifier, policy=policy, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


def test_related_request_components_and_digests(backends, cache, request_message, response_message):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_METHOD, REQUEST_ID, REQUEST_DIGEST, Component("content-type", REQ))
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    result = verify(response, verifier, policy=policy, replay_cache=cache)
    assert result.components[REQUEST_METHOD] == "POST"
    assert result.components[REQUEST_ID] == "request-a"
    assert result.components[REQUEST_DIGEST] == digest_field(request_message.body, "sha-256").value
    assert result.components[DIGEST] == digest_field(response.body).value
    assert result.components[Component("content-type", REQ)] == "text/plain"
    assert result.components[Component("content-type")] == "application/json"


def test_related_request_binding_is_enforced_by_policy(backends, cache, request_message, response_message):
    signer, verifier = backends
    response = signed_response(replace(response_message, request=request_message), signer)
    _, policy = related_policies(REQUEST_METHOD)
    with pytest.raises(PolicyViolationError, match="Required component not covered"):
        verify(response, verifier, policy=policy, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


def test_originating_request_context_is_required_when_used(backends, cache, request_message, response_message):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_METHOD)
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    with pytest.raises(ValueError, match="Originating request required") as exc:
        verify(replace(response, request=None), verifier, policy=policy, replay_cache=cache)
    assert type(exc.value) is ValueError
    # Without a configured req component, the received signature is the one
    # requesting unavailable context and must be rejected as a verification error.
    with pytest.raises(SignatureFormatError, match="Originating request required"):
        verify(replace(response, request=None), verifier, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


def test_unused_originating_request_is_not_validated(backends, cache, response_message):
    signer, verifier = backends
    request = HTTPRequest("GET", "/ignored", ())
    response = signed_response(replace(response_message, request=request), signer)
    verify(response, verifier, replay_cache=cache)


def test_request_substitution_fails(backends, cache, request_message, response_message):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_METHOD, Component("@target-uri", REQ), REQUEST_ID)
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    for substitute in (
        replace(request_message, url="https://example.com/messages?to=eve"),
        replace(request_message, method="PUT"),
        replace(
            request_message,
            headers=tuple(
                HeaderField(h.name, "request-b") if h.matches("x-request-id") else h for h in request_message.headers
            ),
        ),
    ):
        with pytest.raises(InvalidSignatureError):
            verify(replace(response, request=substitute), verifier, policy=policy, replay_cache=cache)
    cache.claim.assert_not_called()


def test_missing_request_header_never_falls_back_to_response_header(backends, cache, request_message, response_message):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_ID)
    response = signed_response(
        replace(
            response_message,
            request=request_message,
            headers=(*response_message.headers, HeaderField("X-Request-Id", "request-a")),
        ),
        signer,
        signing,
    )
    request = replace(
        request_message, headers=tuple(h for h in request_message.headers if not h.matches("X-Request-Id"))
    )
    with pytest.raises(SignatureFormatError, match="Covered component not present"):
        verify(replace(response, request=request), verifier, policy=policy, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


def test_conditional_request_component(backends, cache, request_message, response_message):
    signer, verifier = backends
    _, policy = related_policies(optional=(REQUEST_ID,))
    response = signed_response(replace(response_message, request=request_message), signer)
    with pytest.raises(PolicyViolationError, match="Component present but not covered"):
        verify(response, verifier, policy=policy, replay_cache=cache)
    with pytest.raises(ValueError, match="Originating request required") as exc:
        verify(replace(response, request=None), verifier, policy=policy, replay_cache=cache)
    assert type(exc.value) is ValueError
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()

    request = replace(
        request_message, headers=tuple(h for h in request_message.headers if not h.matches("X-Request-Id"))
    )
    verify(replace(response, request=request), verifier, policy=policy, replay_cache=cache)


@pytest.mark.parametrize("tampered", ("response", "request", "missing_request_body"))
def test_both_covered_bodies_are_validated(backends, cache, request_message, response_message, tampered):
    signer, verifier = backends
    # Even the default policy must check extra covered request digests.
    signing, _ = related_policies(REQUEST_DIGEST)
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    if tampered == "response":
        response = replace(response, body=b"changed")
    else:
        response = replace(
            response, request=replace(request_message, body=b"changed" if tampered == "request" else None)
        )
    with pytest.raises(ContentDigestError, match="Content digest mismatch"):
        verify(response, verifier, replay_cache=cache)
    verifier.verify.assert_called_once()
    cache.claim.assert_not_called()


def test_related_digest_bodies_not_hashed_before_crypto(backends, cache, request_message, response_message):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_DIGEST)
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    with (
        patch("httpsign.verification._validate_content_digest") as validate_digest,
        pytest.raises(InvalidSignatureError),
    ):
        verify(replace(response, status_code=201), verifier, policy=policy, replay_cache=cache)
    validate_digest.assert_not_called()
    cache.claim.assert_not_called()


def test_digest_stream_positions_preserved(backends, cache, request_message, response_message):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_DIGEST)
    request_body = BytesIO(request_message.body)
    request_body.seek(2)
    response_body = BytesIO(response_message.body)
    response_body.seek(4)
    response = signed_response(
        replace(response_message, request=replace(request_message, body=request_body), body=response_body),
        signer,
        signing,
    )
    verify(response, verifier, policy=policy, replay_cache=cache)
    assert (request_body.tell(), response_body.tell()) == (2, 4)

    request_body.write(b"changed")
    request_body.seek(2)
    cache.reset_mock()
    with pytest.raises(ContentDigestError):
        verify(response, verifier, policy=policy, replay_cache=cache)
    assert (request_body.tell(), response_body.tell()) == (2, 4)
    cache.claim.assert_not_called()


def test_distinct_keyed_digests_on_both_messages(backends, cache, request_message, response_message):
    signer, verifier = backends
    request_key = Component("content-digest", (*REQ, ("key", "sha-256")))
    response_key = Component("content-digest", (("key", "sha-512"),))
    request = replace(
        request_message,
        headers=(
            *request_message.headers,
            HeaderField("Content-Digest", http_sf_ser({"sha-512": b"unsigned wrong value"})),
        ),
    )
    signing = replace(SigningPolicy.default_response(), required_components=(STATUS, response_key, request_key))
    policy = replace(VerificationPolicy.default_response(), required_components=(STATUS, response_key, request_key))
    response = signed_response(replace(response_message, request=request), signer, signing)
    result = verify(response, verifier, policy=policy, replay_cache=cache)
    assert result.components[request_key] == http_sf_ser([hashlib.sha256(request.body).digest()])
    assert result.components[response_key] == http_sf_ser([hashlib.sha512(response.body).digest()])
    assert REQUEST_DIGEST not in result.components
    assert DIGEST not in result.components


@pytest.mark.parametrize("disallowed_context", ("request", "response"))
def test_permitted_digest_required_for_each_message(
    backends, cache, request_message, response_message, disallowed_context
):
    signer, verifier = backends
    signing, policy = related_policies(REQUEST_DIGEST)
    # Each message has a different digest algorithm, so permitting only one
    # cannot authenticate the other body even if both digests are signed.
    algorithm = DigestAlgorithm.SHA_512 if disallowed_context == "request" else DigestAlgorithm.SHA_256
    policy = replace(policy, content_digest_algorithms=(algorithm,))
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    with pytest.raises(ContentDigestError, match="No covered Content-Digest algorithms permitted"):
        verify(response, verifier, policy=policy, replay_cache=cache)
    cache.claim.assert_not_called()


@pytest.mark.parametrize("from_request", (False, True))
def test_unsigned_allowed_digest_cannot_satisfy_covered_unsupported_member(
    backends, cache, request_message, response_message, from_request
):
    signer, verifier = backends
    component = Component("content-digest", (*REQ, ("key", "sha3-256")) if from_request else (("key", "sha3-256"),))
    signing = replace(SigningPolicy.default_response(), required_components=(STATUS, component))
    policy = replace(VerificationPolicy.default_response(), required_components=(STATUS,))
    request = replace(
        request_message,
        headers=(*request_message.headers, digest_field(request_message.body, "sha3-256")),
    )
    response = replace(
        response_message,
        request=request,
        headers=(*response_message.headers, digest_field(response_message.body, "sha3-256")),
    )
    signed = signed_response(response, signer, signing)
    with pytest.raises(ContentDigestError, match="No covered Content-Digest algorithms permitted"):
        verify(signed, verifier, policy=policy, replay_cache=cache)
    cache.claim.assert_not_called()


def test_only_covered_request_digest_does_not_validate_response_body(
    backends, cache, request_message, response_message
):
    signer, verifier = backends
    signing = SigningPolicy(required_components=(STATUS, REQUEST_DIGEST), lifetime=20)
    policy = VerificationPolicy(required_components=(STATUS, REQUEST_DIGEST))
    response = signed_response(replace(response_message, request=request_message), signer, signing)
    result = verify(replace(response, body=b"unsigned content"), verifier, policy=policy, replay_cache=cache)
    assert DIGEST not in result.components
    assert REQUEST_DIGEST in result.components


def test_response_replay_and_expiry(backends, cache, response_message, monkeypatch):
    signer, verifier = backends
    response = signed_response(response_message, signer)
    replay_cache = InMemoryReplayCache()
    verify(response, verifier, replay_cache=replay_cache)
    with pytest.raises(ReplayDetectedError):
        verify(response, verifier, replay_cache=replay_cache)

    monkeypatch.setattr("httpsign.verification.time", lambda: 1025)
    with pytest.raises(PolicyViolationError, match="maximum age"):
        verify(response, verifier, replay_cache=cache)
    cache.claim.assert_not_called()


def test_default_response_policy_requires_replay_cache(backends, response_message):
    signer, verifier = backends
    response = signed_response(response_message, signer)
    with pytest.raises(ValueError, match="Replay cache required") as exc:
        verify(response, verifier, replay_cache=None)
    assert type(exc.value) is ValueError
    verifier.verify.assert_not_called()
