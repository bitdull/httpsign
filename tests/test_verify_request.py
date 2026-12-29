import hashlib
from unittest.mock import Mock, patch

import pytest
from http_sf import ser as http_sf_ser

from httpsign import VerificationResult, verify
from httpsign.component import Component
from httpsign.exceptions import SignatureFormatError
from httpsign.message import HeaderField, HTTPRequest, HTTPResponse
from httpsign.message_context import HTTPRequestContext
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import ReplayCache
from httpsign.signature_base import _build_signature_base
from httpsign.verifier import Verifier


class TestVerifyRequestInput:
    @pytest.fixture(autouse=True)
    def _setup(self, monkeypatch):
        monkeypatch.setattr("httpsign.verification.time", lambda: 1000)
        self.message = HTTPRequest(
            "GET",
            "https://example.com/",
            (
                HeaderField(
                    "Signature-Input",
                    'sig1=("@method" "@scheme" "@authority" "@path" "@query" "content-digest")'
                    ';created=1000;expires=1020;nonce="nonce-a";keyid="key-a"',
                ),
                HeaderField("Content-Digest", http_sf_ser({"sha-512": hashlib.sha512(b"").digest()})),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
        )
        self.verifier = Mock(spec=Verifier, key_id="key-a", algorithm="ed25519")
        self.verifier.verify.return_value = True
        self.cache = Mock(spec=ReplayCache)
        self.cache.claim.return_value = True

    def test_verify_uses_context_for_original_request(self):
        with patch("httpsign.verification._build_signature_base", wraps=_build_signature_base) as builder:
            assert isinstance(verify(self.message, self.verifier, replay_cache=self.cache), VerificationResult)
            context = builder.call_args.args[0]
            assert isinstance(context, HTTPRequestContext)
            assert context.message is self.message
            builder.assert_called_once()

    @pytest.mark.parametrize("label", ("custom", None))
    def test_custom_policy_and_label_used(self, label):
        policy = VerificationPolicy(
            required_components=(Component("@method"),),
            require_nonce=False,
        )
        message = HTTPRequest(
            "GET",
            "https://example.com/",
            (
                HeaderField(
                    "Signature-Input",
                    'custom=("@method");created=1000;expires=1020;keyid="key-a"',
                ),
                HeaderField("Signature", "custom=:YWJj:"),
            ),
        )
        assert isinstance(
            verify(message, self.verifier, replay_cache=None, policy=policy, label=label),
            VerificationResult,
        )
        self.verifier.verify.assert_called_once_with(
            b'"@method": GET\n"@signature-params": ("@method");created=1000;expires=1020;keyid="key-a"',
            b"abc",
        )

    @pytest.mark.parametrize("label", ("", "SIG1", "1sig", "a b", 123))
    def test_invalid_label_rejected(self, label):
        with pytest.raises(ValueError, match="Invalid signature label") as error:
            verify(self.message, self.verifier, replay_cache=self.cache, label=label)
        assert type(error.value) is ValueError

    def test_unsupported_message_type(self):
        with pytest.raises(TypeError, match="Unsupported message type"):
            verify(None, self.verifier, replay_cache=self.cache)

    def test_response_not_supported(self):
        with pytest.raises(NotImplementedError, match="Verification of HTTP responses"):
            verify(HTTPResponse(200, ()), self.verifier, replay_cache=self.cache)

    def test_invalid_policy_type_rejected(self):
        with pytest.raises(TypeError, match="Invalid verification policy"):
            verify(self.message, self.verifier, replay_cache=self.cache, policy=object())

    def test_default_policy_requires_replay_cache(self):
        with pytest.raises(ValueError, match="Replay cache required") as error:
            verify(self.message, self.verifier, replay_cache=None)
        assert type(error.value) is ValueError

    @pytest.mark.parametrize(
        "component, error",
        (
            (Component("@method", (("req", True),)), "Invalid request component"),
            (Component("content-type", (("tr", True),)), "Trailer components are not supported"),
            (Component("@status"), "Invalid request component"),
        ),
    )
    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    def test_unsupported_policy_components(self, component, error, name):
        policy = VerificationPolicy(**({"required_components": (Component("@path"),)} | {name: (component,)}))
        with pytest.raises(ValueError, match=error) as rejected:
            verify(self.message, self.verifier, replay_cache=self.cache, policy=policy)
        assert type(rejected.value) is ValueError

    def test_request_selects_default_policy(self):
        with patch.object(
            VerificationPolicy,
            "default_request",
            wraps=VerificationPolicy.default_request,
        ) as default_request:
            assert isinstance(verify(self.message, self.verifier, replay_cache=self.cache), VerificationResult)
            default_request.assert_called_once_with()

    def test_custom_policy_does_not_select_default(self):
        policy = VerificationPolicy(
            required_components=(Component("@method"),),
            require_nonce=False,
        )
        with patch.object(VerificationPolicy, "default_request") as default_request:
            assert isinstance(verify(self.message, self.verifier, replay_cache=None, policy=policy), VerificationResult)
            default_request.assert_not_called()

    def test_verified_request_claims_nonce(self):
        assert isinstance(verify(self.message, self.verifier, replay_cache=self.cache), VerificationResult)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    @pytest.mark.parametrize(
        "headers, error",
        (
            ((), "Missing Signature-Input"),
            ((HeaderField("Signature-Input", 'sig1=("@method")'),), "Missing Signature header"),
            (
                (
                    HeaderField("Signature-Input", 'sig1=("@method")'),
                    HeaderField("Signature", "other=:YWJj:"),
                ),
                "labels do not match",
            ),
        ),
    )
    def test_invalid_signature_fields_fail_before_verifier_or_cache(self, headers, error):
        message = HTTPRequest("GET", "https://example.com/", headers)
        with pytest.raises(SignatureFormatError, match=error):
            verify(message, self.verifier, replay_cache=self.cache)
        assert self.verifier.mock_calls == []
        assert self.cache.mock_calls == []
