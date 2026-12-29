import hmac
from unittest.mock import Mock

import pytest
from http_sf import ser as http_sf_ser

from httpsign import VerificationResult, verify
from httpsign.component import Component
from httpsign.exceptions import InvalidSignatureError, SignatureInputError, VerificationError, VerificationInputError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import ReplayCache
from httpsign.verifier import Verifier


class TestVerifySignature:
    @pytest.fixture(autouse=True)
    def _setup(self, monkeypatch):
        monkeypatch.setattr("httpsign.verification.time", lambda: 1000)
        self.key = b"example test key"
        self.parameters = (
            '("@method" "@path");created=1000;expires=1020;keyid="key-a";alg="hmac-sha256";nonce="nonce-a"'
        )
        self.signature_base = (f'"@method": GET\n"@path": /path\n"@signature-params": {self.parameters}').encode(
            "ascii"
        )
        self.signature = hmac.digest(self.key, self.signature_base, "sha256")
        self.verifier = Mock(spec=Verifier, key_id="key-a", algorithm="hmac-sha256")
        self.verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
            hmac.digest(self.key, base, "sha256"),
            signature,
        )
        self.cache = Mock(spec=ReplayCache)
        self.cache.claim.return_value = True
        self.policy = VerificationPolicy(
            required_components=(Component("@method"), Component("@path")),
            require_alg=True,
        )

    def request(
        self,
        *,
        method="GET",
        url="https://example.com/path",
        parameters=None,
        signature=None,
        label="sig1",
    ):
        if parameters is None:
            parameters = self.parameters
        if signature is None:
            signature = self.signature
        return HTTPRequest(
            method,
            url,
            (
                HeaderField("Signature-Input", f"{label}={parameters}"),
                HeaderField("Signature", http_sf_ser({label: signature})),
            ),
        )

    def test_valid_signature_passes_cryptographic_verification(self):
        assert isinstance(
            verify(self.request(), self.verifier, policy=self.policy, replay_cache=self.cache),
            VerificationResult,
        )

        self.verifier.verify.assert_called_once_with(self.signature_base, self.signature)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_explicit_label_selects_correct_signature(self):
        message = HTTPRequest(
            "GET",
            "https://example.com/path",
            (
                HeaderField("Signature-Input", 'sig1=("@method"),other=' + self.parameters),
                HeaderField("Signature", http_sf_ser({"sig1": b"unrelated", "other": self.signature})),
            ),
        )
        result = verify(message, self.verifier, policy=self.policy, replay_cache=self.cache, label="other")
        assert result.label == "other"

        self.verifier.verify.assert_called_once_with(self.signature_base, self.signature)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_tampered_request_or_signature_rejected(self, subtests):
        for message in (
            self.request(method="POST"),
            self.request(url="https://example.com/changed"),
            self.request(parameters=self.parameters + ';tag="changed"'),
            self.request(signature=b"invalid signature"),
        ):
            with subtests.test(message=message):
                self.verifier.verify.reset_mock()
                with pytest.raises(InvalidSignatureError, match="Invalid cryptographic signature"):
                    verify(message, self.verifier, policy=self.policy, replay_cache=self.cache)

                self.verifier.verify.assert_called_once()
                assert self.cache.mock_calls == []

    def test_non_boolean_backend_results_rejected(self, subtests):
        self.verifier.verify.side_effect = None
        for result in (None, 1, 0, "valid", b"valid", Mock()):
            with subtests.test(result=result):
                self.verifier.verify.reset_mock()
                self.verifier.verify.return_value = result
                with pytest.raises(TypeError, match="Verifier must return a boolean"):
                    verify(self.request(), self.verifier, policy=self.policy, replay_cache=self.cache)

                self.verifier.verify.assert_called_once_with(self.signature_base, self.signature)
                assert self.cache.mock_calls == []

    def test_backend_input_error_reclassified(self):
        failure = SignatureInputError("Signature input exceeds backend limit")
        self.verifier.verify.side_effect = failure
        with pytest.raises(VerificationInputError, match="Signature input exceeds backend limit") as error:
            verify(self.request(), self.verifier, policy=self.policy, replay_cache=self.cache)

        assert error.value.__cause__ is failure
        self.verifier.verify.assert_called_once_with(self.signature_base, self.signature)
        assert self.cache.mock_calls == []

    def test_backend_failure_propagated(self):
        self.verifier.verify.side_effect = RuntimeError("Backend unavailable")
        with pytest.raises(RuntimeError, match="Backend unavailable"):
            verify(self.request(), self.verifier, policy=self.policy, replay_cache=self.cache)

        self.verifier.verify.assert_called_once_with(self.signature_base, self.signature)
        assert self.cache.mock_calls == []

    def test_backend_value_error_not_reclassified(self):
        failure = ValueError("Backend configuration invalid")
        self.verifier.verify.side_effect = failure
        with pytest.raises(ValueError) as error:
            verify(self.request(), self.verifier, policy=self.policy, replay_cache=self.cache)
        assert error.value is failure
        assert not isinstance(error.value, VerificationError)
        assert self.cache.mock_calls == []
