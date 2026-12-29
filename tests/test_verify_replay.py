import hmac
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

import pytest
from http_sf import ser as http_sf_ser

from httpsign import VerificationResult, sign, verify
from httpsign.component import Component
from httpsign.exceptions import PolicyViolationError, ReplayDetectedError, VerificationError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_sign import SigningPolicy
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import InMemoryReplayCache, ReplayCache, ReplayCacheExpiredError, ReplayCacheFullError
from httpsign.verifier import Verifier


class TestVerifyReplay:
    @pytest.fixture(autouse=True)
    def _setup(self, monkeypatch):
        monkeypatch.setattr("httpsign.verification.time", lambda: 1000)
        monkeypatch.setattr("httpsign.replay_cache.time", lambda: 1000)
        self.verifier = Mock(spec=Verifier, key_id="key-a", algorithm="ed25519")
        self.verifier.verify.return_value = True
        self.cache = Mock(spec=ReplayCache)
        self.cache.claim.return_value = True

    def request(self, *, created=1000, expires=1020, nonce="nonce-a", keyid="key-a", label="sig1"):
        parameters = {
            name: value
            for name, value in (
                ("created", created),
                ("expires", expires),
                ("nonce", nonce),
                ("keyid", keyid),
            )
            if value is not None
        }
        return HTTPRequest(
            "GET",
            "https://example.com/",
            (
                HeaderField(
                    "Signature-Input",
                    http_sf_ser(
                        {
                            label: ([("@method", {})], parameters),
                        }
                    ),
                ),
                HeaderField("Signature", http_sf_ser({label: b"test signature"})),
            ),
        )

    def policy(self, **kwargs):
        return VerificationPolicy(required_components=(Component("@method"),), **kwargs)

    @pytest.mark.parametrize(
        "expires, max_age, skew, expected",
        (
            (1020, 20, 4, 1024),
            (1005, 20, 4, 1009),
            (1100, 20, 4, 1024),
            (None, 20, 4, 1024),
            (1020, None, 4, 1024),
            (1020, 20, 0, 1020),
        ),
    )
    def test_expiry_is_earliest_applicable_deadline_with_clock_skew(self, expires, max_age, skew, expected):
        self.cache.reset_mock()
        policy = self.policy(require_expires=expires is not None, max_age=max_age, clock_skew=skew)
        assert isinstance(
            verify(
                self.request(expires=expires),
                self.verifier,
                policy=policy,
                replay_cache=self.cache,
            ),
            VerificationResult,
        )
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=expected)

    def test_expires_without_created(self):
        policy = self.policy(require_created=False, max_age=None)
        verify(self.request(created=None), self.verifier, policy=policy, replay_cache=self.cache)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_cache_uses_trusted_key_identity_without_keyid_parameter(self):
        policy = self.policy(require_keyid=False)
        verify(self.request(keyid=None), self.verifier, policy=policy, replay_cache=self.cache)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_optional_nonce_is_claimed_if_cache_is_supplied(self):
        verify(self.request(), self.verifier, policy=self.policy(require_nonce=False), replay_cache=self.cache)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_absent_optional_nonce_is_not_claimed(self):
        assert isinstance(
            verify(
                self.request(nonce=None),
                self.verifier,
                policy=self.policy(require_nonce=False),
                replay_cache=self.cache,
            ),
            VerificationResult,
        )
        self.cache.claim.assert_not_called()

    @pytest.mark.parametrize("nonce", ("nonce-a", None))
    def test_optional_nonce_without_cache_is_not_claimed(self, nonce):
        assert isinstance(
            verify(
                self.request(nonce=nonce),
                self.verifier,
                policy=self.policy(require_nonce=False),
                replay_cache=None,
            ),
            VerificationResult,
        )

    def test_unbounded_optional_nonce_cannot_be_claimed(self):
        policy = self.policy(require_created=False, require_expires=False, max_age=None, require_nonce=False)
        message = self.request(created=None, expires=None)
        with pytest.raises(PolicyViolationError, match="Replay protection requires a bounded"):
            verify(message, self.verifier, policy=policy, replay_cache=self.cache)

        self.cache.claim.assert_not_called()
        # The caller may explicitly disable replay protection instead.
        assert isinstance(verify(message, self.verifier, policy=policy, replay_cache=None), VerificationResult)

    def test_signature_expiring_during_verification_is_rejected_before_claim(self):
        with patch("httpsign.verification.time", side_effect=[1000, 1025]):
            with pytest.raises(PolicyViolationError, match="Signature expired during verification"):
                verify(self.request(), self.verifier, policy=self.policy(), replay_cache=self.cache)
        self.verifier.verify.assert_called_once()
        self.cache.claim.assert_not_called()

    def test_signature_expiring_at_nonce_claim_is_a_policy_rejection(self):
        cache = InMemoryReplayCache()
        with (
            patch("httpsign.verification.time", side_effect=[1000, 1024]),
            patch("httpsign.replay_cache.time", return_value=1025),
        ):
            with pytest.raises(PolicyViolationError, match="Signature expired during verification") as error:
                verify(self.request(), self.verifier, policy=self.policy(), replay_cache=cache)
        assert isinstance(error.value.__cause__, ReplayCacheExpiredError)
        assert cache._claimed == set()
        assert cache._expirations == []

    def test_custom_cache_expiry_is_a_policy_rejection(self):
        failure = ReplayCacheExpiredError("Claim deadline has passed")
        self.cache.claim.side_effect = failure

        with pytest.raises(PolicyViolationError, match="Signature expired during verification") as error:
            verify(self.request(), self.verifier, policy=self.policy(), replay_cache=self.cache)
        assert error.value.__cause__ is failure

    def test_signature_expiring_without_replay_protection_is_rejected(self):
        with patch("httpsign.verification.time", side_effect=[1000, 1025]):
            with pytest.raises(PolicyViolationError, match="Signature expired during verification"):
                verify(
                    self.request(nonce=None),
                    self.verifier,
                    policy=self.policy(require_nonce=False),
                    replay_cache=None,
                )

    def test_inclusive_final_acceptance_second(self):
        with patch("httpsign.verification.time", side_effect=[1000, 1024]):
            verify(self.request(), self.verifier, policy=self.policy(), replay_cache=self.cache)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_replay_cache_false_rejected(self):
        self.cache.claim.return_value = False
        with pytest.raises(ReplayDetectedError, match="Replay detected"):
            verify(self.request(), self.verifier, policy=self.policy(), replay_cache=self.cache)
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_non_boolean_cache_result_rejected(self, subtests):
        for result in (None, 1, 0, "claimed", Mock()):
            with subtests.test(result=result):
                self.cache.reset_mock()
                self.cache.claim.return_value = result
                with pytest.raises(TypeError, match="Replay cache must return a boolean"):
                    verify(self.request(), self.verifier, policy=self.policy(), replay_cache=self.cache)
                self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    @pytest.mark.parametrize(
        "failure",
        (
            ReplayCacheFullError("Cache full"),
            RuntimeError("Cache unavailable"),
            ValueError("Unexpected cache configuration"),
        ),
    )
    def test_cache_failure_propagated(self, failure):
        self.cache.reset_mock()
        self.cache.claim.side_effect = failure
        with pytest.raises(type(failure)) as error:
            verify(self.request(), self.verifier, policy=self.policy(), replay_cache=self.cache)
        assert error.value is failure
        self.cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)

    def test_in_memory_cache_rejects_repeat_for_same_key_across_labels(self):
        cache = InMemoryReplayCache()
        policy = self.policy()
        assert isinstance(verify(self.request(), self.verifier, policy=policy, replay_cache=cache), VerificationResult)

        with pytest.raises(ReplayDetectedError, match="Replay detected"):
            verify(self.request(label="other"), self.verifier, policy=policy, replay_cache=cache, label="other")

        other_verifier = Mock(spec=Verifier, key_id="key-b", algorithm="ed25519")
        other_verifier.verify.return_value = True
        assert isinstance(
            verify(
                self.request(keyid="key-b"),
                other_verifier,
                policy=policy,
                replay_cache=cache,
            ),
            VerificationResult,
        )

    def test_cache_capacity_exhaustion_fails_verification(self):
        cache = InMemoryReplayCache(max_entries=1)
        verify(self.request(), self.verifier, policy=self.policy(), replay_cache=cache)
        with pytest.raises(ReplayCacheFullError):
            verify(self.request(nonce="nonce-b"), self.verifier, policy=self.policy(), replay_cache=cache)

    def test_min_retention_covers_different_verifier_validity_windows(self):
        key = b"example test key"
        signer = Mock(key_id="key-a", algorithm="hmac-sha256")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        verifier = Mock(key_id="key-a", algorithm="hmac-sha256")
        verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
            hmac.digest(key, base, "sha256"), signature
        )
        message = HTTPRequest("GET", "https://example.com/", ())
        signing_policy = SigningPolicy(required_components=(Component("@method"),), lifetime=120)
        # The signer is four seconds ahead, within both verifiers' clock tolerance.
        with patch("httpsign.signing.time.time", return_value=1004):
            headers = sign(message, signer, policy=signing_policy, nonce="nonce-a")
        signed = HTTPRequest(message.method, message.url, headers)
        short_policy = self.policy(max_age=20, clock_skew=4)
        long_policy = self.policy(max_age=120, clock_skew=4)
        cache = InMemoryReplayCache(min_retention=128)

        verify(signed, verifier, policy=short_policy, replay_cache=cache)

        # The first verifier's validity window has ended. The longer policy
        # still accepts this signature, including at its final acceptance second.
        for now in (1029, 1128):
            with (
                patch("httpsign.verification.time", return_value=now),
                patch("httpsign.replay_cache.time", return_value=now),
            ):
                verify(signed, verifier, policy=long_policy, replay_cache=InMemoryReplayCache())
                with pytest.raises(ReplayDetectedError):
                    verify(signed, verifier, policy=long_policy, replay_cache=cache)

        with patch("httpsign.verification.time", return_value=1129):
            with pytest.raises(PolicyViolationError, match="Signature exceeds maximum age"):
                verify(signed, verifier, policy=long_policy, replay_cache=cache)

    def test_real_hmac_round_trip_and_atomic_replay_claim(self):
        key = b"example test key"
        signer = Mock(key_id="key-a", algorithm="hmac-sha256")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        message = HTTPRequest("POST", "https://example.com/", (), b"hello")
        with patch("httpsign.signing.time.time", return_value=1000):
            headers = sign(message, signer, nonce="nonce-a")
        signed = HTTPRequest(message.method, message.url, headers, message.body)
        cache = InMemoryReplayCache()

        class HMACVerifier:
            key_id = "key-a"
            algorithm = "hmac-sha256"

            def verify(self, base, signature):
                return hmac.compare_digest(hmac.digest(key, base, "sha256"), signature)

        verifier = HMACVerifier()

        def attempt(_):
            try:
                verify(signed, verifier, replay_cache=cache)
                return True
            except VerificationError as error:
                if "Replay detected" not in str(error):
                    raise
                return False

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(attempt, range(16)))
        assert results.count(True) == 1
        assert results.count(False) == 15
