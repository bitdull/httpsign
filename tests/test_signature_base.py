import hmac
from io import BytesIO
from unittest.mock import Mock, patch

import pytest

from httpsign import sign, verify
from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.exceptions import SignatureFormatError, VerificationError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_sign import SigningPolicy
from httpsign.policy_verify import VerificationPolicy
from httpsign.signature_base import _build_request_signature_base


class TestSignatureBase:
    @pytest.mark.parametrize("invalid_value", ("%FF", "%FE", "%C3"))
    def test_invalid_utf8_does_not_collide_with_encoded_replacement_character(self, invalid_value):
        key = b"test key"
        component = Component("@query-param", (("name", "q"),))
        message = HTTPRequest("GET", "https://example.com/?q=%EF%BF%BD", ())
        signing_policy = SigningPolicy(required_components=(component,), lifetime=20, require_nonce=False)
        verification_policy = VerificationPolicy(required_components=(component,), require_nonce=False)
        signer = Mock(algorithm="hmac-sha256", key_id="key-a")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        verifier = Mock(algorithm="hmac-sha256", key_id="key-a")
        verifier.verify.side_effect = lambda base, sig: hmac.compare_digest(hmac.digest(key, base, "sha256"), sig)

        headers = sign(message, signer, policy=signing_policy)
        assert b'"@query-param";name="q": %EF%BF%BD\n' in signer.sign.call_args.args[0]
        assert (
            verify(
                HTTPRequest(message.method, message.url, headers),
                verifier,
                replay_cache=None,
                policy=verification_policy,
            )
            is None
        )

        verifier.reset_mock()
        invalid = HTTPRequest(message.method, f"https://example.com/?q={invalid_value}", headers)
        with pytest.raises(SignatureFormatError, match="Query parameters must be valid UTF-8"):
            verify(invalid, verifier, replay_cache=None, policy=verification_policy)
        verifier.verify.assert_not_called()

    def reconstruct(self, message, *, policy=None, label="sig1", now=1000):
        results = []

        def build(*args, **kwargs):
            result = _build_request_signature_base(*args, **kwargs)
            results.append(result)
            return result

        verifier = Mock(algorithm="ed25519", key_id="key-a")
        verifier.verify.return_value = True
        cache = Mock()
        cache.claim.return_value = True
        with (
            patch("httpsign.verification.time", return_value=now),
            patch("httpsign.verification._build_request_signature_base", side_effect=build) as builder,
        ):
            assert verify(message, verifier, policy=policy, replay_cache=cache, label=label) is None
            builder.assert_called_once()

        verifier.verify.assert_called_once()
        assert verifier.verify.call_args.args[0] == results[0][0]
        cache.claim.assert_called_once()
        return results[0]

    @patch("httpsign.signing.time.time", return_value=1000)
    def test_sign_and_verify_reconstruct_the_same_base(self, _time):
        message = HTTPRequest(
            "POST",
            "HTTPS://EXAMPLE.com:8443/path?x=a+b",
            (
                HeaderField("Content-Type", "text/plain"),
                HeaderField("X-Dict", "a=1, b=2"),
                HeaderField("X-Repeat", " one "),
                HeaderField("x-repeat", "two"),
                HeaderField("X-Binary", "caf\xe9"),
            ),
            b"hello",
        )
        components = (
            Component("@target-uri"),
            Component("@method"),
            Component("@scheme"),
            Component("@authority"),
            Component("@request-target"),
            Component("@path"),
            Component("@query"),
            Component("@query-param", (("name", "x"),)),
            Component("x-dict", (("sf", True), ("key", "a"))),
            Component("x-repeat"),
            Component("x-binary", (("bs", True),)),
            Component("content-digest", (("sf", True),)),
        )
        signing_policy = SigningPolicy(
            required_components=components,
            optional_components=(Component("content-type"),),
            lifetime=20,
            tag="app",
            content_digest_algorithms=(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512),
        )
        # The order in the verification policy deliberately differs from signing.
        verification_policy = VerificationPolicy(
            required_components=tuple(reversed(components)),
            required_if_present=(Component("content-type"),),
            tag="app",
        )
        signer = Mock(algorithm="ed25519", key_id="key-a")
        signer.sign.return_value = b"test signature"

        headers = sign(message, signer, policy=signing_policy, label="custom", nonce="nonce-a")
        signed_message = HTTPRequest(message.method, message.url, headers, message.body)
        base, params = self.reconstruct(signed_message, policy=verification_policy, label="custom")

        assert base == signer.sign.call_args.args[0]
        assert headers[-2] == HeaderField("Signature-Input", f"custom={params}")
        assert b'"x-repeat": one, two\n' in base
        assert b'"x-binary";bs: :Y2Fm6Q==:\n' in base
        assert b'"x-dict";sf;key="a": 1\n' in base

    def test_reconstruction_preserves_sender_parameter_order_and_extensions(self):
        params = (
            '("x-dict";key="b";sf "@query-param";name="x" "@method")'
            ';tag="app";extension=42;nonce="nonce-a";expires=1020;keyid="key-a";created=1000'
        )
        message = HTTPRequest(
            "GET",
            "https://example.com/?x=a+b",
            (
                HeaderField("X-Dict", "a=1"),
                HeaderField("x-dict", "b=2"),
                HeaderField("Signature-Input", 'other=("@path");keyid="other"'),
                HeaderField("Signature-Input", f"sig1={params}"),
                HeaderField("Signature", "other=:eHl6:,sig1=:YWJj:"),
            ),
        )
        policy = VerificationPolicy(
            required_components=(
                Component("@method"),
                Component("x-dict", (("sf", True), ("key", "b"))),
            ),
            tag="app",
        )
        expected = (
            f'"x-dict";key="b";sf: 2\n"@query-param";name="x": a%20b\n"@method": GET\n"@signature-params": {params}'
        ).encode("ascii")

        assert self.reconstruct(message, policy=policy) == (expected, params)

    def test_invalid_signature_uses_received_digest_without_reading_body(self):
        class UnreadableBody(BytesIO):
            def read(self, *args, **kwargs):
                raise AssertionError("Signature-base construction must not read the body")

        body = UnreadableBody(b"not the signed content")
        body.seek(3)
        params = (
            '("@method" "@scheme" "@authority" "@path" "@query" "content-digest")'
            ';created=1000;expires=1020;keyid="key-a";nonce="nonce-a"'
        )
        message = HTTPRequest(
            "POST",
            "https://example.com/",
            (
                HeaderField("Content-Digest", "sha-512=:YWJj:"),
                HeaderField("Signature-Input", f"sig1={params}"),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
            body,
        )
        verifier = Mock(key_id="key-a", algorithm="ed25519")
        verifier.verify.return_value = False
        cache = Mock()
        with patch("httpsign.verification.time", return_value=1000):
            with pytest.raises(VerificationError, match="Invalid cryptographic signature"):
                verify(message, verifier, replay_cache=cache)

        base, signature = verifier.verify.call_args.args
        assert b'"content-digest": sha-512=:YWJj:\n' in base
        assert signature == b"abc"
        assert body.tell() == 3
        assert cache.mock_calls == []

    @pytest.mark.parametrize(
        "component, value, expected_error",
        (
            ('"x-test"', "bad\nvalue", "Invalid HTTP field value"),
            ('"x-test"', "caf\xe9", "ascii"),
            ('"content-digest";sf', "not a dictionary!", "."),
        ),
    )
    def test_canonicalisation_applies_to_verification(self, component, value, expected_error):
        policy = VerificationPolicy(required_components=(Component("@method"),))
        header_name = "Content-Digest" if "content-digest" in component else "X-Test"
        message = HTTPRequest(
            "GET",
            "https://example.com/",
            (
                HeaderField(header_name, value),
                HeaderField(
                    "Signature-Input",
                    f'sig1=("@method" {component});created=1000;expires=1020;keyid="key-a";nonce="nonce-a"',
                ),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
        )
        verifier = Mock(key_id="key-a", algorithm="ed25519")
        cache = Mock()
        with patch("httpsign.verification.time", return_value=1000):
            with pytest.raises(VerificationError, match=expected_error):
                verify(message, verifier, policy=policy, replay_cache=cache)
        assert verifier.mock_calls == []
        assert cache.mock_calls == []

    def test_unknown_structured_field_type_is_verification_error(self):
        message = HTTPRequest(
            "GET",
            "https://example.com/",
            (
                HeaderField("X-Unregistered", "item=1"),
                HeaderField(
                    "Signature-Input",
                    'sig1=("@method" "x-unregistered";sf);created=1000;expires=1020;keyid="key-a";nonce="nonce-a"',
                ),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
        )
        verifier = Mock(key_id="key-a", algorithm="ed25519")
        cache = Mock()
        policy = VerificationPolicy(required_components=(Component("@method"),))
        with patch("httpsign.verification.time", return_value=1000):
            with pytest.raises(VerificationError) as rejected:
                verify(message, verifier, policy=policy, replay_cache=cache)
        assert isinstance(rejected.value.__cause__, KeyError)
        assert verifier.mock_calls == []
        assert cache.mock_calls == []
