import hmac
from dataclasses import replace
from io import BytesIO
from unittest.mock import Mock, patch

import pytest

from httpsign import SignatureParameters, VerificationResult, sign, verify
from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.exceptions import InvalidSignatureError, SignatureFormatError, VerificationError
from httpsign.message import HeaderField, HTTPRequest, HTTPResponse
from httpsign.policy_sign import SigningPolicy
from httpsign.policy_verify import VerificationPolicy
from httpsign.signature_base import _build_signature_base


class TestSignatureBase:
    @pytest.mark.parametrize(
        "url, expected",
        (
            ("https://EXAMPLE.com/", "example.com"),
            ("https://EXAMPLE.com:443/", "example.com"),
            ("http://example.com:80/", "example.com"),
            ("https://example.com:8443/", "example.com:8443"),
            ("https://192.0.2.1/", "192.0.2.1"),
            ("https://[2001:DB8::1]/", "[2001:db8::1]"),
            ("https://[2001:DB8::1]:443/", "[2001:db8::1]"),
            ("https://[2001:DB8::1]:8443/", "[2001:db8::1]:8443"),
            ("https://v1.example/", "v1.example"),
            ("https://[v1.Example]/", "[v1.example]"),
            ("http://[v1.example]:80/", "[v1.example]"),
            ("https://[v1.example]:443/", "[v1.example]"),
            ("https://[v1.example]:8443/", "[v1.example]:8443"),
            ("https://[v1.example:future]/", "[v1.example:future]"),
        ),
    )
    @pytest.mark.parametrize("related_request", (False, True))
    def test_authority_preserves_ip_literal_brackets(self, url, expected, related_request):
        # RFC 3986 Section 3.2.2: IP-literals may be IPv6 or IPvFuture.
        # RFC 9421 Section 2.2.3: lowercase the host and omit the default port.
        request = HTTPRequest("GET", url, ())
        component = Component("@authority", (("req", True),) if related_request else ())
        message = HTTPResponse(200, (), request=request) if related_request else request
        policy = SigningPolicy(required_components=(component,))
        signer = Mock(algorithm="ed25519", key_id="key-a")
        signer.sign.return_value = b"test signature"

        sign(message, signer, policy=policy)

        identifier = '"@authority";req' if related_request else '"@authority"'
        assert signer.sign.call_args.args[0].splitlines()[0] == f"{identifier}: {expected}".encode("ascii")

    @pytest.mark.parametrize("related_request", (False, True))
    @pytest.mark.parametrize(
        "original, substitute",
        (
            ("https://[v1.example]/", "https://v1.example/"),
            ("https://v1.example/", "https://[v1.example]/"),
        ),
    )
    def test_bracketed_and_registered_authorities_cannot_share_a_signature(self, original, substitute, related_request):
        key = b"test key"
        signer = Mock(algorithm="hmac-sha256", key_id="key-a")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        verifier = Mock(algorithm="hmac-sha256", key_id="key-a")
        verifier.verify.side_effect = lambda base, sig: hmac.compare_digest(hmac.digest(key, base, "sha256"), sig)
        cache = Mock()
        cache.claim.return_value = True
        request = HTTPRequest("GET", original, ())
        if related_request:
            component = Component("@authority", (("req", True),))
            signing = SigningPolicy.default_response()
            verification = VerificationPolicy.default_response()
            signing = replace(signing, required_components=(*signing.required_components, component))
            verification = replace(verification, required_components=(*verification.required_components, component))
            message = HTTPResponse(200, (), request=request)
        else:
            signing = SigningPolicy.default_request()
            verification = VerificationPolicy.default_request()
            message = request

        signed = replace(message, headers=sign(message, signer, policy=signing))
        verify(signed, verifier, policy=verification, replay_cache=cache)
        cache.reset_mock()

        tampered = (
            replace(signed, request=replace(request, url=substitute))
            if related_request
            else replace(signed, url=substitute)
        )
        with pytest.raises(InvalidSignatureError):
            verify(tampered, verifier, policy=verification, replay_cache=cache)
        cache.claim.assert_not_called()

    @pytest.mark.parametrize(
        "url, substituted_url",
        (
            ("https://example.com", "https://example.com/"),
            ("https://example.com/", "https://example.com"),
        ),
    )
    @pytest.mark.parametrize("cover_target_uri", (False, True))
    def test_options_target_distinction_requires_target_uri(self, url, substituted_url, cover_target_uri):
        key = b"test key"
        signer = Mock(algorithm="hmac-sha256", key_id="key-a")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        verifier = Mock(algorithm="hmac-sha256", key_id="key-a")
        verifier.verify.side_effect = lambda base, sig: hmac.compare_digest(hmac.digest(key, base, "sha256"), sig)

        signing = SigningPolicy.default_request_v1()
        verification = VerificationPolicy.default_request_v1()
        if cover_target_uri:
            component = Component("@target-uri")
            signing = replace(signing, required_components=(*signing.required_components, component))
            verification = replace(verification, required_components=(*verification.required_components, component))

        message = HTTPRequest("OPTIONS", url, ())
        signed = replace(message, headers=sign(message, signer, policy=signing))
        cache = Mock()
        cache.claim.return_value = True
        result = verify(signed, verifier, policy=verification, replay_cache=cache)
        assert result.components[Component("@path")] == "/"
        if cover_target_uri:
            assert result.components[Component("@target-uri")] == url

        substitute = replace(signed, url=substituted_url)
        # Use a separate cache to test coverage, rather than replay protection.
        cache = Mock()
        cache.claim.return_value = True
        if cover_target_uri:
            with pytest.raises(InvalidSignatureError):
                verify(substitute, verifier, policy=verification, replay_cache=cache)
            cache.claim.assert_not_called()
        else:
            verify(substitute, verifier, policy=verification, replay_cache=cache)

    @pytest.mark.parametrize("parameters, split_verifies", (((), True), ((("bs", True),), False)))
    def test_binary_wrapping_preserves_header_line_boundaries(self, parameters, split_verifies):
        key = b"test key"
        component = Component("authorization", parameters)
        signing_policy = SigningPolicy(required_components=(component,), lifetime=20, require_nonce=False)
        verification_policy = VerificationPolicy(required_components=(component,), require_nonce=False)
        signer = Mock(algorithm="hmac-sha256", key_id="test-key")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        verifier = Mock(algorithm="hmac-sha256", key_id="test-key")
        verifier.verify.side_effect = lambda base, sig: hmac.compare_digest(hmac.digest(key, base, "sha256"), sig)
        original = HTTPRequest(
            "GET",
            "https://example.com/",
            (HeaderField("Authorization", 'Digest username="u", realm="r"'),),
        )

        with (
            patch("httpsign.signing.time.time", return_value=1000),
            patch("httpsign.verification.time", return_value=1000),
        ):
            headers = sign(original, signer, policy=signing_policy)
            signed = HTTPRequest(original.method, original.url, headers)
            assert isinstance(
                verify(signed, verifier, policy=verification_policy, replay_cache=None),
                VerificationResult,
            )

            split = HTTPRequest(
                original.method,
                original.url,
                (
                    HeaderField("Authorization", 'Digest username="u"'),
                    HeaderField("Authorization", 'realm="r"'),
                    *headers[1:],
                ),
            )
            if split_verifies:
                assert isinstance(
                    verify(split, verifier, policy=verification_policy, replay_cache=None),
                    VerificationResult,
                )
            else:
                with pytest.raises(InvalidSignatureError):
                    verify(split, verifier, policy=verification_policy, replay_cache=None)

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
        assert isinstance(
            verify(
                HTTPRequest(message.method, message.url, headers),
                verifier,
                replay_cache=None,
                policy=verification_policy,
            ),
            VerificationResult,
        )

        verifier.reset_mock()
        invalid = HTTPRequest(message.method, f"https://example.com/?q={invalid_value}", headers)
        with pytest.raises(SignatureFormatError, match="Query parameters must be valid UTF-8"):
            verify(invalid, verifier, replay_cache=None, policy=verification_policy)
        verifier.verify.assert_not_called()

    def reconstruct(self, message, *, policy=None, label="sig1", now=1000):
        results = []

        def build(*args, **kwargs):
            result = _build_signature_base(*args, **kwargs)
            results.append(result)
            return result

        verifier = Mock(algorithm="ed25519", key_id="key-a")
        verifier.verify.return_value = True
        cache = Mock()
        cache.claim.return_value = True
        with (
            patch("httpsign.verification.time", return_value=now),
            patch("httpsign.verification._build_signature_base", side_effect=build) as builder,
        ):
            result = verify(message, verifier, policy=policy, replay_cache=cache, label=label)
            builder.assert_called_once()

        verifier.verify.assert_called_once()
        assert verifier.verify.call_args.args[0] == results[0][0]
        cache.claim.assert_called_once()
        base, params, values = results[0]
        assert result.components == values
        return base, params, result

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
        base, params, result = self.reconstruct(signed_message, policy=verification_policy, label="custom")

        assert base == signer.sign.call_args.args[0]
        assert headers[-2] == HeaderField("Signature-Input", f"custom={params}")
        assert b'"x-repeat": one, two\n' in base
        assert b'"x-binary";bs: :Y2Fm6Q==:\n' in base
        assert b'"x-dict";sf;key="a": 1\n' in base
        assert result.label == "custom"
        assert result.parameters == SignatureParameters(
            created=1000, expires=1020, nonce="nonce-a", algorithm="ed25519", key_id="key-a", tag="app"
        )
        assert tuple(result.components) == (*components, Component("content-type"))
        assert result.components[Component("x-repeat")] == "one, two"
        assert result.components[Component("x-binary", (("bs", True),))] == ":Y2Fm6Q==:"
        assert result.components[Component("x-dict", (("key", "a"), ("sf", True)))] == "1"
        assert result.components[Component("@query-param", (("name", "x"),))] == "a%20b"
        assert result.components[Component("content-type")] == "text/plain"
        assert result.components[Component("content-digest", (("sf", True),))] == next(
            header.value for header in headers if header.matches("Content-Digest")
        )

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

        base, signature_params, result = self.reconstruct(message, policy=policy)
        assert (base, signature_params) == (expected, params)
        assert result.label == "sig1"
        assert list(result.components.items()) == [
            (Component("x-dict", (("key", "b"), ("sf", True))), "2"),
            (Component("@query-param", (("name", "x"),)), "a%20b"),
            (Component("@method"), "GET"),
        ]
        assert result.parameters.tag == "app"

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

    @pytest.mark.parametrize(
        "name, values, expected",
        (
            ("priority", ("u=3,  i=?1",), "u=3, i"),
            ("priority", ("u=3", "i=?1"), "u=3, i"),
            ("sf-date", ("@123",), "@123"),
            ("accept", ("text/html,  application/json",), "text/html, application/json"),
        ),
    )
    def test_known_structured_field_types_are_canonicalised(self, name, values, expected):
        component = Component(name, (("sf", True),))
        message = HTTPRequest(
            "GET",
            "https://example.com/",
            tuple(HeaderField(name, value) for value in values),
        )
        signer = Mock(algorithm="ed25519", key_id="key-a")
        signer.sign.return_value = b"test signature"
        signing_policy = SigningPolicy(required_components=(component,), lifetime=20)
        policy = VerificationPolicy(required_components=(component,))
        with patch("httpsign.signing.time.time", return_value=1000):
            signed = replace(message, headers=sign(message, signer, policy=signing_policy))
        base, _, result = self.reconstruct(signed, policy=policy)
        assert base.startswith(f'"{name}";sf: {expected}\n'.encode("ascii"))
        assert base == signer.sign.call_args.args[0]
        assert result.components[component] == expected

    @pytest.mark.parametrize("name", ("priority", "x-custom-dict"))
    @pytest.mark.parametrize("strict", (False, True))
    def test_keyed_known_and_custom_dictionaries_are_canonicalised(self, name, strict):
        parameters = (("key", "u"),)
        if strict:
            parameters += (("sf", True),)
        component = Component(name, parameters)
        message = HTTPRequest("GET", "https://example.com/", (HeaderField(name, "u=3, i"),))
        signer = Mock(algorithm="ed25519", key_id="key-a")
        signer.sign.return_value = b"test signature"
        signing_policy = SigningPolicy(required_components=(component,), lifetime=20)
        policy = VerificationPolicy(required_components=(component,))
        with patch("httpsign.signing.time.time", return_value=1000):
            signed = replace(message, headers=sign(message, signer, policy=signing_policy))
        base, _, result = self.reconstruct(signed, policy=policy)
        assert base == signer.sign.call_args.args[0]
        assert result.components[component] == "3"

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
            with pytest.raises(SignatureFormatError, match="Unknown Structured Field type"):
                verify(message, verifier, policy=policy, replay_cache=cache)
        assert verifier.mock_calls == []
        assert cache.mock_calls == []


@pytest.mark.parametrize(
    "method",
    (" GET", "GET ", "GE\rT", "GET\n", "GE\r\n T", "GE\tT", "GE\x00T", "GE\x7fT", "GÉT"),
)
@pytest.mark.parametrize("related_request", (False, True))
def test_invalid_derived_method_rejected_when_signing_and_verifying(method, related_request):
    request = HTTPRequest("GET", "https://example.com/", ())
    invalid_request = replace(request, method=method)
    if related_request:
        message = HTTPResponse(200, (), request=request)
        invalid_message = replace(message, request=invalid_request)
        signing = SigningPolicy.default_response()
        verification = VerificationPolicy.default_response()
        component = Component("@method", (("req", True),))
        signing = replace(signing, required_components=(*signing.required_components, component))
        verification = replace(verification, required_components=(*verification.required_components, component))
    else:
        message = request
        invalid_message = invalid_request
        signing = SigningPolicy.default_request()
        verification = VerificationPolicy.default_request()

    signer = Mock(algorithm="hmac-sha256", key_id="key-a")
    signer.sign.return_value = b"signature"
    verifier = Mock(algorithm="hmac-sha256", key_id="key-a")
    cache = Mock()

    with pytest.raises(ValueError, match="Invalid derived component value"):
        sign(invalid_message, signer, policy=signing)
    signer.sign.assert_not_called()

    signed_headers = sign(message, signer, policy=signing)
    received = replace(invalid_message, headers=signed_headers)
    with pytest.raises(SignatureFormatError, match="Invalid derived component value"):
        verify(received, verifier, policy=verification, replay_cache=cache)
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()
