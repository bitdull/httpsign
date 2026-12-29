import gzip
import hashlib
import hmac
from io import BytesIO
from unittest.mock import Mock, patch

import pytest

from httpsign import sign
from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest, HTTPResponse
from httpsign.policy_sign import SigningPolicy


class TestSign:
    @pytest.mark.parametrize(
        "message",
        (HTTPRequest("GET", "https://example.com/", ()), HTTPResponse(200, ())),
    )
    def test_invalid_policy_type_rejected(self, message):
        signer = Mock()
        with pytest.raises(TypeError, match="Invalid signing policy"):
            sign(message, signer, policy=object())
        signer.sign.assert_not_called()

    @pytest.mark.parametrize("optional", (False, True))
    def test_options_request_target_without_path_rejected(self, optional):
        message = HTTPRequest("OPTIONS", "https://example.com", ())
        component = Component("@request-target")
        policy = SigningPolicy(
            required_components=(Component("@method"),) if optional else (component,),
            optional_components=(component,) if optional else (),
        )
        signer = Mock()
        with pytest.raises(ValueError, match="OPTIONS request-target without a path is not supported"):
            sign(message, signer, policy=policy)
        signer.sign.assert_not_called()

    def test_options_origin_form_request_target_supported(self):
        message = HTTPRequest("OPTIONS", "https://example.com/", ())
        policy = SigningPolicy(required_components=(Component("@request-target"),))
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"
        sign(message, signer, policy=policy)
        assert signer.sign.call_args.args[0].startswith(b'"@request-target": /\n')

    def test_unknown_structured_field_type_rejected(self):
        message = HTTPRequest("GET", "https://example.com/", (HeaderField("X-Unregistered", "item=1"),))
        policy = SigningPolicy(required_components=(Component("x-unregistered", (("sf", True),)),))
        signer = Mock()
        with pytest.raises(ValueError, match="Unknown Structured Field type"):
            sign(message, signer, policy=policy)
        signer.sign.assert_not_called()

    @pytest.mark.parametrize("body", ("text", 42, object()))
    def test_invalid_body_type_rejected(self, body):
        signer = Mock()
        with pytest.raises(TypeError, match="Content digest requires bytes or a seekable binary stream"):
            sign(HTTPRequest("POST", "https://example.com/", (), body), signer)
        signer.sign.assert_not_called()

    @pytest.mark.parametrize("require_nonce", (True, False))
    def test_explicit_empty_nonce_rejected(self, require_nonce):
        policy = SigningPolicy(required_components=(Component("@method"),), require_nonce=require_nonce)
        message = HTTPRequest("GET", "https://example.com/", ())
        signer = Mock(algorithm="ed25519", key_id="key-a")

        with pytest.raises(ValueError, match="Nonce must not be empty"):
            sign(message, signer, policy=policy, nonce="")

        signer.sign.assert_not_called()

    def test_signature_headers_and_exact_signature_base(self):
        message = HTTPRequest(
            "POST",
            "https://example.com/path?foo=bar",
            (
                HeaderField("Content-Type", "text/plain"),
                HeaderField("X-Dict", "a=1, b=2"),
            ),
            b"hello",
        )
        signer = Mock(algorithm="hmac-sha256", key_id="test-key")
        key = b"test key for signing only"
        signer.sign.side_effect = lambda base: hmac.digest(key, base, hashlib.sha256)
        policy = SigningPolicy(
            required_components=(
                Component("@method"),
                Component("@target-uri"),
                Component("x-dict", (("key", "b"),)),
            ),
            optional_components=(Component("content-type"), Component("x-absent")),
            lifetime=20,
            tag="example",
        )
        params = (
            '("@method" "@target-uri" "x-dict";key="b" "content-type")'
            ';created=123;keyid="test-key";alg="hmac-sha256";expires=143'
            ';nonce="test-nonce";tag="example"'
        )
        expected_base = (
            '"@method": POST\n'
            '"@target-uri": https://example.com/path?foo=bar\n'
            '"x-dict";key="b": 2\n'
            '"content-type": text/plain\n'
            f'"@signature-params": {params}'
        ).encode("ascii")
        original = message.headers

        with patch("httpsign.signing.time.time", return_value=123):
            headers = sign(message, signer, policy=policy, label="example", nonce="test-nonce")

        signer.sign.assert_called_once_with(expected_base)
        assert isinstance(headers, tuple)
        assert message.headers is original
        assert headers[:-2] == original
        assert headers[-2] == HeaderField("Signature-Input", f"example={params}")
        assert headers[-1].name == "Signature"
        assert headers[-1].as_dictionary() == {
            "example": (hmac.digest(key, expected_base, hashlib.sha256), {}),
        }

    def test_same_request_can_be_signed_twice_without_modification(self):
        original = [HeaderField("Content-Type", "text/plain")]
        message = HTTPRequest("POST", "https://example.com/", original, b"hello")
        original_headers = message.headers
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        first = sign(message, signer, label="first")
        second = sign(message, signer, label="second")

        assert message.headers is original_headers
        assert original == [HeaderField("Content-Type", "text/plain")]
        assert first[0] == original[0]
        assert first[1].matches("Content-Digest")
        assert "first" in first[-1].as_dictionary()
        assert "second" in second[-1].as_dictionary()

    def test_signer_failure_leaves_original_request_unchanged(self):
        original = [HeaderField("Content-Type", "text/plain")]
        message = HTTPRequest("POST", "https://example.com/", original, b"hello")
        original_headers = message.headers
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.side_effect = RuntimeError("Signing failed")

        with pytest.raises(RuntimeError, match="Signing failed"):
            sign(message, signer)

        assert message.headers is original_headers
        assert original == [HeaderField("Content-Type", "text/plain")]

    def test_missing_component_after_digest_generation_does_not_modify_request(self):
        original = []
        message = HTTPRequest("POST", "https://example.com/", original, b"hello")
        original_headers = message.headers
        signer = Mock(algorithm="ed25519", key_id="test-key")
        policy = SigningPolicy(
            required_components=(Component("x-missing"),),
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )

        with pytest.raises(ValueError, match="Missing required component"):
            sign(message, signer, policy=policy)

        assert message.headers is original_headers
        assert original == []
        signer.sign.assert_not_called()

    def test_body_stream_position_is_preserved(self):
        body = BytesIO(b"hello")
        body.seek(2)
        message = HTTPRequest("POST", "https://example.com/", (), body)
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        headers = sign(message, signer)

        assert message.body is body
        assert body.tell() == 2
        assert body.getvalue() == b"hello"
        digest = next(h for h in headers if h.matches("Content-Digest"))
        assert digest.as_dictionary()["sha-512"][0] == hashlib.sha512(b"hello").digest()

    @pytest.mark.parametrize(
        "url",
        (
            "",
            "/path",
            "//example.com/path",
            "https:///path",
            "ftp://example.com/path",
            "https://example.com/path#fragment",
            "https://example.com/path#",
            "https://user:password@example.com/path",
            "https://example.com:invalid/path",
            "https://example.com:65536/path",
            "https://example.com/a b",
            "https://example.com/a\\b",
            "https://example.com/%zz",
            "https://example.com/a\nb",
            "https://example.com/café",
        ),
    )
    def test_invalid_target_uri_rejected(self, url):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        with pytest.raises(ValueError):
            sign(HTTPRequest("GET", url, ()), signer)
        signer.sign.assert_not_called()

    @pytest.mark.parametrize(
        "method, url, expected",
        (
            ("GET", "https://example.com", "https://example.com/"),
            ("GET", "HTTPS://EXAMPLE.com:443?foo=bar", "HTTPS://EXAMPLE.com:443/?foo=bar"),
            ("GET", "https://example.com?", "https://example.com/?"),
            ("GET", "HTTPS://EXAMPLE.com:443/", "HTTPS://EXAMPLE.com:443/"),
            ("GET", "http://example.com:8080/path", "http://example.com:8080/path"),
            ("GET", "https://[2001:db8::1]:8443/path", "https://[2001:db8::1]:8443/path"),
            ("GET", "https://example.com/a%20b?value=%23", "https://example.com/a%20b?value=%23"),
            ("OPTIONS", "https://example.com", "https://example.com"),
            ("CONNECT", "https://example.com:443", "https://example.com:443"),
        ),
    )
    def test_target_uri_normalises_only_empty_origin_form_path(self, method, url, expected):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(required_components=(Component("@target-uri"),))

        sign(HTTPRequest(method, url, ()), signer, policy=policy)
        assert f'"@target-uri": {expected}\n'.encode("ascii") in signer.sign.call_args.args[0]

    @patch("httpsign.signing.time.time", return_value=123)
    @pytest.mark.parametrize(
        "url",
        (
            "HTTPS://EXAMPLE.com:443?value=%23",
            "https://example.com/?value=%23",
        ),
    )
    def test_default_policy_covers_normalised_uri_components(self, _time, url):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        signed_headers = sign(HTTPRequest("GET", url, ()), signer, nonce="test")
        base = signer.sign.call_args.args[0]
        assert base.startswith(
            b'"@method": GET\n'
            b'"@scheme": https\n'
            b'"@authority": example.com\n'
            b'"@path": /\n'
            b'"@query": ?value=%23\n'
            b'"content-digest": '
        )
        assert signed_headers[-2].value.startswith(
            'sig1=("@method" "@scheme" "@authority" "@path" "@query" "content-digest")'
        )
        assert b'"@target-uri"' not in base

    @pytest.mark.parametrize("encoding", ("gzip", None))
    def test_default_policy_covers_content_encoding_when_present(self, encoding):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        headers = (HeaderField("Content-Type", "application/json"),)
        body = b'{"hello": "world"}'
        if encoding:
            headers += (HeaderField("Content-Encoding", encoding),)
            body = gzip.compress(body)
        message = HTTPRequest("POST", "https://example.com/", headers, body)

        signed_headers = sign(message, signer)
        base = signer.sign.call_args.args[0]

        if encoding:
            assert b'"content-encoding": gzip\n' in base
            assert '"content-encoding"' in signed_headers[-2].value
        else:
            assert b'"content-encoding"' not in base
            assert '"content-encoding"' not in signed_headers[-2].value

    def test_invalid_signer_results_rejected(self, subtests):
        message = HTTPRequest("GET", "https://example.com/", ())
        signer = Mock(algorithm="ed25519", key_id="test-key")

        for result in (None, "not bytes", bytearray(b"signature"), True):
            with subtests.test(result=result):
                signer.sign.return_value = result
                with pytest.raises(TypeError, match="Signer must return signature bytes"):
                    sign(message, signer)

        signer.sign.return_value = b""
        with pytest.raises(ValueError, match="Signer returned an empty signature"):
            sign(message, signer)
