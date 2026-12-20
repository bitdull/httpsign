import gzip
import hashlib
import hmac
import unittest
from io import BytesIO
from unittest.mock import Mock, patch

from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_signing import SigningPolicy
from httpsign.sign import sign


class SignTests(unittest.TestCase):
    def test_signature_headers_and_exact_signature_base(self):
        message = HTTPRequest("POST", "https://example.com/path?foo=bar", (
            HeaderField("Content-Type", "text/plain"),
            HeaderField("X-Dict", "a=1, b=2"),
        ), b"hello")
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

        with patch("httpsign.sign.time.time", return_value=123):
            headers = sign(message, signer, policy=policy, label="example", nonce="test-nonce")

        signer.sign.assert_called_once_with(expected_base)
        self.assertIsInstance(headers, tuple)
        self.assertIs(message.headers, original)
        self.assertEqual(headers[:-2], original)
        self.assertEqual(headers[-2], HeaderField("Signature-Input", f"example={params}"))
        self.assertEqual(headers[-1].name, "Signature")
        self.assertEqual(headers[-1].as_dictionary(), {
            "example": (hmac.digest(key, expected_base, hashlib.sha256), {}),
        })


    def test_same_request_can_be_signed_twice_without_modification(self):
        original = [HeaderField("Content-Type", "text/plain")]
        message = HTTPRequest("POST", "https://example.com/", original, b"hello")
        original_headers = message.headers
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        first = sign(message, signer, label="first")
        second = sign(message, signer, label="second")

        self.assertIs(message.headers, original_headers)
        self.assertEqual(original, [HeaderField("Content-Type", "text/plain")])
        self.assertEqual(first[0], original[0])
        self.assertTrue(first[1].matches("Content-Digest"))
        self.assertIn("first", first[-1].as_dictionary())
        self.assertIn("second", second[-1].as_dictionary())

    def test_signer_failure_leaves_original_request_unchanged(self):
        original = [HeaderField("Content-Type", "text/plain")]
        message = HTTPRequest("POST", "https://example.com/", original, b"hello")
        original_headers = message.headers
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.side_effect = RuntimeError("Signing failed")

        with self.assertRaisesRegex(RuntimeError, "Signing failed"):
            sign(message, signer)

        self.assertIs(message.headers, original_headers)
        self.assertEqual(original, [HeaderField("Content-Type", "text/plain")])

    def test_missing_component_after_digest_generation_does_not_modify_request(self):
        original = []
        message = HTTPRequest("POST", "https://example.com/", original, b"hello")
        original_headers = message.headers
        signer = Mock(algorithm="ed25519", key_id="test-key")
        policy = SigningPolicy(
            required_components=(Component("x-missing"),),
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )

        with self.assertRaisesRegex(ValueError, "Missing required component"):
            sign(message, signer, policy=policy)

        self.assertIs(message.headers, original_headers)
        self.assertEqual(original, [])
        signer.sign.assert_not_called()


    def test_body_stream_position_is_preserved(self):
        body = BytesIO(b"hello")
        body.seek(2)
        message = HTTPRequest("POST", "https://example.com/", (), body)
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        headers = sign(message, signer)

        self.assertIs(message.body, body)
        self.assertEqual(body.tell(), 2)
        self.assertEqual(body.getvalue(), b"hello")
        digest = next(h for h in headers if h.matches("Content-Digest"))
        self.assertEqual(digest.as_dictionary()["sha-512"][0], hashlib.sha512(b"hello").digest())

    def test_invalid_target_uri_rejected(self):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        for url in (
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
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    sign(HTTPRequest("GET", url, ()), signer)
                signer.sign.assert_not_called()

    def test_target_uri_normalises_only_empty_origin_form_path(self):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(required_components=(Component("@target-uri"),))

        for method, url, expected in (
            ("GET", "https://example.com", "https://example.com/"),
            ("GET", "HTTPS://EXAMPLE.com:443?foo=bar", "HTTPS://EXAMPLE.com:443/?foo=bar"),
            ("GET", "https://example.com?", "https://example.com/?"),
            ("GET", "HTTPS://EXAMPLE.com:443/", "HTTPS://EXAMPLE.com:443/"),
            ("GET", "http://example.com:8080/path", "http://example.com:8080/path"),
            ("GET", "https://[2001:db8::1]:8443/path", "https://[2001:db8::1]:8443/path"),
            ("GET", "https://example.com/a%20b?value=%23", "https://example.com/a%20b?value=%23"),
            ("OPTIONS", "https://example.com", "https://example.com"),
            ("CONNECT", "https://example.com:443", "https://example.com:443"),
        ):
            with self.subTest(method=method, url=url):
                sign(HTTPRequest(method, url, ()), signer, policy=policy)
                self.assertIn(f'"@target-uri": {expected}\n'.encode("ascii"), signer.sign.call_args.args[0])

    @patch("httpsign.sign.time.time", return_value=123)
    def test_default_policy_covers_normalised_uri_components(self, _time):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        for url in (
            "HTTPS://EXAMPLE.com:443?value=%23",
            "https://example.com/?value=%23",
        ):
            with self.subTest(url=url):
                signed_headers = sign(HTTPRequest("GET", url, ()), signer, nonce="test")
                base = signer.sign.call_args.args[0]
                self.assertTrue(base.startswith(
                    b'"@method": GET\n'
                    b'"@scheme": https\n'
                    b'"@authority": example.com\n'
                    b'"@path": /\n'
                    b'"@query": ?value=%23\n'
                    b'"content-digest": '
                ))
                self.assertTrue(signed_headers[-2].value.startswith(
                    'sig1=("@method" "@scheme" "@authority" "@path" "@query" "content-digest")'
                ))
                self.assertNotIn(b'"@target-uri"', base)


    def test_default_policy_covers_content_encoding_when_present(self):
        signer = Mock(algorithm="ed25519", key_id="test-key")
        signer.sign.return_value = b"test signature"

        for encoding in ("gzip", None):
            with self.subTest(encoding=encoding):
                headers = (HeaderField("Content-Type", "application/json"),)
                body = b'{"hello": "world"}'
                if encoding:
                    headers += (HeaderField("Content-Encoding", encoding),)
                    body = gzip.compress(body)
                message = HTTPRequest("POST", "https://example.com/", headers, body)

                signed_headers = sign(message, signer)
                base = signer.sign.call_args.args[0]

                if encoding:
                    self.assertIn(b'"content-encoding": gzip\n', base)
                    self.assertIn('"content-encoding"', signed_headers[-2].value)
                else:
                    self.assertNotIn(b'"content-encoding"', base)
                    self.assertNotIn('"content-encoding"', signed_headers[-2].value)

    def test_invalid_signer_results_rejected(self):
        message = HTTPRequest("GET", "https://example.com/", ())
        signer = Mock(algorithm="ed25519", key_id="test-key")

        for result in (None, "not bytes", bytearray(b"signature"), True):
            with self.subTest(result=result):
                signer.sign.return_value = result
                with self.assertRaisesRegex(TypeError, "Signer must return signature bytes"):
                    sign(message, signer)

        signer.sign.return_value = b""
        with self.assertRaisesRegex(ValueError, "Signer returned an empty signature"):
            sign(message, signer)
