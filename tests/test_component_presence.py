import unittest
from unittest.mock import Mock

from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_signing import SigningPolicy
from httpsign.sign import sign


def prepare(message, *required, optional=(), algorithms=()):
    policy = SigningPolicy(
        required_components=required,
        optional_components=optional,
        content_digest_algorithms=algorithms,
    )
    signer = Mock(algorithm="ed25519", key_id="test-key")
    signer.sign.return_value = b"test signature"
    sign(message, signer, policy=policy)


class ComponentPresenceTests(unittest.TestCase):
    def test_required_header_present_even_if_empty(self):
        message = HTTPRequest("GET", "https://example.com", (HeaderField("X-Test", ""),))
        prepare(message, Component("x-test"))

    def test_required_header_missing(self):
        message = HTTPRequest("GET", "https://example.com", ())
        with self.assertRaisesRegex(ValueError, "Missing required component"):
            prepare(message, Component("x-test"))

    def test_optional_header_missing(self):
        message = HTTPRequest("GET", "https://example.com", ())
        prepare(message, Component("@method"), optional=(Component("x-test"),))

    def test_required_dictionary_member_across_headers(self):
        headers = (
            HeaderField("X-Dict", "a=1"),
            HeaderField("X-Dict", "b=2"),
        )
        prepare(HTTPRequest("GET", "https://example.com", headers), Component("x-dict", (("key", "b"),)))
        with self.assertRaisesRegex(ValueError, "Missing required component"):
            prepare(HTTPRequest("GET", "https://example.com", headers), Component("x-dict", (("key", "c"),)))
        prepare(HTTPRequest("GET", "https://example.com", headers), Component("@method"),
                optional=(Component("x-dict", (("key", "c"),)),))

    def test_required_digest_member_checked_after_generation(self):
        message = HTTPRequest("POST", "https://example.com", (), b"hello")
        prepare(
            message, Component("content-digest", (("key", "sha-512"),)),
            algorithms=(DigestAlgorithm.SHA_512,),
        )
        with self.assertRaisesRegex(ValueError, "Missing required component"):
            prepare(
                HTTPRequest("POST", "https://example.com", (), b"hello"),
                Component("content-digest", (("key", "sha-256"),)),
                algorithms=(DigestAlgorithm.SHA_512,),
            )

    def test_empty_path_and_query_are_available(self):
        message = HTTPRequest("GET", "https://example.com", ())
        prepare(message, Component("@path"), Component("@query"))

    def test_query_param_presence(self):
        url = "https://example.com/?x=&a+b=1"
        prepare(HTTPRequest("GET", url, ()), Component("@query-param", (("name", "x"),)))
        prepare(HTTPRequest("GET", url, ()), Component("@query-param", (("name", "a%20b"),)))
        with self.assertRaisesRegex(ValueError, "Missing required component"):
            prepare(HTTPRequest("GET", url, ()), Component("@query-param", (("name", "absent"),)))

    def test_repeated_named_query_parameter_rejected(self):
        message = HTTPRequest("GET", "https://example.com/?x=1&x=2", ())
        with self.assertRaisesRegex(ValueError, "Repeated query parameter"):
            prepare(message, Component("@query-param", (("name", "x"),)))

    def test_request_has_no_status(self):
        message = HTTPRequest("GET", "https://example.com", ())
        with self.assertRaisesRegex(ValueError, "Missing required component"):
            prepare(message, Component("@status"))
