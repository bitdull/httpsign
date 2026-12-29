from unittest.mock import Mock

import pytest

from httpsign import sign
from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_sign import SigningPolicy


def prepare(message, *required, optional=(), algorithms=()):
    policy = SigningPolicy(
        required_components=required,
        optional_components=optional,
        content_digest_algorithms=algorithms,
    )
    signer = Mock(algorithm="ed25519", key_id="test-key")
    signer.sign.return_value = b"test signature"
    return sign(message, signer, policy=policy)


class TestComponentPresence:
    def test_required_header_present_even_if_empty(self):
        message = HTTPRequest("GET", "https://example.com", (HeaderField("X-Test", ""),))
        prepare(message, Component("x-test"))

    def test_required_header_missing(self):
        message = HTTPRequest("GET", "https://example.com", ())
        with pytest.raises(ValueError, match="Missing required component"):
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
        with pytest.raises(ValueError, match="Missing required component"):
            prepare(HTTPRequest("GET", "https://example.com", headers), Component("x-dict", (("key", "c"),)))
        prepare(
            HTTPRequest("GET", "https://example.com", headers),
            Component("@method"),
            optional=(Component("x-dict", (("key", "c"),)),),
        )

    def test_required_digest_member_checked_after_generation(self):
        message = HTTPRequest("POST", "https://example.com", (), b"hello")
        prepare(
            message,
            Component("content-digest", (("key", "sha-512"),)),
            algorithms=(DigestAlgorithm.SHA_512,),
        )
        with pytest.raises(ValueError, match="Missing required component"):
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
        with pytest.raises(ValueError, match="Missing required component"):
            prepare(HTTPRequest("GET", url, ()), Component("@query-param", (("name", "absent"),)))

    @pytest.mark.parametrize(
        "name, query_name",
        (
            ("user%20id", "user+id"),
            ("user%20id", "user%20id"),
            ("fa%C3%A7ade", "fa%c3%a7ade"),
            ("a%7Eb", "a~b"),
            ("A%2FB", "A%2fB"),
            ("", ""),
        ),
    )
    def test_optional_query_parameter_uses_canonical_name(self, name, query_name):
        message = HTTPRequest("GET", f"https://example.com/?{query_name}=1", ())
        component = Component("@query-param", (("name", name),))
        headers = prepare(message, Component("@method"), optional=(component,))
        assert f'"@query-param";name="{name}"' in headers[-2].value

    def test_repeated_named_query_parameter_rejected(self):
        message = HTTPRequest("GET", "https://example.com/?x=1&x=2", ())
        with pytest.raises(ValueError, match="Repeated query parameter"):
            prepare(message, Component("@query-param", (("name", "x"),)))

    @pytest.mark.parametrize("query", ("x=%FF", "%FE=1", "x=1&bad=%C3"))
    @pytest.mark.parametrize("required", (True, False))
    def test_invalid_utf8_query_parameters_rejected(self, query, required):
        message = HTTPRequest("GET", f"https://example.com/?{query}", ())
        component = Component("@query-param", (("name", "x"),))
        with pytest.raises(ValueError, match="Query parameters must be valid UTF-8"):
            if required:
                prepare(message, component)
            else:
                prepare(message, Component("@method"), optional=(component,))

    def test_whole_query_preserves_raw_percent_encoded_octets(self):
        prepare(HTTPRequest("GET", "https://example.com/?x=%FF", ()), Component("@query"))

    def test_request_has_no_status(self):
        message = HTTPRequest("GET", "https://example.com", ())
        with pytest.raises(ValueError, match="Missing required component"):
            prepare(message, Component("@status"))
