from unittest.mock import Mock, patch

from httpsign import HeaderField, HTTPRequest, sign
from httpsign.content_digest import _parse_content_digest
from httpsign.request_context import HTTPRequestContext, _parse_query_parameters, _parse_request_url
from httpsign.signature_base import _build_request_signature_base
from httpsign.signing import _sign_request
from httpsign.structured_fields import _parse_dictionary


def test_context_lazily_reads_one_request():
    message = HTTPRequest(
        "GET",
        "https://example.com/?q=&q=two",
        (HeaderField("X-Dict", " a=1 "), HeaderField("x-dict", "b=2")),
        b"body",
    )
    with (
        patch("httpsign.request_context._parse_request_url", wraps=_parse_request_url) as url_parser,
        patch("httpsign.request_context._parse_query_parameters", wraps=_parse_query_parameters) as query_parser,
        patch("httpsign.request_context._parse_dictionary", wraps=_parse_dictionary) as dictionary_parser,
    ):
        context = HTTPRequestContext(message)
        assert context.message is message
        assert context.method == message.method
        assert context.url == message.url
        assert context.body is message.body
        assert context.headers is message.headers
        assert context.header_values("X-Dict") == (" a=1 ", "b=2")
        assert context.header_values("missing") == ()
        url_parser.assert_not_called()
        query_parser.assert_not_called()
        dictionary_parser.assert_not_called()

        assert context.header_dictionary("X-Dict") == {"a": (1, {}), "b": (2, {})}
        assert context.header_dictionary("x-dict") == {"a": (1, {}), "b": (2, {})}
        dictionary_parser.assert_called_once()
        assert context.normalised_header_values("x-dict") == ("a=1", "b=2")

        assert context.query_parameter_values("q") == ("", "two")
        assert context.query_parameter_values("missing") == ()
        assert context.parsed_url.hostname == "example.com"
        url_parser.assert_called_once()
        query_parser.assert_called_once()


def test_sign_dispatch_receives_context_for_original_request():
    message = HTTPRequest("GET", "https://example.com/", ())
    signer = Mock()
    with patch("httpsign.signing._sign_request", autospec=True) as request:
        sign(message, signer)
        context = request.call_args.args[0]
        assert isinstance(context, HTTPRequestContext)
        assert context.message is message
        request.assert_called_once()


def test_sign_uses_new_context_for_generated_digest_headers():
    message = HTTPRequest("POST", "https://example.com/", (), b"body")
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.return_value = b"signature"
    with (
        patch("httpsign.signing.HTTPRequestContext", side_effect=HTTPRequestContext) as constructor,
        patch("httpsign.signing._build_request_signature_base", wraps=_build_request_signature_base) as builder,
    ):
        headers = sign(message, signer)
        assert constructor.call_count == 2
        assert constructor.call_args_list[0].args[0] is message
        replacement = constructor.call_args_list[1].args[0]
        assert replacement is not message
        assert replacement.body is message.body
        assert replacement.headers == headers[:-2]
        assert message.headers == ()
        assert builder.call_args.args[0].message is replacement


def test_content_digests_are_lazy_and_cached():
    message = HTTPRequest(
        "POST",
        "https://example.com/",
        (
            HeaderField("Content-Digest", "sha-256=:YWJj:"),
            HeaderField("content-digest", "sha-512=:eHl6:"),
        ),
        b"unvalidated body",
    )
    with patch("httpsign.request_context._parse_content_digest", wraps=_parse_content_digest) as parser:
        context = HTTPRequestContext(message)
        parser.assert_not_called()
        digests = context.content_digests
        assert digests == {"sha-256": (b"abc", {}), "sha-512": (b"xyz", {})}
        assert context.content_digests is digests
        parser.assert_called_once_with(message.headers)


def test_sign_does_not_modify_original_context_content_digests():
    message = HTTPRequest("POST", "https://example.com/", (), b"body")
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.return_value = b"signature"
    with patch("httpsign.signing._sign_request", wraps=_sign_request) as request:
        headers = sign(message, signer)
        original_context = request.call_args.args[0]
        assert original_context.content_digests == {}
        assert any(header.matches("Content-Digest") for header in headers)
