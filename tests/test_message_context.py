from unittest.mock import Mock, patch

import pytest

from httpsign import Component, HeaderField, HTTPRequest, HTTPResponse, SigningPolicy, sign
from httpsign.content_digest import _parse_content_digest
from httpsign.message_context import (
    HTTPRequestContext,
    HTTPResponseContext,
    _parse_query_parameters,
    _parse_request_url,
)
from httpsign.signature_base import _build_signature_base
from httpsign.signing import _create_message_context
from httpsign.structured_fields import _parse_dictionary


def test_context_lazily_reads_one_request():
    message = HTTPRequest(
        "GET",
        "https://example.com/?q=&q=two",
        (HeaderField("X-Dict", " a=1 "), HeaderField("x-dict", "b=2")),
        b"body",
    )
    with (
        patch("httpsign.message_context._parse_request_url", wraps=_parse_request_url) as url_parser,
        patch("httpsign.message_context._parse_query_parameters", wraps=_parse_query_parameters) as query_parser,
        patch("httpsign.message_context._parse_dictionary", wraps=_parse_dictionary) as dictionary_parser,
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


@pytest.mark.parametrize(
    "raw, normalised",
    (
        ("a \r\n b", "a b"),
        ("a\t  \r\n\t b", "a b"),
        ("\r\n foo", "foo"),
        ("foo\r\n ", "foo"),
        ("\r\n ", ""),
        ("a\r\n b\r\n c", "a b c"),
        ("a  b", "a  b"),
        ("a" + " " * 100_000 + "\r\n b", "a b"),
        ("a" + " " * 100_000 + "b", "a" + " " * 100_000 + "b"),
    ),
    ids=(
        "space-before-fold",
        "tabs-before-fold",
        "leading-fold",
        "trailing-fold",
        "empty-folded-value",
        "multiple-folds",
        "internal-spaces",
        "long-space-run-with-fold",
        "long-space-run-without-fold",
    ),
)
def test_header_normalisation(raw, normalised):
    message = HTTPRequest("GET", "https://example.com/", (HeaderField("X-Test", raw),))
    assert HTTPRequestContext(message).normalised_header_values("x-test") == (normalised,)


@pytest.mark.parametrize("raw", ("a\r\nb", "a\nb", "a\rb", "a\r\n", "a\x00b"))
def test_invalid_header_control_characters_rejected(raw):
    message = HTTPRequest("GET", "https://example.com/", (HeaderField("X-Test", raw),))
    with pytest.raises(ValueError, match="Invalid HTTP field value"):
        HTTPRequestContext(message).normalised_header_values("x-test")


def test_sign_uses_context_for_original_request():
    message = HTTPRequest("GET", "https://example.com/", ())
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.return_value = b"signature"
    policy = SigningPolicy(required_components=(Component("@method"),))
    with patch("httpsign.signing._build_signature_base", wraps=_build_signature_base) as builder:
        sign(message, signer, policy=policy)
        context = builder.call_args.args[0]
        assert isinstance(context, HTTPRequestContext)
        assert context.message is message
        builder.assert_called_once()


def test_sign_uses_new_context_for_generated_digest_headers():
    message = HTTPRequest("POST", "https://example.com/", (), b"body")
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.return_value = b"signature"
    with (
        patch("httpsign.signing._create_message_context", wraps=_create_message_context) as constructor,
        patch("httpsign.signing._build_signature_base", wraps=_build_signature_base) as builder,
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
    with patch("httpsign.message_context._parse_content_digest", wraps=_parse_content_digest) as parser:
        context = HTTPRequestContext(message)
        parser.assert_not_called()
        digests = context.content_digests
        assert digests == {"sha-256": (b"abc", {}), "sha-512": (b"xyz", {})}
        assert context.content_digests is digests
        parser.assert_called_once_with(("sha-256=:YWJj:", "sha-512=:eHl6:"))


def test_sign_does_not_modify_original_context_content_digests():
    message = HTTPRequest("POST", "https://example.com/", (), b"body")
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.return_value = b"signature"
    original_context = HTTPRequestContext(message)
    with patch(
        "httpsign.signing._create_message_context",
        side_effect=lambda m: original_context if m is message else _create_message_context(m),
    ):
        headers = sign(message, signer)
        assert original_context.content_digests == {}
        assert any(header.matches("Content-Digest") for header in headers)


def test_response_context_keeps_request_and_response_caches_separate():
    request = HTTPRequest("GET", "https://example.com/", (HeaderField("X-Dict", "a=1"),))
    response = HTTPResponse(200, (HeaderField("X-Dict", "a=2"),), request=request)

    with patch("httpsign.message_context._parse_dictionary", wraps=_parse_dictionary) as parser:
        context = HTTPResponseContext(response)
        assert context.message is response
        assert context.status_code == 200
        parser.assert_not_called()
        assert context.header_dictionary("x-dict") == {"a": (2, {})}
        original_request = context.request
        assert original_request is not None
        assert original_request.message is request
        assert context.request is original_request
        assert original_request.header_dictionary("X-Dict") == {"a": (1, {})}
        assert context.header_dictionary("X-Dict") == {"a": (2, {})}
        assert original_request.header_dictionary("x-dict") == {"a": (1, {})}
        assert parser.call_count == 2


def test_sign_response_uses_replacement_context_for_generated_digest():
    request = HTTPRequest("GET", "https://example.com/", ())
    response = HTTPResponse(200, (), b"body", request)
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.return_value = b"signature"
    with (
        patch("httpsign.signing._create_message_context", wraps=_create_message_context) as constructor,
        patch("httpsign.signing._build_signature_base", wraps=_build_signature_base) as builder,
    ):
        headers = sign(response, signer)
        assert constructor.call_count == 2
        replacement = constructor.call_args_list[1].args[0]
        assert isinstance(replacement, HTTPResponse)
        assert replacement.request is request
        assert replacement.headers == headers[:-2]
        assert replacement.body is response.body
        assert response.headers == ()
        assert builder.call_args.args[0].message is replacement
