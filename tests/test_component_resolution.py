"""Regression tests for bounded, request-scoped component resolution."""

import hmac
from unittest.mock import Mock, patch

import pytest

from httpsign import (
    Component,
    HeaderField,
    HTTPRequest,
    PolicyViolationError,
    SigningPolicy,
    VerificationPolicy,
    sign,
    verify,
)
from httpsign.request_components import _request_component_available
from httpsign.request_context import _parse_query_parameters
from httpsign.structured_fields import _parse_dictionary


def backends():
    key = b"test key"
    signer = Mock(key_id="example", algorithm="hmac-sha256")
    signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
    verifier = Mock(key_id="example", algorithm="hmac-sha256")
    verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
        hmac.digest(key, base, "sha256"), signature
    )
    return signer, verifier


@pytest.mark.parametrize("count", (2, 48, 256))
def test_dictionary_and_query_parsed_once_per_operation(count):
    dictionary_components = tuple(Component("x-dict", (("key", f"k{i}"),)) for i in range(count))
    query_components = tuple(Component("@query-param", (("name", f"q{i}"),)) for i in range(count))
    components = (Component("@method"), *dictionary_components, *query_components)
    signing_policy = SigningPolicy(required_components=components, lifetime=20, require_nonce=False)
    verification_policy = VerificationPolicy(
        required_components=(Component("@method"),),
        required_if_present=(dictionary_components[0], query_components[0]),
        require_nonce=False,
        max_components=len(components),
    )
    query = "&".join(f"q{i}=value+{i}" for i in range(count))
    headers = (
        HeaderField("X-Dict", ", ".join(f"k{i}={i}" for i in range(count // 2))),
        HeaderField("x-dict", ", ".join(f"k{i}={i}" for i in range(count // 2, count))),
    )
    message = HTTPRequest("GET", f"https://example.com/?{query}", headers)
    signer, verifier = backends()

    with (
        patch("httpsign.request_context._parse_dictionary", wraps=_parse_dictionary) as dictionary,
        patch("httpsign.request_context._parse_query_parameters", wraps=_parse_query_parameters) as query_parser,
    ):
        signed_headers = sign(message, signer, policy=signing_policy)
        dictionary.assert_called_once()
        query_parser.assert_called_once()

        received = HTTPRequest(message.method, message.url, signed_headers)
        verify(received, verifier, replay_cache=None, policy=verification_policy)
        assert dictionary.call_count == 2
        assert query_parser.call_count == 2

    # Cryptographic reconstruction must use precisely the signer's base.
    assert verifier.verify.call_args.args[0] == signer.sign.call_args.args[0]


def test_keyed_and_strict_dictionary_coverage_share_parsed_members():
    components = (
        Component("repr-digest", (("key", "sha-256"),)),
        Component("repr-digest", (("sf", True),)),
        Component("repr-digest", (("key", "sha-512"),)),
    )
    message = HTTPRequest(
        "GET", "https://example.com/", (HeaderField("Repr-Digest", "sha-256=:YWJj:, sha-512=:eHl6:"),)
    )
    signer, _ = backends()
    with patch("httpsign.request_context._parse_dictionary", wraps=_parse_dictionary) as dictionary:
        sign(message, signer, policy=SigningPolicy(required_components=components))
    dictionary.assert_called_once()
    assert b'"repr-digest";key="sha-256": :YWJj:\n' in signer.sign.call_args.args[0]
    assert b'"repr-digest";sf: sha-256=:YWJj:, sha-512=:eHl6:\n' in signer.sign.call_args.args[0]


def test_keyed_availability_and_base_use_same_normalised_values():
    components = (
        Component("x-dict", (("key", "a"),)),
        Component("x-dict", (("key", "b"),)),
    )
    message = HTTPRequest("GET", "https://example.com/", (HeaderField("X-Dict", " a=1,\r\n b=2 "),))
    signer, verifier = backends()
    headers = sign(
        message, signer, policy=SigningPolicy(required_components=components, lifetime=20, require_nonce=False)
    )
    verify(
        HTTPRequest(message.method, message.url, headers),
        verifier,
        replay_cache=None,
        policy=VerificationPolicy(required_components=components, require_nonce=False),
    )
    assert b'"x-dict";key="a": 1\n"x-dict";key="b": 2\n' in signer.sign.call_args.args[0]


def test_caches_are_scoped_to_the_current_operation():
    components = (
        Component("x-dict", (("key", "a"),)),
        Component("@query-param", (("name", "q"),)),
    )
    policy = SigningPolicy(required_components=components)
    signer, _ = backends()
    for value in (1, 2):
        message = HTTPRequest("GET", f"https://example.com/?q={value}", (HeaderField("X-Dict", f"a={value}"),))
        sign(message, signer, policy=policy)
        base = signer.sign.call_args.args[0]
        assert f'"x-dict";key="a": {value}\n"@query-param";name="q": {value}\n'.encode("ascii") in base


@pytest.mark.parametrize("count", (64, 65))
def test_default_component_limit_rejects_before_resolution(count):
    components = (Component("@method"), *(Component("x-dict", (("key", f"k{i}"),)) for i in range(count - 1)))
    message = HTTPRequest(
        "GET",
        "https://example.com/",
        (HeaderField("X-Dict", ", ".join(f"k{i}={i}" for i in range(count - 1))),),
    )
    signer, verifier = backends()
    headers = sign(
        message, signer, policy=SigningPolicy(required_components=components, lifetime=20, require_nonce=False)
    )
    received = HTTPRequest(message.method, message.url, headers)
    policy = VerificationPolicy(required_components=(Component("@method"),), require_nonce=False)

    with patch("httpsign.verification._request_component_available", wraps=_request_component_available) as available:
        if count > policy.max_components:
            with pytest.raises(PolicyViolationError, match="Signature covers more than 64 components"):
                verify(received, verifier, replay_cache=None, policy=policy)
            available.assert_not_called()
            verifier.verify.assert_not_called()
        else:
            verify(received, verifier, replay_cache=None, policy=policy)
            assert available.call_count == count

    # Applications can explicitly permit larger legitimate signatures.
    larger_policy = VerificationPolicy(
        required_components=(Component("@method"),), require_nonce=False, max_components=count
    )
    verify(received, verifier, replay_cache=None, policy=larger_policy)


def test_uncovered_fields_and_raw_query_are_not_parsed():
    message = HTTPRequest("GET", "https://example.com/?q=%FF", (HeaderField("X-Dict", "bad dictionary!"),))
    signer, verifier = backends()
    components = (Component("@method"), Component("@query"))
    with (
        patch("httpsign.request_context._parse_dictionary") as dictionary,
        patch("httpsign.request_context._parse_query_parameters") as query_parser,
    ):
        headers = sign(
            message, signer, policy=SigningPolicy(required_components=components, lifetime=20, require_nonce=False)
        )
        verify(
            HTTPRequest(message.method, message.url, headers),
            verifier,
            replay_cache=None,
            policy=VerificationPolicy(required_components=components, require_nonce=False),
        )
        dictionary.assert_not_called()
        query_parser.assert_not_called()
