import hmac
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from httpsign import (
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    SigningPolicy,
    get_unverified_parameters,
    sign,
    verify,
)

INVALID_ALGORITHMS = (
    (None, TypeError),
    (5, TypeError),
    (b"algorithm", TypeError),
    ("", ValueError),
    ("é", ValueError),
    ("alg\n", ValueError),
    ("alg\t", ValueError),
    ("alg\x7f", ValueError),
)


@pytest.mark.parametrize("message", (HTTPRequest("GET", "https://example.com/", ()), HTTPResponse(200, ())))
@pytest.mark.parametrize("algorithm, error", INVALID_ALGORITHMS)
@pytest.mark.parametrize("include_alg", (True, False))
def test_sign_rejects_invalid_provider_algorithm_before_digest_calculation(message, algorithm, error, include_alg):
    signer = Mock(key_id="key-a", algorithm=algorithm)
    policy = SigningPolicy.default_request() if isinstance(message, HTTPRequest) else SigningPolicy.default_response()
    with patch("httpsign.signing._calculate_digest") as digest:
        with pytest.raises(error, match="Algorithm") as exc:
            sign(message, signer, policy=replace(policy, include_alg=include_alg))
    assert type(exc.value) is error
    digest.assert_not_called()
    signer.sign.assert_not_called()


@pytest.mark.parametrize("message", (HTTPRequest("GET", "https://example.com/", ()), HTTPResponse(200, ())))
@pytest.mark.parametrize("algorithm, error", INVALID_ALGORITHMS)
def test_verify_rejects_invalid_provider_algorithm_before_parsing_signature(message, algorithm, error):
    verifier = Mock(key_id="key-a", algorithm=algorithm)
    cache = Mock()
    with patch("httpsign.verification._parse_signature_fields") as parse:
        with pytest.raises(error, match="Algorithm") as exc:
            verify(message, verifier, replay_cache=cache)
    assert type(exc.value) is error
    parse.assert_not_called()
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


@pytest.mark.parametrize("include_alg", (True, False))
def test_custom_algorithm_identifier_supported(include_alg):
    key = b"test key material"
    signer = Mock(key_id="key-a", algorithm="custom-hmac")
    signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
    verifier = Mock(key_id="key-a", algorithm="custom-hmac")
    verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
        hmac.digest(key, base, "sha256"), signature
    )
    message = HTTPRequest("GET", "https://example.com/", ())
    policy = replace(SigningPolicy.default_request(), include_alg=include_alg)
    signed = replace(message, headers=sign(message, signer, policy=policy))
    expected = "custom-hmac" if include_alg else None
    assert get_unverified_parameters(signed).algorithm == expected
    assert verify(signed, verifier, replay_cache=InMemoryReplayCache()).parameters.algorithm == expected
