import hmac
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from httpsign import HTTPRequest, HTTPResponse, InMemoryReplayCache, get_unverified_parameters, sign, verify

INVALID_KEY_IDS = (
    (None, TypeError),
    (5, TypeError),
    (b"key", TypeError),
    ("é", ValueError),
    ("key\n", ValueError),
    ("key\t", ValueError),
    ("key\x7f", ValueError),
)


@pytest.mark.parametrize("message", (HTTPRequest("GET", "https://example.com/", ()), HTTPResponse(200, ())))
@pytest.mark.parametrize("key_id, error", INVALID_KEY_IDS)
def test_sign_rejects_invalid_provider_key_id_before_digest_calculation(message, key_id, error):
    signer = Mock(key_id=key_id, algorithm="hmac-sha256")
    with patch("httpsign.signing._calculate_digest") as digest:
        with pytest.raises(error, match="Key ID") as exc:
            sign(message, signer)
    assert type(exc.value) is error
    digest.assert_not_called()
    signer.sign.assert_not_called()


@pytest.mark.parametrize("message", (HTTPRequest("GET", "https://example.com/", ()), HTTPResponse(200, ())))
@pytest.mark.parametrize("key_id, error", INVALID_KEY_IDS)
def test_verify_rejects_invalid_provider_key_id_before_parsing_signature(message, key_id, error):
    verifier = Mock(key_id=key_id, algorithm="hmac-sha256")
    cache = Mock()
    with patch("httpsign.verification._parse_signature_fields") as parse:
        with pytest.raises(error, match="Key ID") as exc:
            verify(message, verifier, replay_cache=cache)
    assert type(exc.value) is error
    parse.assert_not_called()
    verifier.verify.assert_not_called()
    cache.claim.assert_not_called()


@pytest.mark.parametrize("key_id", ("", " Alice ", 'a"b\\c', "~"))
def test_valid_provider_key_id_is_preserved(key_id):
    key = b"test key material"
    signer = Mock(key_id=key_id, algorithm="hmac-sha256")
    signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
    verifier = Mock(key_id=key_id, algorithm="hmac-sha256")
    verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
        hmac.digest(key, base, "sha256"), signature
    )
    message = HTTPRequest("GET", "https://example.com/", ())
    signed = replace(message, headers=sign(message, signer))
    assert get_unverified_parameters(signed).key_id == key_id
    result = verify(signed, verifier, replay_cache=InMemoryReplayCache())
    assert result.parameters.key_id == key_id
