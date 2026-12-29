import hmac
import pickle
from copy import copy, deepcopy
from dataclasses import FrozenInstanceError, asdict
from unittest.mock import Mock

import pytest

from httpsign import Component, SignatureParameters, VerificationResult, sign, verify
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_sign import SigningPolicy
from httpsign.policy_verify import VerificationPolicy


class TestVerificationResult:
    def test_verified_values_include_only_covered_components(self):
        method = Component("@method")
        present = Component("@query-param", (("name", "q"),))
        absent = Component("@query-param", (("name", "missing"),))
        empty = Component("x-empty")
        authorization = Component("authorization")
        unsigned = Component("x-unsigned")
        key = b"test key"
        signer = Mock(algorithm="hmac-sha256", key_id="key-a")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        verifier = Mock(algorithm="hmac-sha256", key_id="key-a")
        verifier.verify.side_effect = lambda base, sig: hmac.compare_digest(hmac.digest(key, base, "sha256"), sig)

        request = HTTPRequest(
            "GET",
            "https://example.com/?q=a+b",
            (
                HeaderField("X-Empty", " "),
                HeaderField("Authorization", "Bearer sensitive-token"),
                HeaderField("X-Unsigned", "not signed"),
            ),
        )
        headers = sign(
            request,
            signer,
            policy=SigningPolicy(
                required_components=(method, authorization),
                optional_components=(present, absent, empty),
                lifetime=20,
                require_nonce=False,
            ),
            label="custom",
        )
        result = verify(
            HTTPRequest(request.method, request.url, headers),
            verifier,
            policy=VerificationPolicy(
                required_components=(method,),
                required_if_present=(present, absent, empty),
                require_nonce=False,
            ),
            replay_cache=None,
            label=None,
        )

        assert result.label == "custom"
        assert tuple(result.components.items()) == (
            (method, "GET"),
            (authorization, "Bearer sensitive-token"),
            (present, "a%20b"),
            (empty, ""),
        )
        assert result.components.get(absent) is None
        assert result.components.get(unsigned) is None
        assert result.components.get(empty) == ""
        assert "sensitive-token" not in repr(result)
        assert "components=" not in repr(result)
        with pytest.raises(FrozenInstanceError):
            result.label = "changed"

    def test_result_can_be_copied_and_pickled(self):
        result = VerificationResult(
            "sig1",
            SignatureParameters(key_id="key-a"),
            {Component("@method"): "GET", Component("@query-param", (("name", "q"),)): "a%20b"},
        )

        assert copy(result) == result
        copied = deepcopy(result)
        assert copied == result
        assert copied.components is not result.components
        assert pickle.loads(pickle.dumps(result)) == result

    def test_result_is_not_hashable_or_convertible_with_asdict(self):
        result = VerificationResult("sig1", SignatureParameters(), {Component("@method"): "GET"})

        with pytest.raises(TypeError):
            hash(result)
        with pytest.raises(TypeError):
            asdict(result)
