from unittest.mock import Mock, patch

import pytest
from http_sf import Token as HttpSfToken
from http_sf import ser as http_sf_ser

from httpsign import VerificationResult, verify
from httpsign.component import Component
from httpsign.exceptions import PolicyViolationError, SignatureFormatError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import ReplayCache
from httpsign.verifier import Verifier


class TestVerifyMetadata:
    def check_metadata(
        self, *, changes=None, policy_options=None, error=None, now=1000, error_type=PolicyViolationError
    ):
        parameters = {
            "created": 1000,
            "expires": 1020,
            "nonce": "nonce-a",
            "keyid": "key-a",
            "alg": "ed25519",
            "tag": "app",
        }
        for name, value in (changes or {}).items():
            if value is None:
                parameters.pop(name, None)
            else:
                parameters[name] = value

        message = HTTPRequest(
            "GET",
            "https://example.com/",
            (
                HeaderField(
                    "Signature-Input",
                    http_sf_ser(
                        {
                            "sig1": ([("@method", {})], parameters),
                        }
                    ),
                ),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
        )
        policy = VerificationPolicy(
            required_components=(Component("@method"),),
            **(policy_options or {}),
        )
        verifier = Mock(spec=Verifier, key_id="key-a", algorithm="ed25519")
        verifier.verify.return_value = True
        cache = Mock(spec=ReplayCache)
        cache.claim.return_value = True

        with patch("httpsign.verification.time", return_value=now):
            if error is None:
                assert isinstance(verify(message, verifier, policy=policy, replay_cache=cache), VerificationResult)
            else:
                with pytest.raises(error_type, match=error):
                    verify(message, verifier, policy=policy, replay_cache=cache)

        if error is None:
            verifier.verify.assert_called_once()
        else:
            assert verifier.mock_calls == []
        if error is None and "nonce" in parameters:
            cache.claim.assert_called_once()
        else:
            assert cache.mock_calls == []

    def test_valid_metadata(self):
        self.check_metadata(policy_options={"require_alg": True, "tag": "app"})

    @pytest.mark.parametrize(
        "name, options",
        (
            ("created", {}),
            ("expires", {}),
            ("nonce", {}),
            ("keyid", {}),
            ("alg", {"require_alg": True}),
            ("tag", {"tag": "app"}),
        ),
    )
    def test_required_parameters(self, name, options):
        self.check_metadata(
            changes={name: None},
            policy_options=options,
            error=f"Missing required signature parameter: {name}",
        )

    def test_optional_parameters_can_be_absent(self):
        self.check_metadata(
            changes=dict.fromkeys(("created", "expires", "nonce", "keyid", "alg", "tag")),
            policy_options={
                "require_created": False,
                "require_expires": False,
                "max_age": None,
                "require_nonce": False,
                "require_keyid": False,
            },
        )

    def test_default_policy_does_not_require_alg_or_tag(self):
        self.check_metadata(changes={"alg": None, "tag": None})

    @pytest.mark.parametrize("name", ("created", "expires"))
    @pytest.mark.parametrize("value", (True, "1000", 1000.5, HttpSfToken("timestamp")))
    def test_timestamp_types_checked_even_if_not_required(self, name, value):
        self.check_metadata(
            changes={name: value},
            policy_options={
                "require_created": False,
                "require_expires": False,
                "max_age": None,
                "require_nonce": False,
            },
            error=f"{name} must be an integer",
            error_type=SignatureFormatError,
        )

    @pytest.mark.parametrize("name", ("nonce", "keyid", "alg", "tag"))
    @pytest.mark.parametrize("value", (True, 123, HttpSfToken("value"), b"abc"))
    def test_string_types_checked_even_if_not_required(self, name, value):
        self.check_metadata(
            changes={name: value},
            policy_options={"require_nonce": False, "require_keyid": False},
            error=f"{name} must be a string",
            error_type=SignatureFormatError,
        )

    def test_future_created_clock_skew_boundary(self):
        self.check_metadata(changes={"created": 1004})
        self.check_metadata(changes={"created": 1005}, error="created in the future")

    def test_optional_created_still_checked_when_present(self):
        self.check_metadata(
            changes={"created": 1005},
            policy_options={"require_created": False, "max_age": None},
            error="created in the future",
        )

    def test_maximum_age_clock_skew_boundary(self):
        self.check_metadata(changes={"created": 976})
        self.check_metadata(changes={"created": 975}, error="exceeds maximum age")

    def test_maximum_age_optional(self):
        self.check_metadata(
            changes={"created": 100},
            policy_options={"max_age": None},
        )

    def test_maximum_age_applies_without_expires(self):
        self.check_metadata(
            changes={"created": 975, "expires": None},
            policy_options={"require_expires": False},
            error="exceeds maximum age",
        )

    def test_expiry_clock_skew_boundary(self):
        self.check_metadata(changes={"created": 990, "expires": 996})
        self.check_metadata(changes={"created": 990, "expires": 995}, error="has expired")

    def test_optional_expiry_still_checked_when_present(self):
        self.check_metadata(
            changes={"created": 990, "expires": 995},
            policy_options={"require_expires": False},
            error="has expired",
        )

    @pytest.mark.parametrize("expires", (999, 1000))
    def test_expires_must_be_later_than_created(self, expires):
        self.check_metadata(changes={"expires": expires}, error="expires must be later than created")

    @pytest.mark.parametrize(
        "changes, error",
        (
            ({"created": 1001}, "created in the future"),
            ({"created": 979}, "exceeds maximum age"),
            ({"created": 990, "expires": 999}, "has expired"),
        ),
    )
    def test_zero_clock_skew(self, changes, error):
        options = {"clock_skew": 0}
        self.check_metadata(changes={"created": 980, "expires": 1000}, policy_options=options)
        self.check_metadata(changes=changes, policy_options=options, error=error)

    def test_keyid_must_match_even_if_optional(self):
        self.check_metadata(changes={"keyid": "other"}, error="keyid does not match")
        self.check_metadata(
            changes={"keyid": "other"},
            policy_options={"require_keyid": False},
            error="keyid does not match",
        )

    @pytest.mark.parametrize("required", (False, True))
    def test_algorithm_must_match_even_if_optional(self, required):
        self.check_metadata(
            changes={"alg": "rsa-pss-sha512"},
            policy_options={"require_alg": required},
            error="alg does not match",
        )

    def test_tag_must_match_configured_tag(self):
        self.check_metadata(policy_options={"tag": "app"})
        self.check_metadata(policy_options={"tag": "other"}, error="tag does not match")

    def test_empty_configured_tag_is_not_missing(self):
        self.check_metadata(changes={"tag": ""}, policy_options={"tag": ""})
        self.check_metadata(
            changes={"tag": None},
            policy_options={"tag": ""},
            error="Missing required signature parameter: tag",
        )

    @pytest.mark.parametrize("required", (False, True))
    def test_empty_nonce_rejected_even_if_optional(self, required):
        self.check_metadata(
            changes={"nonce": ""},
            policy_options={"require_nonce": required},
            error="nonce must not be empty",
        )

    def test_extension_parameters_permitted(self):
        self.check_metadata(changes={"extension": 42})
