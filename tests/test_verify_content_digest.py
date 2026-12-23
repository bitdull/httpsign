import hashlib
import hmac
from io import BytesIO
from unittest.mock import Mock, patch

import pytest
from http_sf import ser as http_sf_ser

from httpsign import sign, verify
from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.exceptions import ContentDigestError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import ReplayCache
from httpsign.verifier import Verifier

BODY = b"hello world"
SHA256 = hashlib.sha256(BODY).digest()
SHA512 = hashlib.sha512(BODY).digest()


def digest_header(members, name="Content-Digest"):
    return HeaderField(name, http_sf_ser(members))


class TestVerifyContentDigest:
    def check_digests(
        self,
        *headers,
        components=(Component("content-digest"),),
        required=None,
        conditional=(),
        algorithms=(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512),
        body=BODY,
        error=None,
        error_type=ContentDigestError,
        verifier_called=True,
    ):
        if required is None:
            required = components

        message = HTTPRequest(
            "POST",
            "https://example.com/",
            (
                *headers,
                HeaderField(
                    "Signature-Input",
                    http_sf_ser(
                        {
                            "sig1": (
                                [("@method", {}), *((c.name, dict(c.parameters)) for c in components)],
                                {"created": 1000, "expires": 1020, "nonce": "nonce-a", "keyid": "key-a"},
                            ),
                        }
                    ),
                ),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
            body,
        )
        original_headers = message.headers
        verifier = Mock(spec=Verifier, key_id="key-a", algorithm="ed25519")
        verifier.verify.return_value = True
        cache = Mock(spec=ReplayCache)
        cache.claim.return_value = True
        policy = VerificationPolicy(
            required_components=(Component("@method"), *required),
            required_if_present=conditional,
            content_digest_algorithms=algorithms,
        )
        with patch("httpsign.verification.time", return_value=1000):
            if error is None:
                assert verify(message, verifier, policy=policy, replay_cache=cache) is None
            else:
                with pytest.raises(error_type, match=error) as rejected:
                    verify(message, verifier, policy=policy, replay_cache=cache)
                assert type(rejected.value) is error_type

        if verifier_called:
            verifier.verify.assert_called_once()
        else:
            verifier.verify.assert_not_called()
        if error is None:
            cache.claim.assert_called_once_with("key-a", "nonce-a", expires_at=1024)
        else:
            assert cache.mock_calls == []
        assert message.headers is original_headers

    @pytest.mark.parametrize("algorithm, digest", (("sha-256", SHA256), ("sha-512", SHA512)))
    def test_either_approved_digest_is_sufficient(self, algorithm, digest):
        self.check_digests(digest_header({algorithm: digest}))

    @pytest.mark.parametrize(
        "members, algorithm",
        (
            ({"sha-256": b"wrong", "sha-512": SHA512}, "sha-256"),
            ({"sha-256": SHA256, "sha-512": b"wrong"}, "sha-512"),
        ),
    )
    def test_all_covered_approved_digests_must_match(self, members, algorithm):
        self.check_digests(
            digest_header({"sha-256": SHA256, "sha-512": SHA512}),
        )
        self.check_digests(
            digest_header(members),
            error=f"Content digest mismatch for algorithm {algorithm}",
        )

    def test_unknown_and_disallowed_values_not_used_for_verification(self):
        self.check_digests(
            digest_header({"sha-512": SHA512, "sha-256": b"wrong", "md5": b"unknown"}),
            algorithms=(DigestAlgorithm.SHA_512,),
        )

    @pytest.mark.parametrize(
        "members, algorithms",
        (
            ({"md5": b"unsupported"}, (DigestAlgorithm.SHA_512,)),
            ({"sha-256": SHA256}, (DigestAlgorithm.SHA_512,)),
        ),
    )
    def test_only_unsupported_or_disallowed_digests_rejected(self, members, algorithms):
        self.check_digests(
            digest_header(members),
            algorithms=algorithms,
            error="No covered Content-Digest algorithms",
        )

    def test_empty_covered_digest_rejected(self):
        self.check_digests(
            HeaderField("Content-Digest", ""),
            error="No covered Content-Digest algorithms",
        )

    def test_multiple_header_lines_and_member_parameters(self):
        self.check_digests(
            digest_header({"sha-256": (SHA256, {"example": True})}),
            digest_header({"sha-512": SHA512}, "content-digest"),
        )

    @pytest.mark.parametrize("parameters", ((), (("sf", True),), (("bs", True),)))
    def test_all_whole_field_coverage_variants(self, parameters):
        component = Component("content-digest", parameters)
        self.check_digests(
            digest_header({"sha-512": SHA512}),
            components=(component,),
        )
        self.check_digests(
            digest_header({"sha-512": b"wrong"}),
            components=(component,),
            error="Content digest mismatch",
        )

    def test_only_covered_dictionary_member_is_validated(self):
        component = Component("content-digest", (("key", "sha-512"),))
        self.check_digests(
            digest_header({"sha-256": b"unsigned and incorrect", "sha-512": SHA512}),
            components=(component,),
        )
        self.check_digests(
            digest_header({"sha-256": SHA256, "sha-512": b"wrong"}),
            components=(component,),
            error="Content digest mismatch for algorithm sha-512",
        )

    def test_unsigned_approved_member_cannot_satisfy_policy(self):
        component = Component("content-digest", (("key", "md5"),))
        self.check_digests(
            digest_header({"md5": b"unsupported", "sha-512": SHA512}),
            components=(component,),
            required=(),
            error="No covered Content-Digest algorithms",
        )

    def test_required_keyed_algorithm_must_be_permitted(self, subtests):
        component = Component("content-digest", (("key", "sha-256"),))
        whole_field = Component("content-digest")
        for required, conditional in (
            ((component,), ()),
            ((), (component,)),
        ):
            with subtests.test(required=required, conditional=conditional):
                self.check_digests(
                    digest_header({"sha-256": SHA256, "sha-512": SHA512}),
                    components=(component, whole_field),
                    required=required,
                    conditional=conditional,
                    algorithms=(DigestAlgorithm.SHA_512,),
                    error="Required Content-Digest algorithm not permitted",
                    error_type=ValueError,
                )

    def test_additional_unsupported_keyed_digest_can_be_ignored(self):
        approved = Component("content-digest", (("key", "sha-512"),))
        additional = Component("content-digest", (("key", "md5"),))
        self.check_digests(
            digest_header({"sha-512": SHA512, "md5": b"unsupported"}),
            components=(approved, additional),
            required=(approved,),
        )

    @pytest.mark.parametrize(
        "parameters, verifier_called",
        (
            ((), True),
            ((("sf", True),), False),
            ((("key", "sha-512"),), False),
        ),
    )
    def test_malformed_digest_field_rejected(self, parameters, verifier_called):
        self.check_digests(
            HeaderField("Content-Digest", "sha-512=:not valid!"),
            components=(Component("content-digest", parameters),),
            error=".*",
            verifier_called=verifier_called,
        )

    def test_duplicates_rejected(self, subtests):
        header = digest_header({"sha-512": SHA512})
        for headers in (
            (HeaderField(header.name, f"{header.value}, {header.value}"),),
            (header, header),
        ):
            with subtests.test(headers=headers):
                self.check_digests(*headers, error="Duplicate")

    @pytest.mark.parametrize("value", (123, "not bytes", True, [1, 2]))
    def test_digest_values_must_be_byte_sequences(self, value):
        self.check_digests(
            digest_header({"sha-512": SHA512, "unknown": value}),
            error="byte sequence",
        )

    def test_no_digest_coverage_skips_unsigned_digests_and_body(self):
        class UnreadableBody(BytesIO):
            def read(self, *args, **kwargs):
                raise AssertionError("Unsigned content must not be read for digest validation")

        with patch("httpsign.request_context._parse_content_digest") as parse:
            self.check_digests(
                HeaderField("Content-Digest", "malformed unsigned digest!"),
                components=(),
                body=UnreadableBody(BODY),
                algorithms=(),
            )
        parse.assert_not_called()

    def test_extra_covered_digest_not_required_by_policy_is_validated(self):
        self.check_digests(
            digest_header({"sha-512": b"wrong"}),
            required=(),
            error="Content digest mismatch",
        )

    def test_no_permitted_algorithms_rejects_extra_covered_digest(self):
        self.check_digests(
            digest_header({"sha-512": SHA512}),
            required=(),
            algorithms=(),
            error="No covered Content-Digest algorithms",
        )

    def test_absent_body_has_empty_digest(self):
        self.check_digests(
            digest_header({"sha-256": hashlib.sha256(b"").digest()}),
            body=None,
        )

    def test_binary_stream_position_preserved_on_success_and_failure(self):
        body = BytesIO(BODY)
        body.seek(3)
        self.check_digests(
            digest_header({"sha-256": SHA256, "sha-512": SHA512}),
            body=body,
        )
        assert body.tell() == 3
        self.check_digests(
            digest_header({"sha-512": b"wrong"}),
            body=body,
            error="Content digest mismatch",
        )
        assert body.tell() == 3

    def test_tampered_body_rejected_after_successful_cryptographic_verification(self):
        key = b"example test key"
        original = HTTPRequest("POST", "https://example.com/", (), BODY)
        signer = Mock(key_id="key-a", algorithm="hmac-sha256")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        with patch("httpsign.signing.time.time", return_value=1000):
            headers = sign(original, signer, nonce="nonce-a")
        tampered = HTTPRequest(original.method, original.url, headers, b"tampered content")
        verifier = Mock(spec=Verifier, key_id="key-a", algorithm="hmac-sha256")
        verifier.verify.side_effect = lambda base, signature: hmac.compare_digest(
            hmac.digest(key, base, "sha256"),
            signature,
        )
        cache = Mock(spec=ReplayCache)
        with patch("httpsign.verification.time", return_value=1000):
            with pytest.raises(ContentDigestError, match="Content digest mismatch"):
                verify(tampered, verifier, replay_cache=cache)

        (expected_base,) = signer.sign.call_args.args
        verifier.verify.assert_called_once_with(expected_base, hmac.digest(key, expected_base, "sha256"))
        assert cache.mock_calls == []

    def test_unsupported_body_stream_is_a_caller_error(self):
        class NonSeekableBody(BytesIO):
            def seekable(self):
                return False

        self.check_digests(
            digest_header({"sha-512": SHA512}),
            body=NonSeekableBody(BODY),
            error="Content digest requires a seekable binary stream",
            error_type=ValueError,
        )
