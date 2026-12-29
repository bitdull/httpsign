from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.policy_sign import SigningPolicy
from httpsign.policy_verify import VerificationPolicy


class TestDefaultRequestPolicy:
    def test_signing_alias(self):
        assert SigningPolicy.default_request() == SigningPolicy.default_request_v1()

    def test_verification_alias(self):
        assert VerificationPolicy.default_request() == VerificationPolicy.default_request_v1()

    def test_signing_v1_settings(self):
        policy = SigningPolicy.default_request_v1()
        assert policy == SigningPolicy(
            required_components=(
                Component("@method"),
                Component("@scheme"),
                Component("@authority"),
                Component("@path"),
                Component("@query"),
                Component("content-digest"),
            ),
            optional_components=(
                Component("content-type"),
                Component("content-encoding"),
                Component("authorization"),
            ),
            lifetime=20,
            require_nonce=True,
            include_alg=True,
            tag=None,
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )

    def test_verification_v1_settings(self):
        policy = VerificationPolicy.default_request_v1()
        assert policy == VerificationPolicy(
            required_components=(
                Component("@method"),
                Component("@scheme"),
                Component("@authority"),
                Component("@path"),
                Component("@query"),
                Component("content-digest"),
            ),
            required_if_present=(
                Component("content-type"),
                Component("content-encoding"),
                Component("authorization"),
            ),
            require_created=True,
            require_expires=True,
            max_components=64,
            max_age=20,
            clock_skew=4,
            require_nonce=True,
            require_keyid=True,
            require_alg=False,
            tag=None,
            content_digest_algorithms=(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512),
        )

    def test_v1_policies_are_compatible(self):
        signing = SigningPolicy.default_request_v1()
        verification = VerificationPolicy.default_request_v1()
        assert signing.required_components == verification.required_components
        assert signing.optional_components == verification.required_if_present
        assert signing.lifetime == verification.max_age
        assert signing.require_nonce == verification.require_nonce
        assert signing.tag == verification.tag
        assert set(signing.content_digest_algorithms) <= set(verification.content_digest_algorithms)


class TestDefaultResponsePolicy:
    def test_verification_alias(self):
        assert VerificationPolicy.default_response() == VerificationPolicy.default_response_v1()

    def test_verification_v1_settings(self):
        assert VerificationPolicy.default_response_v1() == VerificationPolicy(
            required_components=(Component("@status"), Component("content-digest")),
            required_if_present=(Component("content-type"), Component("content-encoding")),
            require_created=True,
            require_expires=True,
            max_components=64,
            max_age=20,
            clock_skew=4,
            require_nonce=True,
            require_keyid=True,
            require_alg=False,
            tag=None,
            content_digest_algorithms=(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512),
        )

    def test_v1_policies_are_compatible(self):
        signing = SigningPolicy.default_response_v1()
        verification = VerificationPolicy.default_response_v1()
        assert signing.required_components == verification.required_components
        assert signing.optional_components == verification.required_if_present
        assert signing.lifetime == verification.max_age
        assert signing.require_nonce == verification.require_nonce
        assert signing.tag == verification.tag
        assert set(signing.content_digest_algorithms) <= set(verification.content_digest_algorithms)
