import pytest

from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.policy_verify import VerificationPolicy


class TestVerificationPolicy:
    def policy(self, **kwargs):
        return VerificationPolicy(**({"required_components": (Component("@method"),)} | kwargs))

    def test_defaults(self):
        policy = self.policy()
        assert policy.require_expires
        assert policy.max_age == 20
        assert policy.clock_skew == 4

    def test_component_tuples(self, subtests):
        for name in ("required_components", "required_if_present"):
            for value in ([], (None,), ("@method",)):
                with subtests.test(name=name, value=value):
                    with pytest.raises(ValueError):
                        self.policy(**{name: value})
        with pytest.raises(ValueError, match="At least one required component"):
            self.policy(required_components=())

    @pytest.mark.parametrize(
        "required, conditional",
        (
            ((Component("@method"), Component("@method")), ()),
            ((Component("@method"),), (Component("content-type"), Component("Content-Type"))),
            ((Component("@method"),), (Component("@method"),)),
            (
                (Component("example", (("sf", True), ("key", "item"))),),
                (Component("example", (("key", "item"), ("sf", True))),),
            ),
        ),
    )
    def test_duplicate_components(self, required, conditional):
        with pytest.raises(ValueError, match="Duplicate component"):
            self.policy(required_components=required, required_if_present=conditional)

    def test_distinct_component_parameters(self):
        self.policy(
            required_components=(Component("example", (("key", "a"),)),),
            required_if_present=(Component("example", (("key", "b"),)),),
        )

    @pytest.mark.parametrize(
        "name",
        (
            "require_created",
            "require_expires",
            "require_nonce",
            "require_keyid",
            "require_alg",
        ),
    )
    @pytest.mark.parametrize("value", (0, 1, None, "true"))
    def test_require_flags_must_be_booleans(self, name, value):
        with pytest.raises(ValueError, match=f"{name} must be a boolean"):
            self.policy(**{name: value})

    @pytest.mark.parametrize("value", (0, -1, 1.5, True, "20"))
    def test_invalid_max_age(self, value):
        with pytest.raises(ValueError, match="max_age must be"):
            self.policy(max_age=value)

    @pytest.mark.parametrize("value", (0, -1, 1.5, True, None, "64"))
    def test_invalid_component_limit(self, value):
        with pytest.raises(ValueError, match="max_components must be a positive integer"):
            self.policy(max_components=value)

    def test_required_coverage_cannot_exceed_limit(self):
        with pytest.raises(ValueError, match="Required components exceed max_components"):
            self.policy(required_components=(Component("@method"), Component("@path")), max_components=1)

    def test_max_age_requires_created(self):
        with pytest.raises(ValueError, match="max_age requires require_created"):
            self.policy(require_created=False)
        self.policy(require_created=False, max_age=None)

    @pytest.mark.parametrize("value", (-1, 1.5, True, None, "4"))
    def test_clock_skew(self, value):
        self.policy(clock_skew=0)
        self.policy(clock_skew=30)
        with pytest.raises(ValueError, match="clock_skew must be"):
            self.policy(clock_skew=value)

    def test_replay_protection_requires_bounded_validity_window(self):
        with pytest.raises(ValueError, match="Replay protection requires"):
            self.policy(max_age=None, require_expires=False)
        self.policy(max_age=20, require_expires=False)
        self.policy(max_age=None, require_expires=True)
        self.policy(max_age=None, require_expires=False, require_nonce=False)

    def test_tag(self, subtests):
        for value in (None, "", "example tag", " ~"):
            with subtests.test(value=value):
                self.policy(tag=value)
        for value in ("a\nb", "é", "\x7f", 123):
            with subtests.test(value=value):
                with pytest.raises(ValueError, match="Invalid signature tag"):
                    self.policy(tag=value)

    @pytest.mark.parametrize(
        "value",
        (
            [DigestAlgorithm.SHA_256],
            ("sha-256",),
            (DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_256),
        ),
    )
    def test_content_digest_algorithms(self, value):
        self.policy(content_digest_algorithms=())
        self.policy(content_digest_algorithms=(DigestAlgorithm.SHA_256,))
        with pytest.raises(ValueError):
            self.policy(content_digest_algorithms=value)

    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    @pytest.mark.parametrize(
        "component",
        (
            Component("content-digest"),
            Component("content-digest", (("key", "sha-256"),)),
        ),
    )
    def test_content_digest_coverage_requires_algorithm(self, name, component):
        with pytest.raises(ValueError, match="Content-Digest coverage requires"):
            self.policy(
                **{name: (component,)},
                content_digest_algorithms=(),
            )

    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    @pytest.mark.parametrize("key", ("sha-512", "md5"))
    def test_required_keyed_algorithm_must_be_permitted_at_construction(self, name, key):
        component = Component("content-digest", (("key", key),))
        with pytest.raises(ValueError, match="Required Content-Digest algorithm not permitted"):
            self.policy(
                **{name: (component,)},
                content_digest_algorithms=(DigestAlgorithm.SHA_256,),
            )

    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    def test_required_keyed_algorithm_is_permitted(self, name):
        component = Component("content-digest", (("key", "sha-256"),))
        self.policy(
            **{name: (component,)},
            content_digest_algorithms=(DigestAlgorithm.SHA_256,),
        )

    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    def test_unknown_structured_field_type_rejected(self, name):
        component = Component("x-unregistered", (("sf", True),))
        with pytest.raises(ValueError, match="Unknown Structured Field type"):
            self.policy(**{name: (component,)})

    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    @pytest.mark.parametrize(
        "component",
        (
            Component("priority", (("sf", True),)),
            Component("sf-date", (("sf", True),)),
            Component("accept", (("sf", True),)),
            Component("content-digest", (("sf", True),)),
            Component("x-unregistered", (("sf", True), ("key", "item"))),
            Component("x-unregistered", (("key", "item"),)),
            Component("priority", (("key", "u"),)),
            Component("priority", (("sf", True), ("key", "u"))),
        ),
    )
    def test_supported_structured_field_components(self, name, component):
        self.policy(**{name: (component,)})

    @pytest.mark.parametrize("name", ("required_components", "required_if_present"))
    @pytest.mark.parametrize("field", ("cache-status", "x-content-type-options"))
    @pytest.mark.parametrize("strict", (False, True))
    def test_key_requires_dictionary_field(self, name, field, strict):
        parameters = (("key", "item"),)
        if strict:
            parameters += (("sf", True),)
        component = Component(field, parameters)
        with pytest.raises(ValueError, match="key requires a Dictionary Structured Field"):
            self.policy(**{name: (component,)})
