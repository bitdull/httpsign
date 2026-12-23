import pytest

from httpsign import Component, DigestAlgorithm, SigningPolicy


class TestSigningPolicy:
    def policy(self, **kwargs):
        return SigningPolicy(**({"required_components": (Component("@method"),)} | kwargs))

    @pytest.mark.parametrize("name", ("required_components", "optional_components"))
    @pytest.mark.parametrize("components", ([], [Component("@method")]))
    def test_component_collections_must_be_tuples(self, name, components):
        with pytest.raises(ValueError, match=f"{name} must be a tuple"):
            self.policy(**{name: components})

    @pytest.mark.parametrize("name", ("required_components", "optional_components"))
    @pytest.mark.parametrize("components", ((None,), ("@method",)))
    def test_components_must_be_component_instances(self, name, components):
        with pytest.raises(ValueError, match=f"{name} must contain only Component instances"):
            self.policy(**{name: components})

    def test_empty_required_components_rejected(self):
        with pytest.raises(ValueError, match="At least one required component"):
            self.policy(required_components=())

    @pytest.mark.parametrize("name", ("require_nonce", "include_alg"))
    @pytest.mark.parametrize("value", (0, 1, None, "true"))
    def test_boolean_configuration(self, name, value):
        with pytest.raises(ValueError, match=f"{name} must be a boolean"):
            self.policy(**{name: value})

    def test_digest_algorithms_must_be_a_tuple(self):
        with pytest.raises(ValueError, match="content_digest_algorithms must be a tuple"):
            self.policy(content_digest_algorithms=[DigestAlgorithm.SHA_512])

    @pytest.mark.parametrize("algorithms", (("sha-512",), (DigestAlgorithm.SHA_512, DigestAlgorithm.SHA_512)))
    def test_invalid_digest_algorithms_rejected(self, algorithms):
        with pytest.raises(ValueError):
            self.policy(content_digest_algorithms=algorithms)

    def test_duplicate_components_ignore_parameter_order(self):
        with pytest.raises(ValueError, match="Duplicate component"):
            self.policy(
                required_components=(Component("example", (("sf", True), ("key", "item"))),),
                optional_components=(Component("example", (("key", "item"), ("sf", True))),),
            )
