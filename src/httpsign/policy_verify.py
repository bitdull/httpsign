from dataclasses import dataclass
from typing import Self

from .algorithms import DigestAlgorithm
from .component import Component
from .structured_fields import _validate_structured_field_component


@dataclass(frozen=True)
class VerificationPolicy:
    required_components: tuple[Component, ...]
    required_if_present: tuple[Component, ...] = ()

    require_created: bool = True
    require_expires: bool = True

    # Maximum signature age in seconds. None disables the maximum-age check.
    max_age: int | None = 20

    # Permitted clock discrepancy in seconds.
    clock_skew: int = 4

    require_nonce: bool = True
    require_keyid: bool = True
    require_alg: bool = False

    tag: str | None = None

    # Acceptable algorithms for validating covered content digests.
    content_digest_algorithms: tuple[DigestAlgorithm, ...] = (
        DigestAlgorithm.SHA_256,
        DigestAlgorithm.SHA_512,
    )

    # Bound the amount of covered-component work on untrusted signatures.
    max_components: int = 64

    def __post_init__(self) -> None:
        for name, components in (
            ("required_components", self.required_components),
            ("required_if_present", self.required_if_present),
        ):
            if not isinstance(components, tuple):
                raise ValueError(f"{name} must be a tuple")
            if not all(isinstance(component, Component) for component in components):
                raise ValueError(f"{name} must contain only Component instances")

        if not self.required_components:
            raise ValueError("At least one required component must be specified")

        if type(self.max_components) is not int or self.max_components <= 0:
            raise ValueError("max_components must be a positive integer")
        if len(self.required_components) > self.max_components:
            raise ValueError("Required components exceed max_components")

        seen: set[Component] = set()
        for component in (*self.required_components, *self.required_if_present):
            if component in seen:
                raise ValueError(f"Duplicate component: {component}")
            seen.add(component)
            _validate_structured_field_component(component)

        for name in (
            "require_created",
            "require_expires",
            "require_nonce",
            "require_keyid",
            "require_alg",
        ):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be a boolean")

        if self.max_age is not None:
            if type(self.max_age) is not int or self.max_age <= 0:
                raise ValueError("max_age must be a positive integer or None")
            if not self.require_created:
                raise ValueError("max_age requires require_created to be True")

        if type(self.clock_skew) is not int or self.clock_skew < 0:
            raise ValueError("clock_skew must be a non-negative integer")

        if self.require_nonce and self.max_age is None and not self.require_expires:
            raise ValueError("Replay protection requires max_age or require_expires")

        # Structured Field strings may only contain printable ASCII characters.
        if self.tag is not None and (
            not isinstance(self.tag, str) or any(not 32 <= ord(char) <= 126 for char in self.tag)
        ):
            raise ValueError(f"Invalid signature tag: {self.tag!r}. Tags may only contain printable ASCII characters.")

        if not isinstance(self.content_digest_algorithms, tuple):
            raise ValueError("content_digest_algorithms must be a tuple")

        for algorithm in self.content_digest_algorithms:
            if not isinstance(algorithm, DigestAlgorithm):
                raise ValueError(f"Invalid content digest algorithm: {algorithm!r}")

        if len(set(self.content_digest_algorithms)) != len(self.content_digest_algorithms):
            raise ValueError("Duplicate content digest algorithms")

        if not self.content_digest_algorithms and any(
            component.name == "content-digest" for component in (*self.required_components, *self.required_if_present)
        ):
            raise ValueError("Content-Digest coverage requires at least one content digest algorithm")

        # An explicitly required dictionary member must itself be validatable.
        for component in (*self.required_components, *self.required_if_present):
            if (
                component.name == "content-digest"
                and component.dictionary_key is not None
                and component.dictionary_key not in self.content_digest_algorithms
            ):
                raise ValueError(
                    f"Required Content-Digest algorithm not permitted by verification policy: "
                    f"{component.dictionary_key}"
                )

    # -- Default policies

    @classmethod
    def default_request(cls) -> Self:
        """Return the current default request verification policy."""
        return cls.default_request_v1()

    @classmethod
    def default_request_v1(cls) -> Self:
        """Return the version 1 default request verification policy."""
        return cls(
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
            content_digest_algorithms=(
                DigestAlgorithm.SHA_256,
                DigestAlgorithm.SHA_512,
            ),
        )

    @classmethod
    def default_response(cls) -> Self:
        """Return the current default response verification policy."""
        return cls.default_response_v1()

    @classmethod
    def default_response_v1(cls) -> Self:
        """Return the version 1 default response verification policy."""
        return cls(
            required_components=(
                Component("@status"),
                Component("content-digest"),
            ),
            required_if_present=(
                Component("content-type"),
                Component("content-encoding"),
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
            content_digest_algorithms=(
                DigestAlgorithm.SHA_256,
                DigestAlgorithm.SHA_512,
            ),
        )
