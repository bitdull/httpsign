import re
from dataclasses import dataclass
from typing import Self

from .algorithms import DigestAlgorithm
from .component import Component
from .structured_fields import _validate_structured_field_component

# RFC 8941, Section 3.3.3: Structured Field strings may only
# contain printable ASCII characters (0x20 to 0x7E).
TAG_PATTERN = re.compile(r"[\x20-\x7E]*")


@dataclass(frozen=True)
class SigningPolicy:
    required_components: tuple[Component, ...]
    optional_components: tuple[Component, ...] = ()

    # Lifetime in seconds.
    lifetime: int | None = None

    # If a nonce is required, one must either be passed to sign() or we'll generate one.
    # Passing a nonce to sign() will override this setting.
    require_nonce: bool = True

    # Include the signature algorithm in the signature.
    include_alg: bool = True

    tag: str | None = None

    content_digest_algorithms: tuple[DigestAlgorithm, ...] = ()

    # -- Validity checks

    def __post_init__(self) -> None:
        for name, components in (
            ("required_components", self.required_components),
            ("optional_components", self.optional_components),
        ):
            if not isinstance(components, tuple):
                raise ValueError(f"{name} must be a tuple")
            if not all(isinstance(component, Component) for component in components):
                raise ValueError(f"{name} must contain only Component instances")

        # Require at least one component to be signed.
        if not self.required_components:
            raise ValueError("At least one required component must be specified")

        # Validate component uniqueness, ignoring parameter order.
        seen: set[Component] = set()

        for component in (*self.required_components, *self.optional_components):
            if component in seen:
                raise ValueError(f"Duplicate component: {component}")

            seen.add(component)
            _validate_structured_field_component(component)

        # Validate signature lifetime.
        if self.lifetime is not None:
            if type(self.lifetime) is not int or self.lifetime <= 0:
                raise ValueError("Signature lifetime must be a positive integer")

        # Validate boolean configuration.
        for name in ("require_nonce", "include_alg"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be a boolean")

        # Validate signature tag.
        if self.tag is not None:
            if not isinstance(self.tag, str) or not TAG_PATTERN.fullmatch(self.tag):
                raise ValueError(
                    f"Invalid signature tag: {self.tag!r}. Tags may only contain printable ASCII characters."
                )

        # Validate digest algorithms.
        if not isinstance(self.content_digest_algorithms, tuple):
            raise ValueError("content_digest_algorithms must be a tuple")

        for algorithm in self.content_digest_algorithms:
            if not isinstance(algorithm, DigestAlgorithm):
                raise ValueError(f"Invalid content digest algorithm: {algorithm!r}")

        unique_algorithms = set(self.content_digest_algorithms)

        if len(unique_algorithms) != len(self.content_digest_algorithms):
            raise ValueError("Duplicate content digest algorithms")

    # -- Default policies

    @classmethod
    def default_request(cls) -> Self:
        """Return the current default request signing policy."""
        return cls.default_request_v1()

    @classmethod
    def default_request_v1(cls) -> Self:
        """Return the version 1 default request signing policy."""
        return cls(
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

    @classmethod
    def default_response(cls) -> Self:
        """Return the current default response signing policy."""
        return cls.default_response_v1()

    @classmethod
    def default_response_v1(cls) -> Self:
        """Return the version 1 default response signing policy."""
        return cls(
            required_components=(
                Component("@status"),
                Component("content-digest"),
            ),
            optional_components=(Component("content-type"), Component("content-encoding")),
            lifetime=20,
            require_nonce=True,
            include_alg=True,
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )
