from dataclasses import dataclass
from typing import Self

from .component import Component
from .algorithms import DigestAlgorithm

import re

# RFC 8941, Section 3.3.3: Structured Field strings may only
# contain printable ASCII characters (0x20 to 0x7E).
TAG_PATTERN = re.compile(r"[\x20-\x7E]*")


@dataclass(frozen=True)
class SigningPolicy:

    required_components: tuple[Component, ...]
    optional_components: tuple[Component, ...] = ()

    # Lifetime in seconds.
    lifetime: int | None = None

    # If a nonce is required, one must either be passed to sing() or we'll generate one.
    # Passing a nonce to sing() will override this setting.
    require_nonce: bool = True

    # Include the signature algorithm in the signature.
    include_alg: bool = True

    tag: str | None = None

    content_digest_algorithms: tuple[DigestAlgorithm, ...] = ()

    # -- Validity checks

    def __post_init__(self) -> None:
        # Require at least one component to be signed.
        if not self.required_components:
            raise ValueError("At least one required component must be specified")

        # Validate component uniqueness, ignoring parameter order.
        seen = set()

        for component in (*self.required_components, *self.optional_components):
            identifier = (
                component.name,
                frozenset(component.parameters),
            )

            if identifier in seen:
                raise ValueError(f"Duplicate component: {component}")

            seen.add(identifier)

        # Validate signature lifetime.
        if self.lifetime is not None:
            if type(self.lifetime) is not int or self.lifetime <= 0:
                raise ValueError("Signature lifetime must be a positive integer")

        # Validate nonce configuration.
        if type(self.require_nonce) is not bool:
            raise ValueError("include_nonce must be a boolean")

        # Validate signature tag.
        if self.tag is not None:
            if not isinstance(self.tag, str) or not TAG_PATTERN.fullmatch(self.tag):
                raise ValueError(
                    f"Invalid signature tag: {self.tag!r}. "
                    "Tags may only contain printable ASCII characters."
                )

        # Validate digest algorithms.
        for algorithm in self.content_digest_algorithms:
            if not isinstance(algorithm, DigestAlgorithm):
                raise ValueError(f"Invalid content digest algorithm: {algorithm!r}")

        unique_algorithms = set(self.content_digest_algorithms)

        if len(unique_algorithms) != len(self.content_digest_algorithms):
            raise ValueError("Duplicate content digest algorithms")


    # -- Default policies

    @classmethod
    def default_request(cls) -> Self:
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
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )

    @classmethod
    def default_response(cls) -> Self:
        return cls(
            required_components=(
                Component("@status"),
                Component("content-digest"),
            ),
            optional_components=(
                Component("content-type"),
            ),
            lifetime=20,
            require_nonce=True,
            include_alg=True,
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )
