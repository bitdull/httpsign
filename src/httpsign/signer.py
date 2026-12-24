from typing import Protocol


class Signer(Protocol):
    """Backend-independent interface for a configured signing key."""

    @property
    def algorithm(self) -> str:
        """HTTP Message Signature algorithm identifier."""
        ...

    @property
    def key_id(self) -> str:
        """Identifier for the configured signing key."""
        ...

    def sign(self, signature_base: bytes) -> bytes:
        """Sign the signature base and return raw signature bytes.

        The input is the complete, unmodified RFC 9421 signature base.
        The provider is responsible for algorithm-specific input preparation
        (including hashing or external mu calculation where appropriate)
        and the signature encoding required by that algorithm.
        Raise SignatureInputError if the supplied input violates a backend
        constraint; configuration and operational failures raise their
        original exceptions.
        """
        ...
