from typing import Protocol


class Verifier(Protocol):
    """Backend-independent interface for a configured verification key."""

    @property
    def algorithm(self) -> str:
        """HTTP Message Signature algorithm identifier."""
        ...

    @property
    def key_id(self) -> str:
        """Identifier for the configured verification key."""
        ...

    def verify(self, signature_base: bytes, signature: bytes) -> bool:
        """Verify the raw signature against the complete RFC 9421 signature base.

        The provider is responsible for algorithm-specific input preparation
        and signature decoding. Return True for a valid signature and False
        for an invalid signature. Raise SignatureInputError if the supplied
        input violates a backend constraint. Configuration and operational
        failures raise their original exceptions.
        """
        ...
