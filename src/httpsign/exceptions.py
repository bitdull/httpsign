class SignatureInputError(ValueError):
    """The signing or verification backend cannot accept the supplied input."""


class VerificationError(ValueError):
    """The received request failed signature verification or policy checks."""


class SignatureFormatError(VerificationError):
    """The signature fields or covered components cannot be interpreted."""


class PolicyViolationError(VerificationError):
    """The signature does not satisfy the verification policy."""


class InvalidSignatureError(VerificationError):
    """The cryptographic signature does not match the signature base."""


class VerificationInputError(VerificationError):
    """The signature input cannot be processed by the configured verifier."""


class ContentDigestError(VerificationError):
    """A covered content digest is invalid or cannot satisfy digest policy."""


class ReplayDetectedError(VerificationError):
    """The signature nonce has already been claimed."""
