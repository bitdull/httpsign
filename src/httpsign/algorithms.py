from enum import StrEnum


class SignatureAlgorithm(StrEnum):
    """Registered HTTP Message Signature algorithm identifiers."""

    # RFC 9421
    RSA_PSS_SHA512 = "rsa-pss-sha512"
    RSA_V1_5_SHA256 = "rsa-v1_5-sha256"
    HMAC_SHA256 = "hmac-sha256"
    ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
    ECDSA_P384_SHA384 = "ecdsa-p384-sha384"
    ED25519 = "ed25519"

    # C2SP httpsig-pq
    ML_DSA_44 = "ml-dsa-44"
    ML_DSA_65 = "ml-dsa-65"
    ML_DSA_87 = "ml-dsa-87"


class DigestAlgorithm(StrEnum):
    """Active HTTP Digest Fields algorithm identifiers (RFC 9530)."""

    SHA_256 = "sha-256"
    SHA_512 = "sha-512"

    @property
    def hashlib_name(self) -> str:
        """Name of this digest algorithm in hashlib."""
        return self.value.replace("-", "")
