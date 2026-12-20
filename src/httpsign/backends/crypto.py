from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa, utils

from ..algorithms import SignatureAlgorithm
from ..signer import Signer


type SigningKey = (
    bytes
    | rsa.RSAPrivateKey
    | ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)


class CryptoSigner(Signer):
    """Sign with a local private key or HMAC secret using cryptography."""

    def __init__(
        self,
        key: SigningKey,
        *,
        algorithm: SignatureAlgorithm | str,
        key_id: str,
    ) -> None:
        self._key = key
        self._algorithm = SignatureAlgorithm(algorithm)
        self._key_id = key_id

    @property
    def algorithm(self) -> SignatureAlgorithm:
        return self._algorithm

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign(self, signature_base: bytes) -> bytes:
        match self._algorithm, self._key:
            case SignatureAlgorithm.RSA_PSS_SHA512, rsa.RSAPrivateKey() as key:
                return key.sign(
                    signature_base,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
                    hashes.SHA512(),
                )

            case SignatureAlgorithm.RSA_V1_5_SHA256, rsa.RSAPrivateKey() as key:
                return key.sign(signature_base, padding.PKCS1v15(), hashes.SHA256())

            case SignatureAlgorithm.HMAC_SHA256, bytes() as key:
                if not key:
                    raise ValueError("HMAC signing requires a non-empty secret")
                mac = hmac.HMAC(key, hashes.SHA256())
                mac.update(signature_base)
                return mac.finalize()

            case (
                SignatureAlgorithm.ECDSA_P256_SHA256,
                ec.EllipticCurvePrivateKey() as key,
            ) if isinstance(key.curve, ec.SECP256R1):
                signature = key.sign(signature_base, ec.ECDSA(hashes.SHA256()))
                r, s = utils.decode_dss_signature(signature)
                return r.to_bytes(32, "big") + s.to_bytes(32, "big")

            case (
                SignatureAlgorithm.ECDSA_P384_SHA384,
                ec.EllipticCurvePrivateKey() as key,
            ) if isinstance(key.curve, ec.SECP384R1):
                signature = key.sign(signature_base, ec.ECDSA(hashes.SHA384()))
                r, s = utils.decode_dss_signature(signature)
                return r.to_bytes(48, "big") + s.to_bytes(48, "big")

            case SignatureAlgorithm.ED25519, ed25519.Ed25519PrivateKey() as key:
                return key.sign(signature_base)

            case SignatureAlgorithm.ML_DSA_44, mldsa.MLDSA44PrivateKey() as key:
                return key.sign(signature_base)

            case SignatureAlgorithm.ML_DSA_65, mldsa.MLDSA65PrivateKey() as key:
                return key.sign(signature_base)

            case SignatureAlgorithm.ML_DSA_87, mldsa.MLDSA87PrivateKey() as key:
                return key.sign(signature_base)

            case _:
                raise ValueError(f"Signing key is incompatible with {self._algorithm}")
