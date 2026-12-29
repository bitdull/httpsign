from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa, utils

from ..algorithms import SignatureAlgorithm
from ..signer import Signer
from ..verifier import Verifier

type SigningKey = (
    bytes
    | rsa.RSAPrivateKey
    | ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)


type VerificationKey = (
    bytes
    | rsa.RSAPublicKey
    | ec.EllipticCurvePublicKey
    | ed25519.Ed25519PublicKey
    | mldsa.MLDSA44PublicKey
    | mldsa.MLDSA65PublicKey
    | mldsa.MLDSA87PublicKey
)


# Each algorithm's signing and verification key types, respectively.
_KEY_TYPES: dict[SignatureAlgorithm, tuple[type[object], type[object]]] = {
    SignatureAlgorithm.RSA_PSS_SHA512: (rsa.RSAPrivateKey, rsa.RSAPublicKey),
    SignatureAlgorithm.RSA_V1_5_SHA256: (rsa.RSAPrivateKey, rsa.RSAPublicKey),
    SignatureAlgorithm.HMAC_SHA256: (bytes, bytes),
    SignatureAlgorithm.ECDSA_P256_SHA256: (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey),
    SignatureAlgorithm.ECDSA_P384_SHA384: (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey),
    SignatureAlgorithm.ED25519: (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey),
    SignatureAlgorithm.ML_DSA_44: (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    SignatureAlgorithm.ML_DSA_65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    SignatureAlgorithm.ML_DSA_87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}

_ECDSA_CURVES = {
    SignatureAlgorithm.ECDSA_P256_SHA256: ec.SECP256R1,
    SignatureAlgorithm.ECDSA_P384_SHA384: ec.SECP384R1,
}


def _validate_key(
    key: SigningKey | VerificationKey,
    algorithm: SignatureAlgorithm,
    *,
    signing: bool,
) -> None:
    signing_type, verification_type = _KEY_TYPES[algorithm]
    operation = "Signing" if signing else "Verification"
    expected_type = signing_type if signing else verification_type
    if not isinstance(key, expected_type):
        raise ValueError(f"{operation} key is incompatible with {algorithm}")
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        # PSS needs space for the SHA-512 digest, 64-byte salt and two
        # overhead octets; its encoded message uses one fewer bit than n.
        if algorithm == SignatureAlgorithm.RSA_PSS_SHA512 and (key.key_size + 6) // 8 < 130:
            raise ValueError(f"{operation} RSA key is too small for {algorithm}")
        # PKCS#1 v1.5 requires a 51-byte SHA-256 DigestInfo and 11 bytes of padding overhead.
        if algorithm == SignatureAlgorithm.RSA_V1_5_SHA256 and (key.key_size + 7) // 8 < 62:
            raise ValueError(f"{operation} RSA key is too small for {algorithm}")
    if isinstance(key, bytes) and not key:
        raise ValueError(f"HMAC {operation.lower()} requires a non-empty secret")
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) and not isinstance(
        key.curve, _ECDSA_CURVES[algorithm]
    ):
        raise ValueError(f"{operation} key is incompatible with {algorithm}")


class CryptoSigner(Signer):
    """Sign with a local private key or HMAC secret using cryptography."""

    def __init__(
        self,
        key: SigningKey,
        *,
        algorithm: SignatureAlgorithm | str,
        key_id: str,
    ) -> None:
        self._algorithm = SignatureAlgorithm(algorithm)
        _validate_key(key, self._algorithm, signing=True)
        self._key = key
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
                mac = hmac.HMAC(key, hashes.SHA256())
                mac.update(signature_base)
                return mac.finalize()

            case SignatureAlgorithm.ECDSA_P256_SHA256, ec.EllipticCurvePrivateKey() as key:
                signature = key.sign(signature_base, ec.ECDSA(hashes.SHA256()))
                r, s = utils.decode_dss_signature(signature)
                return r.to_bytes(32, "big") + s.to_bytes(32, "big")

            case SignatureAlgorithm.ECDSA_P384_SHA384, ec.EllipticCurvePrivateKey() as key:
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


class CryptoVerifier(Verifier):
    """Verify with a local public key or HMAC secret using cryptography."""

    def __init__(
        self,
        key: VerificationKey,
        *,
        algorithm: SignatureAlgorithm | str,
        key_id: str,
    ) -> None:
        self._algorithm = SignatureAlgorithm(algorithm)
        _validate_key(key, self._algorithm, signing=False)
        self._key = key
        self._key_id = key_id

    @property
    def algorithm(self) -> SignatureAlgorithm:
        return self._algorithm

    @property
    def key_id(self) -> str:
        return self._key_id

    def verify(self, signature_base: bytes, signature: bytes) -> bool:
        try:
            match self._algorithm, self._key:
                case SignatureAlgorithm.RSA_PSS_SHA512, rsa.RSAPublicKey() as key:
                    key.verify(
                        signature,
                        signature_base,
                        padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
                        hashes.SHA512(),
                    )

                case SignatureAlgorithm.RSA_V1_5_SHA256, rsa.RSAPublicKey() as key:
                    key.verify(signature, signature_base, padding.PKCS1v15(), hashes.SHA256())

                case SignatureAlgorithm.HMAC_SHA256, bytes() as key:
                    mac = hmac.HMAC(key, hashes.SHA256())
                    mac.update(signature_base)
                    mac.verify(signature)

                case SignatureAlgorithm.ECDSA_P256_SHA256, ec.EllipticCurvePublicKey() as key:
                    if len(signature) != 64:
                        return False
                    r = int.from_bytes(signature[:32], "big")
                    s = int.from_bytes(signature[32:], "big")
                    key.verify(utils.encode_dss_signature(r, s), signature_base, ec.ECDSA(hashes.SHA256()))

                case SignatureAlgorithm.ECDSA_P384_SHA384, ec.EllipticCurvePublicKey() as key:
                    if len(signature) != 96:
                        return False
                    r = int.from_bytes(signature[:48], "big")
                    s = int.from_bytes(signature[48:], "big")
                    key.verify(utils.encode_dss_signature(r, s), signature_base, ec.ECDSA(hashes.SHA384()))

                case SignatureAlgorithm.ED25519, ed25519.Ed25519PublicKey() as key:
                    key.verify(signature, signature_base)

                case SignatureAlgorithm.ML_DSA_44, mldsa.MLDSA44PublicKey() as key:
                    key.verify(signature, signature_base)

                case SignatureAlgorithm.ML_DSA_65, mldsa.MLDSA65PublicKey() as key:
                    key.verify(signature, signature_base)

                case SignatureAlgorithm.ML_DSA_87, mldsa.MLDSA87PublicKey() as key:
                    key.verify(signature, signature_base)

                case _:
                    raise ValueError(f"Verification key is incompatible with {self._algorithm}")
        except InvalidSignature:
            return False

        return True
