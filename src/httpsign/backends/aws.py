"""AWS KMS signing and verification backend."""

from __future__ import annotations

import hashlib
from functools import cached_property
from typing import TYPE_CHECKING

import boto3
from botocore.exceptions import ClientError
from mldsa_mu import generate, public_key_from_pkix
from pyasn1.codec.der.decoder import decode
from pyasn1.codec.der.encoder import encode
from pyasn1.error import PyAsn1Error
from pyasn1.type.univ import Integer, SequenceOf

from ..algorithms import SignatureAlgorithm
from ..exceptions import SignatureInputError
from ..signer import Signer
from ..verifier import Verifier

if TYPE_CHECKING:
    from mypy_boto3_kms import KMSClient
    from mypy_boto3_kms.literals import MessageTypeType, SigningAlgorithmSpecType

_MAX_RAW_MESSAGE_SIZE = 4096
_RSA_KEY_SIZES = {"RSA_2048": 256, "RSA_3072": 384, "RSA_4096": 512}

# KMS algorithm names are distinct from HTTP Message Signature identifiers.
_SIGNING_ALGORITHMS: dict[SignatureAlgorithm, SigningAlgorithmSpecType] = {
    SignatureAlgorithm.RSA_PSS_SHA512: "RSASSA_PSS_SHA_512",
    SignatureAlgorithm.RSA_V1_5_SHA256: "RSASSA_PKCS1_V1_5_SHA_256",
    SignatureAlgorithm.ECDSA_P256_SHA256: "ECDSA_SHA_256",
    SignatureAlgorithm.ECDSA_P384_SHA384: "ECDSA_SHA_384",
    SignatureAlgorithm.ED25519: "ED25519_SHA_512",
    SignatureAlgorithm.ML_DSA_44: "ML_DSA_SHAKE_256",
    SignatureAlgorithm.ML_DSA_65: "ML_DSA_SHAKE_256",
    SignatureAlgorithm.ML_DSA_87: "ML_DSA_SHAKE_256",
}

# Allowed KMS key specs and corresponding signature lengths in RFC wire form.
_KEY_SIZES: dict[SignatureAlgorithm, dict[str, int]] = {
    SignatureAlgorithm.RSA_PSS_SHA512: _RSA_KEY_SIZES,
    SignatureAlgorithm.RSA_V1_5_SHA256: _RSA_KEY_SIZES,
    SignatureAlgorithm.ECDSA_P256_SHA256: {"ECC_NIST_P256": 64},
    SignatureAlgorithm.ECDSA_P384_SHA384: {"ECC_NIST_P384": 96},
    SignatureAlgorithm.HMAC_SHA256: {"HMAC_256": 32},
    SignatureAlgorithm.ED25519: {"ECC_NIST_EDWARDS25519": 64},
    SignatureAlgorithm.ML_DSA_44: {"ML_DSA_44": 2420},
    SignatureAlgorithm.ML_DSA_65: {"ML_DSA_65": 3309},
    SignatureAlgorithm.ML_DSA_87: {"ML_DSA_87": 4627},
}

_ECDSA_WIDTHS = {
    SignatureAlgorithm.ECDSA_P256_SHA256: 32,
    SignatureAlgorithm.ECDSA_P384_SHA384: 48,
}

_ML_DSA_PUBLIC_KEY_SIZES = {
    SignatureAlgorithm.ML_DSA_44: 1312,
    SignatureAlgorithm.ML_DSA_65: 1952,
    SignatureAlgorithm.ML_DSA_87: 2592,
}

_HASH_NAMES = {
    SignatureAlgorithm.RSA_PSS_SHA512: "sha512",
    SignatureAlgorithm.RSA_V1_5_SHA256: "sha256",
    SignatureAlgorithm.ECDSA_P256_SHA256: "sha256",
    SignatureAlgorithm.ECDSA_P384_SHA384: "sha384",
}


def _ecdsa_der_to_raw(signature: bytes, width: int) -> bytes:
    """Decode a canonical DER pair of positive integers to RFC 9421 wire form."""
    # Both supported curves have short-form DER lengths; each integer can
    # need one extra leading byte to represent an unsigned value.
    if len(signature) > 2 * width + 8:
        raise ValueError("Invalid KMS ECDSA signature")
    try:
        sequence, remainder = decode(signature, asn1Spec=SequenceOf(componentType=Integer()))
        if remainder or len(sequence) != 2 or encode(sequence) != signature:
            raise ValueError("Invalid KMS ECDSA signature")
        r, s = int(sequence[0]), int(sequence[1])
    except PyAsn1Error as exc:
        raise ValueError("Invalid KMS ECDSA signature") from exc
    if not (0 < r < 1 << (8 * width) and 0 < s < 1 << (8 * width)):
        raise ValueError("Invalid KMS ECDSA signature")
    return r.to_bytes(width, "big") + s.to_bytes(width, "big")


def _ecdsa_raw_to_der(signature: bytes, width: int) -> bytes:
    """Encode a width-checked RFC 9421 signature for the KMS Verify API."""
    sequence = SequenceOf(componentType=Integer())
    sequence.extend(
        (Integer(int.from_bytes(signature[:width], "big")), Integer(int.from_bytes(signature[width:], "big")))
    )
    return encode(sequence)


class KmsKey(Signer, Verifier):
    """Sign and verify directly in AWS KMS using a configured key.

    The supplied client's AWS permissions determine which operations can be performed.
    """

    def __init__(
        self,
        kms_key_id: str,
        *,
        algorithm: SignatureAlgorithm | str,
        key_id: str,
        client: KMSClient | None = None,
    ) -> None:
        self._algorithm = SignatureAlgorithm(algorithm)
        self._key_id = key_id
        self._client = boto3.client("kms") if client is None else client

        # Check the key spec rather than relying on KMS signing algorithm names:
        # ECDSA_SHA_256 also supports secp256k1, and all ML-DSA variants share a name.
        metadata = self._client.describe_key(KeyId=kms_key_id)["KeyMetadata"]
        key_spec = metadata.get("KeySpec", "")
        expected_usage = "GENERATE_VERIFY_MAC" if self._algorithm is SignatureAlgorithm.HMAC_SHA256 else "SIGN_VERIFY"
        sizes = _KEY_SIZES[self._algorithm]
        if key_spec not in sizes or metadata["KeyUsage"] != expected_usage:
            raise ValueError(f"KMS key is incompatible with {self._algorithm}")
        self._signature_size = sizes[key_spec]

        # Bind this instance to the resolved key, not to a mutable alias.
        self._kms_key_id = metadata["Arn"]

    @property
    def algorithm(self) -> SignatureAlgorithm:
        return self._algorithm

    @property
    def key_id(self) -> str:
        return self._key_id

    def get_public_key(self) -> bytes:
        """Return the cached DER-encoded SubjectPublicKeyInfo for this asymmetric key.

        Requires kms:GetPublicKey on first use. The returned bytes can be loaded
        by cryptography's load_der_public_key; HMAC keys have no public key.
        """
        if self._algorithm is SignatureAlgorithm.HMAC_SHA256:
            raise ValueError("HMAC keys do not have a public key")
        return self._public_key_der

    @cached_property
    def _public_key_der(self) -> bytes:
        return self._client.get_public_key(KeyId=self._kms_key_id)["PublicKey"]

    @cached_property
    def _ml_dsa_public_key(self) -> bytes:
        key = public_key_from_pkix(self.get_public_key())
        if len(key) != _ML_DSA_PUBLIC_KEY_SIZES[self._algorithm]:
            raise ValueError(f"KMS public key is incompatible with {self._algorithm}")
        return key

    def _prepare_message(self, signature_base: bytes) -> tuple[bytes, MessageTypeType]:
        # RSA and ECDSA sign a digest. Hash locally to avoid the KMS RAW limit
        # and use DIGEST so that KMS does not hash the message a second time.
        if self._algorithm in _HASH_NAMES:
            return hashlib.new(_HASH_NAMES[self._algorithm], signature_base).digest(), "DIGEST"

        if self._algorithm in _ML_DSA_PUBLIC_KEY_SIZES:
            # Pure ML-DSA with empty context, using a locally generated external mu.
            return generate(self._ml_dsa_public_key, signature_base, context=b""), "EXTERNAL_MU"

        if 0 < len(signature_base) <= _MAX_RAW_MESSAGE_SIZE:
            return signature_base, "RAW"

        # Neither pure Ed25519 nor HMAC can be replaced by a hash of the
        # message without changing the HTTP Message Signature algorithm.
        raise SignatureInputError(f"KMS {self._algorithm} requires a signature base of 1 to 4096 bytes")

    def sign(self, signature_base: bytes) -> bytes:
        message, message_type = self._prepare_message(signature_base)
        if self._algorithm is SignatureAlgorithm.HMAC_SHA256:
            signature = self._client.generate_mac(
                KeyId=self._kms_key_id,
                Message=message,
                MacAlgorithm="HMAC_SHA_256",
            )["Mac"]
        else:
            signature = self._client.sign(
                KeyId=self._kms_key_id,
                Message=message,
                MessageType=message_type,
                SigningAlgorithm=_SIGNING_ALGORITHMS[self._algorithm],
            )["Signature"]

        if self._algorithm in _ECDSA_WIDTHS:
            signature = _ecdsa_der_to_raw(signature, _ECDSA_WIDTHS[self._algorithm])

        if len(signature) != self._signature_size:
            raise ValueError("KMS returned an unexpected signature length")
        return signature

    def verify(self, signature_base: bytes, signature: bytes) -> bool:
        if len(signature) != self._signature_size:
            return False

        message, message_type = self._prepare_message(signature_base)
        if self._algorithm in _ECDSA_WIDTHS:
            signature = _ecdsa_raw_to_der(signature, _ECDSA_WIDTHS[self._algorithm])

        try:
            if self._algorithm is SignatureAlgorithm.HMAC_SHA256:
                return self._client.verify_mac(
                    KeyId=self._kms_key_id,
                    Message=message,
                    Mac=signature,
                    MacAlgorithm="HMAC_SHA_256",
                )["MacValid"]

            return self._client.verify(
                KeyId=self._kms_key_id,
                Message=message,
                MessageType=message_type,
                Signature=signature,
                SigningAlgorithm=_SIGNING_ALGORITHMS[self._algorithm],
            )["SignatureValid"]
        except ClientError as exc:
            invalid_code = (
                "KMSInvalidMacException"
                if self._algorithm is SignatureAlgorithm.HMAC_SHA256
                else "KMSInvalidSignatureException"
            )
            if exc.response["Error"]["Code"] == invalid_code:
                return False
            raise
