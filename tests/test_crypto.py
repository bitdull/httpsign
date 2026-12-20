import unittest
from base64 import b64decode
from importlib.util import find_spec
from unittest.mock import patch

if find_spec("cryptography") is None:
    raise unittest.SkipTest("Install httpsign[crypto] to test CryptoSigner")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa, utils

from httpsign.algorithms import SignatureAlgorithm
from httpsign.backends.crypto import CryptoSigner
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_signing import SigningPolicy
from httpsign.sign import sign


class CryptoSignerTests(unittest.TestCase):
    def test_rsa(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        message = b"signature base"

        for algorithm, scheme, digest in (
            (SignatureAlgorithm.RSA_PSS_SHA512,
             padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
             hashes.SHA512()),
            (SignatureAlgorithm.RSA_V1_5_SHA256, padding.PKCS1v15(), hashes.SHA256()),
        ):
            with self.subTest(algorithm=algorithm):
                signer = CryptoSigner(key, algorithm=algorithm, key_id="rsa")
                signature = signer.sign(message)
                key.public_key().verify(signature, message, scheme, digest)
                self.assertEqual(len(signature), 256)

    def test_ecdsa(self):
        message = b"signature base"

        for algorithm, curve, digest, size in (
            (SignatureAlgorithm.ECDSA_P256_SHA256, ec.SECP256R1(), hashes.SHA256(), 32),
            (SignatureAlgorithm.ECDSA_P384_SHA384, ec.SECP384R1(), hashes.SHA384(), 48),
        ):
            with self.subTest(algorithm=algorithm):
                key = ec.generate_private_key(curve)
                signer = CryptoSigner(key, algorithm=algorithm, key_id="ec")
                signature = signer.sign(message)
                self.assertEqual(len(signature), size * 2)
                r = int.from_bytes(signature[:size], "big")
                s = int.from_bytes(signature[size:], "big")
                key.public_key().verify(
                    utils.encode_dss_signature(r, s), message, ec.ECDSA(digest)
                )

    @patch("httpsign.sign.time.time", return_value=1618884473)
    def test_rfc9421_b25_hmac(self, _time):
        key = b64decode(
            "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBt"
            "bmHhIDi6pcl8jsasjlTMtDQ=="
        )
        signer = CryptoSigner(key, algorithm="hmac-sha256", key_id="test-shared-secret")
        self.assertEqual(signer.algorithm, SignatureAlgorithm.HMAC_SHA256)
        self.assertEqual(signer.key_id, "test-shared-secret")
        message = HTTPRequest("POST", "https://example.com/foo?param=Value&Pet=dog", (
            HeaderField("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            HeaderField("Content-Type", "application/json"),
        ))
        policy = SigningPolicy(
            required_components=(
                Component("date"),
                Component("@authority"),
                Component("content-type"),
            ),
            require_nonce=False,
            include_alg=False,
        )

        headers = sign(message, signer, policy=policy, label="sig-b25")

        self.assertEqual(headers[-1], HeaderField(
            "Signature", "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:"
        ))

    @patch("httpsign.sign.time.time", return_value=1618884473)
    def test_rfc9421_b26_ed25519(self, _time):
        # Public test key from Appendix B.1.4.
        key = ed25519.Ed25519PrivateKey.from_private_bytes(
            b64decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU=", altchars=b"-_")
        )
        signer = CryptoSigner(key, algorithm="ed25519", key_id="test-key-ed25519")
        message = HTTPRequest("POST", "https://example.com/foo?param=Value&Pet=dog", (
            HeaderField("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            HeaderField("Content-Type", "application/json"),
            HeaderField("Content-Length", "18"),
        ), b'{"hello": "world"}')
        policy = SigningPolicy(
            required_components=(
                Component("date"),
                Component("@method"),
                Component("@path"),
                Component("@authority"),
                Component("content-type"),
                Component("content-length"),
            ),
            require_nonce=False,
            include_alg=False,
        )

        headers = sign(message, signer, policy=policy, label="sig-b26")

        self.assertEqual(headers[-1], HeaderField(
            "Signature",
            "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1"
            "u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
        ))

    def test_ml_dsa(self):
        message = b"signature base"

        for algorithm, key_type, size in (
            (SignatureAlgorithm.ML_DSA_44, mldsa.MLDSA44PrivateKey, 2420),
            (SignatureAlgorithm.ML_DSA_65, mldsa.MLDSA65PrivateKey, 3309),
            (SignatureAlgorithm.ML_DSA_87, mldsa.MLDSA87PrivateKey, 4627),
        ):
            with self.subTest(algorithm=algorithm):
                key = key_type.generate()
                signer = CryptoSigner(key, algorithm=algorithm, key_id="ml-dsa")
                signature = signer.sign(message)
                self.assertEqual(len(signature), size)
                key.public_key().verify(signature, message, context=b"")

    def test_incompatible_keys_are_rejected(self):
        key = ed25519.Ed25519PrivateKey.generate()
        for algorithm, incompatible_key in (
            ("rsa-pss-sha512", key),
            ("ed25519", key.public_key()),
            ("ed25519", b"not a private key"),
            ("ecdsa-p256-sha256", ec.generate_private_key(ec.SECP384R1())),
            ("ml-dsa-44", mldsa.MLDSA65PrivateKey.generate()),
        ):
            with self.subTest(algorithm=algorithm):
                signer = CryptoSigner(incompatible_key, algorithm=algorithm, key_id="test")
                with self.assertRaisesRegex(ValueError, "Signing key is incompatible"):
                    signer.sign(b"signature base")

    def test_empty_hmac_secret_rejected(self):
        signer = CryptoSigner(b"", algorithm="hmac-sha256", key_id="test")
        with self.assertRaises(ValueError):
            signer.sign(b"signature base")

    def test_unknown_algorithm_rejected(self):
        with self.assertRaises(ValueError):
            CryptoSigner(b"secret", algorithm="unknown", key_id="test")
