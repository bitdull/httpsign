from base64 import b64decode
from unittest.mock import patch

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa, utils

from httpsign import VerificationResult, sign, verify
from httpsign.algorithms import SignatureAlgorithm
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier
from httpsign.component import Component
from httpsign.exceptions import InvalidSignatureError, ReplayDetectedError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_sign import SigningPolicy
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import InMemoryReplayCache


class TestCryptoSigner:
    @pytest.mark.parametrize(
        "algorithm, scheme, digest",
        (
            (
                SignatureAlgorithm.RSA_PSS_SHA512,
                padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
                hashes.SHA512(),
            ),
            (SignatureAlgorithm.RSA_V1_5_SHA256, padding.PKCS1v15(), hashes.SHA256()),
        ),
    )
    def test_rsa(self, algorithm, scheme, digest):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        message = b"signature base"

        signer = CryptoSigner(key, algorithm=algorithm, key_id="rsa")
        signature = signer.sign(message)
        key.public_key().verify(signature, message, scheme, digest)
        assert len(signature) == 256

    @pytest.mark.parametrize(
        "algorithm, curve, digest, size",
        (
            (SignatureAlgorithm.ECDSA_P256_SHA256, ec.SECP256R1(), hashes.SHA256(), 32),
            (SignatureAlgorithm.ECDSA_P384_SHA384, ec.SECP384R1(), hashes.SHA384(), 48),
        ),
    )
    def test_ecdsa(self, algorithm, curve, digest, size):
        message = b"signature base"

        key = ec.generate_private_key(curve)
        signer = CryptoSigner(key, algorithm=algorithm, key_id="ec")
        signature = signer.sign(message)
        assert len(signature) == size * 2
        r = int.from_bytes(signature[:size], "big")
        s = int.from_bytes(signature[size:], "big")
        key.public_key().verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(digest))

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_rfc9421_b25_hmac(self, _time):
        key = b64decode("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
        signer = CryptoSigner(key, algorithm="hmac-sha256", key_id="test-shared-secret")
        assert signer.algorithm == SignatureAlgorithm.HMAC_SHA256
        assert signer.key_id == "test-shared-secret"
        message = HTTPRequest(
            "POST",
            "https://example.com/foo?param=Value&Pet=dog",
            (
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
                HeaderField("Content-Type", "application/json"),
            ),
        )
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

        assert headers[-1] == HeaderField("Signature", "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:")

        verifier = CryptoVerifier(key, algorithm="hmac-sha256", key_id="test-shared-secret")
        with patch("httpsign.verification.time", return_value=1618884473):
            assert isinstance(
                verify(
                    HTTPRequest(message.method, message.url, headers, message.body),
                    verifier,
                    policy=VerificationPolicy(
                        required_components=policy.required_components,
                        require_nonce=False,
                        require_expires=False,
                    ),
                    replay_cache=None,
                    label="sig-b25",
                ),
                VerificationResult,
            )

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_rfc9421_b26_ed25519(self, _time):
        # Published test key from Appendix B.1.4.
        key = ed25519.Ed25519PrivateKey.from_private_bytes(
            b64decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU=", altchars=b"-_")
        )
        signer = CryptoSigner(key, algorithm="ed25519", key_id="test-key-ed25519")
        message = HTTPRequest(
            "POST",
            "https://example.com/foo?param=Value&Pet=dog",
            (
                HeaderField("Host", "example.com"),
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
                HeaderField("Content-Type", "application/json"),
                HeaderField(
                    "Content-Digest",
                    "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
                ),
                HeaderField("Content-Length", "18"),
            ),
            b'{"hello": "world"}',
        )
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

        assert headers[-2] == HeaderField(
            "Signature-Input",
            'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length")'
            ';created=1618884473;keyid="test-key-ed25519"',
        )
        assert headers[-1] == HeaderField(
            "Signature",
            "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
        )

        verifier = CryptoVerifier(key.public_key(), algorithm="ed25519", key_id="test-key-ed25519")
        with patch("httpsign.verification.time", return_value=1618884473):
            assert isinstance(
                verify(
                    HTTPRequest(message.method, message.url, headers, message.body),
                    verifier,
                    policy=VerificationPolicy(
                        required_components=policy.required_components,
                        require_nonce=False,
                        require_expires=False,
                    ),
                    replay_cache=None,
                    label="sig-b26",
                ),
                VerificationResult,
            )

    @pytest.mark.parametrize(
        "algorithm, key_type, size",
        (
            (SignatureAlgorithm.ML_DSA_44, mldsa.MLDSA44PrivateKey, 2420),
            (SignatureAlgorithm.ML_DSA_65, mldsa.MLDSA65PrivateKey, 3309),
            (SignatureAlgorithm.ML_DSA_87, mldsa.MLDSA87PrivateKey, 4627),
        ),
    )
    def test_ml_dsa(self, algorithm, key_type, size):
        message = b"signature base"

        key = key_type.generate()
        signer = CryptoSigner(key, algorithm=algorithm, key_id="ml-dsa")
        signature = signer.sign(message)
        assert len(signature) == size
        key.public_key().verify(signature, message, context=b"")

    def test_incompatible_keys_are_rejected(self, subtests):
        key = ed25519.Ed25519PrivateKey.generate()
        for algorithm, incompatible_key in (
            ("rsa-pss-sha512", key),
            ("ed25519", key.public_key()),
            ("ed25519", b"not a private key"),
            ("ecdsa-p256-sha256", ec.generate_private_key(ec.SECP384R1())),
            ("ml-dsa-44", mldsa.MLDSA65PrivateKey.generate()),
        ):
            with subtests.test(algorithm=algorithm):
                with pytest.raises(ValueError, match="Signing key is incompatible"):
                    CryptoSigner(incompatible_key, algorithm=algorithm, key_id="test")

    def test_empty_hmac_secret_rejected(self):
        with pytest.raises(ValueError, match="HMAC signing requires a non-empty secret"):
            CryptoSigner(b"", algorithm="hmac-sha256", key_id="test")

    def test_unknown_algorithm_rejected(self):
        with pytest.raises(ValueError):
            CryptoSigner(b"secret", algorithm="unknown", key_id="test")


class TestCryptoVerifier:
    @pytest.mark.parametrize(
        "algorithm, key_factory",
        (
            (SignatureAlgorithm.RSA_PSS_SHA512, lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)),
            (
                SignatureAlgorithm.RSA_V1_5_SHA256,
                lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
            ),
            (SignatureAlgorithm.HMAC_SHA256, None),
            (SignatureAlgorithm.ECDSA_P256_SHA256, lambda: ec.generate_private_key(ec.SECP256R1())),
            (SignatureAlgorithm.ECDSA_P384_SHA384, lambda: ec.generate_private_key(ec.SECP384R1())),
            (SignatureAlgorithm.ED25519, ed25519.Ed25519PrivateKey.generate),
            (SignatureAlgorithm.ML_DSA_44, mldsa.MLDSA44PrivateKey.generate),
            (SignatureAlgorithm.ML_DSA_65, mldsa.MLDSA65PrivateKey.generate),
            (SignatureAlgorithm.ML_DSA_87, mldsa.MLDSA87PrivateKey.generate),
        ),
    )
    def test_all_algorithms(self, algorithm, key_factory, subtests):
        message = b"signature base"
        if key_factory is None:
            key, other_key = b"test secret", b"other secret"
        else:
            key, other_key = key_factory(), key_factory()

        signer = CryptoSigner(key, algorithm=algorithm, key_id="test")
        verifier = CryptoVerifier(
            key if isinstance(key, bytes) else key.public_key(),
            algorithm=signer.algorithm,
            key_id=signer.key_id,
        )
        other_verifier = CryptoVerifier(
            other_key if isinstance(other_key, bytes) else other_key.public_key(),
            algorithm=algorithm,
            key_id="test",
        )
        signature = signer.sign(message)

        assert verifier.algorithm is algorithm
        assert verifier.key_id == "test"
        assert verifier.verify(message, signature) is True
        assert verifier.verify(b"tampered base", signature) is False
        assert other_verifier.verify(message, signature) is False

        for invalid in (
            b"",
            signature[:-1],
            signature + b"\x00",
            bytes([signature[0] ^ 1]) + signature[1:],
        ):
            with subtests.test(invalid_length=len(invalid)):
                assert verifier.verify(message, invalid) is False

    @pytest.mark.parametrize(
        "scheme",
        (
            padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=32),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=64),
            padding.PKCS1v15(),
        ),
    )
    def test_rsa_pss_requires_exact_salt_length_and_hash(self, scheme):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        verifier = CryptoVerifier(key.public_key(), algorithm="rsa-pss-sha512", key_id="test")
        message = b"signature base"
        signature = key.sign(message, scheme, hashes.SHA512())
        assert verifier.verify(message, signature) is False

    @pytest.mark.parametrize(
        "algorithm, curve, digest, size",
        (
            ("ecdsa-p256-sha256", ec.SECP256R1(), hashes.SHA256(), 32),
            ("ecdsa-p384-sha384", ec.SECP384R1(), hashes.SHA384(), 48),
        ),
    )
    def test_ecdsa_requires_fixed_width_raw_signature(self, algorithm, curve, digest, size):
        key = ec.generate_private_key(curve)
        verifier = CryptoVerifier(key.public_key(), algorithm=algorithm, key_id="test")
        message = b"signature base"
        der = key.sign(message, ec.ECDSA(digest))
        r, s = utils.decode_dss_signature(der)
        raw = r.to_bytes(size, "big") + s.to_bytes(size, "big")
        assert verifier.verify(message, raw) is True
        assert verifier.verify(message, der) is False
        assert verifier.verify(message, bytes(2 * size)) is False

    def test_ml_dsa_uses_empty_context(self):
        key = mldsa.MLDSA44PrivateKey.generate()
        verifier = CryptoVerifier(key.public_key(), algorithm="ml-dsa-44", key_id="test")
        message = b"signature base"
        assert verifier.verify(message, key.sign(message, context=b"")) is True
        assert verifier.verify(message, key.sign(message, context=b"other context")) is False

    def test_incompatible_keys_are_rejected(self, subtests):
        key = ed25519.Ed25519PrivateKey.generate()
        for algorithm, incompatible_key in (
            ("rsa-pss-sha512", key.public_key()),
            ("ed25519", key),
            ("ed25519", b"not a public key"),
            ("hmac-sha256", key.public_key()),
            ("ecdsa-p256-sha256", ec.generate_private_key(ec.SECP384R1()).public_key()),
            ("ecdsa-p384-sha384", ec.generate_private_key(ec.SECP256R1()).public_key()),
            ("ml-dsa-44", mldsa.MLDSA65PrivateKey.generate().public_key()),
        ):
            with subtests.test(algorithm=algorithm):
                with pytest.raises(ValueError, match="Verification key is incompatible"):
                    CryptoVerifier(incompatible_key, algorithm=algorithm, key_id="test")

    def test_empty_hmac_secret_rejected(self):
        with pytest.raises(ValueError, match="HMAC verification requires a non-empty secret"):
            CryptoVerifier(b"", algorithm="hmac-sha256", key_id="test")

    def test_unknown_algorithm_rejected(self):
        with pytest.raises(ValueError):
            CryptoVerifier(b"secret", algorithm="unknown", key_id="test")

    def test_backend_failure_propagates(self):
        verifier = CryptoVerifier(b"secret", algorithm="hmac-sha256", key_id="test")
        failure = RuntimeError("Backend unavailable")
        with patch("httpsign.backends.crypto.hmac.HMAC", side_effect=failure):
            with pytest.raises(RuntimeError) as error:
                verifier.verify(b"signature base", b"signature")
        assert error.value is failure

    def test_request_round_trip(self):
        key = ed25519.Ed25519PrivateKey.generate()
        signer = CryptoSigner(key, algorithm="ed25519", key_id="test")
        verifier = CryptoVerifier(key.public_key(), algorithm="ed25519", key_id="test")
        request = HTTPRequest("POST", "https://example.com/", (), b"example content")
        headers = sign(request, signer)
        signed = HTTPRequest(request.method, request.url, headers, request.body)
        tampered = HTTPRequest("PUT", request.url, headers, request.body)
        cache = InMemoryReplayCache()

        with pytest.raises(InvalidSignatureError):
            verify(tampered, verifier, replay_cache=cache)
        assert isinstance(verify(signed, verifier, replay_cache=cache), VerificationResult)
        with pytest.raises(ReplayDetectedError):
            verify(signed, verifier, replay_cache=cache)


@pytest.mark.parametrize("signing", (True, False))
def test_rsa_pss_rejects_incompatible_key_size(signing):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    constructor, key = (CryptoSigner, private_key) if signing else (CryptoVerifier, private_key.public_key())
    with pytest.raises(ValueError, match="RSA key is too small for rsa-pss-sha512"):
        constructor(key, algorithm=SignatureAlgorithm.RSA_PSS_SHA512, key_id="rsa")


def test_rsa_v1_5_accepts_compatible_1024_bit_key():
    # Compatibility is separate from the application's security requirements.
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    signer = CryptoSigner(key, algorithm=SignatureAlgorithm.RSA_V1_5_SHA256, key_id="rsa")
    verifier = CryptoVerifier(key.public_key(), algorithm=SignatureAlgorithm.RSA_V1_5_SHA256, key_id="rsa")
    assert verifier.verify(b"signature base", signer.sign(b"signature base"))


def test_rsa_v1_5_rejects_incompatible_key_size():
    # cryptography accepts imported RSA public keys smaller than it can generate.
    key = rsa.RSAPublicNumbers(65537, (1 << 480) - 1).public_key()
    with pytest.raises(ValueError, match="RSA key is too small for rsa-v1_5-sha256"):
        CryptoVerifier(key, algorithm=SignatureAlgorithm.RSA_V1_5_SHA256, key_id="rsa")
