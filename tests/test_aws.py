import hashlib
import hmac
import subprocess
import sys
from unittest.mock import patch

import pytest

pytest.importorskip("boto3")
pytest.importorskip("pyasn1")
pytest.importorskip("mldsa_mu")

import boto3
from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from httpsign import HTTPRequest, VerificationResult, sign, verify
from httpsign.algorithms import SignatureAlgorithm
from httpsign.backends.aws import KmsKey
from httpsign.exceptions import InvalidSignatureError, SignatureInputError, VerificationInputError
from httpsign.replay_cache import InMemoryReplayCache

KEY_ARN = "arn:aws:kms:eu-west-2:123456789012:key/12345678-1234-1234-1234-123456789012"
KEY_ALIAS = "alias/example"
KEY_ID = "http-signature-key"


@pytest.fixture
def client():
    return boto3.client(
        "kms",
        region_name="eu-west-2",
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )


def describe_key(stub, key_spec, usage="SIGN_VERIFY"):
    stub.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": KEY_ARN.split("/")[-1], "Arn": KEY_ARN, "KeySpec": key_spec, "KeyUsage": usage}},
        {"KeyId": KEY_ALIAS},
    )


def backend(algorithm, client):
    return KmsKey(KEY_ALIAS, key_id=KEY_ID, algorithm=algorithm, client=client)


@pytest.mark.parametrize(
    "algorithm,key_spec,kms_algorithm,size,digest_name",
    [
        ("rsa-pss-sha512", "RSA_2048", "RSASSA_PSS_SHA_512", 256, "sha512"),
        ("rsa-v1_5-sha256", "RSA_2048", "RSASSA_PKCS1_V1_5_SHA_256", 256, "sha256"),
        ("ecdsa-p256-sha256", "ECC_NIST_P256", "ECDSA_SHA_256", 64, "sha256"),
        ("ecdsa-p384-sha384", "ECC_NIST_P384", "ECDSA_SHA_384", 96, "sha384"),
        ("ed25519", "ECC_NIST_EDWARDS25519", "ED25519_SHA_512", 64, None),
    ],
)
@pytest.mark.parametrize("interop", [False, True], ids=["aws-only", "crypto-interop"])
def test_asymmetric_algorithms(client, algorithm, key_spec, kms_algorithm, size, digest_name, interop):
    # Test the wire representation and exact KMS API parameters even when
    # cryptography is not installed. Also retain independent interop checks.
    message = b"x" * (4096 if digest_name is None else 8192)
    raw_signature = b"x" * size
    kms_signature = raw_signature

    if interop:
        pytest.importorskip("cryptography")
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, utils
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

        from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

        if algorithm.startswith("rsa"):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        elif algorithm.startswith("ecdsa"):
            key = ec.generate_private_key(ec.SECP256R1() if size == 64 else ec.SECP384R1())
        else:
            key = ed25519.Ed25519PrivateKey.generate()
        raw_signature = CryptoSigner(key, key_id=KEY_ID, algorithm=algorithm).sign(message)
        der_key = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        kms_signature = raw_signature
        if algorithm.startswith("ecdsa"):
            width = size // 2
            kms_signature = utils.encode_dss_signature(
                int.from_bytes(raw_signature[:width], "big"), int.from_bytes(raw_signature[width:], "big")
            )
    elif algorithm.startswith("ecdsa"):
        # Independent fixture: a full-width r requiring a DER sign byte,
        # and s=1 requiring fixed-width padding in the HTTP wire form.
        width = size // 2
        r = b"\x80" + b"\x01" * (width - 1)
        raw_signature = r + (1).to_bytes(width, "big")
        kms_signature = bytes((0x30, width + 6, 0x02, width + 1, 0)) + r + b"\x02\x01\x01"

    params = {
        "KeyId": KEY_ARN,
        "Message": message if digest_name is None else hashlib.new(digest_name, message).digest(),
        "MessageType": "RAW" if digest_name is None else "DIGEST",
        "SigningAlgorithm": kms_algorithm,
    }
    with Stubber(client) as stub:
        describe_key(stub, key_spec)
        kms_key = backend(algorithm, client)

        stub.add_response("sign", {"Signature": kms_signature}, params)
        signature = kms_key.sign(message)
        assert signature == raw_signature
        if interop:
            # The accessor returns a genuine public key that can be passed
            # directly to cryptography and used for local verification.
            stub.add_response("get_public_key", {"PublicKey": der_key}, {"KeyId": KEY_ARN})
            local_key = load_der_public_key(kms_key.get_public_key())
            local_verifier = CryptoVerifier(local_key, key_id=KEY_ID, algorithm=algorithm)
            assert local_verifier.verify(message, signature)
            assert kms_key.get_public_key() == der_key
        assert kms_key.algorithm is SignatureAlgorithm(algorithm)
        assert kms_key.key_id == KEY_ID

        stub.add_response("verify", {"SignatureValid": True}, {**params, "Signature": kms_signature})
        assert kms_key.verify(message, raw_signature) is True
        stub.add_client_error(
            "verify",
            service_error_code="KMSInvalidSignatureException",
            expected_params={**params, "Signature": kms_signature},
        )
        assert kms_key.verify(message, raw_signature) is False

        assert kms_key.verify(message, b"") is False
        assert kms_key.verify(message, raw_signature[:-1]) is False
        assert kms_key.verify(message, raw_signature + b"\x00") is False
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    "algorithm,key_spec,key_size,signature_size,spki_header",
    [
        ("ml-dsa-44", "ML_DSA_44", 1312, 2420, "30820532300b06096086480165030403110382052100"),
        ("ml-dsa-65", "ML_DSA_65", 1952, 3309, "308207b2300b0609608648016503040312038207a100"),
        ("ml-dsa-87", "ML_DSA_87", 2592, 4627, "30820a32300b060960864801650304031303820a2100"),
    ],
)
@pytest.mark.parametrize("message", [b"signature base", b"x" * 4096, b"x" * 4097])
@pytest.mark.parametrize("interop", [False, True], ids=["aws-only", "crypto-interop"])
def test_ml_dsa_external_mu(client, algorithm, key_spec, key_size, signature_size, spki_header, message, interop):
    if interop:
        pytest.importorskip("cryptography")
        from cryptography.hazmat.primitives.asymmetric import mldsa
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

        key_factory = {
            "ml-dsa-44": mldsa.MLDSA44PrivateKey.generate,
            "ml-dsa-65": mldsa.MLDSA65PrivateKey.generate,
            "ml-dsa-87": mldsa.MLDSA87PrivateKey.generate,
        }[algorithm]
        key = key_factory()
        public_key = key.public_key()
        raw_key = public_key.public_bytes_raw()
        der_key = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    else:
        raw_key = b"k" * key_size
        der_key = bytes.fromhex(spki_header) + raw_key

    tr = hashlib.shake_256(raw_key).digest(64)
    mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
    if interop:
        signature = key.sign_mu(mu)
        public_key.verify(signature, message, context=b"")
        public_key.verify_mu(key.sign(message, context=b""), mu)
    else:
        signature = b"x" * signature_size

    params = {
        "KeyId": KEY_ARN,
        "Message": mu,
        "MessageType": "EXTERNAL_MU",
        "SigningAlgorithm": "ML_DSA_SHAKE_256",
    }
    with Stubber(client) as stub:
        describe_key(stub, key_spec)
        kms_key = backend(algorithm, client)
        public_key_response = {"PublicKey": der_key}

        # Explicit public-key access and external mu use share a single
        # GetPublicKey request. Test first accessing the key explicitly
        # with cryptography, or lazily retrieving it during signing.
        stub.add_response("get_public_key", public_key_response, {"KeyId": KEY_ARN})
        if interop:
            assert kms_key.get_public_key() == der_key
            load_der_public_key(kms_key.get_public_key()).verify(signature, message, context=b"")
        for _ in range(2):
            stub.add_response("sign", {"Signature": signature}, params)
            assert kms_key.sign(message) == signature

        for _ in range(2):
            stub.add_response("verify", {"SignatureValid": True}, {**params, "Signature": signature})
            assert kms_key.verify(message, signature) is True
        assert kms_key.get_public_key() == der_key
        stub.add_client_error(
            "verify",
            service_error_code="KMSInvalidSignatureException",
            expected_params={**params, "Signature": signature},
        )
        assert kms_key.verify(message, signature) is False
        assert kms_key.verify(message, signature[:-1]) is False
        stub.assert_no_pending_responses()


def test_hmac(client):
    message = b"x" * 4096
    secret = b"test secret"
    raw_mac = hmac.digest(secret, message, "sha256")
    params = {"KeyId": KEY_ARN, "Message": message, "MacAlgorithm": "HMAC_SHA_256"}
    with Stubber(client) as stub:
        describe_key(stub, "HMAC_256", "GENERATE_VERIFY_MAC")
        kms_key = backend("hmac-sha256", client)
        stub.add_response("generate_mac", {"Mac": raw_mac}, params)
        assert kms_key.sign(message) == raw_mac

        stub.add_response("verify_mac", {"MacValid": True}, {**params, "Mac": raw_mac})
        assert kms_key.verify(message, raw_mac) is True
        stub.add_response("verify_mac", {"MacValid": False}, {**params, "Mac": raw_mac})
        assert kms_key.verify(message, raw_mac) is False
        stub.add_client_error(
            "verify_mac", service_error_code="KMSInvalidMacException", expected_params={**params, "Mac": raw_mac}
        )
        assert kms_key.verify(message, raw_mac) is False
        assert kms_key.verify(message, b"") is False
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    "algorithm,key_spec,usage,size",
    [
        ("ed25519", "ECC_NIST_EDWARDS25519", "SIGN_VERIFY", 64),
        ("hmac-sha256", "HMAC_256", "GENERATE_VERIFY_MAC", 32),
    ],
)
@pytest.mark.parametrize("message", [b"", b"x" * 4097])
def test_oversize_or_empty_raw_message(client, algorithm, key_spec, usage, size, message):
    with Stubber(client) as stub:
        describe_key(stub, key_spec, usage)
        kms_key = backend(algorithm, client)
        with pytest.raises(SignatureInputError, match="1 to 4096 bytes"):
            kms_key.sign(message)
        with pytest.raises(SignatureInputError, match="1 to 4096 bytes"):
            kms_key.verify(message, bytes(size))
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    "algorithm,key_spec,usage,operation,response",
    [
        ("ed25519", "ECC_NIST_EDWARDS25519", "SIGN_VERIFY", "sign", {"Signature": bytes(64)}),
        ("hmac-sha256", "HMAC_256", "GENERATE_VERIFY_MAC", "generate_mac", {"Mac": bytes(32)}),
    ],
)
def test_oversized_signature_base_rejected_at_http_boundary(client, algorithm, key_spec, usage, operation, response):
    request = HTTPRequest("POST", "https://example.com/", (), b"example content")
    oversized_url = request.url + "?q=" + "x" * 4097
    with Stubber(client) as stub:
        describe_key(stub, key_spec, usage)
        kms_key = backend(algorithm, client)
        stub.add_response(operation, response)
        headers = sign(request, kms_key)
        oversized = HTTPRequest(request.method, oversized_url, headers, request.body)

        with pytest.raises(SignatureInputError, match="1 to 4096 bytes"):
            sign(HTTPRequest(request.method, oversized_url, (), request.body), kms_key)
        with pytest.raises(VerificationInputError, match="1 to 4096 bytes") as error:
            verify(oversized, kms_key, replay_cache=InMemoryReplayCache())
        assert isinstance(error.value.__cause__, SignatureInputError)
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    "algorithm,key_spec,usage",
    [
        ("ecdsa-p256-sha256", "ECC_SECG_P256K1", "SIGN_VERIFY"),
        ("ml-dsa-44", "ML_DSA_65", "SIGN_VERIFY"),
        ("ed25519", "ECC_NIST_P256", "SIGN_VERIFY"),
        ("rsa-v1_5-sha256", "RSA_2048", "ENCRYPT_DECRYPT"),
        ("hmac-sha256", "HMAC_384", "GENERATE_VERIFY_MAC"),
    ],
)
def test_incompatible_keys(client, algorithm, key_spec, usage):
    with Stubber(client) as stub:
        describe_key(stub, key_spec, usage)
        with pytest.raises(ValueError, match="KMS key is incompatible"):
            backend(algorithm, client)
        stub.assert_no_pending_responses()


def test_default_client(client):
    with Stubber(client) as stub, patch("httpsign.backends.aws.boto3.client", return_value=client) as factory:
        describe_key(stub, "RSA_2048")
        configured = KmsKey(KEY_ALIAS, key_id=KEY_ID, algorithm="rsa-pss-sha512")
        assert configured.key_id == KEY_ID
        factory.assert_called_once_with("kms")
        stub.assert_no_pending_responses()


def test_unknown_algorithm():
    with patch("httpsign.backends.aws.boto3.client") as factory:
        with pytest.raises(ValueError):
            KmsKey(KEY_ALIAS, key_id=KEY_ID, algorithm="unknown")
        factory.assert_not_called()


@pytest.mark.parametrize(
    "algorithm,key_spec,usage,operation,size",
    [
        ("rsa-pss-sha512", "RSA_2048", "SIGN_VERIFY", "verify", 256),
        ("hmac-sha256", "HMAC_256", "GENERATE_VERIFY_MAC", "verify_mac", 32),
    ],
)
@pytest.mark.parametrize("code", ["AccessDeniedException", "KMSInternalException", "DisabledException"])
def test_operational_error_propagates(client, algorithm, key_spec, usage, operation, size, code):
    with Stubber(client) as stub:
        describe_key(stub, key_spec, usage)
        kms_key = backend(algorithm, client)
        stub.add_client_error(operation, service_error_code=code)
        with pytest.raises(ClientError) as error:
            kms_key.verify(b"signature base", bytes(size))
        assert error.value.response["Error"]["Code"] == code


def test_invalid_signature_rejected_by_http_verification(client):
    request = HTTPRequest("POST", "https://example.com/", (), b"example content")
    with Stubber(client) as stub:
        describe_key(stub, "RSA_2048")
        kms_key = backend("rsa-pss-sha512", client)
        params = {"KeyId": KEY_ARN, "Message": ANY, "MessageType": "DIGEST", "SigningAlgorithm": "RSASSA_PSS_SHA_512"}
        signature = bytes(256)
        stub.add_response("sign", {"Signature": signature}, params)
        headers = sign(request, kms_key)
        signed = HTTPRequest(request.method, request.url, headers, request.body)
        stub.add_client_error(
            "verify",
            service_error_code="KMSInvalidSignatureException",
            expected_params={**params, "Signature": signature},
        )
        with pytest.raises(InvalidSignatureError):
            verify(signed, kms_key, replay_cache=InMemoryReplayCache())
        stub.add_response("verify", {"SignatureValid": True}, {**params, "Signature": signature})
        assert isinstance(verify(signed, kms_key, replay_cache=InMemoryReplayCache()), VerificationResult)
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    "signature",
    [
        b"",
        bytes.fromhex("3006020101020101") + b"\x00",  # trailing data
        bytes.fromhex("3003020101"),  # missing integer
        bytes.fromhex("3009020101020101020101"),  # extra integer
        bytes.fromhex("3006020101040101"),  # non-integer member
        bytes.fromhex("30060201ff020101"),  # negative integer
        bytes.fromhex("3006020100020101"),  # zero integer
        bytes.fromhex("300702020001020101"),  # redundant sign byte
        bytes.fromhex("308106020101020101"),  # non-minimal length
        bytes.fromhex("30800201010201010000"),  # indefinite length
        bytes.fromhex("30060201010201"),  # truncated
        bytes((0x30, 38, 0x02, 33, 1)) + bytes(32) + b"\x02\x01\x01",  # r too wide
        b"x" * 73,  # above maximum P-256 DER size
    ],
)
def test_kms_rejects_invalid_ecdsa_der(client, signature):
    with Stubber(client) as stub:
        describe_key(stub, "ECC_NIST_P256")
        kms_key = backend("ecdsa-p256-sha256", client)
        stub.add_response("sign", {"Signature": signature})
        with pytest.raises(ValueError, match="Invalid KMS ECDSA signature"):
            kms_key.sign(b"signature base")
        stub.assert_no_pending_responses()


def test_aws_import_does_not_load_cryptography():
    code = "import sys; import httpsign.backends.aws; sys.exit('cryptography' in sys.modules)"
    subprocess.run([sys.executable, "-c", code], check=True)


def test_get_public_key_cached(client):
    # DER SubjectPublicKeyInfo for an Ed25519 public key.
    der_key = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
    with Stubber(client) as stub:
        describe_key(stub, "ECC_NIST_EDWARDS25519")
        configured = backend("ed25519", client)
        stub.add_response("get_public_key", {"PublicKey": der_key}, {"KeyId": KEY_ARN})
        assert configured.get_public_key() == der_key
        assert configured.get_public_key() == der_key
        stub.assert_no_pending_responses()


def test_get_public_key_rejects_hmac(client):
    with Stubber(client) as stub:
        describe_key(stub, "HMAC_256", "GENERATE_VERIFY_MAC")
        configured = backend("hmac-sha256", client)
        with pytest.raises(ValueError, match="HMAC keys do not have a public key"):
            configured.get_public_key()
        stub.assert_no_pending_responses()


def test_get_public_key_failure_propagates_and_is_not_cached(client):
    der_key = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
    with Stubber(client) as stub:
        describe_key(stub, "ECC_NIST_EDWARDS25519")
        configured = backend("ed25519", client)
        stub.add_client_error(
            "get_public_key", service_error_code="AccessDeniedException", expected_params={"KeyId": KEY_ARN}
        )
        with pytest.raises(ClientError) as error:
            configured.get_public_key()
        assert error.value.response["Error"]["Code"] == "AccessDeniedException"
        stub.add_response("get_public_key", {"PublicKey": der_key}, {"KeyId": KEY_ARN})
        assert configured.get_public_key() == der_key
        stub.assert_no_pending_responses()


def test_ml_dsa_verify_without_signing(client):
    message = b"signature base"
    raw_key = b"k" * 1952
    der_key = bytes.fromhex("308207b2300b0609608648016503040312038207a100") + raw_key
    signature = b"x" * 3309
    tr = hashlib.shake_256(raw_key).digest(64)
    mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
    params = {
        "KeyId": KEY_ARN,
        "Message": mu,
        "MessageType": "EXTERNAL_MU",
        "SigningAlgorithm": "ML_DSA_SHAKE_256",
        "Signature": signature,
    }
    with Stubber(client) as stub:
        describe_key(stub, "ML_DSA_65")
        kms_key = backend("ml-dsa-65", client)
        stub.add_response("get_public_key", {"PublicKey": der_key}, {"KeyId": KEY_ARN})
        stub.add_response("verify", {"SignatureValid": True}, params)
        assert kms_key.verify(message, signature) is True
        assert kms_key.get_public_key() == der_key
        stub.assert_no_pending_responses()
