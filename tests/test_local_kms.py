"""Functional tests against Local KMS using its seeded keys.

Start Local KMS with KMS_SEED_PATH=/seed.yaml. Override the endpoint with
LOCAL_KMS_ENDPOINT; set REQUIRE_KMS=true to fail instead of skipping when
the service is unreachable. These tests never use real AWS credentials.
"""

import os
from dataclasses import dataclass, replace

import pytest

pytest.importorskip("boto3")
pytest.importorskip("pyasn1")
pytest.importorskip("mldsa_mu")

import boto3
from botocore.config import Config
from botocore.exceptions import EndpointConnectionError
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ

from httpsign import (
    Component,
    ContentDigestError,
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    InvalidSignatureError,
    SignatureInputError,
    VerificationInputError,
    sign,
    verify,
)
from httpsign.algorithms import SignatureAlgorithm
from httpsign.backends.aws import KmsKey

pytestmark = pytest.mark.integration

ENDPOINT = os.environ.get("LOCAL_KMS_ENDPOINT", "http://localhost:8080")
REQUIRE_KMS = os.environ.get("REQUIRE_KMS", "").lower() in ("1", "true", "yes")
KEY_ID = "http-signature-key"


@dataclass(frozen=True)
class Case:
    algorithm: SignatureAlgorithm
    key_spec: str
    kms_algorithm: str
    signature_size: int

    @property
    def alias(self):
        usage = "generate_verify_mac" if self.algorithm is SignatureAlgorithm.HMAC_SHA256 else "sign_verify"
        return f"alias/seed_{self.key_spec.lower()}_{usage}"

    @property
    def raw_only(self):
        return self.algorithm in (SignatureAlgorithm.ED25519, SignatureAlgorithm.HMAC_SHA256)

    @property
    def ecdsa(self):
        return self.algorithm in (SignatureAlgorithm.ECDSA_P256_SHA256, SignatureAlgorithm.ECDSA_P384_SHA384)


CASES = [
    *[
        Case(algorithm, f"RSA_{size}", kms_algorithm, size // 8)
        for algorithm, kms_algorithm in (
            (SignatureAlgorithm.RSA_PSS_SHA512, "RSASSA_PSS_SHA_512"),
            (SignatureAlgorithm.RSA_V1_5_SHA256, "RSASSA_PKCS1_V1_5_SHA_256"),
        )
        for size in (2048, 3072, 4096)
    ],
    Case(SignatureAlgorithm.ECDSA_P256_SHA256, "ECC_NIST_P256", "ECDSA_SHA_256", 64),
    Case(SignatureAlgorithm.ECDSA_P384_SHA384, "ECC_NIST_P384", "ECDSA_SHA_384", 96),
    Case(SignatureAlgorithm.ED25519, "ECC_NIST_EDWARDS25519", "ED25519_SHA_512", 64),
    Case(SignatureAlgorithm.HMAC_SHA256, "HMAC_256", "HMAC_SHA_256", 32),
    Case(SignatureAlgorithm.ML_DSA_44, "ML_DSA_44", "ML_DSA_SHAKE_256", 2420),
    Case(SignatureAlgorithm.ML_DSA_65, "ML_DSA_65", "ML_DSA_SHAKE_256", 3309),
    Case(SignatureAlgorithm.ML_DSA_87, "ML_DSA_87", "ML_DSA_SHAKE_256", 4627),
]


def case_id(case):
    return f"{case.algorithm}-{case.key_spec}"


@pytest.fixture(scope="module")
def client():
    kms = boto3.client(
        "kms",
        endpoint_url=ENDPOINT,
        region_name="eu-west-2",
        aws_access_key_id="local",
        aws_secret_access_key="local",
        config=Config(retries={"max_attempts": 1}, connect_timeout=5, read_timeout=10),
    )
    try:
        kms.describe_key(KeyId="alias/seed_ecc_nist_p256_sign_verify")
    except EndpointConnectionError:
        unavailable = pytest.fail if REQUIRE_KMS else pytest.skip
        unavailable(f"Local KMS not reachable at {ENDPOINT}")
    yield kms
    kms.close()


def backend(client, case, *, kms_key_id=None):
    return KmsKey(kms_key_id or case.alias, key_id=KEY_ID, algorithm=case.algorithm, client=client)


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_backend_interoperates_with_raw_kms(client, case):
    # Use RAW directly, so KMS hashes the original bytes itself rather than
    # using the library's DIGEST or EXTERNAL_MU message preparation.
    # Also exercise the maximum allowed RAW message size.
    message = b"x" * 4096
    other = b"y" + message[1:]
    key = backend(client, case)
    signature = key.sign(message)
    assert len(signature) == case.signature_size

    if case.algorithm is SignatureAlgorithm.HMAC_SHA256:
        params = {"KeyId": case.alias, "Message": message, "MacAlgorithm": case.kms_algorithm}
        assert client.verify_mac(**params, Mac=signature)["MacValid"]
        kms_signature = client.generate_mac(**params)["Mac"]
    else:
        params = {
            "KeyId": case.alias,
            "Message": message,
            "MessageType": "RAW",
            "SigningAlgorithm": case.kms_algorithm,
        }
        # ECDSA uses fixed-width r || s on the wire but DER in KMS.
        # Convert independently of the backend under test.
        if case.ecdsa:
            width = case.signature_size // 2
            sequence = univ.Sequence()
            sequence.setComponentByPosition(0, univ.Integer(int.from_bytes(signature[:width], "big")))
            sequence.setComponentByPosition(1, univ.Integer(int.from_bytes(signature[width:], "big")))
            signature = encoder.encode(sequence)
        assert client.verify(**params, Signature=signature)["SignatureValid"]

        kms_signature = client.sign(**params)["Signature"]
        if case.ecdsa:
            sequence, remainder = decoder.decode(kms_signature, asn1Spec=univ.SequenceOf(componentType=univ.Integer()))
            assert not remainder
            assert len(sequence) == 2
            kms_signature = b"".join(int(value).to_bytes(width, "big") for value in sequence)

    # Verify independently produced signatures, not just the ones we signed.
    assert len(kms_signature) == case.signature_size
    assert key.verify(message, kms_signature)
    assert not key.verify(other, kms_signature)
    assert not key.verify(message, kms_signature[:-1])


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_sign_and_verify_http_request(client, case):
    signer = backend(client, case)
    # Resolve the verifier separately using a key ID rather than the alias.
    key_id = client.describe_key(KeyId=case.alias)["KeyMetadata"]["KeyId"]
    verifier = backend(client, case, kms_key_id=key_id)
    request = HTTPRequest("POST", "https://example.com/messages?to=bob", (), b"Hello, Bob!")
    signed = replace(request, headers=sign(request, signer))

    result = verify(signed, verifier, replay_cache=InMemoryReplayCache())
    assert result.parameters.key_id == KEY_ID
    assert result.parameters.algorithm == case.algorithm
    assert result.components[Component("@method")] == "POST"

    # Changing a covered component must reach the cryptographic rejection path.
    with pytest.raises(InvalidSignatureError):
        verify(replace(signed, url="https://example.com/messages?to=eve"), verifier, replay_cache=InMemoryReplayCache())

    with pytest.raises(ContentDigestError):
        verify(replace(signed, body=b"Hello, Eve!"), verifier, replay_cache=InMemoryReplayCache())


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_sign_and_verify_http_response(client, case):
    signer = backend(client, case)
    key_id = client.describe_key(KeyId=case.alias)["KeyMetadata"]["KeyId"]
    verifier = backend(client, case, kms_key_id=key_id)
    response = HTTPResponse(200, (), b"Hello, Alice!")
    signed = replace(response, headers=sign(response, signer))

    result = verify(signed, verifier, replay_cache=InMemoryReplayCache())
    assert result.parameters.key_id == KEY_ID
    assert result.parameters.algorithm == case.algorithm
    assert result.components[Component("@status")] == "200"

    with pytest.raises(InvalidSignatureError):
        verify(replace(signed, status_code=201), verifier, replay_cache=InMemoryReplayCache())

    with pytest.raises(ContentDigestError):
        verify(replace(signed, body=b"Hello, Eve!"), verifier, replay_cache=InMemoryReplayCache())


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_large_signature_base(client, case):
    key = backend(client, case)
    request = HTTPRequest("POST", "https://example.com/messages", (), b"Hello, Bob!")
    # A large body alone is not sufficient: only its digest is signed.
    large_request = replace(request, url=request.url + "?q=" + "x" * 10_000)

    if case.raw_only:
        with pytest.raises(SignatureInputError, match="1 to 4096 bytes"):
            sign(large_request, key)
        signed = replace(request, headers=sign(request, key))
        with pytest.raises(VerificationInputError, match="1 to 4096 bytes"):
            verify(replace(signed, url=large_request.url), key, replay_cache=InMemoryReplayCache())
    else:
        signed = replace(large_request, headers=sign(large_request, key))
        verify(signed, key, replay_cache=InMemoryReplayCache())


@pytest.mark.crypto_interop
@pytest.mark.parametrize(
    "case", [case for case in CASES if case.algorithm is not SignatureAlgorithm.HMAC_SHA256], ids=case_id
)
def test_local_crypto_verifies_kms_signature(client, case):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    from httpsign.backends.crypto import CryptoVerifier

    key = backend(client, case)
    public_key = load_der_public_key(key.get_public_key())
    verifier = CryptoVerifier(public_key, key_id=KEY_ID, algorithm=case.algorithm)

    # The independent crypto backend verifies the original bytes, including
    # pure ML-DSA signatures generated with EXTERNAL_MU by Local KMS.
    message = b"x" * (4096 if case.raw_only else 8192)
    signature = key.sign(message)
    assert verifier.verify(message, signature)
    assert not verifier.verify(b"y" + message[1:], signature)


@pytest.mark.parametrize(
    ("algorithm", "alias"),
    [
        (SignatureAlgorithm.ECDSA_P256_SHA256, "alias/seed_ecc_secg_p256k1_sign_verify"),
        (SignatureAlgorithm.ED25519, "alias/seed_ecc_nist_p256_sign_verify"),
        (SignatureAlgorithm.RSA_V1_5_SHA256, "alias/seed_rsa_2048_encrypt_decrypt"),
        (SignatureAlgorithm.ML_DSA_44, "alias/seed_ml_dsa_65_sign_verify"),
        (SignatureAlgorithm.HMAC_SHA256, "alias/seed_hmac_384_generate_verify_mac"),
    ],
)
def test_incompatible_keys_rejected(client, algorithm, alias):
    with pytest.raises(ValueError, match="KMS key is incompatible"):
        KmsKey(alias, key_id=KEY_ID, algorithm=algorithm, client=client)


def test_cases_cover_every_supported_algorithm():
    assert {case.algorithm for case in CASES} == set(SignatureAlgorithm)
