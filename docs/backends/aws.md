# AWS KMS

Install `httpsign[aws]` to sign and verify directly in AWS Key Management
Service. This extra does not require cryptography.

## Configure a KMS key

```python
import boto3

from httpsign.backends.aws import KmsKey

client = boto3.client("kms", region_name="eu-west-2")
kms_key = KmsKey(
    kms_key_id="alias/http-signing",
    algorithm="ecdsa-p256-sha256",
    key_id="my-signing-key",
    client=client,
)
```

`KmsKey` implements both the `Signer` and `Verifier` protocols. Pass the
configured instance to the top-level `sign()` and/or `verify()` as usual.
Either operation can be used independently, with separate IAM roles if desired.
No credentials should be embedded in the application or documentation.

When `client` is omitted, the backend calls `boto3.client("kms")` using
boto3's usual credential and region resolution. Inject a configured client
to use a specific session, region, credentials or client settings.

The HTTP signature `key_id` is independent of `kms_key_id`. The former is
part of the signature; the latter can be a KMS key ID, ARN or alias accepted
by KMS. Both are trusted configuration. The constructor calls DescribeKey
to check the key's type and usage and binds the instance to the resolved ARN.
Reuse instances; recreate one when deliberately rotating an alias to a new
key. Keep old trusted key mappings as appropriate during rotation.

## Supported algorithms and key specifications

| Signature algorithm | KMS key specification |
| --- | --- |
| `rsa-pss-sha512` | `RSA_2048`, `RSA_3072`, `RSA_4096` |
| `rsa-v1_5-sha256` | `RSA_2048`, `RSA_3072`, `RSA_4096` |
| `ecdsa-p256-sha256` | `ECC_NIST_P256` |
| `ecdsa-p384-sha384` | `ECC_NIST_P384` |
| `ed25519` | `ECC_NIST_EDWARDS25519` |
| `hmac-sha256` | `HMAC_256` |
| `ml-dsa-44` | `ML_DSA_44` |
| `ml-dsa-65` | `ML_DSA_65` |
| `ml-dsa-87` | `ML_DSA_87` |

Usage must be `SIGN_VERIFY` for asymmetric keys or `GENERATE_VERIFY_MAC`
for HMAC. Key and algorithm availability depend on the AWS region.

## Permissions

Authorise the configured key in IAM and its KMS key policy.

| Operation | Required permissions |
| --- | --- |
| Construct/validate the backend | `kms:DescribeKey` |
| Sign asymmetric messages | `kms:Sign` |
| Verify asymmetric messages | `kms:Verify` |
| Generate HMAC | `kms:GenerateMac` |
| Verify HMAC | `kms:VerifyMac` |
| Retrieve asymmetric public key or prepare ML-DSA input | `kms:GetPublicKey` |

Grant only the operations required by the role. An asymmetric verify-only
service need not be allowed to sign.

## Input preparation and constraints

- RSA and ECDSA: hash the complete signature base locally and submit the
  digest to KMS with DIGEST message type. ECDSA DER signatures are converted
  to or from the required fixed-width RFC representation.
- ML-DSA: compute the FIPS 204 external message representative locally using
  mldsa-mu and the KMS public key, then use EXTERNAL_MU with an empty context
  for pure ML-DSA.
- HMAC-SHA256 and pure Ed25519: the signature base must be 1–4,096 bytes, not
  the underlying HTTP body. The backend does not silently substitute a
  pre-hashed variant.

An unacceptable input raises `SignatureInputError` from the backend (or
from `sign()`); the public `verify()` translates it to
`VerificationInputError`. The backend returns `False` for invalid
signatures and preserves operational exceptions such as access denial or
network failure. Direct verification always uses KMS, so budget for its
latency, quotas and availability.

## Optional local verification

`get_public_key()` retrieves and caches the DER-encoded SubjectPublicKeyInfo
for an asymmetric key, including for ML-DSA input preparation. It raises
`ValueError` for HMAC keys.

If you separately install the crypto extra, you can construct a local verifier:

```python
from cryptography.hazmat.primitives.serialization import load_der_public_key
from httpsign.backends.crypto import CryptoVerifier

public_key = load_der_public_key(kms_key.get_public_key())
local_verifier = CryptoVerifier(
    public_key,
    algorithm=kms_key.algorithm,
    key_id=kms_key.key_id,
)
```

This is a separate verification decision; retrieving the public key does not
change the behaviour of the KMS backend. Configure the origin and trust of
the KMS key independently of received signature metadata.

See the [backend API reference](../reference/backends.md).
