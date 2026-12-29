import subprocess
import sys

import httpsign


class TestPublicAPI:
    def test_supported_public_exports(self):
        expected = {
            "Component",
            "ComponentParameter",
            "ContentDigestError",
            "DigestAlgorithm",
            "HTTPRequest",
            "HTTPResponse",
            "HeaderField",
            "HeaderFields",
            "InMemoryReplayCache",
            "InvalidSignatureError",
            "PolicyViolationError",
            "ReplayCache",
            "ReplayCacheExpiredError",
            "ReplayCacheFullError",
            "ReplayDetectedError",
            "SignatureAlgorithm",
            "SignatureFormatError",
            "SignatureInputError",
            "SignatureParameters",
            "Signer",
            "SigningPolicy",
            "VerificationError",
            "VerificationInputError",
            "VerificationPolicy",
            "VerificationResult",
            "Verifier",
            "get_unverified_parameters",
            "sign",
            "verify",
        }
        assert set(httpsign.__all__) == expected
        assert len(httpsign.__all__) == len(expected)
        for name in expected:
            assert hasattr(httpsign, name)

    def test_import_does_not_load_optional_backend_dependencies(self):
        code = "import sys, httpsign; sys.exit(any(name in sys.modules for name in ('cryptography', 'boto3', 'botocore', 'mldsa_mu')))"
        subprocess.run([sys.executable, "-c", code], check=True)
