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
            "SignatureParameters",
            "Signer",
            "SigningPolicy",
            "VerificationError",
            "VerificationPolicy",
            "Verifier",
            "get_unverified_parameters",
            "sign",
            "verify",
        }
        assert set(httpsign.__all__) == expected
        assert len(httpsign.__all__) == len(expected)
        for name in expected:
            assert hasattr(httpsign, name)

    def test_import_does_not_load_optional_crypto_dependency(self):
        code = "import sys, httpsign; sys.exit('cryptography' in sys.modules)"
        subprocess.run([sys.executable, "-c", code], check=True)
