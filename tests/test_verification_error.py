import pytest

from httpsign.exceptions import (
    ContentDigestError,
    InvalidSignatureError,
    PolicyViolationError,
    ReplayDetectedError,
    SignatureFormatError,
    SignatureInputError,
    VerificationError,
    VerificationInputError,
)
from httpsign.message import HTTPRequest
from httpsign.unverified import get_unverified_parameters
from httpsign.verification import VerificationError as VerifyModuleError


class TestVerificationError:
    def test_exception_is_value_error_and_publicly_importable(self):
        assert issubclass(VerificationError, ValueError)
        assert VerificationError is VerifyModuleError

    @pytest.mark.parametrize(
        "error_type",
        (
            SignatureFormatError,
            PolicyViolationError,
            InvalidSignatureError,
            VerificationInputError,
            ContentDigestError,
            ReplayDetectedError,
        ),
    )
    def test_specific_errors_inherit_verification_error(self, error_type):
        with pytest.raises(VerificationError):
            raise error_type("Rejected request")

    def test_signature_input_error_is_not_a_verification_error(self):
        assert issubclass(SignatureInputError, ValueError)
        assert not issubclass(SignatureInputError, VerificationError)

    def test_unverified_parameter_extraction_retains_its_error_type(self):
        with pytest.raises(ValueError, match="Missing Signature-Input") as error:
            get_unverified_parameters(HTTPRequest("GET", "https://example.com/", ()))
        assert type(error.value) is ValueError
