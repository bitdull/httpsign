from dataclasses import FrozenInstanceError

import pytest

from httpsign.constants import DEFAULT_SIGNATURE_LABEL
from httpsign.message import HeaderField, HTTPRequest, HTTPResponse
from httpsign.unverified import SignatureParameters, get_unverified_parameters


class TestGetUnverifiedParameters:
    def message(self, *values):
        return HTTPRequest(
            "GET",
            "https://example.com/",
            tuple(HeaderField("Signature-Input", value) for value in values),
        )

    def test_extracts_key_id_without_signature_header(self):
        message = self.message('sig1=("@method");created=123;keyid="key-a"')
        assert get_unverified_parameters(message).key_id == "key-a"

    def test_response_and_case_insensitive_header(self):
        message = HTTPResponse(
            200,
            (HeaderField("signature-input", 'sig1=("@status");keyid="key-b"'),),
        )
        assert get_unverified_parameters(message).key_id == "key-b"

    def test_missing_key_id(self):
        assert get_unverified_parameters(self.message('sig1=("@method");created=123')).key_id is None

    def test_empty_key_id_is_not_missing(self):
        assert get_unverified_parameters(self.message('sig1=("@method");keyid=""')).key_id == ""

    def test_escaped_key_id(self):
        message = self.message(r'sig1=("@method");keyid="a\"b\\c"')
        assert get_unverified_parameters(message).key_id == 'a"b\\c'

    def test_uses_member_parameter_not_component_parameter(self):
        message = self.message('sig1=("@method";keyid="ignored")')
        assert get_unverified_parameters(message).key_id is None

    def test_selects_explicit_label(self):
        message = self.message('a=("@method");keyid="key-a", b=("@path");keyid="key-b"')
        assert get_unverified_parameters(message, label="a").key_id == "key-a"
        assert get_unverified_parameters(message, label="b").key_id == "key-b"

    def test_combines_multiple_header_lines(self):
        message = self.message('a=("@method");keyid="key-a"', 'b=("@path");keyid="key-b"')
        assert get_unverified_parameters(message, label="b").key_id == "key-b"
        with pytest.raises(ValueError, match="Multiple signature inputs"):
            get_unverified_parameters(message, label=None)

    def test_automatic_selection_is_ambiguous_for_multiple_members(self):
        message = self.message('a=("@method");keyid="key-a", b=("@path");keyid="key-b"')
        with pytest.raises(ValueError, match="Multiple signature inputs"):
            get_unverified_parameters(message, label=None)

    def test_unknown_label(self):
        with pytest.raises(ValueError, match="Signature input not found"):
            get_unverified_parameters(self.message('sig1=("@method")'), label="missing")

    def test_missing_signature_input(self):
        with pytest.raises(ValueError, match="Missing Signature-Input"):
            get_unverified_parameters(self.message())

    def test_empty_signature_input(self):
        with pytest.raises(ValueError, match="No signature inputs found"):
            get_unverified_parameters(self.message(""))

    @pytest.mark.parametrize(
        "value",
        (
            'sig1=("@method"',
            'sig1=("@method");keyid="unterminated',
            'sig1=("@method"),',
            'sig1=("@method");keyid="é"',
        ),
    )
    def test_malformed_signature_input(self, value):
        with pytest.raises(ValueError):
            get_unverified_parameters(self.message(value))

    @pytest.mark.parametrize(
        "values",
        (
            ('sig1=("@method");keyid="a", sig1=("@path");keyid="b"',),
            ('sig1=("@method");keyid="a"', 'sig1=("@path");keyid="b"'),
        ),
    )
    def test_duplicate_labels_rejected(self, values):
        with pytest.raises(ValueError, match="Duplicate structured field key"):
            get_unverified_parameters(self.message(*values), label="sig1")

    def test_duplicate_key_id_rejected(self):
        message = self.message('sig1=("@method");keyid="a";keyid="b"')
        with pytest.raises(ValueError, match="Duplicate structured field key"):
            get_unverified_parameters(message)

    @pytest.mark.parametrize(
        "value",
        (
            'sig1=("@method");keyid',
            'sig1=("@method");keyid=123',
            'sig1=("@method");keyid=token',
            'sig1=("@method");keyid=:YWJj:',
        ),
    )
    def test_key_id_must_be_string(self, value):
        with pytest.raises(ValueError, match="keyid must be a string"):
            get_unverified_parameters(self.message(value))

    @pytest.mark.parametrize("value", ('sig1="@method";keyid="key"', 'sig1=(123);keyid="key"'))
    def test_requires_inner_list_and_string_component_identifiers(self, value):
        with pytest.raises(ValueError):
            get_unverified_parameters(self.message(value))

    def test_unsupported_message_or_label_type(self):
        with pytest.raises(TypeError):
            get_unverified_parameters(None)
        with pytest.raises(TypeError):
            get_unverified_parameters(self.message('sig1=("@method")'), label=123)

    def test_extracts_all_standard_parameters(self):
        message = self.message(
            'sig1=("@method" "content-digest");created=123;expires=143'
            ';nonce="nonce-a";alg="ed25519";keyid="key-a";tag="app"'
        )
        assert get_unverified_parameters(message) == SignatureParameters(
            created=123,
            expires=143,
            nonce="nonce-a",
            algorithm="ed25519",
            key_id="key-a",
            tag="app",
        )

    @pytest.mark.parametrize(
        "parameter, expected",
        (
            (';keyid="key-a"', SignatureParameters(key_id="key-a")),
            (';alg="ed25519"', SignatureParameters(algorithm="ed25519")),
            (";created=0", SignatureParameters(created=0)),
            (";expires=123", SignatureParameters(expires=123)),
            (';nonce=""', SignatureParameters(nonce="")),
            (';tag=""', SignatureParameters(tag="")),
            ("", SignatureParameters()),
        ),
    )
    def test_parameters_independently_optional(self, parameter, expected):
        message = self.message(f'sig1=("@method"){parameter}')
        assert get_unverified_parameters(message) == expected

    def test_algorithm_is_untrusted_and_not_resolved(self):
        message = self.message('sig1=("@method");keyid="key-a";alg="unknown-algorithm"')
        assert get_unverified_parameters(message) == SignatureParameters(key_id="key-a", algorithm="unknown-algorithm")

    def test_key_id_and_algorithm_select_label(self):
        message = self.message(
            'a=("@method");keyid="key-a";alg="ed25519"',
            'b=("@path");keyid="key-b";alg="rsa-pss-sha512"',
        )
        assert get_unverified_parameters(message, label="b") == SignatureParameters(
            key_id="key-b", algorithm="rsa-pss-sha512"
        )
        with pytest.raises(ValueError, match="Multiple signature inputs"):
            get_unverified_parameters(message, label=None)

    @pytest.mark.parametrize("name", ("alg", "nonce", "tag"))
    @pytest.mark.parametrize("value", ("", "=123", "=token", "=:YWJj:"))
    def test_string_parameters_must_be_strings(self, name, value):
        message = self.message(f'sig1=("@method");{name}{value}')
        with pytest.raises(ValueError, match=f"{name} must be a string"):
            get_unverified_parameters(message)

    @pytest.mark.parametrize("name", ("created", "expires"))
    @pytest.mark.parametrize("value", ("", "=?0", '="123"', "=1.5", "=@123"))
    def test_timestamp_parameters_must_be_integers(self, name, value):
        message = self.message(f'sig1=("@method");{name}{value}')
        with pytest.raises(ValueError, match=f"{name} must be an integer"):
            get_unverified_parameters(message)

    def test_parameters_are_frozen(self):
        parameters = get_unverified_parameters(self.message('sig1=("@method");keyid="key-a"'))
        with pytest.raises(FrozenInstanceError):
            parameters.key_id = "key-b"

    def test_extension_parameters_and_components_not_exposed(self):
        message = self.message('sig1=("@method" "content-type");keyid="key-a";extension=42')
        assert get_unverified_parameters(message) == SignatureParameters(key_id="key-a")

    def test_duplicate_algorithm_rejected(self):
        message = self.message('sig1=("@method");alg="ed25519";alg="rsa-pss-sha512"')
        with pytest.raises(ValueError, match="Duplicate structured field key"):
            get_unverified_parameters(message)

    def test_default_selects_sig1_even_with_multiple_members(self):
        assert DEFAULT_SIGNATURE_LABEL == "sig1"
        message = self.message(
            'other=("@method");keyid="key-b";alg="rsa-pss-sha512"',
            'sig1=("@method");keyid="key-a";alg="ed25519"',
        )
        assert get_unverified_parameters(message) == SignatureParameters(key_id="key-a", algorithm="ed25519")

    def test_default_does_not_fall_back_to_another_label(self):
        message = self.message('other=("@method");keyid="key-a";alg="ed25519"')
        with pytest.raises(ValueError, match="Signature input not found"):
            get_unverified_parameters(message)
        assert get_unverified_parameters(message, label=None) == SignatureParameters(
            key_id="key-a", algorithm="ed25519"
        )
