import pytest

from httpsign.message import HeaderField, HTTPRequest
from httpsign.message_context import _create_message_context
from httpsign.signature_fields import _parse_signature_fields


class TestSignatureFields:
    def parse(self, *headers, label="sig1"):
        message = HTTPRequest(
            "GET",
            "https://example.com/",
            tuple(HeaderField(name, value) for name, value in headers),
        )
        return _parse_signature_fields(_create_message_context(message), label=label)

    def test_preserves_component_and_parameter_order(self):
        label, components, parameters, signature = self.parse(
            (
                "Signature-Input",
                'sig1=("@query-param";name="a" "content-digest";key="sha-256";sf "@method")'
                ';keyid="key-a";created=123;extension=42;nonce="nonce-a"',
            ),
            ("Signature", "sig1=:YWJj:"),
        )
        assert label == "sig1"
        assert components == [
            ("@query-param", {"name": "a"}),
            ("content-digest", {"key": "sha-256", "sf": True}),
            ("@method", {}),
        ]
        assert list(components[1][1]) == ["key", "sf"]
        assert list(parameters.items()) == [
            ("keyid", "key-a"),
            ("created", 123),
            ("extension", 42),
            ("nonce", "nonce-a"),
        ]
        assert signature == b"abc"

    def test_selects_matching_label_across_header_lines(self):
        assert self.parse(
            ("signature-input", 'other=("@path")'),
            ("SIGNATURE-INPUT", 'sig1=("@method")'),
            ("Signature", "sig1=:YWJj:"),
            ("signature", "other=:eHl6:"),
        ) == ("sig1", [("@method", {})], {}, b"abc")

    def test_explicit_label(self):
        assert self.parse(
            ("Signature-Input", 'sig1=("@method"),other=("@path")'),
            ("Signature", "sig1=:YWJj:,other=:eHl6:"),
            label="other",
        ) == ("other", [("@path", {})], {}, b"xyz")

    def test_auto_selects_single_label(self):
        assert self.parse(
            ("Signature-Input", 'other=("@path")'),
            ("Signature", "other=:eHl6:"),
            label=None,
        ) == ("other", [("@path", {})], {}, b"xyz")

    def test_auto_selection_rejects_multiple_labels(self):
        with pytest.raises(ValueError, match="Multiple signature inputs"):
            self.parse(
                ("Signature-Input", 'sig1=("@method"),other=("@path")'),
                ("Signature", "sig1=:YWJj:,other=:eHl6:"),
                label=None,
            )

    @pytest.mark.parametrize(
        "inputs, signatures",
        (
            ('sig1=("@method"),other=("@path")', "sig1=:YWJj:"),
            ('sig1=("@method")', "sig1=:YWJj:,other=:eHl6:"),
        ),
    )
    def test_rejects_unmatched_labels_even_when_selected_pair_exists(self, inputs, signatures):
        with pytest.raises(ValueError, match="labels do not match"):
            self.parse(("Signature-Input", inputs), ("Signature", signatures))

    @pytest.mark.parametrize(
        "values",
        (
            ("sig1=:YWJj:,sig1=:eHl6:",),
            ("sig1=:YWJj:,\r\n sig1=:eHl6:",),
            ("sig1=:YWJj:", "sig1=:eHl6:"),
        ),
    )
    def test_rejects_duplicate_signature_labels(self, values):
        with pytest.raises(ValueError, match="Duplicate structured field key"):
            self.parse(
                ("Signature-Input", 'sig1=("@method")'),
                *(("Signature", value) for value in values),
            )

    @pytest.mark.parametrize("value", ('sig1="abc"', "sig1=123", "sig1", "sig1=(:YWJj:)", "sig1=::", "sig1=:!!:"))
    def test_rejects_invalid_signature_values(self, value):
        with pytest.raises(ValueError):
            self.parse(
                ("Signature-Input", 'sig1=("@method")'),
                ("Signature", value),
            )

    @pytest.mark.parametrize("value", ('sig1="@method"', "sig1=(123)", 'sig1=("@method"'))
    def test_rejects_invalid_input_member(self, value):
        with pytest.raises(ValueError):
            self.parse(("Signature-Input", value), ("Signature", "sig1=:YWJj:"))
