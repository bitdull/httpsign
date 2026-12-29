from unittest.mock import Mock, patch

import pytest

from httpsign import VerificationResult, sign, verify
from httpsign.component import Component
from httpsign.exceptions import PolicyViolationError, SignatureFormatError
from httpsign.message import HeaderField, HTTPRequest
from httpsign.message_components import _component_available
from httpsign.policy_verify import VerificationPolicy


class TestVerifyComponent:
    def check_components(
        self,
        identifiers,
        *,
        headers=(),
        url="https://example.com/",
        method="GET",
        required=(Component("@method"),),
        conditional=(),
        error=None,
        error_type=SignatureFormatError,
    ):
        message = HTTPRequest(
            method,
            url,
            (
                *headers,
                HeaderField("Signature-Input", f"sig1=({identifiers})"),
                HeaderField("Signature", "sig1=:YWJj:"),
            ),
        )
        policy = VerificationPolicy(
            required_components=required,
            required_if_present=conditional,
            require_created=False,
            require_expires=False,
            max_age=None,
            require_nonce=False,
            require_keyid=False,
        )
        verifier = Mock(key_id="test-key", algorithm="ed25519")
        verifier.verify.return_value = True
        if error is None:
            assert isinstance(verify(message, verifier, replay_cache=None, policy=policy), VerificationResult)
        else:
            with pytest.raises(error_type, match=error):
                verify(message, verifier, replay_cache=None, policy=policy)
        if error is None:
            verifier.verify.assert_called_once()
        else:
            assert verifier.mock_calls == []

    def test_required_components_must_be_covered(self):
        self.check_components(
            '"@method"',
            required=(Component("@method"), Component("@path")),
            error="Required component not covered",
            error_type=PolicyViolationError,
        )

    def test_empty_covered_components_rejected(self):
        self.check_components("", error="Required component not covered", error_type=PolicyViolationError)

    @pytest.mark.parametrize("identifier", ('"x-dict";key="b"', '"x-dict"'))
    def test_required_component_matches_parameters_exactly(self, identifier):
        self.check_components(
            identifier,
            headers=(HeaderField("X-Dict", "a=1,b=2"),),
            required=(Component("x-dict", (("key", "a"),)),),
            error="Required component not covered",
            error_type=PolicyViolationError,
        )

    def test_conditional_component_absent(self):
        self.check_components(
            '"@method"',
            conditional=(Component("content-type"),),
        )

    def test_conditional_component_present_must_be_covered(self):
        self.check_components(
            '"@method"',
            headers=(HeaderField("Content-Type", ""),),
            conditional=(Component("content-type"),),
            error="Component present but not covered",
            error_type=PolicyViolationError,
        )

    def test_conditional_component_present_and_covered(self):
        self.check_components(
            '"content-type" "@method"',
            headers=(HeaderField("Content-Type", ""),),
            conditional=(Component("content-type"),),
        )

    def test_conditional_dictionary_member_presence(self):
        conditional = (Component("x-dict", (("key", "b"),)),)
        self.check_components(
            '"@method"',
            headers=(HeaderField("X-Dict", "a=1"),),
            conditional=conditional,
        )
        self.check_components(
            '"@method" "x-dict";key="a"',
            headers=(HeaderField("X-Dict", "a=1"), HeaderField("x-dict", "b=2")),
            conditional=conditional,
            error="Component present but not covered",
            error_type=PolicyViolationError,
        )
        self.check_components(
            '"@method" "x-dict";key="b"',
            headers=(HeaderField("X-Dict", "a=1"), HeaderField("x-dict", "b=2")),
            conditional=conditional,
        )

    def test_additional_valid_components_allowed(self):
        self.check_components(
            '"@path" "x-test" "@method" "@query"',
            headers=(HeaderField("X-Test", ""),),
            url="https://example.com",
        )

    def test_covered_header_must_exist(self):
        self.check_components('"@method" "x-test"', error="Covered component not present")
        self.check_components(
            '"@method" "x-test"',
            required=(Component("@method"), Component("x-test")),
            error="Covered component not present",
        )

    def test_covered_dictionary_member_must_exist(self):
        self.check_components(
            '"@method" "x-dict";key="b"',
            headers=(HeaderField("X-Dict", "a=1"),),
            error="Covered component not present",
        )

    def test_malformed_dictionary_rejected(self):
        self.check_components(
            '"@method" "x-dict";key="b"',
            headers=(HeaderField("X-Dict", 'b="unterminated'),),
            error=".",
        )

    def test_distinct_dictionary_members_allowed(self):
        self.check_components(
            '"@method" "x-dict";key="b" "x-dict";key="a"',
            headers=(HeaderField("X-Dict", "a=1"), HeaderField("x-dict", "b=2")),
        )

    def test_named_query_parameter_presence(self):
        self.check_components(
            '"@method" "@query-param";name="x" "@query-param";name="a%20b"',
            url="https://example.com/?x=&a+b=1",
        )
        self.check_components(
            '"@method" "@query-param";name="missing"',
            error="Covered component not present",
        )

    @pytest.mark.parametrize("query", ("x=%FF", "%FE=1", "x=1&bad=%C3"))
    def test_invalid_utf8_query_parameters_rejected(self, query):
        self.check_components(
            '"@method" "@query-param";name="x"',
            url=f"https://example.com/?{query}",
            error="Query parameters must be valid UTF-8",
        )

    def test_invalid_utf8_conditional_query_parameter_rejected(self):
        self.check_components(
            '"@method"',
            url="https://example.com/?x=%FF",
            conditional=(Component("@query-param", (("name", "x"),)),),
            error="Query parameters must be valid UTF-8",
        )

    def test_repeated_named_query_parameter_rejected(self):
        self.check_components(
            '"@method" "@query-param";name="x"',
            url="https://example.com/?x=1&x=2",
            error="Repeated query parameter",
        )

    @pytest.mark.parametrize(
        "name, query_name",
        (
            ("x", "x"),
            ("user%20id", "user+id"),
            ("user%20id", "user%20id"),
            ("fa%C3%A7ade", "fa%c3%a7ade"),
            ("a%7Eb", "a~b"),
            ("A%2FB", "A%2fB"),
            ("", ""),
        ),
    )
    def test_conditional_query_parameter_must_be_covered(self, name, query_name):
        conditional = (Component("@query-param", (("name", name),)),)
        self.check_components('"@method"', conditional=conditional)
        url = f"https://example.com/?{query_name}="
        self.check_components(
            '"@method"',
            url=url,
            conditional=conditional,
            error="Component present but not covered",
            error_type=PolicyViolationError,
        )
        self.check_components(
            f'"@method" "@query-param";name="{name}"',
            url=url,
            conditional=conditional,
        )

    def test_missing_method_rejected(self):
        self.check_components('"@method"', method="", error="Covered component not present")

    @pytest.mark.parametrize("url", ("/relative", "https://example.com/#fragment", "https://example.com:99999/"))
    def test_invalid_target_uri_rejected(self, url):
        self.check_components('"@method"', url=url, error=".")

    def test_connect_request_target_not_supported(self):
        self.check_components(
            '"@method" "@request-target"',
            method="CONNECT",
            error="CONNECT request-target is not supported",
        )

    def test_options_request_target_without_path_not_supported(self):
        self.check_components(
            '"@method" "@request-target"',
            method="OPTIONS",
            url="https://example.com",
            error="OPTIONS request-target without a path is not supported",
        )

    def test_options_origin_form_request_target_supported(self):
        self.check_components(
            '"@method" "@request-target"',
            method="OPTIONS",
            url="https://example.com/",
        )

    def test_case_must_not_be_normalised_in_received_identifiers(self):
        self.check_components(
            '"@method" "Content-Type"',
            headers=(HeaderField("Content-Type", "text/plain"),),
            error="must be lowercase",
        )

    @pytest.mark.parametrize(
        "identifier, error",
        (
            ('"@unknown"', "Unknown derived component"),
            ('"@signature-params"', "Unknown derived component"),
            ('"@status"', "Invalid request component"),
            ('"@method";req', "Invalid request component"),
            ('"@method";req=?0', "req must be True when present"),
            ('"x-test";tr', "Trailer components are not supported"),
            ('"x-test";tr=?0', "tr must be True when present"),
            ('"x-test";sf=?0', "sf must be True when present"),
            ('"x-test";bs=?0', "bs must be True when present"),
            ('"invalid field"', "Invalid HTTP field name"),
            ('"@query-param"', "requires name"),
            ('"@query-param";name="user id"', "Invalid @query-param name"),
            ('"@query-param";name="a~b"', "Invalid @query-param name"),
            ('"@query-param";name="A%2fB"', "Invalid @query-param name"),
            ('"@query-param";name="%FF"', "Invalid @query-param name"),
            ('"x-test";key="Admin"', "Invalid Structured Field dictionary key"),
            ('"x-test";key="1item"', "Invalid Structured Field dictionary key"),
            ('"x-test";unsupported', "Unknown parameter"),
            ('"x-test";sf=42', "sf must be a boolean"),
            ('"x-test";key=token', "key must be a string"),
            ('"@path";sf', "Invalid parameters"),
            ('"x-test";bs;sf', "bs cannot be combined"),
        ),
    )
    def test_unsupported_component_identifiers(self, identifier, error):
        self.check_components(f'"@method" {identifier}', error=error)

    @pytest.mark.parametrize(
        "identifiers",
        (
            '"@method" "@method"',
            '"@method" "x-dict";key="a";sf "x-dict";sf;key="a"',
        ),
    )
    def test_duplicate_covered_components_rejected(self, identifiers):
        self.check_components(identifiers, error="Duplicate covered component")

    def test_policy_parameter_order_does_not_matter(self):
        self.check_components(
            '"x-dict";key="a";sf "@method"',
            headers=(HeaderField("X-Dict", "a=1"),),
            required=(Component("@method"), Component("x-dict", (("sf", True), ("key", "a")))),
        )

    def test_parse_preserves_component_and_parameter_order(self):
        with patch(
            "httpsign.verification._component_available",
            wraps=_component_available,
        ) as available:
            self.check_components(
                '"x-dict";sf;key="a" "@path" "@method"',
                headers=(HeaderField("X-Dict", "a=1"),),
            )

        components = [call.args[0] for call in available.call_args_list]
        assert [component.name for component in components] == ["x-dict", "@path", "@method"]
        assert components[0].parameters == (("sf", True), ("key", "a"))

    def test_default_signing_policy_passes_default_verification_coverage(self):
        message = HTTPRequest(
            "POST",
            "https://example.com/",
            (HeaderField("Content-Type", "text/plain"), HeaderField("Authorization", "Bearer test")),
            b"hello",
        )
        signer = Mock(algorithm="ed25519", key_id="key-a")
        signer.sign.return_value = b"test signature"
        signed = HTTPRequest(message.method, message.url, sign(message, signer), message.body)
        verifier = Mock(key_id="key-a", algorithm="ed25519")
        verifier.verify.return_value = True
        cache = Mock()
        cache.claim.return_value = True
        assert isinstance(verify(signed, verifier, replay_cache=cache), VerificationResult)
