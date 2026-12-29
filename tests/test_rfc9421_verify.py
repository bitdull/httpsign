"""Verify the published RFC 9421 signatures without re-signing them.

The example keys and wire-format fixtures are from
https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.
"""

from base64 import b64decode
from dataclasses import replace

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.serialization import load_pem_public_key

from httpsign import VerificationResult, verify
from httpsign.backends.crypto import CryptoVerifier
from httpsign.component import Component
from httpsign.exceptions import ContentDigestError, InvalidSignatureError, PolicyViolationError
from httpsign.message import HeaderField, HTTPRequest, HTTPResponse
from httpsign.policy_verify import VerificationPolicy
from httpsign.replay_cache import InMemoryReplayCache

CREATED = 1618884473

# RFC 9421, Appendix B.1.1.
RSA_PUBLIC_KEY = b"""-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAhAKYdtoeoy8zcAcR874L8cnZxKzAGwd7v36APp7Pv6Q2jdsPBRrw
WEBnez6d0UDKDwGbc6nxfEXAy5mbhgajzrw3MOEt8uA5txSKobBpKDeBLOsdJKFq
MGmXCQvEG7YemcxDTRPxAleIAgYYRjTSd/QBwVW9OwNFhekro3RtlinV0a75jfZg
kne/YiktSvLG34lw2zqXBDTC5NHROUqGTlML4PlNZS5Ri2U4aCNx2rUPRcKIlE0P
uKxI4T+HIaFpv8+rdV6eUgOrB2xeI1dSFFn/nnv5OoZJEIB+VmuKn3DCUcCZSFlQ
PSXSfBDiUGhwOw76WuSSsf1D4b/vLoJ10wIDAQAB
-----END RSA PUBLIC KEY-----
"""

# RFC 9421, Appendix B.1.2.
RSA_PSS_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr4tmm3r20Wd/PbqvP1s2
+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry53mm+
oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHq
gDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUAAN5W
Utzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4
aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oyc6XI
2wIDAQAB
-----END PUBLIC KEY-----
"""

# RFC 9421, Appendix B.1.3.
ECDSA_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf
w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
-----END PUBLIC KEY-----
"""

# RFC 9421, Appendix B.1.4.
ED25519_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=
-----END PUBLIC KEY-----
"""

# RFC 9421, Appendix B.1.5 (public test secret).
HMAC_SECRET = b64decode("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")

# RFC 9421, Appendix B.2.
TEST_REQUEST = HTTPRequest(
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


def _with_signature[MessageT: (HTTPRequest, HTTPResponse)](
    message: MessageT,
    label: str,
    signature_input: str,
    signature: str,
) -> MessageT:
    return replace(
        message,
        headers=(
            *message.headers,
            HeaderField("Signature-Input", f"{label}={signature_input}"),
            HeaderField("Signature", f"{label}=:{signature}:"),
        ),
    )


def _section_24_signed_request() -> HTTPRequest:
    return _with_signature(
        TEST_REQUEST,
        "sig1",
        '("@method" "@authority" "@path" "@query" "content-digest" "content-type" "content-length")'
        ';created=1618884475;keyid="test-key-rsa-pss"',
        "e8UJ5wMiRaonlth5ERtE8GIiEH7Akcr493nQ07VPNo6y3qvjdKt0fo8VHO8xXDjmtYoatGYBGJVlMfIp06eVMEy"
        "NW2I4vN7XDAz7m5v1108vGzaDljrd0H8+SJ28g7bzn6h2xeL/8q+qUwahWA/JmC8aOC9iVnwbOKCc0WSrLgWQwTY6VL"
        "p42Qt7jjhYT5W7/wCvfK9A1VmHH1lJXsV873Z6hpxesd50PSmO+xaNeYvDLvVdZlhtw5PCtUYzKjHqwmaQ6DEuM8udR"
        "jYsoNqp2xZKcuCO1nKc0V3RjpqMZLuuyVbHDAbCzr0pg2d2VM/OC33JAU7meEjjaNz+d7LWPg==",
    )


def _example_policy(*components: Component, tag: str | None = None) -> VerificationPolicy:
    # The examples (except B.2.1) omit nonce and expires. Only relax these
    # requirements for the fixtures, not the application's default policy.
    return VerificationPolicy(
        required_components=components,
        require_nonce=False,
        require_expires=False,
        tag=tag,
    )


class TestRFC9421Verify:
    @pytest.fixture(scope="class", autouse=True)
    @classmethod
    def _keys(cls):
        cls.rsa = CryptoVerifier(
            load_pem_public_key(RSA_PSS_PUBLIC_KEY),
            algorithm="rsa-pss-sha512",
            key_id="test-key-rsa-pss",
        )
        cls.rsa_pkcs1 = CryptoVerifier(
            load_pem_public_key(RSA_PUBLIC_KEY),
            algorithm="rsa-v1_5-sha256",
            key_id="test-key-rsa",
        )
        cls.ecdsa = CryptoVerifier(
            load_pem_public_key(ECDSA_PUBLIC_KEY),
            algorithm="ecdsa-p256-sha256",
            key_id="test-key-ecc-p256",
        )
        cls.ed25519 = CryptoVerifier(
            load_pem_public_key(ED25519_PUBLIC_KEY),
            algorithm="ed25519",
            key_id="test-key-ed25519",
        )
        cls.hmac = CryptoVerifier(
            HMAC_SECRET,
            algorithm="hmac-sha256",
            key_id="test-shared-secret",
        )

    @pytest.fixture(autouse=True)
    def _setup(self, monkeypatch):
        monkeypatch.setattr("httpsign.verification.time", lambda: CREATED)

    def test_b21_minimal_signature(self):
        params = '();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"'
        signature = (
            "d2pmTvmbncD3xQm8E9ZV2828BjQWGgiwAaw5bAkgibUopem"
            "LJcWDy/lkbbHAve4cRAtx31Iq786U7it++wgGxbtRxf8Udx7zFZsckzXaJMkA7ChG"
            "52eSkFxykJeNqsrWH5S+oxNFlD4dzVuwe8DhTSja8xxbR/Z2cOGdCbzR72rgFWhzx"
            "2VjBqJzsPLMIQKhO4DGezXehhWwE56YCE+O6c0mKZsfxVrogUvA4HELjVKWmAvtl6"
            "UnCh8jYzuVG5WSb/QEVPnP5TmcAnLH1g+s++v6d4s8m0gCw1fV5/SITLq9mhho8K3"
            "+7EPYTU8IU1bLhdxO5Nyt8C8ssinQ98Xw9Q=="
        )
        base = f'"@signature-params": {params}'.encode("ascii")
        assert self.rsa.verify(base, b64decode(signature)) is True

        # Cryptographically valid, but our request policy mandates coverage.
        request = _with_signature(TEST_REQUEST, "sig-b21", params, signature)
        with pytest.raises(PolicyViolationError, match="Required component not covered"):
            verify(request, self.rsa, label="sig-b21", replay_cache=InMemoryReplayCache())

    def test_b22_selective_coverage(self):
        params = (
            '("@authority" "content-digest" "@query-param";name="Pet")'
            ';created=1618884473;keyid="test-key-rsa-pss";tag="header-example"'
        )
        signature = (
            "LjbtqUbfmvjj5C5kr1Ugj4PmLYvx9wVjZvD9GsTT4F7GrcQ"
            "EdJzgI9qHxICagShLRiLMlAJjtq6N4CDfKtjvuJyE5qH7KT8UCMkSowOB4+ECxCmT"
            "8rtAmj/0PIXxi0A0nxKyB09RNrCQibbUjsLS/2YyFYXEu4TRJQzRw1rLEuEfY17SA"
            "RYhpTlaqwZVtR8NV7+4UKkjqpcAoFqWFQh62s7Cl+H2fjBSpqfZUJcsIk4N6wiKYd"
            "4je2U/lankenQ99PZfB4jY3I5rSV2DSBVkSFsURIjYErOs0tFTQosMTAoxk//0RoK"
            "UqiYY8Bh0aaUEb0rQl3/XaVe4bXTugEjHSw=="
        )
        policy = _example_policy(
            Component("@authority"),
            Component("content-digest"),
            Component("@query-param", (("name", "Pet"),)),
            tag="header-example",
        )
        request = _with_signature(TEST_REQUEST, "sig-b22", params, signature)
        assert isinstance(
            verify(
                request,
                self.rsa,
                policy=policy,
                label="sig-b22",
                replay_cache=None,
            ),
            VerificationResult,
        )

    def test_b23_full_coverage(self):
        params = (
            '("date" "@method" "@path" "@query" "@authority" '
            '"content-type" "content-digest" "content-length")'
            ';created=1618884473;keyid="test-key-rsa-pss"'
        )
        signature = (
            "bbN8oArOxYoyylQQUU6QYwrTuaxLwjAC9fbY2F6SVWvh0yB"
            "iMIRGOnMYwZ/5MR6fb0Kh1rIRASVxFkeGt683+qRpRRU5p2voTp768ZrCUb38K0fU"
            "xN0O0iC59DzYx8DFll5GmydPxSmme9v6ULbMFkl+V5B1TP/yPViV7KsLNmvKiLJH1"
            "pFkh/aYA2HXXZzNBXmIkoQoLd7YfW91kE9o/CCoC1xMy7JA1ipwvKvfrs65ldmlu9"
            "bpG6A9BmzhuzF8Eim5f8ui9eH8LZH896+QIF61ka39VBrohr9iyMUJpvRX2Zbhl5Z"
            "JzSRxpJyoEZAFL2FUo5fTIztsDZKEgM4cUA=="
        )
        policy = _example_policy(
            *(
                Component(name)
                for name in (
                    "date",
                    "@method",
                    "@path",
                    "@query",
                    "@authority",
                    "content-type",
                    "content-digest",
                    "content-length",
                )
            )
        )
        request = _with_signature(TEST_REQUEST, "sig-b23", params, signature)
        assert isinstance(
            verify(
                request,
                self.rsa,
                policy=policy,
                label="sig-b23",
                replay_cache=None,
            ),
            VerificationResult,
        )

        # Same signed fields and body length, but the received content changed.
        with pytest.raises(ContentDigestError):
            verify(
                replace(request, body=b'{"hello": "World"}'),
                self.rsa,
                policy=policy,
                label="sig-b23",
                replay_cache=None,
            )

    def test_b24_ecdsa_response_signature(self):
        response = HTTPResponse(
            200,
            (
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
                HeaderField("Content-Type", "application/json"),
                HeaderField("Content-Length", "23"),
                HeaderField(
                    "Content-Digest",
                    "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:",
                ),
            ),
            b'{"message": "good dog"}',
        )
        signed = _with_signature(
            response,
            "sig-b24",
            '("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256"',
            "wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==",
        )
        policy = _example_policy(
            Component("@status"), Component("content-type"), Component("content-digest"), Component("content-length")
        )
        result = verify(signed, self.ecdsa, policy=policy, label="sig-b24", replay_cache=None)
        assert result.components[Component("@status")] == "200"

        with pytest.raises(InvalidSignatureError):
            verify(replace(signed, status_code=201), self.ecdsa, policy=policy, label="sig-b24", replay_cache=None)
        with pytest.raises(ContentDigestError):
            verify(replace(signed, body=b"tampered"), self.ecdsa, policy=policy, label="sig-b24", replay_cache=None)

    def test_section_24_original_signed_request(self, monkeypatch):
        monkeypatch.setattr("httpsign.verification.time", lambda: 1618884475)
        policy = _example_policy(
            Component("@method"),
            Component("@authority"),
            Component("@path"),
            Component("@query"),
            Component("content-digest"),
            Component("content-type"),
            Component("content-length"),
        )
        request = _section_24_signed_request()

        result = verify(request, self.rsa, policy=policy, label="sig1", replay_cache=None)

        assert result.components[Component("@method")] == "POST"
        assert result.components[Component("@query")] == "?param=Value&Pet=dog"

    @pytest.mark.parametrize("signed_request", (False, True))
    def test_section_24_related_request_components(self, monkeypatch, signed_request):
        monkeypatch.setattr("httpsign.verification.time", lambda: 1618884479)
        req = (("req", True),)
        components = (
            Component("@status"),
            Component("content-digest"),
            Component("content-type"),
            Component("@authority", req),
            Component("@method", req),
            Component("@path", req),
        )
        request = TEST_REQUEST
        if signed_request:
            # Preserve the original request's own signature fields, but verify
            # only the selected response signature using the server's key.
            request = _section_24_signed_request()
            components += (
                Component("@query", req),
                Component("content-digest", req),
                Component("content-type", req),
                Component("content-length", req),
            )
            params = (
                '("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "@query";req '
                '"content-digest";req "content-type";req "content-length";req)'
                ';created=1618884479;keyid="test-key-ecc-p256"'
            )
            signature = "C73J41GVKc+TYXbSobvZf0CmNcptRiWN+NY1Or0A36ISg6ymdRN6ZgR2QfrtopFNzqAyv+CeWrMsNbcV2Ojsgg=="
        else:
            components += (Component("content-digest", req),)
            params = (
                '("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req)'
                ';created=1618884479;keyid="test-key-ecc-p256"'
            )
            signature = "dMT/A/76ehrdBTD/2Xx8QuKV6FoyzEP/I9hdzKN8LQJLNgzU4W767HK05rx1i8meNQQgQPgQp8wq2ive3tV5Ag=="

        response = HTTPResponse(
            503,
            (
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
                HeaderField("Content-Type", "application/json"),
                HeaderField("Content-Length", "62"),
                HeaderField(
                    "Content-Digest",
                    "sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:",
                ),
            ),
            b'{"busy": true, "message": "Your call is very important to us"}',
            request,
        )
        signed = _with_signature(response, "reqres", params, signature)
        policy = _example_policy(*components)

        result = verify(signed, self.ecdsa, policy=policy, label="reqres", replay_cache=None)
        assert result.components[Component("@status")] == "503"
        assert result.components[Component("@method", req)] == "POST"
        assert result.components[Component("content-digest", req)] != result.components[Component("content-digest")]

        with pytest.raises(ContentDigestError):
            verify(
                replace(signed, request=replace(request, body=b"tampered")),
                self.ecdsa,
                policy=policy,
                label="reqres",
                replay_cache=None,
            )

    def test_b25_hmac_request(self):
        params = '("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret"'
        signature = "pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8="
        policy = _example_policy(
            Component("date"),
            Component("@authority"),
            Component("content-type"),
        )
        request = _with_signature(TEST_REQUEST, "sig-b25", params, signature)
        assert isinstance(
            verify(
                request,
                self.hmac,
                policy=policy,
                label="sig-b25",
                replay_cache=None,
            ),
            VerificationResult,
        )

    def test_b26_ed25519_request(self):
        params = (
            '("date" "@method" "@path" "@authority" "content-type" "content-length")'
            ';created=1618884473;keyid="test-key-ed25519"'
        )
        signature = "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
        policy = _example_policy(
            *(
                Component(name)
                for name in (
                    "date",
                    "@method",
                    "@path",
                    "@authority",
                    "content-type",
                    "content-length",
                )
            )
        )
        request = _with_signature(TEST_REQUEST, "sig-b26", params, signature)
        assert isinstance(
            verify(
                request,
                self.ed25519,
                policy=policy,
                label="sig-b26",
                replay_cache=None,
            ),
            VerificationResult,
        )

    def test_section_42_multiple_signatures(self, monkeypatch):
        monkeypatch.setattr("httpsign.verification.time", lambda: 1618884480)
        client_components = (
            Component("@method"),
            Component("@authority"),
            Component("@path"),
            Component("content-digest"),
            Component("content-type"),
            Component("content-length"),
        )
        client_policy = _example_policy(*client_components)
        client_params = (
            '("@method" "@authority" "@path" "content-digest" "content-type" "content-length")'
            ';created=1618884475;keyid="test-key-ecc-p256"'
        )
        client_signature = "X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalzA8ESSaHD3A=="
        client = _with_signature(TEST_REQUEST, "sig1", client_params, client_signature)
        result = verify(client, self.ecdsa, policy=client_policy, label="sig1", replay_cache=None)
        assert result.components[Component("@authority")] == "example.com"

        # The proxy changes the authority and adds Forwarded, retaining sig1
        # and applying proxy_sig as a separate signature.
        proxy_params = (
            '("@method" "@authority" "@path" "content-digest" "content-type" "content-length" "forwarded")'
            ';created=1618884480;keyid="test-key-rsa";alg="rsa-v1_5-sha256";expires=1618884540'
        )
        proxy_signature = (
            "S6ZzPXSdAMOPjN/6KXfXWNO/f7V6cHm7BXYUh3YD/fRad4BCaRZxP+JH+8XY1I6+8Cy"
            "+CM5g92iHgxtRPz+MjniOaYmdkDcnL9cCpXJleXsOckpURl49GwiyUpZ10KHgOEe11s"
            "x3G2gxI8S0jnxQB+Pu68U9vVcasqOWAEObtNKKZd8tSFu7LB5YAv0RAGhB8tmpv7sFn"
            "Im9y+7X5kXQfi8NMaZaA8i2ZHwpBdg7a6CMfwnnrtflzvZdXAsD3LH2TwevU+/PBPv0"
            "B6NMNk93wUs/vfJvye+YuI87HU38lZHowtznbLVdp770I6VHR6WfgS9ddzirrswsE1w"
            "5o0LV/g=="
        )
        forwarded = "for=192.0.2.123;host=example.com;proto=https"
        proxied = replace(
            TEST_REQUEST,
            url="https://origin.host.internal.example/foo?param=Value&Pet=dog",
            headers=(
                HeaderField("Host", "origin.host.internal.example"),
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
                *(h for h in TEST_REQUEST.headers if not h.matches("Host") and not h.matches("Date")),
                HeaderField("Forwarded", forwarded),
                HeaderField("Signature-Input", f"sig1={client_params}, proxy_sig={proxy_params}"),
                HeaderField("Signature", f"sig1=:{client_signature}:, proxy_sig=:{proxy_signature}:"),
            ),
        )
        proxy_policy = replace(
            _example_policy(*client_components, Component("forwarded")),
            require_expires=True,
            require_alg=True,
        )
        result = verify(proxied, self.rsa_pkcs1, policy=proxy_policy, label="proxy_sig", replay_cache=None)

        assert result.label == "proxy_sig"
        assert result.components[Component("@authority")] == "origin.host.internal.example"
        assert result.components[Component("forwarded")] == forwarded
        with pytest.raises(InvalidSignatureError):
            verify(proxied, self.ecdsa, policy=client_policy, label="sig1", replay_cache=None)

    def test_b3_tls_terminating_proxy(self):
        client_cert = (
            ":MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKD"
            "BJMZXQncyBBdXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQT"
            "AeFw0yMDAxMTQyMjU1MzNaFw0yMTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFk"
            "wEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWalRhebrXmck"
            "C8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDV"
            "R0TBAIwADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf"
            "8EBAMCBsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV"
            "4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6YK0Q6"
            "bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=:"
        )
        request = HTTPRequest(
            "POST",
            "https://service.internal.example/foo?param=Value&Pet=dog",
            (
                HeaderField("Host", "service.internal.example"),
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
                HeaderField("Content-Type", "application/json"),
                HeaderField("Content-Length", "18"),
                HeaderField("Client-Cert", client_cert),
            ),
            b'{"hello": "world"}',
        )
        params = '("@path" "@query" "@method" "@authority" "client-cert");created=1618884473;keyid="test-key-ecc-p256"'
        signature = "xVMHVpawaAC/0SbHrKRs9i8I3eOs5RtTMGCWXm/9nvZzoHsIg6Mce9315T6xoklyy0yzhD9ah4JHRwMLOgmizw=="
        policy = _example_policy(
            *(
                Component(name)
                for name in (
                    "@path",
                    "@query",
                    "@method",
                    "@authority",
                    "client-cert",
                )
            )
        )
        signed_request = _with_signature(request, "ttrp", params, signature)
        assert isinstance(
            verify(
                signed_request,
                self.ecdsa,
                policy=policy,
                label="ttrp",
                replay_cache=None,
            ),
            VerificationResult,
        )

    def test_b4_message_transformations(self, subtests):
        params = '("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"'
        signature = "ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA=="
        policy = _example_policy(
            *(
                Component(name)
                for name in (
                    "@method",
                    "@path",
                    "@authority",
                    "accept",
                )
            )
        )
        url = "https://example.org/demo?name1=Value1&Name2=value2"
        host = HeaderField("Host", "example.org")
        date = HeaderField("Date", "Fri, 15 Jul 2022 14:24:55 GMT")
        accept = HeaderField("Accept", "application/json")
        wildcard = HeaderField("Accept", "*/*")

        # Original and all five transformed messages from Appendix B.4.
        for description, request, valid in (
            ("original", HTTPRequest("GET", url, (host, date, accept, wildcard)), True),
            (
                "unsigned query and header added",
                HTTPRequest(
                    "GET",
                    url + "&param=added",
                    (
                        host,
                        date,
                        accept,
                        wildcard,
                        HeaderField("Accept-Language", "en-US,en;q=0.5"),
                    ),
                ),
                True,
            ),
            (
                "unsigned headers changed and Accept combined",
                HTTPRequest(
                    "GET",
                    url,
                    (
                        host,
                        HeaderField("Referer", "https://developer.example.org/demo"),
                        HeaderField("Accept", "application/json, */*"),
                    ),
                ),
                True,
            ),
            ("differently named headers reordered", HTTPRequest("GET", url, (accept, wildcard, date, host)), True),
            (
                "method and authority changed",
                HTTPRequest(
                    "POST",
                    url.replace("example.org", "example.com"),
                    (
                        HeaderField("Host", "example.com"),
                        date,
                        accept,
                        wildcard,
                    ),
                ),
                False,
            ),
            ("Accept values reordered", HTTPRequest("GET", url, (host, date, wildcard, accept)), False),
        ):
            with subtests.test(transformation=description):
                signed_request = _with_signature(request, "transform", params, signature)
                if valid:
                    assert isinstance(
                        verify(
                            signed_request,
                            self.ed25519,
                            policy=policy,
                            label="transform",
                            replay_cache=None,
                        ),
                        VerificationResult,
                    )
                else:
                    with pytest.raises(InvalidSignatureError):
                        verify(
                            signed_request,
                            self.ed25519,
                            policy=policy,
                            label="transform",
                            replay_cache=None,
                        )
