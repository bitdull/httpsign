"""Tests based on the examples in RFC 9421, Appendix B."""

import hmac
from base64 import b64decode
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from httpsign import sign
from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest, HTTPResponse
from httpsign.policy_sign import SigningPolicy

CONTENT_DIGEST = "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"

# RFC 9421, Appendix B.2.
TEST_REQUEST = HTTPRequest(
    "POST",
    "https://example.com/foo?param=Value&Pet=dog",
    (
        HeaderField("Host", "example.com"),
        HeaderField("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
        HeaderField("Content-Type", "application/json"),
        HeaderField("Content-Digest", CONTENT_DIGEST),
        HeaderField("Content-Length", "18"),
    ),
    b'{"hello": "world"}',
)


class TestRFC9421:
    # The RFC examples omit alg, so disable it in each policy.
    # Freeze created and disable nonce generation to make the bases reproducible.
    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_b22_selective_coverage(self, _time):
        signer = Mock(algorithm="rsa-pss-sha512", key_id="test-key-rsa-pss")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(
            required_components=(
                Component("@authority"),
                Component("content-digest"),
                Component("@query-param", (("name", "Pet"),)),
            ),
            require_nonce=False,
            include_alg=False,
            tag="header-example",
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )
        params = (
            '("@authority" "content-digest" "@query-param";name="Pet")'
            ';created=1618884473;keyid="test-key-rsa-pss"'
            ';tag="header-example"'
        )
        expected_base = (
            '"@authority": example.com\n'
            f'"content-digest": {CONTENT_DIGEST}\n'
            '"@query-param";name="Pet": dog\n'
            f'"@signature-params": {params}'
        ).encode("ascii")

        headers = sign(TEST_REQUEST, signer, policy=policy, label="sig-b22")

        signer.sign.assert_called_once_with(expected_base)
        assert headers[-2] == HeaderField("Signature-Input", f"sig-b22={params}")

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_b23_full_coverage(self, _time):
        signer = Mock(algorithm="rsa-pss-sha512", key_id="test-key-rsa-pss")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(
            required_components=(
                Component("date"),
                Component("@method"),
                Component("@path"),
                Component("@query"),
                Component("@authority"),
                Component("content-type"),
                Component("content-digest"),
                Component("content-length"),
            ),
            require_nonce=False,
            include_alg=False,
            content_digest_algorithms=(DigestAlgorithm.SHA_512,),
        )
        params = (
            '("date" "@method" "@path" "@query" "@authority" '
            '"content-type" "content-digest" "content-length")'
            ';created=1618884473;keyid="test-key-rsa-pss"'
        )
        expected_base = (
            '"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
            '"@method": POST\n'
            '"@path": /foo\n'
            '"@query": ?param=Value&Pet=dog\n'
            '"@authority": example.com\n'
            '"content-type": application/json\n'
            f'"content-digest": {CONTENT_DIGEST}\n'
            '"content-length": 18\n'
            f'"@signature-params": {params}'
        ).encode("ascii")

        headers = sign(TEST_REQUEST, signer, policy=policy, label="sig-b23")

        signer.sign.assert_called_once_with(expected_base)
        assert headers[-2] == HeaderField("Signature-Input", f"sig-b23={params}")

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_b24_response(self, _time):
        # RFC 9421, Appendix B.2.4: assert the base, not a deterministic ECDSA signature.
        digest = "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:"
        response = HTTPResponse(
            200,
            (
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
                HeaderField("Content-Type", "application/json"),
                HeaderField("Content-Digest", digest),
                HeaderField("Content-Length", "23"),
            ),
            b'{"message": "good dog"}',
        )
        signer = Mock(algorithm="ecdsa-p256-sha256", key_id="test-key-ecc-p256")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(
            required_components=(
                Component("@status"),
                Component("content-type"),
                Component("content-digest"),
                Component("content-length"),
            ),
            require_nonce=False,
            include_alg=False,
        )
        params = (
            '("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256"'
        )
        expected_base = (
            '"@status": 200\n'
            '"content-type": application/json\n'
            f'"content-digest": {digest}\n'
            '"content-length": 23\n'
            f'"@signature-params": {params}'
        ).encode("ascii")
        headers = sign(response, signer, policy=policy, label="sig-b24")
        signer.sign.assert_called_once_with(expected_base)
        assert headers[-2] == HeaderField("Signature-Input", f"sig-b24={params}")

    @patch("httpsign.signing.time.time", return_value=1618884479)
    @pytest.mark.parametrize("signed_request", (False, True))
    def test_section_24_related_request_components(self, _time, signed_request):
        # RFC 9421, Section 2.4: both its response-to-unsigned-request and
        # response-to-signed-request examples.
        request = TEST_REQUEST
        req = (("req", True),)
        covered = (
            Component("@status"),
            Component("content-digest"),
            Component("content-type"),
            Component("@authority", req),
            Component("@method", req),
            Component("@path", req),
        )
        identifiers = '"@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req'
        lines = ['"@authority";req: example.com', '"@method";req: POST', '"@path";req: /foo']
        if signed_request:
            request = replace(
                request,
                headers=(
                    *request.headers,
                    HeaderField(
                        "Signature-Input",
                        'sig1=("@method" "@authority" "@path" "@query" "content-digest" "content-type" "content-length")'
                        ';created=1618884475;keyid="test-key-rsa-pss"',
                    ),
                    HeaderField(
                        "Signature",
                        "sig1=:e8UJ5wMiRaonlth5ERtE8GIiEH7Akcr493nQ07VPNo6y3qvjdKt0fo8VHO8xXDjmtYoatGYBGJVlMfIp06eVMEy"
                        "NW2I4vN7XDAz7m5v1108vGzaDljrd0H8+SJ28g7bzn6h2xeL/8q+qUwahWA/JmC8aOC9iVnwbOKCc0WSrLgWQwTY6VL"
                        "p42Qt7jjhYT5W7/wCvfK9A1VmHH1lJXsV873Z6hpxesd50PSmO+xaNeYvDLvVdZlhtw5PCtUYzKjHqwmaQ6DEuM8udR"
                        "jYsoNqp2xZKcuCO1nKc0V3RjpqMZLuuyVbHDAbCzr0pg2d2VM/OC33JAU7meEjjaNz+d7LWPg==:",
                    ),
                ),
            )
            covered += (Component("@query", req),)
            identifiers += ' "@query";req'
            lines.append('"@query";req: ?param=Value&Pet=dog')
        covered += (Component("content-digest", req),)
        identifiers += ' "content-digest";req'
        lines.append(f'"content-digest";req: {CONTENT_DIGEST}')
        if signed_request:
            covered += (Component("content-type", req), Component("content-length", req))
            identifiers += ' "content-type";req "content-length";req'
            lines += ['"content-type";req: application/json', '"content-length";req: 18']

        digest = "sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:"
        response = HTTPResponse(
            503,
            (
                HeaderField("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
                HeaderField("Content-Type", "application/json"),
                HeaderField("Content-Length", "62"),
                HeaderField("Content-Digest", digest),
            ),
            b'{"busy": true, "message": "Your call is very important to us"}',
            request,
        )
        signer = Mock(algorithm="ecdsa-p256-sha256", key_id="test-key-ecc-p256")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(required_components=covered, require_nonce=False, include_alg=False)
        params = f'({identifiers});created=1618884479;keyid="test-key-ecc-p256"'
        expected_base = "\n".join(
            [
                '"@status": 503',
                f'"content-digest": {digest}',
                '"content-type": application/json',
                *lines,
                f'"@signature-params": {params}',
            ]
        ).encode("ascii")
        headers = sign(response, signer, policy=policy, label="reqres")
        signer.sign.assert_called_once_with(expected_base)
        assert headers[-2] == HeaderField("Signature-Input", f"reqres={params}")
        assert response.request is request

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_b25_hmac_sha256(self, _time):
        # RFC 9421, Appendix B.1.5 (public test key).
        key = b64decode("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
        signer = Mock(algorithm="hmac-sha256", key_id="test-shared-secret")
        signer.sign.side_effect = lambda base: hmac.digest(key, base, "sha256")
        policy = SigningPolicy(
            required_components=(
                Component("date"),
                Component("@authority"),
                Component("content-type"),
            ),
            require_nonce=False,
            include_alg=False,
        )
        params = '("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret"'
        expected_base = (
            '"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
            '"@authority": example.com\n'
            '"content-type": application/json\n'
            f'"@signature-params": {params}'
        ).encode("ascii")

        headers = sign(TEST_REQUEST, signer, policy=policy, label="sig-b25")

        signer.sign.assert_called_once_with(expected_base)
        assert headers[-2] == HeaderField("Signature-Input", f"sig-b25={params}")
        assert headers[-1] == HeaderField("Signature", "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:")

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_b3_tls_terminating_proxy(self, _time):
        # RFC 9421, Appendix B.3: the proxy signs the forwarded request.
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
        signer = Mock(algorithm="ecdsa-p256-sha256", key_id="test-key-ecc-p256")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(
            required_components=(
                Component("@path"),
                Component("@query"),
                Component("@method"),
                Component("@authority"),
                Component("client-cert"),
            ),
            require_nonce=False,
            include_alg=False,
        )
        params = '("@path" "@query" "@method" "@authority" "client-cert");created=1618884473;keyid="test-key-ecc-p256"'
        expected_base = (
            '"@path": /foo\n'
            '"@query": ?param=Value&Pet=dog\n'
            '"@method": POST\n'
            '"@authority": service.internal.example\n'
            f'"client-cert": {client_cert}\n'
            f'"@signature-params": {params}'
        ).encode("ascii")

        headers = sign(request, signer, policy=policy, label="ttrp")

        # ECDSA is non-deterministic: compare the exact base and signature input.
        signer.sign.assert_called_once_with(expected_base)
        assert headers[-2] == HeaderField("Signature-Input", f"ttrp={params}")

    @patch("httpsign.signing.time.time", return_value=1618884473)
    def test_b4_message_transformations(self, _time, subtests):
        signer = Mock(algorithm="ed25519", key_id="test-key-ed25519")
        signer.sign.return_value = b"test signature"
        policy = SigningPolicy(
            required_components=(
                Component("@method"),
                Component("@path"),
                Component("@authority"),
                Component("accept"),
            ),
            require_nonce=False,
            include_alg=False,
        )
        params = '("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"'
        expected_base = (
            '"@method": GET\n'
            '"@path": /demo\n'
            '"@authority": example.org\n'
            '"accept": application/json, */*\n'
            f'"@signature-params": {params}'
        ).encode("ascii")

        url = "https://example.org/demo?name1=Value1&Name2=value2"
        host = HeaderField("Host", "example.org")
        date = HeaderField("Date", "Fri, 15 Jul 2022 14:24:55 GMT")
        accept = HeaderField("Accept", "application/json")
        wildcard = HeaderField("Accept", "*/*")

        requests = (
            HTTPRequest("GET", url, (host, date, accept, wildcard)),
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
            HTTPRequest(
                "GET",
                url,
                (
                    host,
                    HeaderField("Referer", "https://developer.example.org/demo"),
                    HeaderField("Accept", "application/json, */*"),
                ),
            ),
            HTTPRequest("GET", url, (accept, wildcard, date, host)),
        )

        for request in requests:
            with subtests.test(request=request):
                signer.sign.reset_mock()
                headers = sign(request, signer, policy=policy, label="transform")
                signer.sign.assert_called_once_with(expected_base)
                assert headers[-2] == HeaderField("Signature-Input", f"transform={params}")
