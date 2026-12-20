"""Tests based on the examples in RFC 9421, Appendix B."""

import hmac
import unittest
from base64 import b64decode
from unittest.mock import Mock, patch

from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_signing import SigningPolicy
from httpsign.sign import sign


CONTENT_DIGEST = (
    "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX"
    "+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"
)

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


class RFC9421Tests(unittest.TestCase):
    # The RFC examples omit alg, so disable it in each policy.
    # Freeze created and disable nonce generation to make the bases reproducible.
    @patch("httpsign.sign.time.time", return_value=1618884473)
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
        self.assertEqual(headers[-2], HeaderField("Signature-Input", f"sig-b22={params}"))

    @patch("httpsign.sign.time.time", return_value=1618884473)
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
        self.assertEqual(headers[-2], HeaderField("Signature-Input", f"sig-b23={params}"))

    @patch("httpsign.sign.time.time", return_value=1618884473)
    def test_b25_hmac_sha256(self, _time):
        # RFC 9421, Appendix B.1.5 (public test key).
        key = b64decode(
            "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBt"
            "bmHhIDi6pcl8jsasjlTMtDQ=="
        )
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
        params = (
            '("date" "@authority" "content-type")'
            ';created=1618884473;keyid="test-shared-secret"'
        )
        expected_base = (
            '"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
            '"@authority": example.com\n'
            '"content-type": application/json\n'
            f'"@signature-params": {params}'
        ).encode("ascii")

        headers = sign(TEST_REQUEST, signer, policy=policy, label="sig-b25")

        signer.sign.assert_called_once_with(expected_base)
        self.assertEqual(headers[-2], HeaderField("Signature-Input", f"sig-b25={params}"))
        self.assertEqual(headers[-1], HeaderField(
            "Signature", "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:"
        ))

    @patch("httpsign.sign.time.time", return_value=1618884473)
    def test_b4_message_transformations(self, _time):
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
        params = (
            '("@method" "@path" "@authority" "accept")'
            ';created=1618884473;keyid="test-key-ed25519"'
        )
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
            HTTPRequest("GET", url + "&param=added", (
                host, date, accept, wildcard,
                HeaderField("Accept-Language", "en-US,en;q=0.5"),
            )),
            HTTPRequest("GET", url, (
                host,
                HeaderField("Referer", "https://developer.example.org/demo"),
                HeaderField("Accept", "application/json, */*"),
            )),
            HTTPRequest("GET", url, (accept, wildcard, date, host)),
        )

        for request in requests:
            with self.subTest(request=request):
                signer.sign.reset_mock()
                headers = sign(request, signer, policy=policy, label="transform")
                signer.sign.assert_called_once_with(expected_base)
                self.assertEqual(
                    headers[-2], HeaderField("Signature-Input", f"transform={params}")
                )
