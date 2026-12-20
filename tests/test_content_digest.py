import hashlib
import unittest
from unittest.mock import Mock

from http_sf import ser

from httpsign.algorithms import DigestAlgorithm
from httpsign.component import Component
from httpsign.message import HeaderField, HTTPRequest
from httpsign.policy_signing import SigningPolicy
from httpsign.sign import sign


BODY = b"hello world"
SHA512 = hashlib.sha512(BODY).digest()
SHA256 = hashlib.sha256(BODY).digest()


def policy(*algorithms):
    return SigningPolicy(
        required_components=(Component("@method"),),
        content_digest_algorithms=algorithms,
    )


def request(*headers):
    return HTTPRequest("POST", "https://example.com/", headers, BODY)


def prepare(message, signing_policy):
    signer = Mock(algorithm="ed25519", key_id="test-key")
    signer.sign.return_value = b"test signature"
    return sign(message, signer, policy=signing_policy)


def digest_header(algorithms):
    return HeaderField("Content-Digest", ser(algorithms))


class ContentDigestTests(unittest.TestCase):
    def test_empty_policy_does_not_generate_digest(self):
        message = request()
        headers = prepare(message, policy())
        self.assertFalse(any(h.matches("Content-Digest") for h in headers))
        self.assertEqual(message.headers, ())

    def test_generate_configured_digests(self):
        message = request(HeaderField("Content-Type", "text/plain"))
        original = message.headers
        headers = prepare(
            message, policy(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512)
        )
        self.assertIs(message.headers, original)
        self.assertEqual(next(h for h in headers if h.matches("Content-Digest")).as_dictionary(), {
            "sha-256": (SHA256, {}),
            "sha-512": (SHA512, {}),
        })

    def test_existing_digest_is_reused_and_headers_combined(self):
        message = request(
            HeaderField("content-digest", ser({"sha-512": (SHA512, {"example": True})})),
            digest_header({"sha-256": SHA256}),
        )
        original_headers = message.headers
        headers = prepare(message, policy(DigestAlgorithm.SHA_512))
        self.assertIs(message.headers, original_headers)
        self.assertEqual(sum(h.matches("Content-Digest") for h in headers), 1)
        self.assertEqual(headers[0].as_dictionary(), {
            "sha-512": (SHA512, {"example": True}),
            "sha-256": (SHA256, {}),
        })

    def test_merge_and_preserve_unsupported_members(self):
        original = {"sha-256": (SHA256, {"example": 1})}
        message = request(
            digest_header(original),
            digest_header({"sha3-256": b"unknown digest", "md5": b"deprecated digest"}),
        )
        original_headers = message.headers
        headers = prepare(message, policy(DigestAlgorithm.SHA_512))
        self.assertIs(message.headers, original_headers)
        self.assertEqual(sum(h.matches("Content-Digest") for h in headers), 1)
        self.assertEqual(headers[0].as_dictionary(), {
            **original, "sha3-256": (b"unknown digest", {}),
            "md5": (b"deprecated digest", {}), "sha-512": (SHA512, {}),
        })

    def test_validate_existing_supported_digests_without_generating_others(self):
        for algorithm, digest in (
            (DigestAlgorithm.SHA_256, SHA256),
            (DigestAlgorithm.SHA_512, SHA512),
        ):
            with self.subTest(algorithm=algorithm):
                message = request(digest_header({algorithm: digest}))
                headers = prepare(message, policy())
                self.assertEqual(headers[0].as_dictionary(), {algorithm: (digest, {})})

    def test_unconfigured_supported_digest_mismatch_rejected(self):
        for algorithm, other in (
            (DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512),
            (DigestAlgorithm.SHA_512, DigestAlgorithm.SHA_256),
        ):
            for signing_policy in (policy(), policy(other)):
                with self.subTest(algorithm=algorithm, signing_policy=signing_policy):
                    message = request(digest_header({algorithm: b"incorrect"}))
                    original = message.headers
                    with self.assertRaisesRegex(ValueError, f"Content digest mismatch for algorithm {algorithm}"):
                        prepare(message, signing_policy)
                    self.assertIs(message.headers, original)

    def test_mismatch_does_not_modify_message(self):
        message = request(digest_header({"sha-512": b"incorrect"}))
        original = message.headers
        with self.assertRaisesRegex(ValueError, "Content digest mismatch"):
            prepare(
                message, policy(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512)
            )
        self.assertIs(message.headers, original)

    def test_duplicates_inside_and_across_lines(self):
        header = digest_header({"sha-256": SHA256})
        for headers in (
            (HeaderField(header.name, f"{header.value}, {header.value}"),),
            (header, header),
        ):
            with self.subTest(headers=headers):
                with self.assertRaisesRegex(ValueError, "Duplicate"):
                    prepare(request(*headers), policy())

    def test_unsupported_digest_must_still_be_bytes(self):
        for value in (42, True, "not bytes", [1, 2]):
            with self.subTest(value=value):
                message = request(digest_header({"unknown": value}))
                with self.assertRaisesRegex(ValueError, "byte sequence"):
                    prepare(message, policy())

    def test_existing_signature_headers_rejected(self):
        for header in (
            HeaderField("Signature-Input", 'sig1=("content-digest")'),
            HeaderField("Signature-Input", 'sig1=("content-digest";sf)'),
            HeaderField("Signature-Input", 'sig1=("content-digest";bs)'),
            HeaderField("Signature-Input", 'sig1=("content-digest";key="sha-256")'),
            HeaderField("Signature-Input", 'sig1=("@method")'),
            HeaderField("Signature-Input", 'sig1=("content-digest";tr)'),
            HeaderField("Signature-Input", 'sig1=('),
            HeaderField("Signature", "sig1=:eA==:"),
            HeaderField("signature-input", ""),
            HeaderField("sIgNaTuRe", ""),
        ):
            for signing_policy in (policy(), policy(DigestAlgorithm.SHA_512)):
                with self.subTest(header=header, signing_policy=signing_policy):
                    message = request(digest_header({"sha-256": SHA256}), header)
                    original = message.headers
                    with self.assertRaisesRegex(ValueError, "Message already contains a signature"):
                        prepare(message, signing_policy)
                    self.assertIs(message.headers, original)
