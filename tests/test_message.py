import unittest
from dataclasses import FrozenInstanceError, replace

from httpsign.message import HeaderField, HTTPRequest, HTTPResponse


class MessageTests(unittest.TestCase):
    def test_request_is_frozen(self):
        request = HTTPRequest("GET", "https://example.com", ())
        for field, value in (
            ("method", "POST"),
            ("url", "https://other.example"),
            ("headers", (HeaderField("X-Test", "value"),)),
            ("body", b"hello"),
        ):
            with self.subTest(field=field):
                with self.assertRaises(FrozenInstanceError):
                    setattr(request, field, value)

    def test_response_is_frozen(self):
        response = HTTPResponse(200, ())
        for field, value in (
            ("status_code", 404),
            ("headers", (HeaderField("X-Test", "value"),)),
            ("body", b"hello"),
            ("request", HTTPRequest("GET", "https://example.com", ())),
        ):
            with self.subTest(field=field):
                with self.assertRaises(FrozenInstanceError):
                    setattr(response, field, value)

    def test_headers_are_immutable_snapshots(self):
        headers = [HeaderField("X-Test", "one"), HeaderField("X-Test", "two")]
        original = tuple(headers)
        request = HTTPRequest("GET", "https://example.com", headers)
        response = HTTPResponse(200, headers, request=request)
        headers.append(HeaderField("X-Test", "three"))

        self.assertEqual(request.headers, original)
        self.assertEqual(response.headers, original)
        self.assertIsInstance(request.headers, tuple)
        self.assertIsInstance(response.headers, tuple)
        with self.assertRaises(AttributeError):
            request.headers[0].value = "changed"

    def test_replace_creates_a_new_request(self):
        request = HTTPRequest("GET", "https://example.com", ())
        headers = (HeaderField("X-Test", "value"),)
        updated = replace(request, headers=headers)
        self.assertEqual(request.headers, ())
        self.assertEqual(updated.headers, headers)
