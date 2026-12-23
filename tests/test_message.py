from dataclasses import FrozenInstanceError, replace

import pytest

from httpsign.message import HeaderField, HTTPRequest, HTTPResponse


class TestMessage:
    @pytest.mark.parametrize(
        "field, value",
        (
            ("method", "POST"),
            ("url", "https://other.example"),
            ("headers", (HeaderField("X-Test", "value"),)),
            ("body", b"hello"),
        ),
    )
    def test_request_is_frozen(self, field, value):
        request = HTTPRequest("GET", "https://example.com", ())
        with pytest.raises(FrozenInstanceError):
            setattr(request, field, value)

    @pytest.mark.parametrize(
        "field, value",
        (
            ("status_code", 404),
            ("headers", (HeaderField("X-Test", "value"),)),
            ("body", b"hello"),
            ("request", HTTPRequest("GET", "https://example.com", ())),
        ),
    )
    def test_response_is_frozen(self, field, value):
        response = HTTPResponse(200, ())
        with pytest.raises(FrozenInstanceError):
            setattr(response, field, value)

    def test_headers_are_immutable_snapshots(self):
        headers = [HeaderField("X-Test", "one"), HeaderField("X-Test", "two")]
        original = tuple(headers)
        request = HTTPRequest("GET", "https://example.com", headers)
        response = HTTPResponse(200, headers, request=request)
        headers.append(HeaderField("X-Test", "three"))

        assert request.headers == original
        assert response.headers == original
        assert isinstance(request.headers, tuple)
        assert isinstance(response.headers, tuple)
        with pytest.raises(AttributeError):
            request.headers[0].value = "changed"

    def test_replace_creates_a_new_request(self):
        request = HTTPRequest("GET", "https://example.com", ())
        headers = (HeaderField("X-Test", "value"),)
        updated = replace(request, headers=headers)
        assert request.headers == ()
        assert updated.headers == headers

    def test_request_repr_excludes_sensitive_fields(self):
        url = "https://example.com/secret-path?token=secret-query"
        headers = (HeaderField("Authorization", "Bearer example-secret"), HeaderField("Cookie", "session=secret"))
        body = b"secret-payload"
        request = HTTPRequest("POST", url, headers, body)

        assert repr(request) == "HTTPRequest(method='POST')"
        assert str(request) == repr(request)
        assert request.url == url
        assert request.headers == headers
        assert request.body == body

    def test_response_repr_excludes_sensitive_fields(self):
        request = HTTPRequest("POST", "https://example.com/?token=secret-query", (), b"secret-payload")
        headers = (HeaderField("Set-Cookie", "session=secret"),)
        body = b"secret-response"
        response = HTTPResponse(200, headers, body, request)

        assert repr(response) == "HTTPResponse(status_code=200)"
        assert str(response) == repr(response)
        assert response.headers == headers
        assert response.body == body
        assert response.request is request
