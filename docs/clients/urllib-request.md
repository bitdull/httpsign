# urllib.request

Python's [urllib.request](https://docs.python.org/3/library/urllib.request.html)
is included in the standard library. No additional HTTP client dependency is
needed.

```shell
pip install httpsign
```

## Sign and send

Use an already-encoded ASCII URL and explicit body bytes and content type.
This example disables automatic redirects.

```python
from urllib.request import HTTPRedirectHandler, Request, build_opener

from httpsign import HeaderField, HTTPRequest, Signer, sign


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_order(signer: Signer, url: str) -> bytes:
    request = Request(
        url,
        data=b'{"product":"book"}',
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    message = HTTPRequest(
        method=request.get_method(),
        url=request.full_url,
        headers=tuple(HeaderField(*item) for item in request.header_items()),
        body=request.data,
    )
    request = Request(
        message.url,
        data=message.body,
        headers=dict(sign(message, signer)),
        method=message.method,
    )

    opener = build_opener(NoRedirect())
    with opener.open(request, timeout=10) as response:
        return response.read()
```

Pass the signer configured in the [Quickstart](../quickstart.md) and your
destination URL. A redirect response raises `HTTPError` instead of following
the redirect.

## Things to watch for

- The request header mapping cannot preserve repeated field lines. This
  example uses only single-valued fields.
- Do not add authentication handlers that change the request or retry it with a
  new authorisation header after signing.
- The standard library may add transport headers. Provide explicit values
  before signing if your custom policy covers them.
