# HTTPX

[HTTPX](https://www.python-httpx.org/) supports synchronous and asynchronous
clients. Build the request with the client's settings first, then sign it.

```shell
pip install httpsign httpx
```

## Prepare and sign

The same helper works with both client types. This example uses ASCII header
values and an already-buffered body.

```python
import asyncio

import httpx

from httpsign import HeaderField, HTTPRequest, Signer, sign


def sign_request(request: httpx.Request, signer: Signer) -> None:
    message = HTTPRequest(
        method=request.method,
        url=str(request.url),
        headers=tuple(HeaderField(*item) for item in request.headers.multi_items()),
        body=request.content,
    )
    request.headers = httpx.Headers(sign(message, signer))
```

## Synchronous client

```python
def send_order(signer: Signer, url: str) -> httpx.Response:
    with httpx.Client(timeout=10) as client:
        request = client.build_request(
            "POST",
            url,
            content=b'{"product":"book"}',
            headers={"Content-Type": "application/json"},
        )
        sign_request(request, signer)
        return client.send(request, follow_redirects=False, auth=None)
```

## Asynchronous client

```python
async def send_order_async(signer: Signer, url: str) -> httpx.Response:
    async with httpx.AsyncClient(timeout=10) as client:
        request = client.build_request(
            "POST",
            url,
            content=b'{"product":"book"}',
            headers={"Content-Type": "application/json"},
        )
        await asyncio.to_thread(sign_request, request, signer)
        return await client.send(request, follow_redirects=False, auth=None)
```

Pass the signer configured in the [Quickstart](../quickstart.md) and your
destination URL to either function.

## Things to watch for

- `multi_items()` retains multiple header values instead of combining them.
- Include any required authorisation header in the prepared request before
  signing. `auth=None` prevents send-time authentication from modifying it.
- Do not use request hooks that mutate or resend the signed message. The
  example does not use a streaming request body or a retrying transport.

See [HTTPX clients](https://www.python-httpx.org/advanced/clients/).
