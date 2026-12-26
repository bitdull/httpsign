# aiohttp

[aiohttp](https://docs.aiohttp.org/en/stable/) is an asynchronous HTTP client.
Unlike Requests or HTTPX, the normal client API constructs the outgoing
request inside the send operation. Prepare the body bytes, URL and covered
headers explicitly beforehand.

```shell
pip install httpsign aiohttp
```

## Sign and send

```python
import asyncio

import aiohttp
from yarl import URL

from httpsign import HeaderField, HTTPRequest, Signer, sign


async def send_order(signer: Signer, url: str) -> int:
    target = URL(url)
    body = b'{"product":"book"}'
    message = HTTPRequest(
        method="POST",
        url=str(target),
        headers=(HeaderField("Content-Type", "application/json"),),
        body=body,
    )
    signed_headers = await asyncio.to_thread(sign, message, signer)

    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=10),
    ) as session:
        async with session.post(
            target,
            data=body,
            headers=signed_headers,
            allow_redirects=False,
        ) as response:
            return response.status
```

Pass the signer configured in the [Quickstart](../quickstart.md) and the URL
to `send_order()`, and await the result.

## Things to watch for

- Construct the `yarl.URL` before signing, since it canonicalises the URL.
  Pass exactly that URL object to the client.
- Do not supply additional query parameters, use `json=`, or enable request
  compression after signing.
- Do not configure automatic authentication or middleware that modifies covered
  headers. If your policy covers an automatically generated header, set its
  final value explicitly before signing.
- The example uses no retry middleware. Do not automatically resend the same
  signed request.

See the [aiohttp client quickstart](https://docs.aiohttp.org/en/stable/client_quickstart.html).
