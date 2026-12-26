# urllib3

[urllib3](https://urllib3.readthedocs.io/en/stable/) is a lower-level HTTP client.
Prepare the target URL and body before calling its connection pool.

```shell
pip install httpsign urllib3
```

## Sign and send

```python
import urllib3
from urllib3.util import parse_url

from httpsign import HeaderField, HTTPRequest, Signer, sign


def send_order(signer: Signer, url: str) -> urllib3.HTTPResponse:
    target = parse_url(url).url
    body = b'{"product":"book"}'
    message = HTTPRequest(
        method="POST",
        url=target,
        headers=(HeaderField("Content-Type", "application/json"),),
        body=body,
    )
    headers = urllib3.HTTPHeaderDict()
    for field in sign(message, signer):
        headers.add(field.name, field.value)

    pool = urllib3.PoolManager()
    try:
        return pool.request(
            "POST",
            target,
            body=body,
            headers=headers,
            redirect=False,
            retries=False,
            timeout=urllib3.Timeout(total=10),
        )
    finally:
        pool.clear()
```

Pass the signer configured in the [Quickstart](../quickstart.md) and your
destination URL. For repeated calls, you would normally reuse the pool.

## Things to watch for

- Use the normalised URL before signing, including any query parameters.
  This example expects a URL with a path.
- `HTTPHeaderDict.add()` can preserve multiple values for a header name.
  Do not convert the returned fields to a plain dictionary if repeats matter.
- Pass body bytes directly; do not use urllib3's form or JSON encoding after
  generating the signature.

See the [urllib3 user guide](https://urllib3.readthedocs.io/en/stable/user-guide.html).
