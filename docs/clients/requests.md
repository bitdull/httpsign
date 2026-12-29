# Requests

[Requests](https://requests.readthedocs.io/en/latest/) provides a
`PreparedRequest` containing the request after session settings and body
encoding have been applied. Sign that object rather than the original request.

```shell
pip install httpsign requests
```

Configure a signer using the [Quickstart](../quickstart.md) or a
[cryptographic backend](../backends/custom.md).

## Sign and send

```python
import requests
from requests.structures import CaseInsensitiveDict

from httpsign import HeaderField, HTTPRequest, Signer, sign


def send_order(signer: Signer, url: str) -> requests.Response:
    with requests.Session() as session:
        prepared = session.prepare_request(
            requests.Request(
                "POST",
                url,
                data=b'{"product":"book"}',
                headers={"Content-Type": "application/json"},
            )
        )

        message = HTTPRequest(
            method=prepared.method,
            url=prepared.url,
            headers=tuple(HeaderField(*item) for item in prepared.headers.items()),
            body=prepared.body,
        )
        prepared.headers = CaseInsensitiveDict(sign(message, signer))

        return session.send(prepared, allow_redirects=False, timeout=10)
```

Call `send_order(signer, "https://api.example.com/orders?limit=10")` with
your configured signer.

## Things to watch for

- `Session.prepare_request()` applies session headers, cookies and authentication
  before signing. Do not apply authentication again afterwards.
- For form data, supply bytes before preparing the request, for example
  `urlencode(fields).encode("ascii")` (from `urllib.parse`), with
  `Content-Type: application/x-www-form-urlencoded`. Requests may otherwise
  produce a string body. HTTPSign does not choose an encoding for text; sign
  the exact bytes that will be sent.
- Requests uses a case-insensitive header mapping; it cannot preserve repeated
  field lines in the outgoing request. Use a client that can represent them if
  your policy requires them.
- Do not configure automatic retries or hooks that resend or modify signed
  requests.

See the [Requests prepared request guide](https://requests.readthedocs.io/en/latest/user/advanced/#prepared-requests).
