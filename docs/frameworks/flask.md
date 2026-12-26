# Flask

[Flask](https://flask.palletsprojects.com/en/stable/) is a WSGI framework.
Read the body before parsing JSON and verify the signature at the beginning of
the request handler.

```shell
pip install httpsign flask
```

## Verify a request

This example uses a WSGI server that supplies the original request target as
`RAW_URI`. See the [deployment assumptions](index.md) before using it.

```python
from flask import Flask, abort, request

from httpsign import (
    HeaderField,
    HTTPRequest,
    InMemoryReplayCache,
    VerificationError,
    Verifier,
    verify,
)


def create_app(verifier: Verifier, public_origin: str) -> Flask:
    app = Flask(__name__)
    replay_cache = InMemoryReplayCache()

    @app.post("/orders")
    def orders():
        target = request.environ.get("RAW_URI")
        if not target or not target.startswith("/") or target.startswith("//"):
            abort(400)

        message = HTTPRequest(
            method=request.method,
            url=public_origin + target,
            headers=tuple(HeaderField(*item) for item in request.headers.items()),
            body=request.get_data(cache=True),
        )
        try:
            verify(message, verifier, replay_cache=replay_cache)
        except VerificationError:
            abort(401)

        # Apply authorisation and process the verified request.
        return "", 204

    return app
```

Create the app once using your trusted verifier and configured public origin,
for example `create_app(verifier, "https://api.example.com")`.

## Things to watch for

- `request.url` can reconstruct a decoded path rather than the exact
  percent-encoded target. `RAW_URI` is server-specific, not a standard WSGI
  variable. Check that your server provides the original path and query.
- WSGI may combine repeated field lines. Do not use this mapping for policies
  requiring field information that your deployment cannot preserve.
- `get_data(cache=True)` retains the bytes for subsequent processing. Set
  `MAX_CONTENT_LENGTH` or enforce an ingress size limit.

See [Flask's request API](https://flask.palletsprojects.com/en/stable/api/#flask.Request).
