# FastAPI and Starlette

[FastAPI](https://fastapi.tiangolo.com/) builds on
[Starlette](https://www.starlette.io/) and ASGI. Both expose the ASGI scope,
which can preserve the raw request path, query bytes and header field lines.

```shell
pip install httpsign fastapi
```

## Verify a request

This FastAPI example reads the raw body rather than accepting an already-parsed
body model. The same extraction and verification code can be used in a
Starlette endpoint.

```python
from fastapi import FastAPI, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from httpsign import (
    HeaderField,
    HTTPRequest,
    InMemoryReplayCache,
    VerificationError,
    Verifier,
    verify,
)


def create_app(verifier: Verifier, public_origin: str) -> FastAPI:
    app = FastAPI()
    replay_cache = InMemoryReplayCache()

    @app.post("/orders", status_code=204)
    async def orders(request: Request):
        raw_path = request.scope.get("raw_path")
        if not raw_path or not raw_path.startswith(b"/") or raw_path.startswith(b"//"):
            raise HTTPException(status_code=400)
        query = request.scope["query_string"]
        try:
            target = raw_path.decode("ascii")
            if query:
                target += "?" + query.decode("ascii")
        except UnicodeDecodeError:
            raise HTTPException(status_code=400) from None

        raw_headers = request.scope["headers"]
        for name in (b"authorization", b"content-type", b"host", b"content-length"):
            if sum(field.lower() == name for field, _ in raw_headers) > 1:
                raise HTTPException(status_code=400)

        message = HTTPRequest(
            method=request.method,
            url=public_origin + target,
            headers=tuple(
                HeaderField(name.decode("ascii"), value.decode("latin-1"))
                for name, value in raw_headers
            ),
            body=await request.body(),
        )
        try:
            await run_in_threadpool(
                verify, message, verifier, replay_cache=replay_cache,
            )
        except VerificationError:
            raise HTTPException(status_code=401) from None

        # Apply authorisation and process the verified request.
        return Response(status_code=204)

    return app
```

Create the app once with a trusted verifier and configured public origin,
as described in the [deployment assumptions](index.md).

## Things to watch for

- ASGI's `raw_path` is optional. Verify that your server provides it; do not
  substitute a decoded path when the original spelling is unavailable.
- The raw scope header sequence preserves field repetitions and ordering.
  The example rejects repeats of single-value fields before verification.
  Extend the check for other single-value fields used by your application;
  do not reject legitimate repetitions of list or dictionary fields. Validate
  the syntax and semantics of the fields independently of the signature.
- A synchronous verifier (particularly one using AWS KMS) may block the event
  loop. The example calls it in a worker thread. Ensure the verifier and replay
  cache can safely be used concurrently.
- Configure request-size limits before awaiting the entire body.

See the [ASGI HTTP specification](https://asgi.readthedocs.io/en/stable/specs/www.html)
and [Starlette requests](https://www.starlette.io/requests/).
