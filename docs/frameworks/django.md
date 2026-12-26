# Django

[Django](https://docs.djangoproject.com/) provides an `HttpRequest` to each
view. Use the raw request body and verify the message before processing it.

```shell
pip install httpsign django
```

## Verify a request

This example uses Django with a WSGI server that supplies the original
request target in `RAW_URI`. See the [deployment assumptions](index.md).

```python
from django.http import HttpResponse
from django.views.decorators.http import require_POST

from httpsign import (
    HeaderField,
    HTTPRequest,
    InMemoryReplayCache,
    VerificationError,
    Verifier,
    verify,
)


def make_view(verifier: Verifier, public_origin: str):
    replay_cache = InMemoryReplayCache()

    @require_POST
    def orders(request):
        target = request.META.get("RAW_URI")
        if not target or not target.startswith("/") or target.startswith("//"):
            return HttpResponse(status=400)

        message = HTTPRequest(
            method=request.method,
            url=public_origin + target,
            headers=tuple(HeaderField(*item) for item in request.headers.items()),
            body=request.body,
        )
        try:
            verify(message, verifier, replay_cache=replay_cache)
        except VerificationError:
            return HttpResponse(status=401)

        # Apply authorisation and process the verified request.
        return HttpResponse(status=204)

    return orders
```

Create the view once, for example in your URL configuration, using the
trusted verifier from your application's configuration:

```python
from django.urls import path

urlpatterns = [
    path("orders", make_view(verifier, "https://api.example.com")),
]
```

## Things to watch for

- Django's reconstructed URLs may not preserve the raw request target.
  `RAW_URI` is specific to the WSGI server; this example fails closed when
  it is unavailable. For ASGI deployments, preserve the raw ASGI scope at the
  appropriate boundary rather than assuming Django's `HttpRequest` retains it.
- The header mapping cannot recover field lines that WSGI has combined.
- Read `request.body` before consuming the request stream. Check Django's
  request-size settings and your ingress limits.
- HTTP message signatures do not replace Django's CSRF protection, permissions
  or other security controls. Keep those appropriate to the endpoint.

See [Django request and response objects](https://docs.djangoproject.com/en/stable/ref/request-response/).
