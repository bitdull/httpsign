# httpsign

HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) for Python.

**[Documentation](https://docs.bitdull.org/httpsign/)** ·
[PyPI](https://pypi.org/project/httpsign/) ·
[Design rationale](https://github.com/bitdull/httpsign/blob/main/WHY.md)

httpsign signs HTTP requests and responses, and verifies HTTP requests,
independently of the HTTP client, web framework and cryptographic provider.
It requires Python 3.13 or later. Response verification is not yet implemented.

**Alpha release (`0.1.0a2`):** The library is under active development. Its API may change
and it is not yet suitable for production use.

The documentation covers installation, usage, security policies, supported
algorithms, backend configuration, limitations and the public API.

## Design

The core library separates HTTP message processing from cryptography and
replay-cache storage. Its design aims to make the security boundary explicit
and the implementation straightforward to reason about.

- **Transport independence:** immutable message models preserve ordered
  HTTP header fields and describe the actual content; the library does not
  send requests or depend on a particular framework.
- **Independent policies:** signing determines coverage and included metadata;
  verification independently requires acceptable coverage, freshness and
  other application constraints.
- **Content integrity:** the RFC 9530 digest and the signature over its
  covered components are separate checks.
- **Cryptographic providers:** structural `Signer` and `Verifier` protocols
  isolate algorithm-specific operations from HTTP processing. Optional
  local cryptography and AWS KMS backends share that interface.
- **Replay protection:** an atomic `ReplayCache` protocol isolates nonce
  retention and storage. The in-memory implementation is thread-safe but
  does not share state across processes or restarts.
- **Trust boundaries:** key resolution, authorisation, transport and business
  rules remain application responsibilities. Verification distinguishes
  rejected requests from configuration and operational failures.

See [WHY.md](https://github.com/bitdull/httpsign/blob/main/WHY.md) for the
rationale behind these decisions, including deliberate limitations. It is the
contributor-facing source of truth for architectural decisions. Update it
alongside the implementation and tests when a design decision changes.

## Implementation map

| Module | Responsibility |
| --- | --- |
| `message.py`, `component.py` | Message models and covered component identifiers. |
| `signing.py`, `verification.py` | Public signing and verification workflows. |
| `policy_sign.py`, `policy_verify.py` | Independent, versioned default policies. |
| `message_context.py`, `message_components.py` | Message parsing and component availability. |
| `signature_base.py`, `signature_fields.py`, `structured_fields.py` | Signature construction, header parsing and canonicalisation. |
| `content_digest.py`, `hashing.py` | Content digests and bounded-memory body hashing. |
| `signer.py`, `verifier.py`, `backends/` | Cryptographic protocols and optional providers. |
| `replay_cache.py` | Atomic nonce claims and the in-memory cache. |
| `unverified.py`, `exceptions.py` | Untrusted metadata extraction and public error types. |

The supported API is the names exported from `httpsign`, together with
`httpsign.backends.crypto` and `httpsign.backends.aws`. Other modules are
implementation details and may change without notice.

## Development

The project uses [UV](https://docs.astral.sh/uv/) to manage dependencies
and Python environments.

Run the tests, including both optional cryptographic backends:

```sh
uv run --extra crypto --extra aws pytest -m "not integration"
```

AWS unit tests use botocore stubs and do not require AWS credentials. CI runs lint,
format and type checks and tests the built wheel without optional backends,
with each extra independently, and with both extras for interoperability.

Lint, format and type check:

```sh
uv run ruff check .
uv run ruff format --check .
uv run --extra crypto --extra aws mypy
```

Use `uv run ruff format .` when applying formatting changes.

Changes to the protocol implementation should include tests against the
relevant RFC examples and appropriate rejection cases, not just round trips
between our own signing and verification implementations.

### Functional AWS KMS tests

The functional tests use [Local KMS](https://github.com/nsmithuk/local-kms)
with its seeded keys. They cover every supported KMS signature algorithm,
including all supported RSA key sizes, and check interoperability with both
the KMS RAW APIs and the local crypto backend.

Start the same pinned image used in CI (requires Docker):

```sh
docker run --rm -p 127.0.0.1:8080:8080 -e KMS_SEED_PATH=/seed.yaml nsmithuk/local-kms:4.0.0-rc.3
```

In another terminal:

```sh
REQUIRE_KMS=true uv run --extra aws --extra crypto pytest -m integration -v
```

Set `LOCAL_KMS_ENDPOINT` to override `http://localhost:8080`. The tests use
dummy credentials and the seeded aliases in the image, not real AWS keys.
Without `REQUIRE_KMS=true`, tests requiring the service are skipped if it is
unreachable. CI runs the functional tests from the built wheel with and
without the crypto extra, and requires them to pass before publishing.

## Documentation development

The documentation is maintained in Markdown in `docs/`. Sphinx, MyST and Furo
generate the website; the API reference comes directly from public Python
objects and docstrings.

Build the HTML:

```sh
uv run --group docs --extra crypto --extra aws sphinx-build -a -W -b html docs docs/_build/html
```

The `-a` flag regenerates every page, including its navigation sidebar. After
renaming or removing pages, clean generated output before building again:

```sh
uv run --group docs --extra crypto --extra aws sphinx-build -M clean docs docs/_build
```

Open `docs/_build/html/index.html`, or run a live-reloading development server:

```sh
uv run --group docs --extra crypto --extra aws --with sphinx-autobuild \
  sphinx-autobuild -a docs docs/_build/html
```

Test the executable examples:

```sh
uv run --group docs --extra crypto --extra aws sphinx-build -W -b doctest docs docs/_build/doctest
```

The Documentation workflow builds and tests the site on the docs branch and
pull requests to main, and publishes it to GitHub Pages on main. Configure the
repository's Pages source as GitHub Actions; the Bitdull organisation site
provides the custom domain, so no project-specific custom domain is needed.
The published site is [docs.bitdull.org/httpsign/](https://docs.bitdull.org/httpsign/).

No generated HTML should be committed. Update the documentation when changing
the public API, behaviour or supported functionality.

## Licence

MIT. See the [licence](https://github.com/bitdull/httpsign/blob/main/LICENSE).
