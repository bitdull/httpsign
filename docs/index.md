# httpsign

**HTTP Message Signatures (RFC 9421) for Python.**

Sign HTTP requests and responses, and verify HTTP requests, independently of
your HTTP client, web framework or cryptographic provider. Use local keys, AWS KMS or your own implementation
of the signing and verification protocols.

```{warning}
httpsign `0.1.0a2` is an alpha release. The public API may change, and the library is
not yet suitable for production use.
```

Start with [Installation](installation.md) and the [Quickstart](quickstart.md).

Want to see httpsign in action? Try the
[runnable Docker example](https://github.com/nsmithuk/http-message-signatures-example).

Then choose an [HTTP client](clients/index.md) to sign requests or a
[web framework](frameworks/index.md) to verify them. The security guides explain
policy, content integrity and replay protection; the API reference is generated
from the supported Python interface.

```{toctree}
:maxdepth: 2
:caption: Getting started

installation
quickstart
limitations
standards
```

```{toctree}
:maxdepth: 2
:caption: Using httpsign

messages
signing
verification
clients/index
frameworks/index
```

```{toctree}
:maxdepth: 2
:caption: Security and policies

policies
components
content-digests
replay-protection
```

```{toctree}
:maxdepth: 2
:caption: Cryptographic backends

backends/crypto
backends/aws
backends/custom
```

```{toctree}
:maxdepth: 2
:caption: API reference

reference/index
```

```{toctree}
:maxdepth: 1
:caption: About the project

GitHub README <https://github.com/bitdull/httpsign#readme>
```
