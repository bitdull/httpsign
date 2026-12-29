# Installation

httpsign requires Python 3.13 or later. It does not depend on any HTTP client
or web framework. The core package also does not require a cryptographic
provider: install a backend extra if you need one of the built-in
implementations.

| Provider | pip | UV |
| --- | --- | --- |
| Core only | `pip install httpsign` | `uv add httpsign` |
| Local cryptography | `pip install 'httpsign[crypto]'` | `uv add 'httpsign[crypto]'` |
| AWS KMS | `pip install 'httpsign[aws]'` | `uv add 'httpsign[aws]'` |
| Both | `pip install 'httpsign[crypto,aws]'` | `uv add 'httpsign[crypto,aws]'` |

For an alpha version, add `--pre` to the pip command if necessary, or
`--prerelease allow` to the UV command. You can also pin this alpha release explicitly with
`pip install 'httpsign==0.1.0a2'` or `uv add 'httpsign==0.1.0a2'`.

The core library supplies the HTTP signature construction, parsing, policies,
content digests and replay-cache interfaces. The optional `crypto` extra uses
`cryptography`; `aws` uses boto3, mldsa-mu and pyasn1 without requiring
cryptography. Neither extra is needed if you implement your own provider.

The package exports types for static type checking. Import the supported API
from `httpsign`, and the optional backends from `httpsign.backends.crypto` or
`httpsign.backends.aws`.

See [Quickstart](quickstart.md) for a complete local signing and verification
example.
