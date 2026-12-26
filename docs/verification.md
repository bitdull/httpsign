# Verifying HTTP requests

Verification requires a configured, trusted verifier and the actual received
request. With the default policy it also requires a replay cache.

```python
from httpsign import VerificationError, verify

try:
    verify(request, verifier, replay_cache=replay_cache)
except VerificationError:
    # Reject the request. Do not disclose verification details to the client.
    raise
```

`verify()` returns `None` only when the selected signature, policy, applicable
content digests and replay checks succeed. It does not return a boolean,
identity or authorisation decision.

## Resolve the trusted key

If your application trusts more than one signing key, extract the key ID
from the received signature:

```python
from httpsign import get_unverified_parameters

key_id = get_unverified_parameters(request).key_id
```

Your application is responsible for resolving that key ID to a trusted
`Verifier` and passing it to `verify()`.

The key ID is **untrusted** until the signature is verified. It may be
`None`, and malformed signature metadata can raise `ValueError`. Reject
missing or unknown key IDs and select the key and permitted algorithm from
trusted configuration, not from the request itself.

Verification confirms the signature under the configured key and policy.
Your application still owns authorisation.

## Signature selection

Both `verify()` and `get_unverified_parameters()` default to label `sig1`.
Supply the same explicit label to both functions, or use `label=None` to
require an unambiguous single signature input. Other signatures are not
automatically verified.

## Failures

| Error | Meaning |
| --- | --- |
| `SignatureFormatError` | Missing or malformed signature fields or unresolved components. |
| `PolicyViolationError` | Coverage, key identity, metadata, freshness or another policy check failed. |
| `InvalidSignatureError` | Cryptographic signature verification failed. |
| `VerificationInputError` | The configured provider cannot process the supplied signature input. |
| `ContentDigestError` | Invalid covered content digest or no compatible covered digest. |
| `ReplayDetectedError` | The nonce has already been claimed. |

All six derive from `VerificationError`, which derives from `ValueError`.
Catch `VerificationError` to handle normal verification rejection without
returning sensitive details. Do not treat a configuration exception, key-store
outage, network failure or exhausted replay cache as a valid request.
Operational failures keep their original exception types and should be handled
separately; fail closed and alert or retry according to your service policy.

See [Replay protection](replay-protection.md) and the
[exception reference](reference/exceptions.md).

For examples of reconstructing and verifying requests in a server, see
[Web framework integrations](frameworks/index.md).
