# Verifying HTTP requests

Verification requires a configured, trusted verifier and the actual received
request. With the default policy it also requires a replay cache.

```python
from httpsign import VerificationError, verify

try:
    result = verify(request, verifier, replay_cache=replay_cache)
except VerificationError:
    # Reject the request. Do not disclose verification details to the client.
    raise
```

`verify()` returns a frozen `VerificationResult` only when the selected signature,
policy, applicable content digests and replay checks succeed. It does not return
a boolean, identity or authorisation decision.

## Inspect verified components

The result contains the selected signature label, verified signature parameters
and a mapping of covered `Component` objects to their canonicalised string
values, in signature order. Values are exactly those used to reconstruct the
signature base, not necessarily the original HTTP field values. Treat the
mapping as read-only; this is not enforced at runtime.

```python
from httpsign import Component

authorization = result.components.get(Component("authorization"))
if authorization is not None:
    # Authorization was covered by the verified signature.
    pass
```

A lookup returning `None` means that component was **not covered by the selected
signature**, not that the header or query parameter is absent from the request.
It may be present but unsigned. Do not fall back to an unsigned value from the
request when your application requires an authenticated value.

Use `required_components` to require both presence and signature coverage, or
`required_if_present` to require coverage whenever a component is present. An
empty signed value is still present in the result. Components with parameters
must be looked up using those parameters. The mapping also includes any
additional components covered by the selected signature.

Coverage does not imply that every original field line, application-level
interpretation or content digest algorithm was independently validated. Only use
these values with an appropriate verification policy. Component values may
contain sensitive data and are omitted from the result's representation.

Results returned by `verify()` can be shallow-copied, deep-copied or pickled.
Only unpickle trusted data. They are not hashable because the component mapping is backed by a dictionary.
`dataclasses.asdict()` also fails because its recursive conversion turns
`Component` dictionary keys into unhashable dictionaries. For other
serialisation formats, explicitly select and convert the fields you need.
Copying or serialising the result can expose sensitive component values;
omitting them from its representation does not redact them from serialised
data.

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
