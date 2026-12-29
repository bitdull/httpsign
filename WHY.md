# Why httpsign is designed this way

This document is the design rationale and contributor-facing source of truth for
httpsign. It records the decisions behind the library, the trade-offs we have
accepted, and the principles that should guide further work. The README
introduces the implementation and development workflow; the documentation
website is primarily for users of the library. The reasoning belongs here.

This is a living document. When a decision changes, update this document
alongside the implementation and its tests. Do not preserve a decision simply
because it is written here: understand why it was made before replacing it.
Where a new requirement exposes a limitation, consider whether the existing
design can be extended without weakening its guarantees. This document
explains the library's choices; the relevant RFCs remain authoritative for
protocol requirements. A disagreement between the implementation, tests and
this rationale should prompt review, not silently become a new design decision.

## Contents

- [Purpose and principles](#1-what-the-library-is-for)
- [Message model and API](#2-the-message-model-and-public-api)
- [Components and canonicalisation](#3-components-structured-fields-and-canonicalisation)
- [Signing and verification policies](#4-separate-signing-and-verification-policies)
- [Content integrity](#5-content-integrity-is-a-separate-concern)
- [Cryptographic providers](#6-keep-cryptography-behind-a-small-provider-interface)
- [Key resolution and trust](#7-the-application-owns-key-resolution)
- [Freshness and replay protection](#8-freshness-nonce-and-replay-protection)
- [Order of operations](#9-the-signing-and-verification-process-is-deliberately-staged)
- [Error handling](#10-error-handling-is-part-of-the-security-boundary)
- [Engineering and testing](#11-engineering-decisions-and-evidence-of-correctness)
- [Future work](#12-guidance-for-future-work)

## 1. What the library is for

httpsign implements HTTP Message Signatures as described in
[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html), with content integrity
using [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html). Its purpose is to
allow an application to sign an HTTP message and another application to verify
that the relevant parts of that message were signed by a trusted signing
identity and have not been altered.

A message signature authenticates the components it covers, not the entire
message by implication. A valid cryptographic signature is therefore necessary
but not sufficient to accept an HTTP message. The application must be satisfied
that the signature covers the right things, is sufficiently fresh, originates
from an authorised key, and has not been replayed where replay protection is
required.

The library implements the HTTP signature mechanism and a configurable set of
security requirements. It does not own an application's authentication,
authorisation, key distribution, HTTP transport, or business rules.

This leads to several general principles:

- Prefer secure defaults, with deliberate, visible ways to relax them.
- Separate the requirements of the protocol from those of the application.
- Keep the cryptographic, HTTP and storage concerns separate.
- Reject ambiguity rather than pick an interpretation that could differ between
  signer and verifier.
- Keep the public API small and the implementation straightforward enough to
  reason about. An abstraction should solve a real boundary or duplication
  problem, not merely reduce the number of lines in a function.
- Support a well-understood subset of the standard before expanding support for
  more complex scenarios. Unsupported behaviour should fail explicitly.

HTTP message signatures are not a replacement for TLS. They do not encrypt
content, and even an authenticated request is not necessarily authorised to
perform the requested operation. These obligations remain with the application.

## 2. The message model and public API

### Work with HTTP messages, not HTTP clients

The core API accepts a transport-independent message model. An
[HTTPRequest](src/httpsign/message.py) consists of its method, absolute target
URI, ordered header fields and body. An HTTPResponse is also represented in the
model, including a possible reference to its originating request.

The signing and verification logic should not depend on the request object of a
particular Python HTTP client or web framework. Otherwise, supporting more
clients and servers would introduce dependencies and couple the implementation
of RFC 9421 to how those clients expose or transform HTTP messages.

Adapters can prepare or extract this information, but they belong at the
boundary. An adapter must preserve the information the signature mechanism needs;
the core library cannot recover header repetitions, the original request URI,
or content bytes which a framework has already discarded or changed.

### Make messages immutable at the model boundary

The request and response are frozen dataclasses. Headers are represented by
immutable HeaderField values and the message takes a tuple snapshot of its
supplied header sequence. A caller can therefore pass a request to the signing
process without having its original headers changed beneath it.

A mapping of header name to value would be a poor model: it loses repeated
fields and their order. The RFC's canonicalisation rules can distinguish
different sequences of values with the same field name. Case-insensitive lookup
belongs in `HeaderField.matches()`, rather than being the reason to discard the
original field representation.

The body can still be a mutable, caller-owned binary stream. Immutability of the
dataclass does not make a stream or its contents immutable. The caller owns
that resource and must ensure its contents are stable during signing,
verification and transmission.

### Keep default message representations safe for logging

Requests may contain credentials, confidential URLs and sensitive payloads.
Responses may also contain credentials or personal data, and may reference
an originating request. Generated dataclass representations omit URLs,
header collections, body values and the nested request using
`field(repr=False)`. They retain the request method or response status
without attempting to classify arbitrary application data as sensitive.

This reduces accidental disclosure in logs and debugging output, not
deliberate disclosure through direct field access, serialisation or logging
individual header fields. The original message data, equality and
immutability are otherwise unchanged.

### Return signed headers rather than mutate the message

`sign()` returns the complete header collection for the outgoing message, rather
than modifying the message or returning only the two signature fields. This is
important because signing can generate or consolidate Content-Digest fields
before creating the signature. Returning only Signature and Signature-Input
could leave the caller transmitting different digest fields from those which
were actually signed.

The method signs a prepared message. It is the caller's responsibility to
transmit the returned headers with the same method, target and content. A later
HTTP-layer transformation is acceptable only if it preserves the signature
base according to the canonicalisation rules.

Verification has no need to modify the message or produce a replacement. Its
successful result is a VerificationResult; rejection is represented by an
exception. The reason for that choice is discussed in Section 10.

### Support requests and responses through the same API

Requests were the initial use case. Response signing and verification now
use the same `sign()` and `verify()` entry points and stages as requests,
with independent request and response contexts and message-appropriate policy
defaults. The context factory and component resolution are shared. There is
no need for separate public functions or a second verification workflow:
cryptographic signature verification, metadata checks and replay protection
operate the same way for either target message.

A response has a status code rather than a method and URI. RFC 9421 permits
response signatures to reference the originating request with the `req`
parameter. The request is supplied explicitly in HTTPResponse; neither the
signer nor the verifier tries to infer its contents or reconstruct it from the
response.
The requester supplies its trusted copy of the actual request sent.
Component resolution selects the correct context while preserving the
original component identifier and its parameters in the signature base.
The same field name may refer to different values in the two contexts.
A request-derived component in a response without `req` is invalid.
A policy using `req`, or a received signature covering it, requires a
request to be supplied, even for an optional or required-if-present
component: otherwise the operation cannot determine its availability.
The referenced component is never obtained from the response as a fallback.
Context validity of a configured verification policy is checked separately
from the received signature: a misconfigured policy is a caller error,
while invalid coverage or unavailable referenced components in the received
message are rejected as verification errors. Missing the originating request
when the policy uses `req` is therefore a caller error; when only the received
signature uses `req`, it is a signature format error.

Trailers are also deliberately deferred. A signature in the header must be
available before the message is sent, whereas the value of a trailer may only
be known at the end of a stream. Supporting that properly would require
coordination with HTTP transport and streaming, not just adding another field
to an otherwise static request model. If there is a real requirement for
streaming or trailers, design the lifecycle first; do not pretend that knowledge
of a trailer's value after transmission can be supplied to the existing
header-signing API before transmission.

We also do not support appending a new signature to an already signed message.
The RFC supports multiple signatures, but adding another signature without
understanding the relationship between coverage, existing digest fields and
existing signatures risks invalidating them. Signing rejects a message that
already contains either signature header. Verification can select one signature
from a message carrying several; selecting one is not the same as verifying
them all.

## 3. Components, Structured Fields and canonicalisation

### Represent component identifiers explicitly

A [Component](src/httpsign/component.py) is a name and an ordered tuple of
parameters. This is more expressive than a list of header names, because an
RFC 9421 component can be a derived value, a particular member of a Structured
Field dictionary, a named query parameter, or a specially serialised field.

The identifier validates its name, the names and types of its parameters,
their applicability to the component, and incompatible combinations. For
example, a query-parameter component requires a name, and binary wrapping
cannot be combined with Structured Field or dictionary-member processing.
Boolean component flags must be `True` when present; an explicit `False`
is rejected, rather than ambiguously enabling the flag or rewriting a
received identifier.

Local configuration accepts ordinary HTTP field-name casing and normalises it
to lowercase; received signature component identifiers must already be
lowercase as specified by RFC 9421. Normalising an invalid identifier received
from the network into a valid one would disguise a malformed signature.

Component equality and hashing ignore the order of its parameters. Policy
coverage is about whether the same component is protected, not the order in
which that component's parameters are written. Signature-base construction,
however, must preserve the order of the actual covered components and their
parameters. The two purposes of ordering are distinct. Do not sort the
received signature's component list or parameters to make reconstruction
easier.

The supported parameters and context restrictions are intentionally explicit.
An unfamiliar component parameter should not be ignored, since it may change
how a value needs to be interpreted.

### Use the Structured Fields implementation rather than invent a parser

Signature-Input, Signature and Content-Digest have defined structured
representations. We use the http-sf package to parse and serialise them rather
than implementing another interpretation of the Structured Fields grammar with
string splitting or regular expressions.

Where the field type is known, specify it. Parsing a digest as a dictionary or
a signature as a byte sequence is important to the meaning of the result.

The http_sf_parse and http_sf_ser aliases used in the core code make the
protocol-specific operation visible at the call site; a bare `parse()` call is
otherwise easily confused with URI or other parsing. HeaderField provides
convenience accessors for structured representations of individual fields,
while code that must combine repeated fields does so explicitly.

Signature fields and content digest fields reject duplicate keys in places
where overwriting an earlier value would create ambiguity. In particular,
combining several physical header lines must not allow two declarations of the
same signature label or digest algorithm to silently replace one another.

### Canonicalise only as required

The purpose of canonicalisation is to let the two parties obtain the same
signature base from semantically equivalent HTTP messages. It is not to apply
every possible HTTP normalisation.

For ordinary field values, remove the relevant surrounding whitespace, unfold
obsolete line folding and combine matching field values in their received
order. Reject disallowed control characters. For binary-wrapped fields, encode
the individual values before joining them. For Structured Fields and selected
dictionary members, use the applicable structured serialisation.
Obsolete folds include whitespace on both sides of the CRLF and are replaced
with one space before trimming the field edges. Match at the CRLF to avoid
quadratic work on long whitespace runs. Parse Signature, Signature-Input and
Content-Digest from these same normalised field values, retaining strict
duplicate-key rejection.

Joining ordinary field values can produce the same signature-base value for
one line containing commas and several separate field lines. RFC 9421
requires this combination; the signature base is not a substitute for
application-level field validation. Applications must reject invalid
repetitions of single-value fields and can require binary-wrapped components
when field boundaries matter. Both policies must cover the `bs` identifier,
and the HTTP integration must preserve the original lines.

Use the actual target URI supplied by the caller. It must be an absolute HTTP(S)
URI without user information or a fragment, and invalid URI syntax and ports
are rejected. For the derived URI components:

- `@scheme` and `@authority` use the canonical scheme and authority. Hostname
  casing and default-port spelling should not cause a signature failure when
  the respective derived values are equivalent.
- `@path` and `@query` protect the request path and query representation. An empty
  path is represented as a slash for `@path`; `@query` includes its leading question
  mark even when the query is empty.
- `@query-param` is supported for signing an individual named query parameter.
  Repeated occurrences of the selected name are rejected rather than choosing
  an arbitrary value. Availability and signature-base construction share the
  same UTF-8 form-decoding and re-encoding helper. Invalid UTF-8 is rejected
  rather than replaced, which would otherwise allow distinct encoded inputs
  to produce the same signed value. This restriction applies to the parsed
  query parameters, not to the raw @query component. Component construction
  also rejects non-canonical query parameter names and invalid Structured
  Field dictionary keys. Otherwise a misconfigured conditional or optional
  component could silently be treated as absent and weaken signature coverage.
  Identifiers are validated, not rewritten, because the same component model
  is used to interpret received signatures.

We considered using `@target-uri` as the default way to bind a signature to a
destination. The advantage is that it is a single component; the disadvantage
is that equivalent target URIs can be reconstructed with differing scheme,
host or port spelling. The current default covers the separate `@scheme`,
`@authority`, `@path` and `@query` components instead. A method and these four
components bind the signature to the operation and destination while making
the component-specific normalisation explicit.

Custom policies may still sign `@target-uri`. Its current implementation adds
the missing slash for ordinary origin-form requests with an empty path, but
otherwise preserves the supplied target's spelling. Do not introduce blanket
URI normalisation which could change the meaning of a path, query or signed
value.

The request model does not retain the original HTTP request line. Consequently,
`@request-target` is supported for origin-form requests only. CONNECT and
OPTIONS with an empty URI path are rejected for that component because the
model cannot reliably reconstruct their original request targets. Explicit
origin-form OPTIONS paths are supported. The full range of HTTP request-target
forms should be supported only with sufficient information to reconstruct them
correctly.

The v1 default request policies intentionally use the RFC-defined `@path`
canonicalisation, which maps an empty path to `/`. They therefore do not
distinguish a correctly reconstructed server-wide OPTIONS request from an
otherwise identical resource-specific OPTIONS request to `/`. Do not change
`@path` or alter the versioned defaults to address this integration-specific
coverage limitation. Applications should reject unsupported target forms at
ingress or require `@target-uri` in both policies and preserve the actual
target URI, including an empty path for server-wide OPTIONS.

### Use shared signature-base and parsing logic

Both signing and verification use the same signature-base constructor
([signature_base.py](src/httpsign/signature_base.py)) and component availability
logic ([message_components.py](src/httpsign/message_components.py)). The
constructor receives the ordered components, parameters and a
message context and produces the complete ASCII signature base, including the final
`@signature-params` line.

This eliminates an important class of divergence: a signing implementation
and a verification implementation that interpret the same component
differently.

Shared parsing of signature metadata lives in
[signature_fields.py](src/httpsign/signature_fields.py), rather than in the
unverified public API. Unverified extraction and full verification are two
consumers of the same parsing rules.

### A lazy view of an immutable HTTP message

Repeatedly scanning headers or parsing the same Structured Field dictionary or
query string for each covered component can make verification quadratic in
the size of an incoming request. This work happens before cryptographic
verification, so an unauthenticated request can trigger it.

[HTTPMessageContext](src/httpsign/message_context.py) provides the common
lazy data access for immutable HTTPRequest and HTTPResponse models.
HTTPRequestContext adds the parsed URL and query parameters; HTTPResponseContext
adds the status code and a separate, lazy context for the originating request.
Each context indexes its own headers and caches normalised values, referenced
dictionaries and declared Content-Digest values. Nothing is parsed merely
because a context is constructed.

The context has no knowledge of components, signing or verification policies,
or cryptographic verification. Component availability remains in
`message_components.py` and RFC signature-base serialisation remains in
`signature_base.py`. Both obtain data through the same context. Empty query
values remain distinct from absent parameters; rejecting a repeated selected
query parameter belongs to component resolution, not the view itself.

The context exposes declared Content-Digest values through a cached property
that delegates to the specialised digest parser. This retrieves the declared
digests without calculating or checking the body; those responsibilities
remain with signing and verification. Signing copies the returned dictionary
before adding any calculated digests, leaving the original view unchanged.

Signing may generate or consolidate Content-Digest fields. The signer uses
`dataclasses.replace()` to create a new outgoing message with those headers, and
constructs a new context for it. The original message and its context are not
modified, so no cache invalidation or header overrides are necessary.

Whole-field strict serialisation shares the dictionary parse for recognised
Dictionary fields; other structured interpretations may need a separate
parse. The known field types come from the digest and signature fields
explicitly supported by the library and the types recognised by `http_sf`.
Policy construction, component validation and signature-base generation use
the same lookup. Whole-field `sf` requires a known field type; `key` can
identify an otherwise unknown field as an application-defined Dictionary,
but cannot override a known List or Item type. Unsupported components are
rejected both in policies and in received signatures. Do not infer field
types from their values. Custom type configuration is deferred.
The specialised signature-field and Content-Digest parsers retain their
stricter duplicate checks; digest validation remains
after cryptographic verification. Do not weaken those rules to reuse a
general-purpose parse.

A context is local to a single operation, never a global cache or a cache of
authentication results. The reason for introducing this abstraction is to
avoid repeated work while keeping data access, RFC rules and security
decisions separate and easy to audit.

### Bound component-resolution work

Verification also enforces a configurable positive `max_components` limit
(default 64) on the selected signature immediately after extracting the
coverage list, before component resolution. This bounds the work and the
size of the constructed signature base relative to the message size, even
when components are all distinct. A signing policy already specifies its
complete candidate coverage from trusted configuration, so it has no separate
count limit. Applications should continue to enforce appropriate HTTP
request-size limits; the component-count limit does not replace them.

Share logic where it serves the same purpose in both paths. Conversely, keep
a sequence of steps in its owning function when splitting it out only obscures
the flow. The verification component loop was deliberately
inlined; the component-availability calculation was extracted because both
signing and verification need it. Explicit match branches for known
components and algorithms are preferred to an additional framework of
registrations or callbacks where no such extension mechanism is required.

## 4. Separate signing and verification policies

A signer decides what to put into a message signature. A verifier decides what
evidence it requires before it will accept that message. These are related but
not identical decisions, which is why there are separate SigningPolicy and
VerificationPolicy classes rather than one policy with two interpretations.

The signer has required components and optional components to include when
present. The verifier has required components and components required if
present in the received message. This distinction prevents a party from
removing coverage of a security-relevant field simply because the equivalent
signing policy did not require that field in every request.

Requiring an exact match of the complete signature's covered-component list
would make interoperability unnecessarily brittle: a signer may also protect
components that the verifier does not require. Those additional components
still have to be valid and resolvable, and are included in cryptographic
verification. Conversely, having some valid covered components is not enough
if a required component or its exact parameterised identifier is missing.

A policy must require at least one component. RFC 9421 permits a
metadata-only signature in its proof-of-possession example, but one with no
covered message components can be transplanted to unrelated messages. We chose
not to make this easy to do accidentally in a general HTTP-signing library.

The policies are frozen dataclasses and validate configuration at
construction. Both reject empty required coverage and duplicate components or
digest algorithms, reject Structured Field components that could never be
resolved, require immutable tuples for component and digest
collections, and validate their tags, digest identifiers and boolean flags.
Component parameters must also be immutable tuples of two-element tuples.
Signing validates lifetime; verification additionally checks the
relationships between age, creation time, expiry and replay protection. For example, a maximum age
requires a creation time, and required nonce replay protection needs a bounded
validity window. An inappropriate local policy is a configuration error, not evidence
that a remote signature has failed verification.

### Version the default policies

The default policy is part of the API's security and interoperability
contract. Changing the list of covered components or requiring another
metadata parameter can cause two otherwise compatible applications to stop
interoperating.

The versioned factories `SigningPolicy.default_request_v1()` and
`VerificationPolicy.default_request_v1()` preserve the v1 settings. The
unversioned `default_request()` methods select the current recommended policy
version. As documented by the project, those aliases will move to a new policy
version only in a major library release. Clients which need a stable
agreement independently of the library release can pin the versioned
factories. The response signing and verification policies follow the same
convention with `default_response()` and `default_response_v1()`.

A versioned policy is not a separate wire protocol. The policy controls what
we sign and accept; the wire representation remains RFC 9421. Nor does
versioning mean retaining an implementation vulnerability to reproduce buggy
behaviour: correct the implementation while preserving the documented policy
requirements.

### Why the v1 default has these settings

| Decision | Rationale |
| --- | --- |
| Cover `@method` | Prevent using the signature for a different HTTP operation. |
| Cover `@scheme`, `@authority`, `@path` and `@query` | Bind the request to its effective destination and arguments, using the individual derived-component rules. |
| Cover Content-Digest | Authenticate the digest and subsequently establish that it describes the received content, including empty content. |
| Cover Content-Type, Content-Encoding and Authorization when present | These values can change how the same bytes are interpreted or the security context of the request. Do not leave an existing value unsigned under the default policy. |
| Generate SHA-512; accept SHA-256 or SHA-512 | Generate one strong digest by default while allowing common interoperable digest choices at verification. |
| 20-second signing lifetime and verification maximum age | Limit the useful lifetime of a captured request and the growth of the replay cache, while allowing a normal short request to complete. |
| 4 seconds of clock skew at verification | Accommodate modest clock differences without a large implicit extension to the validity window. |
| Verify at most 64 covered components | Bound pre-cryptographic work on untrusted coverage; permit a deliberate larger limit through the verification policy. |
| Require creation time, expiry, nonce and key ID | Make freshness, replay detection and the association with a trusted signing identity explicit; an identifier enables lookup before verification and consistency checking afterwards. |
| Include alg when signing, but do not require it when verifying | An independently configured algorithm is sufficient to verify a signature. The parameter is useful for interoperability but is not a source of trust. |
| No default tag | The purpose of a signature is application-specific. Allow a configured tag to distinguish signatures intended for different uses and enforce that purpose at verification. |

The 20-second and 4-second values are deliberate defaults for typical
short-lived service-to-service requests, not constants imposed by the RFC or
appropriate for every deployment. Applications with different latency, clock
or workflow requirements can configure a policy. Relaxing a requirement should
be an informed decision, not an automatic fallback after a verification error.

The default does not try to cover every possible header. In particular, we use
`@authority` rather than the literal Host field to describe the effective
destination; the signed created parameter supplies the freshness time rather
than relying on the Date header. A body digest binds the actual content without
requiring Content-Length, which is a transport-framing detail and may be absent
for valid HTTP requests. Correct HTTP framing remains the job of the transport.
A deployment should extend coverage to any other fields which alter the meaning
or security properties of its requests. There is no general-purpose library
which can know every such field or every business action.

### Default response policies (v1)

The default response signing and verification policies require the status
code and Content-Digest, and cover or require Content-Type and Content-Encoding
when present. They use the same metadata, lifetime, freshness, replay
protection and digest algorithm defaults as the corresponding request
policies. A standalone response can be signed and verified without any
request context. The defaults do not claim to bind that response to a
particular request. That requires application-specific `req` coverage,
including a unique request identifier where distinct otherwise identical
requests must be distinguished. The signing and verification policies
remain independent: the receiver requires the coverage it needs rather than
assuming the sender selected appropriate components.

Response verification uses the same key and nonce replay-cache contract as
request verification. An atomic claim establishes that the signature has
not previously been accepted in that replay scope, not that the response
belongs to a particular outstanding request. The application provides the
actual request context and requires the components needed for correlation.

When responding to a signed request, RFC 9421 Section 2.4 recommends covering
the request's signed components, rather than treating its signature fields
as a substitute for the components they protect. Signing or verifying a
response does not independently verify the original request's own signature.

## 5. Content integrity is a separate concern

RFC 9421 signs component values, not a body's raw bytes as a special derived
component. RFC 9530 defines Content-Digest as a way to describe the content.
For a signed digest to provide body integrity, two separate facts must hold:

1. The signature authenticates the relevant digest value.
2. The digest value matches the bytes that the application actually received.

Checking only one is inadequate. A valid signature over a digest does not
prove that the separately transmitted body matches it. Checking an unsigned
digest does not authenticate the body's contents, since an attacker could
change both.

### Digest algorithms and existing digest fields

We calculate SHA-256 and SHA-512. They are the two active algorithms specified
by RFC 9530 which the current implementation supports. We do not calculate
deprecated digests such as MD5, or automatically adopt an unfamiliar digest
identifier supplied by a message. That is a distinct decision from which
algorithms are supported for signatures.

It is reasonable for a caller or an HTTP client to have already supplied a
Content-Digest. Silently replacing a previously supplied supported digest
would mask a mismatch between the claimed contents and the actual message.
Signing therefore validates supported existing values, even when they are not
explicitly configured for generation, and calculates configured values that
are missing. A mismatch is an error rather than a reason to overwrite a
value.

Content-Digest is a dictionary, and may arrive on several header lines. We
parse and merge those fields, retaining dictionary order and member
parameters, and consolidate them into one header for signing. Duplicate
algorithm members and values which are not byte sequences are errors.

Other digest identifiers can be preserved for compatibility without the library
calculating or trusting them. There is an important distinction here: signing
the entire Content-Digest field also authenticates any preserved unknown
members as bytes of that field. It does not establish that the unknown
digests match the body. Signing only specific members requires component
identifiers with the key parameter. Do not describe whole-field signing as
validating every algorithm in the dictionary.

When a response signature covers a related request Content-Digest, the
signer covers the declared digest without revalidating the request body.
The application may already have verified the request and may no longer
have its body available. The signer does not generate missing values, merge
the original request's fields, or authenticate the original request's
signature. The reference must describe the message that actually triggered
the response, not a newly prepared message. Verifying the received request
and its body before responding remains the server application's responsibility.

### Verification must check covered digest values

Verification checks covered content digests after successful cryptographic
verification. The digest fields may need to be parsed earlier to reconstruct
a structured or keyed component, but expensive body hashing should not be
performed just to reject a signature which is already invalid.

If the entire field is covered, all its members are covered. If only keyed
components are signed, only those dictionary members are covered. Verification
computes the intersection of covered algorithms and the algorithms permitted
by the verification policy. At least one permitted and covered algorithm
must be present when Content-Digest is covered, and all such algorithms must
match the received content. A good digest is not a reason to overlook another
covered, permitted digest which is wrong. An unsigned supported digest cannot
satisfy a requirement for an authenticated digest.

A response signature can protect two independent message bodies using
Content-Digest and Content-Digest with the `req` parameter. The verifier
applies the same algorithm intersection and body validation separately to
each covered message context. A valid response digest cannot satisfy a
required request digest, nor vice versa. Only the covered dictionary
members of that message participate in its validation.

We considered authenticating the declared request digest without checking
the request body, mirroring the behaviour of the responder when signing.
We deliberately validate the original request content during response
verification instead. The requester controls the original message and can
retain it; checking only the declared field could let mismatched body bytes
be treated as bound to the response. This is consistent with the guarantee
that verification checks covered, permitted digests. The body may be
retained as bytes or a seekable stream. None represents empty content,
not unknown content, so unavailable non-empty content cannot silently
bypass validation. The asymmetry is intentional: the responder may have
already validated and discarded an incoming body when it signs a response,
while the requester needs the actual sent body to establish content binding.

A custom policy that explicitly requires a keyed digest, including a
required-if-present component, must permit the algorithm of that key. An
impossible combination is rejected at construction, before doing any
cryptographic verification. Unknown or disallowed algorithms are not used
as evidence of content integrity.

For each message without covered Content-Digest, the verification flow
does not validate the digest or read its body simply because an unsigned
digest header happens to exist. That is a deliberate result of the selected
coverage; the default verification policies require digest coverage of the
target message, not automatically of its originating request. A signature
without digest coverage must not be represented as authenticating that body.

### Do not load arbitrary bodies entirely into memory

The shared hashing helper in
[hashing.py](src/httpsign/hashing.py) supports bytes, None for empty content,
and seekable binary streams. Streams are read from their beginning in 64 KiB
chunks, and their original position is restored even if hashing fails. This
keeps memory use independent of the size of the body and avoids consuming a
caller-owned file or changing its cursor as a side effect of signing or
verification.

Non-seekable streams are rejected rather than consumed or incompletely hashed.
Supporting them would require a new buffering or streaming contract. The
correct bytes are the actual HTTP content, including applied content encoding;
verification must not accidentally hash a framework's decoded representation.
The library does not compress, decompress, or manage transmission of the
message.

Digest parsing and digest comparison are shared between signer and verifier
([content_digest.py](src/httpsign/content_digest.py)); the different
decisions about generating digest members versus verifying existing covered
members remain in the respective flows. There is no separate Repr-Digest
validation mechanism at present.

## 6. Keep cryptography behind a small provider interface

HTTP message-signature construction is not fundamentally a cryptographic
algorithm. It is the process of selecting and representing what an algorithm
will sign or verify. A useful boundary therefore sits at the complete,
unmodified signature base.

[Signer](src/httpsign/signer.py) and [Verifier](src/httpsign/verifier.py) are
Python Protocols. Both expose a trusted key ID and the signature algorithm.
The signer receives the signature-base bytes and returns raw signature bytes.
The verifier receives the same base and raw signature and returns a boolean.

The interfaces do not require implementing a framework base class, managing a
network connection in the core library, or exposing the actual key material to
the HTTP code. Providers can implement these operations locally or delegate to
a key-management service or hardware-backed key, without changing how HTTP
components are handled.

Do not hash the signature base universally in the core library. Algorithms and
providers differ in how they accept a message, a digest, or another
algorithm-specific intermediate representation. In particular, signing an
already hashed message with an API that hashes its input again changes what
is being signed. Each provider owns the input preparation, encoding and
cryptographic operations for its configured algorithm.

### The optional local backend

CryptoSigner and CryptoVerifier in
[backends/crypto.py](src/httpsign/backends/crypto.py) are concrete
implementations using cryptography. The dependency is optional
(available through `httpsign[crypto]`), so an application which uses an external
provider need not install the local cryptography backend.

The backend uses the private key for asymmetric signing, the public key for
asymmetric verification, or the shared secret for HMAC. It checks that the
key type, RSA size, curve and ML-DSA variant are compatible with the selected
algorithm at construction; empty HMAC secrets are also rejected there.
Applications remain responsible for selecting suitable keys, including their
strength, storage, lifecycle and permitted use.

The canonical algorithm identifier is represented by SignatureAlgorithm. This
keeps protocol identifiers explicit and avoids relying on library-specific
algorithm names. The six original RFC 9421 signature algorithms are
implemented, together with the three ML-DSA parameter sets defined by the
[C2SP HTTP message signature extension](https://c2sp.org/httpsig-pq@v1.0.1).
The latter are extensions, not additional algorithms defined in the original
RFC.

Match the algorithm definitions rather than relying on a cryptographic
provider's defaults. For example:

- RSA-PSS uses SHA-512, MGF1 with SHA-512 and the specified 64-byte salt.
- ECDSA signatures on P-256 and P-384 use fixed-width concatenations of the
  two integers, not the ASN.1 DER encoding returned by cryptography. The
  backend converts between representations and checks received signature
  lengths.
- Ed25519 and pure ML-DSA operate on the message bytes as required by their
  respective algorithms. ML-DSA uses an empty context.
- HMAC uses the library's verification method rather than an ad hoc comparison.

These are provider details and belong in the backend, not the signature-base
constructor. Do not implement cryptographic primitives ourselves.

The backend returns False for an invalid cryptographic signature. An
incompatible key, invalid configuration or cryptographic service failure
raises an exception. It is important not to silently convert an operational
failure into an ordinary mismatch; equally, successful verification is never
inferred from the absence of a provider exception alone.

### The optional AWS KMS backend

`KmsKey` lives in [backends/aws.py](src/httpsign/backends/aws.py),
installed via `httpsign[aws]`. It implements both the Signer and Verifier
protocols. The protocols express the capabilities consumed by the core,
not a requirement to have one concrete class per protocol.

Unlike the local provider, KMS uses the same configured key identifier,
algorithm and client for both operations. Splitting those into two
classes would duplicate configuration, key metadata validation and caches
without enforcing any security boundary. The client's AWS permissions
determine whether it can sign, verify, or both. Applications may still
create distinct instances with different clients for least-privilege
signing and verifying. The local cryptography backend retains separate
classes because its asymmetric signing and verification keys are
different types of key material.

The AWS backend does not require cryptography. It uses boto3 for KMS
operations, the pure-Python `pyasn1` package for ECDSA DER conversion, and
`mldsa-mu` for ML-DSA public-key decoding and external mu generation. These
dependencies are only installed through the AWS extra.

DER decoding uses an explicit sequence of integers and requires exactly two
positive integers within the fixed-width representation, no trailing bytes,
and a canonical DER round trip. The provider does not implement an ASN.1
parser or pull in a compiled cryptographic library just for this conversion.

A configured provider receives the KMS key identifier separately from the
HTTP signature key ID. The latter is an application-level identity, not a
requirement to expose the AWS ARN in protocol metadata. The application can
supply a boto3 KMS client; otherwise the provider uses the normal boto3
client configuration.

A KMS signing-algorithm name is not always sufficient to identify the HTTP
algorithm: ECDSA_SHA_256 also accepts a secp256k1 key, and all three ML-DSA
parameter sets use ML_DSA_SHAKE_256. Each instance therefore checks its
configured key's spec and usage using DescribeKey. It uses the resolved ARN
thereafter, so a later alias retarget cannot silently change the key or
invalidate that check. This requires an additional permission and network
call at construction; reuse the configured backend rather than creating
it for every request.

RSA and ECDSA use the appropriate hash of the signature base and KMS
MessageType DIGEST. This avoids both double-hashing and the raw-message size
limit. ECDSA uses pyasn1 to convert between DER and the RFC wire
encoding. HMAC uses GenerateMac and VerifyMac directly over the signature
base. Ed25519 uses the pure algorithm and RAW; neither HMAC nor pure Ed25519
can hash a large message first and still be the same protocol algorithm,
so KMS's 4,096-byte raw limit is explicit. An empty or oversized signature base
raises SignatureInputError rather than an ordinary signature mismatch.

ML-DSA always uses EXTERNAL_MU, regardless of the length of the signature
base. This keeps the complete message local to the application and sends
only the 64-byte message representative to KMS. The message representative
uses the hash of the raw public key, the pure-mode domain separator and
empty context, and the complete signature base, as specified by FIPS 204.
The public key is retrieved lazily and cached per configured backend as
DER-encoded SubjectPublicKeyInfo, with its raw ML-DSA form decoded and
cached separately. The private key remains in KMS.
The resulting signature is still pure ML-DSA and is interoperable with the
local backend. This is not HashML-DSA.

`KmsKey` exposes `get_public_key()` for applications that wish
to export an asymmetric public key, for example to verify independently
using a CryptoVerifier. The accessor returns bytes in the original KMS
DER format rather than a cryptography-specific object, preserving the
optional-dependency boundary. It uses the same resolved ARN and cached
public key as ML-DSA input preparation. HMAC keys have no public key and
are explicitly rejected by the accessor. Calling it never switches the
KMS verifier to local verification; the choice of provider remains with
the application.

Only a KMS response confirming verification success is accepted. KMS's
specific invalid-signature or invalid-MAC exceptions map to False; unrelated
AWS failures retain their original exceptions. Malformed signature lengths
are rejected before making a cryptographic request to KMS.

## 7. The application owns key resolution

We considered a KeyResolver callback because the key ID is inside
Signature-Input and is not known until the field is parsed. A callback could
make a single call to `verify()` more convenient, but it would put application
trust and retrieval decisions behind an extra layer of indirection.

Instead, the API supports an explicit two-step flow:

1. Use `get_unverified_parameters()` to obtain the received key ID and other
   standard metadata.
2. Resolve that identifier within the application's trusted configuration and
   provide the resulting Verifier to `verify()`.

This is similar in spirit to extracting unverified JOSE headers before
selecting a trusted JWT verification key. The usefulness of the identifier for
lookup does not make it authenticated.

We initially considered narrowly scoped functions for reading the key ID and
algorithm. A single frozen SignatureParameters object proved a cleaner
interface: an application usually only needs .key_id, but can read .tag,
.algorithm, .created, .expires or .nonce when there is a legitimate need. The
object deliberately excludes the covered-component list and cryptographic
signature bytes. Those are parts of the signature input or signature, not
metadata parameters. Absent parameters are represented by None.

This API does not require the Signature field and does not attempt cryptographic
verification. It can extract parameters from either message model.
Its name is deliberately explicit: the values are unverified and
must not be used as authenticated identity, authorisation, freshness or replay
evidence. We do not expose a general-purpose unverified signature object which
invites callers to interpret more of the protocol before verification.

We considered checking the creation and expiration timestamps during unverified
parameter extraction, allowing an application to reject a request before resolving
its verification key. This is safe as an early rejection mechanism: a genuine
out-of-policy timestamp would cause verification to fail, while tampering with
it would invalidate the signature. We chose to keep extraction limited to parsing
and type checking, rather than introduce policy-dependent validation into this
API. Formal timestamp validation remains the responsibility of `verify()`.
Applications that benefit from earlier rejection already have access to .created
and .expires and can evaluate these against their own constraints. Passing such
checks does not establish authenticity or freshness and never replaces full
verification.

The application chooses trusted verification key material and the permitted
algorithm together. A key ID does not have to be a URL, and httpsign does not
fetch a URL or an arbitrary key identified by the remote party. The choice of
lookup, caching, key rotation, tenant boundaries and trust store is the
application's concern.

### Why there is no allowed_algorithms property on VerificationPolicy

A Verifier is already configured for an algorithm. In most cases the
application can determine the valid algorithm from its trusted key
configuration; where the key type is compatible with more than one algorithm
(for example RSA), the configuration must make that selection explicitly.

A separate allow-list on VerificationPolicy would duplicate this decision and
could disagree with it. It was intentionally removed. The unverified alg
parameter is never used to change the chosen algorithm. If the sender includes
alg, its value must agree with the configured verifier. We also compare a
present keyid with the verifier's trusted key ID. Missing parameters are
allowed only to the extent permitted by the verification policy.

An application's decision about which key/algorithm combinations to trust
may be stricter than the set of algorithms the library implements. Whichever
key resolution arrangement is used in future, preserve this boundary. Do not
select or trust an algorithm solely because the incoming signature requests it.

### Make signature selection explicit and consistent

The signature label is the dictionary member name that links Signature-Input
to Signature. It is not the key ID. We use a single shared constant for the
default label, sig1, across signing, unverified extraction and verification,
and the public signing and verification functions validate labels against the
Structured Field dictionary-key syntax.

Extraction and verification can take an explicit label; passing None elects
to use the sole Signature-Input member and fails if the choice would be
ambiguous. The default does not silently fall back to another member.
Verification requires the two signature dictionaries to contain matching label
sets, and checks the selected signature's representation.

Select the same label at extraction and verification. Verifying one selected
signature does not establish the validity of other signatures in the message.
A label is not a trustworthy security identity or a substitute for a nonce.

## 8. Freshness, nonce and replay protection

Freshness and replay detection address related, different problems. An
expiration time limits the interval in which a captured signature might be
useful, but it does not prevent replay within that interval. A nonce enables
detecting reuse, but without a validity bound the receiver might need to
remember it indefinitely.

### The validity window belongs to the verifier

Creation and expiration are UNIX timestamps in seconds. Signing always
includes created, and includes expires when the signing lifetime is configured.
The lifetime is a sender-supplied promise, not the sole basis for how long the
receiver must accept a signature.

Verification validates the types of known metadata parameters even when those
parameters are optional. It checks whether the required parameters exist,
whether the creation time is unreasonably far in the future, whether the
signature exceeds the configured maximum age, whether it has expired, and
whether an explicit expiration is later than creation if both are present.
Optional timestamps are still checked when supplied. A configured tag must
match.

The clock skew parameter is there because systems' clocks are not necessarily
identical. Without some tolerance, a correctly signed request can appear to
originate in the future or to have expired due to a small discrepancy.
Conversely, a generous tolerance increases the interval available for replay.
Four seconds is a deliberately small default, and reliable synchronised clocks
remain an operational requirement. Setting skew to zero is possible where
the application can tolerate that strictness.

For the minimum replay-cache expiry we use the latest second in which the signature could
be accepted under the verifier's local rules:

- If created and max_age apply, the age deadline is created + max_age +
  clock_skew.
- If expires is present, its deadline is expires + clock_skew.
- If both apply, use the earlier of the two deadlines.

This calculation is more useful than simply storing the expiration supplied by
the sender. It handles signatures without expires when the policy permits
them and a maximum age applies, without requesting unnecessary retention
beyond the individual verifier's acceptance window. If neither deadline exists, a nonce cannot
be safely claimed with an unbounded lifetime. The policy prevents that
configuration when nonces are required, and verification rejects a nonce
claim without a finite deadline.

Time is checked again immediately before replay protection, because the
signature may have expired while cryptography or body hashing was in progress.

### Require nonce by default, but permit an intentional exception

The default request and response policies use a nonce. When none is supplied and one is
required by the signing policy, signing generates a URL-safe random token
using `secrets.token_urlsafe(32)`, i.e. 32 bytes of cryptographically secure
randomness before encoding. A caller-provided nonce is included even if
automatic nonce generation is disabled. Both signing and verification reject
an explicitly supplied empty nonce.

There are applications which choose a different replay prevention mechanism
or accept the risk of replay for their particular use case. It is reasonable to
allow an explicit non-nonce policy rather than claim that the RFC universally
requires one. It must not be the default. When nonce is required, a replay
cache must be supplied. When nonce is optional, a supplied nonce is still
claimed if a cache is available. With no nonce, or with an expressly selected
optional-nonce policy and no cache, the message is not protected by nonce
replay detection.

The keyword-only replay_cache argument makes this decision visible in the
verification call. Do not create a hidden cache on each invocation: replay
protection only works if the state is reused across requests.

### The cache operation has to be atomic

[ReplayCache](src/httpsign/replay_cache.py) defines a single claim operation.
It claims the nonce for a key ID and an absolute expiration timestamp, returning
True if it was newly registered and False if it was already claimed. A
read-then-write interface would allow two concurrent requests to see an absent
nonce and both pass verification.

The expiration is inclusive of the last acceptable second. The cache must
retain an entry for that entire second, even if the signature's advertised
expires parameter has already elapsed without the verifier's clock tolerance.
The verification logic determines the minimum required absolute expiry for
the current message. The cache may retain the claim longer according to
trusted deployment configuration, without interpreting verification policy.

An otherwise valid signature can expire between the verifier's final
freshness check and the cache acquiring its lock or attempting a remote
claim. The cache signals this specific condition using
ReplayCacheExpiredError and must not register the nonce. Verification
translates this into PolicyViolationError so an ordinary rejected message
remains within the VerificationError contract. Other backend errors,
including plain ValueError exceptions, propagate unchanged.

Reserve a nonce only after checking the signature, coverage, applicable
policy and content. Claiming a nonce beforehand could allow someone without
the signing key to reserve arbitrary entries, block legitimate requests, or
consume cache capacity. This is an important ordering constraint when changing
the verification flow.

### Scope the nonce to a trusted signing identity

A nonce is meaningful in the context of a signing identity. Using a global
nonce alone would cause two different keys using the same nonce to interfere
with one another. We therefore scope claims to the verifier's trusted key ID,
not the string supplied by the incoming message. This also supports policies
which allow keyid to be absent.

The signature label is deliberately excluded: changing a label is not a new
nonce from a security perspective. The application must ensure that the key ID
used by a shared cache uniquely and consistently identifies the signing
identity within that cache's namespace. This includes thinking about tenant
boundaries and key rotation. Giving the same signing identity several unrelated
cache identities would undermine replay detection; giving different identities
the same key ID can cause unwanted interference.

### Separate signature validity from nonce retention

When verifiers use the same signing identity and replay-cache namespace,
their validity policies may differ, including temporarily during a rolling
deployment. A nonce initially claimed under a shorter policy must remain
reserved for as long as any participating verifier can accept that signature.
Otherwise a replay could succeed under a longer policy after the first
verifier's cache entry expired.

The cache cannot discover the policies of other verifiers. The application
must ensure compatible validity windows or configure minimum retention to
cover the longest possible acceptance window. InMemoryReplayCache provides
`min_retention` (a non-negative integer number of seconds, default 60).
It retains a newly claimed nonce until the later of the requested expiry
and the claim time plus this retention period. An expired request for a
claim is still invalid, and duplicate claims never refresh retention.

The 60-second default provides a defensive margin over the v1 policy's
28-second maximum acceptance window from the earliest possible claim, while
keeping the default cache's retention and capacity practical. A value of zero
explicitly disables this minimum, leaving the requested expiry in effect.

For policies with a common maximum-age bound A and maximum clock skew S,
A + 2S is a conservative minimum retention period when the verifiers and
cache use a consistent clock: a signature can be created S seconds in the
future and accepted for A + S seconds after creation. For example, maximum
age 120 and clock skew 4 give 128 seconds. If policies have no common
finite maximum age, this finite retention formula does not suffice.

We keep retention separate from VerificationPolicy and retain the existing
ReplayCache protocol. A shared cache backend can apply the same minimum
retention concept. Using the signer's advertised expires time alone would
let signers control cache retention, potentially for an unreasonably long
period. A trusted minimum also has a capacity cost, but it neither extends
signature validity nor evicts retained claims.

### Use fixed-size cache identifiers

Key IDs and nonces may vary in length. Storing the original pair would make the
persistent per-entry key storage dependent on the supplied data. We encode the
UTF-8 key ID with an eight-byte big-endian length prefix, concatenate it with
the UTF-8 nonce, and take the binary SHA-256 digest of that input.

The length prefix is necessary because simple concatenation is ambiguous:
("ab", "c") and ("a", "bc") would otherwise produce the same input. This is
not a hash collision; it is a collision in the encoding before hashing.
Unambiguous encoding matters even with a strong hash function.

We chose SHA-256 as a well-understood, commonly accelerated standard-library
hash providing a fixed 32-byte identifier and a negligible collision
probability for the expected cache sizes. The choice does not depend on a
claim that SHA-256 is universally the fastest hash. It avoids another
dependency, keeps the representation compact, and gives us a predictable
identifier size. We use binary bytes rather than a hex string.

This is a bound on the persistent identifier size, not a claim that a cache
entry occupies exactly 32 bytes of memory. Python collection overhead and the
expiry timestamp also contribute. Hashing very long inputs still consumes
temporary memory and CPU, so normal request-size limits remain important.

### A bounded, in-memory reference cache

The concrete InMemoryReplayCache is useful for single-process applications,
tests and simple deployments. It uses a set for membership and a heapq
min-heap of expiration times so that it can efficiently remove the oldest
expired entries without scanning every entry. The check, expiry cleanup and
claim are protected by a lock. Cleanup is lazy, which avoids a background
thread and its lifecycle.

Even an attacker who can produce valid signatures (or a misbehaving
authenticated client) could submit enough distinct requests to consume all
available memory. This is why the cache has a configurable global capacity
limit, defaulting to 100,000 entries. The number is a practical guardrail
rather than a throughput guarantee or a precisely measured process-memory
limit.

When capacity is reached, expired entries may be reclaimed, but unexpired
entries are never evicted to make room. Evicting an active entry to accept a
new request would reopen the replay window for the evicted nonce. If the
cache has no capacity, raise ReplayCacheFullError; fail closed rather than
reporting that the nonce was successfully claimed.

This is a deliberate availability versus security trade-off. Someone able to
send a sufficient rate of otherwise valid signatures can still cause legitimate
requests to be rejected until entries expire. The application needs suitable
rate controls and capacity planning. Short validity windows help limit the
number of simultaneously live entries.

The cache is local to a process and is lost on restart. It does not give
cluster-wide replay protection or protection across restarts. A multi-worker
or multi-instance deployment needs a shared implementation with an atomic
claim and equivalent expiration semantics. The protocol permits such an
implementation (for example over Redis or another atomic store) without
making the core library dependent on it. We do not need to ship a distributed
cache backend before there is a concrete requirement for one.

## 9. The signing and verification process is deliberately staged

The top-level `sign()` and `verify()` functions establish general API constraints.
Signing and verification each select the appropriate message context and
policy, then follow a shared workflow for requests and responses. Component
availability and signature-base construction are shared between operations.

[Signing](src/httpsign/signing.py) follows the following dependency order:

1. Validate the signature label, message type and signer's key ID and
   algorithm, check that the message is not already signed, choose the policy,
   and validate the request target or response status.
2. Validate existing supported digest values and generate missing configured
   values. Prepare the final Content-Digest header fields.
3. Decide which required and optional components are available for signing.
4. Build the signature parameters from the policy, trusted signer, clock and
   optional nonce.
5. Construct the signature base from these final headers and ordered
   components and pass it to the signer.
6. Check that the provider returned non-empty bytes, then serialise
   Signature-Input and Signature and return all headers.

[Verification](src/httpsign/verification.py) has the inverse dependency order, but
there are several additional rejection decisions:

1. Check the caller-supplied parameters, message type, configured policy,
   replay-cache prerequisite and verifier's key ID and algorithm. Check that
   the policy's components apply to the message, including that the originating request is
   supplied if the policy uses `req`.
2. Parse Signature-Input and Signature and obtain the selected signature, its
   covered components and parameters.
3. Validate component identifiers and context, ensure that the policy's
   required coverage is satisfied, and ensure that the covered values can
   actually be obtained from the target message or its originating request.
   Validate the target URI or response status even if it is not covered.
4. Type-check and validate metadata, including the time window and key ID and
   algorithm consistency with the selected verifier.
5. Reconstruct the signature base using the received components and parameters
   in their original order. Preserve extension signature parameters in the
   base even though they are not part of the public metadata object.
6. Invoke the cryptographic verifier on the entire base and signature. Reject
   a negative result; an incorrect provider return type is a contract error.
7. Validate the covered, permitted content digests against each applicable
   message's actual body.
8. Check that the signature is still fresh, then atomically claim the nonce
   where replay protection applies.
9. Only after every applicable check has succeeded, return successfully.

Doing the relatively cheap shape, coverage and metadata checks before
cryptography allows early rejection. These are checks of whether a signature
*could* qualify for acceptance, not proof that the claimed metadata is trusted.
They must not trigger an authentication side effect before the cryptographic
check. Digest syntax may need checking as part of reconstruction, but content
hashing follows cryptographic verification. Replay state is affected last.
This keeps unauthenticated input from unnecessarily consuming expensive
resources or reserving nonces.

When introducing new validation, consider where it belongs in this dependency
order. More validation is not automatically better if it changes which bytes
are signed or introduces an externally visible side effect before
authentication.

## 10. Error handling is part of the security boundary

The high-level `verify()` API returns a VerificationResult on success and raises
an exception on failure. A boolean is useful at the cryptographic provider boundary, where
the question is narrowly whether the signature matches. At the HTTP
verification boundary the outcome also includes coverage, metadata, content and
replay validation. A falsey result would combine very different failure modes
and could more easily be accidentally ignored.

The result contains the selected label, authenticated SignatureParameters and a
mapping of the covered components in signature order. The Mapping interface
expresses read-only access without enforcing it at runtime. Component values
come directly from signature-base construction, avoiding a second interpretation
of the message. This allows applications to distinguish covered components from
uncovered ones without repeating parsing or canonicalisation. An uncovered
component may still be present in the message; policy requirements determine
whether that is acceptable. Sensitive component values are excluded from the
result's representation, but may be exposed by copying or serialisation. The
result is only returned after all verification and replay checks succeed.

There is a single VerificationError base class, itself a ValueError, so
applications can fail a request uniformly. More specific subclasses distinguish
the reason for rejection:

| Exception | Reason |
| --- | --- |
| SignatureFormatError | Missing or malformed signature fields, invalid metadata types, invalid components, or values that cannot be reconstructed. |
| PolicyViolationError | Insufficient coverage, missing required metadata, invalid validity window, or disagreement with trusted configuration. |
| InvalidSignatureError | The cryptographic provider rejected the signature. |
| VerificationInputError | The supplied signature input violates a constraint of the configured verifier. |
| ContentDigestError | A covered digest is malformed, cannot satisfy the digest requirements, or mismatches the body. |
| ReplayDetectedError | The nonce was already claimed. |

All subclasses represent a rejection, not a partial verification result.
Applications can use the distinction for internal diagnosis, metrics and
appropriate handling, but should not unnecessarily disclose detailed
verification failures to untrusted clients.

Invalid caller configuration, programming errors (such as provider contract
violations), cache capacity exhaustion, unavailable key services and other
operational failures sit outside this hierarchy. They should not masquerade
as an ordinary bad signature. A service must fail closed in those cases too,
while being able to distinguish an outage from an unauthenticated request.
Internal shared helpers retain useful underlying errors and the verification
flow translates known message failures at the appropriate boundary; avoid
wrapping every exception indiscriminately.

The public `sign()` and `verify()` functions validate the provider's key ID
and algorithm as Structured Field Strings before processing the message. The
algorithm must be non-empty but need not be a built-in algorithm identifier.
Invalid provider identifiers are configuration errors, not rejected messages.
These checks belong at the protocol boundary rather than depending on each
built-in or custom provider's constructor, including when `alg` is omitted.

Signing and verification backends signal input-dependent constraints
using SignatureInputError, a ValueError subclass. The public sign() API
propagates this unchanged; verify() translates it into VerificationInputError
because a received message that cannot be processed must be rejected through
the common verification error contract. The same distinction applies to any
provider, not just KMS's raw signature-base size limit. Invalid configuration
and operational errors retain their original exception types. Do not return
False for an input constraint or catch arbitrary ValueError exceptions.

Extraction of unverified parameters is a separate operation and can fail
with parsing errors before verification has even begun. It does not produce a
VerificationError simply because an unverified signature was not extracted.

## 11. Engineering decisions and evidence of correctness

### Minimise dependencies and keep boundaries visible

The core runtime dependency is http-sf. The local crypto backend is an optional
extra; provider and cache implementations can supply their own dependencies.
This is a library, not an application that needs to include a complete HTTP,
storage or cryptographic stack in every installation.

The Python floor is 3.13, allowing modern Python type syntax, structural
pattern matching and typed structural interfaces without maintaining several
older-version compatibility paths. Use type annotations to communicate
contracts, but recognise that arbitrary external input still requires runtime
validation. Publicly useful types and extension points should not require
imports from private implementation modules as a matter of normal use.

We use uv for development, building and dependency management. The dev
dependency group contains pytest, Ruff and mypy; they are not transitive runtime requirements
for users of the library. The [OpenCode configuration](opencode.json) pins the
project's general [AI engineering principles](https://github.com/nsmithuk/ai-engineering-principles/blob/v1.0.0/AGENT-PRINCIPLES.md)
to v1.0.0; this document complements that guidance with library-specific
technical decisions.

### Test protocol interoperability, not just our own implementation

Testing round trips is necessary but insufficient: `sign()` and `verify()` could
share the same mistaken canonicalisation and agree with each other while
disagreeing with other implementations.

Tests use the published RFC 9421 Appendix B message examples, keys, signature
parameters, bases and signatures. The signing tests assert the expected
signature bases; the verification tests consume the signatures from the RFC
without generating them using our own signer. This provides an independent
interoperability reference. Non-deterministic algorithms such as RSA-PSS and
ECDSA cannot generally be tested by expecting a newly generated signature to
equal a published signature. Verify the published signature instead.

The metadata-only RSA-PSS example demonstrates a cryptographically valid
signature which our request policy rejects. The response ECDSA example in
Appendix B.2.4 and both related-request examples in Section 2.4 test signing
against the published signature bases and verification against the published
wire signatures. The proxy and HTTP message-transformation
examples demonstrate that allowed transformations can preserve a signature
and that transformations of covered values must invalidate it.

Tests also cover invalid and boundary inputs, body mismatches, ambiguous
fields and parameters, malformed signature lengths, incorrect keys,
verification policy mismatches, time boundaries, replay-cache atomicity,
capacity and failure behaviour, and resource preservation. Clocks are mocked
where necessary to make time-based cases reproducible. Use real cryptography to
test cryptographic behaviour and protocol fixtures; mock external dependencies
or use test providers where the intention is to isolate the HTTP flow.

We initially used unittest to avoid an additional dependency. That was not a
particularly valuable saving for the development environment, and the tests
have since moved to pytest. Parametrisation makes independent combinations of
algorithms, policies and invalid inputs easier to inspect and run individually;
fixtures and subtests serve stateful scenarios. Retain the standard-library
mock facilities when useful. The minimum pytest version is 9.0 to support native
subtests. Tests specific to a backend are skipped when its optional extra is
absent.

When refactoring a shared helper, test both the signing and verification
paths. When changing public verification behaviour, include negative as well as
positive cases. The most important acceptance barrier in this library is that
a message is never accepted without every required check succeeding.

### Test and release the distribution, not just the checkout

The release workflow builds a wheel and source distribution, checks package
metadata, and runs the test suite against the built wheel without optional
extras, with each extra alone and with both, across the configured Python
matrix. Functional tests also run the wheel against Local KMS. This catches
packaging and dependency problems that can be hidden when tests import
directly from the source tree.

Tag-based release requires the tag to agree with the version in the project
metadata; publishing depends on successful lint, build, test and functional
jobs. The PyPI
publishing job targets the configured GitHub environment and is designed for PyPI trusted
publishing using OIDC permissions, rather than embedding a long-lived PyPI
token in the repository or workflow.
This gives us a deliberate release gate rather than publishing every branch
commit automatically.

The initial development release reserved the package identity while the
design was evolving. The beta release invites wider interoperability and API
feedback; it does not imply production readiness. Changes in defaults, wire
behaviour and public API still need to be reviewed for compatibility.

## 12. Guidance for future work

The existing design should make it possible to extend the library where a
concrete requirement warrants it, but it should not be made more complicated
in anticipation of every possible use case.

In particular:

- Add trailer and non-seekable-stream support only with a clear transport
  lifecycle and resource contract. Do not weaken the existing static-message
  guarantees to support it.
- Add further signature and digest algorithms based on defined algorithm
  specifications and trusted configuration. Keep their algorithm-specific
  message preparation in the provider or relevant digest implementation.
- Add shared replay caches through the existing claim protocol, preserving
  atomicity, trusted identity scoping, bounded validity, capacity and failure
  semantics. A storage failure must never result in accepting a replayable
  request.
- Consider multiple-signature signing only with a defined strategy for
  preserving existing signatures and digest coverage. Do not implicitly
  modify existing signatures in the name of convenience.
- Keep framework integrations outside the core message-signature mechanism;
  integrations must supply the actual message representation and choose a
  trusted key and appropriate policy.
- Review resource limits and failure behaviour in real deployment contexts.
  Cache capacity and short freshness windows are not a complete
  denial-of-service defence, and the core library is not responsible for HTTP
  size limits, application rate limits or transport timeouts.
- Revisit a default policy through the explicit policy-versioning mechanism,
  rather than silently changing what an existing policy version requires.

A useful review question is not simply whether a change passes its tests. Ask
what security guarantee it provides, which representation of the message it
uses, what is trusted at the point of the operation, whether it changes the
public contract, and whether it adds complexity to the right part of the
design.

The aim is to avoid accumulating cognitive debt: the delta between how the
library actually works and how well we understand it. This rationale is part
of maintaining that understanding. A future change should leave the
implementation, the tests, and the reasoning in agreement.

## Standards and further reference

- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html):
  component selection and representation, signature metadata, signing and
  verification, security considerations, and Appendix B interoperability
  examples. Sections 2, 3, 4 and 7 are particularly relevant.
- [RFC 9530 — Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html):
  Content-Digest, content representation and digest algorithm identifiers.
- [RFC 9651 — Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc9651.html):
  the modern Structured Fields specification, superseding RFC 8941 referenced
  by RFC 9421.
- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html):
  HTTP message, field and target semantics.
- [C2SP httpsig-pq](https://c2sp.org/httpsig-pq@v1.0.1):
  ML-DSA HTTP signature algorithms and their message processing.
- [IANA HTTP Message Signature registry](https://www.iana.org/assignments/http-message-signature):
  signature algorithms, parameters and derived-component identifiers.
