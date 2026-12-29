# Scope and limitations

HTTPSign is an alpha library supporting HTTP request signing and verification
and HTTP response signing. It implements
the corresponding RFC 9421 functionality and selected additional algorithms;
it is not an implementation of every possible HTTP signature use case.

- HTTP response verification is not yet implemented.
- Signing rejects any message already containing Signature or Signature-Input
  fields. Creating additional signatures on the same message is unsupported.
- Components from HTTP trailers are not supported. Signatures are produced
  before the message is transmitted. Related request components in response
  signatures require the original request context.
- Bodies must be bytes, seekable binary streams or None. Non-seekable streams
  and streaming trailers are unsupported.
- Query parameter selection requires valid UTF-8 form encoding and rejects
  repeated selected names.
- The request-target component supports only HTTP/1.1 origin form.
- HTTP client preparation, transport, TLS, trusted URI reconstruction,
  key selection and distribution, authorisation, retry policy and request-size
  limits are external responsibilities.
- In-memory replay protection cannot enforce claims across worker processes,
  hosts or restarts. Use a shared cache when those boundaries matter.
- The optional AWS provider depends on suitable KMS key types, regional
  availability, permissions and service availability. HMAC and Ed25519 impose
  a signature-base size limit in KMS.
- The library recognises ML-DSA identifiers from the C2SP httpsig-pq
  specification, not the original RFC 9421 algorithm set.

See [Standards](standards.md) for the specifications on which the library is based.
