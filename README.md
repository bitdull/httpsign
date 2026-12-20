# httpsign

HTTP Message Signatures (RFC 9421) for Python.

**Development release:** This library is under active development. Its API may change, and it is not yet suitable for production use.

## Current scope and limitations

The library currently supports signing HTTP requests. Response signing and signature verification are not yet implemented.

- **Existing signatures:** requests containing a `Signature` or `Signature-Input` header field are rejected. Adding further signatures to an already signed message is not supported.
- **Trailers:** signing components from HTTP trailer fields is not supported. Signatures are generated as header fields before the message is sent.
- **Request bodies:** bodies must be bytes, seekable binary streams or `None` for empty content. A stream is hashed from its beginning and its original position is restored. The caller must ensure that the complete hashed content is what is subsequently sent. Non-seekable streams are not supported.
- **Request targets:** the `@request-target` component supports only the HTTP/1.1 origin form (path and query). Absolute-form proxy requests, CONNECT authority-form targets and asterisk-form targets are not supported by this component.
- **Actual outgoing request:** the supplied URI must be the absolute HTTP(S) target URI without a fragment or user credentials. The caller must supply the actual method, URI, header fields and body that will be sent, including any content encoding applied to the body. Sign the request after preparation and use the complete set of header fields returned by `sign()`; the original request is not modified. Subsequent changes to covered components or the content may invalidate the signature.

## Default request signing policy

The default policy covers `@method`, `@scheme`, `@authority`, `@path`, `@query` and `content-digest`. The individual URI components use the canonicalisation rules defined in RFC 9421.

A custom policy can still cover `@target-uri`. For ordinary origin-form requests, an empty path is normalised to `/`; the original scheme, authority and query spelling are otherwise preserved. For OPTIONS and CONNECT requests the supplied target URI is preserved because an empty path may be intentional.
