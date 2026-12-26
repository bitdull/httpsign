# Cryptographic backends

## Local cryptography

Requires the `crypto` extra.

```{eval-rst}
.. autoclass:: httpsign.backends.crypto.CryptoSigner
   :members:
   :undoc-members:
```

```{eval-rst}
.. autoclass:: httpsign.backends.crypto.CryptoVerifier
   :members:
   :undoc-members:
```

```{eval-rst}
.. autodata:: httpsign.backends.crypto.SigningKey
```

```{eval-rst}
.. autodata:: httpsign.backends.crypto.VerificationKey
```

## AWS KMS

Requires the `aws` extra.

```{eval-rst}
.. autoclass:: httpsign.backends.aws.KmsKey
   :members:
   :undoc-members:
```
