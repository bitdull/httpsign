import hashlib
from typing import BinaryIO

from .algorithms import DigestAlgorithm

_CHUNK_SIZE = 64 * 1024


def _calculate_digest(body: bytes | BinaryIO | None, algorithm: DigestAlgorithm) -> bytes:
    """Hash complete content, preserving the position of caller-owned streams."""
    digest = hashlib.new(algorithm.hashlib_name)
    if body is None:
        return digest.digest()
    if isinstance(body, bytes):
        digest.update(body)
        return digest.digest()

    if not all(callable(getattr(body, method, None)) for method in ("seekable", "seek", "tell", "read")):
        raise TypeError("Content digest requires bytes or a seekable binary stream")
    if not body.seekable():
        raise ValueError("Content digest requires a seekable binary stream")

    position = body.tell()
    try:
        body.seek(0)
        while True:
            chunk = body.read(_CHUNK_SIZE)
            if not isinstance(chunk, bytes):
                raise TypeError("Content digest requires a binary stream")
            if not chunk:
                break
            digest.update(chunk)
    finally:
        body.seek(position)

    return digest.digest()
