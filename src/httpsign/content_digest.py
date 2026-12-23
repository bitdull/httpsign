from collections.abc import Sequence
from typing import BinaryIO

from http_sf import parse as http_sf_parse
from http_sf.types import ParamsType as HttpSfParamsType

from .algorithms import DigestAlgorithm
from .hashing import _calculate_digest
from .message import HeaderField


class _ContentDigestFormatError(ValueError):
    """A covered Content-Digest field cannot be parsed or canonicalised."""


class _ContentDigestMismatchError(ValueError):
    """A calculated content digest differs from the supplied digest."""


def _reject_duplicate_key(key: str, context: str) -> None:
    raise ValueError(f"Duplicate structured field key {key!r} in {context}")


def _parse_content_digest(
    headers: Sequence[HeaderField],
) -> dict[str, tuple[bytes, HttpSfParamsType]]:
    """Parse and merge all Content-Digest fields, preserving member order."""
    header_digests: dict[str, tuple[bytes, HttpSfParamsType]] = {}

    # Get any existing Content-Digest headers.
    for header in headers:
        if header.matches("Content-Digest"):
            members = http_sf_parse(
                header.value.encode("ascii"),
                tltype="dictionary",
                on_duplicate_key=_reject_duplicate_key,
            )
            if not isinstance(members, dict):
                raise ValueError("Content-Digest must be a dictionary")

            for algorithm, member in members.items():
                if algorithm in header_digests:
                    raise ValueError(f"Duplicate Content-Digest algorithm: {algorithm}")
                if not isinstance(member, tuple) or not isinstance(member[0], bytes):
                    raise ValueError(f"Content digest for {algorithm} must be a byte sequence")
                header_digests[algorithm] = (member[0], member[1])

    return header_digests


def _validate_content_digest(
    body: bytes | BinaryIO | None,
    algorithm: DigestAlgorithm,
    expected_digest: bytes,
) -> None:
    """Validate an existing digest against the complete message content."""
    digest = _calculate_digest(body, algorithm)
    if expected_digest != digest:
        raise _ContentDigestMismatchError(
            f"Content digest mismatch for algorithm {algorithm}: "
            f"existing digest {expected_digest!r}, "
            f"calculated digest {digest!r}"
        )
