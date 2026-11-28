# Copyright (C) 2003-2007  Robey Pointer <robeypointer@gmail.com>
#
# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1, or (at your option) any later
# version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.

"""
Digest manifests for integrity-checked SFTP reads and downloads.

A manifest describes a remote file independently of any SFTP session: a total
size, a block size and one SHA-256 digest per block, ordered by the block's
offset from the start of the file.  Callers are expected to obtain the
manifest over a channel they trust (for example, the same signed metadata that
pointed them at the file) and then pass it to `.SFTPClient.open`,
`.SFTPClient.get` or `.SFTPClient.getfo` through their ``manifest`` argument.

Once a manifest is attached to a file handle, no byte is returned to the
caller until the whole block containing it has been downloaded and its digest
verified.  A malformed manifest, an unexpected end of file or a digest
mismatch is always an error, never silently ignored data.

Example::

    from paramiko import SFTPClient
    from paramiko.sftp_manifest import DigestManifest

    # e.g. {"size": 4096, "block_size": 1024, "digests": [...]}
    manifest = DigestManifest.from_object(trusted_metadata)

    with sftp.open("/evidence/disk.img", "rb", manifest=manifest) as f:
        header = f.read(64)  # verifies the whole first block first

    sftp.get("/evidence/disk.img", "/local/disk.img", manifest=manifest)

.. versionadded:: 5.2
"""

import hashlib
from collections.abc import Mapping

from paramiko.sftp import SFTPError

__all__ = [
    "DigestManifest",
    "SHA256Manifest",
    "SFTPManifest",
    "InvalidManifestError",
    "SFTPIntegrityError",
    "manifest_for_data",
    "require_binary_read_only_mode",
]


class InvalidManifestError(ValueError, SFTPError):
    """
    Raised when a digest manifest is malformed.

    This is a `ValueError` (and an `SFTPError`, for symmetry with the rest of
    the SFTP API): the manifest itself is wrong, so no remote operation is
    attempted.

    .. versionadded:: 5.2
    """


class SFTPIntegrityError(SFTPError, IOError):
    """
    Raised when bytes read from the server do not match the manifest.

    Both a digest mismatch and an unexpected end of file (the server returned
    fewer bytes than the manifest says are present) raise this exception.  The
    failure is sticky: the read which hit it, and every later read on the same
    file handle, raises it too.

    .. versionadded:: 5.2
    """


# Friendly aliases: "integrity error" is what most callers want to catch, and
# "manifest error" reads naturally next to InvalidManifestError.
ManifestError = InvalidManifestError
IntegrityError = SFTPIntegrityError
ManifestMismatchError = SFTPIntegrityError


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# Alternate spellings accepted for each field.  The first entry is the
# canonical name; the rest only exist so manifests emitted by other tools can
# be passed through without rewriting them.
_SIZE_KEYS = ("size", "total_size", "total_bytes", "file_size", "length")
_BLOCK_KEYS = ("block_size", "chunksize", "chunk_size", "blocksize")
_DIGEST_KEYS = ("digests", "block_digests", "sha256", "hashes", "blocks")
_KNOWN_KEYS = frozenset(_SIZE_KEYS + _BLOCK_KEYS + _DIGEST_KEYS)


def _is_int(value):
    # bool is an int subclass, but ``True`` is not a byte count.
    return isinstance(value, int) and not isinstance(value, bool)


def _lookup(mapping, names):
    for name in names:
        if name in mapping:
            return mapping[name]
    return None


def require_binary_read_only_mode(mode):
    """
    Validate an ``open()`` mode for use with a manifest.

    Manifest-backed handles only support reading, and only in binary mode
    (SSH is always binary, but the explicit ``'b'`` keeps the resulting
    objects consistent with what callers expect from an integrity check).
    Modes such as ``'r'``, ``'rb+'``, ``'w'`` or ``'a'`` are rejected.

    :raises: `ValueError` if ``mode`` is not binary read-only
    """
    if (
        not isinstance(mode, str)
        or set(mode) - set("rb")
        or "r" not in mode
        or "b" not in mode
    ):
        raise ValueError(
            "manifest-backed files must be opened in binary read-only mode "
            "('rb'), not {!r}".format(mode)
        )


class DigestManifest:
    """
    An immutable description of a remote file's expected contents.

    The file is split into blocks of ``block_size`` bytes starting at offset
    zero; the final block may be shorter.  ``digests`` holds the hexadecimal
    SHA-256 digest of each block, in offset order.  An empty file has no
    blocks and therefore no digests.

    Instances validate their arguments eagerly, raising
    `.InvalidManifestError` instead of producing a half-usable object, and
    copy their inputs, so a manifest captured at the start of an operation
    cannot be changed underneath it.

    :param int size: total number of bytes in the file (must be >= 0)
    :param int block_size: number of bytes per block (must be >= 1)
    :param digests: sequence of SHA-256 hex digests, one per block
    :type digests: sequence of `str`

    .. versionadded:: 5.2
    """

    __slots__ = ("_size", "_block_size", "_digests")

    def __init__(self, size=None, block_size=None, digests=None, **kwargs):
        unknown = set(kwargs) - _KNOWN_KEYS
        if unknown:
            raise InvalidManifestError(
                "unknown manifest field(s): {}".format(
                    ", ".join(sorted(unknown))
                )
            )
        # Explicit keyword arguments win over the alias spellings.
        if size is None:
            size = _lookup(kwargs, _SIZE_KEYS)
        if block_size is None:
            block_size = _lookup(kwargs, _BLOCK_KEYS)
        if digests is None:
            digests = _lookup(kwargs, _DIGEST_KEYS)

        if not _is_int(size) or size < 0:
            raise InvalidManifestError(
                "manifest size must be a non-negative integer, got "
                "{!r}".format(size)
            )
        if not _is_int(block_size) or block_size < 1:
            raise InvalidManifestError(
                "manifest block size must be a positive integer, got "
                "{!r}".format(block_size)
            )
        if isinstance(digests, (str, bytes, bytearray)) or not isinstance(
            digests, (list, tuple)
        ):
            raise InvalidManifestError(
                "manifest digests must be a list or tuple of SHA-256 hex "
                "strings"
            )
        normalized = []
        for index, digest in enumerate(digests):
            if not isinstance(digest, str):
                raise InvalidManifestError(
                    "manifest digest {} is not a string: {!r}".format(
                        index, digest
                    )
                )
            if len(digest) != 64 or not all(
                char in _HEX_DIGITS for char in digest
            ):
                raise InvalidManifestError(
                    "manifest digest {} is not 64 hexadecimal characters: "
                    "{!r}".format(index, digest)
                )
            normalized.append(digest.lower())
        expected = (size + block_size - 1) // block_size
        if len(normalized) != expected:
            raise InvalidManifestError(
                "manifest has {} digest(s) but size {} and block size {} "
                "require {}".format(
                    len(normalized), size, block_size, expected
                )
            )
        self._size = size
        self._block_size = block_size
        self._digests = tuple(normalized)

    # ...construction helpers...

    @classmethod
    def from_object(cls, value):
        """
        Coerce ``value`` into a `.DigestManifest`.

        Accepts an existing `.DigestManifest` (returned as a fresh copy), a
        mapping using any of the supported field spellings, an object with
        same-named attributes, or a ``(size, block_size, digests)`` sequence.

        :raises: `.InvalidManifestError` if ``value`` is not a valid manifest
        """
        if isinstance(value, DigestManifest):
            return value.copy()
        if isinstance(value, Mapping):
            unknown = set(value) - _KNOWN_KEYS
            if unknown:
                raise InvalidManifestError(
                    "unknown manifest field(s): {}".format(
                        ", ".join(sorted(unknown))
                    )
                )
            return cls(
                size=_lookup(value, _SIZE_KEYS),
                block_size=_lookup(value, _BLOCK_KEYS),
                digests=_lookup(value, _DIGEST_KEYS),
            )
        if isinstance(value, (list, tuple)) and len(value) == 3:
            return cls(*value)
        if hasattr(value, "size") or hasattr(value, "block_size"):
            return cls(
                size=getattr(value, "size", None),
                block_size=getattr(value, "block_size", None),
                digests=getattr(value, "digests", None),
            )
        raise InvalidManifestError(
            "cannot build a manifest from {!r}".format(value)
        )

    @classmethod
    def from_bytes(cls, data, block_size):
        """
        Build a manifest describing ``data`` split into ``block_size`` blocks.

        :param bytes data: the complete file contents
        :param int block_size: number of bytes per block
        :return: a `.DigestManifest`
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        data = bytes(data)
        digests = [
            hashlib.sha256(data[offset : offset + block_size]).hexdigest()
            for offset in range(0, len(data), block_size)
        ]
        return cls(size=len(data), block_size=block_size, digests=digests)

    # Alias that reads nicely at call sites: manifest_for_data(...).
    for_data = from_bytes

    def copy(self):
        """Return an independent copy of this manifest."""
        return DigestManifest(
            size=self._size,
            block_size=self._block_size,
            digests=self._digests,
        )

    # ...properties...

    @property
    def size(self):
        """Total size of the described file, in bytes."""
        return self._size

    @property
    def total_size(self):
        """Alias for `.size`."""
        return self._size

    @property
    def block_size(self):
        """Number of bytes per block (the final block may be shorter)."""
        return self._block_size

    @property
    def digests(self):
        """Tuple of hexadecimal SHA-256 digests, indexed by block offset."""
        return self._digests

    @property
    def block_digests(self):
        """Alias for `.digests`."""
        return self._digests

    @property
    def block_count(self):
        """Number of blocks in the file (zero for an empty file)."""
        return len(self._digests)

    def block_offset(self, index):
        """Byte offset of block ``index``."""
        return index * self._block_size

    def block_length(self, index):
        """Length of block ``index``; the final block may be shorter."""
        if index < 0 or index >= self.block_count:
            raise IndexError(index)
        if index == self.block_count - 1:
            return self._size - index * self._block_size
        return self._block_size

    def block_range(self, index):
        """``(offset, length)`` tuple for block ``index``."""
        return self.block_offset(index), self.block_length(index)

    def digest_for(self, index):
        """Expected hexadecimal digest for block ``index``."""
        return self._digests[index]

    def verify_block(self, index, data):
        """
        Return `True` if ``data`` matches block ``index``.

        Checks both the expected length and the SHA-256 digest; out-of-range
        indexes return `False` rather than raising.
        """
        if index < 0 or index >= self.block_count:
            return False
        data = bytes(data)
        if len(data) != self.block_length(index):
            return False
        return hashlib.sha256(data).hexdigest() == self._digests[index]

    def __eq__(self, other):
        if not isinstance(other, DigestManifest):
            return NotImplemented
        return (
            self._size == other._size
            and self._block_size == other._block_size
            and self._digests == other._digests
        )

    def __hash__(self):
        return hash((self._size, self._block_size, self._digests))

    def __repr__(self):
        return (
            "DigestManifest(size={!r}, block_size={!r}, digests=<{}>)".format(
                self._size, self._block_size, len(self._digests)
            )
        )


# Name aliases: ``SHA256Manifest`` names the algorithm explicitly, while the
# generic names are convenient where the algorithm is only an implementation
# detail.
SHA256Manifest = DigestManifest
SFTPManifest = DigestManifest


def manifest_for_data(data, block_size):
    """
    Convenience wrapper around `.DigestManifest.from_bytes`.

    :param bytes data: complete file contents
    :param int block_size: number of bytes per block
    :return: a `.DigestManifest`
    """
    return DigestManifest.from_bytes(data, block_size)
