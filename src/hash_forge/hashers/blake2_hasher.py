import binascii
import os
from types import TracebackType
from typing import ClassVar

from hash_forge.core.protocols import PHasher
from hash_forge.native import (
    NativeBlake2Key,
    constant_time_eq,
)


class Blake2Hasher(PHasher):
    algorithm: ClassVar[str] = "blake2"
    legacy_algorithm: ClassVar[str] = "blake2b"

    def __init__(self, key: str | bytes = "", digest_size: int = 64) -> None:
        """
        Initializes the Blake2Hasher with a key and an optional digest size.

        The key is stored exclusively inside a Rust ``Zeroizing<Vec<u8>>``
        container (``NativeBlake2Key``) and is never re-exposed in Python.

        Args:
            key (str | bytes): The key to use for the hash function.
            digest_size (int, optional): The size of the digest in bytes. Defaults to 64.
        """
        self.digest_size = digest_size
        raw_key = key.encode() if isinstance(key, str) else key
        self._native_key = NativeBlake2Key(raw_key)

    __slots__ = ("digest_size", "_native_key")

    @property
    def has_key(self) -> bool:
        """Return True when a non-empty, unclosed BLAKE2b key is configured."""
        return self._native_key.has_key

    @property
    def key_len(self) -> int:
        """Return the configured BLAKE2b key length in bytes (0 once closed)."""
        return self._native_key.key_len

    def rotate_key(self, new_key: str | bytes) -> None:
        """Replace the stored BLAKE2b key in Rust and deterministically wipe the old key."""
        raw_key = new_key.encode() if isinstance(new_key, str) else new_key
        replacement = NativeBlake2Key(raw_key)
        old_key = self._native_key
        self._native_key = replacement
        old_key.close()

    def close(self) -> None:
        """Deterministically wipe the stored BLAKE2b key in Rust."""
        self._native_key.close()

    def __enter__(self) -> "Blake2Hasher":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def hash(self, _string: str, /) -> str:
        """Hashes the given string using the BLAKE2b algorithm."""
        hashed: bytes = self._native_key.digest(_string.encode(), self.digest_size)
        hashed_hex: str = binascii.hexlify(hashed).decode("ascii")
        return f"{self.algorithm}${self.digest_size}${hashed_hex}"

    def can_handle(self, hashed_string: str) -> bool:
        """Accept canonical and legacy BLAKE2b prefixes."""
        return hashed_string.startswith(f"{self.algorithm}$") or hashed_string.startswith(f"{self.legacy_algorithm}$")

    def verify(self, _string: str, _hashed_string: str, /) -> bool:
        """Verifies if a given string matches the hashed string using BLAKE2b."""
        try:
            algorithm, digest_size, hashed_val = _hashed_string.split("$", 2)
            if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                return False
            hashed_input: str = binascii.hexlify(
                self._native_key.digest(_string.encode(), int(digest_size))
            ).decode("ascii")
            return constant_time_eq(hashed_val.encode(), hashed_input.encode())
        except (ValueError, TypeError, IndexError):
            return False

    def needs_rehash(self, _hashed_string: str, /) -> bool:
        """Checks if the hashed string needs to be rehashed based on the digest size."""
        try:
            algorithm, digest_size, _ = _hashed_string.split("$", 2)
            return algorithm != self.algorithm or int(digest_size) != self.digest_size
        except ValueError:
            return False

    # --- Native binary / streaming / batch API (ticket #41 / #53) ---
    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes/memoryview without any text encoding step."""
        payload = bytes(data) if isinstance(data, memoryview) else data
        hashed = self._native_key.digest(payload, self.digest_size)
        return f"{self.algorithm}${self.digest_size}${hashed.hex()}"

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a ``blake2$<size>$<hex>`` hash."""
        try:
            algorithm, digest_size, hashed_val = _hashed_string.split("$", 2)
            if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                return False
            payload = bytes(data) if isinstance(data, memoryview) else data
            expected = self._native_key.digest(payload, int(digest_size)).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError, IndexError):
            return False

    def hash_file(self, path: str | os.PathLike[str]) -> str:
        """Hash a file with bounded memory using native BLAKE2b streaming."""
        hashed = self._native_key.hash_file(os.fspath(path), self.digest_size)
        return f"{self.algorithm}${self.digest_size}${hashed.hex()}"

    def verify_file(self, path: str | os.PathLike[str], _hashed_string: str, /) -> bool:
        """Verify a file against a ``blake2$<size>$<hex>`` hash (bounded memory)."""
        try:
            algorithm, digest_size, hashed_val = _hashed_string.split("$", 2)
            if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                return False
            computed = self._native_key.hash_file(os.fspath(path), int(digest_size)).hex()
            return constant_time_eq(hashed_val.encode(), computed.encode())
        except (ValueError, TypeError, IndexError, OSError):
            return False

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in one native parallel batch call."""
        digests = self._native_key.hash_many(items, self.digest_size)
        return [f"{self.algorithm}${self.digest_size}${digest.hex()}" for digest in digests]

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs in one native parallel batch call."""
        results = [False] * len(pairs)
        batch_indices: list[int] = []
        batch_pairs: list[tuple[bytes, bytes]] = []
        for idx, (data, hashed_string) in enumerate(pairs):
            try:
                algorithm, digest_size, hashed_val = hashed_string.split("$", 2)
                if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                    continue
                if hashed_val != hashed_val.lower():
                    continue
                expected = bytes.fromhex(hashed_val)
            except (ValueError, TypeError, IndexError):
                continue
            batch_indices.append(idx)
            batch_pairs.append((data, expected))
        if batch_pairs:
            for idx, ok in zip(
                batch_indices,
                self._native_key.verify_many(batch_pairs, self.digest_size),
                strict=True,
            ):
                results[idx] = ok
        return results
