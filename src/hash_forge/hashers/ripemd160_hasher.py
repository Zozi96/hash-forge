import os
from typing import ClassVar

from hash_forge.core.protocols import PHasher
from hash_forge.native import (
    constant_time_eq,
    digest_bytes,
    hash_file_bytes,
    hash_many_digest,
    verify_many_digest,
)


class Ripemd160Hasher(PHasher):
    algorithm: ClassVar[str] = "ripemd160"
    legacy_algorithm: ClassVar[str] = "RIPEMD-160"
    # Deprecated in v4.1 (will be removed in v5.0): backed by hash_forge._native.
    library_module: ClassVar[str] = "Crypto.Hash.RIPEMD160"

    def __init__(self) -> None:
        """Initialize the RIPEMD-160 hasher (native Rust core)."""

    def hash(self, _string: str, /) -> str:
        """
        Hashes the given string using the RIPEMD-160 algorithm.

        Args:
            _string (str): The input string to be hashed.

        Returns:
            str: The hashed string in the format 'algorithm$hashed_value'.
        """
        return f"{self.algorithm}${digest_bytes('ripemd160', _string.encode()).hex()}"

    def can_handle(self, hashed_string: str) -> bool:
        """Accept canonical and legacy RIPEMD-160 prefixes."""
        return hashed_string.startswith(f"{self.algorithm}$") or hashed_string.startswith(f"{self.legacy_algorithm}$")

    def verify(self, _string: str, _hashed: str, /) -> bool:
        """
        Verify if the provided string matches the given hashed value.

        Args:
            _string (str): The original string to verify.
            _hashed (str): The hashed value to compare against, in the format 'algorithm$hash_value'.

        Returns:
            bool: True if the string matches the hashed value, False otherwise.
        """
        try:
            algorithm, hash_value = _hashed.split("$", 1)
            if algorithm not in {self.algorithm, self.legacy_algorithm}:
                return False
            expected = digest_bytes("ripemd160", _string.encode()).hex()
            return constant_time_eq(hash_value.encode(), expected.encode())
        except (ValueError, TypeError):
            return False

    def needs_rehash(self, _hashed_string: str, /) -> bool:
        """
        Determines if the given hashed string needs to be rehashed.

        Args:
            _hashed_string (str): The hashed string to check.

        Returns:
            bool: True if the algorithm used in the hashed string does not match
                  the current algorithm, indicating that a rehash is needed.
        """
        try:
            algorithm, _ = _hashed_string.split("$", 1)
            return algorithm != self.algorithm
        except (ValueError, TypeError):
            return False

    # --- Native binary / streaming / batch API (ticket #41) ---
    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes/memoryview without any text encoding step."""
        return f"{self.algorithm}${digest_bytes('ripemd160', data).hex()}"

    def verify_bytes(self, data: bytes | memoryview, _hashed: str, /) -> bool:
        """Verify raw bytes against a ``ripemd160$<hex>`` hash."""
        try:
            algorithm, hash_value = _hashed.split("$", 1)
            if algorithm not in {self.algorithm, self.legacy_algorithm}:
                return False
            expected = digest_bytes("ripemd160", data).hex()
            return constant_time_eq(hash_value.encode(), expected.encode())
        except (ValueError, TypeError):
            return False

    def hash_file(self, path: str | os.PathLike[str]) -> str:
        """Hash a file with bounded memory (native chunked streaming)."""
        return f"{self.algorithm}${hash_file_bytes('ripemd160', path).hex()}"

    def verify_file(self, path: str | os.PathLike[str], _hashed: str, /) -> bool:
        """Verify a file against a ``ripemd160$<hex>`` hash."""
        try:
            algorithm, hash_value = _hashed.split("$", 1)
            if algorithm not in {self.algorithm, self.legacy_algorithm}:
                return False
            expected = hash_file_bytes("ripemd160", path).hex()
            return constant_time_eq(hash_value.encode(), expected.encode())
        except (ValueError, TypeError, OSError):
            return False

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in one native parallel batch call."""
        return [f"{self.algorithm}${d.hex()}" for d in hash_many_digest("ripemd160", items)]

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs in one native parallel batch call."""
        results = [False] * len(pairs)
        batch_indices: list[int] = []
        batch_pairs: list[tuple[bytes, bytes]] = []
        for idx, (data, hashed_string) in enumerate(pairs):
            try:
                algorithm, hash_value = hashed_string.split("$", 1)
                if algorithm not in {self.algorithm, self.legacy_algorithm} or hash_value != hash_value.lower():
                    continue
                expected = bytes.fromhex(hash_value)
            except (ValueError, TypeError):
                continue
            batch_indices.append(idx)
            batch_pairs.append((data, expected))
        if batch_pairs:
            for idx, ok in zip(batch_indices, verify_many_digest("ripemd160", batch_pairs), strict=True):
                results[idx] = ok
        return results
