import binascii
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


class Blake3Hasher(PHasher):
    algorithm: ClassVar[str] = "blake3"
    # Deprecated in v4.1 (will be removed in v5.0): backed by hash_forge._native.
    library_module: ClassVar[str] = "blake3"

    def __init__(self) -> None:
        """Initialize the Blake3Hasher (backed by the native Rust core)."""

    def hash(self, _string: str, /) -> str:
        """
        Hashes the given string using the BLAKE3 algorithm and returns the result in a specific format.

        Args:
            _string (str): The input string to be hashed.

        Returns:
            str: The hashed string in the format "algorithm$hashed_hex".
        """
        hashed: bytes = digest_bytes("blake3", _string.encode())
        hashed_hex: str = binascii.hexlify(hashed).decode("ascii")
        return f"{self.algorithm}${hashed_hex}"

    def verify(self, _string: str, _hashed_string: str, /) -> bool:
        """
        Verify if a given string matches a hashed string using the BLAKE3 algorithm.

        Args:
            _string (str): The input string to verify.
            _hashed_string (str): The hashed string to compare against, in the format 'algorithm$hashed_value'.

        Returns:
            bool: True if the input string matches the hashed string, False otherwise.
        """
        try:
            algorithm, hashed_val = _hashed_string.split("$", 2)
            if algorithm != self.algorithm:
                return False
            hashed_input: str = binascii.hexlify(digest_bytes("blake3", _string.encode())).decode("ascii")
            return constant_time_eq(hashed_val.encode(), hashed_input.encode())
        except (ValueError, TypeError, IndexError):
            return False

    def needs_rehash(self, _hashed_string: str, /) -> bool:
        """
        Checks if the hashed string needs to be rehashed based on the digest size.

        Args:
            _hashed_string (str): The hashed string to check.

        Returns:
            bool: True if the hashed string needs to be rehashed, False otherwise.
        """
        try:
            algorithm, _ = _hashed_string.split("$", 2)
            return algorithm != self.algorithm
        except ValueError:
            return False

    # --- Native binary / streaming / batch API (ticket #41) ---
    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes/memoryview without any text encoding step."""
        return f"{self.algorithm}${digest_bytes('blake3', data).hex()}"

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a ``blake3$<hex>`` hash."""
        try:
            algorithm, hashed_val = _hashed_string.split("$", 2)
            if algorithm != self.algorithm:
                return False
            expected = digest_bytes("blake3", data).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError, IndexError):
            return False

    def hash_file(self, path: str | os.PathLike[str]) -> str:
        """Hash a file with bounded memory (mmap + rayon for large files)."""
        return f"{self.algorithm}${hash_file_bytes('blake3', path).hex()}"

    def verify_file(self, path: str | os.PathLike[str], _hashed_string: str, /) -> bool:
        """Verify a file against a ``blake3$<hex>`` hash."""
        try:
            algorithm, hashed_val = _hashed_string.split("$", 2)
            if algorithm != self.algorithm:
                return False
            expected = hash_file_bytes("blake3", path).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError, IndexError, OSError):
            return False

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in one native parallel batch call."""
        return [f"{self.algorithm}${digest.hex()}" for digest in hash_many_digest("blake3", items)]

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs in one native parallel batch call."""
        results = [False] * len(pairs)
        batch_indices: list[int] = []
        batch_pairs: list[tuple[bytes, bytes]] = []
        for idx, (data, hashed_string) in enumerate(pairs):
            try:
                algorithm, hashed_val = hashed_string.split("$", 2)
                if algorithm != self.algorithm or hashed_val != hashed_val.lower():
                    continue
                expected = bytes.fromhex(hashed_val)
            except (ValueError, TypeError, IndexError):
                continue
            batch_indices.append(idx)
            batch_pairs.append((data, expected))
        if batch_pairs:
            for idx, ok in zip(batch_indices, verify_many_digest("blake3", batch_pairs), strict=True):
                results[idx] = ok
        return results
