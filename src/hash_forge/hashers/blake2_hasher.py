import binascii
import os
from typing import ClassVar

from hash_forge.core.protocols import PHasher
from hash_forge.native import (
    blake2b_digest,
    constant_time_eq,
    hash_file_blake2b,
    hash_many_blake2b,
    verify_many_blake2b,
)


class Blake2Hasher(PHasher):
    algorithm: ClassVar[str] = 'blake2'
    legacy_algorithm: ClassVar[str] = 'blake2b'

    def __init__(self, key: str = "", digest_size: int = 64) -> None:
        """
        Initializes the Blake2Hasher with a key and an optional digest size.

        Args:
            key (str): The key to use for the hash function.
            digest_size (int, optional): The size of the digest in bytes. Defaults to 64.
        """
        self.digest_size = digest_size
        self.key = key

    __slots__ = ('digest_size', 'key')

    def hash(self, _string: str, /) -> str:
        """
        Hashes the given string using the BLAKE2b algorithm.

        Args:
            _string (str): The string to be hashed.

        Returns:
            str: The formatted hash string containing the algorithm, digest size, and hashed value.
        """
        hashed: bytes = blake2b_digest(_string.encode(), self.key.encode(), self.digest_size)
        hashed_hex: str = binascii.hexlify(hashed).decode('ascii')
        return f'{self.algorithm}${self.digest_size}${hashed_hex}'

    def can_handle(self, hashed_string: str) -> bool:
        """Accept canonical and legacy BLAKE2b prefixes."""
        return hashed_string.startswith(f"{self.algorithm}$") or hashed_string.startswith(f"{self.legacy_algorithm}$")

    def verify(self, _string: str, _hashed_string: str, /) -> bool:
        """
        Verifies if a given string matches the hashed string using BLAKE2b.

        Args:
            _string (str): The plain text string to verify.
            _hashed_string (str): The hashed string to compare against.

        Returns:
            bool: True if the plain text string matches the hashed string, False otherwise.
        """
        try:
            algorithm, digest_size, hashed_val = _hashed_string.split('$', 2)
            if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                return False
            hashed_input: str = binascii.hexlify(
                blake2b_digest(_string.encode(), self.key.encode(), int(digest_size))
            ).decode('ascii')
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
            algorithm, digest_size, _ = _hashed_string.split('$', 2)
            return algorithm != self.algorithm or int(digest_size) != self.digest_size
        except ValueError:
            return False

    # --- Native binary / streaming / batch API (ticket #41) ---
    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes/memoryview without any text encoding step."""
        hashed = blake2b_digest(data, self.key.encode(), self.digest_size)
        return f"{self.algorithm}${self.digest_size}${hashed.hex()}"

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a ``blake2$<size>$<hex>`` hash."""
        try:
            algorithm, digest_size, hashed_val = _hashed_string.split("$", 2)
            if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                return False
            expected = blake2b_digest(data, self.key.encode(), int(digest_size)).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError, IndexError):
            return False

    def hash_file(self, path: str | os.PathLike[str]) -> str:
        """Hash a file with bounded memory using native BLAKE2b streaming."""
        hashed = hash_file_blake2b(path, self.key.encode(), self.digest_size)
        return f"{self.algorithm}${self.digest_size}${hashed.hex()}"

    def verify_file(self, path: str | os.PathLike[str], _hashed_string: str, /) -> bool:
        """Verify a file against a ``blake2$<size>$<hex>`` hash (bounded memory)."""
        try:
            algorithm, digest_size, hashed_val = _hashed_string.split("$", 2)
            if algorithm not in {self.algorithm, self.legacy_algorithm} or int(digest_size) != self.digest_size:
                return False
            computed = hash_file_blake2b(path, self.key.encode(), int(digest_size)).hex()
            return constant_time_eq(hashed_val.encode(), computed.encode())
        except (ValueError, TypeError, IndexError, OSError):
            return False

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in one native parallel batch call."""
        digests = hash_many_blake2b(items, self.key.encode(), self.digest_size)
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
                verify_many_blake2b(batch_pairs, self.key.encode(), self.digest_size),
                strict=True,
            ):
                results[idx] = ok
        return results
