import os
from typing import ClassVar
from warnings import warn

from hash_forge.core.protocols import PHasher
from hash_forge.exceptions import InvalidHasherError
from hash_forge.native import (
    constant_time_eq,
    digest_bytes,
    hash_file_bytes,
    hash_many_digest,
    verify_many_digest,
)


class WhirlpoolHasher(PHasher):
    algorithm: ClassVar[str] = 'whirlpool'
    library_module: ClassVar[str | None] = None

    def __init__(self, allow_legacy_verify: bool = True, allow_legacy_hashing: bool = False) -> None:
        """
        Initializes the WhirlpoolHasher instance.

        This constructor initializes the WhirlpoolHasher by loading the SHA-512
        hashing library module.

        """
        if not allow_legacy_verify and not allow_legacy_hashing:
            raise InvalidHasherError(
                "WhirlpoolHasher is deprecated because this implementation used SHA-512. "
                "Pass allow_legacy_verify=True to verify old hashes."
            )
        self.allow_legacy_verify = allow_legacy_verify
        self.allow_legacy_hashing = allow_legacy_hashing
        warn(
            "WhirlpoolHasher is deprecated; this legacy implementation uses SHA-512.",
            DeprecationWarning,
            stacklevel=2,
        )

    def hash(self, _string: str, /) -> str:
        """
        Computes the hash of the given string using the SHA-512 algorithm.

        Args:
            _string (str): The input string to be hashed.

        Returns:
            str: The resulting hash as a hexadecimal string prefixed with the algorithm name.
        """
        if not self.allow_legacy_hashing:
            raise InvalidHasherError(
                "WhirlpoolHasher cannot create new hashes by default. "
                "Pass allow_legacy_hashing=True only when you explicitly need legacy SHA-512-backed hashes."
            )
        return f'{self.algorithm}${digest_bytes("sha512", _string.encode()).hex()}'

    def verify(self, _string: str, _hashed_string: str, /) -> bool:
        """
        Verifies if the given string matches the given hash.

        Args:
            _string (str): The input string to verify.
            _hashed_string (str): The hash to compare against.

        Returns:
            bool: True if the hash matches the input string, False otherwise.
        """
        if not self.allow_legacy_verify:
            return False
        try:
            algorithm, hashed_val = _hashed_string.split('$', 1)
            if algorithm != self.algorithm:
                return False
            expected = digest_bytes("sha512", _string.encode()).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError):
            return False

    def needs_rehash(self, _hashed_string: str, /) -> bool:
        """
        Determines if the given hash needs to be rehashed.

        Args:
            _hashed_string (str): The hash to check.

        Returns:
            bool: True if the hash needs to be rehashed, False otherwise.
        """
        try:
            algorithm, _ = _hashed_string.split('$', 1)
            return algorithm != self.algorithm
        except (ValueError, TypeError):
            return False

    # --- Native binary / streaming / batch API (ticket #41) ---
    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes (SHA-512-backed legacy format)."""
        if not self.allow_legacy_hashing:
            raise InvalidHasherError(
                "WhirlpoolHasher cannot create new hashes by default. "
                "Pass allow_legacy_hashing=True only when you explicitly need legacy SHA-512-backed hashes."
            )
        return f"{self.algorithm}${digest_bytes('sha512', data).hex()}"

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a ``whirlpool$<hex>`` hash."""
        if not self.allow_legacy_verify:
            return False
        try:
            algorithm, hashed_val = _hashed_string.split("$", 1)
            if algorithm != self.algorithm:
                return False
            expected = digest_bytes("sha512", data).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError):
            return False

    def hash_file(self, path: str | os.PathLike[str]) -> str:
        """Hash a file with bounded memory (native chunked streaming)."""
        if not self.allow_legacy_hashing:
            raise InvalidHasherError(
                "WhirlpoolHasher cannot create new hashes by default. "
                "Pass allow_legacy_hashing=True only when you explicitly need legacy SHA-512-backed hashes."
            )
        return f"{self.algorithm}${hash_file_bytes('sha512', path).hex()}"

    def verify_file(self, path: str | os.PathLike[str], _hashed_string: str, /) -> bool:
        """Verify a file against a ``whirlpool$<hex>`` hash."""
        if not self.allow_legacy_verify:
            return False
        try:
            algorithm, hashed_val = _hashed_string.split("$", 1)
            if algorithm != self.algorithm:
                return False
            expected = hash_file_bytes("sha512", path).hex()
            return constant_time_eq(hashed_val.encode(), expected.encode())
        except (ValueError, TypeError, OSError):
            return False

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in one native parallel batch call."""
        if not self.allow_legacy_hashing:
            raise InvalidHasherError("WhirlpoolHasher cannot create new hashes by default.")
        return [f"{self.algorithm}${d.hex()}" for d in hash_many_digest("sha512", items)]

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs in one native parallel batch call."""
        if not self.allow_legacy_verify:
            return [False] * len(pairs)
        results = [False] * len(pairs)
        batch_indices: list[int] = []
        batch_pairs: list[tuple[bytes, bytes]] = []
        for idx, (data, hashed_string) in enumerate(pairs):
            try:
                algorithm, hashed_val = hashed_string.split("$", 1)
                if algorithm != self.algorithm or hashed_val != hashed_val.lower():
                    continue
                expected = bytes.fromhex(hashed_val)
            except (ValueError, TypeError):
                continue
            batch_indices.append(idx)
            batch_pairs.append((data, expected))
        if batch_pairs:
            for idx, ok in zip(batch_indices, verify_many_digest("sha512", batch_pairs), strict=True):
                results[idx] = ok
        return results
