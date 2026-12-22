from typing import ClassVar

from hash_forge.core.protocols import PHasher
from hash_forge.native import constant_time_eq, digest_bytes


class Ripemd160Hasher(PHasher):
    algorithm: ClassVar[str] = "ripemd160"
    legacy_algorithm: ClassVar[str] = "RIPEMD-160"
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
