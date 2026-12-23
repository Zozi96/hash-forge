"""Argon2id hasher backed by the native Rust core (`argon2` crate).

Wire format is unchanged from v3.x: ``argon2`` followed by the standard
PHC string produced by argon2-cffi, e.g.
``argon2$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>``. Hashes produced
by argon2-cffi verify here and vice versa.
"""

from typing import Any, ClassVar

from hash_forge.config.settings import (
    DEFAULT_ARGON2_HASH_LEN,
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_TIME_COST,
    MIN_ARGON2_MEMORY_COST,
    MIN_ARGON2_TIME_COST,
)
from hash_forge.core.protocols import PHasher
from hash_forge.exceptions import InvalidHasherError
from hash_forge.native import (
    DEFAULT_ARGON2_MAX_MEMORY_COST,
    DEFAULT_ARGON2_MAX_PARALLELISM,
    DEFAULT_ARGON2_MAX_TIME_COST,
    argon2_hash,
    argon2_needs_rehash,
    argon2_verify,
    hash_many_argon2,
    parse_builtin_hash,
    verify_many_argon2,
)

# Historical argon2-cffi PasswordHasher defaults for a bare Argon2Hasher() call,
# kept for v3.x wire compatibility (note: PasswordHashPolicy.recommended() uses
# settings.DEFAULT_ARGON2_PARALLELISM = 1 explicitly).
_DEFAULT_PARALLELISM = 4
_DEFAULT_SALT_LEN = 16


class Argon2Hasher(PHasher):
    algorithm: ClassVar[str] = "argon2"
    library_module: ClassVar[str | None] = None

    def __init__(
        self,
        time_cost: int | None = None,
        salt_len: int | None = None,
        memory_cost: int | None = None,
        parallelism: int | None = None,
        hash_len: int | None = None,
        max_memory_cost: int = DEFAULT_ARGON2_MAX_MEMORY_COST,
        max_time_cost: int = DEFAULT_ARGON2_MAX_TIME_COST,
        max_parallelism: int = DEFAULT_ARGON2_MAX_PARALLELISM,
    ) -> None:
        if time_cost is not None and time_cost < MIN_ARGON2_TIME_COST:
            raise InvalidHasherError(f"Argon2 time_cost must be at least {MIN_ARGON2_TIME_COST}")
        if memory_cost is not None and memory_cost < MIN_ARGON2_MEMORY_COST:
            raise InvalidHasherError(f"Argon2 memory_cost must be at least {MIN_ARGON2_MEMORY_COST}")
        if parallelism is not None and parallelism < 1:
            raise InvalidHasherError("Argon2 parallelism must be positive")
        if hash_len is not None and hash_len < 1:
            raise InvalidHasherError("Argon2 hash_len must be positive")
        if salt_len is not None and salt_len < 1:
            raise InvalidHasherError("Argon2 salt_len must be positive")
        effective_memory = memory_cost if memory_cost is not None else DEFAULT_ARGON2_MEMORY_COST
        effective_time = time_cost if time_cost is not None else DEFAULT_ARGON2_TIME_COST
        effective_parallelism = parallelism if parallelism is not None else _DEFAULT_PARALLELISM
        if (
            max_memory_cost < effective_memory
            or max_time_cost < effective_time
            or max_parallelism < effective_parallelism
        ):
            raise InvalidHasherError("Argon2 verification caps must be at least configured hash parameters")
        self.time_cost = time_cost
        self.memory_cost = memory_cost
        self.parallelism = parallelism
        self.hash_len = hash_len
        self.salt_len = salt_len
        self.max_memory_cost = max_memory_cost
        self.max_time_cost = max_time_cost
        self.max_parallelism = max_parallelism

    __slots__ = (
        "time_cost",
        "memory_cost",
        "parallelism",
        "hash_len",
        "salt_len",
        "max_memory_cost",
        "max_time_cost",
        "max_parallelism",
    )

    @property
    def _time_cost(self) -> int:
        return self.time_cost if self.time_cost is not None else DEFAULT_ARGON2_TIME_COST

    @property
    def _memory_cost(self) -> int:
        return self.memory_cost if self.memory_cost is not None else DEFAULT_ARGON2_MEMORY_COST

    @property
    def _parallelism(self) -> int:
        return self.parallelism if self.parallelism is not None else _DEFAULT_PARALLELISM

    @property
    def _hash_len(self) -> int:
        return self.hash_len if self.hash_len is not None else DEFAULT_ARGON2_HASH_LEN

    @property
    def _salt_len(self) -> int:
        return self.salt_len if self.salt_len is not None else _DEFAULT_SALT_LEN

    @staticmethod
    def _to_phc(hashed_string: str) -> str:
        """Strip the ``argon2`` prefix, returning the bare PHC string."""
        if hashed_string.startswith("argon2$"):
            return hashed_string[len("argon2") :]
        return hashed_string

    def hash(self, _string: str, /) -> str:
        """Hash a string with Argon2id; returns ``argon2<PHC>``."""
        return self.algorithm + argon2_hash(
            _string.encode(),
            self._time_cost,
            self._memory_cost,
            self._parallelism,
            self._hash_len,
            self._salt_len,
        )

    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes with Argon2id (no text encoding step)."""
        return self.algorithm + argon2_hash(
            bytes(data),
            self._time_cost,
            self._memory_cost,
            self._parallelism,
            self._hash_len,
            self._salt_len,
        )

    def verify(self, _string: str, _hashed_string: str, /) -> bool:
        """Verify a string against an ``argon2<PHC>`` (or bare PHC) hash."""
        return argon2_verify(
            _string.encode(),
            self._to_phc(_hashed_string),
            self.max_memory_cost,
            self.max_time_cost,
            self.max_parallelism,
        )

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against an ``argon2<PHC>`` hash."""
        return argon2_verify(
            bytes(data),
            self._to_phc(_hashed_string),
            self.max_memory_cost,
            self.max_time_cost,
            self.max_parallelism,
        )

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in parallel with rayon."""
        return hash_many_argon2(
            items,
            self._time_cost,
            self._memory_cost,
            self._parallelism,
            self._hash_len,
            self._salt_len,
        )

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs in parallel with rayon."""
        return verify_many_argon2(
            pairs,
            self.max_memory_cost,
            self.max_time_cost,
            self.max_parallelism,
        )

    def _parse_hash(self, hashed_string: str) -> dict[str, Any] | None:
        """Parse PHC parameters for HashManager.inspect()."""
        phc = self._to_phc(hashed_string)
        return parse_builtin_hash(self.algorithm + phc)

    def needs_rehash(self, _hashed_string: str, /) -> bool:
        """True when the stored PHC parameters differ from this hasher's."""
        return argon2_needs_rehash(
            self._to_phc(_hashed_string),
            self._time_cost,
            self._memory_cost,
            self._parallelism,
            self._hash_len,
        )
