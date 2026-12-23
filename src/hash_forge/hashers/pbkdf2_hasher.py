import binascii
import hashlib
from collections.abc import Callable
from typing import Any, ClassVar

from hash_forge.config.settings import DEFAULT_PBKDF2_ITERATIONS, DEFAULT_PBKDF2_SALT_LENGTH, MIN_PBKDF2_ITERATIONS
from hash_forge.core.base_hasher import BaseHasher
from hash_forge.exceptions import InvalidHasherError
from hash_forge.native import (
    constant_time_eq,
    hash_many_pbkdf2,
    parse_builtin_hash,
    pbkdf2_derive,
    pbkdf2_derive_hashlib,
    random_bytes,
    verify_many_pbkdf2,
)


class PBKDF2Sha256Hasher(BaseHasher):
    algorithm: ClassVar[str] = 'pbkdf2_sha256'
    # Deprecated in v4.1 (will be removed in v5.0): unused since PBKDF2 runs via hash_forge._native / FIPS helper.
    digest: ClassVar[Callable[..., Any]] = hashlib.sha256
    _digest_name: ClassVar[str] = 'sha256'
    _dklen: ClassVar[int] = 32

    def __init__(
        self,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        salt_length: int = DEFAULT_PBKDF2_SALT_LENGTH,
        backend: str = "native"
    ) -> None:
        if iterations < MIN_PBKDF2_ITERATIONS:
            raise InvalidHasherError(f"PBKDF2 iterations must be at least {MIN_PBKDF2_ITERATIONS}")
        if backend not in {"native", "hashlib"}:
            raise InvalidHasherError("PBKDF2 backend must be 'native' or 'hashlib'")
        self.iterations = iterations
        self.salt_length = salt_length
        self.backend = backend

    __slots__ = ('iterations', 'salt_length', 'backend')

    def _derive(self, password: bytes, salt: bytes, iterations: int) -> bytes:
        """Derive a key via the configured backend.

        ``backend='hashlib'`` is the FIPS path: it always uses OS
        OpenSSL through ``hashlib.pbkdf2_hmac`` and never the Rust core.
        """
        if self.backend == "hashlib":
            return pbkdf2_derive_hashlib(password, salt, iterations, self._digest_name, self._dklen)
        return pbkdf2_derive(password, salt, iterations, self._digest_name, self._dklen)

    def _do_hash(self, string: str) -> str:
        """Hash using PBKDF2 algorithm."""
        salt: str = binascii.hexlify(random_bytes(self.salt_length)).decode('ascii')
        dk: bytes = self._derive(string.encode(), salt.encode(), self.iterations)
        hashed: str = binascii.hexlify(dk).decode('ascii')
        return f'{self.algorithm}${self.iterations}${salt}${hashed}'

    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes with PBKDF2 (no text encoding step)."""
        salt: str = binascii.hexlify(random_bytes(self.salt_length)).decode('ascii')
        dk: bytes = self._derive(bytes(data), salt.encode(), self.iterations)
        return f'{self.algorithm}${self.iterations}${salt}${binascii.hexlify(dk).decode("ascii")}'

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a PBKDF2 hash produced by this library."""
        parsed = self._parse_hash(_hashed_string)
        if parsed is None or parsed['algorithm'] != self.algorithm:
            return False
        dk: bytes = self._derive(bytes(data), str(parsed['salt']).encode(), int(parsed['iterations']))
        return constant_time_eq(str(parsed['hash']).encode(), binascii.hexlify(dk))

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings; ``backend='hashlib'`` (FIPS) stays strictly sequential on OpenSSL."""
        if self.backend == "hashlib":
            return [self.hash_bytes(item) for item in items]
        return hash_many_pbkdf2(items, self.iterations, self._digest_name, self._dklen, self.salt_length)

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs; ``backend='hashlib'`` (FIPS) stays strictly sequential on OpenSSL."""
        if self.backend == "hashlib":
            return [self.verify_bytes(data, hashed) for data, hashed in pairs]
        return verify_many_pbkdf2(pairs, self._digest_name, self._dklen)

    def _parse_hash(self, hashed_string: str) -> dict[str, Any] | None:
        """Parse PBKDF2 hash format: algorithm$iterations$salt$hash."""
        parsed = parse_builtin_hash(hashed_string)
        if parsed is None or parsed.get("algorithm") != self.algorithm:
            return None
        return parsed

    def _do_verify(self, string: str, parsed: dict[str, Any]) -> bool:
        """Verify using PBKDF2 algorithm."""
        dk: bytes = self._derive(string.encode(), parsed['salt'].encode(), int(parsed['iterations']))
        hashed_input: str = binascii.hexlify(dk).decode('ascii')
        return constant_time_eq(str(parsed['hash']).encode(), hashed_input.encode())

    def _check_needs_rehash(self, parsed: dict[str, Any]) -> bool:
        """Check if iterations count has changed."""
        return int(parsed['iterations']) != self.iterations


class PBKDF2Sha1Hasher(PBKDF2Sha256Hasher):
    algorithm = "pbkdf2_sha1"
    # Deprecated in v4.1 (will be removed in v5.0): unused since PBKDF2 runs via hash_forge._native / FIPS helper.
    digest = hashlib.sha1
    _digest_name = "sha1"
    _dklen = 20
