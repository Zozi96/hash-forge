import binascii
import hashlib
from collections.abc import Callable
from typing import Any, ClassVar, cast

from hash_forge.config.settings import DEFAULT_BCRYPT_ROUNDS, MIN_BCRYPT_ROUNDS
from hash_forge.core.base_hasher import BaseHasher
from hash_forge.exceptions import InvalidHasherError
from hash_forge.native import (
    bcrypt_hash,
    bcrypt_sha256_hash,
    bcrypt_sha256_verify,
    bcrypt_verify,
    hash_many_bcrypt,
    parse_builtin_hash,
    verify_many_bcrypt,
)

_DEFAULT_SHA256_DIGEST: Callable[[bytes], Any] = cast(Callable[[bytes], Any], hashlib.sha256)


class BCryptSha256Hasher(BaseHasher):
    algorithm: ClassVar[str] = 'bcrypt_sha256'
    library_module: ClassVar[str | None] = None
    digest: Callable[[bytes], Any] | None = _DEFAULT_SHA256_DIGEST

    def __init__(self, rounds: int = DEFAULT_BCRYPT_ROUNDS) -> None:
        """Initialize BCrypt hasher with specified rounds."""
        if rounds < MIN_BCRYPT_ROUNDS:
            raise InvalidHasherError(f"BCrypt rounds must be at least {MIN_BCRYPT_ROUNDS}")
        self.rounds = rounds

    __slots__ = ('rounds',)

    def _hash_raw(self, data: bytes) -> str:
        if self.digest is None:
            return self.algorithm + bcrypt_hash(data, self.rounds)
        if self.digest is _DEFAULT_SHA256_DIGEST:
            return self.algorithm + bcrypt_sha256_hash(data, self.rounds)
        return self.algorithm + bcrypt_hash(self._prepare(data), self.rounds)

    def _verify_raw(self, data: bytes, hashed_val: str) -> bool:
        target = '$' + hashed_val
        if self.digest is None:
            return bcrypt_verify(data, target)
        if self.digest is _DEFAULT_SHA256_DIGEST:
            return bcrypt_sha256_verify(data, target)
        return bcrypt_verify(self._prepare(data), target)

    def _do_hash(self, string: str) -> str:
        """Hash using BCrypt algorithm (native Rust core)."""
        return self._hash_raw(string.encode())

    def _prepare(self, data: bytes) -> bytes:
        """Apply the optional SHA-256 ASCII-hex pre-hash for custom subclasses."""
        if self.digest is not None:
            return binascii.hexlify(self.digest(data).digest())
        return data

    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes with bcrypt (no text encoding step)."""
        return self._hash_raw(bytes(data))

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a bcrypt hash produced by this library."""
        parsed = self._parse_hash(_hashed_string)
        if parsed is None:
            return False
        return self._verify_raw(bytes(data), str(parsed['hashed_val']))

    def hash_many_bytes(self, items: list[bytes]) -> list[str]:
        """Hash many byte strings in parallel with rayon (sequential for custom digest subclasses)."""
        if self.digest is None:
            return hash_many_bcrypt(items, self.rounds, sha256_prehash=False)
        if self.digest is _DEFAULT_SHA256_DIGEST:
            return hash_many_bcrypt(items, self.rounds, sha256_prehash=True)
        return [self.hash_bytes(item) for item in items]

    def verify_many_bytes(self, pairs: list[tuple[bytes, str]]) -> list[bool]:
        """Verify many (bytes, hash) pairs in parallel with rayon (sequential for custom digest subclasses)."""
        if self.digest is None:
            return verify_many_bcrypt(pairs, sha256_prehash=False)
        if self.digest is _DEFAULT_SHA256_DIGEST:
            return verify_many_bcrypt(pairs, sha256_prehash=True)
        return [self.verify_bytes(data, hashed) for data, hashed in pairs]

    def _parse_hash(self, hashed_string: str) -> dict[str, Any] | None:
        """Parse BCrypt hash format: algorithm$version$rounds$salt_hash."""
        parsed = parse_builtin_hash(hashed_string)
        if parsed is None or parsed.get("algorithm") != self.algorithm:
            return None
        return parsed

    def _do_verify(self, string: str, parsed: dict[str, Any]) -> bool:
        """Verify using BCrypt algorithm (native Rust core)."""
        return self._verify_raw(string.encode(), str(parsed['hashed_val']))

    def _check_needs_rehash(self, parsed: dict[str, Any]) -> bool:
        """Check if rounds count has changed."""
        return parsed.get('rounds') != self.rounds if parsed.get('rounds') is not None else False

    @staticmethod
    def _get_hexdigest(_string: str, digest: Callable[[bytes], Any]) -> bytes:
        """Generate hexadecimal digest for a string."""
        return binascii.hexlify(digest(_string.encode()).digest())


class BCryptHasher(BCryptSha256Hasher):
    algorithm = 'bcrypt'
    digest = None
