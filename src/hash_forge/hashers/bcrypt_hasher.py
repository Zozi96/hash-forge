import binascii
import hashlib
from collections.abc import Callable
from typing import Any, ClassVar, cast

from hash_forge.config.settings import DEFAULT_BCRYPT_ROUNDS, MIN_BCRYPT_ROUNDS
from hash_forge.core.base_hasher import BaseHasher, SimpleHashParser
from hash_forge.exceptions import InvalidHasherError
from hash_forge.native import bcrypt_hash, bcrypt_verify


class BCryptSha256Hasher(BaseHasher):
    algorithm: ClassVar[str] = 'bcrypt_sha256'
    library_module: ClassVar[str | None] = None
    digest: Callable[[bytes], Any] | None = cast(Callable[[bytes], Any], hashlib.sha256)

    def __init__(self, rounds: int = DEFAULT_BCRYPT_ROUNDS) -> None:
        """Initialize BCrypt hasher with specified rounds."""
        if rounds < MIN_BCRYPT_ROUNDS:
            raise InvalidHasherError(f"BCrypt rounds must be at least {MIN_BCRYPT_ROUNDS}")
        self.rounds = rounds

    __slots__ = ('rounds',)

    def _do_hash(self, string: str) -> str:
        """Hash using BCrypt algorithm (native Rust core)."""
        return self.algorithm + bcrypt_hash(self._prepare(string.encode()), self.rounds)

    def _prepare(self, data: bytes) -> bytes:
        """Apply the optional SHA-256 ASCII-hex pre-hash for bcrypt_sha256."""
        if self.digest is not None:
            return binascii.hexlify(self.digest(data).digest())
        return data

    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes with bcrypt (no text encoding step)."""
        return self.algorithm + bcrypt_hash(self._prepare(bytes(data)), self.rounds)

    def verify_bytes(self, data: bytes | memoryview, _hashed_string: str, /) -> bool:
        """Verify raw bytes against a bcrypt hash produced by this library."""
        parsed = self._parse_hash(_hashed_string)
        if parsed is None:
            return False
        return bcrypt_verify(self._prepare(bytes(data)), '$' + str(parsed['hashed_val']))

    def _parse_hash(self, hashed_string: str) -> dict[str, Any] | None:
        """Parse BCrypt hash format: algorithm$version$rounds$salt_hash."""
        parsed = SimpleHashParser.parse_dollar_separated(hashed_string, 4)
        if parsed:
            parts = parsed['parts']
            if len(parts) == 3:
                # BCrypt format: version$rounds$salt_hash
                # parts[0] = version (e.g., '2b')
                # parts[1] = rounds (e.g., '12')
                # parts[2] = salt_hash
                return {
                    'algorithm': parsed['algorithm'],
                    'hashed_val': '$'.join(parts),
                    'rounds': int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
                }
        return None

    def _do_verify(self, string: str, parsed: dict[str, Any]) -> bool:
        """Verify using BCrypt algorithm (native Rust core)."""
        return bcrypt_verify(self._prepare(string.encode()), '$' + str(parsed['hashed_val']))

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
