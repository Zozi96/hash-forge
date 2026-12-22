"""Hash Manager - Main orchestrator for hash operations."""

import base64
import os
import threading
from types import TracebackType
from typing import Any

from hash_forge.config.config_loader import HashForgeConfig
from hash_forge.config.logging import get_logger
from hash_forge.core.async_manager import AsyncHashMixin
from hash_forge.core.builder import HashManagerBuilder
from hash_forge.core.factory import HasherFactory
from hash_forge.core.protocols import PHasher, get_algorithm_token
from hash_forge.exceptions import InvalidHasherError
from hash_forge.interop import canonical_interop_algorithm, detect_format, inspect_interop, verify_interop
from hash_forge.native import (
    DEFAULT_ARGON2_MAX_MEMORY_COST,
    DEFAULT_ARGON2_MAX_PARALLELISM,
    DEFAULT_ARGON2_MAX_TIME_COST,
    NativeBudgetPermit,
    NativePepperRing,
    hash_many_argon2,
    hash_many_bcrypt,
    hash_many_pbkdf2,
    hash_many_scrypt,
    verify_many_argon2,
    verify_many_bcrypt,
    verify_many_pbkdf2,
    verify_many_scrypt,
)
from hash_forge.policy import PasswordHashPolicy, canonical_algorithm, classify_algorithm
from hash_forge.types import AlgorithmType

logger = get_logger("manager")

_MANAGER_KWARGS = frozenset(
    {"max_concurrency", "max_memory_mb", "acquire_timeout", "pepper", "pepper_id", "previous_peppers"}
)


def _validate_pepper_id(pepper_id: str) -> None:
    if not pepper_id or "$" in pepper_id or any(ch.isspace() for ch in pepper_id):
        raise InvalidHasherError("pepper_id must be non-empty and contain no '$' or whitespace")


def _encode_pepper(pepper: bytes | str, label: str = "pepper") -> bytes:
    encoded = pepper.encode() if isinstance(pepper, str) else pepper
    if not encoded:
        raise InvalidHasherError(f"{label} must not be empty")
    return encoded


class HashManager(AsyncHashMixin):
    """Main class for managing hash operations with multiple algorithms."""

    def __init__(
        self,
        *hashers: PHasher,
        max_concurrency: int | None = None,
        max_memory_mb: int | None = None,
        acquire_timeout: float | None = None,
        pepper: bytes | str | None = None,
        pepper_id: str = "1",
        previous_peppers: dict[str, bytes | str] | None = None,
    ) -> None:
        """
        Initialize the HashManager instance with one or more hashers.

        Args:
            *hashers (PHasher): One or more hasher instances to be used by the HashManager.

        Raises:
            InvalidHasherError: If no hashers are provided or configuration is invalid.
        """
        if not hashers:
            raise InvalidHasherError("At least one hasher is required.")
        self.hashers: tuple[tuple[str, PHasher], ...] = tuple((hasher.algorithm, hasher) for hasher in hashers)
        # Create a mapping for O(1) hasher lookup
        self.hasher_map: dict[str, PHasher] = {hasher.algorithm: hasher for hasher in hashers}
        self.preferred_hasher: PHasher = hashers[0]
        self.policy: PasswordHashPolicy | None = None
        # Bounded async pool configuration (ticket #43). None = v3.x
        # behaviour (default executor, unbounded).
        if max_concurrency is not None and max_concurrency < 1:
            raise InvalidHasherError("max_concurrency must be positive")
        if max_memory_mb is not None and max_memory_mb < 1:
            raise InvalidHasherError("max_memory_mb must be positive")
        if acquire_timeout is not None and acquire_timeout <= 0:
            raise InvalidHasherError("acquire_timeout must be positive")
        self.max_concurrency = max_concurrency
        self.max_memory_mb = max_memory_mb
        self.acquire_timeout = acquire_timeout
        self._init_pool_state()
        # Rotating pepper stored inside a Rust Zeroizing container (tickets #44, #53).
        _validate_pepper_id(pepper_id)
        current_pepper = _encode_pepper(pepper, "pepper") if pepper is not None else None
        prev_encoded: dict[str, bytes] = {}
        for key, value in (previous_peppers or {}).items():
            _validate_pepper_id(key)
            prev_encoded[key] = _encode_pepper(value, f"previous_peppers[{key!r}]")
        self.pepper_id = pepper_id
        self._pepper_ring: NativePepperRing | None = (
            NativePepperRing(pepper_id, current_pepper, prev_encoded)
            if current_pepper is not None or prev_encoded
            else None
        )
        self._had_active_pepper: bool = current_pepper is not None
        self._dummy_hash: str | None = None
        self._dummy_lock = threading.Lock()
        logger.info(
            "HashManager initialized with %s hasher(s), preferred: %s",
            len(hashers),
            self.preferred_hasher.algorithm,
        )

    @property
    def has_pepper(self) -> bool:
        """Return True when an active, unclosed pepper is configured."""
        return self._pepper_ring is not None and self._pepper_ring.has_pepper

    @property
    def previous_pepper_ids(self) -> frozenset[str]:
        """Return the IDs of retired peppers retained for verification."""
        if self._pepper_ring is None:
            return frozenset()
        return frozenset(self._pepper_ring.previous_pepper_ids)

    @property
    def pepper(self) -> bytes | None:
        """Active pepper bytes (v4.x compatibility copy; prefer ``has_pepper`` / ``close()``)."""
        if self._pepper_ring is None:
            return None
        return self._pepper_ring.pepper_bytes()

    @property
    def previous_peppers(self) -> dict[str, bytes]:
        """Previous pepper bytes (v4.x compatibility copy; prefer ``previous_pepper_ids``)."""
        if self._pepper_ring is None:
            return {}
        return self._pepper_ring.previous_peppers_bytes()

    def close(self) -> None:
        """Shut down the executor pool and deterministically wipe stored peppers."""
        super().close()
        if self._pepper_ring is not None:
            self._pepper_ring.close()

    def __enter__(self) -> "HashManager":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _pepper_hash_builtin(self, password: bytes) -> str | None:
        """Run pepper HMAC + KDF atomically in Rust for un-subclassed built-ins."""
        ring = self._pepper_ring
        if ring is None or not ring.has_pepper:
            return None
        hasher = self.preferred_hasher
        inst_dict = getattr(hasher, "__dict__", None)
        if inst_dict and ({"hash", "_do_hash", "_derive"} & inst_dict.keys()):
            return None

        from hash_forge.hashers.argon2_hasher import Argon2Hasher
        from hash_forge.hashers.bcrypt_hasher import _DEFAULT_SHA256_DIGEST, BCryptHasher, BCryptSha256Hasher
        from hash_forge.hashers.pbkdf2_hasher import PBKDF2Sha1Hasher, PBKDF2Sha256Hasher
        from hash_forge.hashers.scrypt_hasher import ScryptHasher

        if type(hasher) is Argon2Hasher:
            return ring.pepper_and_argon2_hash(
                password,
                hasher._time_cost,
                hasher._memory_cost,
                hasher._parallelism,
                hasher._hash_len,
                hasher._salt_len,
            )
        if type(hasher) is BCryptHasher:
            return ring.pepper_and_bcrypt_hash(password, hasher.rounds, False)
        if type(hasher) is BCryptSha256Hasher and hasher.digest is _DEFAULT_SHA256_DIGEST:
            return ring.pepper_and_bcrypt_hash(password, hasher.rounds, True)
        if type(hasher) is ScryptHasher:
            return ring.pepper_and_scrypt_hash(
                password,
                hasher.work_factor,
                hasher.block_size,
                hasher.parallelism,
                hasher.dklen,
                hasher.salt_length,
            )
        if type(hasher) is PBKDF2Sha256Hasher and hasher.backend == "native":
            return ring.pepper_and_pbkdf2_hash(
                password,
                hasher.iterations,
                "sha256",
                hasher._dklen,
                hasher.salt_length,
            )
        if type(hasher) is PBKDF2Sha1Hasher and hasher.backend == "native":
            return ring.pepper_and_pbkdf2_hash(
                password,
                hasher.iterations,
                "sha1",
                hasher._dklen,
                hasher.salt_length,
            )
        return None

    def _acquire_sync(self, hashed_string: str | None = None) -> NativeBudgetPermit | None:
        """Acquire a blocking permit from the unified Rust limiter when limits are configured."""
        if self._limiter is None:
            return None
        return self._limiter.acquire_blocking(self._estimate_mb(hashed_string), self.acquire_timeout)

    def _validate_hash_allowed(self) -> None:
        if self.policy is not None:
            self.policy.validate_for_hashing(self.preferred_hasher.algorithm)
        if self._had_active_pepper and self._pepper_ring is not None and self._pepper_ring.is_closed:
            raise ValueError("PepperRing is closed")

    def _hash_unlocked(self, string: str) -> str:
        self._validate_hash_allowed()
        if self._pepper_ring is not None and self._pepper_ring.has_pepper:
            atomic = self._pepper_hash_builtin(string.encode())
            if atomic is not None:
                return atomic
            base = self.preferred_hasher.hash(self._pepper_ring.apply_current(string.encode()))
            return f"{base}$pepper:{self.pepper_id}"
        return self.preferred_hasher.hash(string)

    def hash(self, string: str) -> str:
        """
        Hashes the given string using the preferred hasher.

        Args:
            string (str): The string to be hashed.

        Returns:
            str: The hashed string.
        """
        self._validate_hash_allowed()
        permit = self._acquire_sync()
        if permit is None:
            return self._hash_unlocked(string)
        with permit:
            return self._hash_unlocked(string)

    # --- Pepper helpers (ticket #44 / #53) ---
    @staticmethod
    def _apply_pepper(string: str, pepper: bytes) -> str:
        """Key a password with a pepper (HMAC-SHA256, hex encoded)."""
        from hash_forge.native import hmac_sha256_hex

        return hmac_sha256_hex(pepper, string.encode())

    @staticmethod
    def _split_pepper_suffix(hashed_string: str) -> tuple[str, str | None]:
        """Split a trailing ``$pepper:<id>`` suffix from a hash string."""
        base, separator, pepper_id = hashed_string.rpartition("$pepper:")
        if separator and base:
            return base, pepper_id
        return hashed_string, None

    def _pepper_for(self, pepper_id: str | None) -> bytes | None:
        """Return the pepper bytes for a stored pepper id, if known."""
        if pepper_id is None or self._pepper_ring is None:
            return None
        if self._pepper_ring.has_pepper and pepper_id == self.pepper_id:
            return self._pepper_ring.pepper_bytes()
        return self._pepper_ring.previous_peppers_bytes().get(pepper_id)

    def _argon2_verify_caps(self) -> tuple[int, int, int]:
        hasher = self.hasher_map.get("argon2")
        if hasher is not None:
            return (
                int(getattr(hasher, "max_memory_cost", DEFAULT_ARGON2_MAX_MEMORY_COST)),
                int(getattr(hasher, "max_time_cost", DEFAULT_ARGON2_MAX_TIME_COST)),
                int(getattr(hasher, "max_parallelism", DEFAULT_ARGON2_MAX_PARALLELISM)),
            )
        return (
            DEFAULT_ARGON2_MAX_MEMORY_COST,
            DEFAULT_ARGON2_MAX_TIME_COST,
            DEFAULT_ARGON2_MAX_PARALLELISM,
        )

    def _verify_unlocked(self, string: str, hashed_string: str) -> bool:
        base_hash, stored_pepper_id = self._split_pepper_suffix(hashed_string)
        if stored_pepper_id is not None or self.has_pepper:
            if stored_pepper_id is not None:
                if self._pepper_ring is None or self._pepper_ring.is_closed:
                    return False
                peppered = self._pepper_ring.apply_for(stored_pepper_id, string.encode())
                if peppered is None:
                    return False
                return self._verify_inner(peppered, base_hash)
            return self._verify_inner(string, base_hash)
        return self._verify_inner(string, hashed_string)

    def verify(self, string: str, hashed_string: str) -> bool:
        """
        Verifies if a given string matches a hashed string using the appropriate hashing algorithm.

        Args:
            string (str): The plain text string to verify.
            hashed_string (str): The hashed string to compare against.

        Returns:
            bool: True if the string matches the hashed string, False otherwise.
        """
        permit = self._acquire_sync(hashed_string)
        if permit is None:
            return self._verify_unlocked(string, hashed_string)
        with permit:
            return self._verify_unlocked(string, hashed_string)

    def _verify_inner(self, string: str, hashed_string: str) -> bool:
        """Verify without pepper handling (foreign formats first to avoid double KDF work)."""
        foreign_fmt = detect_format(hashed_string)
        if foreign_fmt is not None:
            foreign_alg = canonical_interop_algorithm(foreign_fmt, hashed_string)
            use_hashlib_pbkdf2 = False
            if self.policy is not None:
                try:
                    self.policy.validate_for_verify(foreign_alg)
                except ValueError:
                    logger.debug("Interop verification blocked by policy for %s", foreign_alg)
                    return False
                if self.policy.fips_mode:
                    if foreign_alg not in {"pbkdf2_sha256", "pbkdf2_sha1"} or foreign_alg not in self.policy.algorithms:
                        logger.debug("Interop verification blocked by FIPS mode for %s", foreign_alg)
                        return False
                    use_hashlib_pbkdf2 = True
            max_mem, max_time, max_par = self._argon2_verify_caps()
            return verify_interop(
                string,
                hashed_string,
                use_hashlib_pbkdf2=use_hashlib_pbkdf2,
                max_argon2_memory_cost=max_mem,
                max_argon2_time_cost=max_time,
                max_argon2_parallelism=max_par,
            )

        hasher: PHasher | None = self._get_hasher_by_hash(hashed_string)
        if hasher is None:
            logger.warning("No hasher found for hash string: %s...", hashed_string[:20])
            return False
        if self.policy is not None:
            try:
                self.policy.validate_for_verify(hasher.algorithm)
            except ValueError:
                logger.debug("Verification blocked by policy for %s", hasher.algorithm)
                return False
        logger.debug("Verifying with %s", hasher.algorithm)
        return hasher.verify(string, hashed_string)

    def _build_dummy_hash(self) -> str:
        """Construct a cost-matched synthetic dummy hash without running a KDF."""
        hasher = self.preferred_hasher
        alg = hasher.algorithm
        if alg == "argon2":
            mem = int(getattr(hasher, "_memory_cost", 65536))
            t = int(getattr(hasher, "_time_cost", 3))
            p = int(getattr(hasher, "_parallelism", 4))
            hash_len = int(getattr(hasher, "_hash_len", 32))
            salt_len = int(getattr(hasher, "_salt_len", 16))
            salt_b64 = base64.b64encode(b"\x00" * salt_len).decode("ascii").rstrip("=")
            tag_b64 = base64.b64encode(b"\x00" * hash_len).decode("ascii").rstrip("=")
            base = f"argon2$argon2id$v=19$m={mem},t={t},p={p}${salt_b64}${tag_b64}"
        elif alg in {"bcrypt", "bcrypt_sha256"}:
            rounds = int(getattr(hasher, "rounds", 12))
            base = f"{alg}$2b${rounds:02d}${'.' * 53}"
        elif alg == "scrypt":
            n = int(getattr(hasher, "work_factor", 32768))
            r = int(getattr(hasher, "block_size", 8))
            p = int(getattr(hasher, "parallelism", 1))
            dklen = int(getattr(hasher, "dklen", 64))
            salt_len = int(getattr(hasher, "salt_length", 16))
            salt_b64 = base64.b64encode(b"\x00" * salt_len).decode("ascii")
            tag_b64 = base64.b64encode(b"\x00" * dklen).decode("ascii")
            base = f"scrypt${n}${salt_b64}${r}${p}${tag_b64}"
        elif alg in {"pbkdf2_sha256", "pbkdf2_sha1"}:
            iterations = int(getattr(hasher, "iterations", 150_000))
            salt_len = int(getattr(hasher, "salt_length", 16))
            dklen = int(getattr(hasher, "_dklen", 32 if alg == "pbkdf2_sha256" else 20))
            base = f"{alg}${iterations}${'00' * salt_len}${'00' * dklen}"
        else:
            # Unknown/custom hasher: fall back to hashing a dummy constant once.
            return self._hash_unlocked("hash-forge-dummy-password")
        if self.has_pepper:
            return f"{base}$pepper:{self.pepper_id}"
        return base

    def _verify_or_dummy_unlocked(self, string: str, hashed_string: str | None) -> bool:
        if hashed_string is not None:
            return self._verify_unlocked(string, hashed_string)
        with self._dummy_lock:
            if self._dummy_hash is None:
                self._dummy_hash = self._build_dummy_hash()
            dummy = self._dummy_hash
        self._verify_unlocked(string, dummy)
        return False

    def verify_or_dummy(self, string: str, hashed_string: str | None) -> bool:
        """Verify, or do full dummy work when there is no hash (ticket #44).

        Prevents user-enumeration timing leaks: when ``hashed_string``
        is None (unknown user) a real verification is still executed
        against a synthetic cost-matched dummy hash (avoiding double KDF
        work on the first call), and False is returned.
        """
        permit = self._acquire_sync(hashed_string)
        if permit is None:
            return self._verify_or_dummy_unlocked(string, hashed_string)
        with permit:
            return self._verify_or_dummy_unlocked(string, hashed_string)

    def needs_rehash(self, hashed_string: str) -> bool:
        """
        Determines if a given hashed string needs to be rehashed.

        Args:
            hashed_string (str): The hashed string to check.

        Returns:
            bool: True if the hashed string needs to be rehashed, False otherwise.
        """
        base_hash, stored_pepper_id = self._split_pepper_suffix(hashed_string)
        if self.has_pepper and stored_pepper_id != self.pepper_id:
            return True
        if stored_pepper_id is not None and not self.has_pepper:
            return True
        hashed_string = base_hash
        if detect_format(hashed_string) is not None:
            return True
        hasher: PHasher | None = self._get_hasher_by_hash(hashed_string)
        if hasher is None:
            return True
        manager_needs_rehash = hasher.needs_rehash(hashed_string)
        if self.policy is not None:
            return self.policy.needs_update(hasher.algorithm, manager_needs_rehash)
        return manager_needs_rehash

    def _get_hasher_by_hash(self, hashed_string: str) -> PHasher | None:
        """Retrieve the hasher instance that matches the given hashed string."""
        algorithm = get_algorithm_token(hashed_string)
        if algorithm is not None:
            hasher = self.hasher_map.get(algorithm)
            if hasher is not None:
                logger.debug("Hasher %s can handle the hash", hasher.algorithm)
                return hasher

        for _, hasher in self.hashers:
            if hasher.can_handle(hashed_string):
                logger.debug("Hasher %s can handle the hash", hasher.algorithm)
                return hasher

        logger.warning("No hasher found to handle hash starting with: %s...", hashed_string[:20])
        return None

    # --- Native binary / streaming / batch API (ticket #41) ---
    def hash_bytes(self, data: bytes | memoryview) -> str:
        """Hash raw bytes with the preferred hasher (no text encoding)."""
        if self.policy is not None:
            self.policy.validate_for_hashing(self.preferred_hasher.algorithm)
        method = getattr(self.preferred_hasher, "hash_bytes", None)
        if method is None:
            raise TypeError(f"Hasher {self.preferred_hasher.algorithm} does not support hash_bytes")
        permit = self._acquire_sync()
        if permit is None:
            return str(method(data))
        with permit:
            return str(method(data))

    def verify_bytes(self, data: bytes | memoryview, hashed_string: str) -> bool:
        """Verify raw bytes against a hash produced by :meth:`hash_bytes`."""
        hasher = self._get_hasher_by_hash(hashed_string)
        if hasher is None:
            return False
        if self.policy is not None:
            try:
                self.policy.validate_for_verify(hasher.algorithm)
            except ValueError:
                logger.debug("verify_bytes blocked by policy for %s", hasher.algorithm)
                return False
        method = getattr(hasher, "verify_bytes", None)
        if method is None:
            return False
        permit = self._acquire_sync(hashed_string)
        if permit is None:
            return bool(method(data, hashed_string))
        with permit:
            return bool(method(data, hashed_string))

    def hash_file(self, path: str | os.PathLike[str]) -> str:
        """Hash a file with bounded memory using the preferred hasher."""
        if self.policy is not None:
            self.policy.validate_for_hashing(self.preferred_hasher.algorithm)
        method = getattr(self.preferred_hasher, "hash_file", None)
        if method is None:
            raise TypeError(f"Hasher {self.preferred_hasher.algorithm} does not support hash_file")
        return str(method(os.fspath(path)))

    def verify_file(self, path: str | os.PathLike[str], hashed_string: str) -> bool:
        """Verify a file against a hash produced by :meth:`hash_file`."""
        hasher = self._get_hasher_by_hash(hashed_string)
        if hasher is None:
            return False
        if self.policy is not None:
            try:
                self.policy.validate_for_verify(hasher.algorithm)
            except ValueError:
                logger.debug("verify_file blocked by policy for %s", hasher.algorithm)
                return False
        method = getattr(hasher, "verify_file", None)
        if method is None:
            return False
        return bool(method(os.fspath(path), hashed_string))

    def _hash_many_kdf_builtin(self, raw_items: list[bytes]) -> list[str] | None:
        """Run parallel rayon KDF batch hashing for exact un-subclassed native built-ins."""
        hasher = self.preferred_hasher
        inst_dict = getattr(hasher, "__dict__", None)
        if inst_dict and ({"hash", "_do_hash", "_derive", "hash_bytes", "hash_many_bytes"} & inst_dict.keys()):
            return None

        from hash_forge.hashers.argon2_hasher import Argon2Hasher
        from hash_forge.hashers.bcrypt_hasher import _DEFAULT_SHA256_DIGEST, BCryptHasher, BCryptSha256Hasher
        from hash_forge.hashers.pbkdf2_hasher import PBKDF2Sha1Hasher, PBKDF2Sha256Hasher
        from hash_forge.hashers.scrypt_hasher import ScryptHasher

        ring = self._pepper_ring if self.has_pepper else None
        limiter = self._limiter
        timeout = self.acquire_timeout

        if type(hasher) is Argon2Hasher:
            return hash_many_argon2(
                raw_items,
                hasher._time_cost,
                hasher._memory_cost,
                hasher._parallelism,
                hasher._hash_len,
                hasher._salt_len,
                limiter=limiter,
                timeout=timeout,
                pepper_ring=ring,
            )
        if type(hasher) is BCryptHasher:
            return hash_many_bcrypt(
                raw_items, hasher.rounds, sha256_prehash=False, limiter=limiter, timeout=timeout, pepper_ring=ring
            )
        if type(hasher) is BCryptSha256Hasher and hasher.digest is _DEFAULT_SHA256_DIGEST:
            return hash_many_bcrypt(
                raw_items, hasher.rounds, sha256_prehash=True, limiter=limiter, timeout=timeout, pepper_ring=ring
            )
        if type(hasher) is ScryptHasher:
            return hash_many_scrypt(
                raw_items,
                hasher.work_factor,
                hasher.block_size,
                hasher.parallelism,
                hasher.dklen,
                hasher.salt_length,
                limiter=limiter,
                timeout=timeout,
                pepper_ring=ring,
            )
        if type(hasher) is PBKDF2Sha256Hasher and hasher.backend == "native":
            return hash_many_pbkdf2(
                raw_items,
                hasher.iterations,
                "sha256",
                hasher._dklen,
                hasher.salt_length,
                limiter=limiter,
                timeout=timeout,
                pepper_ring=ring,
            )
        if type(hasher) is PBKDF2Sha1Hasher and hasher.backend == "native":
            return hash_many_pbkdf2(
                raw_items,
                hasher.iterations,
                "sha1",
                hasher._dklen,
                hasher.salt_length,
                limiter=limiter,
                timeout=timeout,
                pepper_ring=ring,
            )
        return None

    def _verify_many_kdf_builtin(self, target_hasher: PHasher, pairs: list[tuple[bytes, str]]) -> list[bool] | None:
        """Run parallel rayon KDF batch verification for exact un-subclassed native built-ins."""
        inst_dict = getattr(target_hasher, "__dict__", None)
        if inst_dict and ({"verify", "_do_verify", "_derive", "verify_bytes", "verify_many_bytes"} & inst_dict.keys()):
            return None

        from hash_forge.config.settings import MIN_SCRYPT_N, MIN_SCRYPT_P, MIN_SCRYPT_R
        from hash_forge.hashers.argon2_hasher import Argon2Hasher
        from hash_forge.hashers.bcrypt_hasher import _DEFAULT_SHA256_DIGEST, BCryptHasher, BCryptSha256Hasher
        from hash_forge.hashers.pbkdf2_hasher import PBKDF2Sha1Hasher, PBKDF2Sha256Hasher
        from hash_forge.hashers.scrypt_hasher import ScryptHasher

        ring = self._pepper_ring
        limiter = self._limiter
        timeout = self.acquire_timeout

        if type(target_hasher) is Argon2Hasher:
            return verify_many_argon2(
                pairs,
                target_hasher.max_memory_cost,
                target_hasher.max_time_cost,
                target_hasher.max_parallelism,
                limiter=limiter,
                timeout=timeout,
                pepper_ring=ring,
            )
        if type(target_hasher) is BCryptHasher:
            return verify_many_bcrypt(
                pairs, sha256_prehash=False, limiter=limiter, timeout=timeout, pepper_ring=ring
            )
        if type(target_hasher) is BCryptSha256Hasher and target_hasher.digest is _DEFAULT_SHA256_DIGEST:
            return verify_many_bcrypt(
                pairs, sha256_prehash=True, limiter=limiter, timeout=timeout, pepper_ring=ring
            )
        if type(target_hasher) is ScryptHasher:
            return verify_many_scrypt(
                pairs,
                MIN_SCRYPT_N,
                MIN_SCRYPT_R,
                MIN_SCRYPT_P,
                target_hasher.max_work_factor,
                target_hasher.max_block_size,
                target_hasher.max_parallelism,
                target_hasher.dklen,
                limiter=limiter,
                timeout=timeout,
                pepper_ring=ring,
            )
        if type(target_hasher) is PBKDF2Sha256Hasher and target_hasher.backend == "native":
            return verify_many_pbkdf2(
                pairs, "sha256", target_hasher._dklen, limiter=limiter, timeout=timeout, pepper_ring=ring
            )
        if type(target_hasher) is PBKDF2Sha1Hasher and target_hasher.backend == "native":
            return verify_many_pbkdf2(
                pairs, "sha1", target_hasher._dklen, limiter=limiter, timeout=timeout, pepper_ring=ring
            )
        return None

    @staticmethod
    def _is_kdf_hasher(hasher: PHasher) -> bool:
        from hash_forge.hashers.argon2_hasher import Argon2Hasher
        from hash_forge.hashers.bcrypt_hasher import BCryptSha256Hasher
        from hash_forge.hashers.pbkdf2_hasher import PBKDF2Sha256Hasher
        from hash_forge.hashers.scrypt_hasher import ScryptHasher

        return isinstance(hasher, (Argon2Hasher, BCryptSha256Hasher, ScryptHasher, PBKDF2Sha256Hasher))

    def hash_many(self, items: list[str | bytes]) -> list[str]:
        """Hash many items; built-in KDFs and digests run in parallel with rayon."""
        self._validate_hash_allowed()
        if not items:
            return []
        raw_items = [item if isinstance(item, bytes) else item.encode() for item in items]
        kdf_batch = self._hash_many_kdf_builtin(raw_items)
        if kdf_batch is not None:
            return kdf_batch
        batch = getattr(self.preferred_hasher, "hash_many_bytes", None)
        if batch is not None and not self._is_kdf_hasher(self.preferred_hasher):
            permit = self._acquire_sync()
            if self._pepper_ring is not None and self._pepper_ring.has_pepper:
                peppered = [p.encode("ascii") for p in self._pepper_ring.apply_many_current(raw_items)]
                if permit is None:
                    return [f"{result}$pepper:{self.pepper_id}" for result in batch(peppered)]
                with permit:
                    return [f"{result}$pepper:{self.pepper_id}" for result in batch(peppered)]
            if permit is None:
                return [str(result) for result in batch(raw_items)]
            with permit:
                return [str(result) for result in batch(raw_items)]
        return [self.hash(item.decode() if isinstance(item, bytes) else item) for item in items]

    def verify_many(self, pairs: list[tuple[str | bytes, str]]) -> list[bool]:
        """Verify many (data, hash) pairs in order; homogeneous KDF and digest batches use rayon."""
        if not pairs:
            return []
        target_hasher: PHasher | None = None
        homogeneous = True
        for _, hashed in pairs:
            base_hash, _ = self._split_pepper_suffix(hashed)
            if detect_format(base_hash) is not None:
                homogeneous = False
                break
            hasher = self._get_hasher_by_hash(base_hash)
            if hasher is None:
                homogeneous = False
                break
            if target_hasher is None:
                target_hasher = hasher
            elif hasher is not target_hasher:
                homogeneous = False
                break
        if homogeneous and target_hasher is not None:
            if self.policy is not None:
                try:
                    self.policy.validate_for_verify(target_hasher.algorithm)
                except ValueError:
                    return [False] * len(pairs)
            byte_pairs = [
                (data if isinstance(data, bytes) else data.encode(), hashed) for data, hashed in pairs
            ]
            kdf_results = self._verify_many_kdf_builtin(target_hasher, byte_pairs)
            if kdf_results is not None:
                return kdf_results
            if self._pepper_ring is None and not self._is_kdf_hasher(target_hasher):
                batch_verify = getattr(target_hasher, "verify_many_bytes", None)
                if batch_verify is not None:
                    permit = self._acquire_sync()
                    if permit is None:
                        return [bool(ok) for ok in batch_verify(byte_pairs)]
                    with permit:
                        return [bool(ok) for ok in batch_verify(byte_pairs)]

        results: list[bool] = []
        for data, hashed in pairs:
            if isinstance(data, bytes):
                results.append(self.verify_bytes(data, hashed))
            else:
                results.append(self.verify(data, hashed))
        return results

    @staticmethod
    def _extract_manager_kwargs(kwargs: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        manager_kwargs = {k: v for k, v in kwargs.items() if k in _MANAGER_KWARGS}
        hasher_kwargs = {k: v for k, v in kwargs.items() if k not in _MANAGER_KWARGS}
        return manager_kwargs, hasher_kwargs

    @classmethod
    def from_algorithms(cls, *algorithms: AlgorithmType, **kwargs: Any) -> "HashManager":
        """Create a HashManager instance using algorithm names."""
        manager_kwargs, hasher_kwargs = cls._extract_manager_kwargs(kwargs)
        hashers = [HasherFactory.create(algorithm, **hasher_kwargs) for algorithm in algorithms]
        return cls(*hashers, **manager_kwargs)

    @classmethod
    def from_config(
        cls,
        config: "HashForgeConfig",
        *algorithms: AlgorithmType,
        max_concurrency: int | None = None,
        max_memory_mb: int | None = None,
        acquire_timeout: float | None = None,
        pepper: bytes | str | None = None,
        pepper_id: str = "1",
        previous_peppers: dict[str, bytes | str] | None = None,
    ) -> "HashManager":
        """Create a HashManager instance using a configuration object."""
        hashers = []
        for algorithm in algorithms:
            hasher_config = config.get_hasher_config(algorithm)
            hasher = HasherFactory.create(algorithm, **hasher_config)
            hashers.append(hasher)
        return cls(
            *hashers,
            max_concurrency=max_concurrency,
            max_memory_mb=max_memory_mb,
            acquire_timeout=acquire_timeout,
            pepper=pepper,
            pepper_id=pepper_id,
            previous_peppers=previous_peppers,
        )

    @classmethod
    def from_policy(
        cls,
        policy: PasswordHashPolicy,
        *,
        max_concurrency: int | None = None,
        max_memory_mb: int | None = None,
        acquire_timeout: float | None = None,
        pepper: bytes | str | None = None,
        pepper_id: str = "1",
        previous_peppers: dict[str, bytes | str] | None = None,
    ) -> "HashManager":
        """Create a HashManager from a password hashing policy."""
        ordered_algorithms = (
            policy.preferred_algorithm,
            *tuple(a for a in policy.algorithms if a != policy.preferred_algorithm),
        )
        hashers = [HasherFactory.create(algorithm, **policy.options_for(algorithm)) for algorithm in ordered_algorithms]
        manager = cls(
            *hashers,
            max_concurrency=max_concurrency,
            max_memory_mb=max_memory_mb,
            acquire_timeout=acquire_timeout,
            pepper=pepper,
            pepper_id=pepper_id,
            previous_peppers=previous_peppers,
        )
        manager.policy = policy
        return manager

    @staticmethod
    def quick_hash(string: str, algorithm: AlgorithmType = "pbkdf2_sha256", **kwargs: Any) -> str:
        """Quickly hash a string using the specified algorithm."""
        hasher = HasherFactory.create(algorithm, **kwargs)
        return hasher.hash(string)

    @staticmethod
    def builder() -> "HashManagerBuilder":
        """Create a HashManagerBuilder for fluent configuration."""
        from hash_forge.core.builder import HashManagerBuilder

        return HashManagerBuilder()

    def rotate(self, string: str, old_hash: str) -> str | None:
        """Re-hash a string if verification against the old hash succeeds."""
        if not self.verify(string, old_hash):
            return None
        return self.hash(string)

    def verify_and_update(self, string: str, hashed_string: str) -> tuple[bool, str | None]:
        """Verify a string and return a replacement hash when policy or parameters require it."""
        if not self.verify(string, hashed_string):
            return False, None
        if not self.needs_rehash(hashed_string):
            return True, None
        return True, self.hash(string)

    def inspect(self, hashed_string: str) -> dict[str, Any] | None:
        """Return metadata about a hashed string without exposing the raw hash."""
        base_hash, stored_pepper_id = self._split_pepper_suffix(hashed_string)
        hashed_string = base_hash
        interop_info = inspect_interop(hashed_string)
        if interop_info is not None:
            canonical = canonical_algorithm(str(interop_info["algorithm"]))
            category = classify_algorithm(canonical)
            result: dict[str, Any] = {
                **interop_info,
                "algorithm": canonical,
                "category": category,
                "deprecated": category == "deprecated",
            }
            if stored_pepper_id is not None:
                result["pepper_id"] = stored_pepper_id
            return result
        hasher = self._get_hasher_by_hash(hashed_string)
        if hasher is None:
            return None
        canonical = canonical_algorithm(hasher.algorithm)
        category = classify_algorithm(hasher.algorithm)
        info: dict[str, Any] = {
            "algorithm": canonical,
            "category": category,
            "deprecated": category == "deprecated",
        }
        parse_hash = getattr(hasher, "_parse_hash", None)
        if callable(parse_hash):
            parsed = parse_hash(hashed_string)
            if parsed:
                skip = {"algorithm", "hash", "salt", "hashed_val", "parts"}
                info.update({k: v for k, v in parsed.items() if k not in skip})
        if stored_pepper_id is not None:
            info["pepper_id"] = stored_pepper_id
        return info

    def list_algorithms(self) -> list[str]:
        """Return the algorithm names registered in this manager instance."""
        return [name for name, _ in self.hashers]

    def __repr__(self) -> str:
        algorithms = [name for name, _ in self.hashers]
        return f"HashManager(preferred={self.preferred_hasher.algorithm!r}, algorithms={algorithms!r})"
