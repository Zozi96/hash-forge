"""Password hashing policy profiles and algorithm classification."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal

from hash_forge.config.settings import DEFAULT_PBKDF2_ITERATIONS
from hash_forge.exceptions import UnsupportedAlgorithmError
from hash_forge.types import AlgorithmType

AlgorithmCategory = Literal["password", "legacy", "digest", "deprecated"]

PASSWORD_ALGORITHMS: frozenset[str] = frozenset({"argon2", "bcrypt", "bcrypt_sha256", "pbkdf2_sha256", "scrypt"})
LEGACY_ALGORITHMS: frozenset[str] = frozenset({"pbkdf2_sha1", "ripemd160", "RIPEMD-160"})
DIGEST_ALGORITHMS: frozenset[str] = frozenset({"blake2", "blake2b", "blake3", "sha3_256", "sha3_512"})
DEPRECATED_ALGORITHMS: frozenset[str] = frozenset({"whirlpool"})


def canonical_algorithm(algorithm: str) -> str:
    """Return the canonical public algorithm identifier."""
    aliases = {
        "blake2b": "blake2",
        "RIPEMD-160": "ripemd160",
    }
    return aliases.get(algorithm, algorithm)


def classify_algorithm(algorithm: str) -> AlgorithmCategory:
    """Classify an algorithm by safe use in password hashing flows."""
    canonical = canonical_algorithm(algorithm)
    if canonical in DEPRECATED_ALGORITHMS:
        return "deprecated"
    if canonical in PASSWORD_ALGORITHMS:
        return "password"
    if canonical in LEGACY_ALGORITHMS:
        return "legacy"
    return "digest"


@dataclass(frozen=True)
class PasswordHashPolicy:
    """Versioned password-hashing policy used by HashManager."""

    preferred_algorithm: AlgorithmType
    algorithms: tuple[AlgorithmType, ...]
    algorithm_options: dict[str, dict[str, Any]] = field(default_factory=dict)
    allow_legacy_verify: bool = True
    allow_digest_password_hashing: bool = False
    allow_deprecated_hashing: bool = False
    max_verify_costs: dict[str, dict[str, int]] = field(default_factory=dict)
    fips_mode: bool = False

    @classmethod
    def recommended(cls) -> PasswordHashPolicy:
        """Modern default profile. Argon2 preferred, PBKDF2 retained for migration."""
        return cls(
            preferred_algorithm="argon2",
            algorithms=("argon2", "pbkdf2_sha256", "bcrypt_sha256", "scrypt"),
            algorithm_options={
                "argon2": {"time_cost": 3, "memory_cost": 65536, "parallelism": 1, "hash_len": 32},
                "pbkdf2_sha256": {"iterations": DEFAULT_PBKDF2_ITERATIONS},
            },
        )

    @classmethod
    def fips(cls) -> PasswordHashPolicy:
        """FIPS-friendly profile based on OS OpenSSL PBKDF2-HMAC."""
        return cls(
            preferred_algorithm="pbkdf2_sha256",
            algorithms=("pbkdf2_sha256", "pbkdf2_sha1"),
            algorithm_options={
                "pbkdf2_sha256": {"iterations": 600_000, "backend": "hashlib"},
                "pbkdf2_sha1": {"backend": "hashlib"},
            },
            fips_mode=True,
        )

    @classmethod
    def legacy_compat(cls) -> PasswordHashPolicy:
        """Compatibility profile that verifies legacy hashes but hashes with PBKDF2-SHA256."""
        return cls(
            preferred_algorithm="pbkdf2_sha256",
            algorithms=("pbkdf2_sha256", "pbkdf2_sha1", "bcrypt", "bcrypt_sha256", "scrypt", "ripemd160"),
            algorithm_options={"pbkdf2_sha256": {"iterations": DEFAULT_PBKDF2_ITERATIONS}},
            allow_legacy_verify=True,
        )

    @classmethod
    def calibrate(
        cls, target_ms: int = 250, algorithm: AlgorithmType = "pbkdf2_sha256"
    ) -> PasswordHashPolicy:
        """Calibrate an algorithm's cost to a target runtime on this machine.

        Supports PBKDF2-SHA256 (the historical behaviour: double the
        iteration count until ``target_ms`` is reached), Argon2id
        (raise time_cost, then memory), Scrypt (double N), BCrypt and
        BCrypt-SHA256 (raise rounds).
        """
        sample = "hash-forge-policy-calibration"

        def _measure(hasher: Any) -> float:
            start = time.perf_counter()
            hasher.hash(sample)
            return (time.perf_counter() - start) * 1000

        if algorithm == "argon2":
            from hash_forge.hashers.argon2_hasher import Argon2Hasher

            time_cost, memory_cost = 2, 32768
            while _measure(
                Argon2Hasher(time_cost=time_cost, memory_cost=memory_cost, parallelism=1, hash_len=32)
            ) < target_ms:
                if time_cost < 10:
                    time_cost += 1
                elif memory_cost < 262144:
                    memory_cost *= 2
                else:
                    break
            return cls(
                preferred_algorithm="argon2",
                algorithms=("argon2",),
                algorithm_options={
                    "argon2": {
                        "time_cost": time_cost,
                        "memory_cost": memory_cost,
                        "parallelism": 1,
                        "hash_len": 32,
                    }
                },
            )
        if algorithm == "scrypt":
            from hash_forge.hashers.scrypt_hasher import ScryptHasher

            n = 16384
            while _measure(ScryptHasher(work_factor=n)) < target_ms and n < 2**20:
                n *= 2
            return cls(
                preferred_algorithm="scrypt",
                algorithms=("scrypt",),
                algorithm_options={"scrypt": {"work_factor": n}},
            )
        if algorithm in {"bcrypt", "bcrypt_sha256"}:
            from hash_forge.hashers.bcrypt_hasher import BCryptHasher, BCryptSha256Hasher

            bcrypt_cls = BCryptSha256Hasher if algorithm == "bcrypt_sha256" else BCryptHasher
            rounds = 12
            while _measure(bcrypt_cls(rounds=rounds)) < target_ms and rounds < 20:
                rounds += 1
            return cls(
                preferred_algorithm=algorithm,
                algorithms=(algorithm,),
                algorithm_options={algorithm: {"rounds": rounds}},
            )
        if algorithm == "pbkdf2_sha256":
            from hash_forge.hashers.pbkdf2_hasher import PBKDF2Sha256Hasher

            iterations = DEFAULT_PBKDF2_ITERATIONS
            while iterations < 2_000_000:
                hasher = PBKDF2Sha256Hasher(iterations=iterations)
                if _measure(hasher) >= target_ms:
                    break
                iterations *= 2
            return cls(
                preferred_algorithm="pbkdf2_sha256",
                algorithms=("pbkdf2_sha256", "pbkdf2_sha1"),
                algorithm_options={"pbkdf2_sha256": {"iterations": iterations}},
            )
        raise UnsupportedAlgorithmError(f"Calibration is not supported for algorithm '{algorithm}'")

    def options_for(self, algorithm: str) -> dict[str, Any]:
        """Return constructor options for an algorithm."""
        options = dict(self.algorithm_options.get(algorithm, {}))
        if algorithm == "scrypt":
            options.update(self.max_verify_costs.get("scrypt", {}))
        return options

    def validate_for_hashing(self, algorithm: str) -> None:
        """Reject unsafe algorithms for new password hashes."""
        category = classify_algorithm(algorithm)
        if category == "deprecated" and not self.allow_deprecated_hashing:
            raise ValueError(f"Algorithm '{algorithm}' is deprecated for new password hashes")
        if category == "digest" and not self.allow_digest_password_hashing:
            raise ValueError(f"Algorithm '{algorithm}' is a fast digest, not a password hashing algorithm")
        if category == "legacy" and algorithm != self.preferred_algorithm:
            raise ValueError(f"Algorithm '{algorithm}' is legacy and should only be used for verification")

    def validate_for_verify(self, algorithm: str) -> None:
        """Reject verification categories disallowed by this policy."""
        category = classify_algorithm(algorithm)
        if category == "legacy" and not self.allow_legacy_verify:
            raise ValueError(f"Algorithm '{algorithm}' is not allowed for verification by this policy")

    def needs_update(self, algorithm: str, manager_needs_rehash: bool) -> bool:
        """Return True when a verified hash should be rotated."""
        canonical = canonical_algorithm(algorithm)
        return canonical != canonical_algorithm(self.preferred_algorithm) or manager_needs_rehash
