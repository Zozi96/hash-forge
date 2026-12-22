"""Interoperability with standard / foreign hash formats (ticket #44 / #52).

Detection, parsing, DoS bounds, inspection, and non-FIPS verification all run
inside the pure-Rust domain module (``hash_forge._native``). The FIPS path
(``use_hashlib_pbkdf2=True``) intentionally routes PBKDF2 derivation through
OS OpenSSL (``hashlib.pbkdf2_hmac``).
"""

from __future__ import annotations

from typing import Any

from hash_forge.native import (
    DEFAULT_ARGON2_MAX_MEMORY_COST,
    DEFAULT_ARGON2_MAX_PARALLELISM,
    DEFAULT_ARGON2_MAX_TIME_COST,
    constant_time_eq,
    detect_interop_format,
    parse_interop_pbkdf2,
    pbkdf2_derive_hashlib,
)
from hash_forge.native import (
    canonical_interop_algorithm as _native_canonical_interop_algorithm,
)
from hash_forge.native import (
    inspect_interop as _native_inspect_interop,
)
from hash_forge.native import (
    verify_interop as _native_verify_interop,
)

MAX_INTEROP_PBKDF2_ITERATIONS = 10_000_000
MAX_INTEROP_DKLEN = 1024


def detect_format(hashed_string: str) -> str | None:
    """Return the foreign format name for a hash string, or None."""
    return detect_interop_format(hashed_string)


def canonical_interop_algorithm(fmt: str, hashed_string: str) -> str:
    """Map a detected foreign format to its canonical hash-forge algorithm name."""
    return _native_canonical_interop_algorithm(fmt, hashed_string)


def verify_interop(
    password: str,
    hashed_string: str,
    *,
    use_hashlib_pbkdf2: bool = False,
    max_argon2_memory_cost: int = DEFAULT_ARGON2_MAX_MEMORY_COST,
    max_argon2_time_cost: int = DEFAULT_ARGON2_MAX_TIME_COST,
    max_argon2_parallelism: int = DEFAULT_ARGON2_MAX_PARALLELISM,
) -> bool:
    """Verify a password against a foreign-format hash. False if unknown or out of bounds."""
    data = password.encode()
    if use_hashlib_pbkdf2:
        parsed = parse_interop_pbkdf2(hashed_string)
        if parsed is not None:
            digest_name, iterations, salt, expected = parsed
            derived = pbkdf2_derive_hashlib(data, salt, iterations, digest_name, len(expected))
            return constant_time_eq(derived, expected)
    return _native_verify_interop(
        data,
        hashed_string,
        max_argon2_memory_cost,
        max_argon2_time_cost,
        max_argon2_parallelism,
    )


def inspect_interop(hashed_string: str) -> dict[str, Any] | None:
    """Return inspect() metadata for a foreign-format hash, or None."""
    return _native_inspect_interop(hashed_string)
