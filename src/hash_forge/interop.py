"""Interoperability with standard / foreign hash formats (ticket #44).

Verifies hashes produced by other libraries so they can be migrated
with ``HashManager.verify_and_update()``:

- PHC strings: ``$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`` and
  ``$scrypt$ln=...,r=...,p=...$<salt>$<hash>``
- Passlib / crypt bcrypt: ``$2a$`` / ``$2b$`` / ``$2y$`` strings
- Passlib PBKDF2: ``$pbkdf2-sha256$<rounds>$<ab64 salt>$<ab64 hash>``
  (and the sha512 / legacy sha1 variants)
- Django: ``pbkdf2_sha256$<iterations>$<salt>$<base64 hash>`` and
  ``pbkdf2_sha1$...`` (same field layout as hash-forge's own format,
  but with a plain salt and a base64 — not hex — hash)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any

from hash_forge.native import (
    DEFAULT_ARGON2_MAX_MEMORY_COST,
    DEFAULT_ARGON2_MAX_PARALLELISM,
    DEFAULT_ARGON2_MAX_TIME_COST,
    argon2_verify,
    bcrypt_verify,
    constant_time_eq,
    pbkdf2_derive,
    pbkdf2_derive_hashlib,
    scrypt_derive,
)

MAX_INTEROP_PBKDF2_ITERATIONS = 10_000_000
MAX_INTEROP_DKLEN = 1024

_PHC_ARGON2_RE = re.compile(r"^\$argon2(id|i|d)\$")
_PHC_SCRYPT_RE = re.compile(r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$")
_BCRYPT_RE = re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")
_PASSLIB_PBKDF2_RE = re.compile(r"^\$pbkdf2(-sha256|-sha512)?\$(\d+)\$([^$]+)\$([^$]+)$")


def _b64_decode_nopad(value: str) -> bytes:
    """Decode (adapted) base64 without padding, as used by PHC/Passlib."""
    standard = value.replace(".", "+")
    padding = "=" * (-len(standard) % 4)
    return base64.b64decode(standard + padding, validate=True)


def detect_format(hashed_string: str) -> str | None:
    """Return the foreign format name for a hash string, or None."""
    if _PHC_ARGON2_RE.match(hashed_string):
        return "phc_argon2"
    if _PHC_SCRYPT_RE.match(hashed_string):
        return "phc_scrypt"
    if _BCRYPT_RE.match(hashed_string):
        return "bcrypt"
    if _PASSLIB_PBKDF2_RE.match(hashed_string):
        return "passlib_pbkdf2"
    django = _detect_django(hashed_string)
    if django is not None:
        return django
    return None


def canonical_interop_algorithm(fmt: str, hashed_string: str) -> str:
    """Map a detected foreign format to its canonical hash-forge algorithm name."""
    if fmt == "phc_argon2":
        return "argon2"
    if fmt == "phc_scrypt":
        return "scrypt"
    if fmt == "bcrypt":
        return "bcrypt"
    if fmt == "passlib_pbkdf2":
        match = _PASSLIB_PBKDF2_RE.match(hashed_string)
        if match is None:
            return "pbkdf2_sha1"
        variant = {None: "sha1", "-sha256": "sha256", "-sha512": "sha512"}[match.group(1)]
        return f"pbkdf2_{variant}"
    if fmt.startswith("django_"):
        return fmt.removeprefix("django_")
    return fmt


def _detect_django(hashed_string: str) -> str | None:
    parts = hashed_string.split("$")
    if len(parts) != 4 or parts[0] not in {"pbkdf2_sha256", "pbkdf2_sha1"}:
        return None
    if not parts[1].isdigit():
        return None
    hex_len = 64 if parts[0] == "pbkdf2_sha256" else 40
    stored = parts[3]
    # hash-forge's own format stores a hex hash of exactly hex_len chars;
    # Django stores base64 (44/28 chars for sha256/sha1, usually padded).
    if len(stored) == hex_len and all(c in "0123456789abcdef" for c in stored):
        return None
    try:
        decoded = base64.b64decode(stored, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(decoded) * 2 != hex_len:
        return None
    return f"django_{parts[0]}"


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
    fmt = detect_format(hashed_string)
    if fmt is None:
        return False
    data = password.encode()
    try:
        if fmt == "phc_argon2":
            return argon2_verify(
                data,
                hashed_string,
                max_argon2_memory_cost,
                max_argon2_time_cost,
                max_argon2_parallelism,
            )
        if fmt == "bcrypt":
            return bcrypt_verify(data, hashed_string.replace("$2y$", "$2b$", 1))
        if fmt == "phc_scrypt":
            match = _PHC_SCRYPT_RE.match(hashed_string)
            assert match is not None
            ln, r, p = int(match.group(1)), int(match.group(2)), int(match.group(3))
            salt = _b64_decode_nopad(match.group(4))
            expected = _b64_decode_nopad(match.group(5))
            if not (1 <= ln <= 20 and 1 <= r <= 16 and 1 <= p <= 8):  # DoS bounds
                return False
            if not (1 <= len(expected) <= MAX_INTEROP_DKLEN):
                return False
            derived = scrypt_derive(data, salt, 2**ln, r, p, len(expected))
            return constant_time_eq(derived, expected)
        if fmt == "passlib_pbkdf2":
            match = _PASSLIB_PBKDF2_RE.match(hashed_string)
            assert match is not None
            variant = {None: "sha1", "-sha256": "sha256", "-sha512": "sha512"}[match.group(1)]
            rounds = int(match.group(2))
            if not (1 <= rounds <= MAX_INTEROP_PBKDF2_ITERATIONS):
                return False
            salt = _b64_decode_nopad(match.group(3))
            expected = _b64_decode_nopad(match.group(4))
            if not (1 <= len(expected) <= MAX_INTEROP_DKLEN):
                return False
            if variant == "sha512":
                derived = hashlib.pbkdf2_hmac("sha512", data, salt, rounds, dklen=len(expected))
            elif use_hashlib_pbkdf2:
                derived = pbkdf2_derive_hashlib(data, salt, rounds, variant, len(expected))
            else:
                derived = pbkdf2_derive(data, salt, rounds, variant, len(expected))
            return constant_time_eq(derived, expected)
        if fmt.startswith("django_"):
            algorithm = fmt.removeprefix("django_")
            _, iterations_str, salt_text, stored = hashed_string.split("$")
            iterations = int(iterations_str)
            if not (1 <= iterations <= MAX_INTEROP_PBKDF2_ITERATIONS):
                return False
            digest_name = "sha256" if algorithm == "pbkdf2_sha256" else "sha1"
            expected = base64.b64decode(stored, validate=True)
            if not (1 <= len(expected) <= MAX_INTEROP_DKLEN):
                return False
            if use_hashlib_pbkdf2:
                derived = pbkdf2_derive_hashlib(data, salt_text.encode(), iterations, digest_name, len(expected))
            else:
                derived = pbkdf2_derive(data, salt_text.encode(), iterations, digest_name, len(expected))
            return constant_time_eq(derived, expected)
    except (ValueError, binascii.Error, OverflowError):
        return False
    return False


def inspect_interop(hashed_string: str) -> dict[str, Any] | None:
    """Return inspect() metadata for a foreign-format hash, or None."""
    fmt = detect_format(hashed_string)
    if fmt is None:
        return None
    if fmt == "phc_argon2":
        params: dict[str, Any] = {"algorithm": "argon2", "format": fmt}
        match = re.search(r"m=(\d+),t=(\d+),p=(\d+)", hashed_string)
        if match:
            params.update(
                memory_cost=int(match.group(1)),
                time_cost=int(match.group(2)),
                parallelism=int(match.group(3)),
            )
        return params
    if fmt == "phc_scrypt":
        match = _PHC_SCRYPT_RE.match(hashed_string)
        assert match is not None
        return {
            "algorithm": "scrypt",
            "format": fmt,
            "work_factor": 2 ** int(match.group(1)),
            "block_size": int(match.group(2)),
            "parallelism": int(match.group(3)),
        }
    if fmt == "bcrypt":
        return {"algorithm": "bcrypt", "format": fmt, "rounds": int(hashed_string.split("$")[2])}
    if fmt == "passlib_pbkdf2":
        match = _PASSLIB_PBKDF2_RE.match(hashed_string)
        assert match is not None
        variant = {None: "sha1", "-sha256": "sha256", "-sha512": "sha512"}[match.group(1)]
        return {"algorithm": f"pbkdf2_{variant}", "format": fmt, "iterations": int(match.group(2))}
    if fmt.startswith("django_"):
        parts = hashed_string.split("$")
        return {"algorithm": parts[0], "format": fmt, "iterations": int(parts[1])}
    return None
