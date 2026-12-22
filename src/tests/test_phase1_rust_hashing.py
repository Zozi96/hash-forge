"""Ticket #50: verify 100% of non-FIPS hashing/CSPRNG runs in Rust."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import warnings

import pytest

from hash_forge import HashManager
from hash_forge.hashers import (
    Argon2Hasher,
    BCryptHasher,
    BCryptSha256Hasher,
    Blake2Hasher,
    Blake3Hasher,
    PBKDF2Sha1Hasher,
    PBKDF2Sha256Hasher,
    Ripemd160Hasher,
    ScryptHasher,
    SHA3_256Hasher,
    SHA3_512Hasher,
    WhirlpoolHasher,
)
from hash_forge.interop import verify_interop
from hash_forge.native import hmac_sha256_hex, pbkdf2_derive, scrypt_derive

PASSWORD = "correct horse battery staple"


def _ab64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=").replace("+", ".")


def _build_interop_vectors() -> dict[str, str]:
    salt = b"passlib-salt-123"
    dk1 = hashlib.pbkdf2_hmac("sha1", PASSWORD.encode(), salt, 29000, dklen=20)
    dk256 = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, 29000, dklen=32)
    dk512 = hashlib.pbkdf2_hmac("sha512", PASSWORD.encode(), salt, 29000, dklen=64)
    scrypt_dk = scrypt_derive(PASSWORD.encode(), salt, 32768, 8, 1, 64)
    return {
        "phc_argon2": (
            "$argon2id$v=19$m=65536,t=3,p=1$/jQlZl1gnEfqQgKFOEPF9Q$"
            "0oHI4VpCVRxtzFcWdrYlZlfrwO9OtZqAtsAidyzjk74"
        ),
        "passlib_bcrypt": "$2b$12$4rBYz6dlEYayGu8oPlzUS.ezQHju3lH6ipsqeIY3R7pUlsl5gBjcG",
        "phc_scrypt": f"$scrypt$ln=15,r=8,p=1${_ab64(salt).replace('.', '+')}${_ab64(scrypt_dk).replace('.', '+')}",
        "passlib_pbkdf2_sha1": f"$pbkdf2$29000${_ab64(salt)}${_ab64(dk1)}",
        "passlib_pbkdf2_sha256": f"$pbkdf2-sha256$29000${_ab64(salt)}${_ab64(dk256)}",
        "passlib_pbkdf2_sha512": f"$pbkdf2-sha512$29000${_ab64(salt)}${_ab64(dk512)}",
        "django_pbkdf2_sha256": "pbkdf2_sha256$600000$seasalt123456$42R0q1F+MWrR9IXMZCiI4MLhqGPdszjjHtGum2SKIq0=",
    }


def _block_stdlib_crypto(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(name: str):
        def _inner(*args: object, **kwargs: object) -> object:
            raise AssertionError(f"Non-FIPS path unexpectedly invoked stdlib {name}")

        return _inner

    for fn in ("sha256", "sha512", "sha1", "pbkdf2_hmac", "scrypt", "blake2b", "new"):
        monkeypatch.setattr(hashlib, fn, boom(f"hashlib.{fn}"))
    for fn in ("new", "compare_digest"):
        monkeypatch.setattr(hmac, fn, boom(f"hmac.{fn}"))
    monkeypatch.setattr(os, "urandom", boom("os.urandom"))
    monkeypatch.setattr(secrets, "token_bytes", boom("secrets.token_bytes"))
    monkeypatch.setattr(BCryptSha256Hasher, "_prepare", boom("BCryptSha256Hasher._prepare"))


def test_no_stdlib_crypto_on_builtin_hashers_pepper_and_interop(monkeypatch: pytest.MonkeyPatch) -> None:
    vectors = _build_interop_vectors()
    _block_stdlib_crypto(monkeypatch)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        whirlpool = WhirlpoolHasher(allow_legacy_hashing=True)

    hashers = [
        Argon2Hasher(time_cost=2, memory_cost=32768, parallelism=1),
        BCryptHasher(rounds=12),
        BCryptSha256Hasher(rounds=12),
        ScryptHasher(work_factor=16384),
        PBKDF2Sha256Hasher(),
        PBKDF2Sha1Hasher(),
        Blake3Hasher(),
        Blake2Hasher(key="secret", digest_size=32),
        SHA3_256Hasher(),
        SHA3_512Hasher(),
        Ripemd160Hasher(),
        whirlpool,
    ]
    for hasher in hashers:
        hashed = hasher.hash(PASSWORD)
        assert hasher.verify(PASSWORD, hashed) is True
        assert hasher.verify("wrong", hashed) is False

    # Pepper creation, verification, and rotation run strictly in Rust.
    manager_v1 = HashManager(PBKDF2Sha256Hasher(), pepper=b"old-pepper", pepper_id="v1")
    old_hash = manager_v1.hash(PASSWORD)
    manager_v2 = HashManager(
        PBKDF2Sha256Hasher(),
        pepper=b"new-pepper",
        pepper_id="v2",
        previous_peppers={"v1": b"old-pepper"},
    )
    assert manager_v2.verify(PASSWORD, old_hash) is True
    assert manager_v2.verify("wrong", old_hash) is False
    ok, rotated = manager_v2.verify_and_update(PASSWORD, old_hash)
    assert ok is True and rotated is not None and rotated.endswith("$pepper:v2")

    # Every interop format verifies in Rust when FIPS mode is off.
    for fmt_name, stored in vectors.items():
        assert verify_interop(PASSWORD, stored) is True, f"interop failed for {fmt_name}"
        assert verify_interop("wrong", stored) is False, f"interop accepted wrong pw for {fmt_name}"


def test_passlib_pbkdf2_sha512_migrates_and_matches_vector() -> None:
    salt = b"passlib-salt-123"
    expected_dk = pbkdf2_derive(PASSWORD.encode(), salt, 29000, "sha512", 64)
    stored = f"$pbkdf2-sha512$29000${_ab64(salt)}${_ab64(expected_dk)}"

    manager = HashManager.from_algorithms("pbkdf2_sha256")
    assert manager.verify(PASSWORD, stored) is True
    assert manager.verify("wrong", stored) is False
    ok, migrated = manager.verify_and_update(PASSWORD, stored)
    assert ok is True and migrated is not None and migrated.startswith("pbkdf2_sha256$")


def test_hmac_sha256_hex_matches_rfc4231() -> None:
    assert (
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?")
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )


def test_scrypt_verify_handles_non_ascii_stored_hash() -> None:
    hasher = ScryptHasher(work_factor=16384)
    valid = hasher.hash(PASSWORD)
    corrupted = valid[:-2] + "ñé"
    assert hasher.verify(PASSWORD, corrupted) is False
    assert hasher.verify_bytes(PASSWORD.encode(), corrupted) is False
