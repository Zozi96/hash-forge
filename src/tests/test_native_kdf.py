"""Ticket #42: password KDFs on the native Rust core.

Bidirectional vectors generated with hash-forge v3.2.1 (argon2-cffi,
bcrypt, hashlib) for ``correct horse battery staple`` must verify in
v4.0, and v4.0 hashes must keep the exact v3.x wire formats. The test
environment installs NO bcrypt/argon2-cffi packages (extras are no-ops).
"""

import hashlib

import pytest

from hash_forge import HashManager, PasswordHashPolicy
from hash_forge.hashers import (
    Argon2Hasher,
    BCryptHasher,
    BCryptSha256Hasher,
    PBKDF2Sha1Hasher,
    PBKDF2Sha256Hasher,
    ScryptHasher,
)

PASSWORD = "correct horse battery staple"
V3_VECTORS = {
    "argon2": (
        "argon2$argon2id$v=19$m=65536,t=3,p=1$/jQlZl1gnEfqQgKFOEPF9Q$"
        "0oHI4VpCVRxtzFcWdrYlZlfrwO9OtZqAtsAidyzjk74"
    ),
    "bcrypt": "bcrypt$2b$12$4rBYz6dlEYayGu8oPlzUS.ezQHju3lH6ipsqeIY3R7pUlsl5gBjcG",
    "bcrypt_sha256": "bcrypt_sha256$2b$12$CTIsjeP4SfyNUviPbR7n9eMR33Imb93hSL4OsGWnWj56xQvL4Y1BW",
    "scrypt": (
        "scrypt$32768$UubuDKpozq0z7vMdYlNWqw==$8$1$"
        "/ul+kk8SNnH6L4kqdK7E3Fzw2QeBHlFzbOqSg4QXIV0dgVq/KkxSAnmxqCs02vdEOk+M2cuYlW0f8D88i9VMkQ=="
    ),
    "pbkdf2_sha256": (
        "pbkdf2_sha256$150000$b1ecedccd0b54ebe110b819b325d6556$"
        "5f204faa44160bebb90bf7e9384c5cc3cec403a57e19a7b00255bc56657efd67"
    ),
    "pbkdf2_sha1": (
        "pbkdf2_sha1$150000$906cd593008dc3d2443a6508b3e688e9$"
        "a460be86cf20d8993fed97b0e6d0fd705c3cb254"
    ),
}


def _hashers() -> dict[str, object]:
    return {
        "argon2": Argon2Hasher(time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, salt_len=16),
        "bcrypt": BCryptHasher(rounds=12),
        "bcrypt_sha256": BCryptSha256Hasher(rounds=12),
        "scrypt": ScryptHasher(),
        "pbkdf2_sha256": PBKDF2Sha256Hasher(),
        "pbkdf2_sha1": PBKDF2Sha1Hasher(),
    }


@pytest.mark.parametrize("algorithm", sorted(V3_VECTORS))
def test_v3_kdf_vectors_verify_in_v4(algorithm: str) -> None:
    hasher = _hashers()[algorithm]
    assert hasher.verify(PASSWORD, V3_VECTORS[algorithm]) is True  # type: ignore[attr-defined]
    assert hasher.verify("wrong", V3_VECTORS[algorithm]) is False  # type: ignore[attr-defined]


@pytest.mark.parametrize("algorithm", sorted(V3_VECTORS))
def test_v4_kdf_roundtrip_and_format(algorithm: str) -> None:
    hasher = _hashers()[algorithm]
    hashed = hasher.hash(PASSWORD)  # type: ignore[attr-defined]
    assert hashed.startswith(algorithm + "$")
    assert hasher.verify(PASSWORD, hashed) is True  # type: ignore[attr-defined]
    if algorithm == "argon2":
        assert hashed.startswith("argon2$argon2id$v=19$m=65536,t=3,p=1$")
    if algorithm in {"bcrypt", "bcrypt_sha256"}:
        assert "$2b$12$" in hashed


def test_v4_pbkdf2_verifies_with_stdlib_oracle() -> None:
    """v4 -> v3 direction: a v4 PBKDF2 hash must verify via hashlib."""
    hashed = PBKDF2Sha256Hasher().hash(PASSWORD)
    _, iterations, salt, hex_hash = hashed.split("$")
    dk = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt.encode(), int(iterations))
    assert dk.hex() == hex_hash


def test_v4_scrypt_verifies_with_stdlib_oracle() -> None:
    """v4 -> v3 direction: a v4 scrypt hash must verify via hashlib.scrypt."""
    import base64

    hashed = ScryptHasher().hash(PASSWORD)
    _, n, salt, r, p, b64_hash = hashed.split("$")
    dk = hashlib.scrypt(
        PASSWORD.encode(),
        salt=salt.encode(),
        n=int(n),
        r=int(r),
        p=int(p),
        maxmem=256 * int(n) * int(r) * int(p),
        dklen=len(base64.b64decode(b64_hash)),
    )
    assert base64.b64encode(dk).decode() == b64_hash


def test_fips_policy_uses_hashlib_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    """PasswordHashPolicy.fips() must derive via hashlib.pbkdf2_hmac."""
    calls: list[str] = []
    original = hashlib.pbkdf2_hmac

    def spy(name: str, password: bytes, salt: bytes, iterations: int, dklen: int | None = None) -> bytes:
        calls.append(name)
        return original(name, password, salt, iterations, dklen)

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", spy)
    manager = HashManager.from_policy(PasswordHashPolicy.fips())
    hashed = manager.hash(PASSWORD)
    assert hashed.startswith("pbkdf2_sha256$600000$")
    assert manager.verify(PASSWORD, hashed) is True
    assert calls, "fips() policy never called hashlib.pbkdf2_hmac"


def test_native_backend_does_not_use_hashlib_pbkdf2(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("native backend must not call hashlib.pbkdf2_hmac")

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", boom)
    hasher = PBKDF2Sha256Hasher()
    hashed = hasher.hash(PASSWORD)
    assert hasher.verify(PASSWORD, hashed) is True


def test_zero_runtime_deps_all_algorithms() -> None:
    manager = HashManager.from_algorithms(
        "argon2", "bcrypt", "bcrypt_sha256", "scrypt", "pbkdf2_sha256", "pbkdf2_sha1",
        "blake3", "blake2", "sha3_256", "sha3_512", "ripemd160",
    )
    for algorithm in manager.list_algorithms():
        hasher = manager.hasher_map[algorithm]
        hashed = hasher.hash(PASSWORD)
        assert hasher.verify(PASSWORD, hashed) is True


def test_argon2_dos_caps_and_v16_rehash() -> None:
    hasher = Argon2Hasher(time_cost=3, memory_cost=65536, parallelism=1)
    hashed = hasher.hash(PASSWORD)
    strict = Argon2Hasher(time_cost=2, memory_cost=32768, parallelism=1, max_memory_cost=32768)
    assert strict.verify(PASSWORD, hashed) is False
    legacy_v16 = hashed.replace("$v=19$", "$v=16$")
    assert hasher.needs_rehash(legacy_v16) is True


def test_bcrypt_72_byte_limit_parity() -> None:
    b = BCryptHasher(rounds=12)
    b_sha = BCryptSha256Hasher(rounds=12)
    long_pw = "a" * 100
    with pytest.raises(ValueError, match="72 bytes"):
        b.hash(long_pw)
    assert b.verify(long_pw, V3_VECTORS["bcrypt"]) is False
    hashed = b_sha.hash(long_pw)
    assert b_sha.verify(long_pw, hashed) is True
    assert b_sha.verify(long_pw + "x", hashed) is False


def test_interop_pbkdf2_dos_bounds_and_overflow() -> None:
    from hash_forge.interop import verify_interop

    assert verify_interop(PASSWORD, "$pbkdf2-sha256$0$c2FsdA$aGFzaA") is False
    assert verify_interop(PASSWORD, "$pbkdf2-sha256$99999999$c2FsdA$aGFzaA") is False
    assert verify_interop(PASSWORD, "$pbkdf2-sha256$999999999999999$c2FsdA$aGFzaA") is False
    assert verify_interop(PASSWORD, "pbkdf2_sha256$99999999$salt$42R0q1F+MWrR9IXMZCiI4MLhqGPdszjjHtGum2SKIq0=") is False

