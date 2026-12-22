"""Ticket #44: PHC/Passlib/Django interop, verify_or_dummy, pepper, calibrate/inspect."""

import base64
import hashlib

import pytest

from hash_forge import HashManager, PasswordHashPolicy
from hash_forge.hashers import Argon2Hasher, BCryptHasher, PBKDF2Sha256Hasher, ScryptHasher
from hash_forge.native import scrypt_derive

PASSWORD = "correct horse battery staple"
PHC_ARGON2ID = "$argon2id$v=19$m=65536,t=3,p=1$/jQlZl1gnEfqQgKFOEPF9Q$0oHI4VpCVRxtzFcWdrYlZlfrwO9OtZqAtsAidyzjk74"
PASSLIB_BCRYPT = "$2b$12$4rBYz6dlEYayGu8oPlzUS.ezQHju3lH6ipsqeIY3R7pUlsl5gBjcG"
DJANGO_PBKDF2 = "pbkdf2_sha256$600000$seasalt123456$42R0q1F+MWrR9IXMZCiI4MLhqGPdszjjHtGum2SKIq0="


def _phc_scrypt(password: str) -> str:
    salt = b"0123456789abcdef"
    derived = scrypt_derive(password.encode(), salt, 32768, 8, 1, 64)
    b64 = lambda b: base64.b64encode(b).decode().rstrip("=")  # noqa: E731
    return f"$scrypt$ln=15,r=8,p=1${b64(salt)}${b64(derived)}"


def _passlib_pbkdf2_sha256(password: str) -> str:
    salt = b"passlib-salt-123"
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 29000, dklen=32)
    ab64 = lambda b: base64.b64encode(b).decode().rstrip("=").replace("+", ".")  # noqa: E731
    return f"$pbkdf2-sha256$29000${ab64(salt)}${ab64(derived)}"


@pytest.fixture
def manager() -> HashManager:
    return HashManager.from_algorithms("pbkdf2_sha256", "argon2", "bcrypt", "scrypt")


@pytest.mark.parametrize(
    "foreign",
    [PHC_ARGON2ID, PASSLIB_BCRYPT, DJANGO_PBKDF2],
)
def test_foreign_hashes_verify_and_migrate(manager: HashManager, foreign: str) -> None:
    assert manager.verify(PASSWORD, foreign) is True
    assert manager.verify("wrong", foreign) is False
    assert manager.needs_rehash(foreign) is True
    ok, new_hash = manager.verify_and_update(PASSWORD, foreign)
    assert ok is True
    assert new_hash is not None
    assert new_hash.startswith("pbkdf2_sha256$")
    assert manager.verify(PASSWORD, new_hash) is True


def test_phc_scrypt_verifies_and_migrates(manager: HashManager) -> None:
    foreign = _phc_scrypt(PASSWORD)
    assert manager.verify(PASSWORD, foreign) is True
    ok, new_hash = manager.verify_and_update(PASSWORD, foreign)
    assert ok is True and new_hash is not None and new_hash.startswith("pbkdf2_sha256$")


def test_passlib_pbkdf2_sha256_verifies_and_migrates(manager: HashManager) -> None:
    foreign = _passlib_pbkdf2_sha256(PASSWORD)
    assert manager.verify(PASSWORD, foreign) is True
    assert manager.verify("wrong", foreign) is False
    ok, new_hash = manager.verify_and_update(PASSWORD, foreign)
    assert ok is True and new_hash is not None


def test_interop_inspect(manager: HashManager) -> None:
    info = manager.inspect(PHC_ARGON2ID)
    assert info is not None
    assert info["algorithm"] == "argon2"
    assert info["memory_cost"] == 65536 and info["time_cost"] == 3 and info["parallelism"] == 1
    info = manager.inspect(DJANGO_PBKDF2)
    assert info is not None and info["iterations"] == 600000


def test_verify_or_dummy_does_full_work() -> None:
    hasher = PBKDF2Sha256Hasher()
    manager = HashManager(hasher)
    calls: list[str] = []
    original_verify = hasher.verify

    def spy(string: str, hashed: str) -> bool:
        calls.append(hashed)
        return original_verify(string, hashed)

    hasher.verify = spy  # type: ignore[method-assign]
    assert manager.verify_or_dummy(PASSWORD, None) is False
    assert calls, "verify_or_dummy(None) must run a real verification against a dummy hash"
    real = manager.hash(PASSWORD)
    assert manager.verify_or_dummy(PASSWORD, real) is True
    assert manager.verify_or_dummy("wrong", real) is False


@pytest.mark.asyncio
async def test_verify_or_dummy_async() -> None:
    manager = HashManager(PBKDF2Sha256Hasher())
    assert await manager.verify_or_dummy_async(PASSWORD, None) is False
    real = manager.hash(PASSWORD)
    assert await manager.verify_or_dummy_async(PASSWORD, real) is True


def test_pepper_rotation() -> None:
    old_manager = HashManager(PBKDF2Sha256Hasher(), pepper=b"old-pepper", pepper_id="v1")
    old_hash = old_manager.hash(PASSWORD)
    assert old_hash.endswith("$pepper:v1")
    assert old_manager.verify(PASSWORD, old_hash) is True
    assert old_manager.needs_rehash(old_hash) is False

    rotated = HashManager(
        PBKDF2Sha256Hasher(),
        pepper=b"new-pepper",
        pepper_id="v2",
        previous_peppers={"v1": b"old-pepper"},
    )
    # Old pepper still verifies, but is flagged for rotation.
    assert rotated.verify(PASSWORD, old_hash) is True
    assert rotated.verify("wrong", old_hash) is False
    assert rotated.needs_rehash(old_hash) is True
    ok, new_hash = rotated.verify_and_update(PASSWORD, old_hash)
    assert ok is True and new_hash is not None
    assert new_hash.endswith("$pepper:v2")
    assert rotated.verify(PASSWORD, new_hash) is True
    assert rotated.needs_rehash(new_hash) is False

    # A manager without the old pepper cannot verify the old hash.
    stranger = HashManager(PBKDF2Sha256Hasher(), pepper=b"other", pepper_id="v9")
    assert stranger.verify(PASSWORD, old_hash) is False


@pytest.mark.parametrize("algorithm", ["argon2", "scrypt", "bcrypt", "pbkdf2_sha256"])
def test_calibrate_covers_all_algorithms(algorithm: str) -> None:
    policy = PasswordHashPolicy.calibrate(target_ms=5, algorithm=algorithm)  # type: ignore[arg-type]
    assert policy.preferred_algorithm == algorithm
    assert algorithm in policy.algorithm_options
    manager = HashManager.from_policy(policy)
    hashed = manager.hash(PASSWORD)
    assert manager.verify(PASSWORD, hashed) is True


def test_calibrate_default_remains_pbkdf2() -> None:
    policy = PasswordHashPolicy.calibrate(target_ms=5)
    assert policy.preferred_algorithm == "pbkdf2_sha256"
    assert "iterations" in policy.algorithm_options["pbkdf2_sha256"]


def test_inspect_password_algorithms() -> None:
    argon2_hasher = Argon2Hasher(time_cost=3, memory_cost=65536, parallelism=1)
    scrypt_hasher = ScryptHasher(work_factor=32768, block_size=8, parallelism=1)
    bcrypt_hasher = BCryptHasher(rounds=12)
    pbkdf2_hasher = PBKDF2Sha256Hasher(iterations=150000)
    manager = HashManager(argon2_hasher, scrypt_hasher, bcrypt_hasher, pbkdf2_hasher)

    info = manager.inspect(argon2_hasher.hash(PASSWORD))
    assert info is not None
    assert info["time_cost"] == 3 and info["memory_cost"] == 65536 and info["parallelism"] == 1

    info = manager.inspect(scrypt_hasher.hash(PASSWORD))
    assert info is not None
    assert info["work_factor"] == 32768 and info["block_size"] == 8 and info["parallelism"] == 1

    info = manager.inspect(bcrypt_hasher.hash(PASSWORD))
    assert info is not None and info["rounds"] == 12

    info = manager.inspect(pbkdf2_hasher.hash(PASSWORD))
    assert info is not None and info["iterations"] == 150000
