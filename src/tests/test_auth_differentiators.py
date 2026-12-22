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


def test_interop_respects_policy_and_fips(monkeypatch: pytest.MonkeyPatch) -> None:
    # allow_legacy_verify=False must block Passlib SHA-1 and Django SHA-1 hashes.
    no_legacy = PasswordHashPolicy(
        preferred_algorithm="pbkdf2_sha256",
        algorithms=("pbkdf2_sha256", "pbkdf2_sha1"),
        allow_legacy_verify=False,
    )
    mgr_no_legacy = HashManager.from_policy(no_legacy)
    salt = b"passlib-salt-123"
    dk1 = hashlib.pbkdf2_hmac("sha1", PASSWORD.encode(), salt, 29000, dklen=20)
    ab64 = lambda b: base64.b64encode(b).decode().rstrip("=").replace("+", ".")  # noqa: E731
    passlib_sha1 = f"$pbkdf2$29000${ab64(salt)}${ab64(dk1)}"
    django_sha1 = f"pbkdf2_sha1$29000$seasalt${base64.b64encode(dk1).decode()}"
    assert mgr_no_legacy.verify(PASSWORD, passlib_sha1) is False
    assert mgr_no_legacy.verify(PASSWORD, django_sha1) is False

    # FIPS mode must block non-FIPS foreign formats and route both pbkdf2_sha256,
    # pbkdf2_sha1, and Django pbkdf2_sha256 through hashlib.pbkdf2_hmac.
    calls: list[str] = []
    original = hashlib.pbkdf2_hmac

    def spy(name: str, password: bytes, salt_b: bytes, iterations: int, dklen: int | None = None) -> bytes:
        calls.append(name)
        return original(name, password, salt_b, iterations, dklen)

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", spy)
    fips_mgr = HashManager.from_policy(PasswordHashPolicy.fips())
    assert fips_mgr.verify(PASSWORD, PHC_ARGON2ID) is False
    assert fips_mgr.verify(PASSWORD, PASSLIB_BCRYPT) is False
    assert fips_mgr.verify(PASSWORD, _phc_scrypt(PASSWORD)) is False

    calls.clear()
    sha1_hash = f"pbkdf2_sha1$150000$salt${hashlib.pbkdf2_hmac('sha1', PASSWORD.encode(), b'salt', 150000).hex()}"
    calls.clear()
    assert fips_mgr.verify(PASSWORD, sha1_hash) is True
    assert "sha1" in calls

    calls.clear()
    assert fips_mgr.verify(PASSWORD, DJANGO_PBKDF2) is True
    assert "sha256" in calls


def test_django_same_iterations_needs_rehash_and_inspect() -> None:
    fips_mgr = HashManager.from_policy(PasswordHashPolicy.fips())
    assert fips_mgr.needs_rehash(DJANGO_PBKDF2) is True
    info = fips_mgr.inspect(DJANGO_PBKDF2)
    assert info is not None
    assert info["format"] == "django_pbkdf2_sha256"
    assert info["iterations"] == 600000
    ok, migrated = fips_mgr.verify_and_update(PASSWORD, DJANGO_PBKDF2)
    assert ok is True and migrated is not None and migrated.startswith("pbkdf2_sha256$600000$")
    assert fips_mgr.needs_rehash(migrated) is False


def test_rotate_hash_many_and_validation_for_pepper() -> None:
    from hash_forge.exceptions import InvalidHasherError

    with pytest.raises(InvalidHasherError):
        HashManager(PBKDF2Sha256Hasher(), pepper=b"")
    with pytest.raises(InvalidHasherError):
        HashManager(PBKDF2Sha256Hasher(), pepper=b"secret", pepper_id="bad$id")
    with pytest.raises(InvalidHasherError):
        HashManager(PBKDF2Sha256Hasher(), pepper=b"secret", previous_peppers={"v1": b""})

    manager = HashManager(PBKDF2Sha256Hasher(), pepper=b"p1", pepper_id="v1")
    h = manager.hash(PASSWORD)
    rotated = manager.rotate(PASSWORD, h)
    assert rotated is not None and rotated.endswith("$pepper:v1")
    assert manager.verify(PASSWORD, rotated) is True
    info = manager.inspect(h)
    assert info is not None and info["pepper_id"] == "v1"

    # hash_many on digest hashers must also apply pepper suffix.
    digest_mgr = HashManager.from_algorithms("blake3", pepper=b"p1", pepper_id="v1")
    batch = digest_mgr.hash_many(["a", "b"])
    assert all(item.endswith("$pepper:v1") for item in batch)
    assert digest_mgr.verify("a", batch[0]) is True


def test_verify_or_dummy_avoids_double_kdf_on_first_call() -> None:
    hasher = PBKDF2Sha256Hasher()
    manager = HashManager(hasher)
    hash_calls = 0
    verify_calls = 0
    orig_hash = hasher.hash
    orig_verify = hasher.verify

    def spy_hash(string: str) -> str:
        nonlocal hash_calls
        hash_calls += 1
        return orig_hash(string)

    def spy_verify(string: str, hashed: str) -> bool:
        nonlocal verify_calls
        verify_calls += 1
        return orig_verify(string, hashed)

    hasher.hash = spy_hash  # type: ignore[method-assign]
    hasher.verify = spy_verify  # type: ignore[method-assign]
    assert manager.verify_or_dummy(PASSWORD, None) is False
    assert hash_calls == 0
    assert verify_calls == 1


def test_calibrate_bcrypt_sha256_and_reject_unsupported() -> None:
    from hash_forge.exceptions import UnsupportedAlgorithmError

    policy = PasswordHashPolicy.calibrate(target_ms=5, algorithm="bcrypt_sha256")
    assert policy.preferred_algorithm == "bcrypt_sha256"
    with pytest.raises(UnsupportedAlgorithmError):
        PasswordHashPolicy.calibrate(target_ms=5, algorithm="sha3_256")


def test_argon2_parse_hash_malformed_returns_none() -> None:
    hasher = Argon2Hasher()
    assert hasher._parse_hash("argon2$argon2id$v=19$m=notanint,t=3,p=1$salt$hash") is None


def test_builder_and_from_policy_accept_pool_and_pepper() -> None:
    mgr = (
        HashManager.builder()
        .with_algorithm("pbkdf2_sha256")
        .with_pool(max_concurrency=2, max_memory_mb=128, acquire_timeout=1.0)
        .with_pepper(b"pep", pepper_id="k1")
        .build()
    )
    h = mgr.hash(PASSWORD)
    assert h.endswith("$pepper:k1")
    assert mgr.max_concurrency == 2 and mgr.max_memory_mb == 128

    mgr2 = HashManager.from_policy(
        PasswordHashPolicy.fips(),
        max_concurrency=2,
        pepper=b"pep",
        pepper_id="k2",
    )
    assert mgr2.hash(PASSWORD).endswith("$pepper:k2")
    assert mgr2.max_concurrency == 2

