"""Ticket #55: parallel rayon KDF batching bounded by ResourceLimiter & FIPS routing."""

from __future__ import annotations

import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from hash_forge import HashManager, PasswordHashPolicy
from hash_forge import native as hf_native
from hash_forge.core import manager as manager_mod
from hash_forge.hashers import (
    Argon2Hasher,
    BCryptHasher,
    BCryptSha256Hasher,
    PBKDF2Sha1Hasher,
    PBKDF2Sha256Hasher,
    ScryptHasher,
)


@pytest.mark.parametrize(
    "hasher_factory",
    [
        lambda: Argon2Hasher(time_cost=2, memory_cost=32768, parallelism=1),
        lambda: BCryptHasher(rounds=12),
        lambda: BCryptSha256Hasher(rounds=12),
        lambda: ScryptHasher(work_factor=16384),
        lambda: PBKDF2Sha256Hasher(),
        lambda: PBKDF2Sha1Hasher(),
    ],
)
def test_kdf_hash_many_and_verify_many_roundtrip(hasher_factory) -> None:  # type: ignore[no-untyped-def]
    hasher = hasher_factory()
    manager = HashManager(hasher)
    items: list[str | bytes] = ["alpha", b"bravo", "charlie", "delta"]
    hashes = manager.hash_many(items)
    assert len(hashes) == 4
    assert all(h.startswith(f"{hasher.algorithm}$") for h in hashes)

    pairs = list(zip(items, hashes, strict=True))
    pairs.append(("wrong", hashes[0]))
    pairs.append(("alpha", f"{hasher.algorithm}$malformed"))
    assert manager.verify_many(pairs) == [True, True, True, True, False, False]


def test_kdf_batch_with_rotating_pepper_and_closed_ring() -> None:
    mgr_old = HashManager(PBKDF2Sha256Hasher(), pepper=b"old-pep", pepper_id="v1")
    old_hashes = mgr_old.hash_many(["p1", "p2"])
    assert all(h.endswith("$pepper:v1") for h in old_hashes)

    with HashManager(
        PBKDF2Sha256Hasher(),
        pepper=b"new-pep",
        pepper_id="v2",
        previous_peppers={"v1": b"old-pep"},
    ) as mgr_new:
        new_hashes = mgr_new.hash_many(["p3", "p4"])
        assert all(h.endswith("$pepper:v2") for h in new_hashes)
        unpeppered = PBKDF2Sha256Hasher().hash("p5")
        mixed_pairs: list[tuple[str | bytes, str]] = [
            ("p1", old_hashes[0]),
            ("p2", old_hashes[1]),
            ("p3", new_hashes[0]),
            ("p4", new_hashes[1]),
            ("p5", unpeppered),
            ("wrong", new_hashes[0]),
        ]
        assert mgr_new.verify_many(mixed_pairs) == [True, True, True, True, True, False]

    with pytest.raises(ValueError, match="closed"):
        mgr_new.hash_many(["after-close"])
    assert mgr_new.verify_many([("p3", new_hashes[0])]) == [False]


def test_heterogeneous_verify_many_fallback_preserves_order() -> None:
    argon2_h = Argon2Hasher(time_cost=2, memory_cost=32768, parallelism=1)
    pbkdf2_h = PBKDF2Sha256Hasher()
    mgr = HashManager(argon2_h, pbkdf2_h)

    h_argon2 = argon2_h.hash("pw-a")
    h_pbkdf2 = pbkdf2_h.hash("pw-p")
    h_interop_phc = h_argon2.removeprefix("argon2")

    pairs: list[tuple[str | bytes, str]] = [
        ("pw-a", h_argon2),
        ("pw-p", h_pbkdf2),
        ("pw-a", h_interop_phc),
        ("wrong", h_pbkdf2),
    ]
    assert mgr.verify_many(pairs) == [True, True, True, False]


def test_kdf_batch_enforces_memory_budget_and_timeout_cancel() -> None:
    mgr = HashManager(
        Argon2Hasher(time_cost=2, memory_cost=65536, parallelism=1),
        max_concurrency=4,
        max_memory_mb=100,
    )
    hashes = mgr.hash_many(["m1", "m2", "m3"])
    assert len(hashes) == 3
    assert mgr._pool_active_count == 0
    assert mgr._pool_memory_used_mb == pytest.approx(0.0)

    # Hold the sole slot on another thread and confirm cooperative timeout cancellation.
    busy = HashManager(PBKDF2Sha256Hasher(), max_concurrency=1, acquire_timeout=0.05)
    assert busy._limiter is not None
    permit = busy._limiter.acquire_blocking(1.0)
    try:
        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(busy.hash_many, ["a", "b", "c", "d"])
            with pytest.raises(TimeoutError, match="backpressure"):
                fut.result()
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0
    finally:
        permit.release()
    assert busy._pool_active_count == 0
    assert busy._pool_memory_used_mb == pytest.approx(0.0)


def test_fips_batch_routes_exclusively_through_hashlib(monkeypatch: pytest.MonkeyPatch) -> None:
    real_pbkdf2 = hashlib.pbkdf2_hmac
    hashlib_calls = 0

    def spy_pbkdf2(hash_name: str, password: bytes, salt: bytes, iterations: int, dklen: int | None = None) -> bytes:
        nonlocal hashlib_calls
        hashlib_calls += 1
        return real_pbkdf2(hash_name, password, salt, iterations, dklen=dklen)

    def boom(*args: object, **kwargs: object) -> object:
        raise AssertionError("FIPS PBKDF2 batch must NEVER enter Rust rayon batch helpers")

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", spy_pbkdf2)
    monkeypatch.setattr(manager_mod, "hash_many_pbkdf2", boom)
    monkeypatch.setattr(manager_mod, "verify_many_pbkdf2", boom)
    monkeypatch.setattr(hf_native, "hash_many_pbkdf2", boom)
    monkeypatch.setattr(hf_native, "verify_many_pbkdf2", boom)

    fips_mgr = HashManager.from_policy(PasswordHashPolicy.fips())
    hashes = fips_mgr.hash_many(["f1", "f2", "f3"])
    assert hashlib_calls == 3
    results = fips_mgr.verify_many([("f1", hashes[0]), ("f2", hashes[1]), ("wrong", hashes[2])])
    assert results == [True, True, False]
    assert hashlib_calls == 6

    # Direct hasher batch methods must also stay on hashlib.pbkdf2_hmac.
    direct = PBKDF2Sha256Hasher(backend="hashlib")
    d_hashes = direct.hash_many_bytes([b"d1", b"d2"])
    assert hashlib_calls == 8
    assert direct.verify_many_bytes([(b"d1", d_hashes[0]), (b"bad", d_hashes[1])]) == [True, False]
    assert hashlib_calls == 10


def test_subclassed_and_monkeypatched_kdf_batch_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    sub_hash_calls = 0
    sub_verify_calls = 0

    class _SubPBKDF2(PBKDF2Sha256Hasher):
        def hash(self, _string: str, /) -> str:
            nonlocal sub_hash_calls
            sub_hash_calls += 1
            return super().hash(_string)

        def verify(self, _string: str, _hashed_string: str, /) -> bool:
            nonlocal sub_verify_calls
            sub_verify_calls += 1
            return super().verify(_string, _hashed_string)

    def boom(*args: object, **kwargs: object) -> object:
        raise AssertionError("Subclassed/monkeypatched KDF must not be bypassed by native batch shortcut")

    monkeypatch.setattr(manager_mod, "hash_many_pbkdf2", boom)
    monkeypatch.setattr(manager_mod, "verify_many_pbkdf2", boom)

    sub_mgr = HashManager(_SubPBKDF2())
    sub_hashes = sub_mgr.hash_many(["s1", "s2"])
    assert sub_hash_calls == 2
    assert sub_mgr.verify_many([("s1", sub_hashes[0]), ("s2", sub_hashes[1])]) == [True, True]
    assert sub_verify_calls == 2

    # Monkeypatched instance method in __dict__ must also bypass native batch shortcut.
    plain = PBKDF2Sha256Hasher()
    orig_hash = plain.hash
    orig_verify = plain.verify
    mp_lock = threading.Lock()
    mp_hash_calls = 0
    mp_verify_calls = 0

    def spy_hash(s: str) -> str:
        nonlocal mp_hash_calls
        with mp_lock:
            mp_hash_calls += 1
        return orig_hash(s)

    def spy_verify(s: str, h: str) -> bool:
        nonlocal mp_verify_calls
        with mp_lock:
            mp_verify_calls += 1
        return orig_verify(s, h)

    plain.hash = spy_hash  # type: ignore[method-assign]
    plain.verify = spy_verify  # type: ignore[method-assign]
    mp_mgr = HashManager(plain)
    mp_hashes = mp_mgr.hash_many(["m1", "m2"])
    assert mp_hash_calls == 2
    assert mp_mgr.verify_many([("m1", mp_hashes[0]), ("wrong", mp_hashes[1])]) == [True, False]
    assert mp_verify_calls == 2


def test_peppered_hash_bytes_verify_bytes_and_mixed_verify_many_fallback() -> None:
    from hash_forge.hashers import Blake3Hasher

    old_kdf = HashManager(PBKDF2Sha256Hasher(), pepper=b"p0", pepper_id="v0")
    old_hash = old_kdf.hash_bytes(b"secret")
    assert old_hash.endswith("$pepper:v0")
    unpeppered_hash = PBKDF2Sha256Hasher().hash_bytes(b"secret")

    with HashManager(
        PBKDF2Sha256Hasher(),
        pepper=b"p1",
        pepper_id="v1",
        previous_peppers={"v0": b"p0"},
    ) as mgr:
        cur_bytes = mgr.hash_bytes(b"secret")
        cur_mv = mgr.hash_bytes(memoryview(b"secret"))
        assert cur_bytes.endswith("$pepper:v1")
        assert cur_mv.endswith("$pepper:v1")
        assert mgr.verify_bytes(b"secret", cur_bytes) is True
        assert mgr.verify("secret", cur_bytes) is True
        assert mgr.verify_bytes(b"secret", cur_mv) is True
        assert mgr.verify_bytes(b"secret", old_hash) is True
        assert mgr.verify_bytes(b"secret", unpeppered_hash) is True
        assert mgr.verify_bytes(b"wrong", cur_bytes) is False

        bhs = mgr.hash_many(["a", b"b", "c"])
        # Malformed entry forces sequential fallback across verify() and verify_bytes().
        assert mgr.verify_many([("a", bhs[0]), (b"b", bhs[1]), ("x", bhs[2]), ("a", "bad")]) == [
            True,
            True,
            False,
            False,
        ]

    with pytest.raises(ValueError, match="closed"):
        mgr.hash_bytes(b"secret")
    assert mgr.verify_bytes(b"secret", cur_bytes) is False

    # Same contract for fast digest hashers with rotating pepper.
    with HashManager(Blake3Hasher(), pepper=b"dp", pepper_id="d1") as dmgr:
        dhs = dmgr.hash_many(["a", b"b", "c"])
        assert dmgr.verify_bytes(b"b", dhs[1]) is True
        assert dmgr.verify_many([("a", dhs[0]), (b"b", dhs[1]), ("x", dhs[2]), ("a", "bad")]) == [
            True,
            True,
            False,
            False,
        ]

