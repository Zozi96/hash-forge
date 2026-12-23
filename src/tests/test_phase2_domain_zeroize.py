"""Tickets #51, #52, #53: pure-Rust domain, native interop/formats, and Zeroizing secret containers."""

from __future__ import annotations

from pathlib import Path

import pytest

from hash_forge import HashManager
from hash_forge.core import async_manager
from hash_forge.hashers import (
    Argon2Hasher,
    BCryptHasher,
    BCryptSha256Hasher,
    Blake2Hasher,
    PBKDF2Sha1Hasher,
    PBKDF2Sha256Hasher,
    ScryptHasher,
)
from hash_forge.interop import detect_format
from hash_forge.native import NativeBlake2Key, NativePepperRing

PASSWORD = "correct horse battery staple"


def test_interop_and_async_manager_have_no_regex_or_base64() -> None:
    from hash_forge import interop

    interop_src = Path(interop.__file__).read_text(encoding="utf-8")
    assert "import re" not in interop_src
    assert "import base64" not in interop_src
    assert "import binascii" not in interop_src

    async_src = Path(async_manager.__file__).read_text(encoding="utf-8")
    assert "import re" not in async_src


def test_native_pepper_ring_lifecycle_and_validation() -> None:
    with pytest.raises(ValueError):
        NativePepperRing("bad$id", b"secret")
    with pytest.raises(ValueError):
        NativePepperRing("v1", b"")

    ring = NativePepperRing("v2", b"new-pepper", {"v1": b"old-pepper"})
    assert ring.has_pepper is True
    assert ring.pepper_id == "v2"
    assert ring.previous_pepper_ids == ["v1"]
    assert ring.is_closed is False

    cur = ring.apply_current(PASSWORD.encode())
    old = ring.apply_for("v1", PASSWORD.encode())
    assert old is not None and cur != old
    assert ring.apply_for("missing", PASSWORD.encode()) is None
    assert ring.apply_many_current([PASSWORD.encode(), b"other"])[0] == cur

    ring.close()
    assert ring.is_closed is True
    assert ring.has_pepper is False
    assert not hasattr(ring, "pepper_bytes")
    assert not hasattr(ring, "previous_peppers_bytes")
    with pytest.raises(ValueError, match="closed"):
        ring.apply_current(PASSWORD.encode())


def test_native_blake2_key_lifecycle_and_blake2_hasher() -> None:
    with pytest.raises(ValueError):
        NativeBlake2Key(b"x" * 65)

    with Blake2Hasher(key="super-secret", digest_size=32) as hasher:
        assert not hasattr(hasher, "key")
        assert not hasattr(hasher._native_key, "key_bytes")
        assert hasher.has_key is True
        assert hasher.key_len == len("super-secret")
        hashed = hasher.hash(PASSWORD)
        assert hasher.verify(PASSWORD, hashed) is True
        # Replacing key wipes old key and updates digest behavior.
        hasher.rotate_key("rotated-secret")
        assert hasher.has_key is True
        assert hasher.key_len == len("rotated-secret")
        assert hasher.verify(PASSWORD, hashed) is False
        hashed2 = hasher.hash(PASSWORD)
        assert hasher.verify(PASSWORD, hashed2) is True

    assert hasher.has_key is False
    assert hasher.key_len == 0
    with pytest.raises(ValueError, match="closed"):
        hasher.hash(PASSWORD)


def test_hash_manager_close_wipes_pepper_ring() -> None:
    with HashManager(PBKDF2Sha256Hasher(), pepper=b"p1", pepper_id="v1") as mgr:
        assert mgr.has_pepper is True
        assert not hasattr(mgr, "pepper")
        assert not hasattr(mgr, "previous_peppers")
        hashed = mgr.hash(PASSWORD)
        assert mgr.verify(PASSWORD, hashed) is True

    assert mgr.has_pepper is False
    assert mgr.previous_pepper_ids == frozenset()
    assert mgr.verify(PASSWORD, hashed) is False
    with pytest.raises(ValueError, match="closed"):
        mgr.hash(PASSWORD)
    with pytest.raises(ValueError, match="closed"):
        mgr.hash_many([PASSWORD])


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
def test_atomic_pepper_hash_matches_verify(hasher_factory) -> None:  # type: ignore[no-untyped-def]
    hasher = hasher_factory()
    manager = HashManager(hasher, pepper=b"atomic-pepper", pepper_id="k1")
    hashed = manager.hash(PASSWORD)
    assert hashed.startswith(f"{hasher.algorithm}$")
    assert hashed.endswith("$pepper:k1")
    assert manager.verify(PASSWORD, hashed) is True
    assert manager.verify("wrong", hashed) is False


def test_atomic_pepper_path_respects_monkeypatch_and_subclass() -> None:
    # 1. Instance override in __dict__ must not be bypassed by atomic fast path.
    hasher = PBKDF2Sha256Hasher()
    calls = 0
    orig_hash = hasher.hash

    def spy_hash(string: str) -> str:
        nonlocal calls
        calls += 1
        return orig_hash(string)

    hasher.hash = spy_hash  # type: ignore[method-assign]
    mgr = HashManager(hasher, pepper=b"pep", pepper_id="v1")
    hashed = mgr.hash(PASSWORD)
    assert calls == 1
    assert mgr.verify(PASSWORD, hashed) is True

    # 2. Subclass must not be bypassed by atomic fast path.
    sub_calls = 0

    class _SubPBKDF2(PBKDF2Sha256Hasher):
        def hash(self, _string: str, /) -> str:
            nonlocal sub_calls
            sub_calls += 1
            return super().hash(_string)

    sub_mgr = HashManager(_SubPBKDF2(), pepper=b"pep", pepper_id="v1")
    sub_hashed = sub_mgr.hash(PASSWORD)
    assert sub_calls == 1
    assert sub_mgr.verify(PASSWORD, sub_hashed) is True


def test_detect_format_native_edge_cases() -> None:
    assert detect_format("pbkdf2_sha256$150000$" + "a" * 32 + "$" + "0" * 64) is None
    assert detect_format("pbkdf2_sha256$600000$seasalt123456$42R0q1F+MWrR9IXMZCiI4MLhqGPdszjjHtGum2SKIq0=") == (
        "django_pbkdf2_sha256"
    )
    assert detect_format("not-a-hash") is None
