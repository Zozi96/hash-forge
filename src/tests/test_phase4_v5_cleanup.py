"""Ticket #56: v5.0.0 breaking cleanup, strict secret encapsulation, and legacy removal checks."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

import hash_forge
from hash_forge import HashManager, UnsupportedAlgorithmError, _native, hashers, native
from hash_forge.core import factory, protocols
from hash_forge.hashers import (
    Blake2Hasher,
    PBKDF2Sha1Hasher,
    PBKDF2Sha256Hasher,
    Ripemd160Hasher,
)
from hash_forge.native import NativeBlake2Key, NativePepperRing

ROOT = Path(__file__).resolve().parents[2]


def test_version_and_pyproject_extras_cleaned() -> None:
    assert hash_forge.__version__ == "5.0.0"
    assert _native.native_version() == "5.0.0"

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extras = pyproject["project"]["optional-dependencies"]
    for removed in ("bcrypt", "argon2", "crypto", "blake3"):
        assert removed not in extras
    assert "docs" in extras


def test_deprecated_loader_and_whirlpool_apis_removed() -> None:
    assert not hasattr(native, "NATIVE_AVAILABLE")
    assert not hasattr(native, "native_available")
    assert not hasattr(protocols, "EXTRA_BY_MODULE")
    assert not hasattr(protocols.PHasher, "library_module")
    assert not hasattr(protocols.PHasher, "load_library")
    assert not hasattr(PBKDF2Sha256Hasher, "digest")
    assert not hasattr(PBKDF2Sha1Hasher, "digest")
    assert not hasattr(hashers, "WhirlpoolHasher")


def test_legacy_factory_aliases_and_whirlpool_rejected_while_stored_prefixes_verify() -> None:
    for removed_alg in ("whirlpool", "blake2b", "RIPEMD-160"):
        with pytest.raises(UnsupportedAlgorithmError):
            factory.HasherFactory.create(removed_alg)  # type: ignore[arg-type]

    # Existing stored wire-format prefixes continue to verify and flag needs_rehash().
    b2 = Blake2Hasher()
    legacy_b2 = b2.hash("payload").replace("blake2$", "blake2b$", 1)
    assert b2.verify("payload", legacy_b2) is True
    assert b2.needs_rehash(legacy_b2) is True

    r160 = Ripemd160Hasher()
    legacy_r160 = r160.hash("payload").replace("ripemd160$", "RIPEMD-160$", 1)
    assert r160.verify("payload", legacy_r160) is True
    assert r160.needs_rehash(legacy_r160) is True


def test_secrets_are_strictly_encapsulated_in_rust() -> None:
    with HashManager(
        PBKDF2Sha256Hasher(),
        pepper=b"active",
        pepper_id="v2",
        previous_peppers={"v1": b"retired"},
    ) as mgr:
        assert mgr.has_pepper is True
        assert mgr.pepper_id == "v2"
        assert mgr.previous_pepper_ids == frozenset({"v1"})
        for forbidden in ("pepper", "previous_peppers", "_pepper_for"):
            assert not hasattr(mgr, forbidden)

    ring = NativePepperRing("v1", b"secret")
    assert not hasattr(ring, "pepper_bytes")
    assert not hasattr(ring, "previous_peppers_bytes")
    ring.close()

    with Blake2Hasher(key=b"binary-secret", digest_size=32) as b2:
        assert not hasattr(b2, "key")
        assert b2.has_key is True
        assert b2.key_len == len(b"binary-secret")
        h1 = b2.hash("msg")
        b2.rotate_key("new-key")
        assert b2.key_len == len("new-key")
        assert b2.verify("msg", h1) is False
        h2 = b2.hash("msg")
        assert b2.verify("msg", h2) is True
    assert b2.has_key is False
    assert b2.key_len == 0

    raw_key = NativeBlake2Key(b"k")
    assert not hasattr(raw_key, "key_bytes")
    raw_key.close()
