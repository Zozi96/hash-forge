"""Ticket #41: hash_bytes/hash_file streaming and parallel batches."""

import os

import pytest

from hash_forge import HashManager
from hash_forge.hashers import Blake2Hasher, Blake3Hasher, Ripemd160Hasher, SHA3_256Hasher


@pytest.fixture(params=["blake3", "blake2", "sha3_256", "ripemd160"])
def manager(request: pytest.FixtureRequest) -> HashManager:
    return HashManager.from_algorithms(request.param)  # type: ignore[arg-type]


def test_hash_bytes_and_memoryview(manager: HashManager) -> None:
    hashed = manager.hash_bytes(b"\x00\xff binary \xfe")
    assert manager.verify_bytes(b"\x00\xff binary \xfe", hashed) is True
    assert manager.verify_bytes(b"other", hashed) is False
    hashed_mv = manager.hash_bytes(memoryview(b"abc"))
    assert manager.verify_bytes(memoryview(b"abc"), hashed_mv) is True


def test_hash_bytes_matches_hash_for_deterministic_digests() -> None:
    assert Blake3Hasher().hash_bytes(b"abc") == Blake3Hasher().hash("abc")
    assert Ripemd160Hasher().hash_bytes(b"abc") == Ripemd160Hasher().hash("abc")
    assert Blake2Hasher().hash_bytes(b"abc") == Blake2Hasher().hash("abc")


def test_hash_file_streaming(tmp_path: object, manager: HashManager) -> None:
    path = os.path.join(str(tmp_path), "data.bin")
    payload = os.urandom(3 * 1024 * 1024 + 123)
    with open(path, "wb") as handle:
        handle.write(payload)
    hashed = manager.hash_file(path)
    assert manager.verify_file(path, hashed) is True
    with open(path, "ab") as handle:
        handle.write(b"x")
    assert manager.verify_file(path, hashed) is False


def test_hash_file_matches_bytes_for_deterministic_digests(tmp_path: object) -> None:
    path = os.path.join(str(tmp_path), "data.bin")
    with open(path, "wb") as handle:
        handle.write(b"file-content" * 1000)
    assert Blake3Hasher().hash_file(path) == Blake3Hasher().hash_bytes(b"file-content" * 1000)


def test_hash_many_and_verify_many() -> None:
    manager = HashManager.from_algorithms("blake3")
    items = [f"item-{i}" for i in range(500)]
    hashes = manager.hash_many(items)
    assert len(hashes) == 500
    assert manager.verify_many(list(zip(items, hashes, strict=True))) == [True] * 500
    assert manager.hash_many([b"raw", "text"]) == [
        Blake3Hasher().hash("raw"),
        Blake3Hasher().hash("text"),
    ]


def test_sha3_file_salt_roundtrip(tmp_path: object) -> None:
    path = os.path.join(str(tmp_path), "data.bin")
    with open(path, "wb") as handle:
        handle.write(b"salted file")
    hasher = SHA3_256Hasher()
    hashed = hasher.hash_file(path)
    assert hashed.startswith("sha3_256$")
    assert hasher.verify_file(path, hashed) is True


def test_pathlike_file_hashing(tmp_path: object, manager: HashManager) -> None:
    from pathlib import Path

    path = Path(str(tmp_path)) / "pathlike.bin"
    path.write_bytes(b"pathlike streaming payload")
    hashed = manager.hash_file(path)
    assert manager.verify_file(path, hashed) is True


def test_blake2_keyed_sized_file_uses_native_streaming(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    from pathlib import Path

    def boom(*args: object, **kwargs: object) -> object:
        raise AssertionError("Blake2Hasher.hash_file must use native Rust streaming, not hashlib.blake2b")

    monkeypatch.setattr(hashlib, "blake2b", boom)
    path = Path(str(tmp_path)) / "b2.bin"
    payload = b"keyed streaming data " * 500
    path.write_bytes(payload)
    hasher = Blake2Hasher(key="secret", digest_size=32)
    hashed = hasher.hash_file(path)
    assert hashed == hasher.hash_bytes(payload)
    assert hasher.verify_file(path, hashed) is True


def test_parallel_verify_many_all_digests() -> None:
    for alg in ("blake3", "blake2", "sha3_256", "ripemd160"):
        mgr = HashManager.from_algorithms(alg)  # type: ignore[arg-type]
        items: list[str | bytes] = [f"item-{i}" for i in range(64)]
        hashes = mgr.hash_many(items)
        pairs = list(zip(items, hashes, strict=True))
        pairs.append(("tampered", hashes[0]))
        pairs.append(("bad", f"{alg}$INVALID"))
        assert mgr.verify_many(pairs) == [True] * 64 + [False, False]

