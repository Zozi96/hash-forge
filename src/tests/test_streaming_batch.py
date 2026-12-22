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
