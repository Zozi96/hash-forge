"""Smoke tests for the native Rust core (ticket #39)."""

from pathlib import Path

from hash_forge import _native


def test_native_imports_and_reports_version() -> None:
    assert _native.native_version().startswith("5.")


def test_native_constant_time_eq() -> None:
    assert _native.constant_time_eq(b"abc", b"abc") is True
    assert _native.constant_time_eq(b"abc", b"abd") is False
    assert _native.constant_time_eq(b"abc", b"abcd") is False


def test_native_returns_real_python_bytes(tmp_path: Path) -> None:
    file_path = tmp_path / "payload.bin"
    file_path.write_bytes(b"hello native bytes")

    assert isinstance(_native.digest_bytes("blake3", b"abc"), bytes)
    assert isinstance(_native.blake2b_digest(b"abc", b"key", 32), bytes)
    assert isinstance(_native.random_bytes(16), bytes)
    assert isinstance(_native.hash_file("blake3", str(file_path), b""), bytes)
    assert isinstance(_native.hash_file_blake2b(str(file_path), b"key", 32), bytes)

    batch_digest = _native.hash_many_digest("blake3", [b"a", b"b"])
    assert all(isinstance(item, bytes) for item in batch_digest)

    batch_b2 = _native.hash_many_blake2b([b"a", b"b"], b"key", 32)
    assert all(isinstance(item, bytes) for item in batch_b2)

    batch_salted = _native.hash_many_salted_digest("sha3_256", [b"a", b"b"], 16)
    assert all(isinstance(salt, str) and isinstance(digest, bytes) for salt, digest in batch_salted)

    assert isinstance(_native.scrypt_derive(b"pw", b"salt", 1024, 8, 1, 32), bytes)
    assert isinstance(_native.pbkdf2_derive(b"pw", b"salt", 1, "sha256", 32), bytes)


def test_native_is_mandatory_and_legacy_loader_apis_removed() -> None:
    from hash_forge import native
    from hash_forge.core import protocols

    assert not hasattr(native, "NATIVE_AVAILABLE")
    assert not hasattr(native, "native_available")
    assert not hasattr(protocols, "EXTRA_BY_MODULE")
    assert not hasattr(protocols.PHasher, "load_library")
    assert not hasattr(protocols.PHasher, "library_module")

    native_source = Path(native.__file__).read_text(encoding="utf-8")
    assert "importlib.import_module" not in native_source
    assert "Crypto.Hash.RIPEMD160" not in native_source

