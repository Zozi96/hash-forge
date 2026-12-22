"""Smoke tests for the native Rust core (ticket #39)."""

from hash_forge import _native


def test_native_imports_and_reports_version() -> None:
    assert _native.native_version().startswith("4.")


def test_native_constant_time_eq() -> None:
    assert _native.constant_time_eq(b"abc", b"abc") is True
    assert _native.constant_time_eq(b"abc", b"abd") is False
    assert _native.constant_time_eq(b"abc", b"abcd") is False
