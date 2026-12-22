#![allow(clippy::useless_conversion)]
//! Native Rust core for hash-forge, exposed to Python as `hash_forge._native`.
//!
//! Only audited crates are used for cryptography; no primitives are
//! implemented from scratch in this crate.

mod digests;
mod streaming;

use pyo3::prelude::*;

/// Return the native core version string.
#[pyfunction]
fn native_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Constant-time equality check for byte strings (via `subtle`).
#[pyfunction]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// Raw digest bytes for `algorithm` over `data`.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn digest_bytes(algorithm: &str, data: &[u8]) -> PyResult<Vec<u8>> {
    digests::digest_bytes_impl(algorithm, data)
}

/// BLAKE2b digest bytes with configurable key and digest size.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn blake2b_digest(data: &[u8], key: &[u8], digest_size: usize) -> PyResult<Vec<u8>> {
    digests::blake2b_digest_impl(data, key, digest_size)
}

/// CSPRNG bytes from the OS.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn random_bytes(n: usize) -> PyResult<Vec<u8>> {
    digests::random_bytes_impl(n)
}

/// Hash a file from disk with bounded memory (chunked / mmap).
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn hash_file(algorithm: &str, path: &str, suffix: &[u8]) -> PyResult<Vec<u8>> {
    streaming::hash_file_impl(algorithm, path, suffix)
}

/// Parallel batch digest; releases the GIL for the whole batch.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn hash_many_digest(
    py: Python<'_>,
    algorithm: &str,
    items: Vec<Vec<u8>>,
) -> PyResult<Vec<Vec<u8>>> {
    py.detach(|| streaming::hash_many_impl(algorithm, &items))
}

/// Parallel batch BLAKE2b digest; releases the GIL for the whole batch.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn hash_many_blake2b(
    py: Python<'_>,
    items: Vec<Vec<u8>>,
    key: &[u8],
    digest_size: usize,
) -> PyResult<Vec<Vec<u8>>> {
    py.detach(|| streaming::hash_many_blake2b_impl(&items, key, digest_size))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(native_version, m)?)?;
    m.add_function(wrap_pyfunction!(constant_time_eq, m)?)?;
    m.add_function(wrap_pyfunction!(digest_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(blake2b_digest, m)?)?;
    m.add_function(wrap_pyfunction!(random_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(hash_file, m)?)?;
    m.add_function(wrap_pyfunction!(hash_many_digest, m)?)?;
    m.add_function(wrap_pyfunction!(hash_many_blake2b, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_v4() {
        assert!(native_version().starts_with("4."));
    }

    #[test]
    fn ct_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
