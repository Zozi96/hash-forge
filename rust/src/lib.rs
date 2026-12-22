#![allow(clippy::useless_conversion)]
//! Native Rust core for hash-forge, exposed to Python as `hash_forge._native`.
//!
//! Only audited crates are used for cryptography; no primitives are
//! implemented from scratch in this crate.

mod digests;
mod kdf;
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

/// Argon2id hash; returns the PHC string. Releases the GIL.
#[pyfunction]
#[allow(clippy::useless_conversion)]
#[allow(clippy::too_many_arguments)]
fn argon2_hash(
    py: Python<'_>,
    password: &[u8],
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_len: usize,
    salt_len: usize,
) -> PyResult<String> {
    let password = password.to_vec();
    py.detach(move || {
        kdf::argon2_hash_impl(
            &password,
            time_cost,
            memory_cost,
            parallelism,
            hash_len,
            salt_len,
        )
    })
}

/// Argon2id verify against a PHC string. Releases the GIL.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn argon2_verify(py: Python<'_>, password: &[u8], phc: &str) -> PyResult<bool> {
    let password = password.to_vec();
    let phc = phc.to_string();
    py.detach(move || kdf::argon2_verify_impl(&password, &phc))
}

/// Argon2id parameter comparison for rehash decisions.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn argon2_needs_rehash(
    phc: &str,
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_len: usize,
) -> PyResult<bool> {
    kdf::argon2_needs_rehash_impl(phc, time_cost, memory_cost, parallelism, hash_len)
}

/// bcrypt hash; returns the `$2b$...` string. Releases the GIL.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn bcrypt_hash(py: Python<'_>, password: &[u8], cost: u32) -> PyResult<String> {
    let password = password.to_vec();
    py.detach(move || kdf::bcrypt_hash_impl(&password, cost))
}

/// bcrypt verify. Releases the GIL.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn bcrypt_verify(py: Python<'_>, password: &[u8], hash: &str) -> PyResult<bool> {
    let password = password.to_vec();
    let hash = hash.to_string();
    py.detach(move || kdf::bcrypt_verify_impl(&password, &hash))
}

/// scrypt key derivation. Releases the GIL.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn scrypt_derive(
    py: Python<'_>,
    password: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    dklen: usize,
) -> PyResult<Vec<u8>> {
    let password = password.to_vec();
    let salt = salt.to_vec();
    py.detach(move || kdf::scrypt_derive_impl(&password, &salt, n, r, p, dklen))
}

/// PBKDF2-HMAC key derivation (`sha256`/`sha1`). Releases the GIL.
#[pyfunction]
#[allow(clippy::useless_conversion)]
fn pbkdf2_derive(
    py: Python<'_>,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    algorithm: &str,
    dklen: usize,
) -> PyResult<Vec<u8>> {
    let password = password.to_vec();
    let salt = salt.to_vec();
    let algorithm = algorithm.to_string();
    py.detach(move || kdf::pbkdf2_derive_impl(&password, &salt, iterations, &algorithm, dklen))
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
    m.add_function(wrap_pyfunction!(argon2_hash, m)?)?;
    m.add_function(wrap_pyfunction!(argon2_verify, m)?)?;
    m.add_function(wrap_pyfunction!(argon2_needs_rehash, m)?)?;
    m.add_function(wrap_pyfunction!(bcrypt_hash, m)?)?;
    m.add_function(wrap_pyfunction!(bcrypt_verify, m)?)?;
    m.add_function(wrap_pyfunction!(scrypt_derive, m)?)?;
    m.add_function(wrap_pyfunction!(pbkdf2_derive, m)?)?;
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
