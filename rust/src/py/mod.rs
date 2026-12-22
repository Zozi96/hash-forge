//! Thin PyO3 binding layer translating between Python and `crate::domain`.

use pyo3::exceptions::{PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyDict};
use zeroize::Zeroizing;

use crate::domain::error::CoreError;
use crate::domain::{digests, formats, interop, kdf, streaming};

mod batch;
pub(crate) mod limiter;
mod secrets;

const DETACH_THRESHOLD_BYTES: usize = 16 * 1024;

impl From<CoreError> for PyErr {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::PoolTimeout(_) => PyTimeoutError::new_err(err.to_string()),
            CoreError::Io(io_err) => PyErr::from(io_err),
            CoreError::UnsupportedAlgorithm(_)
            | CoreError::InvalidParameter(_)
            | CoreError::PasswordTooLong
            | CoreError::Crypto(_) => PyValueError::new_err(err.to_string()),
        }
    }
}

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
/// Releases the GIL for large buffers (>= 16 KiB).
#[pyfunction]
fn digest_bytes<'py>(
    py: Python<'py>,
    algorithm: &str,
    data: PyBackedBytes,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = if data.len() >= DETACH_THRESHOLD_BYTES {
        let alg = algorithm.to_string();
        py.detach(move || digests::digest_bytes_impl(&alg, &data))?
    } else {
        digests::digest_bytes_impl(algorithm, &data)?
    };
    Ok(PyBytes::new(py, &out))
}

/// BLAKE2b digest bytes with configurable key and digest size.
/// Releases the GIL for large buffers (>= 16 KiB).
#[pyfunction]
fn blake2b_digest<'py>(
    py: Python<'py>,
    data: PyBackedBytes,
    key: PyBackedBytes,
    digest_size: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = if data.len() >= DETACH_THRESHOLD_BYTES {
        py.detach(move || digests::blake2b_digest_impl(&data, &key, digest_size))?
    } else {
        digests::blake2b_digest_impl(&data, &key, digest_size)?
    };
    Ok(PyBytes::new(py, &out))
}

/// CSPRNG bytes from the OS.
#[pyfunction]
fn random_bytes<'py>(py: Python<'py>, n: usize) -> PyResult<Bound<'py, PyBytes>> {
    let out = digests::random_bytes_impl(n)?;
    Ok(PyBytes::new(py, &out))
}

/// Hash a file from disk with bounded memory (chunked / mmap). Always releases the GIL.
#[pyfunction]
fn hash_file<'py>(
    py: Python<'py>,
    algorithm: &str,
    path: &str,
    suffix: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let alg = algorithm.to_string();
    let path = path.to_string();
    let suffix = suffix.to_vec();
    let out = py.detach(move || streaming::hash_file_impl(&alg, &path, &suffix))?;
    Ok(PyBytes::new(py, &out))
}

/// Stream a file through BLAKE2b with arbitrary key and digest size. Always releases the GIL.
#[pyfunction]
fn hash_file_blake2b<'py>(
    py: Python<'py>,
    path: &str,
    key: &[u8],
    digest_size: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let path = path.to_string();
    let key = Zeroizing::new(key.to_vec());
    let out = py.detach(move || streaming::hash_file_blake2b_impl(&path, &key, digest_size))?;
    Ok(PyBytes::new(py, &out))
}

/// Parallel batch digest; zero-copy input via `PyBackedBytes`, releases the GIL once.
#[pyfunction]
fn hash_many_digest<'py>(
    py: Python<'py>,
    algorithm: &str,
    items: Vec<PyBackedBytes>,
) -> PyResult<Vec<Bound<'py, PyBytes>>> {
    let alg = algorithm.to_string();
    let raw = py.detach(move || streaming::hash_many_impl(&alg, &items))?;
    Ok(raw.into_iter().map(|b| PyBytes::new(py, &b)).collect())
}

/// Parallel batch BLAKE2b digest; releases the GIL once.
#[pyfunction]
fn hash_many_blake2b<'py>(
    py: Python<'py>,
    items: Vec<PyBackedBytes>,
    key: &[u8],
    digest_size: usize,
) -> PyResult<Vec<Bound<'py, PyBytes>>> {
    let key = Zeroizing::new(key.to_vec());
    let raw = py.detach(move || streaming::hash_many_blake2b_impl(&items, &key, digest_size))?;
    Ok(raw.into_iter().map(|b| PyBytes::new(py, &b)).collect())
}

/// Parallel batch salted digest (e.g. `sha3_256` / `sha3_512`); releases the GIL once.
#[pyfunction]
fn hash_many_salted_digest<'py>(
    py: Python<'py>,
    algorithm: &str,
    items: Vec<PyBackedBytes>,
    salt_len: usize,
) -> PyResult<Vec<(String, Bound<'py, PyBytes>)>> {
    let alg = algorithm.to_string();
    let raw = py.detach(move || streaming::hash_many_salted_impl(&alg, &items, salt_len))?;
    Ok(raw
        .into_iter()
        .map(|(salt, digest)| (salt, PyBytes::new(py, &digest)))
        .collect())
}

/// Parallel batch digest verification; releases the GIL once.
#[pyfunction]
fn verify_many_digest(
    py: Python<'_>,
    algorithm: &str,
    pairs: Vec<(PyBackedBytes, PyBackedBytes)>,
) -> PyResult<Vec<bool>> {
    let alg = algorithm.to_string();
    Ok(py.detach(move || streaming::verify_many_digest_impl(&alg, &pairs))?)
}

/// Parallel batch BLAKE2b verification; releases the GIL once.
#[pyfunction]
fn verify_many_blake2b(
    py: Python<'_>,
    pairs: Vec<(PyBackedBytes, PyBackedBytes)>,
    key: &[u8],
    digest_size: usize,
) -> PyResult<Vec<bool>> {
    let key = Zeroizing::new(key.to_vec());
    Ok(py.detach(move || streaming::verify_many_blake2b_impl(&pairs, &key, digest_size))?)
}

/// Parallel batch salted digest verification; releases the GIL once.
#[pyfunction]
fn verify_many_salted_digest(
    py: Python<'_>,
    algorithm: &str,
    triples: Vec<(PyBackedBytes, PyBackedBytes, PyBackedBytes)>,
) -> PyResult<Vec<bool>> {
    let alg = algorithm.to_string();
    Ok(py.detach(move || streaming::verify_many_salted_impl(&alg, &triples))?)
}

/// Argon2id hash; returns the PHC string. Releases the GIL.
#[pyfunction]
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
    let password = Zeroizing::new(password.to_vec());
    Ok(py.detach(move || {
        kdf::argon2_hash_impl(
            &password,
            time_cost,
            memory_cost,
            parallelism,
            hash_len,
            salt_len,
        )
    })?)
}

/// Argon2id verify against a PHC string with DoS cost caps. Releases the GIL.
#[pyfunction]
#[pyo3(signature = (password, phc, max_memory_cost=1048576, max_time_cost=64, max_parallelism=16))]
fn argon2_verify(
    py: Python<'_>,
    password: &[u8],
    phc: &str,
    max_memory_cost: u32,
    max_time_cost: u32,
    max_parallelism: u32,
) -> PyResult<bool> {
    let password = Zeroizing::new(password.to_vec());
    let phc = phc.to_string();
    Ok(py.detach(move || {
        kdf::argon2_verify_impl(
            &password,
            &phc,
            max_memory_cost,
            max_time_cost,
            max_parallelism,
        )
    })?)
}

/// Argon2id parameter/version comparison for rehash decisions.
#[pyfunction]
fn argon2_needs_rehash(
    phc: &str,
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_len: usize,
) -> PyResult<bool> {
    Ok(kdf::argon2_needs_rehash_impl(
        phc,
        time_cost,
        memory_cost,
        parallelism,
        hash_len,
    )?)
}

/// bcrypt hash; returns the `$2b$...` string. Releases the GIL.
#[pyfunction]
fn bcrypt_hash(py: Python<'_>, password: &[u8], cost: u32) -> PyResult<String> {
    let password = Zeroizing::new(password.to_vec());
    Ok(py.detach(move || kdf::bcrypt_hash_impl(&password, cost))?)
}

/// bcrypt verify. Releases the GIL.
#[pyfunction]
fn bcrypt_verify(py: Python<'_>, password: &[u8], hash: &str) -> PyResult<bool> {
    let password = Zeroizing::new(password.to_vec());
    let hash = hash.to_string();
    Ok(py.detach(move || kdf::bcrypt_verify_impl(&password, &hash))?)
}

/// HMAC-SHA256 returning lowercase hexadecimal digest string.
/// Releases the GIL for large payloads (>= 16 KiB).
#[pyfunction]
fn hmac_sha256_hex(py: Python<'_>, key: PyBackedBytes, data: PyBackedBytes) -> PyResult<String> {
    if data.len() >= DETACH_THRESHOLD_BYTES {
        let key_buf = Zeroizing::new(key.to_vec());
        Ok(py.detach(move || digests::hmac_sha256_hex_impl(&key_buf, &data))?)
    } else {
        Ok(digests::hmac_sha256_hex_impl(&key, &data)?)
    }
}

/// bcrypt_sha256 hash; SHA-256 ASCII-hex pre-hash + bcrypt in one GIL-free call.
#[pyfunction]
fn bcrypt_sha256_hash(py: Python<'_>, password: &[u8], cost: u32) -> PyResult<String> {
    let password = Zeroizing::new(password.to_vec());
    Ok(py.detach(move || kdf::bcrypt_sha256_hash_impl(&password, cost))?)
}

/// bcrypt_sha256 verify; SHA-256 ASCII-hex pre-hash + bcrypt in one GIL-free call.
#[pyfunction]
fn bcrypt_sha256_verify(py: Python<'_>, password: &[u8], hash: &str) -> PyResult<bool> {
    let password = Zeroizing::new(password.to_vec());
    let hash = hash.to_string();
    Ok(py.detach(move || kdf::bcrypt_sha256_verify_impl(&password, &hash))?)
}

/// scrypt key derivation. Releases the GIL.
#[pyfunction]
fn scrypt_derive<'py>(
    py: Python<'py>,
    password: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    dklen: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let password = Zeroizing::new(password.to_vec());
    let salt = salt.to_vec();
    let out = py.detach(move || kdf::scrypt_derive_impl(&password, &salt, n, r, p, dklen))?;
    Ok(PyBytes::new(py, &out))
}

/// PBKDF2-HMAC key derivation (`sha256`/`sha1`/`sha512`). Releases the GIL.
#[pyfunction]
fn pbkdf2_derive<'py>(
    py: Python<'py>,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    algorithm: &str,
    dklen: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let password = Zeroizing::new(password.to_vec());
    let salt = salt.to_vec();
    let algorithm = algorithm.to_string();
    let out = py
        .detach(move || kdf::pbkdf2_derive_impl(&password, &salt, iterations, &algorithm, dklen))?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn detect_interop_format(hashed: &str) -> Option<&'static str> {
    interop::detect_format(hashed)
}

#[pyfunction]
fn canonical_interop_algorithm(fmt: &str, hashed: &str) -> String {
    interop::canonical_interop_algorithm(fmt, hashed)
}

#[pyfunction]
fn inspect_interop<'py>(py: Python<'py>, hashed: &str) -> PyResult<Option<Bound<'py, PyDict>>> {
    let Some(info) = interop::inspect_interop(hashed) else {
        return Ok(None);
    };
    let dict = PyDict::new(py);
    dict.set_item("algorithm", info.algorithm)?;
    dict.set_item("format", info.format)?;
    if let Some(v) = info.memory_cost {
        dict.set_item("memory_cost", v)?;
    }
    if let Some(v) = info.time_cost {
        dict.set_item("time_cost", v)?;
    }
    if let Some(v) = info.parallelism {
        dict.set_item("parallelism", v)?;
    }
    if let Some(v) = info.work_factor {
        dict.set_item("work_factor", v)?;
    }
    if let Some(v) = info.block_size {
        dict.set_item("block_size", v)?;
    }
    if let Some(v) = info.rounds {
        dict.set_item("rounds", v)?;
    }
    if let Some(v) = info.iterations {
        dict.set_item("iterations", v)?;
    }
    Ok(Some(dict))
}

#[pyfunction]
#[allow(clippy::type_complexity)]
fn parse_interop_pbkdf2<'py>(
    py: Python<'py>,
    hashed: &str,
) -> Option<(String, u32, Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (alg, rounds, salt, expected) = interop::parse_interop_pbkdf2(hashed)?;
    Some((
        alg,
        rounds,
        PyBytes::new(py, &salt),
        PyBytes::new(py, &expected),
    ))
}

#[pyfunction]
#[pyo3(signature = (password, hashed, max_argon2_memory_cost=1048576, max_argon2_time_cost=64, max_argon2_parallelism=16))]
fn verify_interop(
    py: Python<'_>,
    password: &[u8],
    hashed: &str,
    max_argon2_memory_cost: u32,
    max_argon2_time_cost: u32,
    max_argon2_parallelism: u32,
) -> bool {
    let password = Zeroizing::new(password.to_vec());
    let hashed = hashed.to_string();
    py.detach(move || {
        interop::verify_interop(
            &password,
            &hashed,
            max_argon2_memory_cost,
            max_argon2_time_cost,
            max_argon2_parallelism,
        )
    })
}

#[pyfunction]
fn parse_builtin_hash<'py>(py: Python<'py>, hashed: &str) -> PyResult<Option<Bound<'py, PyDict>>> {
    let Some(info) = formats::parse_builtin_hash(hashed) else {
        return Ok(None);
    };
    let is_bcrypt = info.algorithm == "bcrypt" || info.algorithm == "bcrypt_sha256";
    let dict = PyDict::new(py);
    dict.set_item("algorithm", info.algorithm)?;
    if let Some(v) = info.memory_cost {
        dict.set_item("memory_cost", v)?;
    }
    if let Some(v) = info.time_cost {
        dict.set_item("time_cost", v)?;
    }
    if let Some(v) = info.parallelism {
        dict.set_item("parallelism", v)?;
    }
    if is_bcrypt {
        dict.set_item("rounds", info.rounds)?;
    } else if let Some(v) = info.rounds {
        dict.set_item("rounds", v)?;
    }
    if let Some(v) = info.iterations {
        dict.set_item("iterations", v)?;
    }
    if let Some(v) = info.work_factor {
        dict.set_item("work_factor", v)?;
    }
    if let Some(v) = info.block_size {
        dict.set_item("block_size", v)?;
    }
    if let Some(v) = info.digest_size {
        dict.set_item("digest_size", v)?;
    }
    if let Some(v) = info.salt {
        dict.set_item("salt", v)?;
    }
    if let Some(v) = info.hash {
        dict.set_item("hash", v)?;
    }
    if let Some(v) = info.hashed_val {
        dict.set_item("hashed_val", v)?;
    }
    Ok(Some(dict))
}

#[pyfunction]
fn scrypt_hash(
    py: Python<'_>,
    password: &[u8],
    work_factor: u64,
    block_size: u32,
    parallelism: u32,
    dklen: usize,
    salt_len: usize,
) -> PyResult<String> {
    let password = Zeroizing::new(password.to_vec());
    Ok(py.detach(move || {
        formats::scrypt_hash_formatted(
            &password,
            work_factor,
            block_size,
            parallelism,
            dklen,
            salt_len,
        )
    })?)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn scrypt_verify(
    py: Python<'_>,
    password: &[u8],
    hashed: &str,
    min_n: u64,
    min_r: u32,
    min_p: u32,
    max_n: u64,
    max_r: u32,
    max_p: u32,
    default_dklen: usize,
) -> bool {
    let password = Zeroizing::new(password.to_vec());
    let hashed = hashed.to_string();
    py.detach(move || {
        formats::scrypt_verify_formatted(
            &password,
            &hashed,
            min_n,
            min_r,
            min_p,
            max_n,
            max_r,
            max_p,
            default_dklen,
        )
    })
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn scrypt_needs_rehash(
    hashed: &str,
    work_factor: u64,
    block_size: u32,
    parallelism: u32,
    min_n: u64,
    min_r: u32,
    min_p: u32,
    max_n: u64,
    max_r: u32,
    max_p: u32,
) -> bool {
    formats::scrypt_needs_rehash_formatted(
        hashed,
        work_factor,
        block_size,
        parallelism,
        min_n,
        min_r,
        min_p,
        max_n,
        max_r,
        max_p,
    )
}

#[pyfunction]
fn estimate_hash_memory_mb(hashed: &str) -> Option<f64> {
    formats::estimate_hash_memory_mb(hashed)
}

pub fn register_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(native_version, m)?)?;
    m.add_function(wrap_pyfunction!(constant_time_eq, m)?)?;
    m.add_function(wrap_pyfunction!(digest_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(blake2b_digest, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256_hex, m)?)?;
    m.add_function(wrap_pyfunction!(random_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(hash_file, m)?)?;
    m.add_function(wrap_pyfunction!(hash_file_blake2b, m)?)?;
    m.add_function(wrap_pyfunction!(hash_many_digest, m)?)?;
    m.add_function(wrap_pyfunction!(hash_many_blake2b, m)?)?;
    m.add_function(wrap_pyfunction!(hash_many_salted_digest, m)?)?;
    m.add_function(wrap_pyfunction!(verify_many_digest, m)?)?;
    m.add_function(wrap_pyfunction!(verify_many_blake2b, m)?)?;
    m.add_function(wrap_pyfunction!(verify_many_salted_digest, m)?)?;
    m.add_function(wrap_pyfunction!(argon2_hash, m)?)?;
    m.add_function(wrap_pyfunction!(argon2_verify, m)?)?;
    m.add_function(wrap_pyfunction!(argon2_needs_rehash, m)?)?;
    m.add_function(wrap_pyfunction!(bcrypt_hash, m)?)?;
    m.add_function(wrap_pyfunction!(bcrypt_verify, m)?)?;
    m.add_function(wrap_pyfunction!(bcrypt_sha256_hash, m)?)?;
    m.add_function(wrap_pyfunction!(bcrypt_sha256_verify, m)?)?;
    m.add_function(wrap_pyfunction!(scrypt_derive, m)?)?;
    m.add_function(wrap_pyfunction!(pbkdf2_derive, m)?)?;
    m.add_function(wrap_pyfunction!(detect_interop_format, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_interop_algorithm, m)?)?;
    m.add_function(wrap_pyfunction!(inspect_interop, m)?)?;
    m.add_function(wrap_pyfunction!(parse_interop_pbkdf2, m)?)?;
    m.add_function(wrap_pyfunction!(verify_interop, m)?)?;
    m.add_function(wrap_pyfunction!(parse_builtin_hash, m)?)?;
    m.add_function(wrap_pyfunction!(scrypt_hash, m)?)?;
    m.add_function(wrap_pyfunction!(scrypt_verify, m)?)?;
    m.add_function(wrap_pyfunction!(scrypt_needs_rehash, m)?)?;
    m.add_function(wrap_pyfunction!(estimate_hash_memory_mb, m)?)?;
    m.add_class::<secrets::NativePepperRing>()?;
    m.add_class::<secrets::NativeBlake2Key>()?;
    m.add_class::<limiter::NativeResourceLimiter>()?;
    m.add_class::<limiter::NativeBudgetPermit>()?;
    m.add_function(wrap_pyfunction!(batch::hash_many_argon2, m)?)?;
    m.add_function(wrap_pyfunction!(batch::verify_many_argon2, m)?)?;
    m.add_function(wrap_pyfunction!(batch::hash_many_bcrypt, m)?)?;
    m.add_function(wrap_pyfunction!(batch::verify_many_bcrypt, m)?)?;
    m.add_function(wrap_pyfunction!(batch::hash_many_scrypt, m)?)?;
    m.add_function(wrap_pyfunction!(batch::verify_many_scrypt, m)?)?;
    m.add_function(wrap_pyfunction!(batch::hash_many_pbkdf2, m)?)?;
    m.add_function(wrap_pyfunction!(batch::verify_many_pbkdf2, m)?)?;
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
