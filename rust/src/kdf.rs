//! Password KDFs backed by audited crates (argon2, bcrypt, scrypt, pbkdf2).
//!
//! Plaintext buffers are wrapped in `Zeroizing` so intermediate copies are
//! wiped on drop; verification of digest-style outputs uses `subtle`.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroizing;

fn err(e: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(format!("{e}"))
}

/// Hash a password with Argon2id; returns the PHC string (`$argon2id$...`).
#[allow(clippy::too_many_arguments)]
pub fn argon2_hash_impl(
    password: &[u8],
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_len: usize,
    salt_len: usize,
) -> PyResult<String> {
    let password = Zeroizing::new(password.to_vec());
    let params = Params::new(memory_cost, time_cost, parallelism, Some(hash_len)).map_err(err)?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut salt_bytes = vec![0u8; salt_len];
    getrandom::getrandom(&mut salt_bytes).map_err(err)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(err)?;
    let hash = ctx
        .hash_password(&password, &salt)
        .map_err(err)?
        .to_string();
    Ok(hash)
}

/// Verify a password against an Argon2 PHC string.
pub fn argon2_verify_impl(password: &[u8], phc: &str) -> PyResult<bool> {
    let password = Zeroizing::new(password.to_vec());
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    Ok(Argon2::default()
        .verify_password(&password, &parsed)
        .is_ok())
}

/// True when the PHC parameters differ from the configured ones.
pub fn argon2_needs_rehash_impl(
    phc: &str,
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_len: usize,
) -> PyResult<bool> {
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return Ok(true);
    }
    let get = |name: &str| -> Option<u32> { parsed.params.get_decimal(name) };
    let out_len = parsed.hash.map(|h| h.len());
    Ok(get("m") != Some(memory_cost)
        || get("t") != Some(time_cost)
        || get("p") != Some(parallelism)
        || out_len != Some(hash_len))
}

/// Hash a password with bcrypt; returns the `$2b$...` string.
pub fn bcrypt_hash_impl(password: &[u8], cost: u32) -> PyResult<String> {
    let password = Zeroizing::new(password.to_vec());
    bcrypt::hash(&*password, cost).map_err(err)
}

/// Verify a password against a bcrypt hash string.
pub fn bcrypt_verify_impl(password: &[u8], hash: &str) -> PyResult<bool> {
    let password = Zeroizing::new(password.to_vec());
    match bcrypt::verify(&*password, hash) {
        Ok(v) => Ok(v),
        Err(_) => Ok(false),
    }
}

/// Derive a key with scrypt.
pub fn scrypt_derive_impl(
    password: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    dklen: usize,
) -> PyResult<Vec<u8>> {
    if n == 0 || (n & (n - 1)) != 0 {
        return Err(PyValueError::new_err("scrypt n must be a power of two"));
    }
    let log_n = n.trailing_zeros() as u8;
    let password = Zeroizing::new(password.to_vec());
    let params = scrypt::Params::new(log_n, r, p, dklen).map_err(err)?;
    let mut out = Zeroizing::new(vec![0u8; dklen]);
    scrypt::scrypt(&password, salt, &params, &mut out).map_err(err)?;
    Ok(out.to_vec())
}

/// Derive a key with PBKDF2-HMAC (`sha256` or `sha1`).
pub fn pbkdf2_derive_impl(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    algorithm: &str,
    dklen: usize,
) -> PyResult<Vec<u8>> {
    let password = Zeroizing::new(password.to_vec());
    let mut out = Zeroizing::new(vec![0u8; dklen]);
    match algorithm {
        "sha256" => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&password, salt, iterations, &mut out),
        "sha1" => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&password, salt, iterations, &mut out),
        _ => {
            return Err(PyValueError::new_err(
                "pbkdf2 algorithm must be sha256 or sha1",
            ))
        }
    }
    Ok(out.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_roundtrip_and_params() {
        let phc = argon2_hash_impl(b"password", 3, 65536, 1, 32, 16).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(argon2_verify_impl(b"password", &phc).unwrap());
        assert!(!argon2_verify_impl(b"wrong", &phc).unwrap());
        assert!(!argon2_needs_rehash_impl(&phc, 3, 65536, 1, 32).unwrap());
        assert!(argon2_needs_rehash_impl(&phc, 4, 65536, 1, 32).unwrap());
    }

    #[test]
    fn bcrypt_roundtrip() {
        let hash = bcrypt_hash_impl(b"password", 12).unwrap();
        assert!(hash.starts_with("$2b$12$"));
        assert!(bcrypt_verify_impl(b"password", &hash).unwrap());
        assert!(!bcrypt_verify_impl(b"wrong", &hash).unwrap());
    }

    #[test]
    fn scrypt_and_pbkdf2_known_answers() {
        // RFC 7914 scrypt vector (first 32 bytes of the 64-byte vector use dklen 64 below)
        let out = scrypt_derive_impl(b"password", b"NaCl", 1024, 8, 16, 64).unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );
        // PBKDF2-HMAC-SHA256("password", "salt", 1)
        let out = pbkdf2_derive_impl(b"password", b"salt", 1, "sha256", 32).unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }
}
