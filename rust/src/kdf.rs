//! Password KDFs backed by audited crates (argon2, bcrypt, scrypt, pbkdf2).
//!
//! Callers in `lib.rs` wrap plaintext password buffers in `Zeroizing<Vec<u8>>`
//! once before releasing the GIL; functions here borrow `&[u8]` without
//! creating unzeroized intermediate copies.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroizing;

const MAX_BCRYPT_PASSWORD_BYTES: usize = 72;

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
    let params = Params::new(memory_cost, time_cost, parallelism, Some(hash_len)).map_err(err)?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut salt_bytes = vec![0u8; salt_len];
    getrandom::fill(&mut salt_bytes).map_err(err)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(err)?;
    let hash = ctx.hash_password(password, &salt).map_err(err)?.to_string();
    Ok(hash)
}

/// Verify a password against an Argon2 PHC string, enforcing DoS cost caps
/// before allocating Argon2 memory.
pub fn argon2_verify_impl(
    password: &[u8],
    phc: &str,
    max_memory_cost: u32,
    max_time_cost: u32,
    max_parallelism: u32,
) -> PyResult<bool> {
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let (Some(m), Some(t), Some(p)) = (
        parsed.params.get_decimal("m"),
        parsed.params.get_decimal("t"),
        parsed.params.get_decimal("p"),
    ) else {
        return Ok(false);
    };
    if m == 0 || t == 0 || p == 0 || m > max_memory_cost || t > max_time_cost || p > max_parallelism
    {
        return Ok(false);
    }
    Ok(Argon2::default().verify_password(password, &parsed).is_ok())
}

/// True when the PHC algorithm, version, or parameters differ from the configured ones.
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
    if parsed.version != Some(Version::V0x13 as u32) {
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
/// Rejects passwords longer than 72 bytes to match PyCA `bcrypt==5.0.0` parity
/// and prevent silent truncation.
pub fn bcrypt_hash_impl(password: &[u8], cost: u32) -> PyResult<String> {
    if password.len() > MAX_BCRYPT_PASSWORD_BYTES {
        return Err(PyValueError::new_err(
            "bcrypt password cannot be longer than 72 bytes; use bcrypt_sha256 for longer passwords",
        ));
    }
    bcrypt::hash(password, cost).map_err(err)
}

/// Verify a password against a bcrypt hash string.
/// Rejects passwords longer than 72 bytes instead of silently truncating.
pub fn bcrypt_verify_impl(password: &[u8], hash: &str) -> PyResult<bool> {
    if password.len() > MAX_BCRYPT_PASSWORD_BYTES {
        return Ok(false);
    }
    match bcrypt::verify(password, hash) {
        Ok(v) => Ok(v),
        Err(_) => Ok(false),
    }
}

/// Compute lowercase ASCII-hex SHA-256 pre-hash into a zeroized 64-byte buffer.
fn sha256_hex_bytes(data: &[u8]) -> Zeroizing<[u8; 64]> {
    use digest::Digest;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let sum_bytes: [u8; 32] = sha2::Sha256::digest(data).into();
    let sum = Zeroizing::new(sum_bytes);
    let mut out = Zeroizing::new([0u8; 64]);
    for (i, &b) in sum.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Hash a password with bcrypt after SHA-256 ASCII-hex pre-hashing (`bcrypt_sha256`).
/// Accepts passwords of arbitrary length because the 64-byte hex pre-hash is <= 72 bytes.
pub fn bcrypt_sha256_hash_impl(password: &[u8], cost: u32) -> PyResult<String> {
    let pre = sha256_hex_bytes(password);
    bcrypt::hash(*pre, cost).map_err(err)
}

/// Verify a password against a `bcrypt_sha256` hash string (raw `$2b$...` portion).
pub fn bcrypt_sha256_verify_impl(password: &[u8], hash: &str) -> PyResult<bool> {
    let pre = sha256_hex_bytes(password);
    Ok(bcrypt::verify(*pre, hash).unwrap_or(false))
}

/// Derive a key with scrypt.
pub fn scrypt_derive_impl(
    password: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    dklen: usize,
) -> PyResult<Zeroizing<Vec<u8>>> {
    if n == 0 || (n & (n - 1)) != 0 {
        return Err(PyValueError::new_err("scrypt n must be a power of two"));
    }
    let log_n = n.trailing_zeros() as u8;
    let params = scrypt::Params::new(log_n, r, p, dklen).map_err(err)?;
    let mut out = Zeroizing::new(vec![0u8; dklen]);
    scrypt::scrypt(password, salt, &params, &mut out).map_err(err)?;
    Ok(out)
}

/// Derive a key with PBKDF2-HMAC (`sha256`, `sha1`, or `sha512`).
pub fn pbkdf2_derive_impl(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    algorithm: &str,
    dklen: usize,
) -> PyResult<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; dklen]);
    match algorithm {
        "sha256" => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, iterations, &mut out),
        "sha1" => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, salt, iterations, &mut out),
        "sha512" => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password, salt, iterations, &mut out),
        _ => {
            return Err(PyValueError::new_err(
                "pbkdf2 algorithm must be sha256, sha1, or sha512",
            ))
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_roundtrip_params_and_dos_caps() {
        let phc = argon2_hash_impl(b"password", 3, 65536, 1, 32, 16).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(argon2_verify_impl(b"password", &phc, 1_048_576, 64, 16).unwrap());
        assert!(!argon2_verify_impl(b"wrong", &phc, 1_048_576, 64, 16).unwrap());
        // Cost cap rejection before memory allocation.
        assert!(!argon2_verify_impl(b"password", &phc, 32768, 64, 16).unwrap());
        assert!(!argon2_verify_impl(b"password", &phc, 1_048_576, 2, 16).unwrap());
        assert!(!argon2_verify_impl(b"password", &phc, 1_048_576, 64, 0).unwrap());
        // Rehash checks incl. legacy v=16.
        assert!(!argon2_needs_rehash_impl(&phc, 3, 65536, 1, 32).unwrap());
        assert!(argon2_needs_rehash_impl(&phc, 4, 65536, 1, 32).unwrap());
        let legacy_v16 = phc.replace("$v=19$", "$v=16$");
        assert!(argon2_needs_rehash_impl(&legacy_v16, 3, 65536, 1, 32).unwrap());
    }

    #[test]
    fn bcrypt_roundtrip_and_72_byte_limit() {
        let hash = bcrypt_hash_impl(b"password", 12).unwrap();
        assert!(hash.starts_with("$2b$12$"));
        assert!(bcrypt_verify_impl(b"password", &hash).unwrap());
        assert!(!bcrypt_verify_impl(b"wrong", &hash).unwrap());

        let exact_72 = vec![b'a'; 72];
        let hash_72 = bcrypt_hash_impl(&exact_72, 12).unwrap();
        assert!(bcrypt_verify_impl(&exact_72, &hash_72).unwrap());

        let over_72 = vec![b'a'; 73];
        assert!(bcrypt_hash_impl(&over_72, 12).is_err());
        assert!(!bcrypt_verify_impl(&over_72, &hash_72).unwrap());
    }

    #[test]
    fn bcrypt_nul_byte_check() {
        // Confirm bcrypt 0.17 handles NUL bytes explicitly (rejects them or matches deterministically).
        let hash = bcrypt_hash_impl(b"abc\x00def", 12);
        let plain = bcrypt_hash_impl(b"abc", 12).unwrap();
        if let Ok(h) = hash {
            assert!(bcrypt_verify_impl(b"abc\x00def", &h).unwrap());
            assert!(!bcrypt_verify_impl(b"abc", &h).unwrap());
            assert!(!bcrypt_verify_impl(b"abc\x00def", &plain).unwrap());
        }
    }

    #[test]
    fn scrypt_and_pbkdf2_known_answers() {
        // RFC 7914 scrypt vector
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
        // PBKDF2-HMAC-SHA512("password", "salt", 1)
        let out = pbkdf2_derive_impl(b"password", b"salt", 1, "sha512", 64).unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
    }

    #[test]
    fn bcrypt_sha256_roundtrip_and_v3_vector() {
        let v3 = "$2b$12$CTIsjeP4SfyNUviPbR7n9eMR33Imb93hSL4OsGWnWj56xQvL4Y1BW";
        assert!(bcrypt_sha256_verify_impl(b"correct horse battery staple", v3).unwrap());
        assert!(!bcrypt_sha256_verify_impl(b"wrong", v3).unwrap());

        let long_pw = vec![b'a'; 120];
        let hash = bcrypt_sha256_hash_impl(&long_pw, 12).unwrap();
        assert!(hash.starts_with("$2b$12$"));
        assert!(bcrypt_sha256_verify_impl(&long_pw, &hash).unwrap());
        let mut wrong_pw = long_pw.clone();
        wrong_pw.push(b'x');
        assert!(!bcrypt_sha256_verify_impl(&wrong_pw, &hash).unwrap());
    }
}
