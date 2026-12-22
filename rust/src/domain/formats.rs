//! Wire-format parsing, validation, Scrypt formatting, and KDF memory estimation.

use base64ct::{Base64, Encoding};
use subtle::ConstantTimeEq;

use crate::domain::error::{CoreError, CoreResult};
use crate::domain::kdf::scrypt_derive_impl;

/// Parsed fields for a native `hash-forge` wire-format hash string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinHashInfo {
    pub algorithm: String,
    pub memory_cost: Option<u32>,
    pub time_cost: Option<u32>,
    pub parallelism: Option<u32>,
    pub rounds: Option<u32>,
    pub iterations: Option<u32>,
    pub work_factor: Option<u64>,
    pub block_size: Option<u32>,
    pub digest_size: Option<usize>,
    pub salt: Option<String>,
    pub hash: Option<String>,
    pub hashed_val: Option<String>,
}

impl BuiltinHashInfo {
    fn new(algorithm: &str) -> Self {
        Self {
            algorithm: algorithm.to_string(),
            memory_cost: None,
            time_cost: None,
            parallelism: None,
            rounds: None,
            iterations: None,
            work_factor: None,
            block_size: None,
            digest_size: None,
            salt: None,
            hash: None,
            hashed_val: None,
        }
    }
}

/// Strip a trailing `$pepper:<id>` suffix if present and base is non-empty.
pub fn split_pepper_suffix(hashed: &str) -> (&str, Option<&str>) {
    if let Some((base, pepper_id)) = hashed.rsplit_once("$pepper:") {
        if !base.is_empty() {
            return (base, Some(pepper_id));
        }
    }
    (hashed, None)
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_power_of_two(value: u64) -> bool {
    value > 0 && (value & (value - 1)) == 0
}

/// Parse Argon2 `m=<u32>,t=<u32>,p=<u32>` parameter segment strictly.
pub(crate) fn parse_argon2_params(
    segment: &str,
) -> Option<(Option<u32>, Option<u32>, Option<u32>)> {
    let mut mem = None;
    let mut time = None;
    let mut par = None;
    for item in segment.split(',') {
        let Some((key, value)) = item.split_once('=') else {
            continue;
        };
        match key {
            "m" => mem = Some(value.parse::<u32>().ok()?),
            "t" => time = Some(value.parse::<u32>().ok()?),
            "p" => par = Some(value.parse::<u32>().ok()?),
            _ => {}
        }
    }
    Some((mem, time, par))
}

/// Strictly parse any built-in `hash-forge` hash string into structured metadata.
pub fn parse_builtin_hash(hashed: &str) -> Option<BuiltinHashInfo> {
    if let Some(phc) = hashed.strip_prefix("argon2") {
        if !phc.starts_with('$') {
            return None;
        }
        let parts: Vec<&str> = phc.split('$').collect();
        if parts.len() != 6 || !matches!(parts[1], "argon2id" | "argon2i" | "argon2d") {
            return None;
        }
        let (mem, time, par) = parse_argon2_params(parts[3])?;
        let mut info = BuiltinHashInfo::new("argon2");
        info.memory_cost = mem;
        info.time_cost = time;
        info.parallelism = par;
        return Some(info);
    }

    let parts: Vec<&str> = hashed.split('$').collect();
    match parts.first().copied()? {
        alg @ ("bcrypt" | "bcrypt_sha256") => {
            if parts.len() != 4 {
                return None;
            }
            let mut info = BuiltinHashInfo::new(alg);
            info.hashed_val = Some(parts[1..].join("$"));
            if is_ascii_digits(parts[2]) {
                info.rounds = parts[2].parse::<u32>().ok();
            }
            Some(info)
        }
        alg @ ("pbkdf2_sha256" | "pbkdf2_sha1") => {
            if parts.len() != 4 {
                return None;
            }
            let iterations = parts[1].parse::<u32>().ok()?;
            let mut info = BuiltinHashInfo::new(alg);
            info.iterations = Some(iterations);
            info.salt = Some(parts[2].to_string());
            info.hash = Some(parts[3].to_string());
            Some(info)
        }
        "scrypt" => {
            if parts.len() != 6 {
                return None;
            }
            let n = parts[1].parse::<u64>().ok()?;
            let r = parts[3].parse::<u32>().ok()?;
            let p = parts[4].parse::<u32>().ok()?;
            let mut info = BuiltinHashInfo::new("scrypt");
            info.work_factor = Some(n);
            info.block_size = Some(r);
            info.parallelism = Some(p);
            info.salt = Some(parts[2].to_string());
            info.hash = Some(parts[5].to_string());
            Some(info)
        }
        alg @ ("blake2" | "blake2b") => {
            if parts.len() != 3 {
                return None;
            }
            let digest_size = parts[1].parse::<usize>().ok()?;
            let mut info = BuiltinHashInfo::new(alg);
            info.digest_size = Some(digest_size);
            info.hash = Some(parts[2].to_string());
            Some(info)
        }
        alg @ ("sha3_256" | "sha3_512") => {
            if parts.len() != 3 {
                return None;
            }
            let mut info = BuiltinHashInfo::new(alg);
            info.salt = Some(parts[1].to_string());
            info.hash = Some(parts[2].to_string());
            Some(info)
        }
        alg @ ("blake3" | "ripemd160" | "RIPEMD-160" | "whirlpool") => {
            if parts.len() != 2 {
                return None;
            }
            let mut info = BuiltinHashInfo::new(alg);
            info.hash = Some(parts[1].to_string());
            Some(info)
        }
        _ => None,
    }
}

/// Generate a fresh `scrypt$<N>$<b64_salt>$<r>$<p>$<b64_hash>` string entirely in Rust.
pub fn scrypt_hash_formatted(
    password: &[u8],
    work_factor: u64,
    block_size: u32,
    parallelism: u32,
    dklen: usize,
    salt_len: usize,
) -> CoreResult<String> {
    if !is_power_of_two(work_factor) {
        return Err(CoreError::InvalidParameter(
            "scrypt work_factor must be a power of two".into(),
        ));
    }
    if dklen == 0 || salt_len == 0 {
        return Err(CoreError::InvalidParameter(
            "scrypt dklen and salt_length must be positive".into(),
        ));
    }
    let mut raw_salt = vec![0u8; salt_len];
    getrandom::fill(&mut raw_salt)
        .map_err(|e| CoreError::Crypto(format!("getrandom failed: {e}")))?;
    let salt_b64 = Base64::encode_string(&raw_salt);
    let derived = scrypt_derive_impl(
        password,
        salt_b64.as_bytes(),
        work_factor,
        block_size,
        parallelism,
        dklen,
    )?;
    let hash_b64 = Base64::encode_string(&derived);
    Ok(format!(
        "scrypt${work_factor}${salt_b64}${block_size}${parallelism}${hash_b64}"
    ))
}

#[allow(clippy::too_many_arguments)]
fn validate_scrypt_bounds(
    n: u64,
    r: u32,
    p: u32,
    min_n: u64,
    min_r: u32,
    min_p: u32,
    max_n: u64,
    max_r: u32,
    max_p: u32,
) -> bool {
    is_power_of_two(n)
        && n >= min_n
        && r >= min_r
        && p >= min_p
        && n <= max_n
        && r <= max_r
        && p <= max_p
}

/// Verify a password against a `hash-forge` formatted scrypt string using `base64ct` + `subtle`.
#[allow(clippy::too_many_arguments)]
pub fn scrypt_verify_formatted(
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
    let parts: Vec<&str> = hashed.split('$').collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let (Ok(n), Ok(r), Ok(p)) = (
        parts[1].parse::<u64>(),
        parts[3].parse::<u32>(),
        parts[4].parse::<u32>(),
    ) else {
        return false;
    };
    if !validate_scrypt_bounds(n, r, p, min_n, min_r, min_p, max_n, max_r, max_p) {
        return false;
    }
    let stored_hash = parts[5];
    let stored_len = if stored_hash.is_empty() {
        default_dklen
    } else {
        match Base64::decode_vec(stored_hash) {
            Ok(bytes) => bytes.len(),
            Err(_) => return false,
        }
    };
    let Ok(derived) = scrypt_derive_impl(password, parts[2].as_bytes(), n, r, p, stored_len) else {
        return false;
    };
    let computed_b64 = Base64::encode_string(&derived);
    bool::from(stored_hash.as_bytes().ct_eq(computed_b64.as_bytes()))
}

/// Determine whether a `hash-forge` formatted scrypt string needs rehashing.
#[allow(clippy::too_many_arguments)]
pub fn scrypt_needs_rehash_formatted(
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
    let parts: Vec<&str> = hashed.split('$').collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let (Ok(n), Ok(r), Ok(p)) = (
        parts[1].parse::<u64>(),
        parts[3].parse::<u32>(),
        parts[4].parse::<u32>(),
    ) else {
        return false;
    };
    if !validate_scrypt_bounds(n, r, p, min_n, min_r, min_p, max_n, max_r, max_p) {
        return false;
    }
    n != work_factor || r != block_size || p != parallelism
}

/// Estimate peak memory (MiB) required to verify a stored hash string (native or foreign).
/// Returns `None` when the hash string does not match any built-in or interop format.
pub fn estimate_hash_memory_mb(hashed: &str) -> Option<f64> {
    let (base, _) = split_pepper_suffix(hashed);

    if base.starts_with("$argon2id$")
        || base.starts_with("$argon2i$")
        || base.starts_with("$argon2d$")
        || base.starts_with("argon2$")
    {
        let phc = base.strip_prefix("argon2").unwrap_or(base);
        let parts: Vec<&str> = phc.split('$').collect();
        if parts.len() >= 4 {
            if let Some((Some(m), _, _)) = parse_argon2_params(parts[3]) {
                return Some(m as f64 / 1024.0);
            }
        }
        return Some(64.0);
    }

    if let Some(rest) = base.strip_prefix("$scrypt$") {
        let parts: Vec<&str> = rest.split('$').collect();
        if parts.len() == 3 {
            let mut ln: Option<u32> = None;
            let mut r: Option<u32> = None;
            let mut p: Option<u32> = None;
            for item in parts[0].split(',') {
                if let Some((k, v)) = item.split_once('=') {
                    match k {
                        "ln" => ln = v.parse::<u32>().ok(),
                        "r" => r = v.parse::<u32>().ok(),
                        "p" => p = v.parse::<u32>().ok(),
                        _ => {}
                    }
                }
            }
            if let (Some(ln), Some(r), Some(p)) = (ln, r, p) {
                if ln <= 30 {
                    let n = 1u64 << ln;
                    return Some((128.0 * n as f64 * r as f64 * p as f64) / (1024.0 * 1024.0));
                }
            }
        }
        return Some(1.0);
    }

    if base.starts_with("scrypt$") {
        let parts: Vec<&str> = base.split('$').collect();
        if parts.len() == 6 {
            if let (Ok(n), Ok(r), Ok(p)) = (
                parts[1].parse::<u64>(),
                parts[3].parse::<u32>(),
                parts[4].parse::<u32>(),
            ) {
                return Some((128.0 * n as f64 * r as f64 * p as f64) / (1024.0 * 1024.0));
            }
        }
        return Some(1.0);
    }

    if base.starts_with("$2a$")
        || base.starts_with("$2b$")
        || base.starts_with("$2y$")
        || base.starts_with("$pbkdf2")
        || base.starts_with("bcrypt$")
        || base.starts_with("bcrypt_sha256$")
        || base.starts_with("pbkdf2_sha256$")
        || base.starts_with("pbkdf2_sha1$")
        || base.starts_with("blake2$")
        || base.starts_with("blake2b$")
        || base.starts_with("blake3$")
        || base.starts_with("sha3_256$")
        || base.starts_with("sha3_512$")
        || base.starts_with("ripemd160$")
        || base.starts_with("RIPEMD-160$")
        || base.starts_with("whirlpool$")
    {
        return Some(1.0);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_builtin_strictness() {
        assert!(parse_builtin_hash("argon2$argon2id$v=19$m=notanint,t=3,p=1$salt$hash").is_none());
        let a = parse_builtin_hash("argon2$argon2id$v=19$m=65536,t=3,p=1$salt$hash").unwrap();
        assert_eq!(a.memory_cost, Some(65536));
        assert_eq!(a.time_cost, Some(3));
        assert_eq!(a.parallelism, Some(1));

        assert!(parse_builtin_hash("pbkdf2_sha256$150000$salt$hash$ignored").is_none());
        assert!(parse_builtin_hash("sha3_256$salt$hash$ignored").is_none());
        let b = parse_builtin_hash("bcrypt$2b$12$abc").unwrap();
        assert_eq!(b.rounds, Some(12));
        assert_eq!(b.hashed_val.as_deref(), Some("2b$12$abc"));
    }

    #[test]
    fn scrypt_formatted_roundtrip_and_bounds() {
        let hashed = scrypt_hash_formatted(b"password", 16384, 8, 1, 64, 16).unwrap();
        assert!(hashed.starts_with("scrypt$16384$"));
        assert!(scrypt_verify_formatted(
            b"password",
            &hashed,
            16384,
            1,
            1,
            1 << 20,
            32,
            16,
            64
        ));
        assert!(!scrypt_verify_formatted(
            b"wrong",
            &hashed,
            16384,
            1,
            1,
            1 << 20,
            32,
            16,
            64
        ));
        assert!(!scrypt_verify_formatted(
            b"password",
            &hashed,
            16384,
            1,
            1,
            8192,
            32,
            16,
            64
        ));
        assert!(!scrypt_needs_rehash_formatted(
            &hashed,
            16384,
            8,
            1,
            16384,
            1,
            1,
            1 << 20,
            32,
            16
        ));
        assert!(scrypt_needs_rehash_formatted(
            &hashed,
            32768,
            8,
            1,
            16384,
            1,
            1,
            1 << 20,
            32,
            16
        ));
        assert!(!scrypt_needs_rehash_formatted(
            "malformed",
            16384,
            8,
            1,
            16384,
            1,
            1,
            1 << 20,
            32,
            16
        ));
        // v3.2.1 scrypt vector
        let v3 = "scrypt$32768$UubuDKpozq0z7vMdYlNWqw==$8$1$/ul+kk8SNnH6L4kqdK7E3Fzw2QeBHlFzbOqSg4QXIV0dgVq/KkxSAnmxqCs02vdEOk+M2cuYlW0f8D88i9VMkQ==";
        assert!(scrypt_verify_formatted(
            b"correct horse battery staple",
            v3,
            16384,
            1,
            1,
            1 << 20,
            32,
            16,
            64
        ));
    }

    #[test]
    fn memory_estimation_matches_python() {
        assert_eq!(
            estimate_hash_memory_mb("argon2$argon2id$v=19$m=65536,t=3,p=1$s$h"),
            Some(64.0)
        );
        assert_eq!(
            estimate_hash_memory_mb("$argon2id$v=19$m=65536,t=3,p=1$s$h$pepper:1"),
            Some(64.0)
        );
        assert_eq!(
            estimate_hash_memory_mb("scrypt$32768$salt$8$1$hash"),
            Some(32.0)
        );
        assert_eq!(
            estimate_hash_memory_mb("$scrypt$ln=15,r=8,p=1$salt$hash"),
            Some(32.0)
        );
        assert_eq!(
            estimate_hash_memory_mb("pbkdf2_sha256$150000$s$h"),
            Some(1.0)
        );
        assert_eq!(estimate_hash_memory_mb("custom$abc"), None);
    }
}
