//! Interoperability parsing, inspection, and verification for PHC, Passlib, and Django hashes.

use base64ct::{Base64, Base64Unpadded, Encoding};
use subtle::ConstantTimeEq;

use crate::domain::error::{CoreError, CoreResult};
use crate::domain::formats::parse_argon2_params;
use crate::domain::kdf::{
    argon2_verify_impl, bcrypt_verify_impl, pbkdf2_derive_impl, scrypt_derive_impl,
};

pub const MAX_INTEROP_PBKDF2_ITERATIONS: u32 = 10_000_000;
pub const MAX_INTEROP_DKLEN: usize = 1024;

/// Structured metadata returned by `inspect_interop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteropInspectInfo {
    pub algorithm: String,
    pub format: String,
    pub memory_cost: Option<u32>,
    pub time_cost: Option<u32>,
    pub parallelism: Option<u32>,
    pub work_factor: Option<u64>,
    pub block_size: Option<u32>,
    pub rounds: Option<u32>,
    pub iterations: Option<u32>,
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_lower_hex_of_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_bcrypt_payload(s: &str) -> bool {
    s.len() == 53
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
}

/// Decode standard or Passlib adapted base64 (`.` -> `+`), padded or unpadded.
fn decode_ab64(value: &str) -> CoreResult<Vec<u8>> {
    let standard = value.replace('.', "+");
    let decoded = if standard.contains('=') {
        Base64::decode_vec(&standard)
    } else {
        Base64Unpadded::decode_vec(&standard)
    };
    decoded.map_err(|_| CoreError::InvalidParameter("invalid base64 encoding".into()))
}

fn parse_phc_scrypt(hashed: &str) -> Option<(u32, u32, u32, &str, &str)> {
    let rest = hashed.strip_prefix("$scrypt$")?;
    let parts: Vec<&str> = rest.split('$').collect();
    if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
        return None;
    }
    let segs: Vec<&str> = parts[0].split(',').collect();
    if segs.len() != 3 {
        return None;
    }
    let ln_str = segs[0].strip_prefix("ln=")?;
    let r_str = segs[1].strip_prefix("r=")?;
    let p_str = segs[2].strip_prefix("p=")?;
    if !is_ascii_digits(ln_str) || !is_ascii_digits(r_str) || !is_ascii_digits(p_str) {
        return None;
    }
    let ln = ln_str.parse::<u32>().ok()?;
    let r = r_str.parse::<u32>().ok()?;
    let p = p_str.parse::<u32>().ok()?;
    Some((ln, r, p, parts[1], parts[2]))
}

fn parse_passlib_pbkdf2(hashed: &str) -> Option<(&'static str, u32, &str, &str)> {
    let (variant, rest) = if let Some(r) = hashed.strip_prefix("$pbkdf2-sha256$") {
        ("sha256", r)
    } else if let Some(r) = hashed.strip_prefix("$pbkdf2-sha512$") {
        ("sha512", r)
    } else {
        let r = hashed.strip_prefix("$pbkdf2$")?;
        ("sha1", r)
    };
    let parts: Vec<&str> = rest.split('$').collect();
    if parts.len() != 3 || !is_ascii_digits(parts[0]) || parts[1].is_empty() || parts[2].is_empty()
    {
        return None;
    }
    let rounds = parts[0].parse::<u32>().ok()?;
    Some((variant, rounds, parts[1], parts[2]))
}

fn parse_django_pbkdf2(hashed: &str) -> Option<(&'static str, &'static str, u32, &str, &str)> {
    let parts: Vec<&str> = hashed.split('$').collect();
    if parts.len() != 4 {
        return None;
    }
    let (fmt, digest, hex_len) = match parts[0] {
        "pbkdf2_sha256" => ("django_pbkdf2_sha256", "sha256", 64usize),
        "pbkdf2_sha1" => ("django_pbkdf2_sha1", "sha1", 40usize),
        _ => return None,
    };
    if !is_ascii_digits(parts[1]) {
        return None;
    }
    let stored = parts[3];
    // Disambiguate from hash-forge's own lowercase-hex PBKDF2 format.
    if is_lower_hex_of_len(stored, hex_len) {
        return None;
    }
    let decoded = Base64::decode_vec(stored).ok()?;
    if decoded.len() * 2 != hex_len {
        return None;
    }
    let iterations = parts[1].parse::<u32>().ok()?;
    Some((fmt, digest, iterations, parts[2], stored))
}

fn is_bcrypt_format(hashed: &str) -> bool {
    let Some(rest) = hashed
        .strip_prefix("$2a$")
        .or_else(|| hashed.strip_prefix("$2b$"))
        .or_else(|| hashed.strip_prefix("$2y$"))
    else {
        return false;
    };
    let Some((rounds, payload)) = rest.split_once('$') else {
        return false;
    };
    rounds.len() == 2 && is_ascii_digits(rounds) && is_bcrypt_payload(payload)
}

/// Detect foreign hash format name without regexes.
pub fn detect_format(hashed: &str) -> Option<&'static str> {
    if hashed.starts_with("$argon2id$")
        || hashed.starts_with("$argon2i$")
        || hashed.starts_with("$argon2d$")
    {
        return Some("phc_argon2");
    }
    if parse_phc_scrypt(hashed).is_some() {
        return Some("phc_scrypt");
    }
    if is_bcrypt_format(hashed) {
        return Some("bcrypt");
    }
    if hashed.starts_with("$pbkdf2") && parse_passlib_pbkdf2(hashed).is_some() {
        return Some("passlib_pbkdf2");
    }
    if let Some((fmt, _, _, _, _)) = parse_django_pbkdf2(hashed) {
        return Some(fmt);
    }
    None
}

/// Map a detected foreign format to its canonical `hash-forge` algorithm name.
pub fn canonical_interop_algorithm(fmt: &str, hashed: &str) -> String {
    match fmt {
        "phc_argon2" => "argon2".to_string(),
        "phc_scrypt" => "scrypt".to_string(),
        "bcrypt" => "bcrypt".to_string(),
        "passlib_pbkdf2" => {
            if let Some((variant, _, _, _)) = parse_passlib_pbkdf2(hashed) {
                format!("pbkdf2_{variant}")
            } else {
                "pbkdf2_sha1".to_string()
            }
        }
        other if other.starts_with("django_") => other.trim_start_matches("django_").to_string(),
        other => other.to_string(),
    }
}

/// Extract parsed components for foreign PBKDF2 formats (used by Python's FIPS path).
pub fn parse_interop_pbkdf2(hashed: &str) -> Option<(String, u32, Vec<u8>, Vec<u8>)> {
    if let Some((variant, rounds, salt_b64, expected_b64)) = parse_passlib_pbkdf2(hashed) {
        if !(1..=MAX_INTEROP_PBKDF2_ITERATIONS).contains(&rounds) {
            return None;
        }
        let salt = decode_ab64(salt_b64).ok()?;
        let expected = decode_ab64(expected_b64).ok()?;
        if !(1..=MAX_INTEROP_DKLEN).contains(&expected.len()) {
            return None;
        }
        return Some((variant.to_string(), rounds, salt, expected));
    }
    if let Some((_, digest, iterations, salt_text, expected_b64)) = parse_django_pbkdf2(hashed) {
        if !(1..=MAX_INTEROP_PBKDF2_ITERATIONS).contains(&iterations) {
            return None;
        }
        let expected = Base64::decode_vec(expected_b64).ok()?;
        if !(1..=MAX_INTEROP_DKLEN).contains(&expected.len()) {
            return None;
        }
        return Some((
            digest.to_string(),
            iterations,
            salt_text.as_bytes().to_vec(),
            expected,
        ));
    }
    None
}

/// Return metadata for `HashManager.inspect()` on a foreign-format hash string.
pub fn inspect_interop(hashed: &str) -> Option<InteropInspectInfo> {
    let fmt = detect_format(hashed)?;
    match fmt {
        "phc_argon2" => {
            let mut info = InteropInspectInfo {
                algorithm: "argon2".to_string(),
                format: fmt.to_string(),
                memory_cost: None,
                time_cost: None,
                parallelism: None,
                work_factor: None,
                block_size: None,
                rounds: None,
                iterations: None,
            };
            let parts: Vec<&str> = hashed.split('$').collect();
            if parts.len() >= 4 {
                if let Some((m, t, p)) = parse_argon2_params(parts[3]) {
                    info.memory_cost = m;
                    info.time_cost = t;
                    info.parallelism = p;
                }
            }
            Some(info)
        }
        "phc_scrypt" => {
            let (ln, r, p, _, _) = parse_phc_scrypt(hashed)?;
            if ln > 30 {
                return None;
            }
            Some(InteropInspectInfo {
                algorithm: "scrypt".to_string(),
                format: fmt.to_string(),
                memory_cost: None,
                time_cost: None,
                parallelism: Some(p),
                work_factor: Some(1u64 << ln),
                block_size: Some(r),
                rounds: None,
                iterations: None,
            })
        }
        "bcrypt" => {
            let parts: Vec<&str> = hashed.split('$').collect();
            let rounds = parts.get(2)?.parse::<u32>().ok()?;
            Some(InteropInspectInfo {
                algorithm: "bcrypt".to_string(),
                format: fmt.to_string(),
                memory_cost: None,
                time_cost: None,
                parallelism: None,
                work_factor: None,
                block_size: None,
                rounds: Some(rounds),
                iterations: None,
            })
        }
        "passlib_pbkdf2" => {
            let (variant, rounds, _, _) = parse_passlib_pbkdf2(hashed)?;
            Some(InteropInspectInfo {
                algorithm: format!("pbkdf2_{variant}"),
                format: fmt.to_string(),
                memory_cost: None,
                time_cost: None,
                parallelism: None,
                work_factor: None,
                block_size: None,
                rounds: None,
                iterations: Some(rounds),
            })
        }
        f if f.starts_with("django_") => {
            let (_, digest, iterations, _, _) = parse_django_pbkdf2(hashed)?;
            Some(InteropInspectInfo {
                algorithm: format!("pbkdf2_{digest}"),
                format: f.to_string(),
                memory_cost: None,
                time_cost: None,
                parallelism: None,
                work_factor: None,
                block_size: None,
                rounds: None,
                iterations: Some(iterations),
            })
        }
        _ => None,
    }
}

/// Verify a password against a foreign-format hash string entirely in Rust (non-FIPS path).
pub fn verify_interop(
    password: &[u8],
    hashed: &str,
    max_argon2_memory_cost: u32,
    max_argon2_time_cost: u32,
    max_argon2_parallelism: u32,
) -> bool {
    let Some(fmt) = detect_format(hashed) else {
        return false;
    };
    match fmt {
        "phc_argon2" => argon2_verify_impl(
            password,
            hashed,
            max_argon2_memory_cost,
            max_argon2_time_cost,
            max_argon2_parallelism,
        )
        .unwrap_or(false),
        "bcrypt" => {
            let normalized = hashed.replacen("$2y$", "$2b$", 1);
            bcrypt_verify_impl(password, &normalized).unwrap_or(false)
        }
        "phc_scrypt" => {
            let Some((ln, r, p, salt_b64, expected_b64)) = parse_phc_scrypt(hashed) else {
                return false;
            };
            if !(1..=20).contains(&ln) || !(1..=16).contains(&r) || !(1..=8).contains(&p) {
                return false;
            }
            let (Ok(salt), Ok(expected)) = (decode_ab64(salt_b64), decode_ab64(expected_b64))
            else {
                return false;
            };
            if !(1..=MAX_INTEROP_DKLEN).contains(&expected.len()) {
                return false;
            }
            let Ok(derived) = scrypt_derive_impl(password, &salt, 1u64 << ln, r, p, expected.len())
            else {
                return false;
            };
            bool::from(derived.as_slice().ct_eq(expected.as_slice()))
        }
        "passlib_pbkdf2" => {
            let Some((variant, rounds, salt_b64, expected_b64)) = parse_passlib_pbkdf2(hashed)
            else {
                return false;
            };
            if !(1..=MAX_INTEROP_PBKDF2_ITERATIONS).contains(&rounds) {
                return false;
            }
            let (Ok(salt), Ok(expected)) = (decode_ab64(salt_b64), decode_ab64(expected_b64))
            else {
                return false;
            };
            if !(1..=MAX_INTEROP_DKLEN).contains(&expected.len()) {
                return false;
            }
            let Ok(derived) = pbkdf2_derive_impl(password, &salt, rounds, variant, expected.len())
            else {
                return false;
            };
            bool::from(derived.as_slice().ct_eq(expected.as_slice()))
        }
        f if f.starts_with("django_") => {
            let Some((_, digest, iterations, salt_text, expected_b64)) =
                parse_django_pbkdf2(hashed)
            else {
                return false;
            };
            if !(1..=MAX_INTEROP_PBKDF2_ITERATIONS).contains(&iterations) {
                return false;
            }
            let Ok(expected) = Base64::decode_vec(expected_b64) else {
                return false;
            };
            if !(1..=MAX_INTEROP_DKLEN).contains(&expected.len()) {
                return false;
            }
            let Ok(derived) = pbkdf2_derive_impl(
                password,
                salt_text.as_bytes(),
                iterations,
                digest,
                expected.len(),
            ) else {
                return false;
            };
            bool::from(derived.as_slice().ct_eq(expected.as_slice()))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_and_verify_foreign_formats() {
        let pw = b"correct horse battery staple";
        let phc_argon2 = "$argon2id$v=19$m=65536,t=3,p=1$/jQlZl1gnEfqQgKFOEPF9Q$0oHI4VpCVRxtzFcWdrYlZlfrwO9OtZqAtsAidyzjk74";
        assert_eq!(detect_format(phc_argon2), Some("phc_argon2"));
        assert!(verify_interop(pw, phc_argon2, 1_048_576, 64, 16));
        assert!(!verify_interop(b"wrong", phc_argon2, 1_048_576, 64, 16));

        let bcrypt = "$2b$12$4rBYz6dlEYayGu8oPlzUS.ezQHju3lH6ipsqeIY3R7pUlsl5gBjcG";
        assert_eq!(detect_format(bcrypt), Some("bcrypt"));
        assert!(verify_interop(pw, bcrypt, 1_048_576, 64, 16));

        let django =
            "pbkdf2_sha256$600000$seasalt123456$42R0q1F+MWrR9IXMZCiI4MLhqGPdszjjHtGum2SKIq0=";
        assert_eq!(detect_format(django), Some("django_pbkdf2_sha256"));
        assert_eq!(
            canonical_interop_algorithm("django_pbkdf2_sha256", django),
            "pbkdf2_sha256"
        );
        assert!(verify_interop(pw, django, 1_048_576, 64, 16));
        let info = inspect_interop(django).unwrap();
        assert_eq!(info.iterations, Some(600000));

        // hash-forge's own hex format must NOT be detected as Django.
        let native_pbkdf2 = "pbkdf2_sha256$150000$b1ecedccd0b54ebe110b819b325d6556$5f204faa44160bebb90bf7e9384c5cc3cec403a57e19a7b00255bc56657efd67";
        assert_eq!(detect_format(native_pbkdf2), None);
    }

    #[test]
    fn interop_dos_bounds_and_passlib_sha512() {
        let pw = b"correct horse battery staple";
        assert!(!verify_interop(
            pw,
            "$pbkdf2-sha256$0$c2FsdA$aGFzaA",
            1_048_576,
            64,
            16
        ));
        assert!(!verify_interop(
            pw,
            "$pbkdf2-sha256$99999999$c2FsdA$aGFzaA",
            1_048_576,
            64,
            16
        ));
        assert!(!verify_interop(
            pw,
            "$pbkdf2-sha256$999999999999999$c2FsdA$aGFzaA",
            1_048_576,
            64,
            16
        ));
        let salt = b"passlib-salt-123";
        let dk = pbkdf2_derive_impl(pw, salt, 29000, "sha512", 64).unwrap();
        let ab64 = |b: &[u8]| Base64Unpadded::encode_string(b).replace('+', ".");
        let passlib = format!("$pbkdf2-sha512$29000${}${}", ab64(salt), ab64(&dk));
        assert_eq!(detect_format(&passlib), Some("passlib_pbkdf2"));
        assert_eq!(
            canonical_interop_algorithm("passlib_pbkdf2", &passlib),
            "pbkdf2_sha512"
        );
        assert!(verify_interop(pw, &passlib, 1_048_576, 64, 16));
        assert!(parse_interop_pbkdf2(&passlib).is_some());
    }
}
