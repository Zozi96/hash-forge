//! Parallel `rayon` KDF batch hashing and verification bounded by `ResourceLimiter`.

use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::domain::digests::hex_encode;
use crate::domain::error::{CoreError, CoreResult};
use crate::domain::formats::{
    estimate_hash_memory_mb, parse_builtin_hash, scrypt_hash_formatted, scrypt_verify_formatted,
    split_pepper_suffix,
};
use crate::domain::kdf::{
    argon2_hash_impl, argon2_verify_impl, bcrypt_hash_impl, bcrypt_sha256_hash_impl,
    bcrypt_sha256_verify_impl, bcrypt_verify_impl, pbkdf2_derive_impl,
};
use crate::domain::limiter::ResourceLimiter;
use crate::domain::secrets::PepperRing;

/// Parameters describing a homogeneous KDF batch hash operation.
#[derive(Debug, Clone)]
pub enum KdfHashSpec {
    Argon2 {
        time_cost: u32,
        memory_cost: u32,
        parallelism: u32,
        hash_len: usize,
        salt_len: usize,
    },
    Bcrypt {
        cost: u32,
        sha256_prehash: bool,
    },
    Scrypt {
        work_factor: u64,
        block_size: u32,
        parallelism: u32,
        dklen: usize,
        salt_len: usize,
    },
    Pbkdf2 {
        iterations: u32,
        algorithm: String,
        dklen: usize,
        salt_len: usize,
    },
}

impl KdfHashSpec {
    pub fn estimated_memory_mb(&self) -> f64 {
        match self {
            Self::Argon2 { memory_cost, .. } => *memory_cost as f64 / 1024.0,
            Self::Scrypt {
                work_factor,
                block_size,
                parallelism,
                ..
            } => {
                (128.0 * *work_factor as f64 * *block_size as f64 * *parallelism as f64)
                    / (1024.0 * 1024.0)
            }
            Self::Bcrypt { .. } | Self::Pbkdf2 { .. } => 1.0,
        }
    }

    pub fn validate(&self) -> CoreResult<()> {
        match self {
            Self::Argon2 {
                time_cost,
                memory_cost,
                parallelism,
                hash_len,
                salt_len,
            } => {
                if *time_cost == 0 || *memory_cost == 0 || *parallelism == 0 {
                    return Err(CoreError::InvalidParameter(
                        "argon2 time_cost, memory_cost, and parallelism must be positive".into(),
                    ));
                }
                if *hash_len == 0 || *salt_len == 0 {
                    return Err(CoreError::InvalidParameter(
                        "argon2 hash_len and salt_len must be positive".into(),
                    ));
                }
            }
            Self::Bcrypt { .. } => {}
            Self::Scrypt {
                work_factor,
                block_size,
                parallelism,
                dklen,
                salt_len,
            } => {
                if *work_factor == 0 || (*work_factor & (*work_factor - 1)) != 0 {
                    return Err(CoreError::InvalidParameter(
                        "scrypt n must be a power of two".into(),
                    ));
                }
                if *block_size == 0 || *parallelism == 0 || *dklen == 0 || *salt_len == 0 {
                    return Err(CoreError::InvalidParameter(
                        "scrypt block_size, parallelism, dklen, and salt_len must be positive"
                            .into(),
                    ));
                }
            }
            Self::Pbkdf2 {
                algorithm,
                iterations,
                dklen,
                salt_len,
            } => {
                if !matches!(algorithm.as_str(), "sha256" | "sha1" | "sha512") {
                    return Err(CoreError::UnsupportedAlgorithm(
                        "pbkdf2 algorithm must be sha256, sha1, or sha512".into(),
                    ));
                }
                if *iterations == 0 || *dklen == 0 || *salt_len == 0 {
                    return Err(CoreError::InvalidParameter(
                        "pbkdf2 iterations, dklen, and salt_len must be positive".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn hash_one(&self, password: &[u8], pepper_ring: Option<&PepperRing>) -> CoreResult<String> {
        if let Some(ring) = pepper_ring {
            return match self {
                Self::Argon2 {
                    time_cost,
                    memory_cost,
                    parallelism,
                    hash_len,
                    salt_len,
                } => ring.pepper_and_argon2_hash(
                    password,
                    *time_cost,
                    *memory_cost,
                    *parallelism,
                    *hash_len,
                    *salt_len,
                ),
                Self::Bcrypt {
                    cost,
                    sha256_prehash,
                } => ring.pepper_and_bcrypt_hash(password, *cost, *sha256_prehash),
                Self::Scrypt {
                    work_factor,
                    block_size,
                    parallelism,
                    dklen,
                    salt_len,
                } => ring.pepper_and_scrypt_hash(
                    password,
                    *work_factor,
                    *block_size,
                    *parallelism,
                    *dklen,
                    *salt_len,
                ),
                Self::Pbkdf2 {
                    iterations,
                    algorithm,
                    dklen,
                    salt_len,
                } => {
                    ring.pepper_and_pbkdf2_hash(password, *iterations, algorithm, *dklen, *salt_len)
                }
            };
        }

        match self {
            Self::Argon2 {
                time_cost,
                memory_cost,
                parallelism,
                hash_len,
                salt_len,
            } => Ok(format!(
                "argon2{}",
                argon2_hash_impl(
                    password,
                    *time_cost,
                    *memory_cost,
                    *parallelism,
                    *hash_len,
                    *salt_len
                )?
            )),
            Self::Bcrypt {
                cost,
                sha256_prehash,
            } => {
                if *sha256_prehash {
                    Ok(format!(
                        "bcrypt_sha256{}",
                        bcrypt_sha256_hash_impl(password, *cost)?
                    ))
                } else {
                    Ok(format!("bcrypt{}", bcrypt_hash_impl(password, *cost)?))
                }
            }
            Self::Scrypt {
                work_factor,
                block_size,
                parallelism,
                dklen,
                salt_len,
            } => scrypt_hash_formatted(
                password,
                *work_factor,
                *block_size,
                *parallelism,
                *dklen,
                *salt_len,
            ),
            Self::Pbkdf2 {
                iterations,
                algorithm,
                dklen,
                salt_len,
            } => {
                let mut raw_salt = vec![0u8; *salt_len];
                getrandom::fill(&mut raw_salt)
                    .map_err(|e| CoreError::Crypto(format!("getrandom failed: {e}")))?;
                let salt_hex = hex_encode(&raw_salt);
                let dk = pbkdf2_derive_impl(
                    password,
                    salt_hex.as_bytes(),
                    *iterations,
                    algorithm,
                    *dklen,
                )?;
                Ok(format!(
                    "pbkdf2_{algorithm}${iterations}${salt_hex}${}",
                    hex_encode(&dk)
                ))
            }
        }
    }
}

/// Parameters describing a homogeneous KDF batch verification operation.
#[derive(Debug, Clone)]
pub enum KdfVerifySpec {
    Argon2 {
        max_memory_cost: u32,
        max_time_cost: u32,
        max_parallelism: u32,
    },
    Bcrypt {
        sha256_prehash: bool,
    },
    Scrypt {
        min_n: u64,
        min_r: u32,
        min_p: u32,
        max_n: u64,
        max_r: u32,
        max_p: u32,
        default_dklen: usize,
    },
    Pbkdf2 {
        algorithm: String,
        dklen: usize,
    },
}

impl KdfVerifySpec {
    pub fn validate(&self) -> CoreResult<()> {
        if let Self::Pbkdf2 { algorithm, dklen } = self {
            if !matches!(algorithm.as_str(), "sha256" | "sha1" | "sha512") {
                return Err(CoreError::UnsupportedAlgorithm(
                    "pbkdf2 algorithm must be sha256, sha1, or sha512".into(),
                ));
            }
            if *dklen == 0 {
                return Err(CoreError::InvalidParameter(
                    "pbkdf2 dklen must be positive".into(),
                ));
            }
        }
        Ok(())
    }

    fn preflight_base_hash<'a>(&self, base_hash: &'a str) -> Option<&'a str> {
        match self {
            Self::Argon2 { .. } => {
                let phc = base_hash.strip_prefix("argon2").unwrap_or(base_hash);
                phc.starts_with("$argon2").then_some(phc)
            }
            Self::Bcrypt { sha256_prehash } => {
                let expected = if *sha256_prehash {
                    "bcrypt_sha256"
                } else {
                    "bcrypt"
                };
                let info = parse_builtin_hash(base_hash)?;
                (info.algorithm == expected && info.hashed_val.is_some()).then_some(base_hash)
            }
            Self::Scrypt { .. } => base_hash.starts_with("scrypt$").then_some(base_hash),
            Self::Pbkdf2 { algorithm, .. } => {
                let expected = format!("pbkdf2_{algorithm}");
                let info = parse_builtin_hash(base_hash)?;
                (info.algorithm == expected
                    && info.iterations.is_some()
                    && info.salt.is_some()
                    && info.hash.is_some())
                .then_some(base_hash)
            }
        }
    }

    fn verify_one(&self, password: &[u8], base_hash: &str) -> CoreResult<bool> {
        match self {
            Self::Argon2 {
                max_memory_cost,
                max_time_cost,
                max_parallelism,
            } => {
                let phc = base_hash.strip_prefix("argon2").unwrap_or(base_hash);
                argon2_verify_impl(
                    password,
                    phc,
                    *max_memory_cost,
                    *max_time_cost,
                    *max_parallelism,
                )
            }
            Self::Bcrypt { sha256_prehash } => {
                let Some(info) = parse_builtin_hash(base_hash) else {
                    return Ok(false);
                };
                let Some(hv) = info.hashed_val else {
                    return Ok(false);
                };
                let target = format!("${hv}");
                if *sha256_prehash {
                    bcrypt_sha256_verify_impl(password, &target)
                } else {
                    bcrypt_verify_impl(password, &target)
                }
            }
            Self::Scrypt {
                min_n,
                min_r,
                min_p,
                max_n,
                max_r,
                max_p,
                default_dklen,
            } => Ok(scrypt_verify_formatted(
                password,
                base_hash,
                *min_n,
                *min_r,
                *min_p,
                *max_n,
                *max_r,
                *max_p,
                *default_dklen,
            )),
            Self::Pbkdf2 { algorithm, dklen } => {
                let Some(info) = parse_builtin_hash(base_hash) else {
                    return Ok(false);
                };
                let (Some(iterations), Some(salt), Some(expected_hex)) =
                    (info.iterations, info.salt, info.hash)
                else {
                    return Ok(false);
                };
                let dk =
                    pbkdf2_derive_impl(password, salt.as_bytes(), iterations, algorithm, *dklen)?;
                let got_hex = hex_encode(&dk);
                Ok(bool::from(
                    got_hex.as_bytes().ct_eq(expected_hex.as_bytes()),
                ))
            }
        }
    }
}

fn record_first_error(
    first_err: &Mutex<Option<CoreError>>,
    cancelled: &AtomicBool,
    limiter: Option<&ResourceLimiter>,
    err: CoreError,
) {
    {
        let mut slot = first_err.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(err);
        }
    }
    cancelled.store(true, Ordering::Release);
    if let Some(lim) = limiter {
        lim.notify_all();
    }
}

/// Hash a homogeneous KDF batch in parallel using `rayon`, bounded by `limiter`.
pub fn hash_many_kdf_impl<T: AsRef<[u8]> + Sync>(
    spec: &KdfHashSpec,
    items: &[T],
    limiter: Option<&ResourceLimiter>,
    timeout: Option<Duration>,
    pepper_ring: Option<&PepperRing>,
) -> CoreResult<Vec<String>> {
    spec.validate()?;
    if let Some(ring) = pepper_ring {
        if ring.is_closed() {
            return Err(CoreError::InvalidParameter("PepperRing is closed".into()));
        }
        if !ring.has_current() {
            return Err(CoreError::InvalidParameter(
                "no active pepper configured".into(),
            ));
        }
    }
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let est_mb = spec.estimated_memory_mb();
    let run_serial =
        items.len() <= 1 || limiter.is_some_and(|l| l.max_parallelism_for(est_mb) <= 1);
    if run_serial {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let _permit = match limiter {
                Some(lim) => Some(lim.acquire_blocking(est_mb, timeout)?),
                None => None,
            };
            out.push(spec.hash_one(item.as_ref(), pepper_ring)?);
        }
        return Ok(out);
    }

    let cancelled = AtomicBool::new(false);
    let first_err: Mutex<Option<CoreError>> = Mutex::new(None);
    let slots: Vec<Option<String>> = items
        .par_iter()
        .map(|item| {
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            let _permit = match limiter {
                Some(lim) => {
                    match lim.acquire_blocking_cancellable(est_mb, timeout, Some(&cancelled)) {
                        Ok(Some(p)) => Some(p),
                        Ok(None) => return None,
                        Err(err) => {
                            record_first_error(&first_err, &cancelled, limiter, err);
                            return None;
                        }
                    }
                }
                None => None,
            };
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            match spec.hash_one(item.as_ref(), pepper_ring) {
                Ok(h) => Some(h),
                Err(err) => {
                    record_first_error(&first_err, &cancelled, limiter, err);
                    None
                }
            }
        })
        .collect();

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    slots
        .into_iter()
        .map(|s| s.ok_or_else(|| CoreError::Crypto("batch operation aborted".into())))
        .collect()
}

/// Verify a homogeneous KDF batch in parallel using `rayon`, bounded by `limiter`.
pub fn verify_many_kdf_impl<T: AsRef<[u8]> + Sync, S: AsRef<str> + Sync>(
    spec: &KdfVerifySpec,
    pairs: &[(T, S)],
    limiter: Option<&ResourceLimiter>,
    timeout: Option<Duration>,
    pepper_ring: Option<&PepperRing>,
) -> CoreResult<Vec<bool>> {
    spec.validate()?;
    if pairs.is_empty() {
        return Ok(Vec::new());
    }

    let run_one = |password: &[u8],
                   hashed: &str,
                   cancelled: Option<&AtomicBool>|
     -> CoreResult<Option<bool>> {
        let (base_hash, pepper_id) = split_pepper_suffix(hashed);
        let peppered_owned: Option<Zeroizing<String>>;
        let candidate: &[u8] = if let Some(pid) = pepper_id {
            let Some(ring) = pepper_ring else {
                return Ok(Some(false));
            };
            if ring.is_closed() {
                return Ok(Some(false));
            }
            let Some(hex) = ring.apply_for(pid, password)? else {
                return Ok(Some(false));
            };
            peppered_owned = Some(hex);
            peppered_owned.as_ref().unwrap().as_bytes()
        } else {
            password
        };

        if spec.preflight_base_hash(base_hash).is_none() {
            return Ok(Some(false));
        }

        let est_mb = estimate_hash_memory_mb(base_hash).unwrap_or(1.0);
        let _permit = match limiter {
            Some(lim) => match lim.acquire_blocking_cancellable(est_mb, timeout, cancelled)? {
                Some(p) => Some(p),
                None => return Ok(None),
            },
            None => None,
        };
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Ok(None);
        }
        Ok(Some(spec.verify_one(candidate, base_hash)?))
    };

    let run_serial = pairs.len() <= 1 || limiter.is_some_and(|l| l.max_concurrency() == Some(1));
    if run_serial {
        let mut out = Vec::with_capacity(pairs.len());
        for (pw, hashed) in pairs {
            let ok = run_one(pw.as_ref(), hashed.as_ref(), None)?
                .ok_or_else(|| CoreError::Crypto("unexpected batch cancellation".into()))?;
            out.push(ok);
        }
        return Ok(out);
    }

    let cancelled = AtomicBool::new(false);
    let first_err: Mutex<Option<CoreError>> = Mutex::new(None);
    let slots: Vec<Option<bool>> = pairs
        .par_iter()
        .map(|(pw, hashed)| {
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            match run_one(pw.as_ref(), hashed.as_ref(), Some(&cancelled)) {
                Ok(v) => v,
                Err(err) => {
                    record_first_error(&first_err, &cancelled, limiter, err);
                    None
                }
            }
        })
        .collect();

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    slots
        .into_iter()
        .map(|s| s.ok_or_else(|| CoreError::Crypto("batch operation aborted".into())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::thread;

    #[test]
    fn kdf_batch_roundtrip_all_six_algorithms() {
        let items: Vec<&[u8]> = vec![b"alpha", b"bravo", b"charlie"];
        let mut prev = HashMap::new();
        prev.insert("v0".to_string(), b"old-pep".to_vec());
        let ring = PepperRing::new("v1".into(), Some(b"new-pep".to_vec()), prev).unwrap();

        let cases: Vec<(KdfHashSpec, KdfVerifySpec)> = vec![
            (
                KdfHashSpec::Argon2 {
                    time_cost: 2,
                    memory_cost: 16384,
                    parallelism: 1,
                    hash_len: 32,
                    salt_len: 16,
                },
                KdfVerifySpec::Argon2 {
                    max_memory_cost: 1_048_576,
                    max_time_cost: 64,
                    max_parallelism: 16,
                },
            ),
            (
                KdfHashSpec::Bcrypt {
                    cost: 4,
                    sha256_prehash: false,
                },
                KdfVerifySpec::Bcrypt {
                    sha256_prehash: false,
                },
            ),
            (
                KdfHashSpec::Bcrypt {
                    cost: 4,
                    sha256_prehash: true,
                },
                KdfVerifySpec::Bcrypt {
                    sha256_prehash: true,
                },
            ),
            (
                KdfHashSpec::Scrypt {
                    work_factor: 1024,
                    block_size: 8,
                    parallelism: 1,
                    dklen: 32,
                    salt_len: 16,
                },
                KdfVerifySpec::Scrypt {
                    min_n: 1024,
                    min_r: 1,
                    min_p: 1,
                    max_n: 1 << 20,
                    max_r: 32,
                    max_p: 16,
                    default_dklen: 32,
                },
            ),
            (
                KdfHashSpec::Pbkdf2 {
                    iterations: 10_000,
                    algorithm: "sha256".into(),
                    dklen: 32,
                    salt_len: 16,
                },
                KdfVerifySpec::Pbkdf2 {
                    algorithm: "sha256".into(),
                    dklen: 32,
                },
            ),
            (
                KdfHashSpec::Pbkdf2 {
                    iterations: 10_000,
                    algorithm: "sha1".into(),
                    dklen: 20,
                    salt_len: 16,
                },
                KdfVerifySpec::Pbkdf2 {
                    algorithm: "sha1".into(),
                    dklen: 20,
                },
            ),
        ];

        for (hspec, vspec) in cases {
            let hashes = hash_many_kdf_impl(&hspec, &items, None, None, None).unwrap();
            assert_eq!(hashes.len(), 3);
            let mut pairs: Vec<(&[u8], &str)> = items
                .iter()
                .zip(hashes.iter())
                .map(|(pw, h)| (*pw, h.as_str()))
                .collect();
            pairs.push((b"wrong", hashes[0].as_str()));
            pairs.push((b"alpha", "malformed"));
            assert_eq!(
                verify_many_kdf_impl(&vspec, &pairs, None, None, None).unwrap(),
                vec![true, true, true, false, false]
            );

            let phashes = hash_many_kdf_impl(&hspec, &items, None, None, Some(&ring)).unwrap();
            assert!(phashes.iter().all(|h| h.ends_with("$pepper:v1")));
            let ppairs: Vec<(&[u8], &str)> = items
                .iter()
                .zip(phashes.iter())
                .map(|(pw, h)| (*pw, h.as_str()))
                .collect();
            assert_eq!(
                verify_many_kdf_impl(&vspec, &ppairs, None, None, Some(&ring)).unwrap(),
                vec![true, true, true]
            );
            assert_eq!(
                verify_many_kdf_impl(&vspec, &ppairs, None, None, None).unwrap(),
                vec![false, false, false]
            );
        }
    }

    #[test]
    fn kdf_batch_limiter_timeout_and_cooperative_cancel() {
        let limiter = ResourceLimiter::new(Some(2), Some(10.0)).unwrap();
        let p1 = limiter.acquire_blocking(5.0, None).unwrap();
        let p2 = limiter.acquire_blocking(5.0, None).unwrap();

        let spec = KdfHashSpec::Pbkdf2 {
            iterations: 1_000,
            algorithm: "sha256".into(),
            dklen: 32,
            salt_len: 16,
        };
        let items: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d"];
        let err = hash_many_kdf_impl(
            &spec,
            &items,
            Some(&limiter),
            Some(Duration::from_millis(40)),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::PoolTimeout(_)));

        // Release both permits and verify concurrent execution completes cleanly.
        thread::spawn(move || {
            drop(p1);
            drop(p2);
        })
        .join()
        .unwrap();
        let out = hash_many_kdf_impl(&spec, &items, Some(&limiter), None, None).unwrap();
        assert_eq!(out.len(), 4);
        assert_eq!(limiter.active_count(), 0);
        assert_eq!(limiter.memory_used_mb(), 0.0);
    }
}
