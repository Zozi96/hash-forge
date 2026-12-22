//! Rust-owned `Zeroizing` secret containers (`PepperRing` and `Blake2Key`).

use std::collections::HashMap;
use zeroize::Zeroizing;

use crate::domain::digests::{blake2b_digest_impl, hex_encode, hmac_sha256_hex_impl};
use crate::domain::error::{CoreError, CoreResult};
use crate::domain::formats::scrypt_hash_formatted;
use crate::domain::kdf::{
    argon2_hash_impl, bcrypt_hash_impl, bcrypt_sha256_hash_impl, pbkdf2_derive_impl,
};
use crate::domain::streaming::{
    hash_file_blake2b_impl, hash_many_blake2b_impl, verify_many_blake2b_impl,
};

fn validate_pepper_id(pepper_id: &str) -> CoreResult<()> {
    if pepper_id.is_empty() || pepper_id.contains('$') || pepper_id.chars().any(char::is_whitespace)
    {
        return Err(CoreError::InvalidParameter(
            "pepper_id must be non-empty and contain no '$' or whitespace".into(),
        ));
    }
    Ok(())
}

fn validate_pepper_bytes(bytes: &[u8], label: &str) -> CoreResult<()> {
    if bytes.is_empty() {
        return Err(CoreError::InvalidParameter(format!(
            "{label} must not be empty"
        )));
    }
    Ok(())
}

/// Rotating HMAC-SHA256 pepper store backed by `Zeroizing<Vec<u8>>`.
pub struct PepperRing {
    current_id: String,
    current: Option<Zeroizing<Vec<u8>>>,
    previous: HashMap<String, Zeroizing<Vec<u8>>>,
    closed: bool,
}

impl PepperRing {
    pub fn new(
        current_id: String,
        current: Option<Vec<u8>>,
        previous: HashMap<String, Vec<u8>>,
    ) -> CoreResult<Self> {
        validate_pepper_id(&current_id)?;
        let current = match current {
            Some(bytes) => {
                validate_pepper_bytes(&bytes, "pepper")?;
                Some(Zeroizing::new(bytes))
            }
            None => None,
        };
        let mut prev_map = HashMap::with_capacity(previous.len());
        for (id, bytes) in previous {
            validate_pepper_id(&id)?;
            validate_pepper_bytes(&bytes, &format!("previous_peppers[{id:?}]"))?;
            prev_map.insert(id, Zeroizing::new(bytes));
        }
        Ok(Self {
            current_id,
            current,
            previous: prev_map,
            closed: false,
        })
    }

    fn ensure_open(&self) -> CoreResult<()> {
        if self.closed {
            return Err(CoreError::InvalidParameter("PepperRing is closed".into()));
        }
        Ok(())
    }

    pub fn current_id(&self) -> &str {
        &self.current_id
    }

    pub fn has_current(&self) -> bool {
        !self.closed && self.current.is_some()
    }

    pub fn previous_ids(&self) -> Vec<String> {
        if self.closed {
            return Vec::new();
        }
        self.previous.keys().cloned().collect()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Return a copy of the active pepper (v4.x compatibility property only).
    pub fn current_bytes_copy(&self) -> Option<Vec<u8>> {
        if self.closed {
            return None;
        }
        self.current.as_ref().map(|z| z.as_slice().to_vec())
    }

    /// Return a copy of previous peppers (v4.x compatibility property only).
    pub fn previous_bytes_copy(&self) -> HashMap<String, Vec<u8>> {
        if self.closed {
            return HashMap::new();
        }
        self.previous
            .iter()
            .map(|(k, v)| (k.clone(), v.as_slice().to_vec()))
            .collect()
    }

    /// Compute HMAC-SHA256 hex using the active pepper.
    pub fn apply_current(&self, data: &[u8]) -> CoreResult<Zeroizing<String>> {
        self.ensure_open()?;
        let pepper = self
            .current
            .as_ref()
            .ok_or_else(|| CoreError::InvalidParameter("no active pepper configured".into()))?;
        Ok(Zeroizing::new(hmac_sha256_hex_impl(pepper, data)?))
    }

    /// Compute HMAC-SHA256 hex using the pepper matching `pepper_id`, or `Ok(None)` if unknown.
    pub fn apply_for(&self, pepper_id: &str, data: &[u8]) -> CoreResult<Option<Zeroizing<String>>> {
        self.ensure_open()?;
        let pepper = if pepper_id == self.current_id {
            self.current.as_ref()
        } else {
            self.previous.get(pepper_id)
        };
        let Some(key) = pepper else {
            return Ok(None);
        };
        Ok(Some(Zeroizing::new(hmac_sha256_hex_impl(key, data)?)))
    }

    /// Compute HMAC-SHA256 hex for multiple payloads using the active pepper.
    pub fn apply_many_current<T: AsRef<[u8]>>(&self, items: &[T]) -> CoreResult<Vec<String>> {
        self.ensure_open()?;
        let pepper = self
            .current
            .as_ref()
            .ok_or_else(|| CoreError::InvalidParameter("no active pepper configured".into()))?;
        items
            .iter()
            .map(|item| hmac_sha256_hex_impl(pepper, item.as_ref()))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pepper_and_argon2_hash(
        &self,
        password: &[u8],
        time_cost: u32,
        memory_cost: u32,
        parallelism: u32,
        hash_len: usize,
        salt_len: usize,
    ) -> CoreResult<String> {
        let peppered = self.apply_current(password)?;
        let phc = argon2_hash_impl(
            peppered.as_bytes(),
            time_cost,
            memory_cost,
            parallelism,
            hash_len,
            salt_len,
        )?;
        Ok(format!("argon2{phc}$pepper:{}", self.current_id))
    }

    pub fn pepper_and_bcrypt_hash(
        &self,
        password: &[u8],
        cost: u32,
        sha256_prehash: bool,
    ) -> CoreResult<String> {
        let peppered = self.apply_current(password)?;
        let (alg, hashed) = if sha256_prehash {
            (
                "bcrypt_sha256",
                bcrypt_sha256_hash_impl(peppered.as_bytes(), cost)?,
            )
        } else {
            ("bcrypt", bcrypt_hash_impl(peppered.as_bytes(), cost)?)
        };
        Ok(format!("{alg}{hashed}$pepper:{}", self.current_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pepper_and_scrypt_hash(
        &self,
        password: &[u8],
        work_factor: u64,
        block_size: u32,
        parallelism: u32,
        dklen: usize,
        salt_len: usize,
    ) -> CoreResult<String> {
        let peppered = self.apply_current(password)?;
        let hashed = scrypt_hash_formatted(
            peppered.as_bytes(),
            work_factor,
            block_size,
            parallelism,
            dklen,
            salt_len,
        )?;
        Ok(format!("{hashed}$pepper:{}", self.current_id))
    }

    pub fn pepper_and_pbkdf2_hash(
        &self,
        password: &[u8],
        iterations: u32,
        algorithm: &str,
        dklen: usize,
        salt_len: usize,
    ) -> CoreResult<String> {
        let peppered = self.apply_current(password)?;
        let mut raw_salt = vec![0u8; salt_len];
        getrandom::fill(&mut raw_salt)
            .map_err(|e| CoreError::Crypto(format!("getrandom failed: {e}")))?;
        let salt_hex = hex_encode(&raw_salt);
        let dk = pbkdf2_derive_impl(
            peppered.as_bytes(),
            salt_hex.as_bytes(),
            iterations,
            algorithm,
            dklen,
        )?;
        let hash_hex = hex_encode(&dk);
        Ok(format!(
            "pbkdf2_{algorithm}${iterations}${salt_hex}${hash_hex}$pepper:{}",
            self.current_id
        ))
    }

    /// Deterministically wipe all stored peppers and mark the ring closed.
    pub fn clear(&mut self) {
        self.current = None;
        self.previous.clear();
        self.closed = true;
    }
}

impl Drop for PepperRing {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Rust-owned BLAKE2b key backed by `Zeroizing<Vec<u8>>`.
pub struct Blake2Key {
    key: Zeroizing<Vec<u8>>,
    closed: bool,
}

impl Blake2Key {
    pub fn new(key: Vec<u8>) -> CoreResult<Self> {
        if key.len() > 64 {
            return Err(CoreError::InvalidParameter(
                "blake2b key must be at most 64 bytes".into(),
            ));
        }
        Ok(Self {
            key: Zeroizing::new(key),
            closed: false,
        })
    }

    fn ensure_open(&self) -> CoreResult<()> {
        if self.closed {
            return Err(CoreError::InvalidParameter("Blake2Key is closed".into()));
        }
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Return a copy of the key bytes (v4.x compatibility property only).
    pub fn key_bytes_copy(&self) -> Vec<u8> {
        if self.closed {
            return Vec::new();
        }
        self.key.as_slice().to_vec()
    }

    pub fn digest(&self, data: &[u8], digest_size: usize) -> CoreResult<Vec<u8>> {
        self.ensure_open()?;
        blake2b_digest_impl(data, &self.key, digest_size)
    }

    pub fn hash_file(&self, path: &str, digest_size: usize) -> CoreResult<Vec<u8>> {
        self.ensure_open()?;
        hash_file_blake2b_impl(path, &self.key, digest_size)
    }

    pub fn hash_many<T: AsRef<[u8]> + Sync>(
        &self,
        items: &[T],
        digest_size: usize,
    ) -> CoreResult<Vec<Vec<u8>>> {
        self.ensure_open()?;
        hash_many_blake2b_impl(items, &self.key, digest_size)
    }

    pub fn verify_many<T: AsRef<[u8]> + Sync, U: AsRef<[u8]> + Sync>(
        &self,
        pairs: &[(T, U)],
        digest_size: usize,
    ) -> CoreResult<Vec<bool>> {
        self.ensure_open()?;
        verify_many_blake2b_impl(pairs, &self.key, digest_size)
    }

    /// Deterministically wipe the stored key and mark the container closed.
    pub fn clear(&mut self) {
        self.key = Zeroizing::new(Vec::new());
        self.closed = true;
    }
}

impl Drop for Blake2Key {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::formats::scrypt_verify_formatted;
    use crate::domain::kdf::{argon2_verify_impl, bcrypt_sha256_verify_impl, bcrypt_verify_impl};

    #[test]
    fn pepper_ring_validation_rotation_and_clear() {
        assert!(PepperRing::new("bad$id".into(), Some(b"k".to_vec()), HashMap::new()).is_err());
        assert!(PepperRing::new("v1".into(), Some(vec![]), HashMap::new()).is_err());
        let mut prev = HashMap::new();
        prev.insert("v1".to_string(), b"old-pepper".to_vec());
        let mut ring = PepperRing::new("v2".into(), Some(b"new-pepper".to_vec()), prev).unwrap();

        assert!(ring.has_current());
        let h_cur = ring.apply_current(b"pw").unwrap();
        let h_old = ring.apply_for("v1", b"pw").unwrap().unwrap();
        assert_ne!(h_cur.as_str(), h_old.as_str());
        assert!(ring.apply_for("missing", b"pw").unwrap().is_none());

        // Atomic pepper + KDF paths roundtrip against apply_current.
        let b = ring.pepper_and_bcrypt_hash(b"pw", 12, false).unwrap();
        let b_phc = b
            .strip_prefix("bcrypt")
            .unwrap()
            .strip_suffix("$pepper:v2")
            .unwrap();
        assert!(bcrypt_verify_impl(h_cur.as_bytes(), b_phc).unwrap());

        let bs = ring.pepper_and_bcrypt_hash(b"pw", 12, true).unwrap();
        let bs_phc = bs
            .strip_prefix("bcrypt_sha256")
            .unwrap()
            .strip_suffix("$pepper:v2")
            .unwrap();
        assert!(bcrypt_sha256_verify_impl(h_cur.as_bytes(), bs_phc).unwrap());

        let a = ring
            .pepper_and_argon2_hash(b"pw", 2, 32768, 1, 32, 16)
            .unwrap();
        let a_phc = a
            .strip_prefix("argon2")
            .unwrap()
            .strip_suffix("$pepper:v2")
            .unwrap();
        assert!(argon2_verify_impl(h_cur.as_bytes(), a_phc, 1_048_576, 64, 16).unwrap());

        let s = ring
            .pepper_and_scrypt_hash(b"pw", 16384, 8, 1, 64, 16)
            .unwrap();
        let s_base = s.strip_suffix("$pepper:v2").unwrap();
        assert!(scrypt_verify_formatted(
            h_cur.as_bytes(),
            s_base,
            16384,
            1,
            1,
            1 << 20,
            32,
            16,
            64
        ));

        let p = ring
            .pepper_and_pbkdf2_hash(b"pw", 150_000, "sha256", 32, 16)
            .unwrap();
        assert!(p.starts_with("pbkdf2_sha256$150000$") && p.ends_with("$pepper:v2"));

        ring.clear();
        assert!(ring.is_closed());
        assert!(!ring.has_current());
        assert!(ring.apply_current(b"pw").is_err());
    }

    #[test]
    fn blake2_key_validation_and_clear() {
        assert!(Blake2Key::new(vec![0u8; 65]).is_err());
        let mut key = Blake2Key::new(b"secret".to_vec()).unwrap();
        let d = key.digest(b"abc", 32).unwrap();
        assert_eq!(d, blake2b_digest_impl(b"abc", b"secret", 32).unwrap());
        let batch = key.hash_many(&[b"a".to_vec(), b"b".to_vec()], 32).unwrap();
        assert_eq!(batch.len(), 2);
        let pairs = vec![
            (b"a".to_vec(), batch[0].clone()),
            (b"b".to_vec(), vec![0u8; 32]),
        ];
        assert_eq!(key.verify_many(&pairs, 32).unwrap(), vec![true, false]);

        key.clear();
        assert!(key.is_closed());
        assert!(key.digest(b"abc", 32).is_err());
    }
}
