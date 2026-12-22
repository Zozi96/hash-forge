//! File streaming and parallel batch digests.

use digest::Digest;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::prelude::*;
use std::io::Read;

use crate::digests::{blake2b_digest_impl, digest_bytes_impl};

enum DynHasher {
    Blake2bVar(blake2::Blake2bVar),
    Sha3_256(sha3::Sha3_256),
    Sha3_512(sha3::Sha3_512),
    Ripemd160(ripemd::Ripemd160),
    Sha512(sha2::Sha512),
    Sha256(sha2::Sha256),
}

impl DynHasher {
    fn new(algorithm: &str) -> PyResult<Self> {
        Ok(match algorithm {
            "sha3_256" => Self::Sha3_256(sha3::Sha3_256::new()),
            "sha3_512" => Self::Sha3_512(sha3::Sha3_512::new()),
            "ripemd160" => Self::Ripemd160(ripemd::Ripemd160::new()),
            "sha512" => Self::Sha512(sha2::Sha512::new()),
            "sha256" => Self::Sha256(sha2::Sha256::new()),
            "blake2b" => Self::Blake2bVar(
                <blake2::Blake2bVar as digest::VariableOutput>::new(64)
                    .map_err(|_| PyValueError::new_err("invalid blake2b size"))?,
            ),
            _ => {
                return Err(PyValueError::new_err(format!(
                    "unsupported streaming algorithm: {algorithm}"
                )))
            }
        })
    }
    fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Sha3_256(h) => digest::Update::update(h, chunk),
            Self::Sha3_512(h) => digest::Update::update(h, chunk),
            Self::Ripemd160(h) => digest::Update::update(h, chunk),
            Self::Sha512(h) => digest::Update::update(h, chunk),
            Self::Sha256(h) => digest::Update::update(h, chunk),
            Self::Blake2bVar(h) => digest::Update::update(h, chunk),
        }
    }
    fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha3_256(h) => h.finalize().to_vec(),
            Self::Sha3_512(h) => h.finalize().to_vec(),
            Self::Ripemd160(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Blake2bVar(h) => {
                let mut out = vec![0u8; 64];
                digest::VariableOutput::finalize_variable(h, &mut out).expect("64-byte buffer");
                out
            }
        }
    }
}

/// Hash a file with bounded memory: chunked reads, plus `suffix` bytes
/// appended after the file contents (used for salted formats). BLAKE3
/// uses memory-mapped, rayon-parallel hashing for large files.
pub fn hash_file_impl(algorithm: &str, path: &str, suffix: &[u8]) -> PyResult<Vec<u8>> {
    if algorithm == "blake3" && suffix.is_empty() {
        let metadata = std::fs::metadata(path)
            .map_err(|e| PyValueError::new_err(format!("cannot stat file: {e}")))?;
        let mut hasher = blake3::Hasher::new();
        if metadata.len() >= 16 * 1024 * 1024 {
            hasher
                .update_mmap_rayon(path)
                .map_err(|e| PyValueError::new_err(format!("mmap hash failed: {e}")))?;
        } else {
            let mut file = std::fs::File::open(path)
                .map_err(|e| PyValueError::new_err(format!("cannot open file: {e}")))?;
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| PyValueError::new_err(format!("read failed: {e}")))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        return Ok(hasher.finalize().as_bytes().to_vec());
    }
    if algorithm == "blake3" {
        let mut hasher = blake3::Hasher::new();
        let mut file = std::fs::File::open(path)
            .map_err(|e| PyValueError::new_err(format!("cannot open file: {e}")))?;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| PyValueError::new_err(format!("read failed: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        hasher.update(suffix);
        return Ok(hasher.finalize().as_bytes().to_vec());
    }
    let mut hasher = DynHasher::new(algorithm)?;
    let mut file = std::fs::File::open(path)
        .map_err(|e| PyValueError::new_err(format!("cannot open file: {e}")))?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| PyValueError::new_err(format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if !suffix.is_empty() {
        hasher.update(suffix);
    }
    Ok(hasher.finalize())
}

/// Parallel batch digest: crosses the FFI boundary once and releases
/// the GIL (caller's responsibility via `allow_threads` in lib.rs).
pub fn hash_many_impl(algorithm: &str, items: &[Vec<u8>]) -> PyResult<Vec<Vec<u8>>> {
    items
        .par_iter()
        .map(|item| digest_bytes_impl(algorithm, item))
        .collect()
}

/// Parallel batch BLAKE2b digest.
pub fn hash_many_blake2b_impl(
    items: &[Vec<u8>],
    key: &[u8],
    digest_size: usize,
) -> PyResult<Vec<Vec<u8>>> {
    items
        .par_iter()
        .map(|item| blake2b_digest_impl(item, key, digest_size))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_many_matches_single() {
        let items = vec![b"a".to_vec(), b"b".to_vec(), b"abc".to_vec()];
        let batch = hash_many_impl("blake3", &items).unwrap();
        for (item, got) in items.iter().zip(batch.iter()) {
            assert_eq!(&digest_bytes_impl("blake3", item).unwrap(), got);
        }
    }

    #[test]
    fn hash_file_matches_digest() {
        let dir = std::env::temp_dir();
        let path = dir.join("hash-forge-streaming-test.bin");
        std::fs::write(&path, b"streaming-data").unwrap();
        let p = path.to_str().unwrap();
        assert_eq!(
            hash_file_impl("sha3_256", p, b"").unwrap(),
            digest_bytes_impl("sha3_256", b"streaming-data").unwrap()
        );
        assert_eq!(
            hash_file_impl("blake3", p, b"").unwrap(),
            digest_bytes_impl("blake3", b"streaming-data").unwrap()
        );
        assert_eq!(
            hash_file_impl("sha3_256", p, b"salt").unwrap(),
            digest_bytes_impl("sha3_256", b"streaming-datasalt").unwrap()
        );
        std::fs::remove_file(&path).ok();
    }
}
