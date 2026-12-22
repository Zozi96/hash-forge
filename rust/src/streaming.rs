//! File streaming and parallel batch digests.

use digest::Digest;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::prelude::*;
use std::io::Read;
use subtle::ConstantTimeEq;

use crate::digests::{
    blake2b_digest_impl, digest_bytes_impl, validate_blake2b_params, Blake2bStream,
};

const MIN_CHUNK_SIZE: u64 = 4 * 1024;
const MAX_CHUNK_SIZE: u64 = 256 * 1024;
const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
const BLAKE3_MMAP_THRESHOLD: u64 = 16 * 1024 * 1024;

enum DynHasher {
    Blake3(Box<blake3::Hasher>),
    Blake2bVar(blake2::Blake2bVar),
    Sha3_256(sha3::Sha3_256),
    Sha3_512(sha3::Sha3_512),
    Ripemd160(ripemd::Ripemd160),
    Sha512(sha2::Sha512),
    Sha256(sha2::Sha256),
    Sha224(sha2::Sha224),
    Sha384(sha2::Sha384),
}

impl DynHasher {
    fn new(algorithm: &str) -> PyResult<Self> {
        Ok(match algorithm {
            "blake3" => Self::Blake3(Box::new(blake3::Hasher::new())),
            "sha3_256" => Self::Sha3_256(sha3::Sha3_256::new()),
            "sha3_512" => Self::Sha3_512(sha3::Sha3_512::new()),
            "ripemd160" => Self::Ripemd160(ripemd::Ripemd160::new()),
            "sha512" => Self::Sha512(sha2::Sha512::new()),
            "sha256" => Self::Sha256(sha2::Sha256::new()),
            "sha224" => Self::Sha224(sha2::Sha224::new()),
            "sha384" => Self::Sha384(sha2::Sha384::new()),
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
            Self::Blake3(h) => {
                h.update(chunk);
            }
            Self::Sha3_256(h) => digest::Update::update(h, chunk),
            Self::Sha3_512(h) => digest::Update::update(h, chunk),
            Self::Ripemd160(h) => digest::Update::update(h, chunk),
            Self::Sha512(h) => digest::Update::update(h, chunk),
            Self::Sha256(h) => digest::Update::update(h, chunk),
            Self::Sha224(h) => digest::Update::update(h, chunk),
            Self::Sha384(h) => digest::Update::update(h, chunk),
            Self::Blake2bVar(h) => digest::Update::update(h, chunk),
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            Self::Blake3(h) => h.finalize().as_bytes().to_vec(),
            Self::Sha3_256(h) => h.finalize().to_vec(),
            Self::Sha3_512(h) => h.finalize().to_vec(),
            Self::Ripemd160(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha224(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Blake2bVar(h) => {
                let mut out = vec![0u8; 64];
                digest::VariableOutput::finalize_variable(h, &mut out).expect("64-byte buffer");
                out
            }
        }
    }
}

fn chunk_size_for(path: &str) -> usize {
    std::fs::metadata(path)
        .map(|m| m.len().clamp(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE) as usize)
        .unwrap_or(DEFAULT_CHUNK_SIZE)
}

fn stream_file(path: &str, mut on_chunk: impl FnMut(&[u8])) -> PyResult<()> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| PyValueError::new_err(format!("cannot open file: {e}")))?;
    let mut buf = vec![0u8; chunk_size_for(path)];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| PyValueError::new_err(format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        on_chunk(&buf[..n]);
    }
    Ok(())
}

/// Hash a file with bounded memory: chunked reads, plus `suffix` bytes
/// appended after the file contents (used for salted formats). BLAKE3
/// uses memory-mapped, rayon-parallel hashing for large regular files,
/// falling back cleanly to chunked streaming if mmap fails.
pub fn hash_file_impl(algorithm: &str, path: &str, suffix: &[u8]) -> PyResult<Vec<u8>> {
    if algorithm == "blake3" && suffix.is_empty() {
        let mut hasher = blake3::Hasher::new();
        let use_mmap = std::fs::metadata(path)
            .map(|m| m.is_file() && m.len() >= BLAKE3_MMAP_THRESHOLD)
            .unwrap_or(false);
        if use_mmap && hasher.update_mmap_rayon(path).is_ok() {
            return Ok(hasher.finalize().as_bytes().to_vec());
        }
        stream_file(path, |chunk| {
            hasher.update(chunk);
        })?;
        return Ok(hasher.finalize().as_bytes().to_vec());
    }
    let mut hasher = DynHasher::new(algorithm)?;
    stream_file(path, |chunk| hasher.update(chunk))?;
    if !suffix.is_empty() {
        hasher.update(suffix);
    }
    Ok(hasher.finalize())
}

/// Stream a file through BLAKE2b with arbitrary `key` and `digest_size`.
pub fn hash_file_blake2b_impl(path: &str, key: &[u8], digest_size: usize) -> PyResult<Vec<u8>> {
    let mut stream = Blake2bStream::new(key, digest_size)?;
    stream_file(path, |chunk| stream.update(chunk))?;
    stream.finalize()
}

/// Parallel batch digest: crosses the FFI boundary once and releases the GIL
/// (caller's responsibility via `py.detach` in `lib.rs`).
pub fn hash_many_impl<T: AsRef<[u8]> + Sync>(
    algorithm: &str,
    items: &[T],
) -> PyResult<Vec<Vec<u8>>> {
    // Validate algorithm upfront even when `items` is empty.
    let _ = digest_bytes_impl(algorithm, &[])?;
    items
        .par_iter()
        .map(|item| digest_bytes_impl(algorithm, item.as_ref()))
        .collect()
}

/// Parallel batch BLAKE2b digest.
pub fn hash_many_blake2b_impl<T: AsRef<[u8]> + Sync>(
    items: &[T],
    key: &[u8],
    digest_size: usize,
) -> PyResult<Vec<Vec<u8>>> {
    validate_blake2b_params(key, digest_size)?;
    items
        .par_iter()
        .map(|item| blake2b_digest_impl(item.as_ref(), key, digest_size))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parallel batch salted digest (e.g. `sha3_256`/`sha3_512`): generates a
/// CSPRNG hex salt per item and hashes `item || salt_hex_bytes`.
pub fn hash_many_salted_impl<T: AsRef<[u8]> + Sync>(
    algorithm: &str,
    items: &[T],
    salt_len: usize,
) -> PyResult<Vec<(String, Vec<u8>)>> {
    let _ = DynHasher::new(algorithm)?;
    items
        .par_iter()
        .map(|item| {
            let mut raw_salt = vec![0u8; salt_len];
            getrandom::getrandom(&mut raw_salt)
                .map_err(|e| PyValueError::new_err(format!("getrandom failed: {e}")))?;
            let salt_hex = hex_encode(&raw_salt);
            let mut hasher = DynHasher::new(algorithm)?;
            hasher.update(item.as_ref());
            hasher.update(salt_hex.as_bytes());
            Ok((salt_hex, hasher.finalize()))
        })
        .collect()
}

/// Parallel batch digest verification using constant-time comparison (`subtle`).
pub fn verify_many_digest_impl<T: AsRef<[u8]> + Sync, U: AsRef<[u8]> + Sync>(
    algorithm: &str,
    pairs: &[(T, U)],
) -> PyResult<Vec<bool>> {
    let _ = digest_bytes_impl(algorithm, &[])?;
    pairs
        .par_iter()
        .map(|(data, expected)| {
            let got = digest_bytes_impl(algorithm, data.as_ref())?;
            Ok(bool::from(got.as_slice().ct_eq(expected.as_ref())))
        })
        .collect()
}

/// Parallel batch BLAKE2b verification using constant-time comparison (`subtle`).
pub fn verify_many_blake2b_impl<T: AsRef<[u8]> + Sync, U: AsRef<[u8]> + Sync>(
    pairs: &[(T, U)],
    key: &[u8],
    digest_size: usize,
) -> PyResult<Vec<bool>> {
    validate_blake2b_params(key, digest_size)?;
    pairs
        .par_iter()
        .map(|(data, expected)| {
            let got = blake2b_digest_impl(data.as_ref(), key, digest_size)?;
            Ok(bool::from(got.as_slice().ct_eq(expected.as_ref())))
        })
        .collect()
}

/// Parallel batch salted digest verification (`data || salt` vs `expected`).
pub fn verify_many_salted_impl<
    T: AsRef<[u8]> + Sync,
    S: AsRef<[u8]> + Sync,
    U: AsRef<[u8]> + Sync,
>(
    algorithm: &str,
    triples: &[(T, S, U)],
) -> PyResult<Vec<bool>> {
    let _ = DynHasher::new(algorithm)?;
    triples
        .par_iter()
        .map(|(data, salt, expected)| {
            let mut hasher = DynHasher::new(algorithm)?;
            hasher.update(data.as_ref());
            hasher.update(salt.as_ref());
            let got = hasher.finalize();
            Ok(bool::from(got.as_slice().ct_eq(expected.as_ref())))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_many_matches_single() {
        let items = vec![b"a".to_vec(), b"b".to_vec(), b"abc".to_vec()];
        let batch = hash_many_impl("blake3", &items).unwrap();
        for (item, got) in items.iter().zip(batch.iter()) {
            assert_eq!(&digest_bytes_impl("blake3", item).unwrap(), got);
        }
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = items.into_iter().zip(batch).collect();
        pairs.push((b"abc".to_vec(), vec![0u8; 32]));
        assert_eq!(
            verify_many_digest_impl("blake3", &pairs).unwrap(),
            vec![true, true, true, false]
        );
    }

    #[test]
    fn salted_batch_roundtrip() {
        let items = vec![b"one".to_vec(), b"two".to_vec()];
        let batch = hash_many_salted_impl("sha3_256", &items, 16).unwrap();
        assert_eq!(batch[0].0.len(), 32);
        let triples: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = items
            .iter()
            .zip(batch.iter())
            .map(|(data, (salt, digest))| (data.clone(), salt.as_bytes().to_vec(), digest.clone()))
            .collect();
        assert_eq!(
            verify_many_salted_impl("sha3_256", &triples).unwrap(),
            vec![true, true]
        );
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
        assert_eq!(
            hash_file_blake2b_impl(p, b"key", 32).unwrap(),
            blake2b_digest_impl(b"streaming-data", b"key", 32).unwrap()
        );
        std::fs::remove_file(&path).ok();
    }
}
