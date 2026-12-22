//! Digest primitives backed by audited RustCrypto / official crates.

use blake2::digest::core_api::{Buffer, UpdateCore, VariableOutputCore};
use blake2::Blake2bVarCore;
use digest::generic_array::GenericArray;
use digest::typenum::U64;
use digest::{Digest, Update, VariableOutput};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// Raw digest bytes for a named algorithm.
pub fn digest_bytes_impl(algorithm: &str, data: &[u8]) -> PyResult<Vec<u8>> {
    let out = match algorithm {
        "blake3" => blake3::hash(data).as_bytes().to_vec(),
        "sha3_256" => sha3::Sha3_256::digest(data).to_vec(),
        "sha3_512" => sha3::Sha3_512::digest(data).to_vec(),
        "ripemd160" => ripemd::Ripemd160::digest(data).to_vec(),
        "sha512" => sha2::Sha512::digest(data).to_vec(),
        "sha256" => sha2::Sha256::digest(data).to_vec(),
        "sha224" => sha2::Sha224::digest(data).to_vec(),
        "sha384" => sha2::Sha384::digest(data).to_vec(),
        _ => {
            return Err(PyValueError::new_err(format!(
                "unsupported digest algorithm: {algorithm}"
            )))
        }
    };
    Ok(out)
}

/// BLAKE2b with configurable key and digest size (RFC 7693), matching
/// `hashlib.blake2b(digest_size=..., key=...)` byte for byte.
pub fn blake2b_digest_impl(data: &[u8], key: &[u8], digest_size: usize) -> PyResult<Vec<u8>> {
    if !(1..=64).contains(&digest_size) {
        return Err(PyValueError::new_err("blake2b digest_size must be 1..=64"));
    }
    if key.len() > 64 {
        return Err(PyValueError::new_err(
            "blake2b key must be at most 64 bytes",
        ));
    }
    if key.is_empty() {
        let mut hasher = blake2::Blake2bVar::new(digest_size)
            .map_err(|_| PyValueError::new_err("invalid blake2b digest_size"))?;
        hasher.update(data);
        let mut out = vec![0u8; digest_size];
        hasher
            .finalize_variable(&mut out)
            .map_err(|_| PyValueError::new_err("blake2b finalize failed"))?;
        return Ok(out);
    }
    // Keyed mode: parameter block carries the key length and the padded key
    // block is fed first (exactly the construction used by the crate's MAC
    // wrapper, generalised to a runtime output size).
    let mut core = Blake2bVarCore::new_with_params(&[], &[], key.len(), digest_size);
    let mut buffer: Buffer<Blake2bVarCore> = Default::default();
    let mut padded_key = [0u8; 128];
    padded_key[..key.len()].copy_from_slice(key);
    let mut input = Vec::with_capacity(padded_key.len() + data.len());
    input.extend_from_slice(&padded_key);
    input.extend_from_slice(data);
    buffer.digest_blocks(&input, |blocks| core.update_blocks(blocks));
    let mut full = GenericArray::<u8, U64>::default();
    core.finalize_variable_core(&mut buffer, &mut full);
    Ok(full[..digest_size].to_vec())
}

/// CSPRNG bytes via the OS (`getrandom`).
pub fn random_bytes_impl(n: usize) -> PyResult<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf)
        .map_err(|e| PyValueError::new_err(format!("getrandom failed: {e}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn known_answers() {
        assert_eq!(
            hex(&digest_bytes_impl("blake3", b"").unwrap()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&digest_bytes_impl("sha3_256", b"abc").unwrap()),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(&digest_bytes_impl("ripemd160", b"abc").unwrap()),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        assert_eq!(
            hex(&digest_bytes_impl("sha512", b"abc").unwrap()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn blake2b_matches_hashlib_vectors() {
        // hashlib.blake2b(b"abc") default 64-byte output
        assert_eq!(
            hex(&blake2b_digest_impl(b"abc", b"", 64).unwrap()),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // keyed, 32-byte output: hashlib.blake2b(b"abc", digest_size=32, key=b"key")
        assert_eq!(
            hex(&blake2b_digest_impl(b"abc", b"key", 32).unwrap()),
            "0330531d097355a3f72e80d55c1245ccf79f1704431c6e3887938320442c23c0"
        );
    }
}
