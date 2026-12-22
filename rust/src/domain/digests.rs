//! Digest primitives backed by audited RustCrypto / official crates.

use blake2::digest::core_api::{Buffer, UpdateCore, VariableOutputCore};
use blake2::Blake2bVarCore;
use digest::generic_array::GenericArray;
use digest::typenum::U64;
use digest::{Digest, Update, VariableOutput};
use zeroize::Zeroizing;

use crate::domain::error::{CoreError, CoreResult};

/// Raw digest bytes for a named algorithm.
pub fn digest_bytes_impl(algorithm: &str, data: &[u8]) -> CoreResult<Vec<u8>> {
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
            return Err(CoreError::UnsupportedAlgorithm(format!(
                "unsupported digest algorithm: {algorithm}"
            )))
        }
    };
    Ok(out)
}

/// Validate BLAKE2b runtime parameters.
pub fn validate_blake2b_params(key: &[u8], digest_size: usize) -> CoreResult<()> {
    if !(1..=64).contains(&digest_size) {
        return Err(CoreError::InvalidParameter(
            "blake2b digest_size must be 1..=64".to_string(),
        ));
    }
    if key.len() > 64 {
        return Err(CoreError::InvalidParameter(
            "blake2b key must be at most 64 bytes".to_string(),
        ));
    }
    Ok(())
}

/// Streaming BLAKE2b state supporting both unkeyed and keyed variable-output modes.
pub enum Blake2bStream {
    Unkeyed(blake2::Blake2bVar, usize),
    Keyed(Box<Blake2bVarCore>, Box<Buffer<Blake2bVarCore>>, usize),
}

impl Blake2bStream {
    pub fn new(key: &[u8], digest_size: usize) -> CoreResult<Self> {
        validate_blake2b_params(key, digest_size)?;
        if key.is_empty() {
            let hasher = blake2::Blake2bVar::new(digest_size)
                .map_err(|_| CoreError::InvalidParameter("invalid blake2b digest_size".into()))?;
            return Ok(Self::Unkeyed(hasher, digest_size));
        }
        // Keyed mode: parameter block carries key length and the zero-padded
        // 128-byte key block is fed before message bytes (RFC 7693).
        let mut core = Blake2bVarCore::new_with_params(&[], &[], key.len(), digest_size);
        let mut buffer: Buffer<Blake2bVarCore> = Default::default();
        let mut padded_key = Zeroizing::new([0u8; 128]);
        padded_key[..key.len()].copy_from_slice(key);
        buffer.digest_blocks(&*padded_key, |blocks| core.update_blocks(blocks));
        Ok(Self::Keyed(Box::new(core), Box::new(buffer), digest_size))
    }

    pub fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Unkeyed(hasher, _) => hasher.update(chunk),
            Self::Keyed(core, buffer, _) => {
                buffer.digest_blocks(chunk, |blocks| core.update_blocks(blocks));
            }
        }
    }

    pub fn finalize(self) -> CoreResult<Vec<u8>> {
        match self {
            Self::Unkeyed(hasher, digest_size) => {
                let mut out = vec![0u8; digest_size];
                hasher
                    .finalize_variable(&mut out)
                    .map_err(|_| CoreError::Crypto("blake2b finalize failed".into()))?;
                Ok(out)
            }
            Self::Keyed(mut core, mut buffer, digest_size) => {
                let mut full = GenericArray::<u8, U64>::default();
                core.finalize_variable_core(&mut buffer, &mut full);
                Ok(full[..digest_size].to_vec())
            }
        }
    }
}

/// BLAKE2b with configurable key and digest size (RFC 7693), matching
/// `hashlib.blake2b(digest_size=..., key=...)` byte for byte without copying `data`.
pub fn blake2b_digest_impl(data: &[u8], key: &[u8], digest_size: usize) -> CoreResult<Vec<u8>> {
    let mut stream = Blake2bStream::new(key, digest_size)?;
    stream.update(data);
    stream.finalize()
}

/// Lowercase hexadecimal encoding shared across Rust modules.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// HMAC-SHA256 returning lowercase hexadecimal digest string.
pub fn hmac_sha256_hex_impl(key: &[u8], data: &[u8]) -> CoreResult<String> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| CoreError::InvalidParameter(format!("invalid HMAC key: {e}")))?;
    Mac::update(&mut mac, data);
    let tag_bytes: [u8; 32] = mac.finalize().into_bytes().into();
    let tag = Zeroizing::new(tag_bytes);
    Ok(hex_encode(&*tag))
}

/// CSPRNG bytes via the OS (`getrandom`).
pub fn random_bytes_impl(n: usize) -> CoreResult<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| CoreError::Crypto(format!("getrandom failed: {e}")))?;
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
        // keyed, empty input: hashlib.blake2b(b"", digest_size=32, key=b"key")
        assert_eq!(
            hex(&blake2b_digest_impl(b"", b"key", 32).unwrap()),
            "e65edfce5a36261cd824cb0f0da736b1109dcf20d2b831d598f337bb3552a3e4"
        );
        // keyed, exact 128-byte block: hashlib.blake2b(b"a"*128, digest_size=32, key=b"key")
        assert_eq!(
            hex(&blake2b_digest_impl(&[b'a'; 128], b"key", 32).unwrap()),
            "3481b35f829cfc97d74401cd955fb5ff8794f9bb850f020ccde4cf8480881566"
        );
        // keyed, multi-block (500 bytes): hashlib.blake2b(b"x"*500, digest_size=32, key=b"secret-key")
        assert_eq!(
            hex(&blake2b_digest_impl(&[b'x'; 500], b"secret-key", 32).unwrap()),
            "616370f7cdaca37107dfbc1a764409399e89db223d7bedf14ea2975f0fb036e3"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case2() {
        assert_eq!(
            hmac_sha256_hex_impl(b"Jefe", b"what do ya want for nothing?").unwrap(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
