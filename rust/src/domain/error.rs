//! Domain-level error type independent of PyO3 bindings.

use std::fmt;

/// Error returned by pure-Rust domain operations.
#[derive(Debug)]
pub enum CoreError {
    /// Requested digest or KDF algorithm is not supported.
    UnsupportedAlgorithm(String),
    /// Caller supplied invalid parameters or out-of-range configuration.
    InvalidParameter(String),
    /// Password exceeds bcrypt's 72-byte hard limit.
    PasswordTooLong,
    /// Underlying filesystem I/O error.
    Io(std::io::Error),
    /// Timed out waiting for a concurrency or memory budget permit.
    PoolTimeout(f64),
    /// Error raised by an underlying audited cryptographic crate.
    Crypto(String),
}

/// Convenience result alias for pure-Rust domain functions.
pub type CoreResult<T> = Result<T, CoreError>;

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm(msg) => f.write_str(msg),
            Self::InvalidParameter(msg) => f.write_str(msg),
            Self::PasswordTooLong => f.write_str(
                "bcrypt password cannot be longer than 72 bytes; use bcrypt_sha256 for longer passwords",
            ),
            Self::Io(err) => write!(f, "{err}"),
            Self::PoolTimeout(secs) => write!(
                f,
                "hash-forge backpressure: timed out acquiring a hashing slot (>{secs}s); reject or retry the request"
            ),
            Self::Crypto(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
