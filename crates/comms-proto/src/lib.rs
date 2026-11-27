//! comms/0 protocol: types, canonical JSON, crypto composition, envelope seal/open.
//! See SPEC.md at the repository root; section numbers in comments refer to it.

pub mod addr;
pub mod b64;
pub mod crypto;
pub mod envelope;
pub mod jcs;
pub mod types;
pub mod uuid7;

pub use types::*;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("format: {0}")]
    Format(String),
    #[error("crypto: {0}")]
    Crypto(&'static str),
    #[error("bad signature")]
    BadSignature,
    #[error("unknown sender device")]
    UnknownDevice,
    #[error("no usable prekey")]
    NoPrekey,
    #[error("envelope has no entry for this device")]
    NotForMe,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before 1970")
        .as_millis() as i64
}
