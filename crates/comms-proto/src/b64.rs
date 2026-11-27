//! base64url without padding (SPEC §6.6).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::Error;

pub fn enc(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn dec(s: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Format("invalid base64url".into()))
}

/// serde adapter: `#[serde(with = "crate::b64::serde_bytes")]` on `Vec<u8>` fields.
pub mod serde_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::enc(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        super::dec(&s).map_err(serde::de::Error::custom)
    }
}
