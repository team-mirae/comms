//! Wire types (SPEC §3.4, §4.2, §5.1, §7.1).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::b64::serde_bytes;
use crate::{crypto, jcs, Error};

pub const PROTOCOL: &str = "comms/0";
pub const MAX_CONTENT_BYTES: usize = 65_536;
pub const MAX_ATTACHMENTS: usize = 32;
pub const MAX_ENVELOPE_BYTES: usize = 1 << 20;

pub mod ctx {
    pub const PROFILE: &str = "comms/0 profile";
    pub const ROTATE: &str = "comms/0 rotate";
    pub const DEVICE: &str = "comms/0 device";
    pub const ENVELOPE: &str = "comms/0 envelope";
    pub const REQUEST: &str = "comms/0 request";
    pub const WRAP: &str = "comms/0 wrap";
    pub const BLOB: &str = "comms/0 blob";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Human,
    Agent,
}

/// SPEC §4.1: derived, never transmitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    H2H,
    H2A,
    A2H,
    A2A,
}

impl MessageType {
    pub fn of(sender: Kind, recipient: Kind) -> Self {
        match (sender, recipient) {
            (Kind::Human, Kind::Human) => Self::H2H,
            (Kind::Human, Kind::Agent) => Self::H2A,
            (Kind::Agent, Kind::Human) => Self::A2H,
            (Kind::Agent, Kind::Agent) => Self::A2A,
        }
    }

    pub fn notifies(self) -> bool {
        matches!(self, Self::H2H | Self::A2H)
    }
}

/// `{ "body": ..., "sig": ... }`. The body is kept as raw JSON so that the signature is checked
/// over exactly what the signer sent, unknown fields included.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signed {
    pub body: Value,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl Signed {
    pub fn sign<T: Serialize>(body: &T, key: &crypto::SigSecret, ctx: &str) -> Result<Self, Error> {
        let body = serde_json::to_value(body).map_err(|e| Error::Format(e.to_string()))?;
        let sig = key.sign(ctx, jcs::canonicalize(&body)?.as_bytes());
        Ok(Self { body, sig })
    }

    pub fn verify(&self, public: &[u8], ctx: &str) -> Result<(), Error> {
        crypto::verify(public, ctx, jcs::canonicalize(&self.body)?.as_bytes(), &self.sig)
    }

    pub fn parse<T: for<'de> Deserialize<'de>>(&self) -> Result<T, Error> {
        serde_json::from_value(self.body.clone()).map_err(|e| Error::Format(e.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prekey {
    #[serde(with = "serde_bytes")]
    pub prekey_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub kem_key: Vec<u8>,
    pub not_after: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    #[serde(with = "serde_bytes")]
    pub device_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signing_key: Vec<u8>,
    pub prekeys: Vec<Prekey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rotation {
    #[serde(with = "serde_bytes")]
    pub old_identity_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileBody {
    pub v: u32,
    pub address: String,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(with = "serde_bytes")]
    pub identity_key: Vec<u8>,
    pub devices: Vec<Device>,
    pub updated: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<Rotation>,
}

impl ProfileBody {
    pub fn device(&self, id: &[u8]) -> Option<&Device> {
        self.devices.iter().find(|d| d.device_id == id)
    }
}

/// A profile whose signature has been checked against its own `identity_key`.
/// Pinning (SPEC §3.5) is the caller's job.
pub fn verify_profile(signed: &Signed, expect_address: &str) -> Result<ProfileBody, Error> {
    let body: ProfileBody = signed.parse()?;
    signed.verify(&body.identity_key, ctx::PROFILE)?;
    if body.address != expect_address {
        return Err(Error::Format("profile address mismatch".into()));
    }
    crate::addr::validate(&body.address)?;
    Ok(body)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub url: String,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    #[serde(with = "serde_bytes")]
    pub sha256: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub ts: i64,
    pub from: String,
    pub to: String,
    pub content: String,
    pub attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<Value>,
}

impl Message {
    /// New message with a fresh UUIDv7 and matching `ts`.
    pub fn new(from: &str, to: &str, content: &str) -> Self {
        let id = uuid::Uuid::now_v7();
        Self {
            ts: crate::uuid7::timestamp_ms(&id),
            id: id.hyphenated().to_string(),
            from: from.into(),
            to: to.into(),
            content: content.into(),
            attachments: vec![],
            in_reply_to: None,
            ext: None,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        let id = crate::uuid7::parse(&self.id)?;
        if crate::uuid7::timestamp_ms(&id) != self.ts {
            return Err(Error::Format("ts does not match UUIDv7 timestamp".into()));
        }
        crate::addr::validate(&self.from)?;
        crate::addr::validate(&self.to)?;
        if self.content.len() > MAX_CONTENT_BYTES {
            return Err(Error::Format("content too large".into()));
        }
        if self.content.is_empty() && self.attachments.is_empty() {
            return Err(Error::Format("empty message".into()));
        }
        if self.attachments.len() > MAX_ATTACHMENTS {
            return Err(Error::Format("too many attachments".into()));
        }
        if let Some(r) = &self.in_reply_to {
            crate::uuid7::parse(r)?;
        }
        for a in &self.attachments {
            if a.key.len() != 32 || a.sha256.len() != 32 || !a.url.starts_with("http") {
                return Err(Error::Format("invalid attachment".into()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientEntry {
    #[serde(with = "serde_bytes")]
    pub device_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub prekey_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub kem_ct: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub wrapped_key: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub v: u32,
    pub id: String,
    pub from: String,
    #[serde(with = "serde_bytes")]
    pub from_device: Vec<u8>,
    pub to: String,
    pub ts: i64,
    pub recipients: Vec<RecipientEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    /// Raw JSON, so the hash covers exactly what the sender signed.
    pub header: Value,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl Envelope {
    pub fn header(&self) -> Result<Header, Error> {
        serde_json::from_value(self.header.clone()).map_err(|e| Error::Format(e.to_string()))
    }
}
