//! Agent runtime (SPEC §8.4, non-normative). Agents' keys live on the node; every message an
//! agent sends or receives goes through full seal/open, including agent-to-agent on this node.

use std::sync::{Arc, Mutex};

use comms_proto::envelope::{self, SenderDevice};
use comms_proto::{b64, crypto, now_ms, types::ctx, Device, Envelope, Kind, Message, Prekey, ProfileBody, Signed};
use serde::{Deserialize, Serialize};

use crate::node::{anyhow_lite, read_json, write_json, AgentConfig, Node};

const DAY: i64 = 86_400_000;
const PREKEY_LIFETIME: i64 = 7 * DAY;
const PREKEY_RENEW_BEFORE: i64 = 3 * DAY;
const PREKEY_KEEP_AFTER: i64 = 14 * DAY;

#[derive(Clone, Serialize, Deserialize)]
struct PrekeySecret {
    #[serde(with = "b64::serde_bytes")]
    prekey_id: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    seed: Vec<u8>,
    not_after: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Secrets {
    #[serde(with = "b64::serde_bytes")]
    identity_seed: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    device_id: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    device_seed: Vec<u8>,
    prekeys: Vec<PrekeySecret>,
}

pub struct AgentKeys {
    pub cfg: AgentConfig,
    secrets: Mutex<Secrets>,
}

impl AgentKeys {
    pub fn load_or_create(node: &Node, cfg: &AgentConfig) -> anyhow_lite::Result<Self> {
        let path = node.path(format!("agents/{}/secrets.json", cfg.local));
        let secrets = match read_json::<Secrets>(&path) {
            Some(s) => s,
            None => {
                let s = Secrets {
                    identity_seed: crypto::SigSecret::generate().seed.to_vec(),
                    device_id: crypto::random::<16>().to_vec(),
                    device_seed: crypto::SigSecret::generate().seed.to_vec(),
                    prekeys: vec![],
                };
                write_json(&path, &s)?;
                tracing::info!(agent = %cfg.local, "generated agent keys");
                s
            }
        };
        let k = Self { cfg: cfg.clone(), secrets: Mutex::new(secrets) };
        k.maintain(node)?;
        Ok(k)
    }

    /// Rotate prekeys and republish the profile when needed (SPEC §6.5).
    pub fn maintain(&self, node: &Node) -> anyhow_lite::Result<()> {
        let now = now_ms();
        let mut s = self.secrets.lock().unwrap();
        let before = s.prekeys.len();
        s.prekeys.retain(|p| p.not_after + PREKEY_KEEP_AFTER > now);
        let mut changed = s.prekeys.len() != before;
        if s.prekeys.iter().map(|p| p.not_after).max().unwrap_or(0) < now + PREKEY_RENEW_BEFORE {
            s.prekeys.push(PrekeySecret {
                prekey_id: crypto::random::<16>().to_vec(),
                seed: crypto::KemSecret::generate().seed.to_vec(),
                not_after: now + PREKEY_LIFETIME,
            });
            changed = true;
        }
        if changed || node.local_profile(&self.cfg.local).is_none() {
            write_json(&node.path(format!("agents/{}/secrets.json", self.cfg.local)), &*s)?;
            let identity = crypto::SigSecret::from_bytes(&s.identity_seed)?;
            let device = crypto::SigSecret::from_bytes(&s.device_seed)?;
            let body = ProfileBody {
                v: 0,
                address: node.address(&self.cfg.local),
                kind: Kind::Agent,
                operator: self.cfg.operator.clone(),
                display_name: Some(self.cfg.local.clone()),
                identity_key: identity.public(),
                devices: vec![Device {
                    device_id: s.device_id.clone(),
                    signing_key: device.public(),
                    prekeys: s
                        .prekeys
                        .iter()
                        .filter(|p| p.not_after > now)
                        .map(|p| Prekey {
                            prekey_id: p.prekey_id.clone(),
                            kem_key: crypto::KemSecret::from_bytes(&p.seed).unwrap().public(),
                            not_after: p.not_after,
                        })
                        .collect(),
                }],
                updated: now,
                rotation: None,
            };
            node.store_local_profile(&self.cfg.local, &Signed::sign(&body, &identity, ctx::PROFILE)?)?;
            tracing::info!(agent = %self.cfg.local, "published profile");
        }
        Ok(())
    }

    fn open(&self, env: &Envelope, sender: &ProfileBody) -> Result<Message, comms_proto::Error> {
        let s = self.secrets.lock().unwrap();
        envelope::open(env, sender, &s.device_id, |id| {
            s.prekeys.iter().find(|p| p.prekey_id == id).and_then(|p| crypto::KemSecret::from_bytes(&p.seed).ok())
        })
    }

    fn seal(&self, msg: &Message, recipient: &ProfileBody) -> Result<Envelope, comms_proto::Error> {
        let s = self.secrets.lock().unwrap();
        let key = crypto::SigSecret::from_bytes(&s.device_seed)?;
        envelope::seal(msg, &SenderDevice { device_id: &s.device_id, key: &key }, recipient, now_ms())
    }
}

/// Seal a message from a local agent and queue it for delivery.
pub async fn send(node: &Arc<Node>, local: &str, msg: Message) -> Result<(), String> {
    let keys = node.agents.get(local).ok_or("no such agent")?;
    let recipient = node.resolve(&msg.to, true).await.map_err(|e| e.to_string())?;
    let env = keys.seal(&msg, &recipient).map_err(|e| e.to_string())?;
    crate::outbox::enqueue(node, env, None).map_err(|e| e.to_string())
}

/// Entry point for an inbound envelope that the inbox has already verified and accepted.
pub async fn handle(node: Arc<Node>, local: String, env: Envelope, sender: ProfileBody) {
    let Some(keys) = node.agents.get(&local) else { return };
    let msg = match keys.open(&env, &sender) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(agent = %local, error = %e, "could not open envelope");
            return;
        }
    };
    tracing::info!(agent = %local, from = %msg.from, kind = ?sender.kind, id = %msg.id, "agent received message");
    let log = node.path(format!("agents/{local}/received.jsonl"));
    if let Ok(line) = serde_json::to_string(&msg) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log) {
            let _ = writeln!(f, "{line}");
        }
    }
    let replies = match keys.cfg.behavior.as_str() {
        "relay" => relay(&keys.cfg, &node.address(&local), &msg, sender.kind),
        other => {
            tracing::warn!(agent = %local, behavior = other, "unknown behavior; ignoring message");
            vec![]
        }
    };
    for r in replies {
        if let Err(e) = send(&node, &local, r).await {
            tracing::warn!(agent = %local, error = %e, "send failed");
        }
    }
}

/// The demo "personal assistant" behavior. Deterministic and loop-free: it never answers a
/// message that is itself a reply. A real deployment would put an LLM here.
///
/// - operator → `ask <address> <text>`: sends `<text>` to `<address>` (h2a → a2a), confirms (a2h).
/// - another agent, new message: tells the operator (a2h) and acknowledges (a2a reply).
/// - another agent, a reply: forwards it to the operator (a2h).
/// - another human: forwards to the operator (a2h).
fn relay(cfg: &AgentConfig, me: &str, msg: &Message, sender_kind: Kind) -> Vec<Message> {
    let Some(op) = cfg.operator.as_deref() else { return vec![] };
    let mut out = Vec::new();
    let mut reply = |to: &str, content: String, attachments, in_reply_to: Option<&str>| {
        let mut m = Message::new(me, to, &content);
        m.attachments = attachments;
        m.in_reply_to = in_reply_to.map(Into::into);
        out.push(m);
    };
    match sender_kind {
        Kind::Human if msg.from == op => {
            let mut parts = msg.content.splitn(3, ' ');
            match (parts.next(), parts.next(), parts.next()) {
                (Some("ask"), Some(to), Some(text)) if comms_proto::addr::validate(to).is_ok() => {
                    reply(to, text.into(), msg.attachments.clone(), None);
                    reply(op, format!("asked {to}."), vec![], Some(&msg.id));
                }
                _ => reply(op, "usage: ask <address> <message>".into(), vec![], Some(&msg.id)),
            }
        }
        Kind::Human => {
            reply(op, format!("{} wrote to me: {}", msg.from, msg.content), msg.attachments.clone(), None);
        }
        Kind::Agent if msg.in_reply_to.is_some() => {
            reply(op, format!("{} replied: {}", msg.from, msg.content), msg.attachments.clone(), None);
        }
        Kind::Agent => {
            reply(op, format!("{} asks: {}", msg.from, msg.content), msg.attachments.clone(), None);
            reply(&msg.from, format!("received. i've passed this to {op}."), vec![], Some(&msg.id));
        }
    }
    out
}
