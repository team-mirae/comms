//! Node state: configuration, on-disk store, profile resolution with TOFU pinning (SPEC §3.5).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use comms_proto::{addr, b64, crypto, jcs, types, Kind, ProfileBody, Signed};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, Notify};

use crate::accounts::Accounts;
use crate::agent::AgentKeys;
use crate::api::ApiError;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub domain: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_data")]
    pub data_dir: PathBuf,
    /// "https" per spec; "http" only for local development (SPEC §3.3 requires TLS).
    #[serde(default = "default_scheme")]
    pub scheme: String,
    /// "open": anyone can register a human account; "closed": only `users` exist.
    #[serde(default = "default_registration")]
    pub registration: String,
    /// Human accounts created on first start if missing. Passwords may be empty.
    #[serde(default)]
    pub users: Vec<UserConfig>,
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserConfig {
    pub local: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentConfig {
    pub local: String,
    pub operator: Option<String>,
    #[serde(default = "default_behavior")]
    pub behavior: String,
}

fn default_listen() -> String {
    "0.0.0.0:8080".into()
}
fn default_data() -> PathBuf {
    "data".into()
}
fn default_scheme() -> String {
    "https".into()
}
fn default_registration() -> String {
    "closed".into()
}
fn default_behavior() -> String {
    "relay".into()
}

/// Content-free notification pushed to a human's clients (SPEC §8.2).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ClientEvent {
    Message { id: String, from: String, ts: i64, notify: bool },
    DeliveryFailed { id: String, to: String, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pin {
    #[serde(with = "comms_proto::b64::serde_bytes")]
    identity_key: Vec<u8>,
    updated: i64,
}

pub struct Node {
    pub cfg: Config,
    pub accounts: Accounts,
    pub http: reqwest::Client,
    pub agents: HashMap<String, AgentKeys>,
    pub outbox_wake: Notify,
    profile_cache: Mutex<HashMap<String, (Instant, ProfileBody, Signed)>>,
    pins: Mutex<HashMap<String, Pin>>,
    events: Mutex<HashMap<String, broadcast::Sender<ClientEvent>>>,
}

const PROFILE_CACHE_TTL: Duration = Duration::from_secs(3600);

impl Config {
    /// Build a config from environment variables (used by the self-host image):
    /// COMMS_DOMAIN (required), COMMS_SCHEME, COMMS_LISTEN, COMMS_DATA_DIR, COMMS_REGISTRATION,
    /// COMMS_USERS="alice:password,bob:" and COMMS_AGENTS="assistant:alice" (agent:operator[:behavior]).
    pub fn from_env() -> anyhow_lite::Result<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let domain = var("COMMS_DOMAIN").ok_or("COMMS_DOMAIN is required")?.to_lowercase();
        let list = |k: &str| -> Vec<String> {
            var(k).map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
        };
        let users = list("COMMS_USERS")
            .into_iter()
            .map(|u| match u.split_once(':') {
                Some((l, p)) => UserConfig { local: l.to_lowercase(), password: p.into() },
                None => UserConfig { local: u.to_lowercase(), password: String::new() },
            })
            .collect();
        let agents = list("COMMS_AGENTS")
            .into_iter()
            .map(|a| {
                let mut p = a.splitn(3, ':');
                let local = p.next().unwrap_or_default().to_lowercase();
                let operator = p.next().filter(|s| !s.is_empty()).map(|o| if o.contains('@') { o.to_string() } else { format!("{o}@{domain}") });
                AgentConfig { local, operator, behavior: p.next().map(String::from).unwrap_or_else(default_behavior) }
            })
            .collect();
        Ok(Self {
            listen: var("COMMS_LISTEN").unwrap_or_else(default_listen),
            data_dir: var("COMMS_DATA_DIR").map(PathBuf::from).unwrap_or_else(default_data),
            scheme: var("COMMS_SCHEME").unwrap_or_else(default_scheme),
            registration: var("COMMS_REGISTRATION").unwrap_or_else(default_registration),
            domain,
            users,
            agents,
        })
    }
}

impl Node {
    pub fn new(cfg: Config) -> anyhow_lite::Result<Self> {
        for d in ["principals", "agents", "mailbox", "seen", "outbox", "blobs"] {
            std::fs::create_dir_all(cfg.data_dir.join(d))?;
        }
        let pins = read_json(&cfg.data_dir.join("pins.json")).unwrap_or_default();
        let mut node = Self {
            http: reqwest::Client::builder().timeout(Duration::from_secs(20)).build()?,
            agents: HashMap::new(),
            outbox_wake: Notify::new(),
            profile_cache: Mutex::new(HashMap::new()),
            pins: Mutex::new(pins),
            events: Mutex::new(HashMap::new()),
            accounts: Accounts::load(&cfg.data_dir),
            cfg,
        };
        for u in node.cfg.users.clone() {
            addr::validate(&node.address(&u.local))?;
            if node.accounts.create(&u.local, &u.password)? {
                tracing::info!(user = %u.local, "created account from config");
            }
        }
        for a in node.cfg.agents.clone() {
            let keys = AgentKeys::load_or_create(&node, &a)?;
            node.agents.insert(a.local.clone(), keys);
        }
        Ok(node)
    }

    pub fn path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.cfg.data_dir.join(rel)
    }

    pub fn address(&self, local: &str) -> String {
        format!("{local}@{}", self.cfg.domain)
    }

    pub fn base_url(&self, domain: &str) -> String {
        format!("{}://{domain}", self.cfg.scheme)
    }

    pub fn discovery(&self) -> Value {
        let b = self.base_url(&self.cfg.domain);
        json!({
            "protocol": types::PROTOCOL,
            "domain": self.cfg.domain,
            "endpoints": {
                "principals": format!("{b}/comms/v0/principals/"),
                "inbox": format!("{b}/comms/v0/inbox"),
                "client": format!("{b}/comms/v0/client/"),
            }
        })
    }

    /// Is `local` a principal homed here, and of which kind?
    /// Is `local` a principal homed here, and of which kind? Node-run agents are agents; an
    /// account's kind comes from the profile its client published (human until one exists).
    pub fn local_kind(&self, local: &str) -> Option<Kind> {
        if self.agents.contains_key(local) {
            Some(Kind::Agent)
        } else if self.accounts.exists(local) {
            let kind = self.local_profile(local).and_then(|s| s.parse::<ProfileBody>().ok()).map(|p| p.kind);
            Some(kind.unwrap_or(Kind::Human))
        } else {
            None
        }
    }

    pub fn is_local<'a>(&self, address: &'a str) -> Option<&'a str> {
        let (local, domain) = addr::split(address).ok()?;
        (domain == self.cfg.domain && self.local_kind(local).is_some()).then_some(local)
    }

    // ---------- local profiles ----------

    pub fn local_profile(&self, local: &str) -> Option<Signed> {
        read_json(&self.path(format!("principals/{local}/profile.json")))
    }

    pub fn store_local_profile(&self, local: &str, p: &Signed) -> anyhow_lite::Result<()> {
        write_json(&self.path(format!("principals/{local}/profile.json")), p)
    }

    // ---------- resolution ----------

    /// Fetch, verify and pin a profile. `fresh` bypasses the cache (e.g. after a 409).
    pub async fn resolve(&self, address: &str, fresh: bool) -> Result<ProfileBody, ApiError> {
        Ok(self.resolve_signed(address, fresh).await?.0)
    }

    /// Like `resolve`, also returning the signed form (for clients, which verify it themselves).
    pub async fn resolve_signed(&self, address: &str, fresh: bool) -> Result<(ProfileBody, Signed), ApiError> {
        let (local, domain) = addr::split(address).map_err(|e| ApiError::bad_request("bad_address", e))?;
        if domain == self.cfg.domain {
            let signed = self.local_profile(local).ok_or_else(|| ApiError::not_found("unknown_principal", address))?;
            let body = comms_proto::types::verify_profile(&signed, address).map_err(ApiError::internal)?;
            return Ok((body, signed));
        }
        if !fresh {
            if let Some((t, p, s)) = self.profile_cache.lock().unwrap().get(address) {
                if t.elapsed() < PROFILE_CACHE_TTL {
                    return Ok((p.clone(), s.clone()));
                }
            }
        }
        let disco: Value = self.fetch_json(&format!("{}/.well-known/comms", self.base_url(domain))).await?;
        if disco["protocol"] != types::PROTOCOL || disco["domain"] != domain {
            return Err(ApiError::bad_gateway("bad_discovery", format!("{domain} is not a comms/0 node")));
        }
        let base = disco["endpoints"]["principals"]
            .as_str()
            .ok_or_else(|| ApiError::bad_gateway("bad_discovery", "missing principals endpoint"))?;
        let signed: Signed = serde_json::from_value(self.fetch_json(&format!("{base}{local}")).await?)
            .map_err(|e| ApiError::bad_gateway("bad_profile", e))?;
        let body = comms_proto::types::verify_profile(&signed, address)
            .map_err(|e| ApiError::bad_gateway("bad_profile", e))?;
        self.check_pin(&body)?;
        self.profile_cache.lock().unwrap().insert(address.into(), (Instant::now(), body.clone(), signed.clone()));
        Ok((body, signed))
    }

    async fn fetch_json(&self, url: &str) -> Result<Value, ApiError> {
        let r = self.http.get(url).send().await.map_err(|e| ApiError::bad_gateway("fetch_failed", e))?;
        if !r.status().is_success() {
            let code = if r.status() == 404 { "unknown_principal" } else { "fetch_failed" };
            return Err(ApiError::bad_gateway(code, format!("{url}: {}", r.status())));
        }
        r.json().await.map_err(|e| ApiError::bad_gateway("fetch_failed", e))
    }

    /// TOFU pinning with signed rotation (SPEC §3.5).
    fn check_pin(&self, body: &ProfileBody) -> Result<(), ApiError> {
        let mut pins = self.pins.lock().unwrap();
        match pins.get(&body.address) {
            Some(pin) if pin.identity_key == body.identity_key => {
                if body.updated < pin.updated {
                    return Err(ApiError::bad_gateway("stale_profile", "profile older than one already seen"));
                }
            }
            Some(pin) => {
                let ok = body.rotation.as_ref().is_some_and(|r| {
                    r.old_identity_key == pin.identity_key
                        && jcs::canonicalize(&json!({
                            "address": body.address,
                            "new_identity_key": b64::enc(&body.identity_key),
                        }))
                        .is_ok_and(|s| crypto::verify(&pin.identity_key, types::ctx::ROTATE, s.as_bytes(), &r.sig).is_ok())
                });
                if !ok {
                    tracing::warn!(address = %body.address, "IDENTITY KEY CHANGED without valid rotation; rejecting");
                    return Err(ApiError::bad_gateway("identity_changed", format!("identity key for {} changed", body.address)));
                }
                tracing::info!(address = %body.address, "identity key rotated");
            }
            None => tracing::info!(address = %body.address, "pinned identity key (first use)"),
        }
        pins.insert(body.address.clone(), Pin { identity_key: body.identity_key.clone(), updated: body.updated });
        let _ = write_json(&self.path("pins.json"), &*pins);
        Ok(())
    }

    // ---------- client notifications ----------

    pub fn subscribe(&self, local: &str) -> broadcast::Receiver<ClientEvent> {
        self.events.lock().unwrap().entry(local.into()).or_insert_with(|| broadcast::channel(256).0).subscribe()
    }

    pub fn notify(&self, local: &str, ev: ClientEvent) {
        if let Some(tx) = self.events.lock().unwrap().get(local) {
            let _ = tx.send(ev);
        }
    }
}

// ---------- tiny file helpers ----------

pub fn read_json<T: for<'de> Deserialize<'de>>(p: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

/// Atomic write: temp file + rename.
pub fn write_json<T: Serialize + ?Sized>(p: &Path, v: &T) -> anyhow_lite::Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension(format!("tmp{}", b64::enc(&crypto::random::<6>())));
    std::fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

/// Minimal boxed-error result so we don't need an extra dependency.
pub mod anyhow_lite {
    pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
}
