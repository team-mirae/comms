//! Classical client↔node authentication (SPEC §8.2): username + password → bearer session.
//! Deliberately simple and unhardened: no password rules (empty is allowed), no rate limiting,
//! no lockout. It guards mailbox access only; message confidentiality never depends on it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use comms_proto::{b64, crypto, now_ms};
use serde::{Deserialize, Serialize};

use crate::node::{anyhow_lite, read_json, write_json};

const SESSION_TTL: i64 = 30 * 86_400_000;

#[derive(Clone, Serialize, Deserialize)]
struct Account {
    #[serde(with = "b64::serde_bytes")]
    salt: Vec<u8>,
    /// Argon2id with the argon2 crate's default parameters.
    #[serde(with = "b64::serde_bytes")]
    hash: Vec<u8>,
    created: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    local: String,
    expires: i64,
}

pub struct Accounts {
    accounts_path: PathBuf,
    sessions_path: PathBuf,
    accounts: Mutex<HashMap<String, Account>>,
    sessions: Mutex<HashMap<String, Session>>,
}

fn hash(password: &str, salt: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 32];
    argon2::Argon2::default().hash_password_into(password.as_bytes(), salt, &mut out).expect("valid argon2 params");
    out.to_vec()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Sessions are stored by hash so a leaked sessions.json doesn't hand out live tokens.
fn token_key(token: &str) -> String {
    b64::enc(&crypto::sha256(token.as_bytes()))
}

impl Accounts {
    pub fn load(data: &std::path::Path) -> Self {
        let accounts_path = data.join("accounts.json");
        let sessions_path = data.join("sessions.json");
        Self {
            accounts: Mutex::new(read_json(&accounts_path).unwrap_or_default()),
            sessions: Mutex::new(read_json(&sessions_path).unwrap_or_default()),
            accounts_path,
            sessions_path,
        }
    }

    pub fn exists(&self, local: &str) -> bool {
        self.accounts.lock().unwrap().contains_key(local)
    }

    pub fn list(&self) -> Vec<String> {
        self.accounts.lock().unwrap().keys().cloned().collect()
    }

    /// Returns false if the account already exists.
    pub fn create(&self, local: &str, password: &str) -> anyhow_lite::Result<bool> {
        let mut a = self.accounts.lock().unwrap();
        if a.contains_key(local) {
            return Ok(false);
        }
        let salt = crypto::random::<16>().to_vec();
        a.insert(local.into(), Account { hash: hash(password, &salt), salt, created: now_ms() });
        write_json(&self.accounts_path, &*a)?;
        Ok(true)
    }

    pub fn check_password(&self, local: &str, password: &str) -> bool {
        let Some(acct) = self.accounts.lock().unwrap().get(local).cloned() else {
            // Spend the same time as a real check so usernames are not trivially enumerable.
            let _ = hash(password, &[0u8; 16]);
            return false;
        };
        ct_eq(&hash(password, &acct.salt), &acct.hash)
    }

    pub fn new_session(&self, local: &str) -> anyhow_lite::Result<String> {
        let token = b64::enc(&crypto::random::<32>());
        let now = now_ms();
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, v| v.expires > now);
        s.insert(token_key(&token), Session { local: local.into(), expires: now + SESSION_TTL });
        write_json(&self.sessions_path, &*s)?;
        Ok(token)
    }

    pub fn session(&self, token: &str) -> Option<String> {
        let s = self.sessions.lock().unwrap();
        s.get(&token_key(token)).filter(|v| v.expires > now_ms()).map(|v| v.local.clone())
    }

    pub fn revoke(&self, token: &str) {
        let mut s = self.sessions.lock().unwrap();
        if s.remove(&token_key(token)).is_some() {
            let _ = write_json(&self.sessions_path, &*s);
        }
    }
}
