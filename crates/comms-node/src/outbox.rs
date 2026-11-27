//! Outbound delivery with retries (SPEC §8.1, sending side). Queue entries are files under
//! `outbox/`, so pending deliveries survive restarts.

use std::sync::Arc;
use std::time::Duration;

use comms_proto::{addr, now_ms, Envelope};
use serde::{Deserialize, Serialize};

use crate::node::{anyhow_lite, read_json, write_json, ClientEvent, Node};

const GIVE_UP_AFTER: i64 = 7 * 86_400_000;
const MAX_BACKOFF: i64 = 3_600_000;

#[derive(Serialize, Deserialize)]
struct Entry {
    envelope: Envelope,
    /// Local human who submitted it, to report permanent failures to.
    submitted_by: Option<String>,
    first_try: i64,
    next_try: i64,
    attempts: u32,
}

pub fn enqueue(node: &Arc<Node>, envelope: Envelope, submitted_by: Option<String>) -> anyhow_lite::Result<()> {
    let id = envelope.header()?.id;
    let now = now_ms();
    let to = envelope.header()?.to;
    write_json(
        &node.path(format!("outbox/{id}-{}.json", to.replace(['@', '.'], "_"))),
        &Entry { envelope, submitted_by, first_try: now, next_try: now, attempts: 0 },
    )?;
    node.outbox_wake.notify_one();
    Ok(())
}

enum Outcome {
    Delivered,
    Retry(String),
    Fail(String),
}

async fn deliver(node: &Arc<Node>, env: &Envelope) -> Outcome {
    let h = match env.header() {
        Ok(h) => h,
        Err(e) => return Outcome::Fail(e.to_string()),
    };
    // Same node: still a fully sealed envelope, just no network hop.
    if node.is_local(&h.to).is_some() {
        return match crate::api::accept(node, env.clone(), 0).await {
            Ok(_) => Outcome::Delivered,
            Err(e) if e.status.is_server_error() => Outcome::Retry(e.to_string()),
            Err(e) => Outcome::Fail(e.to_string()),
        };
    }
    let domain = match addr::split(&h.to) {
        Ok((_, d)) => d,
        Err(e) => return Outcome::Fail(e.to_string()),
    };
    let disco: serde_json::Value = match node.http.get(format!("{}/.well-known/comms", node.base_url(domain))).send().await {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(e) => return Outcome::Retry(e.to_string()),
        },
        Ok(r) => return Outcome::Retry(format!("discovery: {}", r.status())),
        Err(e) => return Outcome::Retry(e.to_string()),
    };
    let Some(inbox) = disco["endpoints"]["inbox"].as_str() else { return Outcome::Fail("no inbox endpoint".into()) };
    match node.http.post(inbox).json(env).send().await {
        Ok(r) if r.status().is_success() => Outcome::Delivered,
        Ok(r) => {
            let s = r.status();
            let body = r.text().await.unwrap_or_default();
            if s.is_server_error() || s == 429 {
                Outcome::Retry(format!("{s}: {body}"))
            } else {
                // 409 stale_devices needs a re-seal, which only the sender's device can do.
                Outcome::Fail(format!("{s}: {body}"))
            }
        }
        Err(e) => Outcome::Retry(e.to_string()),
    }
}

pub async fn run(node: Arc<Node>) {
    loop {
        let now = now_ms();
        let mut files: Vec<_> = std::fs::read_dir(node.path("outbox"))
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "json")).collect())
            .unwrap_or_default();
        files.sort();
        for path in files {
            let Some(mut e) = read_json::<Entry>(&path) else { continue };
            if e.next_try > now {
                continue;
            }
            let id = e.envelope.header().map(|h| (h.id, h.to)).unwrap_or_default();
            match deliver(&node, &e.envelope).await {
                Outcome::Delivered => {
                    tracing::info!(id = %id.0, to = %id.1, attempts = e.attempts + 1, "delivered");
                    let _ = std::fs::remove_file(&path);
                }
                Outcome::Retry(why) if now - e.first_try < GIVE_UP_AFTER => {
                    e.attempts += 1;
                    e.next_try = now + (1000i64 << e.attempts.min(22)).min(MAX_BACKOFF);
                    tracing::warn!(id = %id.0, to = %id.1, attempts = e.attempts, %why, "delivery failed; will retry");
                    let _ = write_json(&path, &e);
                }
                Outcome::Retry(why) | Outcome::Fail(why) => {
                    tracing::warn!(id = %id.0, to = %id.1, %why, "delivery failed permanently");
                    if let Some(local) = &e.submitted_by {
                        node.notify(local, ClientEvent::DeliveryFailed { id: id.0.clone(), to: id.1.clone(), reason: why });
                    }
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        tokio::select! {
            _ = node.outbox_wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}
