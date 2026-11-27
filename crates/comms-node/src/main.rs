//! comms/0 proof-of-concept node.
//! Usage: `comms-node [config.json]`, or COMMS_CONFIG=<file>, or configure entirely via COMMS_* env vars.

mod accounts;
mod agent;
mod api;
mod node;
mod outbox;

use std::sync::Arc;
use std::time::Duration;

use node::{Config, Node};

#[tokio::main]
async fn main() -> node::anyhow_lite::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "comms_node=info".into()))
        .init();
    let cfg: Config = match std::env::args().nth(1).or_else(|| std::env::var("COMMS_CONFIG").ok()) {
        Some(path) => serde_json::from_slice(&std::fs::read(&path)?)?,
        None => Config::from_env()?,
    };
    if !matches!(cfg.registration.as_str(), "open" | "closed") {
        return Err("registration must be \"open\" or \"closed\"".into());
    }
    comms_proto::addr::validate(&format!("x@{}", cfg.domain))?;
    if cfg.scheme != "https" {
        tracing::warn!(scheme = %cfg.scheme, "not using HTTPS: development only, violates SPEC §3.3");
    }
    let listen = cfg.listen.clone();
    let node = Arc::new(Node::new(cfg)?);

    tokio::spawn(outbox::run(node.clone()));
    let n = node.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            for k in n.agents.values() {
                if let Err(e) = k.maintain(&n) {
                    tracing::warn!(error = %e, "prekey maintenance failed");
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(domain = %node.cfg.domain, %listen, registration = %node.cfg.registration, users = ?node.accounts.list(), agents = ?node.agents.keys().collect::<Vec<_>>(), "comms node up");
    axum::serve(listener, api::router(node)).await?;
    Ok(())
}
