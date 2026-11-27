//! HTTP API: discovery, profiles, federation inbox (§8.1), client API (§8.2), blobs (§7).

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use comms_proto::{b64, crypto, now_ms, types, Envelope, Kind, ProfileBody, Signed};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_stream::wrappers::BroadcastStream;

use crate::node::{read_json, write_json, ClientEvent, Node};

type St = State<Arc<Node>>;

pub fn router(node: Arc<Node>) -> Router {
    Router::new()
        .route("/.well-known/comms", get(discovery))
        .route("/healthz", get(|| async { "ok" }))
        .route("/comms/v0/principals/{local}", get(principal))
        .route("/comms/v0/inbox", post(inbox))
        .route("/comms/v0/blobs/{token}", get(get_blob))
        .route("/comms/v0/client/enroll", post(enroll))
        .route("/comms/v0/client/mailbox", get(mailbox))
        .route("/comms/v0/client/mailbox/{id}", delete(ack))
        .route("/comms/v0/client/events", get(events))
        .route("/comms/v0/client/outbox", post(outbox))
        .route("/comms/v0/client/blobs", post(put_blob).layer(DefaultBodyLimit::max(BLOB_MAX)))
        .route("/comms/v0/client/profile", put(put_profile))
        .route("/comms/v0/client/resolve/{address}", get(resolve))
        .layer(DefaultBodyLimit::max(types::MAX_ENVELOPE_BYTES))
        .with_state(node)
}

const BLOB_MAX: usize = 32 << 20;

// ---------- errors ----------

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, m: impl ToString) -> Self {
        Self { status, code, message: m.to_string() }
    }
    pub fn bad_request(code: &'static str, m: impl ToString) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, m)
    }
    pub fn not_found(code: &'static str, m: impl ToString) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, m)
    }
    pub fn bad_gateway(code: &'static str, m: impl ToString) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, code, m)
    }
    pub fn unauthorized(code: &'static str, m: impl ToString) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, m)
    }
    pub fn internal(m: impl ToString) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", m)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status.as_u16(), self.code, self.message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": { "code": self.code, "message": self.message } }))).into_response()
    }
}

type R<T> = Result<T, ApiError>;

// ---------- discovery & profiles ----------

async fn discovery(State(n): St) -> Json<Value> {
    Json(n.discovery())
}

async fn principal(State(n): St, Path(local): Path<String>) -> R<Json<Signed>> {
    n.local_profile(&local.to_lowercase()).map(Json).ok_or_else(|| ApiError::not_found("unknown_principal", local))
}

// ---------- federation inbox (§8.1) ----------

async fn inbox(State(n): St, body: Bytes) -> R<StatusCode> {
    let env: Envelope = serde_json::from_slice(&body).map_err(|e| ApiError::bad_request("bad_envelope", e))?;
    accept(&n, env, body.len()).await
}

/// The receiving-node checks from SPEC §8.1, in order. Also used for same-node delivery.
pub async fn accept(n: &Arc<Node>, env: Envelope, size: usize) -> R<StatusCode> {
    let h = env.header().map_err(|e| ApiError::bad_request("bad_envelope", e))?;
    let local = n.is_local(&h.to).ok_or_else(|| ApiError::not_found("unknown_recipient", &h.to))?.to_string();
    if size > types::MAX_ENVELOPE_BYTES {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "envelope exceeds 1 MiB"));
    }
    let now = now_ms();
    if h.ts > now + 5 * 60_000 || h.ts < now - 30 * 86_400_000 {
        return Err(ApiError::bad_request("bad_timestamp", "ts outside accepted window"));
    }
    comms_proto::uuid7::parse(&h.id).map_err(|e| ApiError::bad_request("bad_envelope", e))?;
    let sender = n.resolve(&h.from, false).await?;
    let sender = match comms_proto::envelope::verify(&env, &sender) {
        Ok(_) => sender,
        // The sender may have added a device since we cached its profile.
        Err(_) => {
            let fresh = n.resolve(&h.from, true).await?;
            comms_proto::envelope::verify(&env, &fresh).map_err(|e| ApiError::unauthorized("bad_signature", e))?;
            fresh
        }
    };
    let recipient = n.resolve(&h.to, false).await?;
    if !recipient.devices.iter().all(|d| h.recipients.iter().any(|r| r.device_id == d.device_id)) {
        return Err(ApiError::new(StatusCode::CONFLICT, "stale_devices", "envelope does not cover every recipient device"));
    }
    let seen = n.path(format!("seen/{local}/{}", h.id));
    if seen.exists() {
        return Ok(StatusCode::OK);
    }
    write_json(&seen, &now).map_err(ApiError::internal)?;

    let kind = n.local_kind(&local).expect("checked above");
    let mtype = types::MessageType::of(sender.kind, kind);
    tracing::info!(id = %h.id, from = %h.from, to = %h.to, ?mtype, "accepted envelope");
    match kind {
        Kind::Human => {
            write_json(&n.path(format!("mailbox/{local}/{}.json", h.id)), &json!({ "envelope": env, "acked": [] }))
                .map_err(ApiError::internal)?;
            if mtype.notifies() {
                n.notify(&local, ClientEvent::Message { id: h.id.clone(), from: h.from.clone(), ts: h.ts });
            }
        }
        Kind::Agent => {
            tokio::spawn(crate::agent::handle(n.clone(), local, env, sender));
        }
    }
    Ok(StatusCode::ACCEPTED)
}

// ---------- blobs (§7.2) ----------

async fn get_blob(State(n): St, Path(token): Path<String>) -> R<Vec<u8>> {
    if b64::dec(&token).map(|b| b.len()).ok() != Some(24) {
        return Err(ApiError::not_found("not_found", "no such blob"));
    }
    std::fs::read(n.path(format!("blobs/{token}"))).map_err(|_| ApiError::not_found("not_found", "no such blob"))
}

async fn put_blob(State(n): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    auth(&n, &method, &uri, &headers, &body)?;
    let token = b64::enc(&crypto::random::<24>());
    std::fs::write(n.path(format!("blobs/{token}")), &body).map_err(ApiError::internal)?;
    Ok(Json(json!({ "url": format!("{}/comms/v0/blobs/{token}", n.base_url(&n.cfg.domain)) })))
}

// ---------- client API (§8.2) ----------

/// Verifies the request signature and returns the authenticated human's local part.
fn auth(n: &Node, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> R<String> {
    let hdr = |k: &str| {
        headers.get(k).and_then(|v| v.to_str().ok()).ok_or_else(|| ApiError::unauthorized("unauthenticated", format!("missing {k}")))
    };
    let principal = hdr("comms-principal")?;
    let device_id = b64::dec(hdr("comms-device")?).map_err(|e| ApiError::unauthorized("unauthenticated", e))?;
    let date: i64 = hdr("comms-date")?.parse().map_err(|_| ApiError::unauthorized("unauthenticated", "bad Comms-Date"))?;
    let sig = b64::dec(hdr("comms-signature")?).map_err(|e| ApiError::unauthorized("unauthenticated", e))?;

    let local = n.is_local(principal).ok_or_else(|| ApiError::unauthorized("unauthenticated", "unknown principal"))?;
    if n.local_kind(local) != Some(Kind::Human) {
        return Err(ApiError::unauthorized("unauthenticated", "client API is for humans"));
    }
    let now = now_ms();
    if (now - date).abs() > 60_000 {
        return Err(ApiError::unauthorized("clock_skew", "Comms-Date more than 60 s from node clock"));
    }
    let signed = n.local_profile(local).ok_or_else(|| ApiError::unauthorized("not_enrolled", "no profile yet"))?;
    let profile: ProfileBody = signed.parse().map_err(ApiError::internal)?;
    let dev = profile.device(&device_id).ok_or_else(|| ApiError::unauthorized("unknown_device", "device not in profile"))?;
    let input = request_digest(method.as_str(), uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"), date, body);
    crypto::verify(&dev.signing_key, types::ctx::REQUEST, &input, &sig)
        .map_err(|_| ApiError::unauthorized("bad_signature", "request signature invalid"))?;

    let mut seen = n.seen_request_sigs.lock().unwrap();
    seen.retain(|_, t| now - *t < 120_000);
    if seen.insert(crypto::sha256(&sig), now).is_some() {
        return Err(ApiError::unauthorized("replay", "request signature already used"));
    }
    Ok(local.to_string())
}

/// SHA-256(method ‖ " " ‖ path-and-query ‖ "\n" ‖ date ‖ "\n" ‖ body)
pub fn request_digest(method: &str, path: &str, date: i64, body: &[u8]) -> Vec<u8> {
    let mut v = format!("{method} {path}\n{date}\n").into_bytes();
    v.extend_from_slice(body);
    crypto::sha256(&v).to_vec()
}

#[derive(Deserialize)]
struct EnrollReq {
    token: String,
    profile: Signed,
}

/// First-device enrollment (§8.3): one-time token from node config + identity-signed profile.
async fn enroll(State(n): St, Json(req): Json<EnrollReq>) -> R<StatusCode> {
    let h = n
        .cfg
        .humans
        .iter()
        .find(|h| h.enroll_token == req.token)
        .ok_or_else(|| ApiError::unauthorized("bad_token", "unknown enrollment token"))?;
    if n.local_profile(&h.local).is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "already_enrolled", "token already used"));
    }
    let address = n.address(&h.local);
    let body = types::verify_profile(&req.profile, &address).map_err(|e| ApiError::bad_request("bad_profile", e))?;
    if body.kind != Kind::Human || body.devices.is_empty() {
        return Err(ApiError::bad_request("bad_profile", "must be a human profile with a device"));
    }
    n.store_local_profile(&h.local, &req.profile).map_err(ApiError::internal)?;
    tracing::info!(%address, "human enrolled");
    Ok(StatusCode::CREATED)
}

async fn put_profile(State(n): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<StatusCode> {
    let local = auth(&n, &method, &uri, &headers, &body)?;
    let signed: Signed = serde_json::from_slice(&body).map_err(|e| ApiError::bad_request("bad_profile", e))?;
    let new = types::verify_profile(&signed, &n.address(&local)).map_err(|e| ApiError::bad_request("bad_profile", e))?;
    let old: ProfileBody = n.local_profile(&local).unwrap().parse().map_err(ApiError::internal)?;
    if new.identity_key != old.identity_key || new.updated <= old.updated || new.kind != Kind::Human {
        return Err(ApiError::bad_request("bad_profile", "identity change, stale update or wrong kind"));
    }
    n.store_local_profile(&local, &signed).map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MailboxQuery {
    after: Option<String>,
}

async fn mailbox(State(n): St, method: Method, uri: Uri, headers: HeaderMap, Query(q): Query<MailboxQuery>) -> R<Json<Value>> {
    let local = auth(&n, &method, &uri, &headers, &[])?;
    let device = headers.get("comms-device").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let dir = n.path(format!("mailbox/{local}"));
    let mut ids: Vec<String> = std::fs::read_dir(&dir)
        .map(|rd| rd.filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".json").map(String::from)).collect())
        .unwrap_or_default();
    ids.sort();
    let mut out = Vec::new();
    for id in ids.into_iter().filter(|id| q.after.as_ref().is_none_or(|a| id > a)) {
        if let Some(entry) = read_json::<Value>(&dir.join(format!("{id}.json"))) {
            if !entry["acked"].as_array().is_some_and(|a| a.iter().any(|d| d == &device)) {
                out.push(entry["envelope"].clone());
            }
        }
    }
    Ok(Json(json!({ "envelopes": out })))
}

/// Ack by this device; delete once every current device has acked.
async fn ack(State(n): St, method: Method, uri: Uri, headers: HeaderMap, Path(id): Path<String>) -> R<StatusCode> {
    let local = auth(&n, &method, &uri, &headers, &[])?;
    comms_proto::uuid7::parse(&id).map_err(|e| ApiError::bad_request("bad_id", e))?;
    let device = headers["comms-device"].to_str().unwrap_or_default().to_string();
    let path = n.path(format!("mailbox/{local}/{id}.json"));
    let mut entry: Value = read_json(&path).ok_or_else(|| ApiError::not_found("not_found", "no such message"))?;
    let acked = entry["acked"].as_array_mut().unwrap();
    if !acked.iter().any(|d| d == &device) {
        acked.push(device.into());
    }
    let profile: ProfileBody = n.local_profile(&local).unwrap().parse().map_err(ApiError::internal)?;
    let all = profile.devices.iter().all(|d| acked.iter().any(|a| a == &b64::enc(&d.device_id)));
    if all {
        std::fs::remove_file(&path).map_err(ApiError::internal)?;
    } else {
        write_json(&path, &entry).map_err(ApiError::internal)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn events(
    State(n): St,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> R<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let local = auth(&n, &method, &uri, &headers, &[])?;
    let stream = BroadcastStream::new(n.subscribe(&local)).filter_map(|ev| async move {
        let ev = ev.ok()?;
        let name = match &ev {
            ClientEvent::Message { .. } => "message",
            ClientEvent::DeliveryFailed { .. } => "delivery_failed",
        };
        Some(Ok(Event::default().event(name).json_data(&ev).ok()?))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn outbox(State(n): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<StatusCode> {
    let local = auth(&n, &method, &uri, &headers, &body)?;
    let env: Envelope = serde_json::from_slice(&body).map_err(|e| ApiError::bad_request("bad_envelope", e))?;
    let h = env.header().map_err(|e| ApiError::bad_request("bad_envelope", e))?;
    if h.from != n.address(&local) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "wrong_sender", "header.from is not you"));
    }
    let me = n.resolve(&h.from, false).await?;
    comms_proto::envelope::verify(&env, &me).map_err(|e| ApiError::bad_request("bad_signature", e))?;
    crate::outbox::enqueue(&n, env, Some(local)).map_err(ApiError::internal)?;
    Ok(StatusCode::ACCEPTED)
}

async fn resolve(State(n): St, method: Method, uri: Uri, headers: HeaderMap, Path(address): Path<String>) -> R<Json<Signed>> {
    auth(&n, &method, &uri, &headers, &[])?;
    Ok(Json(n.resolve_signed(&address, false).await?.1))
}
