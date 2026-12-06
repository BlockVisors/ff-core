//! Dev-only console API (Arch §6.12–6.13). Binds to 127.0.0.1, serves the operator console:
//!
//! * telemetry from a continuously running soak pipeline (`ff-soak`), as a snapshot and as a
//!   server-batched SSE stream;
//! * control-plane reads and writes (`ff-control`): tenants, API keys, config proposals,
//!   approvals and the verified audit chain;
//! * DA mode 1 exit paths: one account's Merkle path from the latest GLOBALLY_FINAL window,
//!   for the client to cache and use in Exit Mode (`/api/v1/exit/*`);
//! * hot-path counters for a scraper (`/api/v1/metrics`, Prometheus text format);
//! * Crucible credential passports from the credential the Rust attestor network signed
//!   (`contracts/test/golden/issuance.json`).
//!
//! Every response body passes through `ff_control::redact::redact` before it is written, so a
//! `[TS]` name cannot reach the console even if a handler adds one by mistake.
//!
//! Access control (P5-6, H-2; see [`auth`]): control-plane routes need a console session
//! (OIDC sign-in plus a passkey), and the acting user is taken from the session. Approvals carry
//! a signature made in the approver's wallet; this API only verifies it. Exit paths need an
//! account session opened with a wallet signature by that account's settlement key.
//! Telemetry reads (snapshot, stream, credential passports) need the console session too; the
//! browser sends it as a cookie. Metrics need the scraper token when one is configured (always
//! in pilot mode). A state-changing request authenticated only by the cookie must carry the
//! `x-ff-csrf` header, which a cross-site form or script cannot add.

pub mod auth;
pub mod oidc_client;
pub mod store;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use ff_control::audit::AuditLog;
use ff_control::governance::{ProposalKind, QuarantineDisposition, ThresholdProfile};
use ff_control::{Control, ControlError, Role, User};
use ff_settle::eth::hex;
use ff_settle::exit_archive::{ExitArchive, PathError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio_stream::wrappers::IntervalStream;
use tokio_stream::StreamExt;

const ISSUANCE: &str = include_str!("../../../contracts/test/golden/issuance.json");

// ff:synthetic-begin: synthetic dev ops keys (the dev console's software wallet holds the same).
pub fn dev_ops_key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x70 + i; 32])
}
// ff:synthetic-end

pub struct AppState {
    pub snapshot: RwLock<Value>,
    pub control: Mutex<Control>,
    /// Committed batches before the current soak run (the dev soak restarts periodically).
    pub batch_offset: Mutex<u64>,
    /// Hot-path counters in Prometheus text format (Arch §6.14).
    pub metrics: RwLock<String>,
    /// Exit trees of recently accepted windows (DA mode 1).
    pub exits: RwLock<ExitArchive>,
    pub auth_cfg: auth::AuthConfig,
    pub auth: Mutex<auth::AuthState>,
}

pub type Shared = Arc<AppState>;

fn user(id: &str, tenant: Option<u32>, role: Role, ops: Option<u8>) -> User {
    User {
        id: id.into(),
        tenant,
        role,
        hardware_key: (role >= Role::Approver).then(|| format!("webauthn:dev:{id}")),
        ops_key_index: ops,
    }
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub fn issuance() -> Value {
    serde_json::from_str(ISSUANCE).expect("issuance.json parses")
}

/// Seed the dev control plane: two logical tenants (OD-2 option A), operators, three approvers,
/// and the reference module admitted through a real proposal so the audit log shows the path.
pub fn dev_control() -> Control {
    let ops = (0..3).map(|i| dev_ops_key(i).verifying_key()).collect();
    let mut c = Control::new(user("ops-admin", None, Role::Admin, None), ops, 2);
    let t1 = c
        .create_tenant("ops-admin", 1, "Desk A · vault market making", vec![0])
        .expect("tenant");
    let t2 = c
        .create_tenant("ops-admin", 2, "Desk B · agency flow", vec![0])
        .expect("tenant");
    for (id, t) in [("operator-a", t1), ("operator-b", t2)] {
        c.add_user("ops-admin", 3, user(id, Some(t), Role::Operator, None))
            .expect("user");
    }
    for i in 0..3u8 {
        c.add_user(
            "ops-admin",
            4,
            user(
                &format!("approver-{}", i + 1),
                None,
                Role::Approver,
                Some(i),
            ),
        )
        .expect("user");
    }
    c.add_user("ops-admin", 5, user("viewer", None, Role::Viewer, None))
        .expect("user");
    c.issue_key("operator-a", 6, t1, "mm-bot", &[])
        .expect("key");
    c.issue_key("operator-b", 6, t2, "agency-gateway", &[])
        .expect("key");
    let module_hash = issuance()["fields"]["module_hash"]
        .as_str()
        .and_then(hex_to_32)
        .expect("module hash");
    let pid = c
        .propose(
            "operator-a",
            7,
            ProposalKind::ModuleUpgrade {
                tenant: t1,
                market: 0,
                module_hash,
                account: 900,
            },
            8,
        )
        .expect("proposal");
    for (who, i) in [("approver-1", 0u8), ("approver-2", 1)] {
        let sig = dev_ops_key(i)
            .sign(&c.proposal(pid).expect("p").digest())
            .to_bytes();
        c.approve(who, 8, pid, sig).expect("approve");
    }
    c.on_committed(9, 8);
    c
}

pub fn new_state() -> Shared {
    new_state_with(auth::AuthConfig::dev()).expect("dev state")
}

pub fn new_state_with(auth_cfg: auth::AuthConfig) -> Result<Shared, store::StoreError> {
    let auth = auth::AuthState::open(&auth_cfg)?;
    Ok(Arc::new(AppState {
        auth_cfg,
        auth: Mutex::new(auth),
        snapshot: RwLock::new(json!({"status": "starting"})),
        control: Mutex::new(dev_control()),
        batch_offset: Mutex::new(8),
        metrics: RwLock::new(String::new()),
        exits: RwLock::new(ExitArchive::new(4)),
    }))
}

/// Run the soak pipeline forever on a std thread, publishing a snapshot every 100 virtual ms
/// and restarting with the next seed every `restart_after_ms` (logs are kept in memory).
pub fn spawn_soak(state: Shared, restart_after_ms: u64) {
    std::thread::spawn(move || {
        let mut seed = 0x5eed;
        loop {
            let mut s = ff_soak::Soak::new(ff_soak::SoakConfig {
                seed,
                load_ms: restart_after_ms,
                drain_ms: 1_000,
                ..Default::default()
            });
            let mut last_batch = 0;
            let mut published_exit = None;
            while !s.done() {
                s.step();
                if s.elapsed_ms % 100 == 0 {
                    publish_exit(&state, &s, &mut published_exit);
                    *state.metrics.write().expect("lock") = s.telemetry().prometheus();
                    let snap = s.snapshot();
                    let committed = snap["neighborhood"]["committed_batch"]
                        .as_u64()
                        .unwrap_or(0);
                    last_batch = committed;
                    let offset = *state.batch_offset.lock().expect("lock");
                    state
                        .control
                        .lock()
                        .expect("lock")
                        .on_committed(s.elapsed_ms, offset + committed);
                    *state.snapshot.write().expect("lock") = snap;
                }
            }
            *state.batch_offset.lock().expect("lock") += last_batch;
            seed += 1;
        }
    });
}

/// Hand the soak's newest accepted exit tree to the API (when it changed).
pub fn publish_exit(state: &AppState, s: &ff_soak::Soak, published: &mut Option<[u8; 32]>) {
    if let Some(w) = s.exits.latest_accepted() {
        if *published != Some(w.pi_hash) {
            let mut ar = state.exits.write().expect("lock");
            ar.closed(w.window_id, w.last_batch_seq, w.pi_hash, w.tree.clone());
            ar.accepted(w.window_id, w.l1_tx.expect("accepted"));
            *published = Some(w.pi_hash);
        }
    }
}

pub(crate) fn redacted(mut v: Value) -> Json<Value> {
    ff_control::redact::redact(&mut v);
    Json(v)
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<ControlError> for ApiError {
    fn from(e: ControlError) -> Self {
        let code = match e {
            ControlError::Forbidden
            | ControlError::HardwareKeyRequired
            | ControlError::SelfApproval
            | ControlError::WrongOpsKey
            | ControlError::BadSignature => StatusCode::FORBIDDEN,
            ControlError::UnknownUser
            | ControlError::UnknownTenant
            | ControlError::UnknownKey
            | ControlError::UnknownProposal => StatusCode::NOT_FOUND,
            ControlError::BadInviteKey => StatusCode::BAD_REQUEST,
            _ => StatusCode::CONFLICT,
        };
        ApiError(code, format!("{e:?}"))
    }
}

async fn metrics(State(s): State<Shared>, h: HeaderMap) -> Result<impl IntoResponse, ApiError> {
    auth::metrics_allowed(&s, &h)?;
    Ok((
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        s.metrics.read().expect("lock").clone(),
    ))
}

async fn health(State(s): State<Shared>) -> Json<Value> {
    let mode = match s.auth_cfg.mode {
        auth::Mode::Dev => "dev",
        auth::Mode::Pilot => "pilot",
    };
    Json(json!({"ok": true, "mode": mode, "bind": "127.0.0.1"}))
}

async fn snapshot(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    auth::console_user(&s, &h)?;
    Ok(redacted(s.snapshot.read().expect("lock").clone()))
}

/// Server-side batching: one event every 500 ms carrying the latest snapshot. The client
/// throttles rendering with requestAnimationFrame.
async fn stream(State(s): State<Shared>, h: HeaderMap) -> Result<impl IntoResponse, ApiError> {
    auth::console_user(&s, &h)?;
    let ticks = IntervalStream::new(tokio::time::interval(Duration::from_millis(500)));
    let st = ticks.map(move |_| {
        let Json(v) = redacted(s.snapshot.read().expect("lock").clone());
        Ok::<_, Infallible>(Event::default().event("snapshot").data(v.to_string()))
    });
    // no-transform: proxies (including the Next.js dev/prod server) must not compress, and so
    // buffer, the event stream.
    Ok((
        [
            (header::CACHE_CONTROL, "no-cache, no-transform"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Sse::new(st).keep_alive(KeepAlive::default()),
    ))
}

async fn tenants(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    auth::console_user(&s, &h)?;
    let c = s.control.lock().expect("lock");
    let ts: Vec<Value> = c
        .tenants()
        .map(|t| {
            let mut v = serde_json::to_value(t).expect("serializable");
            v["keys"] = serde_json::to_value(c.keys(t.id).collect::<Vec<_>>()).expect("keys");
            v
        })
        .collect();
    Ok(redacted(json!({
        "tenancy": "shared neighborhood, logical tenants (OD-2 option A)",
        "committed_batch": c.committed_batch(),
        "family3": {"mode": "shadow", "visible": false, "reason": "privacy counsel sign-off pending"},
        "tenants": ts,
        "users": c.users().collect::<Vec<_>>(),
    })))
}

async fn proposals(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    auth::console_user(&s, &h)?;
    let c = s.control.lock().expect("lock");
    // Each proposal with the digest an approver's wallet signs.
    let mut ps: Vec<Value> = c
        .proposals()
        .map(|p| {
            let mut v = serde_json::to_value(p).expect("serializable");
            v["digest"] = json!(hex(&p.digest()));
            v
        })
        .collect();
    ps.reverse();
    Ok(redacted(json!({
        "threshold": c.threshold,
        "min_lead_batches": c.min_lead_batches,
        "committed_batch": c.committed_batch(),
        "proposals": ps,
    })))
}

/// Approved book changes as the replicas take them: each record with the ops-key signatures
/// that approved it, in the feed's wire format (`ff_config_feed::wire`). For signed-in users.
async fn book_records(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    auth::console_user(&s, &h)?;
    Ok(redacted(ff_config_feed::wire::encode_feed(
        &approved_records(&s, 0),
    )))
}

#[derive(Deserialize)]
pub struct FeedQuery {
    #[serde(default)]
    after: u64,
}

/// The replicas' config feed: approved records with proposal id above `after`, in order. Behind
/// the replica feed token. Replicas trust only the ops signatures on each record.
async fn replica_book_records(
    State(s): State<Shared>,
    h: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<FeedQuery>,
) -> Result<Json<Value>, ApiError> {
    auth::replica_feed_allowed(&s, &h)?;
    Ok(Json(ff_config_feed::wire::encode_feed(&approved_records(
        &s, q.after,
    ))))
}

fn approved_records(s: &Shared, after: u64) -> Vec<ff_replica::config::SignedBookConfig> {
    let c = s.control.lock().expect("lock");
    let mut v: Vec<_> = c
        .signed_configs()
        .iter()
        .filter_map(ff_control::governance::to_book_record)
        .filter(|r| r.proposal_id > after)
        .collect();
    v.sort_by_key(|r| r.proposal_id);
    v
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KindReq {
    Family1Enable {
        tenant: u32,
        on: bool,
    },
    Family1Profile {
        tenant: u32,
        profile: String,
    },
    Family1Disposition {
        tenant: u32,
        disposition: String,
    },
    ModuleUpgrade {
        tenant: u32,
        market: u32,
        module_hash: String,
        account: u32,
    },
    ModuleRemove {
        tenant: u32,
        market: u32,
    },
    WithdrawScope {
        tenant: u32,
        key_id: u64,
        enable: bool,
    },
    Family3Params {
        tenant: u32,
    },
    /// Create a book account with limits and an invite public key (hex). The private half of
    /// the invite key never reaches the console.
    ProvisionAccount {
        tenant: u32,
        account: u32,
        max_order_qty: u64,
        max_notional: u64,
        max_open_orders: u32,
        invite_key: String,
    },
}

impl KindReq {
    fn into_kind(self) -> Result<ProposalKind, ApiError> {
        let bad = |m: &str| ApiError(StatusCode::BAD_REQUEST, m.into());
        Ok(match self {
            Self::Family1Enable { tenant, on } => ProposalKind::Family1Enable { tenant, on },
            Self::Family1Profile { tenant, profile } => ProposalKind::Family1Profile {
                tenant,
                profile: match profile.as_str() {
                    "Conservative" => ThresholdProfile::Conservative,
                    "Standard" => ThresholdProfile::Standard,
                    "Strict" => ThresholdProfile::Strict,
                    _ => return Err(bad("profile must be Conservative, Standard or Strict")),
                },
            },
            Self::Family1Disposition {
                tenant,
                disposition,
            } => ProposalKind::Family1Disposition {
                tenant,
                disposition: match disposition.as_str() {
                    "Drop" => QuarantineDisposition::Drop,
                    "DelayReinspect" => QuarantineDisposition::DelayReinspect,
                    "ShadowExecute" => QuarantineDisposition::ShadowExecute,
                    _ => return Err(bad("unknown disposition")),
                },
            },
            Self::ModuleUpgrade {
                tenant,
                market,
                module_hash,
                account,
            } => ProposalKind::ModuleUpgrade {
                tenant,
                market,
                module_hash: hex_to_32(&module_hash).ok_or_else(|| bad("module_hash"))?,
                account,
            },
            Self::ModuleRemove { tenant, market } => ProposalKind::ModuleRemove { tenant, market },
            Self::WithdrawScope {
                tenant,
                key_id,
                enable,
            } => ProposalKind::WithdrawScope {
                tenant,
                key_id,
                enable,
            },
            Self::Family3Params { tenant } => ProposalKind::Family3Params { tenant },
            Self::ProvisionAccount {
                tenant,
                account,
                max_order_qty,
                max_notional,
                max_open_orders,
                invite_key,
            } => ProposalKind::ProvisionAccount {
                tenant,
                account,
                max_order_qty,
                max_notional,
                max_open_orders,
                invite_key: hex_to_32(&invite_key).ok_or_else(|| bad("invite_key"))?,
            },
        })
    }
}

#[derive(Deserialize)]
pub struct ProposeReq {
    pub kind: KindReq,
    /// Batches after the last committed batch; must be at least the minimum lead.
    pub activate_in_batches: u64,
}

async fn propose(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(r): Json<ProposeReq>,
) -> Result<Json<Value>, ApiError> {
    let actor = auth::console_user(&s, &h)?;
    let kind = r.kind.into_kind()?;
    let mut c = s.control.lock().expect("lock");
    let at = c.committed_batch() + r.activate_in_batches;
    let now = c.committed_batch();
    let id = c.propose(&actor, now, kind, at)?;
    Ok(redacted(json!({"id": id, "activate_at_batch": at})))
}

#[derive(Deserialize)]
pub struct ApproveReq {
    /// ed25519 signature over the proposal digest, made in the approver's wallet (hex).
    pub signature: String,
}

/// The server never signs: it passes the wallet's signature to the control plane, which checks
/// it against the approver's registered ops key.
async fn approve(
    State(s): State<Shared>,
    h: HeaderMap,
    Path(id): Path<u64>,
    Json(r): Json<ApproveReq>,
) -> Result<Json<Value>, ApiError> {
    let actor = auth::console_user(&s, &h)?;
    let sig = parse_sig(&r.signature)?;
    let mut c = s.control.lock().expect("lock");
    let now = c.committed_batch();
    let st = c.approve(&actor, now, id, sig)?;
    Ok(redacted(json!({"id": id, "status": st})))
}

fn parse_sig(s: &str) -> Result<[u8; 64], ApiError> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    let bad = || {
        ApiError(
            StatusCode::BAD_REQUEST,
            "signature: expected 64 hex bytes".into(),
        )
    };
    if h.len() != 128 {
        return Err(bad());
    }
    let mut o = [0u8; 64];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(o)
}

async fn reject(
    State(s): State<Shared>,
    h: HeaderMap,
    Path(id): Path<u64>,
) -> Result<Json<Value>, ApiError> {
    let actor = auth::console_user(&s, &h)?;
    let mut c = s.control.lock().expect("lock");
    let now = c.committed_batch();
    c.reject(&actor, now, id)?;
    Ok(redacted(json!({"id": id, "status": "Rejected"})))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<usize>,
}

async fn audit(
    State(s): State<Shared>,
    h: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    auth::console_user(&s, &h)?;
    let c = s.control.lock().expect("lock");
    let entries = c.audit.entries();
    let verified = AuditLog::verify(entries).is_ok();
    let n = q.limit.unwrap_or(100).min(500);
    let tail: Vec<_> = entries.iter().rev().take(n).collect();
    Ok(redacted(json!({
        "length": entries.len(),
        "head": format!("0x{}", entries.last().map(|e| e.hash.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap_or_default()),
        "verified": verified,
        "entries": tail,
    })))
}

#[derive(Deserialize)]
pub struct ExitPathQuery {
    pub account: String,
    pub token: String,
    pub domain: Option<u32>,
    pub window_id: Option<u64>,
}

pub(crate) fn parse_address(field: &str, s: &str) -> Result<[u8; 20], ApiError> {
    let bad = || {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("{field}: expected 0x + 40 hex digits"),
        )
    };
    let h = s.strip_prefix("0x").ok_or_else(bad)?;
    if h.len() != 40 {
        return Err(bad());
    }
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// Latest GLOBALLY_FINAL window this node serves exit paths from.
async fn exit_latest(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let ar = s.exits.read().expect("lock");
    let w = ar
        .latest_accepted()
        .ok_or(ApiError(StatusCode::NOT_FOUND, "NoAcceptedWindow".into()))?;
    Ok(redacted(json!({
        "window_id": w.window_id,
        "last_batch_seq": w.last_batch_seq,
        "pi_hash": hex(&w.pi_hash),
        "l1_tx": w.l1_tx.map(|t| hex(&t)),
        "exit_root": hex(&w.tree.root()),
        "finality": "GLOBALLY_FINAL",
    })))
}

/// DA mode 1: one account's exit path, to that account's owner only (H-2): the request needs
/// an account session opened with the account's settlement key (`/api/v1/exit/session`).
async fn exit_path(
    State(s): State<Shared>,
    h: HeaderMap,
    Query(q): Query<ExitPathQuery>,
) -> Result<Json<Value>, ApiError> {
    let account = parse_address("account", &q.account)?;
    if auth::account_session(&s, &h)? != account {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "session is for another account".into(),
        ));
    }
    let token = parse_address("token", &q.token)?;
    let ar = s.exits.read().expect("lock");
    let p = ar
        .path(
            &account,
            &token,
            q.domain
                .or_else(|| ff_soak::domain_of_token(&token))
                .unwrap_or(1),
            q.window_id,
        )
        .map_err(|e| {
            let code = match e {
                PathError::WindowNotAccepted => StatusCode::CONFLICT,
                PathError::NoAcceptedWindow | PathError::NotInTree => StatusCode::NOT_FOUND,
            };
            ApiError(code, format!("{e:?}"))
        })?;
    Ok(redacted(json!({
        "window_id": p.window_id,
        "last_batch_seq": p.last_batch_seq,
        "pi_hash": hex(&p.pi_hash),
        "l1_tx": hex(&p.l1_tx),
        "exit_root": hex(&p.exit_root),
        "finality": "GLOBALLY_FINAL",
        "entry": {
            "account": hex(&p.entry.account),
            "token": hex(&p.entry.token),
            "domain": p.entry.domain,
            "available": p.entry.available.to_string(),
            "locked": p.entry.locked.to_string(),
        },
        "leaf": hex(&p.leaf),
        "proof": p.proof.iter().map(|x| hex(x)).collect::<Vec<_>>(),
    })))
}

/// Credential passport (App. A.2) from the attestor network's signed credential.
async fn credentials(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    auth::console_user(&s, &h)?;
    let g = issuance();
    let f = &g["fields"];
    let q = |k: &str| f[k].as_u64().unwrap_or(0);
    let two_dp = |x: u64| format!("{}.{:02}", x / 100, x % 100);
    Ok(redacted(json!({
        "determinism_label": "Deterministic for the WebAssembly tier under a fixed engine and configuration.",
        "source": "synthetic lab credential signed by the local attestor network",
        "credentials": [{
            "status": "CREDENTIAL ISSUED",
            "module_hash": f["module_hash"],
            "cost_model_id": f["cost_model_id"],
            "host_interface_id": f["host_interface_id"],
            "corpus_version": f["corpus_version"],
            "corpus_root": f["corpus_root"],
            "attestors": g["attestors"],
            "signatures": g["sigs"].as_array().map_or(0, Vec::len),
            "threshold": "3 of 5",
            "submission_time": f["submission_time"],
            "expiry": f["expiry"],
            "oim": two_dp(q("integrity_q")),
            "lec": two_dp(q("efficiency_q")),
            "ece": format!("{}.{:06}", q("ece_q") / 1_000_000, q("ece_q") % 1_000_000),
            "fuel_p99": f["fuel_p99"],
            "peak_pages": f["peak_pages"],
            "payload_digest": g["payload_digest"],
            "public_segments_revealed": g["reveal"]["segment_ids"],
            "wall_clock_note": "advisory, not attested",
        }]
    })))
}

/// A state-changing request authenticated only by the session cookie must carry `x-ff-csrf`.
/// Browsers attach cookies to cross-site form posts, but a cross-site page cannot add a custom
/// header without a CORS preflight, which this API never grants.
async fn csrf_guard(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let h = req.headers();
    let unsafe_method = !matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    );
    let has_bearer = h.contains_key(header::AUTHORIZATION);
    if unsafe_method
        && !has_bearer
        && auth::cookie_token(h).is_some()
        && !h.contains_key("x-ff-csrf")
    {
        return ApiError(StatusCode::FORBIDDEN, "missing x-ff-csrf header".into()).into_response();
    }
    next.run(req).await
}

pub fn app(state: Shared) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/snapshot", get(snapshot))
        .route("/api/v1/metrics", get(metrics))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/tenants", get(tenants))
        .route("/api/v1/proposals", get(proposals).post(propose))
        .route("/api/v1/book-records", get(book_records))
        .route("/api/v1/replica/book-records", get(replica_book_records))
        .route("/api/v1/proposals/{id}/approve", post(approve))
        .route("/api/v1/proposals/{id}/reject", post(reject))
        .route("/api/v1/audit", get(audit))
        .route("/api/v1/crucible/credentials", get(credentials))
        .route("/api/v1/exit/latest", get(exit_latest))
        .route("/api/v1/exit/path", get(exit_path))
        .route("/api/v1/exit/challenge", get(auth::exit_challenge))
        .route("/api/v1/exit/session", post(auth::exit_session))
        .route("/api/v1/auth/oidc/start", post(auth::oidc_start))
        .route("/api/v1/auth/oidc/finish", post(auth::oidc_finish))
        .route(
            "/api/v1/auth/passkey/challenge",
            post(auth::passkey_challenge),
        )
        .route(
            "/api/v1/auth/passkey/register",
            post(auth::passkey_register),
        )
        .route("/api/v1/auth/passkey/assert", post(auth::passkey_assert))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/enrollment", post(auth::enrollment))
        .route("/dev/idp/token", get(auth::dev_idp_token))
        .route("/dev/idp/authorize", get(auth::dev_idp_authorize))
        .layer(axum::middleware::from_fn(csrf_guard))
        .with_state(state)
}
