//! Sign-in and sessions for the console (P5-6) and account sessions for exit paths (H-2).
//!
//! Console: OIDC sign-in with the organisation's identity provider, then a passkey (hardware
//! key) assertion; only then is the session usable, and the acting user comes from the
//! session, never from the request body. Approvals are signed in the approver's wallet; the
//! API only verifies the signature against the approver's registered ops key.
//!
//! Exit paths: a wallet-signed challenge proves control of the account's settlement key and
//! opens a 15-minute session for that account's paths only.
//!
//! Dev mode adds a synthetic identity provider (`/dev/idp/*`) and accepts registration without
//! an enrollment code. Pilot mode has neither and reads the provider's keys from config.

use crate::{redacted, ApiError, Shared};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use ff_auth::oidc::{Jwks, OidcConfig};
use ff_auth::session::{parse_token, token_hex, Sessions, Subject, Token};
use ff_auth::webauthn::{Credential, RpConfig};
use ff_auth::{account, b64, dev, oidc, webauthn};
use ff_settle::eth::{hex, Address};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Dev,
    Pilot,
}

pub struct AuthConfig {
    pub mode: Mode,
    pub oidc: OidcConfig,
    pub jwks: Jwks,
    pub rp: RpConfig,
    pub chain_id: u64,
    /// Identity-provider subject to console user id. Dev: the subject is the user id.
    pub subjects: HashMap<String, String>,
}

impl AuthConfig {
    pub fn dev() -> AuthConfig {
        AuthConfig {
            mode: Mode::Dev,
            oidc: OidcConfig {
                issuer: dev::DEV_ISSUER.into(),
                audience: "ff-console-dev".into(),
                skew_s: 60,
                max_age_s: 600,
            },
            jwks: Jwks::parse(&dev::dev_jwks_json()).expect("dev jwks"),
            rp: RpConfig {
                rp_id: "localhost".into(),
                origins: vec![
                    "http://localhost:3100".into(),
                    "http://127.0.0.1:3100".into(),
                ],
            },
            chain_id: 31_337,
            subjects: HashMap::new(),
        }
    }

    fn user_for(&self, sub: &str) -> Option<String> {
        match self.mode {
            Mode::Dev => Some(sub.to_string()),
            Mode::Pilot => self.subjects.get(sub).cloned(),
        }
    }
}

#[derive(Default)]
pub struct AuthState {
    pub sessions: Sessions,
    pub credentials: HashMap<String, Vec<Credential>>,
    /// Single-use enrollment codes: code -> (user, expiry).
    pub enrollment: HashMap<String, (String, u64)>,
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unauthorized(m: &str) -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, m.into())
}

fn bad(m: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, m.into())
}

fn bearer(h: &HeaderMap) -> Result<Token, ApiError> {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(parse_token)
        .ok_or_else(|| unauthorized("sign in required"))
}

fn b64f(field: &str, v: &str) -> Result<Vec<u8>, ApiError> {
    b64::decode(v).ok_or_else(|| bad(&format!("{field}: expected base64url")))
}

/// The signed-in console user (both factors done), or 401.
pub fn console_user(s: &Shared, h: &HeaderMap) -> Result<String, ApiError> {
    let t = bearer(h)?;
    let a = s.auth.lock().expect("lock");
    match a.sessions.get(&t, now_s()) {
        Some(x) if x.complete() => match &x.subject {
            Subject::Console(u) => Ok(u.clone()),
            Subject::Account(_) => Err(unauthorized("console session required")),
        },
        Some(_) => Err(unauthorized("passkey step not done")),
        None => Err(unauthorized("session expired or unknown")),
    }
}

/// Session for an OIDC-only (pending) console sign-in.
fn pending_user(a: &AuthState, t: &Token) -> Result<String, ApiError> {
    match a.sessions.get(t, now_s()) {
        Some(x) => match &x.subject {
            Subject::Console(u) => Ok(u.clone()),
            Subject::Account(_) => Err(unauthorized("console session required")),
        },
        None => Err(unauthorized("session expired or unknown")),
    }
}

pub async fn oidc_start(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let mut a = s.auth.lock().expect("lock");
    let (n, exp) = a
        .sessions
        .new_nonce(now_s(), None)
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "busy".into()))?;
    let c = &s.auth_cfg;
    Ok(Json(json!({
        "nonce": b64::encode(&n), "expires_s": exp,
        "issuer": c.oidc.issuer, "client_id": c.oidc.audience,
        "dev_idp": c.mode == Mode::Dev,
    })))
}

#[derive(Deserialize)]
pub struct OidcFinish {
    pub id_token: String,
    pub nonce: String,
}

pub async fn oidc_finish(
    State(s): State<Shared>,
    Json(r): Json<OidcFinish>,
) -> Result<Json<Value>, ApiError> {
    let now = now_s();
    let n: [u8; 32] = b64f("nonce", &r.nonce)?
        .try_into()
        .map_err(|_| bad("nonce"))?;
    let cfg = &s.auth_cfg;
    let mut a = s.auth.lock().expect("lock");
    if !a.sessions.take_nonce(&n, now, None) {
        return Err(unauthorized("unknown or expired sign-in attempt"));
    }
    let claims = oidc::verify_id_token(&r.id_token, &cfg.jwks, &cfg.oidc, now, &r.nonce)
        .map_err(|e| unauthorized(&format!("id token: {e:?}")))?;
    let user = cfg.user_for(&claims.sub).ok_or_else(|| {
        ApiError(
            StatusCode::FORBIDDEN,
            "no console account for this identity".into(),
        )
    })?;
    if !s
        .control
        .lock()
        .expect("lock")
        .users()
        .any(|u| u.id == user)
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "no console account for this identity".into(),
        ));
    }
    let t = a
        .sessions
        .open(Subject::Console(user.clone()), now, true, false);
    let ch = a.sessions.issue_challenge(&t, now).expect("fresh session");
    let creds: Vec<String> = a
        .credentials
        .get(&user)
        .map(|v| v.iter().map(|c| b64::encode(&c.id)).collect())
        .unwrap_or_default();
    Ok(Json(json!({
        "token": token_hex(&t), "user": user, "challenge": b64::encode(&ch),
        "rp_id": cfg.rp.rp_id, "registered": !creds.is_empty(), "credential_ids": creds,
    })))
}

pub async fn passkey_challenge(
    State(s): State<Shared>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let t = bearer(&h)?;
    let mut a = s.auth.lock().expect("lock");
    pending_user(&a, &t)?;
    let ch = a.sessions.issue_challenge(&t, now_s()).expect("checked");
    Ok(Json(
        json!({"challenge": b64::encode(&ch), "rp_id": s.auth_cfg.rp.rp_id}),
    ))
}

#[derive(Deserialize)]
pub struct Register {
    pub client_data_json: String,
    pub authenticator_data: String,
    pub credential_id: String,
    pub public_key: String,
    pub enrollment_code: Option<String>,
}

pub async fn passkey_register(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(r): Json<Register>,
) -> Result<Json<Value>, ApiError> {
    let t = bearer(&h)?;
    let now = now_s();
    let cfg = &s.auth_cfg;
    let mut a = s.auth.lock().expect("lock");
    let user = pending_user(&a, &t)?;
    let ch = a
        .sessions
        .take_challenge(&t, now)
        .ok_or_else(|| unauthorized("no open passkey challenge"))?;
    // A user who already has a passkey signs in with it; adding another needs a code. Pilot
    // mode always needs an enrollment code issued by an admin for this user.
    let has = a.credentials.get(&user).is_some_and(|v| !v.is_empty());
    let code_ok = r.enrollment_code.as_ref().is_some_and(|c| {
        a.enrollment
            .get(c)
            .is_some_and(|(u, exp)| *u == user && *exp >= now)
    });
    if (cfg.mode == Mode::Pilot || has) && !code_ok {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "enrollment code required".into(),
        ));
    }
    let cred = webauthn::verify_registration(
        &cfg.rp,
        &ch,
        &user,
        &b64f("client_data_json", &r.client_data_json)?,
        &b64f("authenticator_data", &r.authenticator_data)?,
        &b64f("credential_id", &r.credential_id)?,
        &b64f("public_key", &r.public_key)?,
    )
    .map_err(|e| unauthorized(&format!("passkey: {e:?}")))?;
    if let Some(c) = &r.enrollment_code {
        a.enrollment.remove(c);
    }
    a.credentials.entry(user.clone()).or_default().push(cred);
    let st = a.sessions.passkey_done(&t, now).expect("checked");
    Ok(Json(json!({"user": user, "expires_s": st.expires_s})))
}

#[derive(Deserialize)]
pub struct Assert {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

pub async fn passkey_assert(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(r): Json<Assert>,
) -> Result<Json<Value>, ApiError> {
    let t = bearer(&h)?;
    let now = now_s();
    let mut a = s.auth.lock().expect("lock");
    let user = pending_user(&a, &t)?;
    let ch = a
        .sessions
        .take_challenge(&t, now)
        .ok_or_else(|| unauthorized("no open passkey challenge"))?;
    let id = b64f("credential_id", &r.credential_id)?;
    let cred = a
        .credentials
        .get_mut(&user)
        .and_then(|v| v.iter_mut().find(|c| c.id == id))
        .ok_or_else(|| unauthorized("unknown passkey for this user"))?;
    webauthn::verify_assertion(
        &s.auth_cfg.rp,
        &ch,
        cred,
        &b64f("client_data_json", &r.client_data_json)?,
        &b64f("authenticator_data", &r.authenticator_data)?,
        &b64f("signature", &r.signature)?,
    )
    .map_err(|e| unauthorized(&format!("passkey: {e:?}")))?;
    let st = a.sessions.passkey_done(&t, now).expect("checked");
    Ok(Json(json!({"user": user, "expires_s": st.expires_s})))
}

pub async fn logout(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    let t = bearer(&h)?;
    s.auth.lock().expect("lock").sessions.close(&t);
    Ok(Json(json!({"signed_out": true})))
}

pub async fn me(State(s): State<Shared>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    let id = console_user(&s, &h)?;
    let c = s.control.lock().expect("lock");
    let u = c.users().find(|u| u.id == id).cloned();
    Ok(redacted(json!({"user": u})))
}

#[derive(Deserialize)]
pub struct EnrollReq {
    pub user: String,
}

/// Admin: a single-use, 24-hour code that lets `user` register a passkey.
pub async fn enrollment(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(r): Json<EnrollReq>,
) -> Result<Json<Value>, ApiError> {
    let me = console_user(&s, &h)?;
    {
        let c = s.control.lock().expect("lock");
        let admin = c
            .users()
            .any(|u| u.id == me && u.role == ff_control::Role::Admin);
        if !admin {
            return Err(ApiError(StatusCode::FORBIDDEN, "Forbidden".into()));
        }
        if !c.users().any(|u| u.id == r.user) {
            return Err(ApiError(StatusCode::NOT_FOUND, "UnknownUser".into()));
        }
    }
    let code = b64::encode(&ff_auth::session::random32());
    let exp = now_s() + 24 * 3600;
    s.auth
        .lock()
        .expect("lock")
        .enrollment
        .insert(code.clone(), (r.user.clone(), exp));
    Ok(Json(
        json!({"user": r.user, "code": code, "expires_s": exp}),
    ))
}

// ------------------------------------------------------------------ dev identity provider

#[derive(Deserialize)]
pub struct DevIdpQuery {
    pub user: String,
    pub nonce: String,
}

/// Dev mode only: what the identity provider would hand back after the user signed in.
pub async fn dev_idp_token(
    State(s): State<Shared>,
    Query(q): Query<DevIdpQuery>,
) -> Result<Json<Value>, ApiError> {
    if s.auth_cfg.mode != Mode::Dev {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    Ok(Json(
        json!({"id_token": dev::dev_id_token(&q.user, &s.auth_cfg.oidc.audience, &q.nonce, now_s())}),
    ))
}

// ------------------------------------------------------------------ account sessions (exit paths)

#[derive(Deserialize)]
pub struct AccountQuery {
    pub account: String,
}

pub async fn exit_challenge(
    State(s): State<Shared>,
    Query(q): Query<AccountQuery>,
) -> Result<Json<Value>, ApiError> {
    let acct = crate::parse_address("account", &q.account)?;
    let mut a = s.auth.lock().expect("lock");
    let (n, exp) = a
        .sessions
        .new_nonce(now_s(), Some(acct))
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "busy".into()))?;
    let c = &s.auth_cfg;
    let origin = &c.rp.origins[0];
    let d = account::challenge_digest(c.chain_id, origin, &acct, &n, exp);
    Ok(Json(json!({
        "account": hex(&acct), "nonce": hex(&n), "expires_s": exp,
        "chain_id": c.chain_id, "origin": origin, "digest": hex(&d),
        "sign": "EIP-191 personal_sign over the 32-byte digest",
    })))
}

#[derive(Deserialize)]
pub struct AccountSessionReq {
    pub account: String,
    pub nonce: String,
    pub expires_s: u64,
    pub signature: String,
}

fn hex_bytes<const N: usize>(field: &str, s: &str) -> Result<[u8; N], ApiError> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    let e = || bad(&format!("{field}: expected {N} hex bytes"));
    if h.len() != 2 * N {
        return Err(e());
    }
    let mut o = [0u8; N];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|_| e())?;
    }
    Ok(o)
}

pub async fn exit_session(
    State(s): State<Shared>,
    Json(r): Json<AccountSessionReq>,
) -> Result<Json<Value>, ApiError> {
    let acct = crate::parse_address("account", &r.account)?;
    let n: [u8; 32] = hex_bytes("nonce", &r.nonce)?;
    let sig: [u8; 65] = hex_bytes("signature", &r.signature)?;
    let now = now_s();
    let c = &s.auth_cfg;
    let d = account::challenge_digest(c.chain_id, &c.rp.origins[0], &acct, &n, r.expires_s);
    let mut a = s.auth.lock().expect("lock");
    // Check the signature before consuming the nonce, so a garbage request cannot burn an
    // honest client's challenge; the nonce itself is single use.
    if !account::verify(&d, &sig, &acct) {
        return Err(unauthorized("signature does not match the account"));
    }
    if !a.sessions.take_nonce(&n, now, Some(acct)) {
        return Err(unauthorized("unknown or expired challenge"));
    }
    let t = a.sessions.open(Subject::Account(acct), now, false, false);
    let exp = a.sessions.get(&t, now).expect("open").expires_s;
    Ok(Json(
        json!({"token": token_hex(&t), "account": hex(&acct), "expires_s": exp}),
    ))
}

/// The account an exit-path request is authorised for, or 401.
pub fn account_session(s: &Shared, h: &HeaderMap) -> Result<Address, ApiError> {
    let t = bearer(h)?;
    let a = s.auth.lock().expect("lock");
    match a.sessions.get(&t, now_s()).map(|x| &x.subject) {
        Some(Subject::Account(acct)) => Ok(*acct),
        Some(Subject::Console(_)) => Err(unauthorized("account session required")),
        None => Err(unauthorized("session expired or unknown")),
    }
}
