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
//! OIDC uses the authorization-code flow with PKCE (A-2): `oidc/start` returns the provider's
//! authorization URL and sets a short-lived HttpOnly cookie that binds the attempt to this
//! browser; the provider redirects to the console's callback page, which posts the code and
//! state to `oidc/finish`; the API exchanges the code over its back channel
//! ([`crate::oidc_client`]) and verifies the ID token. Pilot: Google Workspace, with the `hd`
//! claim pinned to the organisation's domain.
//!
//! Dev mode adds a synthetic identity provider (`/dev/idp/*`, with the same code flow) and
//! accepts registration without an enrollment code. Pilot mode has neither and reads its configuration from the environment
//! ([`AuthConfig::from_env`]).
//!
//! A completed console session is also set as an HttpOnly, SameSite=Strict cookie, so the
//! browser's event stream carries it; state-changing requests that rely on the cookie must also
//! send the `x-ff-csrf` header (see `lib.rs`). Passkeys, enrollment codes and sessions persist
//! to the state file when one is configured ([`crate::store`]).

use crate::{redacted, ApiError, Shared};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ff_auth::oidc::{Jwks, OidcConfig};
use ff_auth::session::{parse_token, token_hex, Sessions, Subject, Token};
use ff_auth::webauthn::{Credential, RpConfig};
use ff_auth::{account, b64, dev, oidc, webauthn};
use ff_settle::eth::{hex, Address};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const COOKIE: &str = "ff_session";
/// Binds an OIDC sign-in attempt to the browser that started it (login CSRF).
pub const LOGIN_COOKIE: &str = "ff_oidc";
/// An OIDC sign-in attempt must finish within this.
const LOGIN_TTL_S: u64 = 300;
const MAX_OPEN_LOGINS: usize = 10_000;

pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Dev,
    Pilot,
}

pub struct AuthConfig {
    pub mode: Mode,
    pub oidc: OidcConfig,
    /// Keys for ID tokens from the dev provider (and tests). Pilot: fetched by `remote`.
    pub jwks: Jwks,
    /// Where the provider sends the browser back (the console's callback page).
    pub redirect_uri: String,
    /// Pilot: the identity provider over the network. None: the in-process dev provider, which
    /// also accepts an ID token handed over directly (dev and tests only).
    pub remote: Option<Arc<crate::oidc_client::Remote>>,
    pub rp: RpConfig,
    pub chain_id: u64,
    /// Identity-provider subject to console user id. Dev: the subject is the user id.
    pub subjects: HashMap<String, String>,
    /// Where passkeys, enrollment codes and sessions persist (none: memory only).
    pub state_path: Option<PathBuf>,
    /// Bearer token the metrics scraper presents. Pilot: metrics are off without one.
    pub metrics_token: Option<String>,
    /// Bearer token the replicas' config fetchers present (`FF_REPLICA_FEED_TOKEN`).
    pub replica_feed_token: Option<String>,
    /// Mark the session cookie `Secure` (pilot, served over HTTPS).
    pub secure_cookie: bool,
    /// Pilot bootstrap: (user, code) lets the first admin register a passkey.
    pub bootstrap: Option<(String, String)>,
}

#[derive(Debug)]
pub struct ConfigError(pub String);

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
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
                alt_issuers: vec![],
                hosted_domain: None,
            },
            jwks: Jwks::parse(&dev::dev_jwks_json()).expect("dev jwks"),
            redirect_uri: "/signin/callback".into(),
            remote: None,
            rp: RpConfig {
                rp_id: "localhost".into(),
                origins: vec![
                    "http://localhost:3100".into(),
                    "http://127.0.0.1:3100".into(),
                ],
            },
            chain_id: 31_337,
            subjects: HashMap::new(),
            state_path: None,
            metrics_token: None,
            replica_feed_token: None,
            secure_cookie: false,
            bootstrap: None,
        }
    }

    /// `FF_AUTH_MODE=pilot` reads the pilot configuration; anything else is dev mode (with an
    /// optional `FF_AUTH_STATE` file and `FF_METRICS_TOKEN`).
    ///
    /// Pilot variables: `FF_OIDC_ISSUER` (default Google, `https://accounts.google.com`),
    /// `FF_OIDC_CLIENT_ID`, `FF_OIDC_CLIENT_SECRET_FILE` (a file holding the client secret),
    /// `FF_OIDC_REDIRECT_URI` (https, on one of the origins), `FF_OIDC_HOSTED_DOMAIN` (the
    /// Workspace domain; required for Google), `FF_OIDC_SUBJECTS_FILE` (JSON object: provider
    /// subject to console user id), `FF_RP_ID`, `FF_ORIGINS` (comma separated, https),
    /// `FF_AUTH_STATE`, optional `FF_OIDC_JWKS_FILE` (pins the provider's keys instead of
    /// fetching them), `FF_METRICS_TOKEN`, `FF_REPLICA_FEED_TOKEN` and `FF_BOOTSTRAP_ENROLLMENT`
    /// (`user:code`).
    pub fn from_env() -> Result<AuthConfig, ConfigError> {
        let state_path = env("FF_AUTH_STATE").map(PathBuf::from);
        let metrics_token = env("FF_METRICS_TOKEN");
        let replica_feed_token = env("FF_REPLICA_FEED_TOKEN");
        if env("FF_AUTH_MODE").as_deref() != Some("pilot") {
            return Ok(AuthConfig {
                state_path,
                metrics_token,
                replica_feed_token,
                ..AuthConfig::dev()
            });
        }
        let need =
            |k: &str| env(k).ok_or_else(|| ConfigError(format!("{k} is required in pilot mode")));
        let read = |k: &str| -> Result<String, ConfigError> {
            std::fs::read_to_string(need(k)?).map_err(|e| ConfigError(format!("{k}: {e}")))
        };
        let pinned_jwks = match env("FF_OIDC_JWKS_FILE") {
            Some(_) => Some(
                Jwks::parse(&read("FF_OIDC_JWKS_FILE")?)
                    .map_err(|e| ConfigError(format!("FF_OIDC_JWKS_FILE: {e:?}")))?,
            ),
            None => None,
        };
        let issuer = env("FF_OIDC_ISSUER").unwrap_or_else(|| GOOGLE_ISSUER.to_string());
        let google = issuer == GOOGLE_ISSUER;
        let hosted_domain = env("FF_OIDC_HOSTED_DOMAIN");
        if google && hosted_domain.is_none() {
            return Err(ConfigError(
                "FF_OIDC_HOSTED_DOMAIN (the Workspace domain) is required with Google".into(),
            ));
        }
        let client_id = need("FF_OIDC_CLIENT_ID")?;
        let client_secret = read("FF_OIDC_CLIENT_SECRET_FILE")?.trim().to_string();
        if client_secret.is_empty() {
            return Err(ConfigError("FF_OIDC_CLIENT_SECRET_FILE is empty".into()));
        }
        let redirect_uri = need("FF_OIDC_REDIRECT_URI")?;
        let subjects: HashMap<String, String> =
            serde_json::from_str(&read("FF_OIDC_SUBJECTS_FILE")?)
                .map_err(|e| ConfigError(format!("FF_OIDC_SUBJECTS_FILE: {e}")))?;
        let origins: Vec<String> = need("FF_ORIGINS")?
            .split(',')
            .map(|o| o.trim().to_string())
            .collect();
        if origins.iter().any(|o| !o.starts_with("https://")) {
            return Err(ConfigError("FF_ORIGINS must be https in pilot mode".into()));
        }
        if !origins
            .iter()
            .any(|o| redirect_uri.starts_with(&format!("{o}/")))
        {
            return Err(ConfigError(
                "FF_OIDC_REDIRECT_URI must be on one of FF_ORIGINS".into(),
            ));
        }
        let remote = crate::oidc_client::Remote::new(crate::oidc_client::RemoteConfig {
            issuer: issuer.clone(),
            client_id: client_id.clone(),
            client_secret,
            pinned_jwks,
            allow_http_loopback: false,
        })
        .map_err(|e| ConfigError(format!("FF_OIDC_ISSUER: {e}")))?;
        let bootstrap = match env("FF_BOOTSTRAP_ENROLLMENT") {
            Some(v) => {
                let (u, c) = v
                    .split_once(':')
                    .ok_or_else(|| ConfigError("FF_BOOTSTRAP_ENROLLMENT is user:code".into()))?;
                if c.len() < 32 {
                    return Err(ConfigError(
                        "bootstrap code must be at least 32 characters".into(),
                    ));
                }
                Some((u.to_string(), c.to_string()))
            }
            None => None,
        };
        Ok(AuthConfig {
            mode: Mode::Pilot,
            oidc: OidcConfig {
                alt_issuers: if google {
                    vec!["accounts.google.com".into()]
                } else {
                    vec![]
                },
                issuer,
                audience: client_id,
                skew_s: 60,
                max_age_s: 600,
                hosted_domain,
            },
            jwks: Jwks::default(),
            redirect_uri,
            remote: Some(Arc::new(remote)),
            rp: RpConfig {
                rp_id: need("FF_RP_ID")?,
                origins,
            },
            chain_id: 31_337,
            subjects,
            state_path: Some(
                state_path
                    .ok_or_else(|| ConfigError("FF_AUTH_STATE is required in pilot mode".into()))?,
            ),
            metrics_token,
            replica_feed_token,
            secure_cookie: true,
            bootstrap,
        })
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
    /// Single-use enrollment codes: SHA-256(code) -> (user, expiry).
    pub enrollment: HashMap<[u8; 32], (String, u64)>,
    /// Open OIDC sign-in attempts: SHA-256(state) -> attempt. Memory only.
    pub logins: HashMap<[u8; 32], PendingLogin>,
    /// Dev provider: authorization codes it issued.
    pub dev_codes: HashMap<String, DevCode>,
}

pub struct PendingLogin {
    pub nonce: [u8; 32],
    pub verifier: String,
    /// SHA-256 of the browser-binding cookie value.
    pub binding: [u8; 32],
    pub expires_s: u64,
}

pub struct DevCode {
    pub user: String,
    pub nonce: String,
    pub code_challenge: String,
    pub expires_s: u64,
}

impl AuthState {
    /// Load the persisted state (if configured) and add the bootstrap code when its user has no
    /// passkey yet.
    pub fn open(cfg: &AuthConfig) -> Result<AuthState, crate::store::StoreError> {
        let mut a = AuthState::default();
        let now = now_s();
        if let Some(p) = &cfg.state_path {
            crate::store::load(p, &mut a, now)?;
        }
        if let Some((u, c)) = &cfg.bootstrap {
            if a.credentials.get(u).map_or(true, Vec::is_empty) {
                a.enrollment
                    .insert(crate::store::code_hash(c), (u.clone(), now + 24 * 3600));
            }
        }
        Ok(a)
    }
}

/// Write the auth state after a change. A failed write fails the request: a passkey counter
/// that is not persisted would weaken clone detection after a restart.
fn persist(s: &Shared, a: &AuthState) -> Result<(), ApiError> {
    match &s.auth_cfg.state_path {
        Some(p) => crate::store::save(p, a, now_s()).map_err(|e| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("auth state not saved: {e:?}"),
            )
        }),
        None => Ok(()),
    }
}

/// The session cookie for a completed sign-in (or an expired one to clear it).
fn cookie(s: &Shared, token: Option<&Token>, max_age_s: u64) -> HeaderValue {
    let v = token.map(token_hex).unwrap_or_default();
    let secure = if s.auth_cfg.secure_cookie {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{COOKIE}={v}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_s}{secure}"
    ))
    .expect("ascii")
}

fn with_cookie(v: Value, c: HeaderValue) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut().insert(header::SET_COOKIE, c);
    r
}

/// The session token from the session cookie.
pub fn cookie_token(h: &HeaderMap) -> Option<Token> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .and_then(|(_, v)| parse_token(v))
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

fn bearer_only(h: &HeaderMap) -> Option<Token> {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(parse_token)
}

/// `Authorization: Bearer`, or failing that the session cookie.
fn bearer(h: &HeaderMap) -> Result<Token, ApiError> {
    bearer_only(h)
        .or_else(|| cookie_token(h))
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

fn sha(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

fn login_cookie(s: &Shared, value: &str, max_age_s: u64) -> HeaderValue {
    let secure = if s.auth_cfg.secure_cookie {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{LOGIN_COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age={max_age_s}{secure}"
    ))
    .expect("ascii")
}

fn login_cookie_value(h: &HeaderMap) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == LOGIN_COOKIE)
        .map(|(_, v)| v.to_string())
}

/// Begin a sign-in: a nonce, a state and a PKCE verifier for this attempt, and the URL the
/// browser goes to. The attempt is bound to this browser by the `ff_oidc` cookie.
pub async fn oidc_start(State(s): State<Shared>) -> Result<Response, ApiError> {
    let c = &s.auth_cfg;
    let endpoint = match &c.remote {
        Some(r) => {
            r.discovery()
                .await
                .map_err(|e| {
                    eprintln!("ff-console-api: identity provider unavailable: {e}");
                    ApiError(
                        StatusCode::BAD_GATEWAY,
                        "identity provider unavailable".into(),
                    )
                })?
                .authorization_endpoint
        }
        None => "/dev/idp/authorize".to_string(),
    };
    let now = now_s();
    let mut a = s.auth.lock().expect("lock");
    a.logins.retain(|_, l| l.expires_s >= now);
    if a.logins.len() >= MAX_OPEN_LOGINS {
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "busy".into()));
    }
    let (n, exp) = a
        .sessions
        .new_nonce(now, None)
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "busy".into()))?;
    let state = b64::encode(&ff_auth::session::random32());
    let binding = b64::encode(&ff_auth::session::random32());
    let verifier = b64::encode(&ff_auth::session::random32());
    let nonce = b64::encode(&n);
    a.logins.insert(
        sha(state.as_bytes()),
        PendingLogin {
            nonce: n,
            verifier: verifier.clone(),
            binding: sha(binding.as_bytes()),
            expires_s: now + LOGIN_TTL_S,
        },
    );
    let url = oidc::authorize_url(
        &endpoint,
        &oidc::AuthorizeRequest {
            client_id: &c.oidc.audience,
            redirect_uri: &c.redirect_uri,
            state: &state,
            nonce: &nonce,
            code_challenge: &oidc::pkce_challenge(&verifier),
            hosted_domain: c.oidc.hosted_domain.as_deref(),
        },
    );
    Ok(with_cookie(
        json!({
            "authorize_url": url, "state": state, "nonce": nonce, "expires_s": exp,
            "issuer": c.oidc.issuer, "client_id": c.oidc.audience,
            "dev_idp": c.mode == Mode::Dev,
        }),
        login_cookie(&s, &binding, LOGIN_TTL_S),
    ))
}

/// Either the authorization code and state from the provider's redirect, or (dev provider
/// only, no `remote`) an ID token and the nonce from `oidc/start`.
#[derive(Deserialize)]
pub struct OidcFinish {
    pub code: Option<String>,
    pub state: Option<String>,
    pub id_token: Option<String>,
    pub nonce: Option<String>,
}

pub async fn oidc_finish(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(r): Json<OidcFinish>,
) -> Result<Response, ApiError> {
    let cfg = &s.auth_cfg;
    let (id_token, nonce) = match (r.code, r.state, r.id_token, r.nonce) {
        (Some(code), Some(state), None, None) => {
            let binding = login_cookie_value(&h)
                .ok_or_else(|| unauthorized("sign-in was started in another browser"))?;
            let l = {
                let mut a = s.auth.lock().expect("lock");
                a.logins.remove(&sha(state.as_bytes()))
            }
            .filter(|l| l.expires_s >= now_s())
            .ok_or_else(|| unauthorized("unknown or expired sign-in attempt"))?;
            if l.binding != sha(binding.as_bytes()) {
                return Err(unauthorized("sign-in was started in another browser"));
            }
            let token = match &cfg.remote {
                Some(remote) => remote
                    .exchange(&code, &l.verifier, &cfg.redirect_uri)
                    .await
                    .map_err(|e| {
                        eprintln!("ff-console-api: code exchange failed: {e}");
                        unauthorized("the identity provider refused the sign-in code")
                    })?,
                None => dev_exchange(&s, &code, &l.verifier)?,
            };
            (token, b64::encode(&l.nonce))
        }
        (None, None, Some(t), Some(n)) if cfg.remote.is_none() => (t, n),
        _ => return Err(bad("expected code and state")),
    };
    let jwks = match &cfg.remote {
        Some(remote) => remote
            .jwks_for(&id_token, now_s())
            .await
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?,
        None => cfg.jwks.clone(),
    };
    let now = now_s();
    let n: [u8; 32] = b64f("nonce", &nonce)?
        .try_into()
        .map_err(|_| bad("nonce"))?;
    let mut a = s.auth.lock().expect("lock");
    if !a.sessions.take_nonce(&n, now, None) {
        return Err(unauthorized("unknown or expired sign-in attempt"));
    }
    let claims = oidc::verify_id_token(&id_token, &jwks, &cfg.oidc, now, &nonce)
        .map_err(|e| unauthorized(&format!("id token: {e:?}")))?;
    let refused = || {
        ApiError(
            StatusCode::FORBIDDEN,
            format!(
                "no console account for this identity (subject {}); an admin adds it to the subject map",
                claims.sub
            ),
        )
    };
    let user = cfg.user_for(&claims.sub).ok_or_else(refused)?;
    if !s
        .control
        .lock()
        .expect("lock")
        .users()
        .any(|u| u.id == user)
    {
        return Err(refused());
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
    Ok(with_cookie(
        json!({
            "token": token_hex(&t), "user": user, "challenge": b64::encode(&ch),
            "rp_id": cfg.rp.rp_id, "registered": !creds.is_empty(), "credential_ids": creds,
        }),
        login_cookie(&s, "", 0),
    ))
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
) -> Result<Response, ApiError> {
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
    let code = r.enrollment_code.as_deref().map(crate::store::code_hash);
    let code_ok = code.is_some_and(|c| {
        a.enrollment
            .get(&c)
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
    if let Some(c) = code {
        a.enrollment.remove(&c);
    }
    a.credentials.entry(user.clone()).or_default().push(cred);
    let exp = a.sessions.passkey_done(&t, now).expect("checked").expires_s;
    persist(&s, &a)?;
    let c = cookie(&s, Some(&t), exp - now);
    Ok(with_cookie(json!({"user": user, "expires_s": exp}), c))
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
) -> Result<Response, ApiError> {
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
    let exp = a.sessions.passkey_done(&t, now).expect("checked").expires_s;
    persist(&s, &a)?;
    let c = cookie(&s, Some(&t), exp - now);
    Ok(with_cookie(json!({"user": user, "expires_s": exp}), c))
}

pub async fn logout(State(s): State<Shared>, h: HeaderMap) -> Result<Response, ApiError> {
    let t = bearer(&h)?;
    let mut a = s.auth.lock().expect("lock");
    a.sessions.close(&t);
    persist(&s, &a)?;
    Ok(with_cookie(
        json!({"signed_out": true}),
        cookie(&s, None, 0),
    ))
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
    let mut a = s.auth.lock().expect("lock");
    a.enrollment
        .insert(crate::store::code_hash(&code), (r.user.clone(), exp));
    persist(&s, &a)?;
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

#[derive(Deserialize)]
pub struct DevAuthorize {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    /// Which dev account "signs in" (the dev provider has no login page).
    pub user: String,
}

/// Dev mode only: the provider's authorization endpoint. Issues a one-minute code and sends
/// the browser back to the console's callback page.
pub async fn dev_idp_authorize(
    State(s): State<Shared>,
    Query(q): Query<DevAuthorize>,
) -> Result<Response, ApiError> {
    let c = &s.auth_cfg;
    if c.mode != Mode::Dev || c.remote.is_some() {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    if q.client_id != c.oidc.audience
        || q.redirect_uri != c.redirect_uri
        || q.code_challenge_method != "S256"
    {
        return Err(bad("unknown client, redirect or challenge method"));
    }
    let code = b64::encode(&ff_auth::session::random32());
    let mut a = s.auth.lock().expect("lock");
    let now = now_s();
    a.dev_codes.retain(|_, d| d.expires_s >= now);
    a.dev_codes.insert(
        code.clone(),
        DevCode {
            user: q.user,
            nonce: q.nonce,
            code_challenge: q.code_challenge,
            expires_s: now + 60,
        },
    );
    let loc = format!(
        "{}?{}",
        c.redirect_uri,
        oidc::form_encode(&[("code", &code), ("state", &q.state)])
    );
    let mut r = StatusCode::FOUND.into_response();
    r.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&loc).map_err(|_| bad("redirect"))?,
    );
    Ok(r)
}

/// The dev provider's token endpoint, in process: the code is single use and must match the
/// PKCE verifier, as at a real provider.
fn dev_exchange(s: &Shared, code: &str, verifier: &str) -> Result<String, ApiError> {
    let d = s
        .auth
        .lock()
        .expect("lock")
        .dev_codes
        .remove(code)
        .filter(|d| d.expires_s >= now_s())
        .ok_or_else(|| unauthorized("unknown or expired code"))?;
    if oidc::pkce_challenge(verifier) != d.code_challenge {
        return Err(unauthorized("PKCE verifier does not match"));
    }
    Ok(dev::dev_id_token(
        &d.user,
        &s.auth_cfg.oidc.audience,
        &d.nonce,
        now_s(),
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
        "sign": "EIP-712 eth_signTypedData_v4; rebuild the typed data from these fields",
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
    persist(&s, &a)?;
    Ok(Json(
        json!({"token": token_hex(&t), "account": hex(&acct), "expires_s": exp}),
    ))
}

/// The account an exit-path request is authorised for, or 401.
pub fn account_session(s: &Shared, h: &HeaderMap) -> Result<Address, ApiError> {
    let t = bearer_only(h).ok_or_else(|| unauthorized("sign in required"))?;
    let a = s.auth.lock().expect("lock");
    match a.sessions.get(&t, now_s()).map(|x| &x.subject) {
        Some(Subject::Account(acct)) => Ok(*acct),
        Some(Subject::Console(_)) => Err(unauthorized("account session required")),
        None => Err(unauthorized("session expired or unknown")),
    }
}

/// Metrics scraper check: with a token configured, the request must present it; pilot mode
/// without a token serves no metrics.
pub fn metrics_allowed(s: &Shared, h: &HeaderMap) -> Result<(), ApiError> {
    bearer_allowed(&s.auth_cfg.metrics_token, s.auth_cfg.mode, h, "metrics")
}

/// The replicas' config feed: the replica feed token when one is configured. Dev mode without
/// one serves it openly; pilot mode without one does not serve it.
pub fn replica_feed_allowed(s: &Shared, h: &HeaderMap) -> Result<(), ApiError> {
    bearer_allowed(
        &s.auth_cfg.replica_feed_token,
        s.auth_cfg.mode,
        h,
        "replica feed",
    )
}

fn bearer_allowed(
    token: &Option<String>,
    mode: Mode,
    h: &HeaderMap,
    what: &str,
) -> Result<(), ApiError> {
    match (token, mode) {
        (Some(want), _) => {
            let got = h
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "));
            // Compare hashes in constant time.
            let ok = got.is_some_and(|g| {
                let (a, b) = (crate::store::code_hash(g), crate::store::code_hash(want));
                a.iter()
                    .zip(b.iter())
                    .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                    == 0
            });
            if ok {
                Ok(())
            } else {
                Err(unauthorized(&format!("{what} token required")))
            }
        }
        (None, Mode::Dev) => Ok(()),
        (None, Mode::Pilot) => Err(ApiError(StatusCode::NOT_FOUND, format!("{what} disabled"))),
    }
}
