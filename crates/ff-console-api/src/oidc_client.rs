//! The pilot identity provider over the network (A-2): discovery, signing-key refresh and the
//! authorization-code exchange. Configured for Google Workspace; any OpenID Connect provider
//! with a discovery document works the same way.
//!
//! * Discovery: `{issuer}/.well-known/openid-configuration`, fetched once; its `issuer` must
//!   equal the configured one and every endpoint must be HTTPS.
//! * Keys: fetched from `jwks_uri` hourly, and early (at most every 5 minutes) when a token
//!   names a key the cache does not hold; a failed fetch keeps the last good keys
//!   ([`ff_auth::oidc::KeyCache`]). A pinned key file replaces fetching for providers whose
//!   keys never rotate.
//! * Exchange: the API (a confidential client) swaps the code for tokens at `token_endpoint`
//!   with its client secret and the PKCE verifier. The browser never sees the tokens.
//!
//! Responses are capped at 256 KiB and every request times out after 10 seconds. Plain HTTP is
//! refused, except to a loopback stand-in provider when `allow_http_loopback` is set (tests
//! only; the environment cannot set it).

use ff_auth::oidc::{secure_url, token_kid, Discovery, Jwks, KeyAction, KeyCache};
use serde_json::Value;
use std::time::Duration;

const MAX_BODY: usize = 256 * 1024;

pub struct RemoteConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Keys from a file instead of `jwks_uri` (providers that never rotate them).
    pub pinned_jwks: Option<Jwks>,
    /// Tests only: allow `http://127.0.0.1:*` for a local stand-in provider.
    pub allow_http_loopback: bool,
}

pub struct Remote {
    cfg: RemoteConfig,
    http: reqwest::Client,
    discovery: tokio::sync::Mutex<Option<Discovery>>,
    keys: tokio::sync::Mutex<KeyCache>,
}

impl Remote {
    pub fn new(cfg: RemoteConfig) -> Result<Remote, String> {
        if !secure_url(&cfg.issuer, cfg.allow_http_loopback) {
            return Err("the issuer must be an https URL".into());
        }
        let mut b = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!cfg.allow_http_loopback);
        if cfg.allow_http_loopback {
            b = b.no_proxy();
        }
        let http = b.build().map_err(|e| format!("http client: {e}"))?;
        Ok(Remote {
            cfg,
            http,
            discovery: tokio::sync::Mutex::new(None),
            keys: tokio::sync::Mutex::new(KeyCache::default()),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.cfg.issuer
    }

    async fn body(&self, r: reqwest::Response) -> Result<String, String> {
        let status = r.status();
        let mut r = r;
        let mut buf = Vec::new();
        while let Some(c) = r.chunk().await.map_err(|e| format!("read: {e}"))? {
            buf.extend_from_slice(&c);
            if buf.len() > MAX_BODY {
                return Err("response too large".into());
            }
        }
        let text = String::from_utf8(buf).map_err(|_| "response is not UTF-8".to_string())?;
        if !status.is_success() {
            // The provider's error code only; never echo request secrets.
            let code = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["error"].as_str().map(String::from))
                .unwrap_or_default();
            return Err(format!("provider answered {status} {code}"));
        }
        Ok(text)
    }

    async fn get(&self, url: &str) -> Result<String, String> {
        if !secure_url(url, self.cfg.allow_http_loopback) {
            return Err(format!("refusing non-https URL {url}"));
        }
        let r = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| format!("fetch {url}: {e}"))?;
        self.body(r).await
    }

    /// The provider's endpoints (fetched on first use, then cached).
    pub async fn discovery(&self) -> Result<Discovery, String> {
        let mut d = self.discovery.lock().await;
        if let Some(x) = &*d {
            return Ok(x.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        let x = Discovery::parse(
            &self.get(&url).await?,
            &self.cfg.issuer,
            self.cfg.allow_http_loopback,
        )
        .map_err(|e| format!("discovery document: {e:?}"))?;
        *d = Some(x.clone());
        Ok(x)
    }

    /// Keys to verify `token` with, refreshed as [`KeyCache`] decides.
    pub async fn jwks_for(&self, token: &str, now_s: u64) -> Result<Jwks, String> {
        if let Some(p) = &self.cfg.pinned_jwks {
            return Ok(p.clone());
        }
        let kid = token_kid(token);
        let mut k = self.keys.lock().await;
        let action = k.action(kid.as_deref(), now_s);
        if action != KeyAction::UseCached {
            let fetched = match self.discovery().await {
                Ok(d) => self
                    .get(&d.jwks_uri)
                    .await
                    .and_then(|t| Jwks::parse(&t).map_err(|e| format!("provider keys: {e:?}"))),
                Err(e) => Err(e),
            };
            if let Err(e) = &fetched {
                eprintln!("ff-console-api: signing-key refresh failed: {e}");
            }
            k.record(action, fetched.map_err(|_| ()), now_s);
        }
        k.jwks()
            .cloned()
            .ok_or_else(|| "the provider's signing keys could not be fetched".to_string())
    }

    /// Swap an authorization code for the ID token (back channel, client secret + PKCE).
    pub async fn exchange(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<String, String> {
        let d = self.discovery().await?;
        let r = self
            .http
            .post(&d.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("client_id", self.cfg.client_id.as_str()),
                ("client_secret", self.cfg.client_secret.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .map_err(|e| format!("token endpoint: {}", e.without_url()))?;
        let v: Value = serde_json::from_str(&self.body(r).await?)
            .map_err(|_| "token response is not JSON".to_string())?;
        v["id_token"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| "token response has no id_token".to_string())
    }
}
