//! OIDC ID-token verification (OpenID Connect Core §3.1.3.7, the parts a relying party that
//! receives the token from its own back channel must check).

use crate::b64;
use p256::ecdsa::signature::Verifier;
use serde_json::Value;

#[derive(Clone, Debug)]
pub enum Jwk {
    Es256 {
        kid: Option<String>,
        key: p256::ecdsa::VerifyingKey,
    },
    Rs256 {
        kid: Option<String>,
        key: rsa::RsaPublicKey,
    },
}

impl Jwk {
    fn kid(&self) -> Option<&str> {
        match self {
            Jwk::Es256 { kid, .. } | Jwk::Rs256 { kid, .. } => kid.as_deref(),
        }
    }
}

/// The provider's signing keys (its JWKS document).
#[derive(Clone, Debug, Default)]
pub struct Jwks(pub Vec<Jwk>);

#[derive(Debug, PartialEq, Eq)]
pub enum JwksError {
    NotJson,
    NoKeys,
}

impl Jwks {
    /// Parse a JWKS document. Keys of other types or uses are skipped; an RSA key shorter than
    /// 2048 bits is skipped.
    pub fn parse(json: &str) -> Result<Jwks, JwksError> {
        let v: Value = serde_json::from_str(json).map_err(|_| JwksError::NotJson)?;
        let mut out = Vec::new();
        for k in v["keys"].as_array().ok_or(JwksError::NoKeys)? {
            if k["use"].as_str().is_some_and(|u| u != "sig") {
                continue;
            }
            let kid = k["kid"].as_str().map(String::from);
            let f = |n: &str| k[n].as_str().and_then(b64::decode);
            match (k["kty"].as_str(), k["crv"].as_str()) {
                (Some("EC"), Some("P-256")) => {
                    let (Some(x), Some(y)) = (f("x"), f("y")) else {
                        continue;
                    };
                    if x.len() != 32 || y.len() != 32 {
                        continue;
                    }
                    let mut sec1 = vec![4u8];
                    sec1.extend_from_slice(&x);
                    sec1.extend_from_slice(&y);
                    if let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1) {
                        out.push(Jwk::Es256 { kid, key });
                    }
                }
                (Some("RSA"), _) => {
                    let (Some(n), Some(e)) = (f("n"), f("e")) else {
                        continue;
                    };
                    let n = rsa::BigUint::from_bytes_be(&n);
                    if n.bits() < 2048 {
                        continue;
                    }
                    if let Ok(key) = rsa::RsaPublicKey::new(n, rsa::BigUint::from_bytes_be(&e)) {
                        out.push(Jwk::Rs256 { kid, key });
                    }
                }
                _ => {}
            }
        }
        if out.is_empty() {
            return Err(JwksError::NoKeys);
        }
        Ok(Jwks(out))
    }
}

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    /// This console's client id.
    pub audience: String,
    /// Allowed clock difference with the provider, seconds.
    pub skew_s: u64,
    /// Oldest acceptable `iat`, seconds before now.
    pub max_age_s: u64,
    /// Other spellings of the issuer the provider may put in `iss` (Google also uses
    /// `accounts.google.com` without the scheme).
    pub alt_issuers: Vec<String>,
    /// Google Workspace: the organisation's domain. When set, the token's `hd` claim must equal
    /// it, so a personal account or another organisation's account is refused.
    pub hosted_domain: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    pub email: Option<String>,
    pub nonce: Option<String>,
    /// Google Workspace hosted domain, when the provider sets it.
    pub hd: Option<String>,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidcError {
    Malformed,
    /// `none`, HS*, or an algorithm that does not match the key.
    UnsupportedAlg,
    UnknownKey,
    BadSignature,
    WrongIssuer,
    WrongAudience,
    Expired,
    NotYetValid,
    TooOld,
    NonceMismatch,
    /// `hd` missing or not the configured Workspace domain.
    WrongDomain,
}

/// Verify an ID token. `nonce` is the value this console sent in the authorization request;
/// the token must carry it.
pub fn verify_id_token(
    token: &str,
    jwks: &Jwks,
    cfg: &OidcConfig,
    now_s: u64,
    nonce: &str,
) -> Result<Claims, OidcError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::Malformed);
    };
    let header: Value = b64::decode(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(OidcError::Malformed)?;
    let sig = b64::decode(s).ok_or(OidcError::Malformed)?;
    let signed = &token.as_bytes()[..h.len() + 1 + p.len()];
    let alg = header["alg"].as_str().ok_or(OidcError::Malformed)?;
    if header.get("crit").is_some() {
        return Err(OidcError::Malformed);
    }
    let kid = header["kid"].as_str();
    let candidates: Vec<&Jwk> = jwks
        .0
        .iter()
        .filter(|k| kid.is_none() || k.kid() == kid)
        .collect();
    if candidates.is_empty() || (kid.is_none() && jwks.0.len() > 1) {
        return Err(OidcError::UnknownKey);
    }
    let mut verified = false;
    for k in candidates {
        match (alg, k) {
            ("ES256", Jwk::Es256 { key, .. }) => {
                let Ok(sig) = p256::ecdsa::Signature::from_slice(&sig) else {
                    return Err(OidcError::BadSignature);
                };
                verified |= key.verify(signed, &sig).is_ok();
            }
            ("RS256", Jwk::Rs256 { key, .. }) => {
                use rsa::signature::Verifier as _;
                let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key.clone());
                let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig.as_slice()) else {
                    return Err(OidcError::BadSignature);
                };
                verified |= vk.verify(signed, &sig).is_ok();
            }
            ("ES256" | "RS256", _) => {}
            _ => return Err(OidcError::UnsupportedAlg),
        }
    }
    if !verified {
        return Err(OidcError::BadSignature);
    }
    let c: Value = b64::decode(p)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(OidcError::Malformed)?;
    let iss = c["iss"].as_str();
    if iss != Some(cfg.issuer.as_str()) && !cfg.alt_issuers.iter().any(|a| iss == Some(a.as_str()))
    {
        return Err(OidcError::WrongIssuer);
    }
    let aud_ok = match &c["aud"] {
        Value::String(a) => *a == cfg.audience,
        Value::Array(a) => {
            a.iter().any(|x| x.as_str() == Some(cfg.audience.as_str()))
                && (a.len() == 1 || c["azp"].as_str() == Some(cfg.audience.as_str()))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(OidcError::WrongAudience);
    }
    let exp = c["exp"].as_u64().ok_or(OidcError::Malformed)?;
    let iat = c["iat"].as_u64().ok_or(OidcError::Malformed)?;
    if now_s > exp.saturating_add(cfg.skew_s) {
        return Err(OidcError::Expired);
    }
    if c["nbf"]
        .as_u64()
        .is_some_and(|nbf| nbf > now_s + cfg.skew_s)
        || iat > now_s + cfg.skew_s
    {
        return Err(OidcError::NotYetValid);
    }
    if now_s.saturating_sub(iat) > cfg.max_age_s {
        return Err(OidcError::TooOld);
    }
    if c["nonce"].as_str() != Some(nonce) {
        return Err(OidcError::NonceMismatch);
    }
    let hd = c["hd"].as_str().map(String::from);
    if let Some(want) = &cfg.hosted_domain {
        if hd.as_deref() != Some(want.as_str()) {
            return Err(OidcError::WrongDomain);
        }
    }
    Ok(Claims {
        sub: c["sub"].as_str().ok_or(OidcError::Malformed)?.to_string(),
        email: c["email"].as_str().map(String::from),
        nonce: Some(nonce.to_string()),
        hd,
        iat,
        exp,
    })
}

/// The `kid` in a token's header, if any (to decide whether the cached keys can verify it).
pub fn token_kid(token: &str) -> Option<String> {
    let h = token.split('.').next()?;
    let header: Value = serde_json::from_slice(&b64::decode(h)?).ok()?;
    header["kid"].as_str().map(String::from)
}

// ------------------------------------------------------------------ authorization-code flow

/// PKCE (RFC 7636) S256 challenge for a code verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    use sha2::Digest;
    b64::encode(&sha2::Sha256::digest(verifier.as_bytes()))
}

/// `application/x-www-form-urlencoded` (also used for query strings).
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| {
        let mut o = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    o.push(b as char)
                }
                _ => o.push_str(&format!("%{b:02X}")),
            }
        }
        o
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// What the browser is sent to: the provider's authorization endpoint with a code request.
pub struct AuthorizeRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub code_challenge: &'a str,
    /// Google: preselects the Workspace domain (a hint only; the `hd` claim is what is checked).
    pub hosted_domain: Option<&'a str>,
}

pub fn authorize_url(endpoint: &str, r: &AuthorizeRequest) -> String {
    let mut p = vec![
        ("response_type", "code"),
        ("client_id", r.client_id),
        ("redirect_uri", r.redirect_uri),
        ("scope", "openid email"),
        ("state", r.state),
        ("nonce", r.nonce),
        ("code_challenge", r.code_challenge),
        ("code_challenge_method", "S256"),
    ];
    if let Some(hd) = r.hosted_domain {
        p.push(("hd", hd));
    }
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{sep}{}", form_encode(&p))
}

/// The parts of the provider's discovery document (`/.well-known/openid-configuration`) the
/// console uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    NotJson,
    Missing(&'static str),
    /// The document names another issuer than the one configured.
    IssuerMismatch,
    /// An endpoint is not HTTPS.
    NotHttps(&'static str),
}

/// True for `https://` URLs, and for `http://127.0.0.1` / `http://localhost` when
/// `allow_http_loopback` (tests' local stand-in provider only).
pub fn secure_url(u: &str, allow_http_loopback: bool) -> bool {
    u.starts_with("https://")
        || (allow_http_loopback
            && (u.starts_with("http://127.0.0.1:") || u.starts_with("http://localhost:")))
}

impl Discovery {
    pub fn parse(
        json: &str,
        issuer: &str,
        allow_http_loopback: bool,
    ) -> Result<Discovery, DiscoveryError> {
        let v: Value = serde_json::from_str(json).map_err(|_| DiscoveryError::NotJson)?;
        if v["issuer"].as_str() != Some(issuer) {
            return Err(DiscoveryError::IssuerMismatch);
        }
        let get = |k: &'static str| -> Result<String, DiscoveryError> {
            let u = v[k].as_str().ok_or(DiscoveryError::Missing(k))?;
            if !secure_url(u, allow_http_loopback) {
                return Err(DiscoveryError::NotHttps(k));
            }
            Ok(u.to_string())
        };
        Ok(Discovery {
            authorization_endpoint: get("authorization_endpoint")?,
            token_endpoint: get("token_endpoint")?,
            jwks_uri: get("jwks_uri")?,
        })
    }
}

// ------------------------------------------------------------------ signing-key refresh

/// Refresh the provider's keys when they are older than this.
pub const KEY_REFRESH_S: u64 = 3600;
/// At most one out-of-schedule refresh (for a token signed by a key not yet cached) per this.
pub const KEY_FORCE_MIN_S: u64 = 300;

/// The provider's signing keys and when they were fetched. Providers such as Google and
/// Microsoft roll their keys without notice, so the console fetches them from `jwks_uri`:
/// on schedule, and early when a token names a key it does not hold (rate limited). A failed
/// fetch keeps the last good keys.
#[derive(Clone, Debug, Default)]
pub struct KeyCache {
    jwks: Option<Jwks>,
    fetched_s: u64,
    forced_s: Option<u64>,
}

/// What to do before verifying a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAction {
    UseCached,
    /// Fetch on schedule (or nothing cached yet).
    Refresh,
    /// The token's key is not cached and an early fetch is allowed.
    ForceRefresh,
}

impl KeyCache {
    pub fn jwks(&self) -> Option<&Jwks> {
        self.jwks.as_ref()
    }

    fn holds(&self, kid: Option<&str>) -> bool {
        match (&self.jwks, kid) {
            (Some(j), Some(k)) => j.0.iter().any(|x| x.kid() == Some(k)),
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    pub fn action(&self, kid: Option<&str>, now_s: u64) -> KeyAction {
        if self.jwks.is_none() || now_s.saturating_sub(self.fetched_s) >= KEY_REFRESH_S {
            return KeyAction::Refresh;
        }
        if !self.holds(kid)
            && self
                .forced_s
                .map_or(true, |f| now_s.saturating_sub(f) >= KEY_FORCE_MIN_S)
        {
            return KeyAction::ForceRefresh;
        }
        KeyAction::UseCached
    }

    /// Record a fetch attempt. `Ok` replaces the keys; `Err` keeps the last good ones. A forced
    /// attempt counts against the rate limit whether or not it succeeded.
    pub fn record(&mut self, action: KeyAction, fetched: Result<Jwks, ()>, now_s: u64) {
        if action == KeyAction::ForceRefresh {
            self.forced_s = Some(now_s);
        }
        if let Ok(j) = fetched {
            self.jwks = Some(j);
            self.fetched_s = now_s;
        }
    }
}
