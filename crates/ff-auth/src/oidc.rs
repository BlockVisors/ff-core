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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    pub email: Option<String>,
    pub nonce: Option<String>,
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
    if c["iss"].as_str() != Some(cfg.issuer.as_str()) {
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
    Ok(Claims {
        sub: c["sub"].as_str().ok_or(OidcError::Malformed)?.to_string(),
        email: c["email"].as_str().map(String::from),
        nonce: Some(nonce.to_string()),
        iat,
        exp,
    })
}
