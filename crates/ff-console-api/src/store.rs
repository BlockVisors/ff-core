//! Durable auth state (A-3): passkeys (with their signature counters), enrollment codes and
//! complete sessions survive a restart. Codes and session tokens are stored only as SHA-256
//! hashes. The file is written atomically (temporary file, then rename) with owner-only
//! permissions.

use crate::auth::AuthState;
use ff_auth::b64;
use ff_auth::session::StoredSession;
use ff_auth::webauthn::Credential;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

#[derive(Serialize, Deserialize)]
struct CredRecord {
    user: String,
    id: String,
    /// SEC1 uncompressed P-256 public key, base64url.
    key: String,
    sign_count: u32,
}

#[derive(Serialize, Deserialize)]
struct EnrollRecord {
    code_sha256: String,
    user: String,
    expires_s: u64,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    format: u32,
    credentials: Vec<CredRecord>,
    enrollment: Vec<EnrollRecord>,
    sessions: Vec<StoredSession>,
}

pub fn code_hash(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Corrupt(String),
}

pub fn save(path: &Path, a: &AuthState, now_s: u64) -> Result<(), StoreError> {
    let mut credentials: Vec<CredRecord> = a
        .credentials
        .values()
        .flatten()
        .map(|c| CredRecord {
            user: c.user.clone(),
            id: b64::encode(&c.id),
            key: b64::encode(c.key.to_encoded_point(false).as_bytes()),
            sign_count: c.sign_count,
        })
        .collect();
    credentials.sort_by(|x, y| (&x.user, &x.id).cmp(&(&y.user, &y.id)));
    let mut enrollment: Vec<EnrollRecord> = a
        .enrollment
        .iter()
        .filter(|(_, (_, exp))| *exp >= now_s)
        .map(|(h, (u, exp))| EnrollRecord {
            code_sha256: b64::encode(h),
            user: u.clone(),
            expires_s: *exp,
        })
        .collect();
    enrollment.sort_by(|x, y| x.code_sha256.cmp(&y.code_sha256));
    let s = Stored {
        format: 1,
        credentials,
        enrollment,
        sessions: a.sessions.export(now_s),
    };
    let text = serde_json::to_vec_pretty(&s).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let tmp = path.with_extension("tmp");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(StoreError::Io)?;
        f.write_all(&text).map_err(StoreError::Io)?;
        f.sync_all().map_err(StoreError::Io)?;
    }
    std::fs::rename(&tmp, path).map_err(StoreError::Io)
}

/// Load into `a`. A missing file is an empty store; a damaged one is an error (the API refuses
/// to start rather than silently forgetting every passkey).
pub fn load(path: &Path, a: &mut AuthState, now_s: u64) -> Result<(), StoreError> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::Io(e)),
    };
    let s: Stored =
        serde_json::from_slice(&text).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    if s.format != 1 {
        return Err(StoreError::Corrupt(format!("unknown format {}", s.format)));
    }
    for r in s.credentials {
        let bad = || StoreError::Corrupt(format!("credential of {}", r.user));
        let id = b64::decode(&r.id).ok_or_else(bad)?;
        let key = b64::decode(&r.key)
            .and_then(|k| p256::ecdsa::VerifyingKey::from_sec1_bytes(&k).ok())
            .ok_or_else(bad)?;
        a.credentials
            .entry(r.user.clone())
            .or_default()
            .push(Credential {
                id,
                user: r.user,
                key,
                sign_count: r.sign_count,
            });
    }
    for e in s.enrollment.into_iter().filter(|e| e.expires_s >= now_s) {
        let h: [u8; 32] = b64::decode(&e.code_sha256)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| StoreError::Corrupt("enrollment code hash".into()))?;
        a.enrollment.insert(h, (e.user, e.expires_s));
    }
    a.sessions.import(s.sessions, now_s);
    Ok(())
}
