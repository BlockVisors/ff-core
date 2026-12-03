//! Single-use nonces, per-session challenges and bearer sessions.
//!
//! Sessions are stored under the SHA-256 of their token, never the token itself, so a copy of
//! the store (or of its persisted form, see [`Sessions::export`]) cannot be replayed.

use ff_settle::eth::Address;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub type Token = [u8; 32];

/// Lifetimes, seconds.
pub const NONCE_TTL_S: u64 = 300;
/// A session with only the OIDC factor lives just long enough to finish the passkey step.
pub const PENDING_TTL_S: u64 = 300;
pub const CONSOLE_TTL_S: u64 = 8 * 3600;
pub const ACCOUNT_TTL_S: u64 = 900;
/// Unauthenticated callers can create nonces; cap them so they cannot exhaust memory.
pub const MAX_OPEN_NONCES: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Subject {
    /// A console user (control-plane id), after OIDC; usable once `passkey` is also true.
    Console(String),
    /// An account's settlement key holder (exit paths only).
    Account(Address),
}

#[derive(Clone, Debug)]
pub struct Session {
    pub subject: Subject,
    pub oidc: bool,
    pub passkey: bool,
    pub expires_s: u64,
    challenge: Option<([u8; 32], u64)>,
}

impl Session {
    /// Both factors done (console) or the wallet signature checked (account).
    pub fn complete(&self) -> bool {
        match self.subject {
            Subject::Console(_) => self.oidc && self.passkey,
            Subject::Account(_) => true,
        }
    }
}

pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

fn key(t: &Token) -> [u8; 32] {
    Sha256::digest(t).into()
}

/// A complete session as persisted: token hash, subject, expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSession {
    pub token_sha256: [u8; 32],
    pub subject: Subject,
    pub expires_s: u64,
}

#[derive(Default)]
pub struct Sessions {
    /// Keyed by SHA-256(token).
    sessions: HashMap<[u8; 32], Session>,
    /// nonce -> (expiry, bound value: the OIDC flow binds none, an account challenge binds the
    /// account).
    nonces: HashMap<[u8; 32], (u64, Option<Address>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    TooManyPending,
}

impl Sessions {
    pub fn prune(&mut self, now_s: u64) {
        self.nonces.retain(|_, (e, _)| *e >= now_s);
        self.sessions.retain(|_, s| s.expires_s >= now_s);
    }

    pub fn new_nonce(
        &mut self,
        now_s: u64,
        bound: Option<Address>,
    ) -> Result<([u8; 32], u64), SessionError> {
        if self.nonces.len() >= MAX_OPEN_NONCES {
            self.prune(now_s);
            if self.nonces.len() >= MAX_OPEN_NONCES {
                return Err(SessionError::TooManyPending);
            }
        }
        let n = random32();
        let exp = now_s + NONCE_TTL_S;
        self.nonces.insert(n, (exp, bound));
        Ok((n, exp))
    }

    /// Consume a nonce: true once, if it exists, has not expired and was bound to `bound`.
    pub fn take_nonce(&mut self, n: &[u8; 32], now_s: u64, bound: Option<Address>) -> bool {
        match self.nonces.get(n) {
            Some(&(exp, b)) if exp >= now_s && b == bound => {
                self.nonces.remove(n);
                true
            }
            _ => false,
        }
    }

    pub fn open(&mut self, subject: Subject, now_s: u64, oidc: bool, passkey: bool) -> Token {
        let ttl = match (&subject, oidc && passkey) {
            (Subject::Account(_), _) => ACCOUNT_TTL_S,
            (Subject::Console(_), true) => CONSOLE_TTL_S,
            (Subject::Console(_), false) => PENDING_TTL_S,
        };
        let t = random32();
        self.sessions.insert(
            key(&t),
            Session {
                subject,
                oidc,
                passkey,
                expires_s: now_s + ttl,
                challenge: None,
            },
        );
        t
    }

    pub fn get(&self, t: &Token, now_s: u64) -> Option<&Session> {
        self.sessions.get(&key(t)).filter(|s| s.expires_s >= now_s)
    }

    /// Mark the passkey factor done; a console session then gets its full lifetime.
    pub fn passkey_done(&mut self, t: &Token, now_s: u64) -> Option<&Session> {
        let s = self
            .sessions
            .get_mut(&key(t))
            .filter(|s| s.expires_s >= now_s)?;
        s.passkey = true;
        s.expires_s = now_s + CONSOLE_TTL_S;
        Some(s)
    }

    /// A fresh WebAuthn challenge for this session (replaces any earlier one).
    pub fn issue_challenge(&mut self, t: &Token, now_s: u64) -> Option<[u8; 32]> {
        let s = self
            .sessions
            .get_mut(&key(t))
            .filter(|s| s.expires_s >= now_s)?;
        let c = random32();
        s.challenge = Some((c, now_s + NONCE_TTL_S));
        Some(c)
    }

    /// Single use: the challenge is gone after this call whatever the outcome.
    pub fn take_challenge(&mut self, t: &Token, now_s: u64) -> Option<[u8; 32]> {
        let s = self.sessions.get_mut(&key(t))?;
        match s.challenge.take() {
            Some((c, exp)) if exp >= now_s => Some(c),
            _ => None,
        }
    }

    pub fn close(&mut self, t: &Token) {
        self.sessions.remove(&key(t));
    }

    /// Complete, unexpired sessions for persistence (pending ones are not worth keeping).
    pub fn export(&self, now_s: u64) -> Vec<StoredSession> {
        let mut v: Vec<StoredSession> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.complete() && s.expires_s >= now_s)
            .map(|(k, s)| StoredSession {
                token_sha256: *k,
                subject: s.subject.clone(),
                expires_s: s.expires_s,
            })
            .collect();
        v.sort_by_key(|x| x.token_sha256);
        v
    }

    /// Restore persisted sessions (expired ones are dropped).
    pub fn import(&mut self, v: Vec<StoredSession>, now_s: u64) {
        for x in v.into_iter().filter(|x| x.expires_s >= now_s) {
            let console = matches!(x.subject, Subject::Console(_));
            self.sessions.insert(
                x.token_sha256,
                Session {
                    subject: x.subject,
                    oidc: console,
                    passkey: console,
                    expires_s: x.expires_s,
                    challenge: None,
                },
            );
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

pub fn token_hex(t: &Token) -> String {
    ff_settle::eth::hex(t)[2..].to_string()
}

pub fn parse_token(s: &str) -> Option<Token> {
    if s.len() != 64 {
        return None;
    }
    let mut t = [0u8; 32];
    for (i, b) in t.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(t)
}
