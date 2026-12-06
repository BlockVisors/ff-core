//! Approved book-config records from the control plane to the replicas (Arch §6.12).
//!
//! The control plane serves every record whose proposal reached its approval threshold
//! (`GET /api/v1/replica/book-records?after=<proposal id>`, behind the replica feed token). Each
//! replica runs a [`Fetcher`] that polls it and offers new records to its replica.
//!
//! The feed is trusted for liveness only. Every record must carry the threshold of ops-key
//! signatures the replica itself holds, so a feed (or anyone between it and the replica) that
//! forges, alters or reorders records is refused. The fetcher stops at the first record that does
//! not verify and does not move past it, so a genuine record with that id is never skipped. A
//! feed that withholds records delays them, and the replicas' censorship guard does not help
//! there: only a held record is owed. Several feeds, or operators offering records directly,
//! cover that.

pub mod wire;

use ff_replica::config::{OpsKeys, SignedBookConfig};
#[cfg(feature = "fetch")]
use std::time::Duration;

#[cfg(feature = "fetch")]
/// Largest response the fetcher reads.
pub const MAX_BODY: usize = 1024 * 1024;
#[cfg(feature = "fetch")]
/// Every request times out after this long.
pub const TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(feature = "fetch")]
pub struct FeedConfig {
    /// The control plane's base URL (`https://…`).
    pub base_url: String,
    /// The replica feed token (`FF_REPLICA_FEED_TOKEN` on the control plane).
    pub token: String,
    /// Tests only: allow `http://127.0.0.1:*`.
    pub allow_http_loopback: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FeedError {
    /// The URL is not HTTPS (or loopback HTTP where allowed).
    InsecureUrl,
    /// The request failed, timed out or the body was too large.
    Transport(String),
    /// The control plane answered with this status.
    Status(u16),
    /// The response is not the feed's format.
    Malformed(String),
    /// A record is not signed by the threshold of this replica's ops keys, or the feed's records
    /// are not in strictly increasing proposal order after the cursor. Nothing from that
    /// response is taken and the cursor stays where it was.
    BadRecord(u64),
}

#[cfg(feature = "fetch")]
/// Polls one control plane for new records. Keeps a cursor: the highest proposal id it has
/// returned. A restarted replica starts from 0, and records its book already consumed are
/// ignored when offered.
pub struct Fetcher {
    cfg: FeedConfig,
    ops: OpsKeys,
    http: reqwest::Client,
    cursor: u64,
}

#[cfg(feature = "fetch")]
impl Fetcher {
    pub fn new(cfg: FeedConfig, ops: OpsKeys) -> Result<Self, FeedError> {
        let url = cfg.base_url.as_str();
        let loopback = cfg.allow_http_loopback && url.starts_with("http://127.0.0.1:");
        if !url.starts_with("https://") && !loopback {
            return Err(FeedError::InsecureUrl);
        }
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| FeedError::Transport(e.to_string()))?;
        Ok(Self {
            cfg,
            ops,
            http,
            cursor: 0,
        })
    }

    /// The highest proposal id returned so far.
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Fetches records after the cursor. If every one verifies, returns them in order and moves
    /// the cursor past them. On any error nothing is taken and the cursor stays, so the next
    /// poll asks again; a replica ignores records it already holds or consumed.
    pub async fn poll(&mut self) -> Result<Vec<SignedBookConfig>, FeedError> {
        let url = format!(
            "{}/api/v1/replica/book-records?after={}",
            self.cfg.base_url.trim_end_matches('/'),
            self.cursor
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.cfg.token)
            .send()
            .await
            .map_err(|e| FeedError::Transport(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(FeedError::Status(resp.status().as_u16()));
        }
        if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            return Err(FeedError::Transport("response too large".into()));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| FeedError::Transport(e.to_string()))?;
        if body.len() > MAX_BODY {
            return Err(FeedError::Transport("response too large".into()));
        }
        let records = wire::parse_feed(&body).map_err(FeedError::Malformed)?;
        let accepted = accept(&records, self.cursor, &self.ops)?;
        if let Some(last) = accepted.last() {
            self.cursor = last.proposal_id;
        }
        Ok(accepted)
    }
}

/// The records of a feed response a replica takes: all of them, if every one verifies and they
/// strictly increase after `cursor`; otherwise the error names the first that does not.
pub fn accept(
    records: &[SignedBookConfig],
    cursor: u64,
    ops: &OpsKeys,
) -> Result<Vec<SignedBookConfig>, FeedError> {
    let mut prev = cursor;
    for r in records {
        if r.proposal_id <= prev || !r.verify(ops) {
            return Err(FeedError::BadRecord(r.proposal_id));
        }
        prev = r.proposal_id;
    }
    Ok(records.to_vec())
}

/// Offers fetched records to a replica; returns how many it now holds that it did not before.
pub fn deliver(replica: &mut ff_replica::Replica, records: Vec<SignedBookConfig>) -> usize {
    records
        .into_iter()
        .filter(|r| replica.offer_config(r.clone()))
        .count()
}
