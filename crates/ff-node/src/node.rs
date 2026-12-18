//! One replica as a process: peer links, the record feed, a loopback API, and the event loop
//! that owns the [`Replica`].

use crate::net;
use ff_book::{Engine, MarketCfg};
use ff_config_feed::{FeedConfig, Fetcher};
use ff_replica::config::{OpsKeys, SignedBookConfig};
use ff_replica::replica::{Admission, Config, To};
use ff_replica::{Msg, Replica};
use ff_wire::{Request, SignedRequest, ENCODED_LEN};
use k256::ecdsa::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// The node's configuration file (JSON). Secrets are never in it: the vote key and the feed
/// token are read from the files it names.
#[derive(Clone, Debug, Deserialize)]
pub struct NodeConfig {
    /// This replica's index in `peers`.
    pub id: u32,
    /// Where this node accepts peer links.
    pub peer_listen: String,
    /// Where the node API listens. Loopback only; a gateway in front of it serves clients.
    pub api_listen: String,
    /// Every replica of the neighborhood, this one included, in replica-id order.
    pub peers: Vec<PeerConfig>,
    /// File holding this replica's secp256k1 vote key as 64 hex characters.
    pub key_file: String,
    pub genesis: GenesisConfig,
    #[serde(default)]
    pub replica: ReplicaParams,
    pub ops: OpsConfig,
    /// The control plane's record feed. Without it the node takes no governed records.
    #[serde(default)]
    pub feed: Option<FeedSettings>,
    /// Where the node keeps its committed batches and checkpoint certificates. Without it the
    /// node keeps nothing on disk and its whole log in memory.
    #[serde(default)]
    pub data_dir: Option<String>,
    #[serde(default)]
    pub storage: StorageParams,
    /// This node's own L1 node. Without it the node proposes no deposits and refuses batches
    /// that carry deposits or forced entries.
    #[serde(default)]
    pub l1: Option<L1Settings>,
    /// Proof-window signing. Without it the node neither proposes nor signs windows.
    #[serde(default)]
    pub settlement: Option<SettlementSettings>,
}

/// What a replica signs proof windows for: its settlement key, the L1 verifier, and the
/// accounts and assets of the exit tree. Local Hardhat only until the filing gate lifts.
#[derive(Clone, Debug, Deserialize)]
pub struct SettlementSettings {
    /// File holding this replica's secp256k1 settlement key as 64 hex characters. It is the
    /// key the `NeighborhoodRegistry` lists, not the vote key.
    pub key_file: String,
    pub chain_id: u64,
    /// `SettlementVerifier` address, hex.
    pub verifier: String,
    /// Accounts with an exit leaf from genesis. Accounts bound by an L1 registration join
    /// on their own.
    #[serde(default)]
    pub accounts: Vec<SettlementAccount>,
    /// Bridged assets in the verifier's domain order.
    #[serde(default)]
    pub assets: Vec<SettlementAsset>,
    /// Committed batches whose settlement state stays on record for window checks.
    #[serde(default = "default_keep_batches")]
    pub keep_batches: usize,
    /// Set on the one node that closes windows and submits them to L1.
    #[serde(default)]
    pub submit: Option<crate::driver::SubmitSettings>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SettlementAccount {
    pub handle: u32,
    /// L1 address, hex.
    pub address: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SettlementAsset {
    pub asset: u8,
    /// L1 token address, hex.
    pub token: String,
    pub domain: u32,
}

fn default_keep_batches() -> usize {
    4_096
}

impl crate::driver::SubmitSettings {
    fn submitter(&self, verifier: &str) -> Result<ff_l1_watch::Submitter, ConfigError> {
        let addr = |h: &str, what: &str| -> Result<[u8; 20], ConfigError> {
            hex_bytes(h, what)?
                .try_into()
                .map_err(|_| ConfigError(format!("settlement.{what}: 20 bytes")))
        };
        ff_l1_watch::Submitter::new(
            &self.rpc_url,
            self.allow_http_loopback,
            addr(verifier, "verifier")?,
            addr(&self.from, "submit.from")?,
        )
        .map_err(|_| {
            ConfigError("settlement.submit.rpc_url: https, or loopback http when allowed".into())
        })
    }
}

impl SettlementSettings {
    fn attestor(&self, key: SigningKey) -> Result<ff_replica::attest::Attestor, ConfigError> {
        let addr = |h: &str, what: &str| -> Result<[u8; 20], ConfigError> {
            hex_bytes(h, what)?
                .try_into()
                .map_err(|_| ConfigError(format!("settlement.{what}: 20 bytes")))
        };
        let accounts = self
            .accounts
            .iter()
            .map(|a| Ok((a.handle, addr(&a.address, "accounts.address")?)))
            .collect::<Result<Vec<_>, ConfigError>>()?;
        let assets = self
            .assets
            .iter()
            .map(|a| Ok((a.asset, addr(&a.token, "assets.token")?, a.domain)))
            .collect::<Result<Vec<_>, ConfigError>>()?;
        Ok(ff_replica::attest::Attestor::new(
            key,
            self.chain_id,
            addr(&self.verifier, "verifier")?,
            Box::new(ff_replica::attest::ExitTreeTracker::new(accounts, assets)),
            self.keep_batches,
        ))
    }
}

/// Where the node reads the L1 bridge. Local Hardhat only until the filing gate lifts.
#[derive(Clone, Debug, Deserialize)]
pub struct L1Settings {
    pub rpc_url: String,
    /// `Bridge` contract address, hex.
    pub bridge: String,
    /// `SettlementVerifier` address, hex; it holds the forced-inclusion queue.
    #[serde(default)]
    pub settlement: Option<String>,
    /// Blocks an event must be under before the node takes it.
    #[serde(default = "default_confirmations")]
    pub confirmations: u64,
    /// An entry counts for batches timed at least this long after its block.
    #[serde(default)]
    pub confirm_delay_ms: u64,
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    /// The bridge's deployment block; scanning starts there.
    #[serde(default)]
    pub from_block: u64,
    #[serde(default)]
    pub allow_http_loopback: bool,
}

fn default_confirmations() -> u64 {
    12
}

/// Fewest batches a node with a data directory keeps in memory. More than one sync frame
/// (64 batches) commits in one step, so nothing leaves memory before it is written.
pub const MIN_RETAIN: u64 = 128;

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct StorageParams {
    /// Batches kept in memory behind the stable checkpoint (with a data directory; at least
    /// [`MIN_RETAIN`]). Older ones are served to peers from disk.
    pub retain_batches: u64,
    /// fsync after each write. Off only for tests.
    pub fsync: bool,
    /// Write a snapshot when the stable checkpoint is this many batches past the last one
    /// (and start the log after it).
    pub snapshot_every: u64,
}

impl Default for StorageParams {
    fn default() -> Self {
        Self {
            retain_batches: 1_000,
            fsync: true,
            snapshot_every: 1_000,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct PeerConfig {
    pub addr: String,
    /// SEC1 public vote key, hex (compressed or not).
    pub vote_key: String,
}

/// The genesis book. Every replica must use the same one: its state root is the network id the
/// peer handshake checks. Accounts are not listed here; they come from governed records.
#[derive(Clone, Debug, Deserialize)]
pub struct GenesisConfig {
    pub max_accounts: u32,
    pub max_orders: u32,
    pub journal_cap: usize,
    pub fee_account: u32,
    #[serde(default)]
    pub markets: Vec<MarketSpec>,
    #[serde(default)]
    pub bridged_assets: Vec<BridgedAssetSpec>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MarketSpec {
    pub base: u8,
    pub quote: u8,
    pub window_lo: u64,
    pub window: u32,
    pub band_ticks: u64,
    pub maker_bps: u32,
    pub taker_bps: u32,
    pub open: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BridgedAssetSpec {
    pub asset: u8,
    /// L1 token address, hex.
    pub token: String,
    pub domain: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ReplicaParams {
    pub batch_max: usize,
    pub t_vc_ms: u64,
    pub max_skew_ms: u64,
    pub checkpoint_every: u64,
}

impl Default for ReplicaParams {
    fn default() -> Self {
        Self {
            batch_max: 64,
            t_vc_ms: 1_000,
            max_skew_ms: 500,
            checkpoint_every: 100,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct OpsConfig {
    /// ed25519 ops public keys, hex, in key-index order.
    pub keys: Vec<String>,
    pub threshold: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FeedSettings {
    pub base_url: String,
    /// File holding the feed bearer token.
    pub token_file: String,
    #[serde(default)]
    pub allow_http_loopback: bool,
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
}

fn default_poll_ms() -> u64 {
    2_000
}

#[derive(Debug)]
pub struct ConfigError(pub String);

fn err<T>(m: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(m.into()))
}

pub fn hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, ConfigError> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return err(format!("{what}: not hex"));
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex checked"))
        .collect())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl GenesisConfig {
    pub fn engine(&self) -> Result<Engine, ConfigError> {
        let mut e = Engine::new(
            self.max_accounts,
            self.max_orders,
            self.journal_cap,
            self.fee_account,
        );
        for m in &self.markets {
            if !(64..=1024).contains(&m.window) || !m.window.is_power_of_two() {
                return err("genesis market window: power of two, 64..=1024");
            }
            e.config_add_market(MarketCfg {
                base: m.base,
                quote: m.quote,
                window_lo: m.window_lo,
                window: m.window,
                band_ticks: m.band_ticks,
                maker_bps: m.maker_bps,
                taker_bps: m.taker_bps,
                open: m.open,
            });
        }
        for a in &self.bridged_assets {
            let token: [u8; 20] = hex_bytes(&a.token, "bridged asset token")?
                .try_into()
                .map_err(|_| ConfigError("bridged asset token: 20 bytes".into()))?;
            e.config_bridged_asset(a.asset, token, a.domain);
        }
        Ok(e)
    }
}

/// Everything a node needs, loaded and checked.
pub struct Loaded {
    pub cfg: NodeConfig,
    pub key: SigningKey,
    pub peers: Vec<VerifyingKey>,
    pub ops: OpsKeys,
    pub feed_token: Option<String>,
    /// Built from `settlement`, when the node signs windows.
    pub attestor: Option<ff_replica::attest::Attestor>,
}

impl NodeConfig {
    /// Reads the key and token files and checks the configuration. Error messages name the
    /// field or file, never its contents.
    pub fn load(self) -> Result<Loaded, ConfigError> {
        let api: SocketAddr = self
            .api_listen
            .parse()
            .map_err(|_| ConfigError("api_listen: not an address".into()))?;
        if !api.ip().is_loopback() {
            return err("api_listen must be a loopback address");
        }
        let n = self.peers.len();
        if n < 4 || (n - 1) % 3 != 0 {
            return err("peers: n = 3f + 1 replicas, at least 4");
        }
        if self.id as usize >= n {
            return err("id: not an index into peers");
        }
        let peers = self
            .peers
            .iter()
            .enumerate()
            .map(|(i, p)| {
                VerifyingKey::from_sec1_bytes(&hex_bytes(&p.vote_key, "peer vote key")?)
                    .map_err(|_| ConfigError(format!("peers[{i}].vote_key: not a secp256k1 key")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let secret = std::fs::read_to_string(&self.key_file)
            .map_err(|_| ConfigError(format!("key_file {} unreadable", self.key_file)))?;
        let key = SigningKey::from_slice(&hex_bytes(&secret, "key_file")?)
            .map_err(|_| ConfigError("key_file: not a secp256k1 secret key".into()))?;
        if *key.verifying_key() != peers[self.id as usize] {
            return err("key_file does not match peers[id].vote_key");
        }
        let keys = self
            .ops
            .keys
            .iter()
            .map(|k| {
                let b: [u8; 32] = hex_bytes(k, "ops key")?
                    .try_into()
                    .map_err(|_| ConfigError("ops key: 32 bytes".into()))?;
                ed25519_dalek::VerifyingKey::from_bytes(&b)
                    .map_err(|_| ConfigError("ops key: not an ed25519 key".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if self.ops.threshold == 0 || self.ops.threshold > keys.len() {
            return err("ops.threshold: 1..=number of ops keys");
        }
        let ops = OpsKeys {
            keys,
            threshold: self.ops.threshold,
        };
        let feed_token = match &self.feed {
            None => None,
            Some(f) => Some(
                std::fs::read_to_string(&f.token_file)
                    .map_err(|_| {
                        ConfigError(format!("feed token_file {} unreadable", f.token_file))
                    })?
                    .trim()
                    .to_string(),
            ),
        };
        if let Some(l) = &self.l1 {
            l.watch_config()?;
        }
        self.genesis.engine()?;
        let attestor = match &self.settlement {
            None => None,
            Some(st) => {
                let secret = std::fs::read_to_string(&st.key_file).map_err(|_| {
                    ConfigError(format!("settlement.key_file {} unreadable", st.key_file))
                })?;
                let k = SigningKey::from_slice(&hex_bytes(&secret, "settlement.key_file")?)
                    .map_err(|_| {
                        ConfigError("settlement.key_file: not a secp256k1 secret key".into())
                    })?;
                if let Some(sub) = &st.submit {
                    sub.params()
                        .validate()
                        .map_err(|e| ConfigError(format!("settlement.submit window: {e:?}")))?;
                    sub.submitter(&st.verifier)?;
                }
                Some(st.attestor(k)?)
            }
        };
        Ok(Loaded {
            cfg: self,
            key,
            peers,
            ops,
            feed_token,
            attestor,
        })
    }
}

impl L1Settings {
    pub fn watch_config(&self) -> Result<ff_l1_watch::L1Config, ConfigError> {
        let addr = |h: &str, what: &str| -> Result<[u8; 20], ConfigError> {
            hex_bytes(h, what)?
                .try_into()
                .map_err(|_| ConfigError(format!("l1.{what}: 20 bytes")))
        };
        let c = ff_l1_watch::L1Config {
            rpc_url: self.rpc_url.clone(),
            bridge: addr(&self.bridge, "bridge")?,
            settlement: self
                .settlement
                .as_deref()
                .map(|h| addr(h, "settlement"))
                .transpose()?,
            confirmations: self.confirmations,
            confirm_delay_ns: self.confirm_delay_ms.saturating_mul(1_000_000),
            from_block: self.from_block,
            allow_http_loopback: self.allow_http_loopback,
        };
        // Checks the URL without keeping the client.
        ff_l1_watch::Poller::new(c.clone())
            .map_err(|_| ConfigError("l1.rpc_url: https, or loopback http when allowed".into()))?;
        Ok(c)
    }
}

/// View changes and recoveries, counted since the node started.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusStatus {
    /// Faults this replica noted in proposals or commits (a refused proposal, say).
    pub faults: u64,
    /// The latest of them, if any.
    pub last_fault: Option<String>,
    /// Views joined because f+1 peers had moved on.
    pub views_joined: u64,
    /// Views led and handed on because a proposal went stale before the view formed.
    pub views_handed_on: u64,
    /// Proposals sent again when their view formed after them.
    pub proposals_resent: u64,
    /// Batches applied from peers' logs rather than through a round.
    pub batches_synced: u64,
    /// Times the last committed header was swapped for a peer's certified header of the same
    /// batch (certified in one view, proposed again in the next).
    #[serde(default)]
    pub headers_adopted: u64,
    /// First bytes of the last committed batch's header hash, in hex.
    #[serde(default)]
    pub last_header: String,
}

/// What `GET /v1/status` returns. No secrets.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub id: u32,
    pub epoch: u64,
    pub committed_seq: u64,
    /// State root after the last committed batch, hex.
    pub committed_root: String,
    pub genesis_root: String,
    pub mempool: usize,
    /// Requests dropped from the mempool because they expired before any batch took them.
    pub mempool_expired: u64,
    /// Entry counts of the replica's in-memory tables (see `Replica::table_sizes`).
    #[serde(default)]
    pub tables: std::collections::BTreeMap<String, usize>,
    /// Requests this node sent on to the leader after holding them a second with no batch taking
    /// them, and forwarded requests it took in as leader.
    pub forwarded: u64,
    pub forwards_taken: u64,
    pub config_held: usize,
    /// Governed records this node's book has consumed, by proposal id (applied or refused),
    /// including in a batch it has executed and not yet committed.
    pub records_consumed: Vec<u64>,
    pub feed: FeedStatus,
    pub storage: StorageStatus,
    /// Peer messages dropped because the sender they name is not the peer that sent them.
    pub peer_msgs_refused: u64,
    /// How this replica's view changes and recoveries went since it started.
    #[serde(default)]
    pub consensus: ConsensusStatus,
    /// Client requests in batches this node has committed since it started.
    pub committed_requests: u64,
    /// The L1 watcher, when the node has one.
    pub l1: Option<L1Status>,
    /// Window signing, when the node has a settlement key.
    pub settlement: Option<SettlementStatus>,
    /// The window driver, on the node that submits windows.
    pub windows: Option<crate::driver::WindowsStatus>,
    /// Commit latency by stage, since the node started.
    pub timing: crate::timing::TimingStatus,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettlementStatus {
    /// Windows signed and refused (a refusal to sign a window not yet committed is not counted).
    pub signatures: u64,
    pub refusals: u64,
    /// Committed batches whose settlement state is on record.
    pub records: u64,
}

/// A proof window as the node API carries it: every public input, hex or decimal, the forced
/// verdicts behind `forced_covered`, and the payouts behind `withdrawal_chain_head`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowJson {
    pub chain_id: u64,
    pub verifier: String,
    pub window_id: u64,
    pub first_batch_seq: u64,
    pub last_batch_seq: u64,
    pub sigma_prev: String,
    pub sigma_next: String,
    pub batch_chain_commitment: String,
    pub deposit_chain_head: String,
    pub withdrawal_chain_head: String,
    pub exit_root: String,
    /// Per-domain totals after the window, decimal.
    pub domain_totals: Vec<String>,
    pub forced_covered: String,
    pub forced_processed: u64,
    /// One byte per forced entry covered: 0 applied, 1 invalid. Hex.
    #[serde(default)]
    pub forced_verdicts: String,
    /// The public-input hash replicas sign (EIP-191). Informational; recomputed on input.
    #[serde(default)]
    pub pi_hash: String,
    /// The withdrawals the window pays, in chain order, as `submitProof` takes them. Not
    /// signed: the verifier folds them and compares the result with `withdrawal_chain_head`.
    #[serde(default)]
    pub withdrawals: Vec<WithdrawalJson>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WithdrawalJson {
    /// L1 address paid, hex.
    pub account: String,
    /// Token address, hex.
    pub asset: String,
    pub domain: u32,
    /// Decimal.
    pub amount: String,
}

impl WindowJson {
    pub fn from_proposal(w: &ff_replica::attest::WindowProposal) -> Self {
        let p = &w.pi;
        Self {
            chain_id: p.chain_id,
            verifier: hex(&p.verifier),
            window_id: p.window_id,
            first_batch_seq: p.first_batch_seq,
            last_batch_seq: p.last_batch_seq,
            sigma_prev: hex(&p.sigma_prev),
            sigma_next: hex(&p.sigma_next),
            batch_chain_commitment: hex(&p.batch_chain_commitment),
            deposit_chain_head: hex(&p.deposit_chain_head),
            withdrawal_chain_head: hex(&p.withdrawal_chain_head),
            exit_root: hex(&p.exit_root),
            domain_totals: p.domain_totals.iter().map(|t| t.to_string()).collect(),
            forced_covered: hex(&p.forced_covered),
            forced_processed: p.forced_processed,
            forced_verdicts: hex(&w.forced_verdicts),
            pi_hash: hex(&p.hash()),
            withdrawals: w
                .withdrawals
                .iter()
                .map(|x| WithdrawalJson {
                    account: hex(&x.account),
                    asset: hex(&x.token),
                    domain: x.domain,
                    amount: x.amount.to_string(),
                })
                .collect(),
        }
    }

    pub fn public_inputs(&self) -> Result<ff_settle::pi::PublicInputs, ConfigError> {
        fn fixed<const N: usize>(s: &str, what: &str) -> Result<[u8; N], ConfigError> {
            hex_bytes(s, what)?
                .try_into()
                .map_err(|_| ConfigError(format!("{what}: {N} bytes")))
        }
        Ok(ff_settle::pi::PublicInputs {
            chain_id: self.chain_id,
            verifier: fixed(&self.verifier, "verifier")?,
            window_id: self.window_id,
            first_batch_seq: self.first_batch_seq,
            last_batch_seq: self.last_batch_seq,
            sigma_prev: fixed(&self.sigma_prev, "sigma_prev")?,
            sigma_next: fixed(&self.sigma_next, "sigma_next")?,
            batch_chain_commitment: fixed(&self.batch_chain_commitment, "batch_chain_commitment")?,
            deposit_chain_head: fixed(&self.deposit_chain_head, "deposit_chain_head")?,
            withdrawal_chain_head: fixed(&self.withdrawal_chain_head, "withdrawal_chain_head")?,
            exit_root: fixed(&self.exit_root, "exit_root")?,
            domain_totals: self
                .domain_totals
                .iter()
                .map(|t| {
                    t.parse()
                        .map_err(|_| ConfigError("domain_totals: decimal".into()))
                })
                .collect::<Result<_, _>>()?,
            forced_covered: fixed(&self.forced_covered, "forced_covered")?,
            forced_processed: self.forced_processed,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct L1Status {
    /// Latest L1 block seen, and blocks read up to (at the configured depth).
    pub head: u64,
    pub scanned_to: u64,
    /// Deposit-chain entries (deposits and registrations) and forced entries taken.
    pub deposits: u64,
    pub forced: u64,
    /// Deposit-chain entries this node's book has consumed.
    pub deposits_consumed: u64,
    /// Forced-queue entries this node's book has covered (applied or invalid).
    pub forced_consumed: u64,
    pub polls_ok: u64,
    pub poll_errors: u64,
    /// Why the watcher stopped taking events, if it did.
    pub refused: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageStatus {
    /// Whether the node keeps state on disk.
    pub on_disk: bool,
    /// Batches replayed from disk at start.
    pub replayed: u64,
    /// Batches on disk.
    pub stored_seq: u64,
    /// Highest checkpoint whose certificate is on disk.
    pub checkpoint_seq: u64,
    /// Batches held in memory, and the first of them.
    pub retained_batches: u64,
    pub log_base: u64,
    /// Batches served to peers from disk.
    pub served_from_disk: u64,
    /// A torn record was dropped from the end of the file at start.
    pub truncated_tail: bool,
    /// Batch the newest snapshot on disk is at, and the batch the log on disk follows.
    pub snapshot_seq: u64,
    pub disk_log_base: u64,
    /// Whether start installed a snapshot (and from which batch it replayed the log).
    pub started_from_snapshot: u64,
    /// Checkpoints shipped to peers too far behind for the log, and installed from peers.
    pub checkpoints_sent: u64,
    pub checkpoints_installed: u64,
    /// The view, and the votes on uncommitted batches, restored from `safety.log` at start.
    pub restored_epoch: u64,
    pub restored_votes: u64,
    /// Times the safety state was written (before the votes it records left).
    pub safety_writes: u64,
    /// Of those, writes that rewrote the safety log whole (the rest appended one record).
    pub safety_rewrites: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedStatus {
    pub cursor: u64,
    pub polls_ok: u64,
    /// Responses refused (a record that does not verify, out of order, malformed).
    pub refused: u64,
    /// Polls that failed to reach the feed.
    pub unreachable: u64,
    pub records_held: u64,
}

enum Cmd {
    Submit(SignedRequest, oneshot::Sender<Admission>),
    /// A signed request a client queued (or will queue) on L1 for forced inclusion.
    Forced(SignedRequest),
    Status(oneshot::Sender<Status>),
    /// (window id, first batch, last batch): the window from this node's own records.
    ProposeWindow(
        u64,
        u64,
        u64,
        oneshot::Sender<Result<ff_replica::attest::WindowProposal, ff_replica::attest::Refusal>>,
    ),
    AttestWindow(
        ff_settle::pi::PublicInputs,
        oneshot::Sender<Result<[u8; 65], ff_replica::attest::Refusal>>,
    ),
    ExitTree(
        u64,
        oneshot::Sender<Result<ff_settle::exit_tree::ExitTree, ff_replica::attest::Refusal>>,
    ),
}

/// Every exit leaf as of one committed batch, with its membership proof: what an account
/// needs to claim in Exit Mode when that batch ends the verifier's last window.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitTreeJson {
    pub batch_seq: u64,
    pub exit_root: String,
    pub entries: Vec<ExitLeafJson>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitLeafJson {
    pub account: String,
    pub token: String,
    pub domain: u32,
    /// Decimal.
    pub available: String,
    pub locked: String,
    /// Sibling hashes from the leaf up, hex.
    pub proof: Vec<String>,
}

enum FeedEvent {
    Records(Vec<SignedBookConfig>, u64),
    Refused,
    Unreachable,
}

/// A running node. Dropping it does not stop it; call [`NodeHandle::stop`].
pub struct NodeHandle {
    pub peer_addr: SocketAddr,
    pub api_addr: SocketAddr,
    pub genesis_root: [u8; 32],
    tasks: Vec<JoinHandle<()>>,
}

impl NodeHandle {
    /// Stops every task of the node and waits until they have ended, so nothing it does
    /// (a write to its data directory included) happens after this returns.
    pub async fn stop(self) {
        for t in &self.tasks {
            t.abort();
        }
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[derive(Debug)]
pub enum StartError {
    Bind(std::io::Error),
    Store(crate::store::StoreError),
}

/// Starts a node, binding its listeners from the configuration.
pub async fn start(l: Loaded) -> Result<NodeHandle, StartError> {
    let peer = TcpListener::bind(&l.cfg.peer_listen)
        .await
        .map_err(StartError::Bind)?;
    let api = TcpListener::bind(&l.cfg.api_listen)
        .await
        .map_err(StartError::Bind)?;
    start_with(l, peer, api)
}

/// Starts a node on listeners the caller bound (tests bind port 0 first). With a data
/// directory, the node first replays what it stored; it refuses to start if that does not
/// check out.
pub fn start_with(
    l: Loaded,
    peer_listener: TcpListener,
    api_listener: TcpListener,
) -> Result<NodeHandle, StartError> {
    let Loaded {
        cfg,
        key,
        peers,
        ops,
        feed_token,
        attestor,
    } = l;
    let engine = cfg.genesis.engine().expect("checked by load");
    let genesis_root = engine.state_root();
    let n = peers.len() as u32;
    let p = &cfg.replica;
    let mut replica = Replica::new(
        cfg.id,
        Config {
            n,
            batch_max: p.batch_max,
            t_vc_ns: p.t_vc_ms * 1_000_000,
            max_skew_ns: p.max_skew_ms * 1_000_000,
            checkpoint_every: p.checkpoint_every,
            // Without a data directory a node keeps its whole log in memory to serve any peer
            // that restarts. With one, older batches are served from disk.
            retain_batches: if cfg.data_dir.is_some() {
                cfg.storage.retain_batches.max(MIN_RETAIN)
            } else {
                u64::MAX
            },
        },
        key.clone(),
        peers.clone(),
        engine,
    );
    replica.set_ops_keys(ops.clone());
    // Signature checks done off the event loop (links, API) land here for the replica.
    let memo = std::sync::Arc::new(ff_replica::memo::VerifyMemo::default());
    replica.set_verify_memo(memo.clone());
    // Before the replay from disk, so replayed batches are on record too.
    if let Some(a) = attestor {
        replica.set_attestor(a);
    }
    let mut storage = StorageStatus::default();
    let mut store = match &cfg.data_dir {
        None => None,
        Some(dir) => {
            let mut scratch = Vec::new();
            let r = &mut replica;
            let s =
                crate::store::Store::open(std::path::Path::new(dir), genesis_root, cfg.id, |rec| {
                    match rec {
                        crate::store::Record::Snapshot(c) => {
                            if !r.install_checkpoint(&c) {
                                return Err(crate::store::StoreError::Snapshot {
                                    seq: c.batch_seq,
                                });
                            }
                        }
                        crate::store::Record::Batch(b) => {
                            let seq = b.0.batch_seq;
                            r.handle(
                                now_ns(),
                                cfg.id,
                                Msg::SyncResponse { batches: vec![*b] },
                                &mut scratch,
                            );
                            if r.committed_seq() != seq {
                                return Err(crate::store::StoreError::Replay { seq });
                            }
                        }
                        crate::store::Record::Checkpoint(v) => {
                            r.handle(now_ns(), v.voter, Msg::Checkpoint(v), &mut scratch)
                        }
                        crate::store::Record::Adopt(b) => {
                            let seq = b.0.batch_seq;
                            if !r.replay_adopted(*b) {
                                return Err(crate::store::StoreError::Replay { seq });
                            }
                        }
                    }
                    // What the replica would send while replaying (its own checkpoint votes)
                    // goes nowhere: peers have it already, or will ask.
                    scratch.clear();
                    r.pending_ckpt_for.clear();
                    Ok(())
                })
                .map_err(StartError::Store)?;
            let mut s = s;
            s.fsync = cfg.storage.fsync;
            s.snapshot_every = cfg.storage.snapshot_every.max(1);
            // Then what the replica signed before it stopped: it never contradicts it.
            if let Some(b) = s.read_safety().map_err(StartError::Store)? {
                let st = crate::codec::decode_safety(&b).map_err(|_| {
                    StartError::Store(crate::store::StoreError::Corrupt { offset: 0 })
                })?;
                storage.restored_epoch = st.epoch;
                storage.restored_votes = st.signed.len() as u64;
                replica.restore_safety(st);
            }
            storage.on_disk = true;
            storage.started_from_snapshot = s.snapshot_seq;
            storage.replayed = s.stored_seq() - s.snapshot_seq;
            storage.truncated_tail = s.truncated_tail;
            if s.truncated_tail {
                eprintln!(
                    "ff-node {}: dropped a torn record at the end of its log",
                    cfg.id
                );
            }
            Some(s)
        }
    };
    let peer_addr = peer_listener.local_addr().expect("bound");
    let api_addr = api_listener.local_addr().expect("bound");
    let me = cfg.id;
    let mut tasks = Vec::new();

    let (in_tx, mut in_rx) = mpsc::channel::<net::Inbound>(net::SEND_QUEUE);
    let link_times: net::LinkTimes = Default::default();
    tasks.push(tokio::spawn(net::serve(
        peer_listener,
        me,
        genesis_root,
        key.clone(),
        peers.clone(),
        in_tx,
        link_times.clone(),
        memo.clone(),
    )));
    let mut out_tx: Vec<Option<mpsc::Sender<net::Outbound>>> = Vec::new();
    for (i, pc) in cfg.peers.iter().enumerate() {
        if i as u32 == me {
            out_tx.push(None);
            continue;
        }
        let (tx, rx) = mpsc::channel(net::SEND_QUEUE);
        out_tx.push(Some(tx));
        tasks.push(tokio::spawn(net::dial(
            me,
            i as u32,
            pc.addr.clone(),
            genesis_root,
            key.clone(),
            peers[i],
            rx,
            link_times.clone(),
        )));
    }

    let l1 = cfg.l1.as_ref().map(|l| {
        let c = l.watch_config().expect("checked by load");
        let poller = ff_l1_watch::Poller::new(c).expect("checked by load");
        let watch = poller.watch.clone();
        replica.set_l1_view(std::sync::Arc::new(watch.clone()));
        tasks.push(tokio::spawn(l1_loop(poller, l.poll_ms, me)));
        watch
    });

    let (feed_tx, mut feed_rx) = mpsc::channel::<FeedEvent>(16);
    if let (Some(f), Some(token)) = (cfg.feed.clone(), feed_token) {
        tasks.push(tokio::spawn(feed_loop(f, token, ops, feed_tx, me)));
    }

    // The window driver, on the node that submits windows; its L1 work runs on its own task.
    let (job_tx, job_rx) = mpsc::channel::<crate::driver::Job>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<crate::driver::JobResult>(16);
    let mut driver = match cfg
        .settlement
        .as_ref()
        .and_then(|st| st.submit.as_ref().map(|s| (st, s)))
    {
        None => None,
        Some((st, sub)) => {
            let s = sub.submitter(&st.verifier).expect("checked by load");
            tasks.push(tokio::spawn(crate::driver::submit_loop(s, job_rx, res_tx)));
            Some(crate::driver::Driver::new(
                sub.params(),
                n as usize,
                sub.takeover_after_ms.map(|m| m.saturating_mul(1_000_000)),
            ))
        }
    };
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(1024);
    tasks.push(tokio::spawn(api_serve(api_listener, cmd_tx, memo)));

    tasks.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut feed = FeedStatus::default();
        let mut peer_msgs_refused = 0u64;
        // Safety state generation last written, and writes so far.
        let mut safety = (replica.safety_gen(), 0u64);
        // (last batch counted, requests in committed batches since start)
        let mut counted = (replica.committed_seq(), 0u64);
        // When the window driver next asks the verifier for its last window, until it knows.
        let mut next_init_ns = 0u64;
        // Checkpoint last shipped to each peer, so one request does not ship it again.
        let mut shipped: std::collections::BTreeMap<u32, (u64, std::time::Instant)> =
            Default::default();
        let mut out: Vec<(To, Msg)> = Vec::new();
        let mut timing = crate::timing::TimingStatus::default();
        // When this node admitted each request not yet committed, by digest.
        let mut arrived: std::collections::HashMap<[u8; 32], u64> = Default::default();
        loop {
            tokio::select! {
                Some((from, w, decoded)) = in_rx.recv() => {
                    timing.recv_loop_wait.record(elapsed_ns(decoded));
                    let m = match w {
                        crate::codec::Wire::Msg(m) => m,
                        crate::codec::Wire::WindowAsk(pi) => {
                            // Signed only if every public input matches this node's state.
                            if let Ok(sig) = replica.attest_window(&pi) {
                                if let Some(Some(tx)) = out_tx.get(from as usize) {
                                    let _ = tx.try_send((
                                        crate::codec::Wire::WindowSig {
                                            window_id: pi.window_id,
                                            pi_hash: pi.hash(),
                                            sig,
                                        },
                                        std::time::Instant::now(),
                                    ));
                                }
                            }
                            continue;
                        }
                        crate::codec::Wire::WindowSig { window_id, pi_hash, sig } => {
                            if let Some(d) = driver.as_mut() {
                                d.on_sig(window_id, pi_hash, sig);
                            }
                            continue;
                        }
                        crate::codec::Wire::Checkpoint(c) => {
                            // Installed only with 2f+1 valid votes on a root the book matches,
                            // and only ahead of what this replica has committed.
                            if replica.install_checkpoint(&c) {
                                storage.checkpoints_installed += 1;
                            }
                            continue_after_event(&mut replica, &mut store, &mut out, &out_tx, me, &mut safety, &mut timing);
                            continue;
                        }
                    };
                    // The link proved who sent this; a message naming another sender is refused.
                    let named = match &m {
                        Msg::ViewChange { from: f, .. }
                        | Msg::SyncRequest { from: f, .. }
                        | Msg::Forward { from: f, .. }
                        | Msg::Fault { from: f, .. } => Some(*f),
                        _ => None,
                    };
                    if named.is_some_and(|f| f != from) {
                        peer_msgs_refused += 1;
                    } else {
                        if let (Msg::SyncRequest { have_seq, .. }, Some(st)) = (&m, store.as_ref()) {
                            // Batches the replica no longer holds in memory come from disk.
                            if *have_seq < replica.log_base() && *have_seq >= st.log_base() {
                                match st.read_batches(have_seq + 1, replica.log_base(), 64) {
                                    Ok(b) if !b.is_empty() => {
                                        storage.served_from_disk += b.len() as u64;
                                        out.push((To::One(from), Msg::SyncResponse { batches: b }));
                                    }
                                    Ok(_) => {}
                                    Err(e) => eprintln!("ff-node {me}: could not read its log: {e:?}"),
                                }
                            }
                        }
                        let kind = match &m {
                            Msg::Propose { .. } => 0,
                            Msg::Vote(_) => 1,
                            Msg::PrepareQc(_) | Msg::CommitQc(_) => 2,
                            _ => 3,
                        };
                        let t = std::time::Instant::now();
                        replica.handle(now_ns(), from, m, &mut out);
                        let took = elapsed_ns(t);
                        match kind {
                            0 => timing.handle_propose.record(took),
                            1 => timing.handle_vote.record(took),
                            2 => timing.handle_qc.record(took),
                            _ => timing.handle_other.record(took),
                        }
                    }
                }
                Some(ev) = feed_rx.recv() => match ev {
                    FeedEvent::Records(v, cursor) => {
                        feed.polls_ok += 1;
                        feed.cursor = cursor;
                        feed.records_held += ff_config_feed::deliver(&mut replica, v) as u64;
                    }
                    FeedEvent::Refused => feed.refused += 1,
                    FeedEvent::Unreachable => feed.unreachable += 1,
                },
                Some(c) = cmd_rx.recv() => match c {
                    Cmd::Submit(r, reply) => {
                        let d = r.req.digest();
                        let a = replica.submit(r);
                        if a == Admission::Queued {
                            if arrived.len() >= ARRIVALS_MAX {
                                // Requests that never committed (expired or refused) age out.
                                let old = now_ns().saturating_sub(ARRIVAL_KEEP_NS);
                                arrived.retain(|_, t| *t >= old);
                            }
                            if arrived.len() < ARRIVALS_MAX {
                                arrived.insert(d, now_ns());
                            }
                        }
                        let _ = reply.send(a);
                    }
                    Cmd::Forced(r) => replica.offer_forced(r),
                    Cmd::ProposeWindow(id, first, last, reply) => {
                        let _ = reply.send(replica.propose_window(id, first, last));
                    }
                    Cmd::ExitTree(seq, reply) => {
                        let _ = reply.send(replica.exit_tree_at(seq));
                    }
                    Cmd::AttestWindow(pi, reply) => {
                        let _ = reply.send(replica.attest_window(&pi));
                    }
                    Cmd::Status(reply) => {
                        let _ = reply.send(Status {
                            id: me,
                            epoch: replica.epoch,
                            committed_seq: replica.committed_seq(),
                            committed_root: hex(
                                &replica.roots.last().map(|r| r.1).unwrap_or(genesis_root),
                            ),
                            genesis_root: hex(&genesis_root),
                            mempool: replica.mempool_len(),
                            mempool_expired: replica.mempool_expired,
                            tables: replica
                                .table_sizes()
                                .into_iter()
                                .chain([
                                    ("arrivals", arrived.len()),
                                    ("shipped", shipped.len()),
                                    (
                                        "store_index",
                                        store.as_ref().map_or(0, |s| s.index_len()),
                                    ),
                                ])
                                .map(|(k, v)| (k.to_string(), v))
                                .collect(),
                            forwarded: replica.forwarded,
                            forwards_taken: replica.forwards_taken,
                            config_held: replica.config_held(),
                            records_consumed: replica
                                .engine
                                .provisioned()
                                .iter()
                                .map(|p| p.proposal_id)
                                .collect(),
                            feed: feed.clone(),
                            storage: StorageStatus {
                                stored_seq: store.as_ref().map_or(0, |s| s.stored_seq()),
                                checkpoint_seq: store.as_ref().map_or(0, |s| s.checkpoint_seq),
                                retained_batches: replica.retained()[0] as u64,
                                log_base: replica.log_base(),
                                snapshot_seq: store.as_ref().map_or(0, |s| s.snapshot_seq),
                                disk_log_base: store.as_ref().map_or(0, |s| s.log_base()),
                                safety_writes: safety.1,
                                safety_rewrites: store.as_ref().map_or(0, |s| s.safety_rewrites),
                                ..storage.clone()
                            },
                            peer_msgs_refused,
                            consensus: ConsensusStatus {
                                faults: replica.faults_total,
                                last_fault: replica.faults_seen.back().map(|f| format!("{f:?}")),
                                views_joined: replica.views_joined,
                                views_handed_on: replica.views_handed_on,
                                proposals_resent: replica.proposals_resent,
                                batches_synced: replica.state_transfers,
                                headers_adopted: replica.headers_adopted,
                                last_header: replica.last_header_hash()[..4]
                                    .iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect(),
                            },
                            committed_requests: counted.1,
                            l1: l1.as_ref().map(|w| {
                                let s = w.snapshot();
                                L1Status {
                                    head: s.head,
                                    scanned_to: s.scanned_to,
                                    deposits: s.deposits.len() as u64,
                                    forced: s.forced.len() as u64,
                                    deposits_consumed: replica.engine.bridge().deposits_consumed,
                                    forced_consumed: replica.engine.bridge().forced_processed,
                                    polls_ok: s.polls_ok,
                                    poll_errors: s.poll_errors,
                                    refused: s.refused,
                                }
                            }),
                            settlement: replica.attestor().map(|a| SettlementStatus {
                                signatures: a.signatures,
                                refusals: a.refusals,
                                records: a.records() as u64,
                            }),
                            windows: driver.as_ref().map(|d| d.status.clone()),
                            timing: crate::timing::TimingStatus {
                                links: link_times.lock().map(|l| l.clone()).unwrap_or_default(),
                                ..timing.clone()
                            },
                        });
                    }
                },
                Some(r) = res_rx.recv() => {
                    if let Some(d) = driver.as_mut() {
                        d.on_result(r, replica.committed_seq(), now_ns());
                    }
                }
                _ = tick.tick() => replica.tick(now_ns(), &mut out),
            }
            if !continue_after_event(&mut replica, &mut store, &mut out, &out_tx, me, &mut safety, &mut timing) {
                return;
            }
            // Client requests in batches committed since this node started, and how long each
            // batch and request took to get here.
            if counted.0 < replica.committed_seq() {
                let now = now_ns();
                while counted.0 < replica.committed_seq() {
                    counted.0 += 1;
                    let Some((h, b, _)) = replica.batch(counted.0) else {
                        continue;
                    };
                    counted.1 += b.requests.len() as u64;
                    timing
                        .propose_to_commit
                        .record(now.saturating_sub(h.batch_time_ns));
                    for r in &b.requests {
                        if let Some(t) = arrived.remove(&r.req.digest()) {
                            timing.queue_wait.record(h.batch_time_ns.saturating_sub(t));
                        }
                    }
                }
            }
            for (leader, ns) in std::mem::take(&mut replica.exec_times) {
                if leader {
                    timing.execute_leader.record(ns);
                } else {
                    timing.execute_follower.record(ns);
                }
            }
            if let Some(d) = driver.as_mut() {
                let now = now_ns();
                let mut asks = Vec::new();
                let mut jobs = Vec::new();
                if !d.active() {
                    // A standby reads the verifier until it takes over.
                    if now >= next_init_ns {
                        jobs.push(crate::driver::Job::Check);
                        next_init_ns = now + crate::driver::CHECK_EVERY_NS;
                    }
                } else if !d.started() && now >= next_init_ns {
                    jobs.push(crate::driver::Job::Init);
                    next_init_ns = now + 1_000_000_000;
                }
                d.step(&mut replica, now, &mut asks, &mut jobs);
                for w in asks {
                    for tx in out_tx.iter().flatten() {
                        let _ = tx.try_send((w.clone(), std::time::Instant::now()));
                    }
                }
                for j in jobs {
                    let _ = job_tx.try_send(j);
                }
            }
            // Peers too far behind for any log get the stable checkpoint itself, at most once
            // a second per peer and checkpoint.
            for (to, seq) in std::mem::take(&mut replica.pending_ckpt_for) {
                let Some(c) = replica.stable_checkpoint.as_ref().filter(|c| c.batch_seq == seq)
                else {
                    continue;
                };
                let recent = shipped
                    .get(&to)
                    .is_some_and(|(s, t)| *s == seq && t.elapsed() < Duration::from_secs(1));
                if recent {
                    continue;
                }
                if let Some(Some(tx)) = out_tx.get(to as usize) {
                    if tx
                        .try_send((
                            crate::codec::Wire::Checkpoint(Box::new(c.clone())),
                            std::time::Instant::now(),
                        ))
                        .is_ok()
                    {
                        shipped.insert(to, (seq, std::time::Instant::now()));
                        storage.checkpoints_sent += 1;
                    }
                }
            }
        }
    }));

    Ok(NodeHandle {
        peer_addr,
        api_addr,
        genesis_root,
        tasks,
    })
}

/// After each event: committed batches and new stable checkpoints go to disk before anything
/// the replica sent leaves; then its messages go out. `false`: the node cannot write and stops.
fn continue_after_event(
    replica: &mut Replica,
    store: &mut Option<crate::store::Store>,
    out: &mut Vec<(To, Msg)>,
    out_tx: &[Option<mpsc::Sender<net::Outbound>>],
    me: u32,
    safety: &mut ((u64, u64), u64),
    timing: &mut crate::timing::TimingStatus,
) -> bool {
    if let Some(st) = store.as_mut() {
        let t = std::time::Instant::now();
        match persist(st, replica) {
            Ok(true) => timing.disk_write.record(elapsed_ns(t)),
            Ok(false) => {}
            Err(e) => {
                eprintln!("ff-node {me}: cannot write its state, stopping: {e}");
                return false;
            }
        }
        // The view, votes and lock go to disk before any vote they record leaves.
        let g = replica.safety_gen();
        if g != safety.0 {
            let t = std::time::Instant::now();
            let b = crate::codec::encode_safety(&replica.safety_state());
            if let Err(e) = st.write_safety(&b) {
                eprintln!("ff-node {me}: cannot write its safety state, stopping: {e}");
                return false;
            }
            timing.safety_write.record(elapsed_ns(t));
            safety.0 = g;
            safety.1 += 1;
        }
    }
    for (to, m) in out.drain(..) {
        let send = |p: usize, m: Msg| {
            if let Some(Some(tx)) = out_tx.get(p) {
                // A full queue drops the message; the protocol recovers.
                let _ = tx.try_send((crate::codec::Wire::Msg(m), std::time::Instant::now()));
            }
        };
        match to {
            To::All => {
                for p in 0..out_tx.len() {
                    send(p, m.clone());
                }
            }
            To::One(p) => send(p as usize, m),
        }
    }
    true
}

/// Finishes a snapshot written in the background, appends what the replica committed since
/// the last call and the votes of a newer stable checkpoint, syncs once, then starts a snapshot
/// when one is due. A checkpoint installed from a peer (the replica's log now starts past the
/// disk) becomes the snapshot at once, in the foreground.
fn persist(st: &mut crate::store::Store, r: &Replica) -> std::io::Result<bool> {
    st.poll_snapshot(false)?;
    if r.log_base() > st.stored_seq() {
        match &r.stable_checkpoint {
            Some(c) if c.batch_seq == r.log_base() => st.write_snapshot(c)?,
            _ => {
                return Err(std::io::Error::other(
                    "batches left memory before they were stored",
                ))
            }
        }
    }
    let mut wrote = false;
    // A header adopted for the last stored batch (it is always the replica's last batch when
    // adopted, and this runs after every event, so before the batches after it are appended).
    if r.headers_adopted > st.adoptions {
        let seq = r.last_adopted_seq;
        if seq == st.stored_seq() && seq > st.log_base() {
            let b = r.batch(seq).ok_or_else(|| {
                std::io::Error::other(format!(
                    "adopted batch {seq} left memory before it was stored"
                ))
            })?;
            st.append_adopt(b)?;
            wrote = true;
        }
        st.adoptions = r.headers_adopted;
    }
    while st.stored_seq() < r.committed_seq() {
        let seq = st.stored_seq() + 1;
        let b = r.batch(seq).ok_or_else(|| {
            std::io::Error::other(format!("batch {seq} left memory before it was stored"))
        })?;
        st.append_batch(b)?;
        wrote = true;
    }
    if let Some(c) = &r.stable_checkpoint {
        if c.batch_seq > st.checkpoint_seq && c.batch_seq <= st.stored_seq() {
            st.append_checkpoint(&c.votes)?;
            wrote = true;
        }
    }
    if wrote {
        st.sync()?;
    }
    if let Some(c) = &r.stable_checkpoint {
        if c.batch_seq >= st.snapshot_seq + st.snapshot_every
            && c.batch_seq <= st.stored_seq()
            && !st.snapshot_in_flight()
        {
            // Encoding and writing it grow with the book: off the event loop.
            st.start_snapshot(c);
        }
    }
    Ok(wrote)
}

fn elapsed_ns(t: std::time::Instant) -> u64 {
    u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Admission times a node keeps for its queue-wait figures, and how long one is kept once the
/// table is full.
const ARRIVALS_MAX: usize = 200_000;
const ARRIVAL_KEEP_NS: u64 = 60_000_000_000;

async fn l1_loop(mut p: ff_l1_watch::Poller, poll_ms: u64, me: u32) {
    let mut reported = false;
    loop {
        match p.poll().await {
            // A full range came back; read on without waiting.
            Ok(n) if n >= ff_l1_watch::MAX_RANGE => continue,
            Ok(_) => {}
            Err(ff_l1_watch::L1Error::Refused(why)) => {
                if !reported {
                    eprintln!("ff-node {me}: L1 watcher stopped: {why}");
                    reported = true;
                }
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(poll_ms.max(50))).await;
    }
}

async fn feed_loop(
    f: FeedSettings,
    token: String,
    ops: OpsKeys,
    tx: mpsc::Sender<FeedEvent>,
    me: u32,
) {
    let mut fetcher = match Fetcher::new(
        FeedConfig {
            base_url: f.base_url.clone(),
            token,
            allow_http_loopback: f.allow_http_loopback,
        },
        ops,
    ) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("ff-node {me}: record feed not started: {e:?}");
            return;
        }
    };
    let mut every = tokio::time::interval(Duration::from_millis(f.poll_ms.max(50)));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let ev = match fetcher.poll().await {
            Ok(v) => FeedEvent::Records(v, fetcher.cursor()),
            Err(ff_config_feed::FeedError::Transport(_))
            | Err(ff_config_feed::FeedError::Status(_)) => FeedEvent::Unreachable,
            Err(e) => {
                eprintln!("ff-node {me}: refused a record feed response: {e:?}");
                FeedEvent::Refused
            }
        };
        if tx.send(ev).await.is_err() {
            return;
        }
    }
}

#[derive(Clone)]
struct ApiState {
    cmd: mpsc::Sender<Cmd>,
    memo: std::sync::Arc<ff_replica::memo::VerifyMemo>,
}

impl axum::extract::FromRef<ApiState> for mpsc::Sender<Cmd> {
    fn from_ref(s: &ApiState) -> Self {
        s.cmd.clone()
    }
}

impl axum::extract::FromRef<ApiState> for std::sync::Arc<ff_replica::memo::VerifyMemo> {
    fn from_ref(s: &ApiState) -> Self {
        s.memo.clone()
    }
}

async fn api_serve(
    listener: TcpListener,
    cmd: mpsc::Sender<Cmd>,
    memo: std::sync::Arc<ff_replica::memo::VerifyMemo>,
) {
    use axum::{
        body::Bytes, extract::State, http::StatusCode, response::IntoResponse, routing, Json,
        Router,
    };
    async fn status(State(cmd): State<mpsc::Sender<Cmd>>) -> axum::response::Response {
        let (tx, rx) = oneshot::channel();
        if cmd.send(Cmd::Status(tx)).await.is_err() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        match rx.await {
            Ok(s) => Json(s).into_response(),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    async fn submit(
        State(cmd): State<mpsc::Sender<Cmd>>,
        State(memo): State<std::sync::Arc<ff_replica::memo::VerifyMemo>>,
        body: Bytes,
    ) -> axum::response::Response {
        let Some(r) = decode_signed_request(&body) else {
            return (StatusCode::BAD_REQUEST, "malformed request").into_response();
        };
        // Checked here, off the event loop; the replica finds the result when it executes.
        if !memo.request(&r) {
            return (StatusCode::BAD_REQUEST, "bad signature").into_response();
        }
        let (tx, rx) = oneshot::channel();
        if cmd.send(Cmd::Submit(r, tx)).await.is_err() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        match rx.await {
            Ok(a) => Json(serde_json::json!({ "admission": format!("{a:?}") })).into_response(),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    /// The request behind a forced-inclusion entry. Held until a batch covers its digest; the
    /// queue entry on L1, not this call, decides whether and when it is included.
    async fn forced(State(cmd): State<mpsc::Sender<Cmd>>, body: Bytes) -> axum::response::Response {
        let Some(r) = decode_signed_request(&body) else {
            return (StatusCode::BAD_REQUEST, "malformed request").into_response();
        };
        if !r.verify() {
            return (StatusCode::BAD_REQUEST, "bad signature").into_response();
        }
        let digest = r.req.digest();
        if cmd.send(Cmd::Forced(r)).await.is_err() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Json(serde_json::json!({ "held": hex(&digest) })).into_response()
    }
    #[derive(Deserialize)]
    struct ProposeBody {
        window_id: u64,
        first_batch_seq: u64,
        last_batch_seq: u64,
    }
    fn refused(r: ff_replica::attest::Refusal) -> axum::response::Response {
        let code = match r {
            ff_replica::attest::Refusal::NotYet => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::CONFLICT,
        };
        (
            code,
            Json(serde_json::json!({ "refused": format!("{r:?}") })),
        )
            .into_response()
    }
    /// The window `first..=last` as this node's records describe it, ready for replicas to sign.
    async fn propose(
        State(cmd): State<mpsc::Sender<Cmd>>,
        Json(b): Json<ProposeBody>,
    ) -> axum::response::Response {
        let (tx, rx) = oneshot::channel();
        let c = Cmd::ProposeWindow(b.window_id, b.first_batch_seq, b.last_batch_seq, tx);
        if cmd.send(c).await.is_err() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        match rx.await {
            Ok(Ok(w)) => Json(WindowJson::from_proposal(&w)).into_response(),
            Ok(Err(r)) => refused(r),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    /// Signs a window if every public input matches this node's own committed state.
    async fn attest(
        State(cmd): State<mpsc::Sender<Cmd>>,
        Json(w): Json<WindowJson>,
    ) -> axum::response::Response {
        let pi = match w.public_inputs() {
            Ok(pi) => pi,
            Err(e) => return (StatusCode::BAD_REQUEST, e.0).into_response(),
        };
        let (tx, rx) = oneshot::channel();
        if cmd.send(Cmd::AttestWindow(pi, tx)).await.is_err() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        match rx.await {
            Ok(Ok(sig)) => Json(serde_json::json!({ "signature": hex(&sig) })).into_response(),
            Ok(Err(r)) => refused(r),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    /// The exit tree as of a committed batch, every leaf with its proof.
    async fn exit_tree(
        State(cmd): State<mpsc::Sender<Cmd>>,
        axum::extract::Path(seq): axum::extract::Path<u64>,
    ) -> axum::response::Response {
        let (tx, rx) = oneshot::channel();
        if cmd.send(Cmd::ExitTree(seq, tx)).await.is_err() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        match rx.await {
            Ok(Ok(t)) => Json(ExitTreeJson {
                batch_seq: seq,
                exit_root: hex(&t.root()),
                entries: t
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(k, e)| ExitLeafJson {
                        account: hex(&e.account),
                        token: hex(&e.token),
                        domain: e.domain,
                        available: e.available.to_string(),
                        locked: e.locked.to_string(),
                        proof: t.proof(k).iter().map(|h| hex(h)).collect(),
                    })
                    .collect(),
            })
            .into_response(),
            Ok(Err(r)) => refused(r),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    let app = Router::new()
        .route("/v1/status", routing::get(status))
        .route("/v1/exit/{batch}", routing::get(exit_tree))
        .route(
            "/v1/window/propose",
            routing::post(propose).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/window/attest",
            routing::post(attest).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/v1/forced",
            routing::post(forced).layer(axum::extract::DefaultBodyLimit::max(SIGNED_REQUEST_BYTES)),
        )
        .route(
            "/v1/requests",
            routing::post(submit).layer(axum::extract::DefaultBodyLimit::max(SIGNED_REQUEST_BYTES)),
        )
        .with_state(ApiState { cmd, memo });
    let _ = axum::serve(listener, app).await;
}

/// A signed request as the node API takes it: the 52-byte request, the 32-byte public key, the
/// 64-byte signature.
pub const SIGNED_REQUEST_BYTES: usize = ENCODED_LEN + 32 + 64;

pub fn encode_signed_request(r: &SignedRequest) -> Vec<u8> {
    let mut v = r.req.encode().to_vec();
    v.extend(r.pubkey);
    v.extend(r.signature);
    v
}

pub fn decode_signed_request(b: &[u8]) -> Option<SignedRequest> {
    if b.len() != SIGNED_REQUEST_BYTES {
        return None;
    }
    Some(SignedRequest {
        req: Request::decode(&b[..ENCODED_LEN])?,
        pubkey: b[ENCODED_LEN..ENCODED_LEN + 32].try_into().ok()?,
        signature: b[ENCODED_LEN + 32..].try_into().ok()?,
    })
}
