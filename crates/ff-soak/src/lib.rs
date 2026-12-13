//! End-to-end soak (Arch §11.1 Phase 5 gate "End-to-end soak"), on a private dev VM.
//!
//! One deterministic run wires the native pipeline together and checks invariants as it goes:
//!
//! 1. **Ingress:** every client request passes `ff_ingress::admit` against a live verdict table
//!    and the supervisor breaker. Quarantined requests never reach a replica; delayed ones are
//!    held and then submitted.
//! 2. **Neighborhood:** a 4-replica BFT neighborhood (f = 1) in the seeded network simulator
//!    with message loss, rotating replica partitions and the resulting view changes.
//! 3. **Settlement follower:** an independent engine replays the committed log (as a prover node
//!    would) and must reach the replicas' state root at every batch.
//! 4. **Proof windows:** the window controller closes windows on count / time / age; each
//!    window gets public inputs from the follower state, a 2f+1 replica certificate, an exit tree
//!    with a sampled inclusion proof, and the domain totals (conservation check).
//! 5. **Finality:** receipts are LOCALLY_FINAL at commit and upgraded to GLOBALLY_FINAL only
//!    when a modeled L1 acceptance of their window arrives.
//!
//! The proof itself is commitment-only: the step circuit, folding and compression wait on the
//! cryptographer's A9 choices. Latencies here are simulated network time, not hardware
//! measurements; the wall-clock figures in the report are for this harness on this VM only.

pub mod clients;
pub mod l1;

use clients::Clients;
use ed25519_dalek::SigningKey as EdKey;
use ff_book::{AccountLimits, Engine, MarketCfg, RejectReason, Status, Verdict};
use ff_ingress::verdict::{Hysteresis, VerdictTable, VerdictWrite};
use ff_ingress::{admit, Disposition, Supervisor};
use ff_replica::attest::{Attestor, ExitTreeTracker, Refusal};
use ff_replica::bridge::{L1View, FORCED_KIND_CANCEL, FORCED_KIND_WITHDRAW};
use ff_replica::gateway::{Gateway, Reply};
use ff_replica::msg::{BatchBody, BatchHeader, Qc};
use ff_replica::receipt::{Finality, FinalityReceipt, Global};
use ff_replica::replica::Config;
use ff_replica::sim::Sim;
use ff_replica::Replica;
use ff_settle::chains::{
    deposit_next, forced_next, withdrawal_next, Deposit, Withdrawal, FORCED_APPLIED, FORCED_INVALID,
};
use ff_settle::eth::{address_of, hex, keccak, Address};
use ff_settle::exit_archive::{ExitArchive, ExitPath, PathError};
use ff_settle::exit_tree::{self, leaf, ExitEntry, ExitTree};
use ff_settle::pi::{verify_cert, PublicInputs};
use ff_settle::window::{CloseReason, ClosedWindow, WindowController, WindowParams};
use ff_telemetry::export::Snapshot;
use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};
use k256::ecdsa::SigningKey;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::Ordering;

pub const MS: u64 = 1_000_000;
pub const S: u64 = 1_000_000_000;
pub const TRADERS: u32 = 16;
const ASSETS: [u8; 2] = [0, 1];
const CHAIN_ID: u64 = 31_337;

// ff:synthetic-begin: synthetic lab keys and admission thresholds for the soak only.
fn replica_key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[i + 1; 32]).expect("valid scalar")
}
fn settle_key(i: u8) -> SigningKey {
    let s: [u8; 32] = Sha256::digest(format!("ff-synthetic-replica-key/{i}")).into();
    SigningKey::from_bytes(&s.into()).expect("valid scalar")
}
/// Synthetic settlement key of trader account `a` (exit-path sessions in tests and the dev
/// console).
pub fn account_key(a: u32) -> SigningKey {
    let s: [u8; 32] = Sha256::digest(format!("ff-synthetic-account-key/{a}")).into();
    SigningKey::from_bytes(&s.into()).expect("valid scalar")
}
fn trader_key(i: u32) -> EdKey {
    EdKey::from_bytes(&[i as u8 + 100; 32])
}
const HARD_Q16: u32 = 65_200;
const SOFT_Q16: u32 = 63_000;
// ff:synthetic-end

#[derive(Clone, Debug, Serialize)]
pub struct SoakConfig {
    pub seed: u64,
    /// Virtual run length (ms) with load, followed by a drain phase without new requests.
    pub load_ms: u64,
    pub drain_ms: u64,
    pub requests_per_ms: u32,
    pub drop_per_million: u64,
    /// Partition replica 1, 2, 3 in turn (never 0, the receipt publisher) every N ms.
    pub partition_every_ms: u64,
    pub partition_for_ms: u64,
    /// Force the supervisory breaker open every N ms (injected miscalibration).
    pub breaker_every_ms: u64,
    pub breaker_for_ms: u64,
    /// Modeled delay between a window certificate and L1 acceptance.
    pub l1_delay_ms: u64,
    /// Address of the proof-window verifier the replicas sign for (bound into every window's
    /// public-input hash). A contract replay sets it to the address its deployment will have.
    #[serde(skip)]
    pub verifier: Address,
    /// Record every L1 action (deposits, forced entries, accepted window submissions) for a
    /// replay against the contracts; see [`Soak::l1_trace`].
    #[serde(skip)]
    pub trace_l1: bool,
    /// Batches each replica keeps behind its stable checkpoint. A replica that falls further
    /// behind catches up by checkpoint transfer.
    pub retain_batches: u64,
    /// Harness speed (P5-5): threads that verify newly submitted request signatures up front,
    /// with the results shared by the in-process replicas and the follower. 0 turns the shared
    /// memo off (every check runs in place, as before). The run's results are identical either
    /// way; only wall time changes.
    pub verify_threads: usize,
    /// Bridge flows: L1 deposits and withdrawals (see [`BridgeCfg`]).
    pub bridge: BridgeCfg,
    #[serde(skip)]
    pub window: WindowParams,
}

/// Bridge flows over the run, per asset where a list.
#[derive(Clone, Debug, Serialize)]
pub struct BridgeReport {
    /// L1 deposits the genesis balances came from (consumed at genesis; not counted below).
    pub genesis_deposits: u64,
    pub deposits_on_l1: u64,
    pub deposits_consumed: u64,
    pub credited: Vec<u128>,
    pub unclaimed: Vec<u128>,
    pub withdrawals: u64,
    pub withdrawn: Vec<u128>,
    pub paid_out: Vec<u128>,
    pub reserves: Vec<u128>,
    pub forced: ForcedReport,
    pub registrations: RegistrationReport,
    pub config: ConfigReport,
}

/// Governed provisioning records over the run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ConfigReport {
    /// Records offered to the replicas, and offers every replica refused (under-signed).
    pub offered: u64,
    pub offers_refused: u64,
    /// Records the book consumed: accounts created, and records consumed without effect.
    pub consumed: u64,
    pub accounts_created: u64,
    pub refused: u64,
    /// Most batches between a record's activation and the batch that consumed it.
    pub max_delay_batches: u64,
    /// Feed responses a fetcher refused (a lying feed), and records the refused replica held
    /// after fetching again (those its book had not consumed yet).
    pub feed_refused: u64,
    pub refetched: u64,
}

/// Registrations over the run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RegistrationReport {
    /// Registration entries sent to L1.
    pub sent: u64,
    /// Consumed by the book.
    pub processed: u64,
    /// Bound an address to an account.
    pub bound: u64,
    /// Changed nothing (copied tag, account or address already bound).
    pub refused: u64,
    /// Held deposits moved into registered accounts, per asset.
    pub moved: Vec<u128>,
}

/// Forced-inclusion entries over the run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ForcedReport {
    pub queued: u64,
    /// Entries queued without handing the signed request to the replicas.
    pub unpublished: u64,
    pub processed: u64,
    pub applied: u64,
    pub invalid: u64,
    /// Covered by windows the verifier accepted.
    pub covered_on_l1: u64,
    /// Longest wait from queueing to the batch that covered an entry, in ms.
    pub max_wait_ms: u64,
}

/// Bridge traffic in the soak.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct BridgeCfg {
    /// A deposit lands on L1 every this many ms of load (0: no deposits).
    pub deposit_every_ms: u64,
    /// Confirmations a replica waits for before a deposit may enter a batch, as time.
    pub confirm_ms: u64,
    /// Of every 1,000 taker intents, this many are withdrawals (0: none).
    pub withdraw_per_mille: u64,
    /// A client queues a forced-inclusion entry on L1 every this many ms of load (0: none).
    /// Forced entries come from [`FORCED_ACCOUNTS`] accounts outside the trading clients.
    pub forced_every_ms: u64,
}

impl BridgeCfg {
    /// Whether the run models the bridge at all (then genesis balances come from L1 deposits).
    pub fn is_on(&self) -> bool {
        self.deposit_every_ms > 0 || self.withdraw_per_mille > 0 || self.forced_every_ms > 0
    }

    pub const OFF: Self = Self {
        deposit_every_ms: 0,
        confirm_ms: 0,
        withdraw_per_mille: 0,
        forced_every_ms: 0,
    };
}

impl Default for BridgeCfg {
    fn default() -> Self {
        Self {
            deposit_every_ms: 25,
            confirm_ms: 400,
            withdraw_per_mille: 4,
            forced_every_ms: 250,
        }
    }
}

impl Default for SoakConfig {
    fn default() -> Self {
        Self {
            seed: 0x5eed,
            load_ms: 20_000,
            drain_ms: 3_000,
            requests_per_ms: 30,
            drop_per_million: 2_000,
            partition_every_ms: 7_000,
            partition_for_ms: 1_500,
            breaker_every_ms: 9_000,
            breaker_for_ms: 1_000,
            l1_delay_ms: 2_000,
            verifier: VERIFIER,
            trace_l1: false,
            retain_batches: RETAIN_BATCHES,
            verify_threads: std::thread::available_parallelism().map_or(1, |n| n.get()),
            bridge: BridgeCfg::default(),
            window: WindowParams {
                n_max: 20_000,
                n_max_backlogged: 60_000,
                backlog_bound: 3,
                t_max_ns: 2 * S,
                a_max_ns: 60 * S,
                t_force_ns: 3_600 * S,
            },
        }
    }
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 17
    }
}

pub fn genesis_engine() -> Engine {
    genesis_engine_with(0, false)
}

/// Genesis balance of every account, per asset in `ASSETS` order.
const GENESIS_BALANCE: [u64; 2] = [10_000_000, 10_000_000_000];

/// The L1 deposits the genesis balances came from, when the run models the bridge: one per
/// account and asset, ids from 1, in account then asset order. The genesis book records them as
/// consumed, and the modeled L1 (and a contract replay) starts with them, so the bridge's
/// reserves back the genesis totals exactly.
pub fn genesis_deposits(extra: u32) -> Vec<Deposit> {
    let mut out = Vec::new();
    for a in 1..=TRADERS + extra {
        for (i, &asset) in ASSETS.iter().enumerate() {
            out.push(Deposit {
                id: out.len() as u64 + 1,
                account: account_address(a),
                token: token_address(asset),
                domain: domain_of(asset),
                amount: u128::from(GENESIS_BALANCE[i]),
                register: None,
            });
        }
    }
    out
}

/// Accounts that only queue forced-inclusion entries (handles after the traders). Present in
/// the genesis book only when forced traffic is on, so other runs keep their roots.
pub const FORCED_ACCOUNTS: u32 = 4;
/// Accounts the operator provisions during the run through governed config records (handles
/// after the traders and forced-only accounts), each with an invite key and no settlement
/// address: their owners deposit first, then register on L1, and what was held at their
/// address moves into the account. Only when the run models the bridge.
pub const LATE_ACCOUNTS: u32 = 3;

/// Limits of a provisioned late account.
const LATE_LIMITS: AccountLimits = AccountLimits {
    max_order_qty: 10_000,
    max_notional: u64::MAX / 4,
    max_open_orders: 400,
};

/// Load ms at which the ops-approved provisioning records reach every replica, and how many
/// batches after the then-committed one they activate.
const PROVISION_AT_MS: u64 = 500;
const PROVISION_LEAD_BATCHES: u64 = 10;
/// Replica 3's fetcher polls again this long after its feed lied.
const REFETCH_AFTER_MS: u64 = 1_000;

/// Synthetic ops key `i` of the soak's control plane (2 of 3 approve).
fn ops_key(i: u8) -> EdKey {
    EdKey::from_bytes(&Sha256::digest(format!("ff-synthetic-ops-key/{i}")).into())
}
const OPS_THRESHOLD: usize = 2;

/// Handle of late account `k` in a book with `extra` forced-only accounts.
fn late_handle(extra: u32, k: u32) -> u32 {
    TRADERS + extra + 1 + k
}

/// Synthetic invite key of account `a`: the provisioning record names its public half, and the
/// operator hands the private half to the owner off-chain.
fn invite_key(a: u32) -> EdKey {
    EdKey::from_bytes(&Sha256::digest(format!("ff-synthetic-invite/{a}")).into())
}

/// The invite key of `handle` signing a registration of `address`.
fn registration_sig(handle: u32, address: &Address) -> [u8; 64] {
    use ed25519_dalek::Signer;
    invite_key(handle)
        .sign(&ff_book::registration_message(address, handle))
        .to_bytes()
}

/// A registration the soak sends to L1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    /// Someone else copies late account k's registration from the mempool and sends it from
    /// their own address (the signature does not cover that sender: refused).
    Copied,
    /// Late account k's owner registers (bound, held deposits move into the account).
    Own,
    /// The owner sends the same registration again (account already bound: refused).
    Repeat,
    /// Late account 0's owner, already bound, registers for account k with a valid signature
    /// for its address (address already bound: refused).
    BoundAddress,
}

/// (load ms, late account, attempt): the first four fall within a short run.
const REGISTER_PLAN: [(u64, u32, Attempt); 6] = [
    (2_000, 0, Attempt::Copied),
    (3_000, 0, Attempt::Own),
    (4_000, 0, Attempt::Repeat),
    (5_000, 1, Attempt::BoundAddress),
    (90_000, 1, Attempt::Own),
    (180_000, 2, Attempt::Own),
];

/// The verifier's T_inc in the soak: an uncovered forced entry older than this at acceptance
/// would block the window. Dev value, well above the replicas' forced deadline.
const T_INC_NS: u64 = 10_000_000_000;

/// The genesis book with `extra` forced-only accounts after the traders. `seeded`: its balances
/// came from [`genesis_deposits`], which its bridge registers record as consumed.
pub fn genesis_engine_with(extra: u32, seeded: bool) -> Engine {
    // Journal ring sized for one speculative batch plus margin (64 requests x a few deltas). The
    // replica tests use 1 << 18; checkpoints clone the whole engine, ring included (see the
    // Phase 5 report), so the soak keeps it small.
    let mut e = Engine::new(64, 8192, 1 << 14, 0);
    e.config_add_market(MarketCfg {
        base: 0,
        quote: 1,
        window_lo: 1_000,
        window: 256,
        band_ticks: 0,
        maker_bps: 2,
        taker_bps: 5,
        open: true,
    });
    for a in 1..=TRADERS + extra {
        e.config_account(
            a,
            AccountLimits {
                max_order_qty: 10_000,
                max_notional: u64::MAX / 4,
                max_open_orders: 400,
            },
        );
        for (i, &asset) in ASSETS.iter().enumerate() {
            e.config_credit(a, asset, GENESIS_BALANCE[i]);
        }
        e.config_settlement_address(a, account_address(a));
    }
    e.config_settlement_address(FEE_ACCOUNT, account_address(FEE_ACCOUNT));
    for &asset in &ASSETS {
        e.config_bridged_asset(asset, token_address(asset), domain_of(asset));
    }
    if seeded {
        let seed = genesis_deposits(extra);
        e.config_bridge(ff_book::BridgeState {
            deposits_consumed: seed.len() as u64,
            deposit_head: seed.iter().fold([0; 32], |h, d| deposit_next(&h, d)),
            ..Default::default()
        });
    }
    e
}

/// Settlement address of trader account `a`: derived from a synthetic secp256k1 key, so the
/// account owner can sign for its exit path (H-2).
fn account_address(a: u32) -> Address {
    address_of(account_key(a).verifying_key())
}

fn token_address(asset: u8) -> Address {
    let mut x = [0u8; 20];
    x[0] = 0x70;
    x[19] = asset;
    x
}

/// The harness's own form of a withdrawal the book debited: (asset index, withdrawal).
fn withdrawal_of(req: &Request) -> (usize, Withdrawal) {
    let i = ASSETS
        .iter()
        .position(|&a| u64::from(a) == req.price_ticks)
        .expect("withdrawals name soak assets");
    let w = Withdrawal {
        account: account_address(req.trader_handle),
        token: token_address(ASSETS[i]),
        domain: domain_of(ASSETS[i]),
        amount: u128::from(req.qty),
    };
    (i, w)
}

/// Bridge domain of a soak asset. `Bridge.sol` holds one token per domain, so each asset has its
/// own: asset 0 in domain 1, asset 1 in domain 2. Domain totals follow `ASSETS` order.
pub fn domain_of(asset: u8) -> u32 {
    1 + u32::from(asset)
}

/// One accepted window as `SettlementVerifier.submitProof` takes it, for the L1 trace.
fn trace_window_event(
    now: u64,
    pi: &PublicInputs,
    sigs: &[[u8; 65]],
    paid: &[Withdrawal],
    verdicts: &[u8],
    expect: Value,
) -> Value {
    json!({
        "kind": "window", "t_ns": now,
        "window_id": pi.window_id, "first_batch_seq": pi.first_batch_seq,
        "last_batch_seq": pi.last_batch_seq, "sigma_prev": hex(&pi.sigma_prev),
        "sigma_next": hex(&pi.sigma_next), "batch_chain_commitment": hex(&pi.batch_chain_commitment),
        "deposit_chain_head": hex(&pi.deposit_chain_head),
        "withdrawal_chain_head": hex(&pi.withdrawal_chain_head), "exit_root": hex(&pi.exit_root),
        "domain_totals": pi.domain_totals.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
        "forced_covered": hex(&pi.forced_covered), "forced_processed": pi.forced_processed,
        "forced_verdicts": hex(verdicts), "pi_hash": hex(&pi.hash()),
        "sigs": sigs.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "withdrawals": paid.iter().map(|w| json!({
            "account": hex(&w.account), "asset": hex(&w.token), "domain": w.domain,
            "amount": w.amount.to_string(),
        })).collect::<Vec<_>>(),
        "expect": expect,
    })
}

/// Parses `0x` + 40 hex digits.
pub fn parse_address(s: &str) -> Option<Address> {
    let h = s.strip_prefix("0x")?;
    if h.len() != 40 {
        return None;
    }
    let mut a = [0u8; 20];
    for (i, b) in a.iter_mut().enumerate() {
        *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(a)
}

/// Bridge domain of a soak token, if it is one.
pub fn domain_of_token(token: &Address) -> Option<u32> {
    ASSETS
        .iter()
        .find(|&&a| token_address(a) == *token)
        .map(|&a| domain_of(a))
}
/// A settlement address no account is bound to: deposits from it stay unclaimed (synthetic).
const UNBOUND_ADDRESS: Address = [0xee; 20];

/// Proof-window verifier address on the local chain (synthetic).
const VERIFIER: Address = [0x5e; 20];
/// The verifier address in the contract replay (`contracts/test/SoakReplay.test.js`): the first
/// deployment of its synthetic local-chain deployer. A traced run for the replay signs for it.
pub const REPLAY_VERIFIER: Address = [
    0x87, 0xc4, 0x41, 0x72, 0x80, 0xa3, 0x65, 0x0d, 0x81, 0x05, 0xbd, 0x7b, 0x5f, 0xe9, 0x48, 0x63,
    0x03, 0xaf, 0x5c, 0x70,
];
/// Committed batches whose settlement state each replica keeps on record for window checks:
/// a window spans about 1,000 batches under the default load, plus the lag of a partitioned
/// replica.
const ATTEST_RECORDS: usize = 4_096;

/// The engine's fee account (handle 0 in the soak's genesis book).
const FEE_ACCOUNT: u32 = 0;

/// Every account with an exit leaf, as (engine handle, settlement address): the fee account
/// (settling to a synthetic treasury address, so collected fees can leave in Exit Mode too),
/// then traders and forced-only accounts.
fn exit_accounts(extra: u32) -> Vec<(u32, Address)> {
    std::iter::once(FEE_ACCOUNT)
        .chain(1..=TRADERS + extra)
        .map(|a| (a, account_address(a)))
        .collect()
}

/// Exit-tree entries for every account in `accounts` and every asset, from an engine's balances,
/// plus a leaf for every deposit held unclaimed at an address with no account here (added to the
/// account's leaf when the address has one). Every unit of the totals is then in some leaf.
fn exit_entries(engine: &Engine, accounts: &[(u32, Address)]) -> Vec<ExitEntry> {
    let mut leaves: std::collections::BTreeMap<(Address, u8), (u128, u128)> = Default::default();
    for &(h, acct) in accounts {
        for &asset in &ASSETS {
            let (avail, locked) = engine.balance(h, asset);
            leaves.insert((acct, asset), (avail as u128, locked as u128));
        }
    }
    for &(addr, asset, amount) in engine.unclaimed() {
        leaves.entry((addr, asset)).or_insert((0, 0)).0 += amount;
    }
    leaves
        .into_iter()
        .map(|((account, asset), (available, locked))| ExitEntry {
            account,
            token: token_address(asset),
            domain: domain_of(asset),
            available,
            locked,
        })
        .collect()
}

/// A closed window waiting for 2f+1 replica signatures.
struct AwaitingCert {
    pi: PublicInputs,
    /// The window's forced verdicts and payouts, as `submitProof` takes them.
    verdicts: Vec<u8>,
    paid: Vec<Withdrawal>,
    sigs: Vec<[u8; 65]>,
    answered: [bool; 4],
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct FirewallCounters {
    pub inspected: u64,
    pub forward: u64,
    pub fallback: u64,
    pub delay: u64,
    pub quarantine: u64,
    pub breaker_trips: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct QuarantineEvent {
    pub time_ns: u64,
    pub key_class: &'static str,
    pub disposition: &'static str,
    pub score: String,
    pub hysteresis: &'static str,
    pub model_version: u32,
    pub breaker_open: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowRow {
    pub window_id: u64,
    pub reason: String,
    pub transitions: u64,
    pub first_batch_seq: u64,
    pub last_batch_seq: u64,
    pub opened_ns: u64,
    pub closed_ns: u64,
    pub pi_hash: String,
    pub exit_root: String,
    pub cert_signers: usize,
    pub accepted_ns: Option<u64>,
    pub l1_tx: Option<String>,
}

/// Invariant violation counters. Every field must be zero at the end of a passing soak.
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Violations {
    pub log_divergence: u64,
    pub root_divergence: u64,
    pub follower_root_mismatch: u64,
    pub revert_root_mismatch: u64,
    pub conservation: u64,
    pub cert_rejected: u64,
    pub exit_proof_failed: u64,
    pub window_over_t_max: u64,
    pub premature_global_finality: u64,
    pub batch_seq_gap: u64,
    /// Publisher receipts pruned before the gateway took them.
    pub receipts_lost: u64,
    /// Stretches of `STALL_MS` under load with no request committed (liveness).
    pub liveness_stall: u64,
    /// A replica refused a window the follower built (its own state differs, equivocation, or
    /// a gap between consecutive windows). Honest replicas never refuse.
    pub window_attest_refused: u64,
    /// A replica signed a window but its own proposal for the same batches differs from the
    /// follower's: other public inputs, forced verdicts or payout list.
    pub window_proposal_mismatch: u64,
    /// A window every replica answered without 2f+1 signatures.
    pub window_quorum_missed: u64,
    /// A window's deposit chain head is not the L1 chain's head after the deposits consumed.
    pub deposit_chain_mismatch: u64,
    /// A window's withdrawal chain head does not fold from the previous one over its payouts.
    pub withdrawal_chain_mismatch: u64,
    /// At L1 acceptance, reserves did not cover post-window totals plus the window's payouts.
    pub reserves_short: u64,
    /// At the end: reserves ≠ balances + unclaimed deposits + withdrawals not yet paid.
    pub bridge_accounting: u64,
    /// A batch's forced verdict differs from the follower's own execution, or from what the
    /// harness expects for the entry it queued.
    pub forced_verdict_mismatch: u64,
    /// A window's forced entries are not the next ones in the L1 queue, in order.
    pub forced_chain_mismatch: u64,
    /// At L1 acceptance, an uncovered forced entry was older than T_inc (the verifier would
    /// refuse the window, and Exit Mode would open).
    pub forced_stale: u64,
    /// A registration's effect on the book differs from what the harness expects (bound when it
    /// should be refused or the reverse, or deposits left held at a registered address).
    pub registration_mismatch: u64,
    /// A config record consumed before its activation batch, one the harness did not expect,
    /// with an effect the harness did not expect, or a due record never consumed.
    pub config_mismatch: u64,
}

impl Violations {
    pub fn total(&self) -> u64 {
        self.log_divergence
            + self.root_divergence
            + self.follower_root_mismatch
            + self.revert_root_mismatch
            + self.conservation
            + self.cert_rejected
            + self.exit_proof_failed
            + self.window_over_t_max
            + self.premature_global_finality
            + self.batch_seq_gap
            + self.receipts_lost
            + self.liveness_stall
            + self.window_attest_refused
            + self.window_proposal_mismatch
            + self.window_quorum_missed
            + self.deposit_chain_mismatch
            + self.withdrawal_chain_mismatch
            + self.reserves_short
            + self.bridge_accounting
            + self.forced_verdict_mismatch
            + self.forced_chain_mismatch
            + self.forced_stale
            + self.registration_mismatch
            + self.config_mismatch
    }
}

/// Default batches kept behind the stable checkpoint (8 checkpoint intervals).
pub const RETAIN_BATCHES: u64 = 200;
/// Lifetime clients sign into each request (request format v2).
pub const CLIENT_TTL_NS: u64 = 5_000 * MS;
/// A client gives up on in-flight requests after this long without progress.
const CLIENT_TIMEOUT_NS: u64 = 2_000 * MS;
/// Under load, going this long without a committed request counts as a liveness stall.
const STALL_MS: u64 = 5_000;

/// Window rows kept for the console and the report's recent view.
const WINDOWS_KEPT: usize = 1_024;
/// Follower state roots kept behind the newest batch (cross-replica root check margin).
const FOLLOWER_ROOTS_KEPT: u64 = 8_192;

/// Follower state roots by batch_seq, pruned from the front.
#[derive(Default)]
struct RootLog {
    /// batch_seq of the last pruned root: `roots[i]` is the root after batch `base + i + 1`.
    base: u64,
    roots: VecDeque<[u8; 32]>,
}

impl RootLog {
    fn push(&mut self, r: [u8; 32]) {
        self.roots.push_back(r);
    }
    fn last_seq(&self) -> u64 {
        self.base + self.roots.len() as u64
    }
    fn get(&self, seq: u64) -> Option<[u8; 32]> {
        let i = seq.checked_sub(self.base + 1)?;
        self.roots.get(usize::try_from(i).ok()?).copied()
    }
    fn prune_through(&mut self, seq: u64) {
        while self.base < seq && !self.roots.is_empty() {
            self.roots.pop_front();
            self.base += 1;
        }
    }
}

/// Hot-path counters the soak owns (the verdict table keeps its own, see
/// `ff_ingress::verdict::VerdictStats`).
#[derive(Default)]
pub struct HotPath {
    /// Committed requests, and those the sequencer skipped at τ_v.
    pub seq_requests: ff_telemetry::Counter,
    pub seq_skipped: ff_telemetry::Counter,
    /// Batch time to local commit on the publisher. Simulated network, not hardware.
    pub commit_latency_ns: ff_telemetry::Histogram,
}

/// Exit trees kept for serving paths (the newest accepted one is always kept).
const EXIT_WINDOWS_KEPT: usize = 8;
/// Publisher-side receipts kept for the console's recent view.
const RECENT_RECEIPTS: usize = 5_000;

pub struct Soak {
    pub cfg: SoakConfig,
    pub sim: Sim,
    /// Shared signature results (None when `verify_threads` is 0).
    memo: Option<std::sync::Arc<ff_replica::memo::VerifyMemo>>,
    /// Requests forwarded since the last prefill.
    to_verify: Vec<SignedRequest>,
    rng: Lcg,
    trader_keys: Vec<EdKey>,
    nonces: Vec<u64>,
    /// Client workload: makers and takers that track their own resting orders (P5-4).
    pub clients: Clients,
    held_until: Vec<u64>,
    /// Client-side nonce resync: after a committed Rejected(Nonce) the client stops sending,
    /// waits until every request it has in flight is committed, then reloads its next nonce from
    /// the committed book (what a real client does on that reject).
    resync: Vec<bool>,
    in_flight: Vec<u64>,
    /// Last time each client saw progress on its in-flight requests (sent the first, or one
    /// committed). A client that hears nothing for `CLIENT_TIMEOUT_NS` gives up on them and
    /// resyncs, as a real client times out. This matters when the network refuses a request as
    /// a duplicate of one already committed: an identical re-send after a nonce resync (same
    /// cancel, same nonce) is indistinguishable from a replay (open item H-1).
    progress_at: Vec<u64>,
    pub client_timeouts: u64,
    /// Last request each client sent, whether it already retried it, and retries made.
    last_sent: Vec<Option<SignedRequest>>,
    retried: Vec<bool>,
    pub client_retries: u64,
    /// Gateway duplicate answers (DUPLICATE_COMMITTED with the cached receipt).
    pub gateway: Gateway,
    gateway_peak: usize,
    /// (virtual ms, committed requests) at the last observed commit progress.
    last_commit: (u64, u64),
    pub nonce_rejects: u64,
    pub outcomes: std::collections::BTreeMap<String, u64>,
    delayed: VecDeque<(u64, SignedRequest)>,
    /// Requests a partitioned replica missed; the gateway retransmits them when it heals.
    missed: Vec<Vec<SignedRequest>>,
    table: VerdictTable,
    sup: Supervisor,
    pub firewall: FirewallCounters,
    pub recent_quarantine: VecDeque<QuarantineEvent>,
    follower: Engine,
    follower_roots: RootLog,
    genesis_root: [u8; 32],
    genesis_totals: Vec<u128>,
    followed: u64,
    /// Last batch_seq checked per replica (headers) and last root seq checked per replica.
    checked_log: Vec<u64>,
    checked_roots: Vec<u64>,
    wc: WindowController,
    /// The newest `WINDOWS_KEPT` windows; totals below count every window.
    pub windows: VecDeque<WindowRow>,
    pub windows_total: u64,
    pub windows_accepted: u64,
    windows_by_reason: [u64; 3],
    /// DA mode 1: exit trees of recent windows, paths served once accepted.
    pub exits: ExitArchive,
    /// (L1 acceptance time, window id)
    pending_accept: VecDeque<(u64, u64)>,
    accepted_upto: u64,
    /// Publisher (replica 0) receipts handed to the gateway: how many were taken, those still
    /// awaiting global finality, and a bounded recent tail for the console.
    receipts_taken: u64,
    awaiting_global: VecDeque<FinalityReceipt>,
    recent_receipts: VecDeque<FinalityReceipt>,
    receipts_global: u64,
    open_transitions: u64,
    open_since: Option<u64>,
    settle_members: Vec<Address>,
    verifier: Address,
    pub violations: Violations,
    pub submitted: u64,
    pub committed_requests: u64,
    /// Batches a replica pruned or skipped (checkpoint install) before the cross-replica header
    /// check reached them. Coverage gap, not a safety violation: state roots are still compared.
    pub unchecked_batches: u64,
    accounts: Vec<Address>,
    /// Accounts with an exit leaf (see [`exit_accounts`]).
    exit_accounts: Vec<(u32, Address)>,
    awaiting_cert: VecDeque<AwaitingCert>,
    l1: std::sync::Arc<l1::L1Bridge>,
    /// Per asset (index into ASSETS): bridge reserves on L1, deposits credited to accounts,
    /// deposits nobody could claim, withdrawals debited, withdrawals paid out.
    reserves: Vec<u128>,
    credited: Vec<u128>,
    unclaimed: Vec<u128>,
    withdrawn: Vec<u128>,
    paid: Vec<u128>,
    withdrawals: u64,
    /// Withdrawals debited by the follower and not yet in a closed window: (batch_seq, asset
    /// index, withdrawal).
    open_withdrawals: VecDeque<(u64, usize, Withdrawal)>,
    /// Withdrawal chain head as of the last closed window.
    window_withdrawal_head: [u8; 32],
    /// Per closed window waiting for L1: (post-window totals, payouts) per asset.
    window_payouts: std::collections::BTreeMap<u64, (Vec<u128>, Vec<u128>)>,
    /// Forced-only accounts: the queue index each one is waiting on, until an accepted window
    /// covers it (one at a time: its next nonce is the book's, and the verifier caps pending
    /// entries per sender).
    forced_pending: Vec<Option<u64>>,
    /// Queue index → the verdict the harness expects, from how it built the entry.
    forced_expect: std::collections::BTreeMap<u64, u8>,
    /// Forced entries the follower processed, not yet in a closed window: (batch_seq, item).
    open_forced: VecDeque<(u64, ff_replica::bridge::ForcedItem)>,
    /// Queue position covered by closed windows, and by L1-accepted windows.
    forced_closed_front: u64,
    forced_front: u64,
    /// Per closed window waiting for L1: forced entries it covers.
    window_forced: std::collections::BTreeMap<u64, u64>,
    forced: ForcedReport,
    /// Late accounts: (handle, the address its owner deposits from and registers with).
    late: Vec<(u32, Address)>,
    /// Deposits held unclaimed per (address, asset index), by the harness's own bookkeeping.
    held: std::collections::BTreeMap<(Address, usize), u128>,
    registrations: RegistrationReport,
    /// Provisioning records offered and still expected: proposal id → (activation batch,
    /// whether it should create the account).
    config_expect: std::collections::BTreeMap<u64, (u64, bool)>,
    config: ConfigReport,
    /// Records replica 3 fetches again after its feed lied.
    feed_retry: Option<Vec<ff_replica::config::SignedBookConfig>>,
    genesis_deposit_count: u64,
    genesis_exit_root: [u8; 32],
    /// L1 actions in order, when `trace_l1` (see [`Soak::l1_trace`]).
    trace: Vec<Value>,
    /// Per closed window, when tracing: its withdrawals and forced verdicts, then its
    /// certificate once collected.
    trace_window: std::collections::BTreeMap<u64, (Vec<Withdrawal>, Vec<u8>, u64)>,
    trace_cert: std::collections::BTreeMap<u64, (PublicInputs, Vec<[u8; 65]>)>,
    /// Forced traffic draws from its own stream, so turning it on leaves every other random
    /// choice of the run (faults, clients, deposits) as it was.
    forced_rng: Lcg,
    /// Replica answers of `Unavailable` (no record for a needed batch: skipped by a checkpoint
    /// install, or pruned). The replica abstains; the others can still certify.
    pub attest_abstained: u64,
    /// Hot-path counters for the exporter (Arch §6.14).
    pub hot: HotPath,
    pub elapsed_ms: u64,
    started: std::time::Instant,
    pub rss_samples: Vec<(u64, u64)>,
}

impl Soak {
    pub fn new(cfg: SoakConfig) -> Self {
        let forced_extra = if cfg.bridge.forced_every_ms > 0 {
            FORCED_ACCOUNTS
        } else {
            0
        };
        let keys: Vec<SigningKey> = (0..4u8).map(replica_key).collect();
        let peers: Vec<_> = keys.iter().map(|k| *k.verifying_key()).collect();
        let reps = (0..4)
            .map(|i| {
                let mut r = Replica::new(
                    i as u32,
                    Config {
                        n: 4,
                        batch_max: 64,
                        t_vc_ns: 20 * MS,
                        max_skew_ns: 50 * MS,
                        checkpoint_every: 25,
                        retain_batches: cfg.retain_batches,
                    },
                    keys[i].clone(),
                    peers.clone(),
                    genesis_engine_with(forced_extra, cfg.bridge.is_on()),
                );
                r.check_reverts = true;
                r
            })
            .collect();
        let accounts: Vec<Address> = (1..=TRADERS + forced_extra).map(account_address).collect();
        let late: Vec<(u32, Address)> = if cfg.bridge.is_on() {
            (0..LATE_ACCOUNTS)
                .map(|k| late_handle(forced_extra, k))
                .map(|h| (h, account_address(h)))
                .collect()
        } else {
            Vec::new()
        };
        let mut reps: Vec<Replica> = reps;
        for (i, r) in reps.iter_mut().enumerate() {
            let tracker = ExitTreeTracker::new(
                exit_accounts(forced_extra),
                ASSETS
                    .iter()
                    .map(|&a| (a, token_address(a), domain_of(a)))
                    .collect(),
            );
            r.set_attestor(Attestor::new(
                settle_key(i as u8),
                CHAIN_ID,
                cfg.verifier,
                Box::new(tracker),
                ATTEST_RECORDS,
            ));
        }
        let l1 = std::sync::Arc::new(l1::L1Bridge::new(cfg.bridge.confirm_ms * MS));
        let genesis_deposit_count = if cfg.bridge.is_on() {
            let seed = genesis_deposits(forced_extra);
            for d in &seed {
                l1.deposit(0, d.account, d.token, d.domain, d.amount);
            }
            seed.len() as u64
        } else {
            0
        };
        for r in reps.iter_mut() {
            r.set_l1_view(l1.clone());
            if cfg.bridge.is_on() {
                r.set_ops_keys(ff_replica::config::OpsKeys {
                    keys: (0..3).map(|i| ops_key(i).verifying_key()).collect(),
                    threshold: OPS_THRESHOLD,
                });
            }
        }
        let mut sim = Sim::new(reps, cfg.seed);
        sim.drop_per_million = cfg.drop_per_million;
        let memo = (cfg.verify_threads > 0).then(|| sim.share_verification());
        let follower = genesis_engine_with(forced_extra, cfg.bridge.is_on());
        let genesis_root = follower.state_root();
        let genesis_exit_root =
            ExitTree::build(exit_entries(&follower, &exit_accounts(forced_extra))).root();
        let genesis_totals: Vec<u128> = ASSETS.iter().map(|&a| follower.total(a)).collect();
        // The bridge holds exactly what the genesis book holds.
        let genesis_reserves = genesis_totals.clone();
        let settle_members = (0..4u8)
            .map(|i| address_of(settle_key(i).verifying_key()))
            .collect();
        let wc = WindowController::new(cfg.window, 1).expect("valid window params");
        Self {
            rng: Lcg(cfg.seed ^ 0x9e37_79b9),
            trader_keys: (0..=TRADERS).map(trader_key).collect(),
            nonces: vec![0; TRADERS as usize + 1],
            clients: Clients::new(TRADERS),
            held_until: vec![0; TRADERS as usize + 1],
            resync: vec![false; TRADERS as usize + 1],
            in_flight: vec![0; TRADERS as usize + 1],
            progress_at: vec![0; TRADERS as usize + 1],
            client_timeouts: 0,
            last_sent: vec![None; TRADERS as usize + 1],
            retried: vec![false; TRADERS as usize + 1],
            client_retries: 0,
            gateway: Gateway::default(),
            gateway_peak: 0,
            last_commit: (0, 0),
            nonce_rejects: 0,
            outcomes: Default::default(),
            delayed: VecDeque::new(),
            missed: vec![Vec::new(); 4],
            table: VerdictTable::new(1 << 10, 16, 8),
            sup: Supervisor::default(),
            firewall: FirewallCounters::default(),
            recent_quarantine: VecDeque::new(),
            follower,
            follower_roots: RootLog::default(),
            genesis_root,
            genesis_totals,
            followed: 0,
            checked_log: vec![0; 4],
            checked_roots: vec![0; 4],
            wc,
            windows: VecDeque::new(),
            windows_total: 0,
            windows_accepted: 0,
            windows_by_reason: [0; 3],
            exits: ExitArchive::new(EXIT_WINDOWS_KEPT),
            pending_accept: VecDeque::new(),
            accepted_upto: 0,
            receipts_taken: 0,
            awaiting_global: VecDeque::new(),
            recent_receipts: VecDeque::new(),
            receipts_global: 0,
            open_transitions: 0,
            open_since: None,
            settle_members,
            verifier: cfg.verifier,
            accounts,
            exit_accounts: exit_accounts(forced_extra),
            awaiting_cert: VecDeque::new(),
            l1,
            reserves: genesis_reserves,
            credited: vec![0; ASSETS.len()],
            unclaimed: vec![0; ASSETS.len()],
            withdrawn: vec![0; ASSETS.len()],
            paid: vec![0; ASSETS.len()],
            withdrawals: 0,
            open_withdrawals: VecDeque::new(),
            window_withdrawal_head: [0; 32],
            window_payouts: Default::default(),
            forced_pending: vec![None; forced_extra as usize],
            forced_expect: Default::default(),
            open_forced: VecDeque::new(),
            forced_closed_front: 0,
            forced_front: 0,
            window_forced: Default::default(),
            forced: ForcedReport::default(),
            late,
            held: Default::default(),
            registrations: RegistrationReport {
                moved: vec![0; ASSETS.len()],
                ..Default::default()
            },
            config_expect: Default::default(),
            config: ConfigReport::default(),
            feed_retry: None,
            genesis_deposit_count,
            genesis_exit_root,
            trace: Vec::new(),
            trace_window: Default::default(),
            trace_cert: Default::default(),
            forced_rng: Lcg(cfg.seed ^ 0xf02c_ed00),
            attest_abstained: 0,
            violations: Violations::default(),
            submitted: 0,
            committed_requests: 0,
            unchecked_batches: 0,
            hot: HotPath::default(),
            elapsed_ms: 0,
            started: std::time::Instant::now(),
            rss_samples: Vec::new(),
            sim,
            memo,
            to_verify: Vec::new(),
            cfg,
        }
    }

    fn refresh_verdicts(&mut self, now: u64) {
        for t in 1..=TRADERS {
            // Traders 15–16 carry a CONFIRMED verdict, 13–14 WATCH, the rest CLEAR.
            let (h, score) = match t {
                15 | 16 => (Hysteresis::Confirmed, 60_000),
                13 | 14 => (Hysteresis::Watch, 40_000),
                _ => (Hysteresis::Clear, 4_000),
            };
            let _ = self.table.write(
                &VerdictWrite {
                    model_version: 3,
                    key: t as u64,
                    snapshot_time_ns: now,
                    ttl_ns: 200 * MS,
                    score_q16: score,
                    conf_q16: 52_000,
                    overlay: 0,
                    label: 0,
                    key_class: (t % 4) as u8,
                    hysteresis: h,
                },
                now,
            );
        }
    }

    fn gen_request(&mut self, t: u32) -> SignedRequest {
        let per_mille = self.cfg.bridge.withdraw_per_mille;
        let rng = &mut self.rng;
        let it = if per_mille > 0 && t > clients::MAKERS && rng.next() % 1_000 < per_mille {
            // A taker withdraws a little of one asset (price_ticks names the asset).
            let asset = ASSETS[(rng.next() % ASSETS.len() as u64) as usize];
            clients::Intent {
                kind: Kind::Withdraw,
                order_type: ff_wire::OrderType::Limit,
                side: ff_wire::Side::Buy,
                price: u64::from(asset),
                qty: 1 + rng.next() % if asset == 0 { 50 } else { 50_000 },
                client_ref: 0,
            }
        } else {
            self.clients.next(t, || rng.next())
        };
        let req = Request {
            trader_handle: t,
            nonce: self.nonces[t as usize],
            market_id: 0,
            side: it.side,
            order_type: it.order_type,
            kind: it.kind,
            price_ticks: it.price,
            qty: it.qty,
            client_ref: it.client_ref,
            expires_at_ns: self.sim.now + CLIENT_TTL_NS,
        };
        let r = &mut self.rng;
        let mut s = SignedRequest::sign(req, &self.trader_keys[t as usize]);
        if r.next() % 200 == 0 {
            s.signature[5] ^= 1; // invalid signature: sequenced as Invalid, nonce unchanged
        } else {
            self.nonces[t as usize] += 1;
        }
        s
    }

    fn submit(&mut self, s: SignedRequest) {
        let t = s.req.trader_handle as usize;
        if let Some(t) = self.last_sent.get_mut(t) {
            *t = Some(s);
        }
        if !self.gateway_forward(&s) {
            return;
        }
        self.forward(s);
        if let Some(n) = self.in_flight.get_mut(t) {
            if *n == 0 {
                self.progress_at[t] = self.sim.now;
            }
            *n += 1;
        }
        self.submitted += 1;
    }

    /// Gateway check before forwarding. A byte-identical retry of a committed request gets the
    /// earlier receipt back (DUPLICATE_COMMITTED) and the client acts on it; an expired one is
    /// refused. Returns true when the request should go to the replicas.
    fn gateway_forward(&mut self, s: &SignedRequest) -> bool {
        let t = s.req.trader_handle as usize;
        match self.gateway.check(&s.req.digest(), s.req.expires_at_ns) {
            Reply::Forward => true,
            Reply::DuplicateCommitted(rc) => {
                self.progress_at[t] = self.sim.now;
                self.retried[t] = false;
                if rc.status == Status::Rejected(RejectReason::Nonce) {
                    self.resync[t] = true;
                }
                false
            }
            Reply::DuplicateCommittedId { status, .. } => {
                self.progress_at[t] = self.sim.now;
                self.retried[t] = false;
                if status == Status::Rejected(RejectReason::Nonce) {
                    self.resync[t] = true;
                }
                false
            }
            Reply::Expired => {
                self.resync[t] = true;
                false
            }
        }
    }

    fn forward(&mut self, s: SignedRequest) {
        if self.memo.is_some() {
            self.to_verify.push(s);
        }
        for rep in &mut self.sim.replicas {
            if self.sim.partitioned.contains(&rep.id) {
                self.missed[rep.id as usize].push(s);
            } else {
                rep.submit(s);
            }
        }
    }

    /// Gateway retransmission to replicas that just left a partition (already-committed
    /// requests are dropped by the replica's digest check).
    fn heal(&mut self, before: &std::collections::BTreeSet<u32>) {
        for &r in before {
            if !self.sim.partitioned.contains(&r) {
                for s in std::mem::take(&mut self.missed[r as usize]) {
                    self.sim.replicas[r as usize].submit(s);
                }
            }
        }
    }

    fn ingress_ms(&mut self, now: u64) {
        while self.delayed.front().is_some_and(|(t, _)| *t <= now) {
            let (_, s) = self.delayed.pop_front().expect("front");
            self.submit(s);
        }
        for _ in 0..self.cfg.requests_per_ms {
            let t = 1 + (self.rng.next() % TRADERS as u64) as u32;
            let ti = t as usize;
            if self.in_flight[ti] > 0
                && now.saturating_sub(self.progress_at[ti]) > CLIENT_TIMEOUT_NS
            {
                // First retry the last request byte-for-byte (the gateway may answer it as a
                // duplicate); only then give up and resync.
                match self.last_sent[ti] {
                    Some(last) if !self.retried[ti] => {
                        self.retried[ti] = true;
                        self.client_retries += 1;
                        self.progress_at[ti] = now;
                        if self.gateway_forward(&last) {
                            self.forward(last);
                        }
                    }
                    _ => {
                        self.in_flight[ti] = 0;
                        self.resync[ti] = true;
                        self.retried[ti] = false;
                        self.client_timeouts += 1;
                    }
                }
            }
            if self.resync[ti] && self.in_flight[ti] == 0 {
                self.nonces[ti] = self.follower.nonce(t);
                self.resync[ti] = false;
            }
            if self.held_until[ti] > now || self.resync[ti] {
                continue;
            }
            let s_pre = (self.rng.next() % 65_536) as u32;
            let d = admit(
                s_pre,
                HARD_Q16,
                SOFT_Q16,
                &self.table,
                &self.sup,
                t as u64,
                0,
                now,
            );
            self.firewall.inspected += 1;
            match d {
                Disposition::Quarantine => {
                    self.firewall.quarantine += 1;
                    let breaker_open = self.sup.breaker_open.load(Ordering::Acquire);
                    self.recent_quarantine.push_back(QuarantineEvent {
                        time_ns: now,
                        key_class: ["retail", "api", "mm", "unknown"][(t % 4) as usize],
                        disposition: "QUARANTINE",
                        score: format!("{}.{:04}", s_pre >> 16, ((s_pre & 0xffff) * 10_000) >> 16),
                        hysteresis: if t >= 15 { "CONFIRMED" } else { "PRE-FILTER" },
                        model_version: 3,
                        breaker_open,
                    });
                    if self.recent_quarantine.len() > 50 {
                        self.recent_quarantine.pop_front();
                    }
                }
                Disposition::Delay => {
                    self.firewall.delay += 1;
                    let s = self.gen_request(t);
                    self.held_until[t as usize] = now + 3 * MS;
                    self.delayed.push_back((now + 3 * MS, s));
                }
                Disposition::Forward | Disposition::Fallback => {
                    if d == Disposition::Forward {
                        self.firewall.forward += 1;
                    } else {
                        self.firewall.fallback += 1;
                    }
                    let s = self.gen_request(t);
                    self.submit(s);
                }
            }
        }
    }

    fn faults(&mut self, ms: u64) {
        let c = self.cfg.clone();
        if c.partition_every_ms > 0 && ms >= c.partition_every_ms && ms < c.load_ms {
            let k = ms / c.partition_every_ms;
            let phase = ms % c.partition_every_ms;
            let before = std::mem::take(&mut self.sim.partitioned);
            if phase < c.partition_for_ms {
                self.sim.partitioned.insert(1 + (k % 3) as u32);
            }
            self.heal(&before);
        }
        if c.breaker_every_ms > 0 && ms >= c.breaker_every_ms {
            let open = ms % c.breaker_every_ms < c.breaker_for_ms;
            let was = self.sup.breaker_open.swap(open, Ordering::AcqRel);
            if open && !was {
                self.firewall.breaker_trips += 1;
            }
        }
    }

    /// Committed batch `seq` from the publisher, or from any replica that still holds it (the
    /// publisher may itself have caught up by checkpoint and not hold every batch).
    fn batch_any(sim: &Sim, seq: u64) -> Option<&(BatchHeader, BatchBody, Qc)> {
        sim.replicas.iter().find_map(|r| r.batch(seq))
    }

    /// Gateway hand-off: take the publisher's new LOCALLY_FINAL receipts before the replica
    /// prunes them, and record per-batch commit latency.
    fn take_receipts(&mut self) {
        let r0 = &self.sim.replicas[0];
        let pruned = r0.receipts_released - r0.receipts.len() as u64;
        if self.receipts_taken < pruned {
            self.violations.receipts_lost += pruned - self.receipts_taken;
            self.receipts_taken = pruned;
        }
        let start = (self.receipts_taken - pruned) as usize;
        let mut last_seq = self.recent_receipts.back().map_or(0, |r| r.batch_seq);
        for r in &r0.receipts[start..] {
            if r.batch_seq != last_seq {
                last_seq = r.batch_seq;
                if let Some((h, _, _)) = r0.batch(r.batch_seq) {
                    self.hot
                        .commit_latency_ns
                        .record(r.local_commit_time_ns.saturating_sub(h.batch_time_ns));
                    self.gateway.on_batch_time(h.batch_time_ns);
                }
            }
            self.gateway.record(r);
            self.awaiting_global.push_back(r.clone());
            self.recent_receipts.push_back(r.clone());
        }
        self.receipts_taken = r0.receipts_released;
        self.gateway_peak = self.gateway_peak.max(self.gateway.len());
        while self.recent_receipts.len() > RECENT_RECEIPTS {
            self.recent_receipts.pop_front();
        }
    }

    /// Replay newly committed batches from the publisher (replica 0) into the follower and feed
    /// the window controller.
    fn follow(&mut self, now: u64) {
        let backlog = self.pending_accept.len() as u64;
        self.take_receipts();
        while let Some((h, body, _)) = Self::batch_any(&self.sim, self.followed + 1) {
            if h.batch_seq != self.followed + 1 {
                self.violations.batch_seq_gap += 1;
            }
            self.hot.seq_requests.add(body.requests.len() as u64);
            self.hot
                .seq_skipped
                .add(body.skipped.iter().filter(|&&k| k).count() as u64);
            // The harness's own bookkeeping of the bridge, independent of the engine's mapping.
            let mut registering = Vec::new();
            for d in &body.deposits {
                if let Some(r) = &d.register {
                    self.registrations.processed += 1;
                    if !self.expect_bound(&d.account, r.handle, &r.sig) {
                        self.registrations.refused += 1;
                        continue;
                    }
                    self.registrations.bound += 1;
                    self.accounts.push(d.account);
                    self.exit_accounts.push((r.handle, d.account));
                    for i in 0..ASSETS.len() {
                        let m = self.held.remove(&(d.account, i)).unwrap_or(0);
                        self.unclaimed[i] -= m;
                        self.credited[i] += m;
                        self.registrations.moved[i] += m;
                    }
                    registering.push((d.account, r.handle));
                    continue;
                }
                let asset = ASSETS.iter().position(|&a| token_address(a) == d.token);
                let bound = self.accounts.contains(&d.account)
                    && asset.is_some_and(|i| d.domain == domain_of(ASSETS[i]));
                match asset {
                    Some(i) if bound => self.credited[i] += d.amount,
                    Some(i) => {
                        self.unclaimed[i] += d.amount;
                        *self.held.entry((d.account, i)).or_default() += d.amount;
                    }
                    None => {}
                }
            }
            let registered_before = self.follower.registered().len();
            // Provisioning records: each one the harness expects, consumed once, never before its
            // activation batch.
            let mut provisioning = Vec::new();
            for c in &body.config {
                self.config.consumed += 1;
                match self.config_expect.remove(&c.proposal_id) {
                    Some((at, creates)) if at <= h.batch_seq => {
                        self.config.max_delay_batches =
                            self.config.max_delay_batches.max(h.batch_seq - at);
                        provisioning.push((c.proposal_id, c.provision.account, creates));
                    }
                    _ => self.violations.config_mismatch += 1,
                }
            }
            let (outcomes, verdicts) = ff_replica::bridge::execute_body_with_verdicts(
                &mut self.follower,
                body,
                h.batch_time_ns,
                self.memo.as_deref(),
            );
            for (id, account, creates) in provisioning {
                let rec = self
                    .follower
                    .provisioned()
                    .iter()
                    .find(|p| p.proposal_id == id);
                let created = rec.is_some_and(|p| p.refused.is_none());
                if rec.is_none() || created != creates || !self.follower.account_exists(account) {
                    self.violations.config_mismatch += 1;
                }
                if created {
                    self.config.accounts_created += 1;
                } else {
                    self.config.refused += 1;
                }
            }
            // Registrations bound exactly the ones the harness expects, and left nothing held at
            // the registered addresses.
            if self.follower.registered().len() != registered_before + registering.len()
                || registering.iter().any(|&(from, handle)| {
                    self.follower.account_of_address(&from) != Some(handle)
                        || ASSETS
                            .iter()
                            .any(|&a| self.follower.unclaimed_of(&from, a) != 0)
                })
            {
                self.violations.registration_mismatch += 1;
            }
            // Forced entries run before the requests, so their withdrawals come first in the
            // withdrawal chain.
            let mut pending_since: Option<u64> = None;
            for (f, &v) in body.forced.iter().zip(&verdicts) {
                let expect = self.forced_expect.remove(&f.entry.index);
                if v != f.verdict || expect.is_some_and(|x| x != f.verdict) {
                    self.violations.forced_verdict_mismatch += 1;
                }
                self.forced.processed += 1;
                let wait_ms = h.batch_time_ns.saturating_sub(f.entry.queued_at_ns) / MS;
                self.forced.max_wait_ms = self.forced.max_wait_ms.max(wait_ms);
                pending_since = Some(
                    pending_since.map_or(f.entry.queued_at_ns, |t| t.min(f.entry.queued_at_ns)),
                );
                if f.verdict == FORCED_APPLIED {
                    self.forced.applied += 1;
                } else {
                    self.forced.invalid += 1;
                }
                if let (FORCED_APPLIED, Some(r)) = (f.verdict, &f.request) {
                    if r.req.kind == Kind::Withdraw {
                        let (i, w) = withdrawal_of(&r.req);
                        self.withdrawn[i] += w.amount;
                        self.withdrawals += 1;
                        self.open_withdrawals.push_back((h.batch_seq, i, w));
                    }
                }
                self.open_forced.push_back((h.batch_seq, *f));
            }
            for (r, o) in body.requests.iter().zip(&outcomes) {
                if o.status == Status::Withdrawn {
                    let (i, w) = withdrawal_of(&r.req);
                    self.withdrawn[i] += w.amount;
                    self.withdrawals += 1;
                    self.open_withdrawals.push_back((h.batch_seq, i, w));
                }
            }
            for ((r, &skip), o) in body.requests.iter().zip(&body.skipped).zip(outcomes) {
                let v = ff_replica::replica::verdict_with(
                    r,
                    skip,
                    h.batch_time_ns,
                    self.memo.as_deref(),
                );
                self.clients.observe(&r.req, &o);
                let key = match o.status {
                    Status::Rejected(why) => format!("{v:?}/Rejected({why:?})"),
                    _ => format!("{v:?}/ok"),
                };
                *self.outcomes.entry(key).or_default() += 1;
                if v == Verdict::Valid && o.status == Status::Rejected(RejectReason::Nonce) {
                    self.nonce_rejects += 1;
                    let t = r.req.trader_handle as usize;
                    if t < self.resync.len() {
                        self.resync[t] = true;
                    }
                }
                let t = r.req.trader_handle as usize;
                if let Some(n) = self.in_flight.get_mut(t) {
                    *n = n.saturating_sub(1);
                    self.progress_at[t] = self.sim.now;
                    self.retried[t] = false;
                }
            }
            let p = self.follower.journal.producer_idx();
            self.follower.journal.commit_to(p);
            self.follower_roots.push(self.follower.state_root());
            debug_assert_eq!(self.follower_roots.last_seq(), h.batch_seq);
            self.committed_requests += body.requests.len() as u64;
            let (seq, count, bt) = (h.batch_seq, h.request_count as u64, h.batch_time_ns);
            self.followed = seq;
            for (i, &a) in ASSETS.iter().enumerate() {
                // The book's total includes deposits it holds unclaimed.
                let expected = self.genesis_totals[i] + self.credited[i] + self.unclaimed[i]
                    - self.withdrawn[i];
                if self.follower.total(a) != expected {
                    self.violations.conservation += 1;
                }
            }
            self.open_transitions += count;
            self.open_since.get_or_insert(bt);
            if let Some(c) = self.wc.on_batch(seq, count, bt, pending_since, backlog) {
                self.close_window(c, now);
            }
        }
        if let Some(c) = self.wc.on_tick(now) {
            self.close_window(c, now);
        }
    }

    fn close_window(&mut self, c: ClosedWindow, now: u64) {
        self.open_transitions = 0;
        self.open_since = None;
        if c.closed_ns.saturating_sub(c.opened_ns) > self.cfg.window.t_max_ns + MS {
            self.violations.window_over_t_max += 1;
        }
        let genesis = self.genesis_root;
        let roots = &self.follower_roots;
        let root_at = |s: u64| {
            if s == 0 {
                Some(genesis)
            } else {
                roots.get(s)
            }
        };
        let (Some(sigma_prev), Some(sigma_next)) =
            (root_at(c.first_batch_seq - 1), root_at(c.last_batch_seq))
        else {
            self.violations.batch_seq_gap += 1;
            return;
        };
        let Some((last_header, _, _)) = Self::batch_any(&self.sim, c.last_batch_seq) else {
            self.violations.batch_seq_gap += 1;
            return;
        };
        let entries = exit_entries(&self.follower, &self.exit_accounts);
        let tree = ExitTree::build(entries.clone());
        let sample = (c.window_id % TRADERS as u64) as u32 + 1;
        let idx = tree
            .find(&account_address(sample), &token_address(1), domain_of(1))
            .expect("sampled account present");
        let e = entries
            .iter()
            .find(|e| e.account == account_address(sample) && e.token == token_address(1))
            .expect("entry");
        if !exit_tree::verify(&tree.root(), leaf(e), &tree.proof(idx)) {
            self.violations.exit_proof_failed += 1;
        }
        // Bridge checks the verifier makes: the consumed deposit head is on the L1 chain, and the
        // withdrawal head folds from the last window's over exactly this window's payouts.
        let bridge = self.follower.bridge();
        if self.l1.head_at(bridge.deposits_consumed) != Some(bridge.deposit_head) {
            self.violations.deposit_chain_mismatch += 1;
        }
        let mut payouts = vec![0u128; ASSETS.len()];
        let mut paid_list = Vec::new();
        let mut wh = self.window_withdrawal_head;
        while self
            .open_withdrawals
            .front()
            .is_some_and(|x| x.0 <= c.last_batch_seq)
        {
            let (_, i, w) = self.open_withdrawals.pop_front().expect("front");
            payouts[i] += w.amount;
            wh = withdrawal_next(&wh, &w);
            paid_list.push(w);
        }
        if wh != bridge.withdrawal_head {
            self.violations.withdrawal_chain_mismatch += 1;
        }
        self.window_withdrawal_head = bridge.withdrawal_head;
        // Forced coverage as the verifier recomputes it: the window's entries must be the next
        // ones in its queue, in order; the hash folds each digest with its verdict from zero.
        let mut forced_covered = [0u8; 32];
        let mut forced_processed = 0u64;
        let mut verdict_list = Vec::new();
        while self
            .open_forced
            .front()
            .is_some_and(|x| x.0 <= c.last_batch_seq)
        {
            let (_, f) = self.open_forced.pop_front().expect("front");
            let expect = self.forced_closed_front + 1;
            if f.entry.index != expect
                || self.l1.forced_entry(expect).map(|e| e.digest) != Some(f.entry.digest)
            {
                self.violations.forced_chain_mismatch += 1;
            }
            self.forced_closed_front = f.entry.index;
            forced_covered = forced_next(&forced_covered, &f.entry.digest, f.verdict);
            forced_processed += 1;
            verdict_list.push(f.verdict);
        }
        if self.forced_closed_front != bridge.forced_processed {
            self.violations.forced_chain_mismatch += 1;
        }
        self.window_forced.insert(c.window_id, forced_processed);
        if self.cfg.trace_l1 {
            self.trace_window.insert(
                c.window_id,
                (
                    paid_list.clone(),
                    verdict_list.clone(),
                    bridge.deposits_consumed,
                ),
            );
        }
        let pi = PublicInputs {
            chain_id: CHAIN_ID,
            verifier: self.verifier,
            window_id: c.window_id,
            first_batch_seq: c.first_batch_seq,
            last_batch_seq: c.last_batch_seq,
            sigma_prev,
            sigma_next,
            batch_chain_commitment: last_header.batch_chain_commitment,
            deposit_chain_head: bridge.deposit_head,
            withdrawal_chain_head: bridge.withdrawal_head,
            exit_root: tree.root(),
            domain_totals: ASSETS.iter().map(|&a| self.follower.total(a)).collect(),
            forced_covered,
            forced_processed,
        };
        self.window_payouts
            .insert(c.window_id, (pi.domain_totals.clone(), payouts));
        self.exits
            .closed(c.window_id, c.last_batch_seq, pi.hash(), tree);
        // Roots older than this window are no longer needed for public inputs; keep a margin
        // for the cross-replica root check of lagging replicas.
        self.follower_roots.prune_through(
            c.last_batch_seq.min(
                self.follower_roots
                    .last_seq()
                    .saturating_sub(FOLLOWER_ROOTS_KEPT),
            ),
        );
        self.windows_total += 1;
        self.windows_by_reason[match c.reason {
            CloseReason::Count => 0,
            CloseReason::Time => 1,
            CloseReason::ForcedAge => 2,
        }] += 1;
        self.windows.push_back(WindowRow {
            window_id: c.window_id,
            reason: format!("{:?}", c.reason),
            transitions: c.transitions,
            first_batch_seq: c.first_batch_seq,
            last_batch_seq: c.last_batch_seq,
            opened_ns: c.opened_ns,
            closed_ns: c.closed_ns,
            pi_hash: hex(&pi.hash()),
            exit_root: hex(&pi.exit_root),
            cert_signers: 0,
            accepted_ns: None,
            l1_tx: None,
        });
        while self.windows.len() > WINDOWS_KEPT {
            self.windows.pop_front();
        }
        // The replicas check the follower's public inputs against their own state and sign;
        // the certificate goes to L1 once 2f+1 have signed (`collect_certs`).
        self.awaiting_cert.push_back(AwaitingCert {
            pi,
            verdicts: verdict_list,
            paid: paid_list,
            sigs: Vec::new(),
            answered: [false; 4],
        });
        self.collect_certs(now);
    }

    /// Asks each replica that has not answered yet to attest the oldest waiting windows, in
    /// window order. A window goes to the modeled L1 once 2f+1 replicas have signed it.
    fn collect_certs(&mut self, now: u64) {
        while let Some(w) = self.awaiting_cert.front_mut() {
            for (i, r) in self.sim.replicas.iter_mut().enumerate() {
                if w.answered[i] || w.sigs.len() >= 3 {
                    continue;
                }
                match r.attest_window(&w.pi) {
                    Ok(sig) => {
                        // What the replica would propose itself is what the follower built.
                        let own = r.propose_window(
                            w.pi.window_id,
                            w.pi.first_batch_seq,
                            w.pi.last_batch_seq,
                        );
                        if !own.is_ok_and(|p| {
                            p.pi == w.pi
                                && p.forced_verdicts == w.verdicts
                                && p.withdrawals == w.paid
                        }) {
                            self.violations.window_proposal_mismatch += 1;
                        }
                        w.sigs.push(sig);
                        w.answered[i] = true;
                    }
                    Err(Refusal::NotYet) => {}
                    Err(Refusal::Unavailable) => {
                        self.attest_abstained += 1;
                        w.answered[i] = true;
                    }
                    Err(_) => {
                        self.violations.window_attest_refused += 1;
                        w.answered[i] = true;
                    }
                }
            }
            if w.sigs.len() < 3 {
                if w.answered.iter().all(|&a| a) {
                    self.violations.window_quorum_missed += 1;
                    self.awaiting_cert.pop_front();
                    continue;
                }
                return;
            }
            let w = self.awaiting_cert.pop_front().expect("front");
            let signers = match verify_cert(&w.pi, &w.sigs, &self.settle_members, 1) {
                Ok(n) => n,
                Err(_) => {
                    self.violations.cert_rejected += 1;
                    0
                }
            };
            if let Some(row) = self
                .windows
                .iter_mut()
                .rev()
                .find(|r| r.window_id == w.pi.window_id)
            {
                row.cert_signers = signers;
            }
            if signers > 0 && self.cfg.trace_l1 {
                self.trace_cert
                    .insert(w.pi.window_id, (w.pi.clone(), w.sigs.clone()));
            }
            if signers > 0 {
                self.pending_accept
                    .push_back((now + self.cfg.l1_delay_ms * MS, w.pi.window_id));
            }
        }
    }

    fn accept_windows(&mut self, now: u64) {
        while self.pending_accept.front().is_some_and(|(t, _)| *t <= now) {
            let (_, id) = self.pending_accept.pop_front().expect("front");
            let Some(w) = self.windows.iter_mut().rev().find(|w| w.window_id == id) else {
                continue;
            };
            self.windows_accepted += 1;
            if let Some((totals, payouts)) = self.window_payouts.remove(&id) {
                for i in 0..ASSETS.len() {
                    if totals[i] + payouts[i] > self.reserves[i] {
                        self.violations.reserves_short += 1;
                    }
                    self.reserves[i] = self.reserves[i].saturating_sub(payouts[i]);
                    self.paid[i] += payouts[i];
                }
            }
            // Forced inclusion as the verifier checks it at acceptance: the front moves past what
            // the window covered, and nothing left behind may be older than T_inc.
            self.forced_front += self.window_forced.remove(&id).unwrap_or(0);
            self.forced.covered_on_l1 = self.forced_front;
            // The verifier counts an entry against its sender's cap until a window covers it.
            let front = self.forced_front;
            for p in self.forced_pending.iter_mut() {
                if p.is_some_and(|i| i <= front) {
                    *p = None;
                }
            }
            if let Some(e) = self.l1.forced_entry(self.forced_front + 1) {
                if e.queued_at_ns + T_INC_NS < now {
                    self.violations.forced_stale += 1;
                }
            }
            if self.cfg.trace_l1 {
                let (paid, verdicts, consumed) = self.trace_window.remove(&id).unwrap_or_default();
                if let Some((pi, sigs)) = self.trace_cert.remove(&id) {
                    let ev = trace_window_event(
                        now,
                        &pi,
                        &sigs,
                        &paid,
                        &verdicts,
                        json!({
                            "forced_front": self.forced_front,
                            "reserves": self.reserves.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
                            "deposits_consumed": consumed,
                        }),
                    );
                    self.trace.push(ev);
                }
            }
            let tx = keccak(&[b"ff-local-l1-tx", &w.window_id.to_be_bytes()]);
            w.accepted_ns = Some(now);
            w.l1_tx = Some(hex(&tx));
            self.exits.accepted(w.window_id, tx);
            self.accepted_upto = w.last_batch_seq;
            let g = Global {
                l1_chain_id: CHAIN_ID,
                l1_tx_hash: tx,
                proof_window_id: w.window_id,
            };
            self.gateway.upgrade_through(w.last_batch_seq, g);
            while self
                .awaiting_global
                .front()
                .is_some_and(|r| r.batch_seq <= self.accepted_upto)
            {
                let mut r = self.awaiting_global.pop_front().expect("front");
                r.upgrade(g);
                self.receipts_global += 1;
            }
            let upto = self.accepted_upto;
            for r in self.recent_receipts.iter_mut().rev() {
                if r.batch_seq > upto {
                    continue;
                }
                if r.finality == Finality::GloballyFinal {
                    break;
                }
                r.upgrade(g);
            }
        }
        // No receipt may be globally final beyond the last accepted window.
        if self
            .awaiting_global
            .front()
            .is_some_and(|r| r.finality == Finality::GloballyFinal)
        {
            self.violations.premature_global_finality += 1;
        }
    }

    /// Incremental safety checks: committed headers and state roots agree across replicas, and
    /// the follower reaches the same roots.
    fn check_safety(&mut self) {
        let n = self.sim.replicas.len();
        for r in 1..n {
            let (r0, rr) = (&self.sim.replicas[0], &self.sim.replicas[r]);
            // Compare every batch both still hold; batches pruned on either side before they
            // could be compared are counted, not silently skipped.
            let from = self.checked_log[r] + 1;
            let lo = from.max(r0.log_base() + 1).max(rr.log_base() + 1);
            let hi = r0.committed_seq().min(rr.committed_seq());
            if lo > from && hi >= lo {
                self.unchecked_batches += lo - from;
            }
            for seq in lo..=hi {
                let a = r0.batch(seq).map(|b| b.0.hash());
                if a != rr.batch(seq).map(|b| b.0.hash()) {
                    self.violations.log_divergence += 1;
                }
            }
            if hi >= lo {
                self.checked_log[r] = hi;
            }
        }
        for r in 0..n {
            let roots = &self.sim.replicas[r].roots;
            let mut i = roots.partition_point(|(s, _)| *s <= self.checked_roots[r]);
            let mut last = self.checked_roots[r];
            while i < roots.len() {
                let (seq, root) = roots[i];
                if seq > self.follower_roots.last_seq() {
                    break;
                }
                let Some(want) = self.follower_roots.get(seq) else {
                    // The follower already dropped this root (a replica caught up very late).
                    self.unchecked_batches += 1;
                    last = seq;
                    i += 1;
                    continue;
                };
                if root != want {
                    if r == 0 {
                        self.violations.follower_root_mismatch += 1;
                    } else {
                        self.violations.root_divergence += 1;
                    }
                }
                last = seq;
                i += 1;
            }
            self.checked_roots[r] = last;
            self.violations.revert_root_mismatch = self
                .sim
                .replicas
                .iter()
                .map(|r| r.revert_root_mismatches)
                .sum();
        }
    }

    /// Advance one virtual millisecond.
    pub fn step(&mut self) {
        let ms = self.elapsed_ms;
        let now = self.sim.now;
        self.faults(ms);
        if ms % 50 == 0 {
            self.refresh_verdicts(now);
        }
        if ms % 5 == 0 {
            let coin = self.rng.next();
            self.clients.drift(coin);
        }
        if ms < self.cfg.load_ms {
            self.ingress_ms(now);
            let every = self.cfg.bridge.deposit_every_ms;
            if every > 0 && ms % every == 0 {
                self.l1_deposit(now);
            }
            let every = self.cfg.bridge.forced_every_ms;
            if every > 0 && ms % every == 0 {
                self.l1_forced(now);
            }
            if self.cfg.bridge.deposit_every_ms > 0 {
                if ms == PROVISION_AT_MS {
                    self.offer_provisioning();
                }
                if ms == PROVISION_AT_MS + REFETCH_AFTER_MS {
                    self.refetch();
                }
                self.l1_register(ms, now);
            }
        } else if ms == self.cfg.load_ms {
            // Drain: release held requests now so the mempool can empty.
            while let Some((_, s)) = self.delayed.pop_front() {
                self.submit(s);
            }
            let before = std::mem::take(&mut self.sim.partitioned);
            self.heal(&before);
        }
        if let Some(m) = &self.memo {
            m.prefill_requests(&self.to_verify, self.cfg.verify_threads);
            self.to_verify.clear();
        }
        self.sim.run_until(now + MS, 250_000);
        let now = self.sim.now;
        self.follow(now);
        self.collect_certs(now);
        self.accept_windows(now);
        if ms % 100 == 0 {
            self.check_safety();
        }
        if self.committed_requests != self.last_commit.1 {
            self.last_commit = (ms, self.committed_requests);
        } else if ms < self.cfg.load_ms && ms - self.last_commit.0 >= STALL_MS {
            self.violations.liveness_stall += 1;
            self.last_commit.0 = ms;
        }
        if ms % 1_000 == 0 {
            if let Some(rss) = rss_bytes() {
                self.rss_samples.push((ms, rss));
            }
        }
        self.elapsed_ms += 1;
    }

    /// Everything a replay against the contracts needs, when the run was made with `trace_l1`:
    /// the deployment (chain, verifier address, replica keys' addresses, genesis Σ and exit root,
    /// T_inc, domains and tokens, the genesis deposits) and every L1 action in order, each
    /// window with the state the soak's own model of the verifier reached after accepting it.
    /// `exit` is the exit tree of the last accepted window, every leaf with its Merkle path:
    /// what clients would have cached for an Exit Mode drill.
    pub fn l1_trace(&self) -> Value {
        json!({
            "format": "ff-soak-l1-trace/v1",
            "seed": self.cfg.seed, "load_ms": self.cfg.load_ms,
            "chain_id": CHAIN_ID, "verifier": hex(&self.verifier),
            "replicas": self.settle_members.iter().map(|a| hex(a)).collect::<Vec<_>>(),
            "sigma0": hex(&self.genesis_root), "exit_root0": hex(&self.genesis_exit_root),
            "t_inc_s": T_INC_NS / 1_000_000_000,
            "domains": ASSETS.iter().map(|&a| json!({
                "domain": domain_of(a), "token": hex(&token_address(a)),
            })).collect::<Vec<_>>(),
            "genesis_deposits": genesis_deposits(self.forced_pending.len() as u32)
                .iter()
                .take(self.genesis_deposit_count as usize)
                .map(|d| json!({
                    "account": hex(&d.account), "domain": d.domain, "amount": d.amount.to_string(),
                }))
                .collect::<Vec<_>>(),
            "events": self.trace,
            "exit": self.exits.latest_accepted().map(|w| json!({
                "window_id": w.window_id,
                "exit_root": hex(&w.tree.root()),
                "entries": w.tree.entries.iter().enumerate().map(|(i, e)| json!({
                    "account": hex(&e.account), "asset": hex(&e.token), "domain": e.domain,
                    "available": e.available.to_string(), "locked": e.locked.to_string(),
                    "proof": w.tree.proof(i).iter().map(|h| hex(h)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })),
        })
    }

    pub fn done(&self) -> bool {
        self.elapsed_ms >= self.cfg.load_ms + self.cfg.drain_ms
    }

    pub fn run(&mut self) -> Report {
        while !self.done() {
            self.step();
        }
        self.check_safety();
        self.check_bridge_accounting();
        self.report()
    }

    /// A deposit lands on the modeled L1 from a random trader (1 in 16 from an address no account
    /// is bound to: a stranger's, held unclaimed for good, or a late account owner's, held until
    /// they register).
    fn l1_deposit(&mut self, now: u64) {
        let t = 1 + (self.rng.next() % u64::from(TRADERS)) as u32;
        let i = (self.rng.next() % ASSETS.len() as u64) as usize;
        let amount = u128::from(1 + self.rng.next() % if i == 0 { 100 } else { 100_000 });
        let from = if self.rng.next() % 16 == 0 {
            let k = (self.rng.next() % (1 + self.late.len() as u64)) as usize;
            k.checked_sub(1).map_or(UNBOUND_ADDRESS, |k| self.late[k].1)
        } else {
            self.accounts[t as usize - 1]
        };
        let d = self.l1.deposit(
            now,
            from,
            token_address(ASSETS[i]),
            domain_of(ASSETS[i]),
            amount,
        );
        if self.cfg.trace_l1 {
            self.trace.push(json!({
                "kind": "deposit", "t_ns": now, "id": d.id, "account": hex(&d.account),
                "domain": d.domain, "amount": d.amount.to_string(),
            }));
        }
        self.reserves[i] += amount;
    }

    /// The control plane's approved provisioning records reach every replica: one per late
    /// account (2 of 3 ops signatures), one for an existing trader (signed, consumed without
    /// effect) and one under-signed (refused by every replica, never consumed).
    fn offer_provisioning(&mut self) {
        let at = self.followed + PROVISION_LEAD_BATCHES;
        let make = |id: u64, account: u32, signers: &[u8]| {
            let provision = ff_book::governed::AccountProvision {
                tenant: 1,
                account,
                limits: LATE_LIMITS,
                invite_key: invite_key(account).verifying_key().to_bytes(),
            };
            let digest = ff_book::governed::proposal_digest(id, at, &provision);
            ff_replica::config::SignedBookConfig {
                proposal_id: id,
                activate_at_batch: at,
                provision,
                signatures: signers
                    .iter()
                    .map(|&i| {
                        use ed25519_dalek::Signer;
                        (i, ops_key(i).sign(&digest).to_bytes())
                    })
                    .collect(),
            }
        };
        let mut records = Vec::new();
        for (k, &(h, _)) in self.late.iter().enumerate() {
            records.push((make(1 + k as u64, h, &[0, 2]), true, true));
        }
        let n = self.late.len() as u64;
        records.push((make(n + 1, 1, &[1, 2]), true, false));
        records.push((make(n + 2, self.late[0].0 + 10, &[1]), false, false));
        // The approved records reach replicas 0-2 through the replica feed's wire format, as
        // their fetchers would take them. Replica 3's feed lies first (an altered record): it
        // takes nothing and fetches again later. The under-signed record never reaches the
        // feed; an operator offers it by hand, and every replica refuses it.
        let approved: Vec<_> = records
            .iter()
            .filter(|r| r.1)
            .map(|r| r.0.clone())
            .collect();
        let feed = serde_json::to_vec(&ff_config_feed::wire::encode_feed(&approved))
            .expect("serializable");
        let ops = ff_replica::config::OpsKeys {
            keys: (0..3).map(|i| ops_key(i).verifying_key()).collect(),
            threshold: OPS_THRESHOLD,
        };
        let fetched = ff_config_feed::wire::parse_feed(&feed)
            .ok()
            .and_then(|v| ff_config_feed::accept(&v, 0, &ops).ok());
        let mut lie = approved.clone();
        lie[0].provision.limits.max_order_qty += 1;
        if ff_config_feed::accept(&lie, 0, &ops).is_ok() {
            self.violations.config_mismatch += 1;
        }
        self.config.feed_refused += 1;
        self.feed_retry = Some(approved);
        let Some(fetched) = fetched else {
            self.violations.config_mismatch += 1;
            return;
        };
        for (c, accepted, creates) in records {
            self.config.offered += 1;
            let mut held = 0;
            for r in self.sim.replicas.iter_mut().take(3) {
                if accepted {
                    if fetched.iter().any(|f| f.proposal_id == c.proposal_id) {
                        held += ff_config_feed::deliver(r, vec![c.clone()]) as u32;
                    }
                } else {
                    held += u32::from(r.offer_config(c.clone()));
                }
            }
            if !accepted {
                held += u32::from(self.sim.replicas[3].offer_config(c.clone()));
            }
            match (accepted, held) {
                (true, 3) => {
                    self.config_expect
                        .insert(c.proposal_id, (c.activate_at_batch, creates));
                }
                (false, 0) => self.config.offers_refused += 1,
                _ => self.violations.config_mismatch += 1,
            }
        }
    }

    /// Replica 3 fetches again, from an honest feed this time.
    fn refetch(&mut self) {
        let Some(approved) = self.feed_retry.take() else {
            return;
        };
        let ops = ff_replica::config::OpsKeys {
            keys: (0..3).map(|i| ops_key(i).verifying_key()).collect(),
            threshold: OPS_THRESHOLD,
        };
        let feed = serde_json::to_vec(&ff_config_feed::wire::encode_feed(&approved))
            .expect("serializable");
        match ff_config_feed::wire::parse_feed(&feed)
            .ok()
            .and_then(|v| ff_config_feed::accept(&v, 0, &ops).ok())
        {
            Some(v) => {
                let n = v.len();
                // Records already consumed are not held again.
                let held = ff_config_feed::deliver(&mut self.sim.replicas[3], v);
                self.config.refetched = held as u64;
                if held > n {
                    self.violations.config_mismatch += 1;
                }
            }
            None => self.violations.config_mismatch += 1,
        }
    }

    /// Registrations of [`REGISTER_PLAN`] due at load ms `ms` go to the modeled L1.
    fn l1_register(&mut self, ms: u64, now: u64) {
        for &(at, k, attempt) in &REGISTER_PLAN {
            let Some(&(handle, owner)) = self.late.get(k as usize) else {
                continue;
            };
            if at != ms {
                continue;
            }
            let (from, handle) = match attempt {
                Attempt::Own | Attempt::Repeat => (owner, handle),
                Attempt::Copied => (UNBOUND_ADDRESS, handle),
                Attempt::BoundAddress => (self.late[0].1, handle),
            };
            // A copied registration carries the owner's signature; the others are signed for
            // their own sender (as an owner holding the invite key would).
            let signer = if attempt == Attempt::Copied {
                owner
            } else {
                from
            };
            let sig = registration_sig(handle, &signer);
            let d = self.l1.register(now, from, handle, sig);
            self.registrations.sent += 1;
            if self.cfg.trace_l1 {
                self.trace.push(json!({
                    "kind": "register", "t_ns": now, "id": d.id, "account": hex(&from),
                    "handle": handle, "sig": hex(&sig), "owner": attempt == Attempt::Own,
                }));
            }
        }
    }

    /// Whether the book should bind `from` to `handle`, by the harness's own rules: a late
    /// account already provisioned and not yet bound, an address not yet bound, and that
    /// account's invite signature for that address.
    fn expect_bound(&self, from: &Address, handle: u32, sig: &[u8; 64]) -> bool {
        self.late.iter().any(|&(h, _)| h == handle)
            && self.follower.account_exists(handle)
            && !self.exit_accounts.iter().any(|&(h, _)| h == handle)
            && !self.accounts.contains(from)
            && *sig == registration_sig(handle, from)
    }

    /// A forced-only account with nothing pending queues a forced entry on the modeled L1 and
    /// (usually) hands its signed request to every replica. The mix covers both verdicts:
    /// withdrawals the book carries out (APPLIED); cancels of an unknown order, bad signatures,
    /// a withdrawal queued as a cancel, and entries whose request is never handed over (INVALID).
    fn l1_forced(&mut self, now: u64) {
        let n = self.forced_pending.len() as u64;
        if n == 0 {
            return;
        }
        let start = self.forced_rng.next() % n;
        let Some(k) = (0..n)
            .map(|i| ((start + i) % n) as usize)
            .find(|&k| self.forced_pending[k].is_none())
        else {
            return;
        };
        let handle = TRADERS + 1 + k as u32;
        let roll = self.forced_rng.next() % 100;
        let asset = (self.forced_rng.next() % ASSETS.len() as u64) as usize;
        let qty = 1 + self.forced_rng.next() % if asset == 0 { 50 } else { 5_000 };
        let cancel = (70..80).contains(&roll);
        let req = Request {
            trader_handle: handle,
            nonce: self.follower.nonce(handle),
            market_id: 0,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: if cancel { Kind::Cancel } else { Kind::Withdraw },
            price_ticks: if cancel {
                1_100
            } else {
                u64::from(ASSETS[asset])
            },
            qty: if cancel { 1 } else { qty },
            client_ref: u64::MAX - self.forced_rng.next() % 1_000,
            // A forced request is held to its expiry only; far enough for the queue to reach it.
            expires_at_ns: now + 3_600_000 * MS,
        };
        let mut signed = SignedRequest::sign(req, &trader_key(handle));
        let (l1_kind, publish, expect) = match roll {
            0..=69 => (FORCED_KIND_WITHDRAW, true, FORCED_APPLIED),
            70..=79 => (FORCED_KIND_CANCEL, true, FORCED_INVALID),
            80..=87 => {
                signed.signature[11] ^= 1;
                (FORCED_KIND_WITHDRAW, true, FORCED_INVALID)
            }
            88..=93 => (FORCED_KIND_CANCEL, true, FORCED_INVALID), // a withdrawal queued as a cancel
            _ => (FORCED_KIND_WITHDRAW, false, FORCED_INVALID),
        };
        let e = self.l1.enqueue_forced(now, signed.req.digest(), l1_kind);
        if self.cfg.trace_l1 {
            self.trace.push(json!({
                "kind": "forced", "t_ns": now, "index": e.index,
                "from": hex(&account_address(handle)), "digest": hex(&e.digest), "l1_kind": e.kind,
            }));
        }
        if publish {
            for r in self.sim.replicas.iter_mut() {
                r.offer_forced(signed);
            }
        } else {
            self.forced.unpublished += 1;
        }
        self.forced.queued += 1;
        self.forced_pending[k] = Some(e.index);
        self.forced_expect.insert(e.index, expect);
    }

    /// End of run: what the bridge holds equals what the book holds (balances and deposits held
    /// unclaimed), plus withdrawals debited but not yet paid out (their windows not yet accepted).
    /// Deposits still waiting for confirmations count as not yet consumed.
    fn check_bridge_accounting(&mut self) {
        // Every offered record was consumed once its activation passed by the leaders' grace.
        let overdue = self
            .config_expect
            .values()
            .any(|&(at, _)| self.followed > at + ff_replica::config::CONFIG_GRACE_BATCHES + 4);
        if overdue {
            self.violations.config_mismatch += 1;
        }
        let consumed = self.follower.bridge().deposits_consumed;
        let mut waiting = vec![0u128; ASSETS.len()];
        for id in consumed + 1..=self.l1.count() {
            if let Some(d) = self.l1.confirmed_deposit(id, u64::MAX) {
                if let Some(i) = ASSETS.iter().position(|&a| token_address(a) == d.token) {
                    waiting[i] += d.amount;
                }
            }
        }
        for (i, &a) in ASSETS.iter().enumerate() {
            let unpaid = self.withdrawn[i] - self.paid[i];
            let expect = self.follower.total(a) + unpaid + waiting[i];
            if self.reserves[i] != expect {
                self.violations.bridge_accounting += 1;
            }
        }
    }

    fn commit_latencies(&self) -> (u64, u64, u64) {
        let h = self.hot.commit_latency_ns.summary();
        (h.p50, h.p99, h.max)
    }

    pub fn report(&mut self) -> Report {
        let (p50, p99, max) = self.commit_latencies();
        self.take_receipts();
        let global = self.receipts_global;
        let local = self.receipts_taken - global;
        let reasons = self.windows_by_reason;
        Report {
            config: self.cfg.clone(),
            wall_seconds_x1000: self.started.elapsed().as_millis() as u64,
            virtual_ms: self.elapsed_ms,
            submitted: self.submitted,
            committed_requests: self.committed_requests,
            mempool_left: self.sim.replicas.iter().map(|r| r.mempool_len()).collect(),
            committed_batches: self
                .sim
                .replicas
                .iter()
                .map(|r| r.committed_seq())
                .collect(),
            epochs: self.sim.replicas.iter().map(|r| r.epoch).collect(),
            state_transfers: self.sim.replicas.iter().map(|r| r.state_transfers).sum(),
            reverts: self.sim.replicas.iter().map(|r| r.reverts).sum(),
            messages_delivered: self.sim.delivered,
            messages_dropped: self.sim.dropped,
            firewall: self.firewall,
            nonce_rejects: self.nonce_rejects,
            client_timeouts: self.client_timeouts,
            client_retries: self.client_retries,
            gateway_duplicates: self.gateway.duplicates_answered,
            gateway_duplicates_by_id: self.gateway.duplicates_by_id,
            gateway_entries: self.gateway.len(),
            gateway_peak: self.gateway_peak,
            outcomes: self.outcomes.clone(),
            windows: self.windows_total,
            windows_by_reason: WindowReasons {
                count: reasons[0],
                time: reasons[1],
                forced_age: reasons[2],
            },
            windows_accepted: self.windows_accepted,
            receipts_locally_final: local,
            receipts_globally_final: global,
            checkpoint_transfers: self.sim.checkpoint_transfers,
            checkpoint_installs: self
                .sim
                .replicas
                .iter()
                .map(|r| r.checkpoint_installs)
                .collect(),
            unchecked_batches: self.unchecked_batches,
            window_signatures: self
                .sim
                .replicas
                .iter()
                .map(|r| r.attestor().map_or(0, |a| a.signatures))
                .collect(),
            window_attest_abstained: self.attest_abstained,
            bridge: BridgeReport {
                genesis_deposits: self.genesis_deposit_count,
                // Registrations share the deposit chain; they are counted on their own.
                deposits_on_l1: self.l1.count()
                    - self.genesis_deposit_count
                    - self.registrations.sent,
                deposits_consumed: self.follower.bridge().deposits_consumed
                    - self.genesis_deposit_count
                    - self.registrations.processed,
                credited: self.credited.clone(),
                unclaimed: self.unclaimed.clone(),
                withdrawals: self.withdrawals,
                forced: self.forced.clone(),
                registrations: self.registrations.clone(),
                config: self.config.clone(),
                withdrawn: self.withdrawn.clone(),
                paid_out: self.paid.clone(),
                reserves: self.reserves.clone(),
            },
            retained: self.sim.replicas.iter().map(|r| r.retained()).collect(),
            sim_commit_latency_us: [p50 / 1_000, p99 / 1_000, max / 1_000],
            rss_bytes: self.rss_samples.clone(),
            final_state_root: hex(&self.follower.state_root()),
            violations: self.violations,
        }
    }

    /// Synthetic soak account and token addresses, for exit-path lookups in tests and the dev API.
    pub fn account(a: u32) -> Address {
        account_address(a)
    }
    pub fn token(asset: u8) -> Address {
        token_address(asset)
    }

    /// DA mode 1 path for one account from the latest (or a given) accepted window.
    pub fn exit_path(
        &self,
        account: &Address,
        token: &Address,
        domain: u32,
        window_id: Option<u64>,
    ) -> Result<ExitPath, PathError> {
        self.exits.path(account, token, domain, window_id)
    }

    /// Exporter view of the hot-path counters (Arch §6.14), in the `ff_` namespace. Carries no
    /// `[TS]` value: thresholds, breaker ceilings and margins are never exported.
    pub fn telemetry(&self) -> Snapshot {
        let mut t = Snapshot::default();
        let v = self.table.stats();
        t.counter(
            "ff_verdict_reads_total",
            "Verdict table lookups on the admit path.",
            &v.reads,
        );
        t.counter(
            "ff_verdict_fresh_total",
            "Lookups that returned a fresh verdict.",
            &v.fresh,
        );
        t.counter(
            "ff_verdict_stale_total",
            "Lookups that found the key past its capture-anchored expiry (fail closed).",
            &v.stale,
        );
        t.counter(
            "ff_verdict_torn_total",
            "Lookups that gave up on a line under write after bounded retries (fail closed).",
            &v.torn,
        );
        t.counter(
            "ff_verdict_missing_total",
            "Lookups with no entry for the key.",
            &v.missing,
        );
        t.counter(
            "ff_verdict_writes_total",
            "Verdicts written by the sidecar writer.",
            &v.writes,
        );
        t.counter(
            "ff_verdict_write_rejected_total",
            "Verdict writes refused (expired on arrival or table full).",
            &v.write_rejected,
        );
        t.counter(
            "ff_seq_requests_total",
            "Committed requests.",
            &self.hot.seq_requests,
        );
        t.counter(
            "ff_seq_skipped_total",
            "Committed requests the sequencer skipped at the verify deadline.",
            &self.hot.seq_skipped,
        );
        t.histogram(
            "ff_commit_latency_ns",
            "Batch time to local commit on the publisher (simulated network).",
            &self.hot.commit_latency_ns,
        );
        let fw = &self.firewall;
        t.gauge(
            "ff_ingress_inspected_total",
            "Requests through ingress admission.",
            fw.inspected,
        );
        t.gauge("ff_ingress_forward_total", "Admitted directly.", fw.forward);
        t.gauge(
            "ff_ingress_fallback_total",
            "Admitted on the fallback path (no fresh verdict).",
            fw.fallback,
        );
        t.gauge("ff_ingress_delay_total", "Delayed.", fw.delay);
        t.gauge("ff_ingress_quarantine_total", "Quarantined.", fw.quarantine);
        t.gauge(
            "ff_breaker_trips_total",
            "Supervisory breaker trips.",
            fw.breaker_trips,
        );
        let r0 = &self.sim.replicas[0];
        t.gauge(
            "ff_committed_batch",
            "Publisher's committed batch sequence.",
            r0.committed_seq(),
        );
        t.gauge(
            "ff_mempool_requests",
            "Requests waiting in the publisher's mempool.",
            r0.mempool_len() as u64,
        );
        t.gauge(
            "ff_retained_batches",
            "Batches the publisher keeps behind its stable checkpoint.",
            r0.retained()[0] as u64,
        );
        t.gauge(
            "ff_unspent_requests",
            "Committed requests rejected ahead of their account's nonce, still tracked for replay.",
            r0.retained()[6] as u64,
        );
        t.gauge(
            "ff_state_transfers_total",
            "Batches replicas applied through sync.",
            self.sim.replicas.iter().map(|r| r.state_transfers).sum(),
        );
        t.gauge(
            "ff_checkpoint_transfers_total",
            "Checkpoints shipped to lagging replicas.",
            self.sim.checkpoint_transfers,
        );
        t.gauge(
            "ff_windows_total",
            "Proof windows closed.",
            self.windows_total,
        );
        t.gauge(
            "ff_windows_accepted_total",
            "Proof windows accepted on the modeled L1.",
            self.windows_accepted,
        );
        t.gauge(
            "ff_nonce_rejects_total",
            "Committed requests rejected for a stale nonce.",
            self.nonce_rejects,
        );
        t.gauge(
            "ff_invariant_violations",
            "Sum of the soak's invariant counters (must stay 0).",
            self.violations.total(),
        );
        t
    }

    /// Console telemetry view. Never carries `[TS]` values: breaker ceiling, thresholds and
    /// margins stay out; the control API also runs `ff_control::redact` over it.
    pub fn snapshot(&self) -> Value {
        let r0 = &self.sim.replicas[0];
        let n = self.sim.replicas.len();
        let healthy = n - self.sim.partitioned.len();
        let now = self.sim.now;
        let w = &self.cfg.window;
        let open_age = self.open_since.map_or(0, |t| now.saturating_sub(t));
        let fw = &self.firewall;
        let qppm = (fw.quarantine * 1_000_000)
            .checked_div(fw.inspected)
            .unwrap_or(0);
        let vs = self.table.stats();
        let ppm = |n: u64, d: u64| (n * 1_000_000).checked_div(d);
        let lat = self.hot.commit_latency_ns.summary();
        let (mut local, mut global) = (0u64, 0u64);
        for r in self.recent_receipts.iter() {
            match r.finality {
                Finality::LocallyFinal => local += 1,
                Finality::GloballyFinal => global += 1,
            }
        }
        let recent: Vec<Value> = self
            .recent_receipts
            .iter()
            .rev()
            .take(12)
            .map(|r| {
                json!({
                    "receipt_id": hex(&r.receipt_id[..8]),
                    "account": r.account,
                    "batch_seq": r.batch_seq,
                    "status": format!("{:?}", r.status),
                    "fills": r.fills.len(),
                    "finality": match r.finality { Finality::LocallyFinal => "LOCALLY_FINAL", Finality::GloballyFinal => "GLOBALLY_FINAL" },
                    "qc_hash": hex(&r.qc_hash[..8]),
                    "l1_tx": r.global.map(|g| hex(&g.l1_tx_hash[..8])),
                })
            })
            .collect();
        let windows: Vec<Value> = self
            .windows
            .iter()
            .rev()
            .take(10)
            .map(|w| {
                json!({
                    "window_id": w.window_id,
                    "state": if w.accepted_ns.is_some() { "GLOBALLY_FINAL" } else { "SUBMITTED" },
                    "transitions": w.transitions,
                    "batches": [w.first_batch_seq, w.last_batch_seq],
                    "age_ms": (w.closed_ns - w.opened_ns) / MS,
                    "close_reason": w.reason,
                    "pi_hash": w.pi_hash,
                    "exit_root": w.exit_root,
                    "cert": format!("{}/4", w.cert_signers),
                    "l1_tx": w.l1_tx,
                })
            })
            .collect();
        json!({
            "as_of_ms": self.elapsed_ms,
            "environment": "dev (private local simulation, chain id 31337)",
            "neighborhood": {
                "n": n, "f": 1,
                "replicas_healthy": healthy,
                "partitioned": self.sim.partitioned.iter().collect::<Vec<_>>(),
                "epoch": r0.epoch,
                "committed_batch": r0.committed_seq(),
                "mempool": r0.mempool_len(),
                "state_transfers": self.sim.replicas.iter().map(|r| r.state_transfers).sum::<u64>(),
                "messages_dropped": self.sim.dropped,
                "nonce_rejects": self.nonce_rejects,
                "commit_latency_label": "simulated network (20–100 µs one-way), not a hardware measurement",
                "commit_latency_us": if lat.count == 0 { Value::Null } else {
                    json!({"p50": lat.p50 / 1_000, "p99": lat.p99 / 1_000, "max": lat.max / 1_000})
                },
                "tau_v_skip_ppm": ppm(self.hot.seq_skipped.get(), self.hot.seq_requests.get()),
            },
            "firewall": {
                "inspected": fw.inspected,
                "forward": fw.forward,
                "fallback": fw.fallback,
                "delay": fw.delay,
                "quarantine": fw.quarantine,
                "quarantine_fraction_ppm": qppm,
                "breaker": if self.sup.breaker_open.load(Ordering::Acquire) { "OPEN" } else { "CLOSED" },
                "breaker_trips": fw.breaker_trips,
                "model_version": 3,
                "verdict_reads": vs.reads.get(),
                "stale_read_ppm": ppm(vs.stale.get(), vs.reads.get()),
                "torn_read_ppm": ppm(vs.torn.get(), vs.reads.get()),
                "classifier_rtt": null,
                "ece": null,
                "recent_quarantine": self.recent_quarantine.iter().rev().take(15).collect::<Vec<_>>(),
            },
            "settlement": {
                "params": {
                    "n_max": w.n_max,
                    "t_max_ms": w.t_max_ns / MS,
                    "a_max_ms": w.a_max_ns / MS,
                    "t_force_ms": w.t_force_ns / MS,
                    "backlog_bound": w.backlog_bound,
                },
                "open_window": {
                    "transitions": self.open_transitions,
                    "age_ms": open_age / MS,
                },
                "backlog": self.pending_accept.len(),
                "oldest_withdrawal_age_ms": null,
                "forced_queue_depth": 0,
                "exit_mode": false,
                "proof_mode": "commitment-only (circuit, folding and compression wait on A9)",
                "windows": windows,
            },
            "receipts": {
                "recent_locally_final": local,
                "recent_globally_final": global,
                "recent": recent,
            },
            "violations": self.violations,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowReasons {
    pub count: u64,
    pub time: u64,
    pub forced_age: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub config: SoakConfig,
    /// Wall-clock milliseconds for the whole run on this machine.
    pub wall_seconds_x1000: u64,
    pub virtual_ms: u64,
    pub submitted: u64,
    pub committed_requests: u64,
    pub mempool_left: Vec<usize>,
    pub committed_batches: Vec<u64>,
    pub epochs: Vec<u64>,
    pub state_transfers: u64,
    pub reverts: u64,
    pub messages_delivered: u64,
    pub messages_dropped: u64,
    pub firewall: FirewallCounters,
    /// Committed requests rejected for a stale nonce (each triggers a client resync).
    pub nonce_rejects: u64,
    /// Clients that gave up on in-flight requests after hearing nothing (see `progress_at`).
    pub client_timeouts: u64,
    /// Timed-out clients that first re-sent their last request byte-for-byte.
    pub client_retries: u64,
    /// Retries the gateway answered DUPLICATE_COMMITTED with the cached receipt.
    pub gateway_duplicates: u64,
    /// Of those, answered with the receipt id only (past the full-receipt retention, G-1).
    pub gateway_duplicates_by_id: u64,
    /// Receipts the gateway held at the end, and at most (bounded by request expiry).
    pub gateway_entries: usize,
    pub gateway_peak: usize,
    /// Committed outcomes by sequencer verdict and engine result.
    pub outcomes: std::collections::BTreeMap<String, u64>,
    pub windows: u64,
    pub windows_by_reason: WindowReasons,
    pub windows_accepted: u64,
    pub receipts_locally_final: u64,
    pub receipts_globally_final: u64,
    /// Checkpoints shipped to lagging replicas, and installs per replica.
    pub checkpoint_transfers: u64,
    pub checkpoint_installs: Vec<u64>,
    /// Batches pruned before the cross-replica header check reached them (coverage, not safety).
    pub unchecked_batches: u64,
    /// Window signatures each replica gave after checking the public inputs against its own
    /// state (S3), and answers where a replica abstained for lack of a record.
    pub window_signatures: Vec<u64>,
    pub window_attest_abstained: u64,
    pub bridge: BridgeReport,
    /// Per replica at the end of the run: [log batches, receipts, request digests, roots,
    /// vote sets, snapshots, unspent requests].
    pub retained: Vec<[usize; 7]>,
    /// p50, p99, max in µs of simulated network time.
    pub sim_commit_latency_us: [u64; 3],
    /// (virtual ms, resident bytes) samples.
    pub rss_bytes: Vec<(u64, u64)>,
    pub final_state_root: String,
    pub violations: Violations,
}

/// Resident set size from /proc (Linux only).
pub fn rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

pub fn close_reason_name(r: CloseReason) -> &'static str {
    match r {
        CloseReason::Count => "Count",
        CloseReason::Time => "Time",
        CloseReason::ForcedAge => "ForcedAge",
    }
}
