use crate::idmap::{self, Entry, IdMap};
use crate::journal::{kind, rec, Journal};
use ff_types::DeltaRecord;
use ff_wire::{Kind, OrderType, Request, Side};
use sha2::{Digest, Sha256};

pub const ASSETS: usize = 8;
const NIL: u32 = u32::MAX;
const BPS: u128 = 10_000;

mod image;
pub use image::ImageError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketCfg {
    pub base: u8,
    pub quote: u8,
    /// Lowest tick in the ladder window.
    pub window_lo: u64,
    /// Window width in ticks: power of two, 64..=1024.
    pub window: u32,
    /// Max distance from the reference (last trade) price, in ticks. 0 disables the band.
    pub band_ticks: u64,
    pub maker_bps: u32,
    pub taker_bps: u32,
    pub open: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountLimits {
    pub max_order_qty: u64,
    pub max_notional: u64,
    pub max_open_orders: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Level {
    head: u32,
    tail: u32,
    qty: u64,
}

#[derive(Clone)]
struct Market {
    cfg: MarketCfg,
    levels: [Vec<Level>; 2],
    bits: [Vec<u64>; 2],
    ref_price: u64,
}

#[derive(Clone, Copy, Debug)]
struct Account {
    exists: bool,
    killed: bool,
    nonce: u64,
    open_orders: u32,
    limits: AccountLimits,
    bal: [(u64, u64); ASSETS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OrderSlot {
    live: bool,
    side: u8,
    account: u32,
    market: u32,
    price: u64,
    remaining: u64,
    client_ref: u64,
    prev: u32,
    next: u32,
}
const FREE_SLOT: OrderSlot = OrderSlot {
    live: false,
    side: 0,
    account: 0,
    market: 0,
    price: 0,
    remaining: 0,
    client_ref: 0,
    prev: NIL,
    next: NIL,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    InvalidSig,
    VerifyTimeout,
    Nonce,
    UnknownAccount,
    UnknownMarket,
    MarketHalted,
    Killed,
    PriceOutOfWindow,
    PriceBand,
    ZeroQty,
    QtyLimit,
    NotionalLimit,
    MaxOpenOrders,
    Insufficient,
    PostOnlyWouldCross,
    DuplicateClientRef,
    UnknownOrder,
    OrderCapacity,
    Overflow,
    /// Batch time is past the request's signed expiry. The nonce is not consumed.
    Expired,
    /// The signed expiry is further ahead than the protocol's maximum lifetime.
    ExpiryTooFar,
    /// A withdrawal names an asset id outside the book.
    UnknownAsset,
    /// A withdrawal from an account with no settlement address, or of an asset with no L1 token.
    NotBridged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Accepted,
    Filled,
    Partial,
    Cancelled,
    /// A withdrawal was debited; it is paid out on L1 with the covering proof window.
    Withdrawn,
    Rejected(RejectReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillInfo {
    pub maker_account: u32,
    pub maker_client_ref: u64,
    pub qty: u64,
    pub price: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub fills: Vec<FillInfo>,
}

/// Verdict from the sequencer: signature result, τ_v skip, or outside the request's signed
/// validity window at the batch's time (request format v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid,
    Skipped,
    Expired,
    ExpiryTooFar,
}

/// Settlement-bridge registers carried in the book state, so they are journaled (revert with a
/// speculative batch), covered by the state root and shipped in checkpoints. The replica layer
/// computes the hash-chain heads; the engine only stores them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeState {
    /// Id of the last L1 deposit the book has consumed (0: none).
    pub deposits_consumed: u64,
    /// Head of the deposit chain over the consumed deposits (C7).
    pub deposit_head: [u8; 32],
    /// Number of withdrawals debited so far.
    pub withdrawals: u64,
    /// Head of the withdrawal chain over every debited withdrawal (C7).
    pub withdrawal_head: [u8; 32],
    /// Number of L1 forced-inclusion entries the book has processed (FIFO queue position).
    pub forced_processed: u64,
    /// Coverage chain (tag 0x12) over every processed forced entry and its verdict, from genesis.
    /// A window's coverage hash restarts from zero; this one runs on so the state root covers
    /// every verdict.
    pub forced_head: [u8; 32],
}

impl BridgeState {
    fn words(&self) -> [u64; 16] {
        let mut w = [0u64; 16];
        w[0] = self.deposits_consumed;
        w[1] = self.withdrawals;
        w[2] = self.forced_processed;
        for i in 0..4 {
            let r = 8 * i..8 * i + 8;
            w[4 + i] = u64::from_be_bytes(self.deposit_head[r.clone()].try_into().expect("8"));
            w[8 + i] = u64::from_be_bytes(self.withdrawal_head[r.clone()].try_into().expect("8"));
            w[12 + i] = u64::from_be_bytes(self.forced_head[r].try_into().expect("8"));
        }
        w
    }

    fn from_words(w: &[u64; 16]) -> Self {
        let mut b = Self {
            deposits_consumed: w[0],
            withdrawals: w[1],
            forced_processed: w[2],
            ..Self::default()
        };
        for i in 0..4 {
            b.deposit_head[8 * i..8 * i + 8].copy_from_slice(&w[4 + i].to_be_bytes());
            b.withdrawal_head[8 * i..8 * i + 8].copy_from_slice(&w[8 + i].to_be_bytes());
            b.forced_head[8 * i..8 * i + 8].copy_from_slice(&w[12 + i].to_be_bytes());
        }
        b
    }
}

#[derive(Clone)]
pub struct Engine {
    markets: Vec<Market>,
    accounts: Vec<Account>,
    slab: Vec<OrderSlot>,
    free_head: u32,
    ids: IdMap,
    pub journal: Journal,
    fee_account: u32,
    bridge: BridgeState,
    /// Bridge configuration (governed, like limits): settlement address → account, and asset →
    /// (L1 token, domain). Not part of the state root, like the other configuration.
    l1_accounts: std::collections::BTreeMap<[u8; 20], u32>,
    l1_address: std::collections::BTreeMap<u32, [u8; 20]>,
    l1_assets: [Option<([u8; 20], u32)>; ASSETS],
    /// L1 deposits the book could not credit to an account (no account bound to the depositing
    /// address, or the amount does not fit a balance): (address, asset, amount), one entry per
    /// (address, asset), in first-deposit order. They count in the asset's total, and the
    /// settlement side gives each an exit leaf at the depositing address.
    unclaimed: Vec<([u8; 20], u8, u128)>,
    unclaimed_index: std::collections::BTreeMap<([u8; 20], u8), usize>,
    /// Invite public keys (ed25519) of accounts provisioned without a settlement address: an
    /// L1 registration from an address, signed by the invite key over
    /// [`registration_message`], binds that address to the account. Only public keys: the
    /// book holds no secret.
    invites: std::collections::BTreeMap<u32, [u8; 32]>,
    /// Bindings made by registrations, in order: (account, address). Part of the state root.
    registered: Vec<(u32, [u8; 20])>,
    /// Governed provisioning records consumed, in order (applied or refused). Part of the state
    /// root.
    provisioned: Vec<Provisioned>,
}

/// An account provisioned by an approved config record ([`Engine::provision`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provisioned {
    pub proposal_id: u64,
    pub account: u32,
    pub limits: AccountLimits,
    pub invite_key: [u8; 32],
    /// `None` when the account was created; otherwise why the record changed nothing else.
    pub refused: Option<ProvisionRefusal>,
}

/// What an account's invite key signs to register `address` for `account`. Binding the
/// address means a signature copied from the mempool is worthless from any other sender.
pub fn registration_message(address: &[u8; 20], account: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"ff-register/v2")
        .chain_update(address)
        .chain_update(account.to_be_bytes())
        .finalize()
        .into()
}

/// Why a provisioning record created no account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionRefusal {
    /// The record was consumed before (nothing recorded again).
    AlreadyApplied,
    /// The handle is outside the book, or is the fee account.
    BadHandle,
    /// The account already exists.
    AccountExists,
    /// The invite key is not a valid ed25519 public key.
    BadInviteKey,
}

/// Why a registration bound nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterRefusal {
    /// No such account, or it has no invite.
    NoInvite,
    /// The account already has a settlement address.
    AccountBound,
    /// The address is already bound to an account.
    AddressBound,
    /// The signature is not the invite key's over this address and account.
    BadSignature,
}

type R<T> = Result<T, RejectReason>;

impl Engine {
    pub fn new(max_accounts: u32, max_orders: u32, journal_cap: usize, fee_account: u32) -> Self {
        let mut slab = vec![FREE_SLOT; max_orders as usize];
        for (i, s) in slab.iter_mut().enumerate() {
            s.next = if i + 1 < max_orders as usize {
                i as u32 + 1
            } else {
                NIL
            };
        }
        let acct = Account {
            exists: false,
            killed: false,
            nonce: 0,
            open_orders: 0,
            limits: AccountLimits {
                max_order_qty: 0,
                max_notional: 0,
                max_open_orders: 0,
            },
            bal: [(0, 0); ASSETS],
        };
        let mut e = Self {
            markets: Vec::new(),
            accounts: vec![acct; max_accounts as usize],
            slab,
            free_head: if max_orders > 0 { 0 } else { NIL },
            ids: IdMap::new(max_orders as usize),
            journal: Journal::new(journal_cap),
            fee_account,
            bridge: BridgeState::default(),
            l1_accounts: Default::default(),
            l1_address: Default::default(),
            l1_assets: [None; ASSETS],
            unclaimed: Vec::new(),
            unclaimed_index: Default::default(),
            invites: Default::default(),
            registered: Vec::new(),
            provisioned: Vec::new(),
        };
        e.accounts[fee_account as usize].exists = true;
        e
    }

    // ---------- governed configuration (applied at batch boundaries via ConfigRecord) ----------

    pub fn config_add_market(&mut self, cfg: MarketCfg) -> u32 {
        assert!(cfg.window.is_power_of_two() && (64..=1024).contains(&cfg.window));
        assert!(cfg.maker_bps <= 10_000 && cfg.taker_bps <= 10_000);
        assert!(
            (cfg.base as usize) < ASSETS && (cfg.quote as usize) < ASSETS && cfg.base != cfg.quote
        );
        let w = cfg.window as usize;
        self.markets.push(Market {
            cfg,
            levels: [
                vec![
                    Level {
                        head: NIL,
                        tail: NIL,
                        qty: 0
                    };
                    w
                ],
                vec![
                    Level {
                        head: NIL,
                        tail: NIL,
                        qty: 0
                    };
                    w
                ],
            ],
            bits: [vec![0; w / 64], vec![0; w / 64]],
            ref_price: 0,
        });
        self.markets.len() as u32 - 1
    }
    pub fn config_set_market_open(&mut self, m: u32, open: bool) {
        self.markets[m as usize].cfg.open = open;
    }
    pub fn config_account(&mut self, a: u32, limits: AccountLimits) {
        let x = &mut self.accounts[a as usize];
        x.exists = true;
        x.limits = limits;
    }
    pub fn config_kill(&mut self, a: u32, killed: bool) {
        self.accounts[a as usize].killed = killed;
    }
    /// Binds account `a` to its settlement address on L1: deposits from that address credit `a`,
    /// and `a`'s withdrawals pay out to it. One address per account and one account per address.
    pub fn config_settlement_address(&mut self, a: u32, address: [u8; 20]) {
        assert!(
            self.accounts[a as usize].exists,
            "configure the account first"
        );
        assert!(
            !self.l1_accounts.contains_key(&address),
            "address already bound"
        );
        if let Some(old) = self.l1_address.insert(a, address) {
            self.l1_accounts.remove(&old);
        }
        self.l1_accounts.insert(address, a);
    }
    /// Gives account `a` an invite key (genesis configuration; at runtime use
    /// [`Engine::provision`]): an L1 registration signed by the key's owner over
    /// [`registration_message`] binds the registering address to it.
    pub fn config_invite(&mut self, a: u32, invite_key: [u8; 32]) {
        assert!(
            self.accounts[a as usize].exists,
            "configure the account first"
        );
        assert!(
            !self.l1_address.contains_key(&a),
            "account already has a settlement address"
        );
        self.invites.insert(a, invite_key);
    }
    /// Whether account `a` exists.
    pub fn account_exists(&self, a: u32) -> bool {
        self.accounts.get(a as usize).is_some_and(|x| x.exists)
    }
    /// Provisioning records consumed, in order.
    pub fn provisioned(&self) -> &[Provisioned] {
        &self.provisioned
    }
    /// Whether the record of proposal `id` was consumed.
    pub fn config_consumed(&self, id: u64) -> bool {
        self.provisioned.iter().any(|p| p.proposal_id == id)
    }
    /// Applies an approved provisioning record (checked by the caller against the ops keys):
    /// account `a` comes into existence with `limits` and the invite key, so a registration
    /// can bind its owner's address. A record whose handle is not a free account slot, or whose
    /// key is invalid, is consumed but creates nothing; one consumed before changes nothing at
    /// all. Journaled: a speculative batch that carried it reverts exactly.
    pub fn provision(
        &mut self,
        proposal_id: u64,
        a: u32,
        limits: AccountLimits,
        invite_key: [u8; 32],
    ) -> Result<(), ProvisionRefusal> {
        if self.config_consumed(proposal_id) {
            return Err(ProvisionRefusal::AlreadyApplied);
        }
        let refused = if a as usize >= self.accounts.len() || a == self.fee_account {
            Some(ProvisionRefusal::BadHandle)
        } else if self.accounts[a as usize].exists || self.invites.contains_key(&a) {
            Some(ProvisionRefusal::AccountExists)
        } else if ed25519_dalek::VerifyingKey::from_bytes(&invite_key).is_err() {
            Some(ProvisionRefusal::BadInviteKey)
        } else {
            None
        };
        let mut r = rec(kind::B_PROVISION);
        r.target_slot = a;
        self.log(r);
        self.provisioned.push(Provisioned {
            proposal_id,
            account: a,
            limits,
            invite_key,
            refused,
        });
        if let Some(why) = refused {
            return Err(why);
        }
        let x = &mut self.accounts[a as usize];
        x.exists = true;
        x.limits = limits;
        self.invites.insert(a, invite_key);
        Ok(())
    }
    /// Bindings made by registrations, in order: (account, address).
    pub fn registered(&self) -> &[(u32, [u8; 20])] {
        &self.registered
    }
    /// Binds `address` (proven by L1 as the registration's sender) to account `a` if `sig` is
    /// `a`'s invite key over [`registration_message`] and neither side is bound yet. Then moves every
    /// deposit held unclaimed at the address into the account (an amount that does not fit a
    /// balance stays held). All-or-nothing; journaled like any other write.
    pub fn register(
        &mut self,
        address: [u8; 20],
        a: u32,
        sig: &[u8; 64],
    ) -> Result<(), RegisterRefusal> {
        let key = self.invites.get(&a).ok_or(RegisterRefusal::NoInvite)?;
        if !self.accounts.get(a as usize).is_some_and(|x| x.exists) {
            return Err(RegisterRefusal::NoInvite);
        }
        if self.l1_address.contains_key(&a) {
            return Err(RegisterRefusal::AccountBound);
        }
        if self.l1_accounts.contains_key(&address) {
            return Err(RegisterRefusal::AddressBound);
        }
        let signed = ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| {
            k.verify_strict(
                &registration_message(&address, a),
                &ed25519_dalek::Signature::from_bytes(sig),
            )
            .is_ok()
        });
        if !signed {
            return Err(RegisterRefusal::BadSignature);
        }
        let mut r = rec(kind::B_BIND);
        r.target_slot = a;
        self.log(r);
        self.l1_address.insert(a, address);
        self.l1_accounts.insert(address, a);
        self.registered.push((a, address));
        self.result(kind::REGISTER, a, 0, 0, 0, 0);
        for asset in 0..ASSETS as u8 {
            let Some(&i) = self.unclaimed_index.get(&(address, asset)) else {
                continue;
            };
            let held = self.unclaimed[i].2;
            if held > 0 && self.deposit(a, asset, held) {
                self.set_unclaimed(i, 0);
            }
        }
        Ok(())
    }
    /// Binds `asset` to its L1 token and bridge domain.
    pub fn config_bridged_asset(&mut self, asset: u8, token: [u8; 20], domain: u32) {
        self.l1_assets[asset as usize] = Some((token, domain));
    }
    pub fn account_of_address(&self, address: &[u8; 20]) -> Option<u32> {
        self.l1_accounts.get(address).copied()
    }
    pub fn settlement_address(&self, a: u32) -> Option<[u8; 20]> {
        self.l1_address.get(&a).copied()
    }
    pub fn asset_of_token(&self, token: &[u8; 20], domain: u32) -> Option<u8> {
        self.l1_assets
            .iter()
            .position(|x| *x == Some((*token, domain)))
            .map(|i| i as u8)
    }
    pub fn token_of_asset(&self, asset: u8) -> Option<([u8; 20], u32)> {
        self.l1_assets.get(asset as usize).copied().flatten()
    }

    /// Sets the bridge registers at genesis (not journaled): a book whose genesis balances came
    /// from L1 deposits records them as consumed.
    pub fn config_bridge(&mut self, b: BridgeState) {
        self.bridge = b;
    }

    /// Deposit credited from a finalized L1 event (via a sequenced record in production).
    pub fn config_credit(&mut self, a: u32, asset: u8, amount: u64) {
        let b = &mut self.accounts[a as usize].bal[asset as usize];
        b.0 = b.0.checked_add(amount).expect("credit overflow");
    }

    // ---------- reads ----------

    pub fn bridge(&self) -> BridgeState {
        self.bridge
    }

    /// Replaces the bridge registers, journaling the before-image of every changed chunk.
    pub fn set_bridge(&mut self, b: BridgeState) {
        let (old, new) = (self.bridge.words(), b.words());
        for c in 0..4 {
            let r = 4 * c..4 * c + 4;
            if old[r.clone()] != new[r] {
                let mut x = rec(kind::B_BRIDGE);
                x.target_slot = c as u32;
                x.prior_remaining = old[4 * c];
                x.fill_qty = old[4 * c + 1];
                x.fill_price = old[4 * c + 2];
                x.account_handle = old[4 * c + 3];
                self.log(x);
            }
        }
        self.bridge = b;
    }

    /// Account that receives trading fees.
    pub fn fee_account(&self) -> u32 {
        self.fee_account
    }

    pub fn balance(&self, a: u32, asset: u8) -> (u64, u64) {
        self.accounts[a as usize].bal[asset as usize]
    }
    pub fn nonce(&self, a: u32) -> u64 {
        self.accounts[a as usize].nonce
    }
    /// `None` for an account handle outside the book.
    pub fn try_nonce(&self, a: u32) -> Option<u64> {
        self.accounts.get(a as usize).map(|x| x.nonce)
    }
    pub fn open_orders(&self, a: u32) -> u32 {
        self.accounts[a as usize].open_orders
    }
    pub fn best(&self, m: u32, side: Side) -> Option<(u64, u64)> {
        let mk = &self.markets[m as usize];
        let li = best_index(&mk.bits[side as usize], side)?;
        Some((
            mk.cfg.window_lo + li as u64,
            mk.levels[side as usize][li].qty,
        ))
    }
    /// Everything the book owes in `asset`: account balances plus unclaimed deposits.
    pub fn total(&self, asset: u8) -> u128 {
        let accounts: u128 = self
            .accounts
            .iter()
            .map(|a| a.bal[asset as usize].0 as u128 + a.bal[asset as usize].1 as u128)
            .sum();
        accounts
            + self
                .unclaimed
                .iter()
                .filter(|u| u.1 == asset)
                .map(|u| u.2)
                .sum::<u128>()
    }

    /// Unclaimed deposits: (depositing address, asset, amount), in first-deposit order.
    pub fn unclaimed(&self) -> &[([u8; 20], u8, u128)] {
        &self.unclaimed
    }

    /// Unclaimed amount held under `address` in `asset` (0 if none).
    pub fn unclaimed_of(&self, address: &[u8; 20], asset: u8) -> u128 {
        self.unclaimed_index
            .get(&(*address, asset))
            .map_or(0, |&i| self.unclaimed[i].2)
    }

    /// Holds an L1 deposit the book cannot credit to an account under the depositing address.
    /// Returns `false`, changing nothing, for an asset with no bridged token or on overflow.
    pub fn hold_unclaimed(&mut self, address: [u8; 20], asset: u8, amount: u128) -> bool {
        if self.token_of_asset(asset).is_none() {
            return false;
        }
        let mut r = rec(kind::B_UNCLAIMED);
        match self.unclaimed_index.get(&(address, asset)) {
            Some(&i) => {
                let old = self.unclaimed[i].2;
                let Some(next) = old.checked_add(amount) else {
                    return false;
                };
                r.target_slot = i as u32;
                r.prior_remaining = old as u64;
                r.fill_qty = (old >> 64) as u64;
                r.fill_price = 1;
                self.unclaimed[i].2 = next;
            }
            None => {
                let i = self.unclaimed.len();
                r.target_slot = i as u32;
                self.unclaimed.push((address, asset, amount));
                self.unclaimed_index.insert((address, asset), i);
            }
        }
        self.log(r);
        true
    }

    fn set_unclaimed(&mut self, i: usize, amount: u128) {
        let old = self.unclaimed[i].2;
        let mut r = rec(kind::B_UNCLAIMED);
        r.target_slot = i as u32;
        r.prior_remaining = old as u64;
        r.fill_qty = (old >> 64) as u64;
        r.fill_price = 1;
        self.log(r);
        self.unclaimed[i].2 = amount;
    }

    /// Checkpoint image: the committed book without the journal ring. `None` while speculative
    /// records are outstanding (checkpoints are only taken at commit boundaries).
    pub fn checkpoint_image(&self) -> Option<Engine> {
        let journal = self.journal.detached()?;
        Some(Engine {
            markets: self.markets.clone(),
            accounts: self.accounts.clone(),
            slab: self.slab.clone(),
            free_head: self.free_head,
            ids: self.ids.clone(),
            journal,
            fee_account: self.fee_account,
            bridge: self.bridge,
            l1_accounts: self.l1_accounts.clone(),
            l1_address: self.l1_address.clone(),
            l1_assets: self.l1_assets,
            unclaimed: self.unclaimed.clone(),
            unclaimed_index: self.unclaimed_index.clone(),
            invites: self.invites.clone(),
            registered: self.registered.clone(),
            provisioned: self.provisioned.clone(),
        })
    }

    /// Restores a runnable engine from a checkpoint image, with a fresh ring of `journal_cap`.
    pub fn from_image(image: &Engine, journal_cap: usize) -> Engine {
        let mut e = image.clone();
        e.journal = image.journal.reattached(journal_cap);
        e
    }

    /// Canonical state root (for checkpoints and divergence checks). Iterates arrays in index order.
    pub fn state_root(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-book-state/v2");
        for (i, a) in self.accounts.iter().enumerate() {
            if !a.exists {
                continue;
            }
            h.update((i as u32).to_be_bytes());
            h.update([a.killed as u8]);
            h.update(a.nonce.to_be_bytes());
            h.update(a.open_orders.to_be_bytes());
            for (av, lk) in a.bal {
                h.update(av.to_be_bytes());
                h.update(lk.to_be_bytes());
            }
        }
        for (i, o) in self.slab.iter().enumerate() {
            if !o.live {
                continue;
            }
            h.update((i as u32).to_be_bytes());
            h.update([o.side]);
            h.update(o.account.to_be_bytes());
            h.update(o.market.to_be_bytes());
            h.update(o.price.to_be_bytes());
            h.update(o.remaining.to_be_bytes());
            h.update(o.client_ref.to_be_bytes());
            h.update(o.prev.to_be_bytes());
            h.update(o.next.to_be_bytes());
        }
        for m in &self.markets {
            h.update(m.ref_price.to_be_bytes());
            for s in 0..2 {
                for l in &m.levels[s] {
                    if l.qty > 0 {
                        h.update(l.head.to_be_bytes());
                        h.update(l.tail.to_be_bytes());
                        h.update(l.qty.to_be_bytes());
                    }
                }
            }
        }
        h.update(self.free_head.to_be_bytes());
        // Bridge registers: hashed only once a bridge flow has happened, so books that never
        // moved funds across the bridge keep the roots they had before bridge flows existed.
        if self.bridge != BridgeState::default() {
            h.update(b"ff-book-bridge/v1");
            for w in self.bridge.words() {
                h.update(w.to_be_bytes());
            }
        }
        if !self.unclaimed.is_empty() {
            h.update(b"ff-book-unclaimed/v1");
            for (addr, asset, amount) in &self.unclaimed {
                h.update(addr);
                h.update([*asset]);
                h.update(amount.to_be_bytes());
            }
        }
        if !self.provisioned.is_empty() {
            h.update(b"ff-book-provisioned/v1");
            for p in &self.provisioned {
                h.update(p.proposal_id.to_be_bytes());
                h.update(p.account.to_be_bytes());
                h.update(p.limits.max_order_qty.to_be_bytes());
                h.update(p.limits.max_notional.to_be_bytes());
                h.update(p.limits.max_open_orders.to_be_bytes());
                h.update(p.invite_key);
                h.update([p.refused.map_or(0, |w| w as u8 + 1)]);
            }
        }
        if !self.registered.is_empty() {
            h.update(b"ff-book-registered/v1");
            for (a, addr) in &self.registered {
                h.update(a.to_be_bytes());
                h.update(addr);
            }
        }
        self.hash_internals(&mut h);
        h.finalize().into()
    }

    /// What the rest of the root leaves out and cannot be rebuilt from it: the order of the
    /// free list (which slot the next resting order takes) and the configuration (fees, market
    /// windows, account limits, bridge bindings, invite keys). The id map and the price-level
    /// bitmaps are functions of the live orders, which the root covers; a book image is
    /// installed only if they match ([`Engine::decode_image`]).
    fn hash_internals(&self, h: &mut Sha256) {
        h.update(b"ff-book-internals/v1");
        // The free chain, slot by slot. At most one step per slot, so a cycle cannot loop.
        let mut i = self.free_head;
        let mut steps = 0usize;
        while i != NIL && steps <= self.slab.len() {
            h.update(i.to_be_bytes());
            i = self.slab.get(i as usize).map_or(NIL, |o| o.next);
            steps += 1;
        }
        h.update(NIL.to_be_bytes());
        h.update(self.fee_account.to_be_bytes());
        for m in &self.markets {
            let c = &m.cfg;
            h.update([c.base, c.quote, u8::from(c.open)]);
            h.update(c.window_lo.to_be_bytes());
            h.update(c.window.to_be_bytes());
            h.update(c.band_ticks.to_be_bytes());
            h.update(c.maker_bps.to_be_bytes());
            h.update(c.taker_bps.to_be_bytes());
        }
        for (i, a) in self.accounts.iter().enumerate() {
            if a.exists {
                h.update((i as u32).to_be_bytes());
                h.update(a.limits.max_order_qty.to_be_bytes());
                h.update(a.limits.max_notional.to_be_bytes());
                h.update(a.limits.max_open_orders.to_be_bytes());
            }
        }
        h.update((self.l1_accounts.len() as u64).to_be_bytes());
        for (addr, a) in &self.l1_accounts {
            h.update(addr);
            h.update(a.to_be_bytes());
        }
        h.update((self.l1_address.len() as u64).to_be_bytes());
        for (a, addr) in &self.l1_address {
            h.update(a.to_be_bytes());
            h.update(addr);
        }
        for x in &self.l1_assets {
            match x {
                None => h.update([0]),
                Some((token, domain)) => {
                    h.update([1]);
                    h.update(token);
                    h.update(domain.to_be_bytes());
                }
            }
        }
        h.update((self.invites.len() as u64).to_be_bytes());
        for (a, k) in &self.invites {
            h.update(a.to_be_bytes());
            h.update(k);
        }
    }

    /// Byte-oriented result commitment over the result records in journal positions [from, to) (D9).
    pub fn result_commitment(&self, from: u64, to: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-result-commitment/v1");
        for r in self.journal.range(from, to) {
            if crate::journal::kind::is_result(r.kind) {
                h.update(r.to_be_bytes());
            }
        }
        h.finalize().into()
    }

    // ---------- journaled writes ----------

    fn log(&mut self, r: DeltaRecord) {
        self.journal
            .push(r)
            .expect("journal full: the replica must commit before proposing more");
    }

    fn set_bal(&mut self, a: u32, asset: u8, v: (u64, u64)) {
        let old = self.accounts[a as usize].bal[asset as usize];
        let mut r = rec(kind::B_BALANCE);
        r.target_slot = a;
        r.prev_neighbor = asset as u32;
        r.prior_remaining = old.0;
        r.fill_qty = old.1;
        self.log(r);
        self.accounts[a as usize].bal[asset as usize] = v;
    }
    fn set_meta(&mut self, a: u32, nonce: u64, open: u32) {
        let x = self.accounts[a as usize];
        let mut r = rec(kind::B_ACCOUNT);
        r.target_slot = a;
        r.prior_remaining = x.nonce;
        r.fill_qty = x.open_orders as u64;
        self.log(r);
        let x = &mut self.accounts[a as usize];
        x.nonce = nonce;
        x.open_orders = open;
    }
    fn set_order(&mut self, i: u32, o: OrderSlot) {
        let p = self.slab[i as usize];
        let mut r = rec(kind::B_ORDER);
        r.target_slot = i;
        r.prev_neighbor = p.prev;
        r.next_neighbor = p.next;
        r._pad1 = p.account;
        r.prior_remaining = p.remaining;
        r.fill_qty = p.price;
        r.fill_price = p.client_ref;
        r.account_handle = p.market as u64;
        r._pad0[0] = p.live as u8;
        r._pad0[1] = p.side;
        self.log(r);
        self.slab[i as usize] = o;
    }
    fn set_level(&mut self, m: u32, side: u8, li: usize, l: Level) {
        let p = self.markets[m as usize].levels[side as usize][li];
        let mut r = rec(kind::B_LEVEL);
        r.target_slot = m;
        r.prev_neighbor = ((side as u32) << 31) | li as u32;
        r.next_neighbor = p.head;
        r._pad1 = p.tail;
        r.prior_remaining = p.qty;
        self.log(r);
        self.write_level(m, side, li, l);
    }
    fn write_level(&mut self, m: u32, side: u8, li: usize, l: Level) {
        let mk = &mut self.markets[m as usize];
        mk.levels[side as usize][li] = l;
        let (w, b) = (li / 64, 1u64 << (li % 64));
        if l.qty > 0 {
            mk.bits[side as usize][w] |= b
        } else {
            mk.bits[side as usize][w] &= !b
        }
    }
    fn set_free(&mut self, head: u32) {
        let mut r = rec(kind::B_FREE);
        r.target_slot = self.free_head;
        self.log(r);
        self.free_head = head;
    }
    fn set_id(&mut self, slot: usize, e: Entry) {
        let p = self.ids.t[slot];
        let mut r = rec(kind::B_IDMAP);
        r.target_slot = slot as u32;
        r.prev_neighbor = p.trader;
        r.prior_remaining = p.client_ref;
        r.fill_qty = p.idx as u64;
        r._pad0[0] = p.state;
        self.log(r);
        self.ids.t[slot] = e;
    }
    fn set_ref(&mut self, m: u32, px: u64) {
        let mut r = rec(kind::B_MARKET);
        r.target_slot = m;
        r.prior_remaining = self.markets[m as usize].ref_price;
        self.log(r);
        self.markets[m as usize].ref_price = px;
    }

    fn result(&mut self, k: u8, account: u32, target: u32, qty: u64, price: u64, client_ref: u64) {
        let mut r = rec(k);
        r.target_slot = target;
        r.account_handle = account as u64;
        r.fill_qty = qty;
        r.fill_price = price;
        r.prior_remaining = client_ref;
        self.log(r);
    }

    /// Undo every record at positions >= `pos`, newest first, restoring before-images.
    pub fn revert_to(&mut self, pos: u64) {
        while self.journal.producer_idx() > pos {
            let r = self.journal.pop().expect("above commit_idx");
            match r.kind {
                kind::B_BALANCE => {
                    self.accounts[r.target_slot as usize].bal[r.prev_neighbor as usize] =
                        (r.prior_remaining, r.fill_qty)
                }
                kind::B_ACCOUNT => {
                    let a = &mut self.accounts[r.target_slot as usize];
                    a.nonce = r.prior_remaining;
                    a.open_orders = r.fill_qty as u32;
                }
                kind::B_ORDER => {
                    self.slab[r.target_slot as usize] = OrderSlot {
                        live: r._pad0[0] != 0,
                        side: r._pad0[1],
                        account: r._pad1,
                        market: r.account_handle as u32,
                        price: r.fill_qty,
                        remaining: r.prior_remaining,
                        client_ref: r.fill_price,
                        prev: r.prev_neighbor,
                        next: r.next_neighbor,
                    }
                }
                kind::B_LEVEL => {
                    let side = (r.prev_neighbor >> 31) as u8;
                    let li = (r.prev_neighbor & 0x7fff_ffff) as usize;
                    self.write_level(
                        r.target_slot,
                        side,
                        li,
                        Level {
                            head: r.next_neighbor,
                            tail: r._pad1,
                            qty: r.prior_remaining,
                        },
                    );
                }
                kind::B_FREE => self.free_head = r.target_slot,
                kind::B_IDMAP => {
                    self.ids.t[r.target_slot as usize] = Entry {
                        state: r._pad0[0],
                        trader: r.prev_neighbor,
                        client_ref: r.prior_remaining,
                        idx: r.fill_qty as u32,
                    }
                }
                kind::B_MARKET => {
                    self.markets[r.target_slot as usize].ref_price = r.prior_remaining
                }
                kind::B_UNCLAIMED => {
                    let i = r.target_slot as usize;
                    if r.fill_price == 0 {
                        let (addr, asset, _) = self.unclaimed.pop().expect("appended entry");
                        debug_assert_eq!(self.unclaimed.len(), i);
                        self.unclaimed_index.remove(&(addr, asset));
                    } else {
                        self.unclaimed[i].2 =
                            (u128::from(r.fill_qty) << 64) | u128::from(r.prior_remaining);
                    }
                }
                kind::B_PROVISION => {
                    let p = self.provisioned.pop().expect("provisioning record");
                    debug_assert_eq!(p.account, r.target_slot);
                    if p.refused.is_none() {
                        self.invites.remove(&p.account);
                        let x = &mut self.accounts[p.account as usize];
                        x.exists = false;
                        x.limits = AccountLimits::default();
                    }
                }
                kind::B_BIND => {
                    let (a, addr) = self.registered.pop().expect("registered binding");
                    debug_assert_eq!(a, r.target_slot);
                    self.l1_address.remove(&a);
                    self.l1_accounts.remove(&addr);
                }
                kind::B_BRIDGE => {
                    let mut w = self.bridge.words();
                    let c = 4 * r.target_slot as usize;
                    w[c] = r.prior_remaining;
                    w[c + 1] = r.fill_qty;
                    w[c + 2] = r.fill_price;
                    w[c + 3] = r.account_handle;
                    self.bridge = BridgeState::from_words(&w);
                }
                _ => {} // result records carry no state
            }
        }
    }

    // ---------- application ----------

    /// Applies one sequenced request. Never reads a clock. All-or-nothing: a rejection after
    /// partial work reverts to the request's mark (the nonce bump of a validly signed request stays).
    pub fn apply(&mut self, req: &Request, verdict: Verdict) -> Outcome {
        let mut r = rec(kind::REQUEST);
        r.target_slot = req.trader_handle;
        r.prev_neighbor = req.market_id;
        r.prior_remaining = req.nonce;
        r.fill_qty = req.qty;
        r.fill_price = req.price_ticks;
        r.account_handle = req.client_ref;
        r._pad0[0] = req.side as u8;
        r._pad0[1] = req.order_type as u8;
        r._pad0[2] = req.kind as u8;
        self.log(r);
        let reject = |s: &mut Self, why: RejectReason| {
            s.result(
                kind::REJECT,
                req.trader_handle,
                why as u32,
                0,
                0,
                req.client_ref,
            );
            Outcome {
                status: Status::Rejected(why),
                fills: Vec::new(),
            }
        };
        match verdict {
            Verdict::Invalid => return reject(self, RejectReason::InvalidSig),
            Verdict::Skipped => return reject(self, RejectReason::VerifyTimeout),
            Verdict::Expired => return reject(self, RejectReason::Expired),
            Verdict::ExpiryTooFar => return reject(self, RejectReason::ExpiryTooFar),
            Verdict::Valid => {}
        }
        let a = req.trader_handle;
        if a as usize >= self.accounts.len() || !self.accounts[a as usize].exists {
            return reject(self, RejectReason::UnknownAccount);
        }
        if self.accounts[a as usize].nonce != req.nonce {
            return reject(self, RejectReason::Nonce);
        }
        let acct = self.accounts[a as usize];
        self.set_meta(a, acct.nonce + 1, acct.open_orders);
        let mark = self.journal.producer_idx();
        let res = match req.kind {
            Kind::New => self.new_order(req),
            Kind::Cancel => self.cancel(a, req.client_ref).map(|_| Outcome {
                status: Status::Cancelled,
                fills: Vec::new(),
            }),
            Kind::Replace => self
                .cancel(a, req.client_ref)
                .and_then(|_| self.new_order(req)),
            Kind::Withdraw => self.withdraw(a, req).map(|_| Outcome {
                status: Status::Withdrawn,
                fills: Vec::new(),
            }),
        };
        match res {
            Ok(o) => o,
            Err(why) => {
                self.revert_to(mark);
                reject(self, why)
            }
        }
    }

    /// Debits `qty` of asset `price_ticks` from the available balance. Locked funds (resting
    /// orders) cannot be withdrawn.
    fn withdraw(&mut self, a: u32, req: &Request) -> R<()> {
        if req.price_ticks >= ASSETS as u64 {
            return Err(RejectReason::UnknownAsset);
        }
        if req.qty == 0 {
            return Err(RejectReason::ZeroQty);
        }
        let asset = req.price_ticks as u8;
        if self.settlement_address(a).is_none() || self.token_of_asset(asset).is_none() {
            return Err(RejectReason::NotBridged);
        }
        let (av, lk) = self.balance(a, asset);
        if av < req.qty {
            return Err(RejectReason::Insufficient);
        }
        self.set_bal(a, asset, (av - req.qty, lk));
        self.result(kind::WITHDRAW, a, asset as u32, req.qty, 0, req.client_ref);
        Ok(())
    }

    /// Credits an L1 deposit to account `a`. Returns `false`, changing nothing, when the
    /// account or asset is unknown or the amount does not fit; the caller then holds it with
    /// [`Engine::hold_unclaimed`].
    pub fn deposit(&mut self, a: u32, asset: u8, amount: u128) -> bool {
        let known = (a as usize) < self.accounts.len()
            && self.accounts[a as usize].exists
            && (asset as usize) < ASSETS;
        let Ok(amount) = u64::try_from(amount) else {
            return false;
        };
        if !known {
            return false;
        }
        let (av, lk) = self.balance(a, asset);
        let Some(next) = av.checked_add(amount) else {
            return false;
        };
        self.set_bal(a, asset, (next, lk));
        self.result(kind::DEPOSIT, a, asset as u32, amount, 0, 0);
        true
    }

    fn cancel(&mut self, a: u32, client_ref: u64) -> R<()> {
        let (slot, idx) = self
            .ids
            .find(a, client_ref)
            .ok_or(RejectReason::UnknownOrder)?;
        let o = self.slab[idx as usize];
        self.unlink(idx);
        self.unlock_remaining(&o, o.remaining)?;
        self.set_id(
            slot,
            Entry {
                state: idmap::TOMB,
                ..self.ids.t[slot]
            },
        );
        let x = self.accounts[a as usize];
        self.set_meta(a, x.nonce, x.open_orders - 1);
        self.result(kind::CANCEL, a, idx, o.remaining, o.price, client_ref);
        Ok(())
    }

    fn unlock_remaining(&mut self, o: &OrderSlot, qty: u64) -> R<()> {
        let cfg = self.markets[o.market as usize].cfg;
        let (asset, amt) = if o.side == Side::Buy as u8 {
            (cfg.quote, mul(o.price, qty)?)
        } else {
            (cfg.base, qty)
        };
        let (av, lk) = self.balance(o.account, asset);
        self.set_bal(
            o.account,
            asset,
            (
                av.checked_add(amt).ok_or(RejectReason::Overflow)?,
                lk.checked_sub(amt).ok_or(RejectReason::Insufficient)?,
            ),
        );
        Ok(())
    }

    fn new_order(&mut self, req: &Request) -> R<Outcome> {
        use RejectReason as E;
        let a = req.trader_handle;
        let m = req.market_id;
        let mk = self.markets.get(m as usize).ok_or(E::UnknownMarket)?;
        let cfg = mk.cfg;
        let acct = self.accounts[a as usize];
        if acct.killed {
            return Err(E::Killed);
        }
        if !cfg.open {
            return Err(E::MarketHalted);
        }
        if req.qty == 0 {
            return Err(E::ZeroQty);
        }
        if req.price_ticks < cfg.window_lo || req.price_ticks >= cfg.window_lo + cfg.window as u64 {
            return Err(E::PriceOutOfWindow);
        }
        if cfg.band_ticks > 0
            && mk.ref_price > 0
            && req.price_ticks.abs_diff(mk.ref_price) > cfg.band_ticks
        {
            return Err(E::PriceBand);
        }
        if req.qty > acct.limits.max_order_qty {
            return Err(E::QtyLimit);
        }
        let notional = mul(req.price_ticks, req.qty)?;
        if notional > acct.limits.max_notional {
            return Err(E::NotionalLimit);
        }
        if self.ids.find(a, req.client_ref).is_some() {
            return Err(E::DuplicateClientRef);
        }
        let resting_possible = req.order_type != OrderType::Ioc;
        if resting_possible && acct.open_orders >= acct.limits.max_open_orders {
            return Err(E::MaxOpenOrders);
        }
        let side = req.side as u8;
        let opp = 1 - side;
        let crosses = |e: &Self| {
            e.best(m, if opp == 0 { Side::Buy } else { Side::Sell })
                .is_some_and(|(p, _)| {
                    if side == 0 {
                        p <= req.price_ticks
                    } else {
                        p >= req.price_ticks
                    }
                })
        };
        if req.order_type == OrderType::PostOnly && crosses(self) {
            return Err(E::PostOnlyWouldCross);
        }
        // Lock.
        let (lock_asset, lock_amt) = if side == 0 {
            (cfg.quote, notional)
        } else {
            (cfg.base, req.qty)
        };
        let (av, lk) = self.balance(a, lock_asset);
        if av < lock_amt {
            return Err(E::Insufficient);
        }
        self.set_bal(a, lock_asset, (av - lock_amt, lk + lock_amt));
        // Match.
        let mut rem = req.qty;
        let mut fills = Vec::new();
        let taker = OrderSlot {
            live: true,
            side,
            account: a,
            market: m,
            price: req.price_ticks,
            remaining: rem,
            client_ref: req.client_ref,
            prev: NIL,
            next: NIL,
        };
        let mut stp = false;
        while rem > 0 && crosses(self) {
            let li = best_index(
                &self.markets[m as usize].bits[opp as usize],
                if opp == 0 { Side::Buy } else { Side::Sell },
            )
            .expect("crosses");
            let midx = self.markets[m as usize].levels[opp as usize][li].head;
            let maker = self.slab[midx as usize];
            if maker.account == a {
                stp = true;
                break;
            } // self-trade prevention: cancel newest (the taker)
            let q = rem.min(maker.remaining);
            self.settle_fill(&taker, &maker, q, &cfg)?;
            rem -= q;
            fills.push(FillInfo {
                maker_account: maker.account,
                maker_client_ref: maker.client_ref,
                qty: q,
                price: maker.price,
            });
            self.result(kind::FILL, a, midx, q, maker.price, req.client_ref);
            if q == maker.remaining {
                self.unlink(midx);
                let (slot, _) = self
                    .ids
                    .find(maker.account, maker.client_ref)
                    .expect("live order mapped");
                self.set_id(
                    slot,
                    Entry {
                        state: idmap::TOMB,
                        ..self.ids.t[slot]
                    },
                );
                let x = self.accounts[maker.account as usize];
                self.set_meta(maker.account, x.nonce, x.open_orders - 1);
            } else {
                self.set_order(
                    midx,
                    OrderSlot {
                        remaining: maker.remaining - q,
                        ..maker
                    },
                );
                let l = self.markets[m as usize].levels[opp as usize][li];
                self.set_level(
                    m,
                    opp,
                    li,
                    Level {
                        qty: l.qty - q,
                        ..l
                    },
                );
            }
            if self.markets[m as usize].ref_price != maker.price {
                self.set_ref(m, maker.price);
            }
        }
        let filled = req.qty - rem;
        if rem > 0 && (stp || req.order_type == OrderType::Ioc) {
            self.unlock_remaining(&taker, rem)?;
            self.result(kind::CANCEL, a, NIL, rem, req.price_ticks, req.client_ref);
            let status = if filled == 0 {
                Status::Cancelled
            } else {
                Status::Partial
            };
            return Ok(Outcome { status, fills });
        }
        if rem > 0 {
            self.rest(OrderSlot {
                remaining: rem,
                ..taker
            })?;
            return Ok(Outcome {
                status: if filled == 0 {
                    Status::Accepted
                } else {
                    Status::Partial
                },
                fills,
            });
        }
        Ok(Outcome {
            status: Status::Filled,
            fills,
        })
    }

    /// Fill at the maker's price. Fees: ceil(received × bps / 10_000), paid in the received asset.
    fn settle_fill(
        &mut self,
        taker: &OrderSlot,
        maker: &OrderSlot,
        q: u64,
        cfg: &MarketCfg,
    ) -> R<()> {
        use RejectReason as E;
        let px = maker.price;
        let notional = mul(px, q)?;
        let fee = |amt: u64, bps: u32| -> u64 { (amt as u128 * bps as u128).div_ceil(BPS) as u64 };
        let (buyer, seller, buyer_is_taker) = if taker.side == 0 {
            (taker, maker, true)
        } else {
            (maker, taker, false)
        };
        let (b_bps, s_bps) = if buyer_is_taker {
            (cfg.taker_bps, cfg.maker_bps)
        } else {
            (cfg.maker_bps, cfg.taker_bps)
        };
        // Buyer: locked quote at its own limit price; release the price improvement.
        let buyer_lock = mul(buyer.price, q)?;
        let (qa, ql) = self.balance(buyer.account, cfg.quote);
        self.set_bal(
            buyer.account,
            cfg.quote,
            (
                qa.checked_add(buyer_lock - notional).ok_or(E::Overflow)?,
                ql.checked_sub(buyer_lock).ok_or(E::Insufficient)?,
            ),
        );
        let fb = fee(q, b_bps);
        let (ba, bl) = self.balance(buyer.account, cfg.base);
        self.set_bal(
            buyer.account,
            cfg.base,
            (ba.checked_add(q - fb).ok_or(E::Overflow)?, bl),
        );
        // Seller: locked base.
        let (sa, sl) = self.balance(seller.account, cfg.base);
        self.set_bal(
            seller.account,
            cfg.base,
            (sa, sl.checked_sub(q).ok_or(E::Insufficient)?),
        );
        let fs = fee(notional, s_bps);
        let (sqa, sql) = self.balance(seller.account, cfg.quote);
        self.set_bal(
            seller.account,
            cfg.quote,
            (sqa.checked_add(notional - fs).ok_or(E::Overflow)?, sql),
        );
        let fa = self.fee_account;
        if fb > 0 {
            let (x, y) = self.balance(fa, cfg.base);
            self.set_bal(fa, cfg.base, (x.checked_add(fb).ok_or(E::Overflow)?, y));
        }
        if fs > 0 {
            let (x, y) = self.balance(fa, cfg.quote);
            self.set_bal(fa, cfg.quote, (x.checked_add(fs).ok_or(E::Overflow)?, y));
        }
        Ok(())
    }

    fn rest(&mut self, o: OrderSlot) -> R<()> {
        let idx = self.free_head;
        if idx == NIL {
            return Err(RejectReason::OrderCapacity);
        }
        let next_free = self.slab[idx as usize].next;
        self.set_free(next_free);
        let cfg = self.markets[o.market as usize].cfg;
        let li = (o.price - cfg.window_lo) as usize;
        let l = self.markets[o.market as usize].levels[o.side as usize][li];
        self.set_order(
            idx,
            OrderSlot {
                prev: l.tail,
                next: NIL,
                ..o
            },
        );
        if l.tail != NIL {
            let t = self.slab[l.tail as usize];
            self.set_order(l.tail, OrderSlot { next: idx, ..t });
        }
        let head = if l.head == NIL { idx } else { l.head };
        self.set_level(
            o.market,
            o.side,
            li,
            Level {
                head,
                tail: idx,
                qty: l.qty + o.remaining,
            },
        );
        let slot = self
            .ids
            .insert_slot(o.account, o.client_ref)
            .ok_or(RejectReason::OrderCapacity)?;
        self.set_id(
            slot,
            Entry {
                state: idmap::FULL,
                trader: o.account,
                client_ref: o.client_ref,
                idx,
            },
        );
        let x = self.accounts[o.account as usize];
        self.set_meta(o.account, x.nonce, x.open_orders + 1);
        self.result(
            kind::REST,
            o.account,
            idx,
            o.remaining,
            o.price,
            o.client_ref,
        );
        Ok(())
    }

    /// Removes a live order from its level and returns its slot to the free list.
    fn unlink(&mut self, idx: u32) {
        let o = self.slab[idx as usize];
        let cfg = self.markets[o.market as usize].cfg;
        let li = (o.price - cfg.window_lo) as usize;
        if o.prev != NIL {
            let p = self.slab[o.prev as usize];
            self.set_order(o.prev, OrderSlot { next: o.next, ..p });
        }
        if o.next != NIL {
            let n = self.slab[o.next as usize];
            self.set_order(o.next, OrderSlot { prev: o.prev, ..n });
        }
        let l = self.markets[o.market as usize].levels[o.side as usize][li];
        let head = if l.head == idx { o.next } else { l.head };
        let tail = if l.tail == idx { o.prev } else { l.tail };
        self.set_level(
            o.market,
            o.side,
            li,
            Level {
                head,
                tail,
                qty: l.qty - o.remaining,
            },
        );
        let fh = self.free_head;
        self.set_order(
            idx,
            OrderSlot {
                next: fh,
                ..FREE_SLOT
            },
        );
        self.set_free(idx);
    }
}

fn mul(a: u64, b: u64) -> R<u64> {
    a.checked_mul(b).ok_or(RejectReason::Overflow)
}

/// Best level index: highest occupied for bids, lowest for asks (clz/ctz over the bitmap).
fn best_index(bits: &[u64], side: Side) -> Option<usize> {
    match side {
        Side::Buy => bits
            .iter()
            .enumerate()
            .rev()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + 63 - w.leading_zeros() as usize),
        Side::Sell => bits
            .iter()
            .enumerate()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + w.trailing_zeros() as usize),
    }
}
