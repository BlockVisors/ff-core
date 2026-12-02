//! Strategy runtime and runtime admission (Arch §6.6, Family 6, D12).
//!
//! Admitted modules run inside the execution neighborhood on the sequencer thread, invoked
//! synchronously per eligible event with a hard fuel budget. v1 limits: one market-making module
//! per vault market; modules can only emit `Request`s, which go through the same sequenced risk
//! checks as any client request.
//!
//! Everything here is a deterministic function of the sequenced log: credential updates,
//! judgment records and config records all arrive as records, and batch time comes from the
//! batch header, so every replica admits, invokes, suspends and upgrades at the same sequence
//! number. No clock, no network, no unordered iteration.

pub mod admission;
pub mod cache;
pub mod intent;
pub mod records;

use admission::{admit_module, Enforced, LoadedModule, Margins, ModuleState, SuspendReason};
use cache::{CredentialCache, CredentialUpdate, Deny, Hash32};
use ff_book::{Engine as Book, Outcome, Verdict};
use ff_wasm_runtime::{CostModel, Engine, HostInterface, Invocation, StrategyCtx, NONE_I64};
use ff_wire::Request;
use records::{ConfigRecord, JudgmentLog, JudgmentPolicy, JudgmentRecord, JudgmentReject};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Deterministic runtime events, in sequence order (for receipts, the console and audits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeEvent {
    StandbyLoaded {
        market: u32,
        module_hash: Hash32,
        activate_at: u64,
    },
    AdmissionDenied {
        market: u32,
        module_hash: Hash32,
        deny: Deny,
    },
    Activated {
        market: u32,
        module_hash: Hash32,
        batch: u64,
    },
    Removed {
        market: u32,
        batch: u64,
    },
    Suspended {
        market: u32,
        module_hash: Hash32,
        reason: SuspendReason,
        event_id: u64,
    },
    Violation {
        market: u32,
        module_hash: Hash32,
        event_id: u64,
    },
    MalformedIntents {
        market: u32,
        count: u32,
        event_id: u64,
    },
}

struct Slot {
    account: u32,
    base: u8,
    quote: u8,
    active: Option<LoadedModule>,
    standby: Option<(LoadedModule, u64)>,
    remove_at: Option<u64>,
}

/// One per replica. Owns admitted modules for every vault market.
pub struct StrategyRuntime {
    engine: Engine,
    cost: CostModel,
    margins: Margins,
    seed: [u8; 32],
    pub cache: CredentialCache,
    judgments: JudgmentLog,
    pub policy: JudgmentPolicy,
    params: BTreeMap<u32, i64>,
    /// Content-addressed module bytes, distributed off the hot path.
    modules: BTreeMap<Hash32, Vec<u8>>,
    slots: BTreeMap<u32, Slot>,
    /// Payload digests of credentials under which a module was suspended.
    suspended_under: Vec<Hash32>,
    pub events: Vec<RuntimeEvent>,
}

const NS_PER_S: u64 = 1_000_000_000;
/// Lifetime of a module-generated request, from the batch that produced it (request format v2).
pub const MODULE_INTENT_TTL_NS: u64 = 2 * NS_PER_S;

impl StrategyRuntime {
    pub fn new(
        engine: Engine,
        cost: CostModel,
        margins: Margins,
        seed: [u8; 32],
        cache_max_age_s: u64,
    ) -> Self {
        Self {
            engine,
            cost,
            margins,
            seed,
            cache: CredentialCache::new(cache_max_age_s),
            judgments: JudgmentLog::default(),
            policy: JudgmentPolicy::default(),
            params: BTreeMap::new(),
            modules: BTreeMap::new(),
            slots: BTreeMap::new(),
            suspended_under: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Declares a vault market and the account its module trades from.
    pub fn add_vault_market(&mut self, market: u32, account: u32, base: u8, quote: u8) {
        self.slots.insert(
            market,
            Slot {
                account,
                base,
                quote,
                active: None,
                standby: None,
                remove_at: None,
            },
        );
    }

    /// Off-path module distribution. Bytes are only ever used after their hash matches.
    pub fn store_module(&mut self, wasm: Vec<u8>) -> Hash32 {
        let h = ff_wasm_runtime::module_hash(&wasm);
        self.modules.insert(h, wasm);
        h
    }

    pub fn apply_credential_update(&mut self, u: &CredentialUpdate) {
        self.cache.apply(u);
    }

    pub fn apply_judgment(
        &mut self,
        r: JudgmentRecord,
        batch_time_ns: u64,
    ) -> Result<(), JudgmentReject> {
        self.policy.verify(&r, batch_time_ns)?;
        self.judgments.record(r);
        Ok(())
    }

    fn module_seed(&self, h: &Hash32) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"ff-strategy-seed/v1")
            .chain_update(self.seed)
            .chain_update(h)
            .finalize()
            .into()
    }

    /// Applies a sequenced config record inside batch `batch_seq`.
    pub fn apply_config(&mut self, rec: &ConfigRecord, batch_time_ns: u64) {
        match rec {
            ConfigRecord::SetParam { id, value } => {
                self.params.insert(*id, *value);
            }
            ConfigRecord::ModuleRemove { market, at_batch } => {
                if let Some(s) = self.slots.get_mut(market) {
                    s.remove_at = Some(*at_batch);
                }
            }
            ConfigRecord::ModuleUpgrade {
                market,
                module_hash,
                activate_at_batch,
                account,
            } => {
                let seed = self.module_seed(module_hash);
                let res = match self.modules.get(module_hash) {
                    None => Err(Deny::NotFound),
                    Some(wasm) => admit_module(
                        &self.engine,
                        wasm,
                        module_hash,
                        &self.cache,
                        self.cost,
                        HostInterface::StrategyV1,
                        self.margins,
                        batch_time_ns / NS_PER_S,
                        &seed,
                        &self.suspended_under,
                    ),
                };
                let Some(slot) = self.slots.get_mut(market) else {
                    return;
                };
                match res {
                    Ok(m) => {
                        slot.account = *account;
                        slot.standby = Some((m, *activate_at_batch));
                        self.events.push(RuntimeEvent::StandbyLoaded {
                            market: *market,
                            module_hash: *module_hash,
                            activate_at: *activate_at_batch,
                        });
                    }
                    Err(deny) => self.events.push(RuntimeEvent::AdmissionDenied {
                        market: *market,
                        module_hash: *module_hash,
                        deny,
                    }),
                }
            }
        }
    }

    /// Called at the start of every batch. Standby modules switch atomically here, so every
    /// replica changes module at the same sequence number.
    pub fn on_batch_boundary(&mut self, batch_seq: u64) {
        for (market, s) in self.slots.iter_mut() {
            if s.remove_at == Some(batch_seq) {
                s.active = None;
                s.remove_at = None;
                self.events.push(RuntimeEvent::Removed {
                    market: *market,
                    batch: batch_seq,
                });
            }
            if matches!(&s.standby, Some((_, at)) if *at == batch_seq) {
                let (m, _) = s.standby.take().expect("checked");
                self.events.push(RuntimeEvent::Activated {
                    market: *market,
                    module_hash: m.module_hash,
                    batch: batch_seq,
                });
                s.active = Some(m);
            }
        }
    }

    /// Invokes the market's module for one eligible event and applies its requests to the book.
    /// Returns the requests and their outcomes. `event_id` is the sequenced event number.
    pub fn on_event(
        &mut self,
        market: u32,
        event_id: u64,
        batch_time_ns: u64,
        book: &mut Book,
    ) -> Vec<(Request, Outcome)> {
        let Some(slot) = self.slots.get_mut(&market) else {
            return Vec::new();
        };
        let Some(m) = slot.active.as_mut() else {
            return Vec::new();
        };
        if !m.is_active() {
            return Vec::new();
        }
        let ctx = StrategyCtx {
            book: intent::book_view(book, market),
            position: intent::position_view(book, slot.account, slot.base, slot.quote),
            params: self.params.iter().map(|(k, v)| (*k, *v)).collect(),
            judgments: self
                .judgments
                .questions()
                .map(|q| {
                    (
                        q,
                        self.judgments
                            .read(q, batch_time_ns)
                            .map(i64::from)
                            .unwrap_or(NONE_I64),
                    )
                })
                .collect(),
        };
        let input = ctx.encode();
        let inv = Invocation {
            record_id: event_id,
            t0_ns: batch_time_ns,
            input: &input,
        };
        let Ok(Enforced {
            output,
            violation,
            suspended_now,
            ..
        }) = m.invoke(&inv)
        else {
            return Vec::new();
        };
        let h = m.module_hash;
        if violation {
            self.events.push(RuntimeEvent::Violation {
                market,
                module_hash: h,
                event_id,
            });
        }
        if suspended_now {
            if let ModuleState::Suspended { reason } = m.state.clone() {
                self.suspended_under.push(m.credential.payload_digest);
                self.events.push(RuntimeEvent::Suspended {
                    market,
                    module_hash: h,
                    reason,
                    event_id,
                });
            }
            return Vec::new();
        }
        let (reqs, bad) = intent::to_requests(
            &output,
            slot.account,
            market,
            book.nonce(slot.account),
            // Module intents are sequenced at this batch; give them the minimum useful life.
            batch_time_ns.saturating_add(MODULE_INTENT_TTL_NS),
        );
        if bad > 0 {
            self.events.push(RuntimeEvent::MalformedIntents {
                market,
                count: bad,
                event_id,
            });
        }
        reqs.into_iter()
            .map(|r| {
                // Same sequenced risk checks as any client request. Module requests originate in
                // replicated deterministic execution, so there is no client signature to verify.
                let o = book.apply(&r, Verdict::Valid);
                (r, o)
            })
            .collect()
    }

    pub fn active_module(&self, market: u32) -> Option<(Hash32, bool)> {
        self.slots
            .get(&market)?
            .active
            .as_ref()
            .map(|m| (m.module_hash, m.is_active()))
    }

    pub fn module_memory_digest(&self, market: u32) -> Option<Hash32> {
        self.slots
            .get(&market)?
            .active
            .as_ref()
            .map(|m| m.memory_digest())
    }
}
