//! Fail-closed runtime admission and envelope enforcement (Arch §6.6).
//!
//! Before load: the credential cache must hold a non-expired, non-revoked credential binding
//! `module_hash`, `cost_model_id` and `host_interface_id`. Limits come from the attested
//! envelope: `fuel_budget = ⌈F·(1+μ_f)⌉`, `mem_cap = ⌈M·(1+μ_m)⌉` (μ margins `[TS]`, Q16, from
//! the sealed store). A breach terminates the invocation with the deterministic baseline output
//! (no orders); more than V breaches in the last W invocations, or any trap, ⇒ SUSPENDED.
//! Re-admission needs a NEW credential (a different payload digest).

use crate::cache::{CachedCredential, CredentialCache, Deny, Envelope, Hash32};
use ff_sealed_config::SealedConfig;
use ff_wasm_runtime::{
    admit_with, module_hash, CostModel, Engine, HostInterface, Invocation, Limits, Live,
    RecordOutcome, Status,
};
use std::collections::VecDeque;

/// Envelope margins and suspension policy. All four values are `[TS]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Margins {
    pub mu_f_q16: u64,
    pub mu_m_q16: u64,
    /// V: breaches tolerated within the window.
    pub violation_limit: u32,
    /// W: window length in invocations.
    pub window: u32,
}

impl Margins {
    pub fn from_sealed(c: &SealedConfig) -> Self {
        Self {
            mu_f_q16: c.get("mu_f_q16"),
            mu_m_q16: c.get("mu_m_q16"),
            violation_limit: c.get("envelope_violation_v") as u32,
            window: c.get("envelope_window") as u32,
        }
    }
}

/// ⌈x·(65536+μ)/65536⌉ in integers.
pub fn with_margin(x: u64, mu_q16: u64) -> u64 {
    let n = x as u128 * (65_536 + mu_q16 as u128);
    n.div_ceil(65_536).min(u64::MAX as u128) as u64
}

pub fn derive_limits(env: Envelope, m: &Margins, cost: &CostModel) -> Limits {
    Limits {
        fuel: with_margin(env.fuel_p99, m.mu_f_q16).clamp(1, cost.record_fuel_budget),
        max_pages: (with_margin(env.peak_pages as u64, m.mu_m_q16) as u32).clamp(1, cost.max_pages),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleState {
    Active,
    Suspended { reason: SuspendReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendReason {
    Trap,
    TooManyViolations,
}

/// What one invocation produced, after envelope enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enforced {
    pub raw: RecordOutcome,
    /// Output after enforcement: the module's output, or empty (the baseline) on a breach.
    pub output: Vec<u8>,
    pub violation: bool,
    pub suspended_now: bool,
}

pub struct LoadedModule {
    pub module_hash: Hash32,
    pub credential: CachedCredential,
    pub limits: Limits,
    live: Live,
    margins: Margins,
    recent: VecDeque<bool>,
    pub state: ModuleState,
    pub invocations: u64,
    pub violations: u64,
}

/// Admits and instantiates a module. Nothing is compiled unless the credential check passes.
#[allow(clippy::too_many_arguments)]
pub fn admit_module(
    engine: &Engine,
    wasm: &[u8],
    expected_hash: &Hash32,
    cache: &CredentialCache,
    cost: CostModel,
    iface: HostInterface,
    margins: Margins,
    batch_time_s: u64,
    seed: &[u8; 32],
    suspended_digests: &[Hash32],
) -> Result<LoadedModule, Deny> {
    let h = module_hash(wasm);
    if &h != expected_hash {
        return Err(Deny::ModuleBytesMismatch);
    }
    let cred = cache
        .lookup(&h, &cost.id(), &iface.id(), batch_time_s)?
        .clone();
    if suspended_digests.contains(&cred.payload_digest) {
        return Err(Deny::SuspendedUnderCredential);
    }
    let limits = derive_limits(cred.envelope, &margins, &cost);
    let admitted =
        admit_with(engine, wasm, cost, iface).map_err(|e| Deny::Runtime(format!("{e:?}")))?;
    let live = admitted
        .instantiate(seed, limits)
        .map_err(|e| Deny::Runtime(format!("{e:?}")))?;
    Ok(LoadedModule {
        module_hash: h,
        credential: cred,
        limits,
        live,
        margins,
        recent: VecDeque::new(),
        state: ModuleState::Active,
        invocations: 0,
        violations: 0,
    })
}

impl LoadedModule {
    pub fn is_active(&self) -> bool {
        self.state == ModuleState::Active
    }

    /// Runs one invocation under the envelope. Must not be called once suspended.
    pub fn invoke(&mut self, inv: &Invocation<'_>) -> Result<Enforced, Deny> {
        if !self.is_active() {
            return Err(Deny::SuspendedUnderCredential);
        }
        let raw = self
            .live
            .invoke(inv)
            .map_err(|e| Deny::Runtime(format!("{e:?}")))?;
        self.invocations += 1;
        let (violation, trap) = match raw.status {
            Status::Ok => (false, false),
            Status::OutOfFuel | Status::MemoryLimit | Status::OutputOverflow => (true, false),
            Status::Trap => (false, true),
        };
        if violation {
            self.violations += 1;
        }
        self.recent.push_back(violation);
        while self.recent.len() > self.margins.window.max(1) as usize {
            self.recent.pop_front();
        }
        let in_window = self.recent.iter().filter(|v| **v).count() as u32;
        let mut suspended_now = false;
        if trap {
            self.state = ModuleState::Suspended {
                reason: SuspendReason::Trap,
            };
            suspended_now = true;
        } else if in_window > self.margins.violation_limit {
            self.state = ModuleState::Suspended {
                reason: SuspendReason::TooManyViolations,
            };
            suspended_now = true;
        }
        let output = if raw.status == Status::Ok {
            raw.output.clone()
        } else {
            Vec::new()
        };
        Ok(Enforced {
            raw,
            output,
            violation,
            suspended_now,
        })
    }

    pub fn memory_digest(&self) -> Hash32 {
        self.live.memory_digest()
    }
}
