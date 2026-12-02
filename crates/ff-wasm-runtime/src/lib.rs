//! Deterministic WebAssembly execution for The Crucible and runtime admission (Arch §6.6–6.7).
//!
//! Determinism discipline:
//! * Wasmtime pinned (`=27.0.0` in the workspace), fixed Cranelift settings, NaN canonicalization on,
//!   SIMD and relaxed SIMD off, threads off, one linear memory with a hard page cap.
//! * Fuel metering is the only notion of cost. Wall-clock time never enters a digest.
//! * The guest sees time only through `now()` = t₀ + ⌊fuel_used / R_v⌋ (virtual clock) and randomness
//!   only through `rand()` = SplitMix64 seeded from SHA-256(seed ‖ record_id).
//! * Imports are checked against a fixed whitelist before instantiation (fail closed).
//!
//! Any change to engine settings or the cost model changes [`CostModel::id`]; any change to the host
//! ABI changes [`host_interface_id`]. Both are bound into the attestation payload.
//!
//! "Deterministic" here means: for the WebAssembly tier under a fixed engine and configuration.

use sha2::{Digest, Sha256};
pub use wasmtime::Engine;
use wasmtime::{
    Caller, Config, Extern, Instance, Linker, Module, OptLevel, ResourceLimiter, Store, Trap,
};

pub const WASMTIME_VERSION: &str = "27.0.0";
pub const WASM_PAGE: u64 = 65_536;
/// Max bytes a guest may emit per record.
pub const MAX_OUTPUT: usize = 256;

/// Host ABI v1. The order and signatures are hashed into `host_interface_id`.
pub const HOST_ABI_V1: &[(&str, &str)] = &[
    ("now", "() -> i64"),
    ("rand", "() -> i64"),
    ("input_len", "() -> i32"),
    ("read_input", "(i32, i32) -> i32"),
    ("emit", "(i32, i32) -> ()"),
];
pub const HOST_MODULE: &str = "ff";

pub fn host_interface_id() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ff-host-interface/v1");
    for (n, s) in HOST_ABI_V1 {
        h.update([0u8]);
        h.update(n.as_bytes());
        h.update([0u8]);
        h.update(s.as_bytes());
    }
    h.finalize().into()
}

/// Public cost model. Not a trade secret: it is bound into every credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CostModel {
    /// R_v: fuel units per virtual nanosecond tick of `now()`.
    pub fuel_per_virtual_ns: u64,
    /// Per-record fuel budget in the harness.
    pub record_fuel_budget: u64,
    /// Linear-memory cap in pages.
    pub max_pages: u32,
}

impl CostModel {
    pub const V1: CostModel = CostModel {
        fuel_per_virtual_ns: 4,
        record_fuel_budget: 50_000_000,
        max_pages: 256,
    };

    /// Binds the cost model AND every engine setting that can change fuel counts or results.
    pub fn id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-cost-model/v1");
        h.update(WASMTIME_VERSION.as_bytes());
        h.update(ENGINE_SETTINGS.as_bytes());
        h.update(self.fuel_per_virtual_ns.to_be_bytes());
        h.update(self.record_fuel_budget.to_be_bytes());
        h.update(self.max_pages.to_be_bytes());
        h.finalize().into()
    }
}

const ENGINE_SETTINGS: &str =
    "fuel=1;nan_canon=1;simd=0;relaxed_simd=0;threads=0;multi_memory=0;opt=speed";

pub fn engine() -> Result<Engine, RuntimeError> {
    let mut c = Config::new();
    c.consume_fuel(true)
        .cranelift_nan_canonicalization(true)
        .wasm_relaxed_simd(false)
        .wasm_simd(false)
        .wasm_multi_memory(false)
        .cranelift_opt_level(OptLevel::Speed);
    Engine::new(&c).map_err(|e| RuntimeError::Engine(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    Engine(String),
    Compile(String),
    /// Import outside the whitelist, or wrong signature: never instantiated.
    ForbiddenImport(String),
    MissingExport(&'static str),
    Instantiate(String),
}

/// SplitMix64 (public algorithm), seeded per record.
#[derive(Clone, Copy, Debug)]
pub struct SplitMix64(u64);
impl SplitMix64 {
    pub fn seeded(seed: &[u8; 32], record_id: u64) -> Self {
        let d: [u8; 32] = Sha256::new()
            .chain_update(seed)
            .chain_update(record_id.to_be_bytes())
            .finalize()
            .into();
        Self(u64::from_be_bytes(d[..8].try_into().expect("8 bytes")))
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Memory/table cap. A denied growth traps the invocation and is reported as `MemoryLimit`.
struct CapLimiter {
    max_bytes: usize,
    denied: bool,
}
impl ResourceLimiter for CapLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _max: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_bytes {
            self.denied = true;
            return Err(wasmtime::Error::msg("ff: memory cap"));
        }
        Ok(true)
    }
    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _max: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= 10_000)
    }
    fn instances(&self) -> usize {
        1
    }
    fn memories(&self) -> usize {
        1
    }
    fn tables(&self) -> usize {
        4
    }
}

/// Host interfaces. Each has its own fixed import list and its own `host_interface_id`, which a
/// credential binds; a module attested under one interface is never admitted under another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HostInterface {
    /// The Crucible scoring interface (Phase 0): `now`, `rand`, `input_len`, `read_input`, `emit`.
    CrucibleV1,
    /// The strategy interface (Arch §6.6): the v1 functions plus `read_book`, `read_position`,
    /// `read_param`, `read_judgment` and `emit_order`. The per-invocation context arrives as the
    /// invocation input in the [`StrategyCtx`] encoding, so the Crucible can attest strategy modules
    /// from ordinary corpus records.
    StrategyV1,
}

/// Functions added by [`HostInterface::StrategyV1`]. Order and signatures are hashed.
pub const STRATEGY_ABI_V1: &[(&str, &str)] = &[
    ("read_book", "(i32, i32) -> i32"),
    ("read_position", "(i32, i32) -> i32"),
    ("read_param", "(i32) -> i64"),
    ("read_judgment", "(i32) -> i64"),
    ("emit_order", "(i32, i32) -> i32"),
];

/// Returned by `read_param` / `read_judgment` when there is no value (absent or expired).
pub const NONE_I64: i64 = i64::MIN;
/// Bytes of one order intent emitted through `emit_order` (layout owned by the embedder).
pub const ORDER_LEN: usize = 32;

impl HostInterface {
    pub fn functions(&self) -> Vec<(&'static str, &'static str)> {
        let mut v = HOST_ABI_V1.to_vec();
        if *self == HostInterface::StrategyV1 {
            v.extend_from_slice(STRATEGY_ABI_V1);
        }
        v
    }
    pub fn id(&self) -> [u8; 32] {
        match self {
            // Unchanged from Phase 0 so existing credentials and parity evidence stay valid.
            HostInterface::CrucibleV1 => host_interface_id(),
            HostInterface::StrategyV1 => {
                let mut h = Sha256::new();
                h.update(b"ff-host-interface/strategy-v1");
                for (n, s) in self.functions() {
                    h.update([0u8]);
                    h.update(n.as_bytes());
                    h.update([0u8]);
                    h.update(s.as_bytes());
                }
                h.finalize().into()
            }
        }
    }
}

/// Per-invocation strategy context: what the module may read. Canonical encoding (all big-endian):
/// `book_len u16 · book · pos_len u16 · position · n_params u8 · (id u32 · value i64)* ·
///  n_judgments u8 · (question_id u32 · value i64)*` where a judgment value of [`NONE_I64`] means
/// "no unexpired sequenced value". The book and position byte layouts belong to the embedder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrategyCtx {
    pub book: Vec<u8>,
    pub position: Vec<u8>,
    pub params: Vec<(u32, i64)>,
    pub judgments: Vec<(u32, i64)>,
}

impl StrategyCtx {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(8 + self.book.len() + self.position.len());
        o.extend_from_slice(&(self.book.len() as u16).to_be_bytes());
        o.extend_from_slice(&self.book);
        o.extend_from_slice(&(self.position.len() as u16).to_be_bytes());
        o.extend_from_slice(&self.position);
        o.push(self.params.len() as u8);
        for (k, v) in &self.params {
            o.extend_from_slice(&k.to_be_bytes());
            o.extend_from_slice(&v.to_be_bytes());
        }
        o.push(self.judgments.len() as u8);
        for (k, v) in &self.judgments {
            o.extend_from_slice(&k.to_be_bytes());
            o.extend_from_slice(&v.to_be_bytes());
        }
        o
    }

    /// Strict decode: any malformed or trailing byte yields `None` (the host then exposes an empty
    /// context, so the module sees no book and no values: fail closed, still deterministic).
    pub fn decode(b: &[u8]) -> Option<Self> {
        struct Cur<'a>(&'a [u8], usize);
        impl<'a> Cur<'a> {
            fn take(&mut self, n: usize) -> Option<&'a [u8]> {
                let s = self.0.get(self.1..self.1.checked_add(n)?)?;
                self.1 += n;
                Some(s)
            }
            fn u16(&mut self) -> Option<usize> {
                Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?) as usize)
            }
            fn kv(&mut self) -> Option<Vec<(u32, i64)>> {
                let n = self.take(1)?[0] as usize;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = u32::from_be_bytes(self.take(4)?.try_into().ok()?);
                    let x = i64::from_be_bytes(self.take(8)?.try_into().ok()?);
                    v.push((k, x));
                }
                Some(v)
            }
        }
        let mut c = Cur(b, 0);
        let bl = c.u16()?;
        let book = c.take(bl)?.to_vec();
        let pl = c.u16()?;
        let position = c.take(pl)?.to_vec();
        let params = c.kv()?;
        let judgments = c.kv()?;
        if c.1 != b.len() {
            return None;
        }
        Some(StrategyCtx {
            book,
            position,
            params,
            judgments,
        })
    }
}

struct Host {
    limits: CapLimiter,
    t0_ns: u64,
    budget: u64,
    r_v: u64,
    rng: SplitMix64,
    input: Vec<u8>,
    ctx: StrategyCtx,
    output: Vec<u8>,
    output_overflow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    OutOfFuel = 1,
    MemoryLimit = 2,
    Trap = 3,
    OutputOverflow = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOutcome {
    pub record_id: u64,
    pub status: Status,
    pub ret: i32,
    pub fuel_used: u64,
    pub pages: u32,
    pub output: Vec<u8>,
}

/// One input record for a run.
#[derive(Clone, Debug)]
pub struct Invocation<'a> {
    pub record_id: u64,
    pub t0_ns: u64,
    pub input: &'a [u8],
}

/// Per-invocation fuel budget and linear-memory cap. The Crucible uses the cost model's values;
/// runtime admission derives tighter ones from the credential envelope (Arch §6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub fuel: u64,
    pub max_pages: u32,
}

/// A compiled, admitted module. Compile once, instantiate fresh per run.
pub struct Admitted {
    engine: Engine,
    module: Module,
    cost: CostModel,
    iface: HostInterface,
}

/// Admits a module for the Crucible interface (Phase 0 entry point).
pub fn admit(engine: &Engine, wasm: &[u8], cost: CostModel) -> Result<Admitted, RuntimeError> {
    admit_with(engine, wasm, cost, HostInterface::CrucibleV1)
}

/// Admits a module for a given host interface. Imports outside that interface's list are rejected
/// before anything is instantiated.
pub fn admit_with(
    engine: &Engine,
    wasm: &[u8],
    cost: CostModel,
    iface: HostInterface,
) -> Result<Admitted, RuntimeError> {
    let module = Module::new(engine, wasm).map_err(|e| RuntimeError::Compile(e.to_string()))?;
    let allowed = iface.functions();
    for imp in module.imports() {
        let ok = imp.module() == HOST_MODULE && allowed.iter().any(|(n, _)| *n == imp.name());
        if !ok {
            return Err(RuntimeError::ForbiddenImport(format!(
                "{}::{}",
                imp.module(),
                imp.name()
            )));
        }
    }
    if module.get_export("process").is_none() {
        return Err(RuntimeError::MissingExport("process"));
    }
    if module.get_export("memory").is_none() {
        return Err(RuntimeError::MissingExport("memory"));
    }
    Ok(Admitted {
        engine: engine.clone(),
        module,
        cost,
        iface,
    })
}

pub fn module_hash(wasm: &[u8]) -> [u8; 32] {
    Sha256::digest(wasm).into()
}

fn write_guest(c: &mut Caller<'_, Host>, dst: i32, len: i32, src: &[u8]) -> i32 {
    let Some(Extern::Memory(mem)) = c.get_export("memory") else {
        return -1;
    };
    let n = (len.max(0) as usize).min(src.len());
    let buf = src[..n].to_vec();
    match mem.write(c, dst as u32 as usize, &buf) {
        Ok(()) => n as i32,
        Err(_) => -1,
    }
}

fn linker(engine: &Engine, iface: HostInterface) -> Result<Linker<Host>, RuntimeError> {
    let mut l = Linker::new(engine);
    let e = |x: wasmtime::Error| RuntimeError::Instantiate(x.to_string());
    l.func_wrap(HOST_MODULE, "now", |c: Caller<'_, Host>| -> i64 {
        let used = c.data().budget - c.get_fuel().unwrap_or(0);
        (c.data().t0_ns + used / c.data().r_v) as i64
    })
    .map_err(e)?;
    l.func_wrap(HOST_MODULE, "rand", |mut c: Caller<'_, Host>| -> i64 {
        c.data_mut().rng.next() as i64
    })
    .map_err(e)?;
    l.func_wrap(HOST_MODULE, "input_len", |c: Caller<'_, Host>| -> i32 {
        c.data().input.len() as i32
    })
    .map_err(e)?;
    l.func_wrap(
        HOST_MODULE,
        "read_input",
        |mut c: Caller<'_, Host>, dst: i32, len: i32| -> i32 {
            let src = std::mem::take(&mut c.data_mut().input);
            let r = write_guest(&mut c, dst, len, &src);
            c.data_mut().input = src;
            r
        },
    )
    .map_err(e)?;
    l.func_wrap(
        HOST_MODULE,
        "emit",
        |mut c: Caller<'_, Host>, ptr: i32, len: i32| {
            emit_bytes(&mut c, ptr, len);
        },
    )
    .map_err(e)?;
    if iface == HostInterface::StrategyV1 {
        l.func_wrap(
            HOST_MODULE,
            "read_book",
            |mut c: Caller<'_, Host>, dst: i32, len: i32| -> i32 {
                let src = std::mem::take(&mut c.data_mut().ctx.book);
                let r = write_guest(&mut c, dst, len, &src);
                c.data_mut().ctx.book = src;
                r
            },
        )
        .map_err(e)?;
        l.func_wrap(
            HOST_MODULE,
            "read_position",
            |mut c: Caller<'_, Host>, dst: i32, len: i32| -> i32 {
                let src = std::mem::take(&mut c.data_mut().ctx.position);
                let r = write_guest(&mut c, dst, len, &src);
                c.data_mut().ctx.position = src;
                r
            },
        )
        .map_err(e)?;
        l.func_wrap(
            HOST_MODULE,
            "read_param",
            |c: Caller<'_, Host>, id: i32| -> i64 { lookup(&c.data().ctx.params, id as u32) },
        )
        .map_err(e)?;
        l.func_wrap(
            HOST_MODULE,
            "read_judgment",
            |c: Caller<'_, Host>, qid: i32| -> i64 { lookup(&c.data().ctx.judgments, qid as u32) },
        )
        .map_err(e)?;
        l.func_wrap(
            HOST_MODULE,
            "emit_order",
            |mut c: Caller<'_, Host>, ptr: i32, len: i32| -> i32 {
                if len as usize != ORDER_LEN {
                    return -1;
                }
                if emit_bytes(&mut c, ptr, len) {
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(e)?;
    }
    Ok(l)
}

fn lookup(kv: &[(u32, i64)], k: u32) -> i64 {
    kv.iter()
        .find(|(id, _)| *id == k)
        .map(|(_, v)| *v)
        .unwrap_or(NONE_I64)
}

/// Appends guest bytes to the output. Returns false (and flags overflow) on cap or bad pointer.
fn emit_bytes(c: &mut Caller<'_, Host>, ptr: i32, len: i32) -> bool {
    let Some(Extern::Memory(mem)) = c.get_export("memory") else {
        return false;
    };
    let len = len.max(0) as usize;
    if c.data().output.len() + len > MAX_OUTPUT {
        c.data_mut().output_overflow = true;
        return false;
    }
    let mut buf = vec![0u8; len];
    if mem.read(&*c, ptr as u32 as usize, &mut buf).is_err() {
        c.data_mut().output_overflow = true;
        return false;
    }
    c.data_mut().output.extend_from_slice(&buf);
    true
}

/// Result of one full run over a record sequence in one fresh instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    pub outcomes: Vec<RecordOutcome>,
    /// SHA-256 chain over every outcome, then the final linear memory: the `state_digest`.
    pub state_digest: [u8; 32],
    pub peak_pages: u32,
}

/// A live instance: module state persists across invocations, as it does in the FEE.
pub struct Live {
    store: Store<Host>,
    process: wasmtime::TypedFunc<(), i32>,
    memory: wasmtime::Memory,
    seed: [u8; 32],
    iface: HostInterface,
    limits: Limits,
    peak: u32,
    chain: Sha256,
}

impl Admitted {
    pub fn host_interface(&self) -> HostInterface {
        self.iface
    }
    pub fn cost_model(&self) -> CostModel {
        self.cost
    }

    /// Instantiates once with the given per-invocation limits.
    pub fn instantiate(&self, seed: &[u8; 32], limits: Limits) -> Result<Live, RuntimeError> {
        let host = Host {
            limits: CapLimiter {
                max_bytes: limits.max_pages as usize * WASM_PAGE as usize,
                denied: false,
            },
            t0_ns: 0,
            budget: limits.fuel,
            r_v: self.cost.fuel_per_virtual_ns.max(1),
            rng: SplitMix64::seeded(seed, 0),
            input: Vec::new(),
            ctx: StrategyCtx::default(),
            output: Vec::new(),
            output_overflow: false,
        };
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limits);
        store
            .set_fuel(limits.fuel)
            .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;
        let instance: Instance = linker(&self.engine, self.iface)?
            .instantiate(&mut store, &self.module)
            .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;
        let process = instance
            .get_typed_func::<(), i32>(&mut store, "process")
            .map_err(|_| RuntimeError::MissingExport("process"))?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(RuntimeError::MissingExport("memory"))?;
        let peak = memory.size(&store) as u32;
        let mut chain = Sha256::new();
        chain.update(b"ff-run/v1");
        Ok(Live {
            store,
            process,
            memory,
            seed: *seed,
            iface: self.iface,
            limits,
            peak,
            chain,
        })
    }

    /// Runs every record in order in ONE fresh store and instance (module state persists across
    /// records, as it would in the FEE). Traps are recorded, never propagated as host errors.
    pub fn run(
        &self,
        seed: &[u8; 32],
        records: &[Invocation<'_>],
    ) -> Result<RunResult, RuntimeError> {
        let mut live = self.instantiate(
            seed,
            Limits {
                fuel: self.cost.record_fuel_budget,
                max_pages: self.cost.max_pages,
            },
        )?;
        let mut outcomes = Vec::with_capacity(records.len());
        for r in records {
            outcomes.push(live.invoke(r)?);
        }
        let (state_digest, peak_pages) = live.finish();
        Ok(RunResult {
            outcomes,
            state_digest,
            peak_pages,
        })
    }
}

impl Live {
    /// One invocation under the instance's limits. A trap leaves the instance usable for the
    /// caller to decide (the runtime admission layer suspends on traps).
    pub fn invoke(&mut self, r: &Invocation<'_>) -> Result<RecordOutcome, RuntimeError> {
        {
            let h = self.store.data_mut();
            h.t0_ns = r.t0_ns;
            h.rng = SplitMix64::seeded(&self.seed, r.record_id);
            h.input.clear();
            h.input.extend_from_slice(r.input);
            h.ctx = if self.iface == HostInterface::StrategyV1 {
                StrategyCtx::decode(r.input).unwrap_or_default()
            } else {
                StrategyCtx::default()
            };
            h.output.clear();
            h.output_overflow = false;
            h.limits.denied = false;
        }
        self.store
            .set_fuel(self.limits.fuel)
            .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;
        let res = self.process.call(&mut self.store, ());
        let fuel_used = self.limits.fuel - self.store.get_fuel().unwrap_or(0);
        let pages = self.memory.size(&self.store) as u32;
        self.peak = self.peak.max(pages);
        let (status, ret) = match res {
            Ok(v) if self.store.data().output_overflow => (Status::OutputOverflow, v),
            Ok(v) => (Status::Ok, v),
            Err(_) if self.store.data().limits.denied => (Status::MemoryLimit, 0),
            Err(e) => match e.downcast_ref::<Trap>() {
                Some(Trap::OutOfFuel) => (Status::OutOfFuel, 0),
                _ => (Status::Trap, 0),
            },
        };
        let output = self.store.data().output.clone();
        let c = &mut self.chain;
        c.update(r.record_id.to_be_bytes());
        c.update([status as u8]);
        c.update(ret.to_be_bytes());
        c.update(fuel_used.to_be_bytes());
        c.update(pages.to_be_bytes());
        c.update((output.len() as u32).to_be_bytes());
        c.update(&output);
        Ok(RecordOutcome {
            record_id: r.record_id,
            status,
            ret,
            fuel_used,
            pages,
            output,
        })
    }

    pub fn peak_pages(&self) -> u32 {
        self.peak
    }

    /// Closes the outcome chain over the final linear memory: the run's `state_digest`.
    pub fn finish(mut self) -> ([u8; 32], u32) {
        self.chain.update(self.peak.to_be_bytes());
        self.chain.update(self.memory.data(&self.store));
        (self.chain.finalize().into(), self.peak)
    }

    /// Digest of the current linear memory (for cross-replica comparison without closing).
    pub fn memory_digest(&self) -> [u8; 32] {
        Sha256::digest(self.memory.data(&self.store)).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECHO: &str = r#"(module
      (import "ff" "now" (func $now (result i64)))
      (import "ff" "rand" (func $rand (result i64)))
      (import "ff" "input_len" (func $len (result i32)))
      (import "ff" "read_input" (func $read (param i32 i32) (result i32)))
      (import "ff" "emit" (func $emit (param i32 i32)))
      (memory (export "memory") 1)
      (global $calls (mut i64) (i64.const 0))
      (func (export "process") (result i32)
        (global.set $calls (i64.add (global.get $calls) (i64.const 1)))
        (drop (call $read (i32.const 0) (call $len)))
        (i64.store (i32.const 64) (call $now))
        (i64.store (i32.const 72) (call $rand))
        (i64.store (i32.const 80) (global.get $calls))
        (call $emit (i32.const 64) (i32.const 24))
        (i32.const 0)))"#;

    fn recs(inputs: &[Vec<u8>]) -> Vec<Invocation<'_>> {
        inputs
            .iter()
            .enumerate()
            .map(|(i, x)| Invocation {
                record_id: i as u64,
                t0_ns: 1_000_000 * i as u64,
                input: x,
            })
            .collect()
    }

    #[test]
    fn double_run_is_bit_identical_and_clock_is_virtual() {
        let e = engine().unwrap();
        let m = admit(&e, &wat::parse_str(ECHO).unwrap(), CostModel::V1).unwrap();
        let inputs: Vec<Vec<u8>> = (0..50u8).map(|i| vec![i; 16]).collect();
        let a = m.run(&[7; 32], &recs(&inputs)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = m.run(&[7; 32], &recs(&inputs)).unwrap();
        assert_eq!(a, b);
        // now() is t0 + fuel/R_v, so it is >= t0 and identical across runs regardless of wall time.
        let now = i64::from_le_bytes(a.outcomes[3].output[0..8].try_into().unwrap()) as u64;
        assert!(now >= 3_000_000 && now < 3_000_000 + 1_000);
        // Module state persists across records within a run.
        assert_eq!(
            u64::from_le_bytes(a.outcomes[49].output[16..24].try_into().unwrap()),
            50
        );
        // A different seed changes rand() and therefore the digest.
        assert_ne!(
            a.state_digest,
            m.run(&[8; 32], &recs(&inputs)).unwrap().state_digest
        );
    }

    #[test]
    fn forbidden_import_is_rejected_before_instantiation() {
        let e = engine().unwrap();
        let w = r#"(module (import "wasi_snapshot_preview1" "clock_time_get" (func (param i32 i64 i32) (result i32)))
                   (memory (export "memory") 1) (func (export "process") (result i32) (i32.const 0)))"#;
        assert!(matches!(
            admit(&e, &wat::parse_str(w).unwrap(), CostModel::V1),
            Err(RuntimeError::ForbiddenImport(_))
        ));
    }

    #[test]
    fn infinite_loop_runs_out_of_fuel_deterministically() {
        let e = engine().unwrap();
        let w = r#"(module (memory (export "memory") 1) (func (export "process") (result i32) (loop (br 0)) (i32.const 0)))"#;
        let m = admit(&e, &wat::parse_str(w).unwrap(), CostModel::V1).unwrap();
        let r = m
            .run(
                &[0; 32],
                &[Invocation {
                    record_id: 0,
                    t0_ns: 0,
                    input: &[],
                }],
            )
            .unwrap();
        assert_eq!(r.outcomes[0].status, Status::OutOfFuel);
        assert_eq!(r.outcomes[0].fuel_used, CostModel::V1.record_fuel_budget);
    }

    #[test]
    fn memory_cap_is_enforced() {
        let e = engine().unwrap();
        let w = r#"(module (memory (export "memory") 1)
                   (func (export "process") (result i32) (drop (memory.grow (i32.const 1000))) (i32.const 0)))"#;
        let m = admit(&e, &wat::parse_str(w).unwrap(), CostModel::V1).unwrap();
        let r = m
            .run(
                &[0; 32],
                &[Invocation {
                    record_id: 0,
                    t0_ns: 0,
                    input: &[],
                }],
            )
            .unwrap();
        assert_eq!(r.outcomes[0].status, Status::MemoryLimit);
        assert!(r.peak_pages <= CostModel::V1.max_pages);
    }

    #[test]
    fn ids_are_stable_and_sensitive() {
        assert_eq!(host_interface_id(), host_interface_id());
        let mut c = CostModel::V1;
        let a = c.id();
        c.fuel_per_virtual_ns += 1;
        assert_ne!(a, c.id());
    }
}
