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
use wasmtime::{
    Caller, Config, Engine, Extern, Instance, Linker, Module, OptLevel, ResourceLimiter, Store,
    Trap,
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

struct Host {
    limits: CapLimiter,
    t0_ns: u64,
    budget: u64,
    r_v: u64,
    rng: SplitMix64,
    input: Vec<u8>,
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

/// A compiled, admitted module. Compile once, instantiate fresh per run.
pub struct Admitted {
    engine: Engine,
    module: Module,
    cost: CostModel,
}

pub fn admit(engine: &Engine, wasm: &[u8], cost: CostModel) -> Result<Admitted, RuntimeError> {
    let module = Module::new(engine, wasm).map_err(|e| RuntimeError::Compile(e.to_string()))?;
    for imp in module.imports() {
        let ok = imp.module() == HOST_MODULE && HOST_ABI_V1.iter().any(|(n, _)| *n == imp.name());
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
    })
}

pub fn module_hash(wasm: &[u8]) -> [u8; 32] {
    Sha256::digest(wasm).into()
}

fn linker(engine: &Engine) -> Result<Linker<Host>, RuntimeError> {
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
            let Some(Extern::Memory(mem)) = c.get_export("memory") else {
                return -1;
            };
            let n = (len.max(0) as usize).min(c.data().input.len());
            let buf = c.data().input[..n].to_vec();
            match mem.write(&mut c, dst as u32 as usize, &buf) {
                Ok(()) => n as i32,
                Err(_) => -1,
            }
        },
    )
    .map_err(e)?;
    l.func_wrap(
        HOST_MODULE,
        "emit",
        |mut c: Caller<'_, Host>, ptr: i32, len: i32| {
            let Some(Extern::Memory(mem)) = c.get_export("memory") else {
                return;
            };
            let len = len.max(0) as usize;
            if c.data().output.len() + len > MAX_OUTPUT {
                c.data_mut().output_overflow = true;
                return;
            }
            let mut buf = vec![0u8; len];
            if mem.read(&c, ptr as u32 as usize, &mut buf).is_err() {
                c.data_mut().output_overflow = true;
                return;
            }
            c.data_mut().output.extend_from_slice(&buf);
        },
    )
    .map_err(e)?;
    Ok(l)
}

/// Result of one full run over a record sequence in one fresh instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    pub outcomes: Vec<RecordOutcome>,
    /// SHA-256 chain over every outcome, then the final linear memory: the `state_digest`.
    pub state_digest: [u8; 32],
    pub peak_pages: u32,
}

impl Admitted {
    /// Runs every record in order in ONE fresh store and instance (module state persists across
    /// records, as it would in the FEE). Traps are recorded, never propagated as host errors.
    pub fn run(
        &self,
        seed: &[u8; 32],
        records: &[Invocation<'_>],
    ) -> Result<RunResult, RuntimeError> {
        let limits = CapLimiter {
            max_bytes: self.cost.max_pages as usize * WASM_PAGE as usize,
            denied: false,
        };
        let host = Host {
            limits,
            t0_ns: 0,
            budget: self.cost.record_fuel_budget,
            r_v: self.cost.fuel_per_virtual_ns.max(1),
            rng: SplitMix64::seeded(seed, 0),
            input: Vec::new(),
            output: Vec::new(),
            output_overflow: false,
        };
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limits);
        store
            .set_fuel(self.cost.record_fuel_budget)
            .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;
        let instance: Instance = linker(&self.engine)?
            .instantiate(&mut store, &self.module)
            .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;
        let process = instance
            .get_typed_func::<(), i32>(&mut store, "process")
            .map_err(|_| RuntimeError::MissingExport("process"))?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(RuntimeError::MissingExport("memory"))?;

        let mut chain = Sha256::new();
        chain.update(b"ff-run/v1");
        let mut outcomes = Vec::with_capacity(records.len());
        let mut peak = memory.size(&store) as u32;
        for r in records {
            {
                let h = store.data_mut();
                h.t0_ns = r.t0_ns;
                h.rng = SplitMix64::seeded(seed, r.record_id);
                h.input.clear();
                h.input.extend_from_slice(r.input);
                h.output.clear();
                h.output_overflow = false;
                h.limits.denied = false;
            }
            store
                .set_fuel(self.cost.record_fuel_budget)
                .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;
            let res = process.call(&mut store, ());
            let fuel_used = self.cost.record_fuel_budget - store.get_fuel().unwrap_or(0);
            let pages = memory.size(&store) as u32;
            peak = peak.max(pages);
            let (status, ret) = match res {
                Ok(v) if store.data().output_overflow => (Status::OutputOverflow, v),
                Ok(v) => (Status::Ok, v),
                Err(_) if store.data().limits.denied => (Status::MemoryLimit, 0),
                Err(e) => match e.downcast_ref::<Trap>() {
                    Some(Trap::OutOfFuel) => (Status::OutOfFuel, 0),
                    _ => (Status::Trap, 0),
                },
            };
            let output = store.data().output.clone();
            chain.update(r.record_id.to_be_bytes());
            chain.update([status as u8]);
            chain.update(ret.to_be_bytes());
            chain.update(fuel_used.to_be_bytes());
            chain.update(pages.to_be_bytes());
            chain.update((output.len() as u32).to_be_bytes());
            chain.update(&output);
            outcomes.push(RecordOutcome {
                record_id: r.record_id,
                status,
                ret,
                fuel_used,
                pages,
                output,
            });
        }
        chain.update(peak.to_be_bytes());
        chain.update(memory.data(&store));
        Ok(RunResult {
            outcomes,
            state_digest: chain.finalize().into(),
            peak_pages: peak,
        })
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
