//! Canonical AttestationPayload, format 1 (Arch §7.6). THIS ENCODER IS NORMATIVE.
//!
//! Ported unchanged from `design-pitch-v1.1/p9-integration/rust/ff-bindings/src/attestation.rs`
//! (frozen 2026-11-30): 183 bytes, big-endian; corpus_version, n_pass, n_total u32; expiry and
//! submission_time u64 unix seconds. The TypeScript mirror must produce identical bytes;
//! `tests/payload_golden.rs` checks this encoder against the p9 golden vector.
//!
//! Signature scheme (A9, locked): each attestor signs EIP-191 personal_sign(keccak256(payload))
//! with a secp256k1 key. Any change ships as a new format version.
//! Wall-clock k·F is excluded by construction: there is no field for it.
//!
//! Scale note: integrity_q and efficiency_q are hundredths of a point (0..=10_000) in format 1.
//! The scorer works in ten-thousandths (Arch §6.8) and floors down on encode. See the gate report.

pub const PAYLOAD_FORMAT: u8 = 1;
pub const PAYLOAD_LEN: usize = 32 * 3 + 4 + 32 + 4 * 3 + 4 * 2 + 1 + 8 + 4 + 2 + 8 + 8; // 183

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationPayload {
    pub module_hash: [u8; 32],
    pub cost_model_id: [u8; 32],
    pub host_interface_id: [u8; 32],
    pub corpus_version: u32,
    pub corpus_root: [u8; 32],
    pub integrity_q: u32,
    pub efficiency_q: u32,
    pub ece_q: u32,
    pub n_pass: u32,
    pub n_total: u32,
    pub critical_failed: bool,
    pub fuel_p99: u64,
    pub peak_pages: u32,
    pub has_prob_outputs: bool,
    pub execution_tier: ExecutionTier,
    pub expiry: u64,
    pub submission_time: u64,
}

/// Only the WebAssembly tier exists (D12: no native microVM tier in v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionTier {
    WasmDeterministic = 0,
}

impl AttestationPayload {
    pub fn flags(&self) -> u16 {
        (self.has_prob_outputs as u16) | ((self.execution_tier as u16) << 1)
    }

    pub fn encode(&self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        let mut i = 0;
        let mut put = |b: &[u8]| {
            out[i..i + b.len()].copy_from_slice(b);
            i += b.len();
        };
        put(&self.module_hash);
        put(&self.cost_model_id);
        put(&self.host_interface_id);
        put(&self.corpus_version.to_be_bytes());
        put(&self.corpus_root);
        put(&self.integrity_q.to_be_bytes());
        put(&self.efficiency_q.to_be_bytes());
        put(&self.ece_q.to_be_bytes());
        put(&self.n_pass.to_be_bytes());
        put(&self.n_total.to_be_bytes());
        put(&[self.critical_failed as u8]);
        put(&self.fuel_p99.to_be_bytes());
        put(&self.peak_pages.to_be_bytes());
        put(&self.flags().to_be_bytes());
        put(&self.expiry.to_be_bytes());
        put(&self.submission_time.to_be_bytes());
        debug_assert_eq!(i, PAYLOAD_LEN);
        out
    }

    /// A failed critical assertion forces OIM to 0.
    pub fn normalized(mut self) -> Self {
        if self.critical_failed {
            self.integrity_q = 0;
        }
        self
    }
}

pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// The p9 golden fixture (synthetic values, no secrets).
pub fn golden_fixture() -> AttestationPayload {
    let h = |seed: u8| {
        let mut a = [0u8; 32];
        for (i, x) in a.iter_mut().enumerate() {
            *x = seed.wrapping_mul(31).wrapping_add(i as u8);
        }
        a
    };
    AttestationPayload {
        module_hash: h(1),
        cost_model_id: h(2),
        host_interface_id: h(3),
        corpus_version: 7,
        corpus_root: h(4),
        integrity_q: 9420,
        efficiency_q: 8115,
        ece_q: 21_400,
        n_pass: 18_842,
        n_total: 20_000,
        critical_failed: false,
        fuel_p99: 1_840_220,
        peak_pages: 38,
        has_prob_outputs: true,
        execution_tier: ExecutionTier::WasmDeterministic,
        expiry: 1_803_686_400,
        submission_time: 1_793_610_843,
    }
}
