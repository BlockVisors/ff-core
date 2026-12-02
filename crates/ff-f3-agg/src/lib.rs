//! `ffd-f3-agg` (Arch §6.11). **Shadow mode only.** Produces the aggregate B_t; it never applies
//! anything. The limiter is a separate crate and process with no code shared with this one.
//!
//! Per report: device signature, attestation (measurement allow-list and platform key), enrolled
//! and not revoked, strictly increasing epoch_counter per device, freshness within Δ_fresh.
//! Aggregate: fewer than k_min distinct terminals ⇒ neutral; else trimmed mean (integer), then
//! asymmetric smoothing B_t = clamp(B_prev + clamp(B_raw − B_prev, −r_down·Δ_b, +r_up·Δ_b), 0, 1).
//! Individual indices are dropped as soon as the aggregate is computed (T_ret = 0 here).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use ff_f3_terminal::{quote_message, ArousalReport};
use std::collections::{BTreeMap, BTreeSet};

/// Q16 neutral value (0.5).
pub const NEUTRAL_Q16: u32 = 32_768;

#[derive(Clone, Debug)]
pub struct AggParams {
    pub k_min: usize,
    /// Trimmed fraction per tail, permille (100–250).
    pub trim_permille: u32,
    pub fresh_ns: u64,
    /// Max rise / fall per update, Q16.
    pub r_up_q16: u32,
    pub r_down_q16: u32,
    pub measurements: BTreeSet<[u8; 32]>,
    pub platform_keys: BTreeSet<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    NotEnrolled,
    Revoked,
    BadSignature,
    BadAttestation,
    Replay,
    Stale,
    BadBits,
}

#[derive(Default)]
pub struct Registry {
    enrolled: BTreeSet<[u8; 32]>,
    revoked: BTreeSet<[u8; 32]>,
    last_epoch: BTreeMap<[u8; 32], u64>,
}

impl Registry {
    pub fn enroll(&mut self, id: [u8; 32]) {
        self.enrolled.insert(id);
        self.revoked.remove(&id);
    }
    /// Deactivates the key within one reporting window: later reports are rejected.
    pub fn revoke(&mut self, id: [u8; 32]) {
        self.revoked.insert(id);
    }
}

pub struct Aggregator {
    pub p: AggParams,
    pub reg: Registry,
    b_prev_q16: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggOutput {
    pub b_raw_q16: u32,
    pub b_t_q16: u32,
    pub terminals: usize,
    pub neutral: bool,
}

impl Aggregator {
    pub fn new(p: AggParams) -> Self {
        assert!((100..=250).contains(&p.trim_permille) && p.k_min >= 1);
        Self {
            p,
            reg: Registry::default(),
            b_prev_q16: NEUTRAL_Q16,
        }
    }

    pub fn verify(&mut self, r: &ArousalReport, now_ns: u64) -> Result<u32, Reject> {
        if !self.reg.enrolled.contains(&r.device_key_id) {
            return Err(Reject::NotEnrolled);
        }
        if self.reg.revoked.contains(&r.device_key_id) {
            return Err(Reject::Revoked);
        }
        if !(4..=8).contains(&r.bits) || (r.s_q as u32) >> r.bits != 0 {
            return Err(Reject::BadBits);
        }
        let body = ArousalReport::body(
            &r.device_key_id,
            r.s_q,
            r.bits,
            r.window_time,
            r.epoch_counter,
            r.freshness,
        );
        let vk = VerifyingKey::from_bytes(&r.device_key_id).map_err(|_| Reject::BadSignature)?;
        vk.verify_strict(&body, &Signature::from_bytes(&r.signature))
            .map_err(|_| Reject::BadSignature)?;
        let a = &r.attestation;
        if !self.p.measurements.contains(&a.measurement)
            || !self.p.platform_keys.contains(&a.platform_pubkey)
        {
            return Err(Reject::BadAttestation);
        }
        let pk =
            VerifyingKey::from_bytes(&a.platform_pubkey).map_err(|_| Reject::BadAttestation)?;
        pk.verify_strict(
            &quote_message(&a.measurement, &r.digest()),
            &Signature::from_bytes(&a.quote_sig),
        )
        .map_err(|_| Reject::BadAttestation)?;
        if now_ns < r.freshness || now_ns - r.freshness > self.p.fresh_ns {
            return Err(Reject::Stale);
        }
        let last = self
            .reg
            .last_epoch
            .get(&r.device_key_id)
            .copied()
            .unwrap_or(0);
        if r.epoch_counter <= last {
            return Err(Reject::Replay);
        }
        self.reg.last_epoch.insert(r.device_key_id, r.epoch_counter);
        // Normalize to Q16 regardless of bit width.
        Ok(((r.s_q as u32) << 16) >> r.bits)
    }

    /// One update Δ_b over this window's reports. Rejected reports are dropped; at most one value
    /// per terminal (the latest epoch) counts.
    pub fn update(&mut self, reports: &[ArousalReport], now_ns: u64) -> (AggOutput, Vec<Reject>) {
        let mut per: BTreeMap<[u8; 32], (u64, u32)> = BTreeMap::new();
        let mut rejects = Vec::new();
        for r in reports {
            match self.verify(r, now_ns) {
                Ok(v) => {
                    let e = per.entry(r.device_key_id).or_insert((0, 0));
                    if r.epoch_counter > e.0 {
                        *e = (r.epoch_counter, v);
                    }
                }
                Err(x) => rejects.push(x),
            }
        }
        let mut vals: Vec<u32> = per.into_values().map(|x| x.1).collect();
        let n = vals.len();
        let (b_raw, neutral) = if n < self.p.k_min {
            (NEUTRAL_Q16, true)
        } else {
            (trimmed_mean(&mut vals, self.p.trim_permille), false)
        };
        vals.iter_mut().for_each(|v| *v = 0); // individual indices discarded
        let d = b_raw as i64 - self.b_prev_q16 as i64;
        let step = d.clamp(-(self.p.r_down_q16 as i64), self.p.r_up_q16 as i64);
        let b_t = (self.b_prev_q16 as i64 + step).clamp(0, 65_536) as u32;
        self.b_prev_q16 = b_t;
        (
            AggOutput {
                b_raw_q16: b_raw,
                b_t_q16: b_t,
                terminals: n,
                neutral,
            },
            rejects,
        )
    }
}

/// Integer trimmed mean: drop ⌊n·trim⌋ from each tail.
pub fn trimmed_mean(v: &mut [u32], trim_permille: u32) -> u32 {
    v.sort_unstable();
    let t = v.len() * trim_permille as usize / 1_000;
    let core = &v[t..v.len() - t];
    (core.iter().map(|&x| x as u64).sum::<u64>() / core.len().max(1) as u64) as u32
}

/// Count trimmed per tail for n values (adversaries up to this many per tail are bounded).
pub fn trimmed_per_tail(n: usize, trim_permille: u32) -> usize {
    n * trim_permille as usize / 1_000
}
