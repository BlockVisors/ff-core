//! Family 3 terminal prototype. **Shadow mode only** (Arch §6.11 gate): nothing it produces is
//! applied to live quoting until privacy counsel signs off, the D11 terminal check passes and the
//! shadow-mode outcome study is done.
//!
//! The secure element is simulated in software here. The production path is a hardware TEE whose
//! quote replaces [`Attestation`]; the report format does not change.
//!
//! Data handling enforced by construction:
//! * Raw samples (inter-beat intervals x₁, heart rate x₂) enter only [`SecureElement::ingest`] and
//!   are erased (overwritten, then cleared) at the end of every window.
//! * Only a 4–8 bit bounded physiological arousal index `s_q` leaves the element, inside a signed,
//!   attested report.
//! * No consent record, no reports. Revocation stops reports and erases the personal baseline.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

pub const REPORT_DOMAIN: &[u8] = b"ff-f3-report/v1";
pub const QUOTE_DOMAIN: &[u8] = b"ff-f3-quote/v1";

/// Signed consent record: disclosure text hash plus a physical-presence gesture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentRecord {
    pub disclosure_hash: [u8; 32],
    pub presence_gesture: bool,
    pub signed_at: u64,
}

/// Simulated TEE quote: the platform key signs (measurement ‖ report digest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub measurement: [u8; 32],
    pub platform_pubkey: [u8; 32],
    pub quote_sig: [u8; 64],
}

/// ArousalReport (Arch §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArousalReport {
    pub device_key_id: [u8; 32],
    pub s_q: u8,
    pub bits: u8,
    pub window_time: u64,
    pub epoch_counter: u64,
    pub freshness: u64,
    pub attestation: Attestation,
    pub signature: [u8; 64],
}

impl ArousalReport {
    /// Canonical bytes covered by the device signature and the quote.
    pub fn body(
        device_key_id: &[u8; 32],
        s_q: u8,
        bits: u8,
        window_time: u64,
        epoch_counter: u64,
        freshness: u64,
    ) -> Vec<u8> {
        let mut v = REPORT_DOMAIN.to_vec();
        v.extend(device_key_id);
        v.push(s_q);
        v.push(bits);
        v.extend(window_time.to_be_bytes());
        v.extend(epoch_counter.to_be_bytes());
        v.extend(freshness.to_be_bytes());
        v
    }
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(Self::body(
            &self.device_key_id,
            self.s_q,
            self.bits,
            self.window_time,
            self.epoch_counter,
            self.freshness,
        ))
        .into()
    }
}

pub fn quote_message(measurement: &[u8; 32], report_digest: &[u8; 32]) -> Vec<u8> {
    let mut m = QUOTE_DOMAIN.to_vec();
    m.extend(measurement);
    m.extend(report_digest);
    m
}

#[derive(Clone, Copy, Debug)]
pub struct TerminalParams {
    /// Samples per window W_s (one sample per heartbeat in this prototype).
    pub window_samples: usize,
    /// Windows kept for the rolling personal baseline (median).
    pub baseline_windows: usize,
    /// Output bits, 4..=8.
    pub bits: u8,
    /// Deviation scale: |dev| of this many permille maps to the sigmoid's ±4.
    pub scale_permille: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TerminalError {
    NoConsent,
    Revoked,
    WindowNotFull,
}

pub struct SecureElement {
    p: TerminalParams,
    device: SigningKey,
    platform: SigningKey,
    measurement: [u8; 32],
    consent: Option<ConsentRecord>,
    revoked: bool,
    ibi_ms: Vec<u32>,
    hr_bpm: Vec<u32>,
    baseline: Vec<(u32, u32)>, // per-window (median IBI variability, mean HR)
    epoch_counter: u64,
    pub erased_windows: u64,
}

/// Odd table σ over [-4, 4] in 1/8 steps, Q8 (terminal-local; shares no code with the limiter).
fn sigmoid_q8(x_q8: i64) -> u32 {
    // Padé-style rational: σ(x) ≈ 0.5 + x / (2·(|x| + 1.6)) is monotone and bounded in (0, 1).
    let ax = x_q8.abs();
    let half = 128i64;
    let v = half + (x_q8 * half) / (ax + 410); // 1.6 ≈ 410/256
    v.clamp(0, 255) as u32
}

fn median(v: &mut [u32]) -> u32 {
    v.sort_unstable();
    if v.is_empty() {
        0
    } else {
        v[v.len() / 2]
    }
}

impl SecureElement {
    pub fn new(
        p: TerminalParams,
        device: SigningKey,
        platform: SigningKey,
        measurement: [u8; 32],
    ) -> Self {
        assert!((4..=8).contains(&p.bits) && p.window_samples >= 4 && p.baseline_windows >= 1);
        Self {
            p,
            device,
            platform,
            measurement,
            consent: None,
            revoked: false,
            ibi_ms: Vec::new(),
            hr_bpm: Vec::new(),
            baseline: Vec::new(),
            epoch_counter: 0,
            erased_windows: 0,
        }
    }

    pub fn device_key_id(&self) -> [u8; 32] {
        self.device.verifying_key().to_bytes()
    }

    pub fn enroll(&mut self, c: ConsentRecord) -> bool {
        if !c.presence_gesture || self.revoked {
            return false;
        }
        self.consent = Some(c);
        true
    }

    /// Revocation: halts transmission and erases baseline and window state.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.consent = None;
        self.erase_window();
        for b in self.baseline.iter_mut() {
            *b = (0, 0);
        }
        self.baseline.clear();
    }

    pub fn ingest(&mut self, ibi_ms: u32, hr_bpm: u32) {
        if self.consent.is_none() || self.revoked {
            return;
        } // nothing is even buffered without consent
        self.ibi_ms.push(ibi_ms);
        self.hr_bpm.push(hr_bpm);
    }

    fn erase_window(&mut self) {
        for x in self.ibi_ms.iter_mut() {
            *x = 0;
        }
        for x in self.hr_bpm.iter_mut() {
            *x = 0;
        }
        self.ibi_ms.clear();
        self.hr_bpm.clear();
        self.erased_windows += 1;
    }

    pub fn raw_samples_held(&self) -> usize {
        self.ibi_ms.len() + self.hr_bpm.len()
    }

    /// Closes a window: derive x₁ (IBI variability: mean |ΔIBI|) and x₂ (mean HR), compare with the
    /// rolling personal median baseline, map through the table sigmoid, quantize, erase raw data,
    /// sign and attest.
    pub fn close_window(
        &mut self,
        window_time: u64,
        now: u64,
    ) -> Result<ArousalReport, TerminalError> {
        if self.revoked {
            return Err(TerminalError::Revoked);
        }
        if self.consent.is_none() {
            return Err(TerminalError::NoConsent);
        }
        if self.ibi_ms.len() < self.p.window_samples {
            return Err(TerminalError::WindowNotFull);
        }
        let n = self.ibi_ms.len() as u64;
        let x1 = (self
            .ibi_ms
            .windows(2)
            .map(|w| w[0].abs_diff(w[1]) as u64)
            .sum::<u64>()
            * 1_000
            / (n - 1)) as u32; // µs-scale
        let x2 = (self.hr_bpm.iter().map(|&h| h as u64).sum::<u64>() * 1_000 / n) as u32;
        self.erase_window();
        let (b1, b2) = if self.baseline.is_empty() {
            (x1, x2)
        } else {
            (
                median(&mut self.baseline.iter().map(|b| b.0).collect::<Vec<_>>()),
                median(&mut self.baseline.iter().map(|b| b.1).collect::<Vec<_>>()),
            )
        };
        self.baseline.push((x1, x2));
        if self.baseline.len() > self.p.baseline_windows {
            self.baseline.remove(0);
        }
        // Arousal rises as IBI variability falls and HR rises (deviation in permille of baseline).
        let d1 = if b1 == 0 {
            0
        } else {
            (b1 as i64 - x1 as i64) * 1_000 / b1 as i64
        };
        let d2 = if b2 == 0 {
            0
        } else {
            (x2 as i64 - b2 as i64) * 1_000 / b2 as i64
        };
        let dev = (d1 + d2) / 2;
        let x_q8 = (dev * 1_024 / self.p.scale_permille.max(1) as i64).clamp(-1_024, 1_024); // ±4 in Q8
        let s = sigmoid_q8(x_q8);
        let s_q = (s >> (8 - self.p.bits)) as u8;
        self.epoch_counter += 1;
        let id = self.device_key_id();
        let body = ArousalReport::body(&id, s_q, self.p.bits, window_time, self.epoch_counter, now);
        let signature = self.device.sign(&body).to_bytes();
        let digest: [u8; 32] = Sha256::digest(&body).into();
        let quote_sig = self
            .platform
            .sign(&quote_message(&self.measurement, &digest))
            .to_bytes();
        Ok(ArousalReport {
            device_key_id: id,
            s_q,
            bits: self.p.bits,
            window_time,
            epoch_counter: self.epoch_counter,
            freshness: now,
            signature,
            attestation: Attestation {
                measurement: self.measurement,
                platform_pubkey: self.platform.verifying_key().to_bytes(),
                quote_sig,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn se() -> SecureElement {
        SecureElement::new(
            TerminalParams {
                window_samples: 30,
                baseline_windows: 5,
                bits: 6,
                scale_permille: 300,
            },
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
            [7; 32],
        )
    }
    fn feed(t: &mut SecureElement, ibi: u32, jitter: u32, hr: u32) {
        for i in 0..30u32 {
            t.ingest(ibi + (i % 2) * jitter, hr);
        }
    }

    #[test]
    fn no_consent_no_data() {
        let mut t = se();
        feed(&mut t, 800, 40, 70);
        assert_eq!(t.raw_samples_held(), 0);
        assert_eq!(t.close_window(1, 1), Err(TerminalError::NoConsent));
        assert!(!t.enroll(ConsentRecord {
            disclosure_hash: [1; 32],
            presence_gesture: false,
            signed_at: 0
        }));
    }

    #[test]
    fn index_rises_with_lower_variability_and_higher_hr_and_raw_is_erased() {
        let mut t = se();
        assert!(t.enroll(ConsentRecord {
            disclosure_hash: [1; 32],
            presence_gesture: true,
            signed_at: 0
        }));
        let mut last = 0;
        for w in 0..3 {
            feed(&mut t, 800, 40, 70);
            last = t.close_window(w, w).unwrap().s_q;
            assert_eq!(t.raw_samples_held(), 0);
        }
        feed(&mut t, 600, 5, 100);
        let high = t.close_window(9, 9).unwrap();
        assert!(
            high.s_q > last + 10,
            "baseline {last}, elevated {}",
            high.s_q
        );
        assert!(high.s_q < 64, "6-bit bound");
        t.revoke();
        feed(&mut t, 600, 5, 100);
        assert_eq!(t.close_window(10, 10), Err(TerminalError::Revoked));
        assert_eq!(t.raw_samples_held(), 0);
    }
}
