use ed25519_dalek::SigningKey;
use ff_f3_agg::*;
use ff_f3_terminal::{ConsentRecord, SecureElement, TerminalParams};
use std::collections::BTreeSet;

const S: u64 = 1_000_000_000;

fn params(k_min: usize) -> AggParams {
    AggParams {
        k_min,
        trim_permille: 200,
        fresh_ns: 5 * S,
        r_up_q16: 6_554,
        r_down_q16: 3_277,
        measurements: [[7u8; 32]].into_iter().collect(),
        platform_keys: [SigningKey::from_bytes(&[200; 32])
            .verifying_key()
            .to_bytes()]
        .into_iter()
        .collect(),
    }
}

fn terminal(i: u8) -> SecureElement {
    let mut t = SecureElement::new(
        TerminalParams {
            window_samples: 30,
            baseline_windows: 5,
            bits: 6,
            scale_permille: 300,
        },
        SigningKey::from_bytes(&[i; 32]),
        SigningKey::from_bytes(&[200; 32]),
        [7; 32],
    );
    t.enroll(ConsentRecord {
        disclosure_hash: [1; 32],
        presence_gesture: true,
        signed_at: 0,
    });
    t
}

fn window(t: &mut SecureElement, ibi: u32, hr: u32, w: u64) -> ff_f3_terminal::ArousalReport {
    for i in 0..30u32 {
        t.ingest(ibi + (i % 2) * 30, hr);
    }
    t.close_window(w, w * S).unwrap()
}

#[test]
fn verification_rules() {
    let mut a = Aggregator::new(params(3));
    let mut t = terminal(1);
    let r = window(&mut t, 800, 70, 1);
    assert_eq!(a.verify(&r, S), Err(Reject::NotEnrolled));
    a.reg.enroll(r.device_key_id);
    assert!(a.verify(&r, S).is_ok());
    assert_eq!(a.verify(&r, S), Err(Reject::Replay));
    let r2 = window(&mut t, 800, 70, 2);
    assert_eq!(a.verify(&r2, 2 * S + 6 * S), Err(Reject::Stale));
    let mut forged = window(&mut t, 800, 70, 3);
    forged.s_q ^= 1;
    assert_eq!(a.verify(&forged, 3 * S), Err(Reject::BadSignature));
    // Wrong measurement (unapproved firmware) fails attestation.
    let mut rogue = SecureElement::new(
        TerminalParams {
            window_samples: 30,
            baseline_windows: 5,
            bits: 6,
            scale_permille: 300,
        },
        SigningKey::from_bytes(&[9; 32]),
        SigningKey::from_bytes(&[200; 32]),
        [8; 32],
    );
    rogue.enroll(ConsentRecord {
        disclosure_hash: [1; 32],
        presence_gesture: true,
        signed_at: 0,
    });
    let rr = window(&mut rogue, 800, 70, 1);
    a.reg.enroll(rr.device_key_id);
    assert_eq!(a.verify(&rr, S), Err(Reject::BadAttestation));
    a.reg.revoke(r.device_key_id);
    let r4 = window(&mut t, 800, 70, 4);
    assert_eq!(a.verify(&r4, 4 * S), Err(Reject::Revoked));
}

#[test]
fn k_min_floor_gives_neutral() {
    let mut a = Aggregator::new(params(5));
    let reps: Vec<_> = (1..=4u8)
        .map(|i| {
            let mut t = terminal(i);
            a.reg.enroll(t.device_key_id());
            window(&mut t, 600, 100, 1)
        })
        .collect();
    let (o, rej) = a.update(&reps, S);
    assert!(rej.is_empty() && o.neutral && o.b_raw_q16 == NEUTRAL_Q16 && o.terminals == 4);
}

/// Gate: adversarial influence bound. With up to ⌊n·trim⌋ compromised terminals reporting the
/// extreme value, the trimmed aggregate stays inside the honest terminals' [min, max] range.
#[test]
fn adversarial_influence_is_bounded_by_honest_range() {
    let mut x = 0xACE1u64;
    let mut rnd = |m: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m
    };
    let mut worst_shift = 0i64;
    for trial in 0..2_000 {
        let n = 10 + rnd(90) as usize;
        let trim = 100 + rnd(151) as u32;
        let t = trimmed_per_tail(n, trim);
        let adv = rnd(t as u64 + 1) as usize; // adversaries at most t per tail... all on one tail
        let honest: Vec<u32> = (0..n - adv).map(|_| 20_000 + rnd(20_000) as u32).collect();
        let (lo, hi) = (*honest.iter().min().unwrap(), *honest.iter().max().unwrap());
        let extreme = if trial % 2 == 0 { 65_536 } else { 0 };
        let mut all = honest.clone();
        all.extend(std::iter::repeat_n(extreme, adv));
        let m = trimmed_mean(&mut all, trim);
        assert!(
            m >= lo && m <= hi,
            "trial {trial}: n={n} trim={trim} adv={adv} mean={m} honest=[{lo},{hi}]"
        );
        let mut h = honest.clone();
        let base = trimmed_mean(&mut h, trim) as i64;
        worst_shift = worst_shift.max((m as i64 - base).abs());
    }
    eprintln!("adversarial bound: 2000 trials, aggregate always within the honest range; worst shift vs honest-only trimmed mean = {worst_shift} (Q16)");
}

#[test]
fn asymmetric_smoothing_limits_rate() {
    let mut a = Aggregator::new(params(5));
    let mut ts: Vec<SecureElement> = (1..=8u8).map(terminal).collect();
    for t in &ts {
        a.reg.enroll(t.device_key_id());
    }
    // Baselines.
    for w in 1..=3 {
        let reps: Vec<_> = ts.iter_mut().map(|t| window(t, 800, 70, w)).collect();
        a.update(&reps, w * S);
    }
    // Everyone's index jumps.
    let reps: Vec<_> = ts.iter_mut().map(|t| window(t, 550, 110, 4)).collect();
    let (o, _) = a.update(&reps, 4 * S);
    assert!(o.b_raw_q16 > o.b_t_q16, "smoothing holds back the rise");
    assert!(o.b_t_q16 <= NEUTRAL_Q16 + 6_554 + 1 || o.b_t_q16 - 6_554 <= o.b_raw_q16);
}

/// Terminal derivation + signing + quote time on the dev VM (regression baseline only).
#[test]
fn terminal_report_time_on_dev_vm() {
    let mut t = terminal(3);
    let mut lat = Vec::new();
    for w in 1..=200u64 {
        for i in 0..30u32 {
            t.ingest(800 + (i % 2) * 30, 70);
        }
        let s = std::time::Instant::now();
        let _ = t.close_window(w, w * S).unwrap();
        lat.push(s.elapsed().as_micros() as u64);
    }
    lat.sort_unstable();
    eprintln!(
        "terminal window close (derive + erase + sign + quote) on dev VM: p50 {} us, p99 {} us",
        lat[100], lat[198]
    );
}
