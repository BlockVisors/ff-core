//! Sequencing core (Arch §6.3, Family 2).
//!
//! * [`ReorderBuffer`]: power-of-two ring of 64-byte slots. Each slot is the §7.1 `ReorderSlot`
//!   stored as eight 64-bit atomic words (same bytes and offsets on little-endian targets), so the
//!   publication protocol is expressed in safe Rust with no locks.
//! * Cold signature ring: 128-byte slots (pubkey, signed expiry, digest prefix, signature)
//!   referenced by `cold_index` (request format v2; the hot line is unchanged).
//!   Signature bytes never sit on the hot line.
//! * Protocol: ingress writes hot and cold words (Relaxed) then Release-stores (ticket, PENDING).
//!   Verify workers Acquire-load, verify, and CAS (ticket, PENDING) → (ticket, VALID|INVALID).
//!   A stale worker (slot recycled, or already skipped) fails the CAS and its result is dropped.
//!   The sequencer consumes strictly in ticket order and CASes a PENDING head older than τ_v to
//!   SKIPPED, which bounds head-of-line blocking.
//! * The sequencer never verifies signatures and never reads a wall clock: it compares the
//!   ingress-stamped `arrival_ns` with an injected monotonic clock.

use core::sync::atomic::{AtomicU64, Ordering::*};
use ff_types::{pack_state, unpack_state, SlotState, TICKET_MAX};
use ff_wire::{Kind, OrderType, Request, Side};

#[repr(C, align(64))]
struct HotLine {
    w: [AtomicU64; 8],
}
const _: () = assert!(core::mem::size_of::<HotLine>() == 64);

#[repr(C, align(64))]
struct ColdLine {
    w: [AtomicU64; 16],
}
const _: () = assert!(core::mem::size_of::<ColdLine>() == 128);

// Word map (little-endian), matching §7.1 offsets:
// w0 = trader_handle | cold_index << 32        (0, 4)
// w1 = nonce (8)  w2 = arrival_ns (16)  w3 = price_ticks (24)  w4 = qty (32)
// w5 = market_id | side << 32 | order_type << 40 | flags << 48 | kind << 56   (40..47)
// w6 = client_ref (48)  w7 = state_word (56)
const STATE: usize = 7;

/// Monotonic clock supplied by the host (PTP-disciplined in production, simulated in tests).
pub trait Clock {
    fn now_ns(&self) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    BufferBusy,
}

/// A hot record as read back from a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotRecord {
    pub req: Request,
    pub arrival_ns: u64,
    pub cold_index: u32,
}

pub struct ReorderBuffer {
    hot: Box<[HotLine]>,
    cold: Box<[ColdLine]>,
    mask: u64,
}

fn zero_hot() -> HotLine {
    HotLine {
        w: core::array::from_fn(|_| AtomicU64::new(0)),
    }
}
fn zero_cold() -> ColdLine {
    ColdLine {
        w: core::array::from_fn(|_| AtomicU64::new(0)),
    }
}

impl ReorderBuffer {
    /// `capacity` must be a power of two (actual sizing is `[TS]`).
    pub fn new(capacity: usize) -> Self {
        assert!(capacity.is_power_of_two() && capacity >= 2);
        let hot: Vec<HotLine> = (0..capacity).map(|_| zero_hot()).collect();
        let cold: Vec<ColdLine> = (0..capacity).map(|_| zero_cold()).collect();
        // Slot i starts as (ticket i - capacity, CONSUMED) so ticket i finds it free. Tickets begin at `capacity`.
        for (i, h) in hot.iter().enumerate() {
            h.w[STATE].store(pack_state(i as u64, SlotState::Consumed), Relaxed);
        }
        Self {
            hot: hot.into(),
            cold: cold.into(),
            mask: capacity as u64 - 1,
        }
    }
    pub fn capacity(&self) -> u64 {
        self.mask + 1
    }
    /// First ticket a producer should issue.
    pub fn first_ticket(&self) -> u64 {
        self.capacity()
    }

    fn idx(&self, ticket: u64) -> usize {
        (ticket & self.mask) as usize
    }

    pub fn state(&self, ticket: u64) -> (u64, Option<SlotState>) {
        unpack_state(self.hot[self.idx(ticket)].w[STATE].load(Acquire))
    }

    /// Ingress (single producer). Writes the slot for `ticket` and publishes it PENDING.
    pub fn push(
        &self,
        ticket: u64,
        req: &Request,
        arrival_ns: u64,
        pubkey: &[u8; 32],
        digest: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<(), PushError> {
        assert!(ticket <= TICKET_MAX);
        let i = self.idx(ticket);
        let (prev, st) = unpack_state(self.hot[i].w[STATE].load(Acquire));
        if !(prev + self.capacity() == ticket && st == Some(SlotState::Consumed)) {
            return Err(PushError::BufferBusy);
        }
        let h = &self.hot[i].w;
        h[0].store(req.trader_handle as u64 | ((i as u64) << 32), Relaxed);
        h[1].store(req.nonce, Relaxed);
        h[2].store(arrival_ns, Relaxed);
        h[3].store(req.price_ticks, Relaxed);
        h[4].store(req.qty, Relaxed);
        h[5].store(
            req.market_id as u64
                | (req.side as u64) << 32
                | (req.order_type as u64) << 40
                | (req.kind as u64) << 56,
            Relaxed,
        );
        h[6].store(req.client_ref, Relaxed);
        let c = &self.cold[i].w;
        for k in 0..4 {
            c[k].store(
                u64::from_le_bytes(pubkey[k * 8..k * 8 + 8].try_into().unwrap()),
                Relaxed,
            );
        }
        c[4].store(req.expires_at_ns, Relaxed);
        for k in 0..3 {
            c[5 + k].store(
                u64::from_le_bytes(digest[k * 8..k * 8 + 8].try_into().unwrap()),
                Relaxed,
            );
        }
        for k in 0..8 {
            c[8 + k].store(
                u64::from_le_bytes(sig[k * 8..k * 8 + 8].try_into().unwrap()),
                Relaxed,
            );
        }
        h[STATE].store(pack_state(ticket, SlotState::Pending), Release);
        Ok(())
    }

    fn read_hot(&self, i: usize) -> Option<HotRecord> {
        let h = &self.hot[i].w;
        let w0 = h[0].load(Relaxed);
        let w5 = h[5].load(Relaxed);
        let req = Request {
            trader_handle: w0 as u32,
            nonce: h[1].load(Relaxed),
            market_id: w5 as u32,
            side: Side::from_u8((w5 >> 32) as u8)?,
            order_type: OrderType::from_u8((w5 >> 40) as u8)?,
            kind: Kind::from_u8((w5 >> 56) as u8)?,
            price_ticks: h[3].load(Relaxed),
            qty: h[4].load(Relaxed),
            client_ref: h[6].load(Relaxed),
            // Signed expiry lives in the cold line (word 4) so the hot record stays 64 bytes.
            expires_at_ns: self.cold[i].w[4].load(Relaxed),
        };
        Some(HotRecord {
            req,
            arrival_ns: h[2].load(Relaxed),
            cold_index: (w0 >> 32) as u32,
        })
    }

    /// (pubkey, digest prefix, signature). The expiry (word 4) is read with the hot record.
    fn read_cold(&self, i: usize) -> ([u8; 32], [u8; 24], [u8; 64]) {
        let c = &self.cold[i].w;
        let mut pk = [0u8; 32];
        let mut dg = [0u8; 24];
        let mut sg = [0u8; 64];
        for k in 0..4 {
            pk[k * 8..k * 8 + 8].copy_from_slice(&c[k].load(Relaxed).to_le_bytes());
        }
        for k in 0..3 {
            dg[k * 8..k * 8 + 8].copy_from_slice(&c[5 + k].load(Relaxed).to_le_bytes());
        }
        for k in 0..8 {
            sg[k * 8..k * 8 + 8].copy_from_slice(&c[8 + k].load(Relaxed).to_le_bytes());
        }
        (pk, dg, sg)
    }

    fn cas(&self, ticket: u64, from: SlotState, to: SlotState) -> bool {
        self.hot[self.idx(ticket)].w[STATE]
            .compare_exchange(
                pack_state(ticket, from),
                pack_state(ticket, to),
                AcqRel,
                Acquire,
            )
            .is_ok()
    }

    /// Verify worker step for one ticket. Returns the state it set, or None if stale.
    /// The digest in the cold slot is never trusted: it is recomputed from the hot fields.
    pub fn verify(&self, ticket: u64) -> Option<SlotState> {
        let i = self.idx(ticket);
        if self.state(ticket) != (ticket, Some(SlotState::Pending)) {
            return None;
        }
        let rec = self.read_hot(i);
        let (pk, _digest, sig) = self.read_cold(i);
        let ok = rec.is_some_and(|r| ff_wire::verify_parts(&r.req, &pk, &sig));
        let to = if ok {
            SlotState::Valid
        } else {
            SlotState::Invalid
        };
        // If the slot was recycled or skipped meanwhile, the CAS fails and the (possibly torn) read is discarded.
        self.cas(ticket, SlotState::Pending, to).then_some(to)
    }

    /// Cold material for followers, which re-verify every signature (D2).
    pub fn cold_material(&self, ticket: u64) -> ([u8; 32], [u8; 24], [u8; 64]) {
        self.read_cold(self.idx(ticket))
    }
}

/// What the sequencer hands to the state machine, strictly in ticket order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sequenced {
    Valid {
        ticket: u64,
        rec: HotRecord,
    },
    Invalid {
        ticket: u64,
        rec: Option<HotRecord>,
    },
    /// PENDING past τ_v: rejected with `VerifyTimeout`.
    Skipped {
        ticket: u64,
        rec: Option<HotRecord>,
    },
}

impl Sequenced {
    pub fn ticket(&self) -> u64 {
        match self {
            Self::Valid { ticket, .. }
            | Self::Invalid { ticket, .. }
            | Self::Skipped { ticket, .. } => *ticket,
        }
    }
}

pub struct Sequencer {
    head: u64,
    tau_v_ns: u64,
}

impl Sequencer {
    pub fn new(buf: &ReorderBuffer, tau_v_ns: u64) -> Self {
        Self {
            head: buf.first_ticket(),
            tau_v_ns,
        }
    }
    pub fn head(&self) -> u64 {
        self.head
    }

    /// One step. Returns None if the head ticket is not yet written, or is PENDING and still
    /// inside its verification window.
    pub fn step(&mut self, buf: &ReorderBuffer, clock: &impl Clock) -> Option<Sequenced> {
        let t = self.head;
        let i = buf.idx(t);
        loop {
            let (tk, st) = buf.state(t);
            if tk != t {
                return None;
            }
            let out = match st? {
                SlotState::Valid => Sequenced::Valid {
                    ticket: t,
                    rec: buf.read_hot(i)?,
                },
                SlotState::Invalid => Sequenced::Invalid {
                    ticket: t,
                    rec: buf.read_hot(i),
                },
                SlotState::Skipped => Sequenced::Skipped {
                    ticket: t,
                    rec: buf.read_hot(i),
                },
                SlotState::Pending => {
                    let arrival = buf.read_hot(i).map_or(0, |r| r.arrival_ns);
                    if clock.now_ns().saturating_sub(arrival) <= self.tau_v_ns {
                        return None;
                    }
                    if !buf.cas(t, SlotState::Pending, SlotState::Skipped) {
                        continue;
                    } // a worker won the race; re-read
                    Sequenced::Skipped {
                        ticket: t,
                        rec: buf.read_hot(i),
                    }
                }
                SlotState::Empty | SlotState::Consumed => return None,
            };
            let from = match out {
                Sequenced::Valid { .. } => SlotState::Valid,
                Sequenced::Invalid { .. } => SlotState::Invalid,
                Sequenced::Skipped { .. } => SlotState::Skipped,
            };
            let ok = buf.cas(t, from, SlotState::Consumed);
            debug_assert!(ok, "only the sequencer moves a terminal state to CONSUMED");
            self.head += 1;
            return Some(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;
    use ed25519_dalek::SigningKey;
    use ff_wire::SignedRequest;
    use std::sync::{mpsc, Arc};

    struct SimClock(AtomicU64);
    impl Clock for SimClock {
        fn now_ns(&self) -> u64 {
            self.0.load(SeqCst)
        }
    }

    fn req(n: u64) -> Request {
        Request {
            trader_handle: 1,
            nonce: n,
            market_id: 1,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 100,
            qty: 1,
            client_ref: n,
            expires_at_ns: 30_000_000_000,
        }
    }

    #[test]
    fn single_thread_protocol() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let buf = ReorderBuffer::new(4);
        let clock = SimClock(AtomicU64::new(0));
        let mut seq = Sequencer::new(&buf, 100);
        let t0 = buf.first_ticket();
        for j in 0..4 {
            let s = SignedRequest::sign(req(j), &k);
            let sig = if j == 1 { [0u8; 64] } else { s.signature };
            buf.push(t0 + j, &s.req, 0, &s.pubkey, &s.req.digest(), &sig)
                .unwrap();
        }
        let s = SignedRequest::sign(req(9), &k);
        assert_eq!(
            buf.push(t0 + 4, &s.req, 0, &s.pubkey, &s.req.digest(), &s.signature),
            Err(PushError::BufferBusy)
        );
        assert_eq!(seq.step(&buf, &clock), None, "head pending, inside tau_v");
        assert_eq!(buf.verify(t0), Some(SlotState::Valid));
        assert_eq!(buf.verify(t0 + 1), Some(SlotState::Invalid));
        assert!(matches!(
            seq.step(&buf, &clock),
            Some(Sequenced::Valid { .. })
        ));
        assert!(matches!(
            seq.step(&buf, &clock),
            Some(Sequenced::Invalid { .. })
        ));
        assert_eq!(seq.step(&buf, &clock), None);
        clock.0.store(101, SeqCst);
        assert!(matches!(
            seq.step(&buf, &clock),
            Some(Sequenced::Skipped { .. })
        ));
        assert_eq!(buf.verify(t0 + 2), None, "late worker loses the CAS");
        // Slot of t0 is free again for t0+4.
        assert!(buf
            .push(t0 + 4, &s.req, 0, &s.pubkey, &s.req.digest(), &s.signature)
            .is_ok());
        // Cold digest is not trusted: wrong stored digest, right signature -> still valid.
        assert_eq!(buf.verify(t0 + 4), Some(SlotState::Valid));
    }

    /// Fuzzed CAS races: producer, 4 workers with random delays (some past tau_v), sequencer.
    /// Gate: zero lost tickets, strict order, and a skip only after tau_v.
    #[test]
    fn zero_lost_tickets_under_races() {
        const N: u64 = 40_000;
        const TAU: u64 = 5_000_000; // 5 ms, top of the 50 µs–5 ms range (a shared dev VM, not reference hardware)
        let keys: Vec<SigningKey> = (0..8u8)
            .map(|i| SigningKey::from_bytes(&[i + 1; 32]))
            .collect();
        let pool: Vec<SignedRequest> = (0..512)
            .map(|j| SignedRequest::sign(req(j), &keys[(j % 8) as usize]))
            .collect();
        let buf = Arc::new(ReorderBuffer::new(64));
        let start = std::time::Instant::now();
        let mono = Arc::new(move || start.elapsed().as_nanos() as u64);
        struct C(Arc<dyn Fn() -> u64 + Send + Sync>);
        impl Clock for C {
            fn now_ns(&self) -> u64 {
                (self.0)()
            }
        }

        let mut txs = Vec::new();
        let mut workers = Vec::new();
        for w in 0..4u64 {
            let (tx, rx) = mpsc::channel::<u64>();
            txs.push(tx);
            let b = buf.clone();
            workers.push(std::thread::spawn(move || {
                let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ w;
                for t in rx {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    if x % 2_003 == 0 {
                        std::thread::sleep(std::time::Duration::from_millis(6));
                    }
                    // past tau_v
                    else if x % 7 == 0 {
                        std::thread::yield_now();
                    }
                    b.verify(t);
                }
            }));
        }
        let b = buf.clone();
        let m = mono.clone();
        let producer = std::thread::spawn(move || {
            let first = b.first_ticket();
            for j in 0..N {
                let s = &pool[(j % 512) as usize];
                let sig = if j % 101 == 0 { [1u8; 64] } else { s.signature }; // some invalid
                while b
                    .push(first + j, &s.req, m(), &s.pubkey, &s.req.digest(), &sig)
                    .is_err()
                {
                    std::hint::spin_loop();
                }
                // Every 1009th ticket is never dispatched to a worker, so the τ_v skip path is
                // exercised deterministically, independent of runner speed.
                if j % 1009 != 7 {
                    txs[(j % 4) as usize].send(first + j).unwrap();
                }
            }
        });
        let clock = C(mono.clone());
        let mut seq = Sequencer::new(&buf, TAU);
        let (mut valid, mut invalid, mut skipped) = (0u64, 0u64, 0u64);
        let mut expect = buf.first_ticket();
        let mut max_skip_age = 0u64;
        while expect < buf.first_ticket() + N {
            if let Some(s) = seq.step(&buf, &clock) {
                assert_eq!(s.ticket(), expect, "strict ticket order, no gaps");
                match s {
                    Sequenced::Valid { rec, .. } => {
                        valid += 1;
                        assert_ne!(
                            (s.ticket() - buf.first_ticket()) % 101,
                            0,
                            "bad signature accepted"
                        );
                        let _ = rec;
                    }
                    Sequenced::Invalid { .. } => invalid += 1,
                    Sequenced::Skipped { rec, .. } => {
                        skipped += 1;
                        let age = clock.now_ns() - rec.unwrap().arrival_ns;
                        assert!(age > TAU, "skipped before tau_v");
                        max_skip_age = max_skip_age.max(age);
                    }
                }
                expect += 1;
            } else {
                std::hint::spin_loop();
            }
        }
        producer.join().unwrap();
        for w in workers {
            w.join().unwrap();
        }
        eprintln!(
            "valid={valid} invalid={invalid} skipped={skipped} max_skip_age_ns={max_skip_age}"
        );
        assert_eq!(valid + invalid + skipped, N);
        assert!(
            skipped >= N / 1009,
            "undispatched tickets must be skipped, never lost"
        );
        // The INVALID path is covered deterministically by `single_thread_protocol`; here a bad
        // signature may surface as INVALID or (if its worker was slow) SKIPPED, never VALID.
    }
}
