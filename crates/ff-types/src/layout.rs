//! 64-byte single-cache-line records (Arch §7.1–7.3, D15, invariant I4).

use core::sync::atomic::{AtomicU64, Ordering};

/// ReorderSlot, Arch §7.1 (D15): 56-byte hot record + 8-byte atomic state word.
/// Signature bytes live in [`ColdSignatureSlot`], referenced by `cold_index`; never on this line.
#[repr(C, align(64))]
pub struct ReorderSlot {
    pub trader_handle: u32,    // 0
    pub cold_index: u32,       // 4
    pub nonce: u64,            // 8
    pub arrival_ns: u64,       // 16
    pub price_ticks: u64,      // 24
    pub qty: u64,              // 32
    pub market_id: u32,        // 40
    pub side: u8,              // 44
    pub order_type: u8,        // 45
    pub flags: u8,             // 46
    pub kind: u8,              // 47
    pub client_ref: u64,       // 48
    pub state_word: AtomicU64, // 56: ticket[63:8] | state[7:0]
}
const _: () = assert!(core::mem::size_of::<ReorderSlot>() == 64);
const _: () = assert!(core::mem::align_of::<ReorderSlot>() == 64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    Empty = 0,
    Pending = 1,
    Valid = 2,
    Invalid = 3,
    Skipped = 4,
    Consumed = 5,
}

impl SlotState {
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Empty,
            1 => Self::Pending,
            2 => Self::Valid,
            3 => Self::Invalid,
            4 => Self::Skipped,
            5 => Self::Consumed,
            _ => return None,
        })
    }
}

/// Ticket occupies bits 63:8, so tickets are limited to 56 bits.
pub const TICKET_MAX: u64 = (1u64 << 56) - 1;

#[inline]
pub const fn pack_state(ticket: u64, state: SlotState) -> u64 {
    ((ticket & TICKET_MAX) << 8) | state as u64
}
#[inline]
pub const fn unpack_state(word: u64) -> (u64, Option<SlotState>) {
    (word >> 8, SlotState::from_u8((word & 0xff) as u8))
}

impl ReorderSlot {
    /// Ticket-conditioned transition (Family 2): succeeds only if the slot still holds
    /// `ticket` in state `from`. A stale worker (ticket already recycled) can never write.
    #[inline]
    pub fn transition(&self, ticket: u64, from: SlotState, to: SlotState) -> bool {
        self.state_word
            .compare_exchange(
                pack_state(ticket, from),
                pack_state(ticket, to),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
    #[inline]
    pub fn observe(&self) -> (u64, Option<SlotState>) {
        unpack_state(self.state_word.load(Ordering::Acquire))
    }
}

/// ColdSignatureSlot (128 B, request format v2). Separate ring. The 256 B dual-signature
/// variant is reserved for Family 4. v2 keeps the size: the signed expiry takes 8 of the 32
/// bytes v1 spent on a copy of the digest, which was never trusted (verifiers recompute it).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct ColdSignatureSlot {
    pub pubkey: [u8; 32],
    pub expires_at_ns: u64,
    /// First 24 bytes of the request digest: a lookup hint only, never trusted.
    pub digest_prefix: [u8; 24],
    pub signature: [u8; 64],
}
const _: () = assert!(core::mem::size_of::<ColdSignatureSlot>() == 128);

/// VerdictEntry, Arch §7.2. Seqlock-written by the single writer; read lock-free.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerdictEntry {
    pub seq: u32,
    pub model_version: u32,
    pub key: u64,
    pub snapshot_time_ns: u64,
    pub expires_at_ns: u64, // snapshot_time_ns + TTL (I5)
    pub score_q16: u16,
    pub conf_q16: u16,
    pub overlay: u16,
    pub label: u8,
    pub flags: u8,
    pub reserved: [u8; 24],
}
const _: () = assert!(core::mem::size_of::<VerdictEntry>() == 64);
const _: () = assert!(core::mem::align_of::<VerdictEntry>() == 64);

pub mod verdict_flags {
    pub const KEY_CLASS_MASK: u8 = 0b0000_0011;
    pub const HYST_SHIFT: u8 = 2;
    pub const HYST_MASK: u8 = 0b0000_1100;
    pub const OVERRIDE_HOLD: u8 = 1 << 4;
    pub const OVERRIDE_RELEASE: u8 = 1 << 5;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DeltaKind {
    Request = 0,
    Fill = 1,
    Rest = 2,
    Cancel = 3,
    Reject = 4,
}

/// DeltaRecord, Arch §7.3. Entries between `commit_idx` and `producer_idx` double as the
/// speculative undo journal (execute-then-agree).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaRecord {
    pub seq_no: u64,          // 0
    pub kind: u8,             // 8
    pub _pad0: [u8; 7],       // 9
    pub target_slot: u32,     // 16
    pub prev_neighbor: u32,   // 20
    pub next_neighbor: u32,   // 24
    pub _pad1: u32,           // 28
    pub prior_remaining: u64, // 32
    pub fill_qty: u64,        // 40
    pub fill_price: u64,      // 48
    pub account_handle: u64,  // 56
}
const _: () = assert!(core::mem::size_of::<DeltaRecord>() == 64);
const _: () = assert!(core::mem::align_of::<DeltaRecord>() == 64);

impl DeltaRecord {
    /// Fixed big-endian byte encoding used for the byte-oriented `result_commitment` (D9).
    pub fn to_be_bytes(&self) -> [u8; 64] {
        let mut o = [0u8; 64];
        o[0..8].copy_from_slice(&self.seq_no.to_be_bytes());
        o[8] = self.kind;
        o[16..20].copy_from_slice(&self.target_slot.to_be_bytes());
        o[20..24].copy_from_slice(&self.prev_neighbor.to_be_bytes());
        o[24..28].copy_from_slice(&self.next_neighbor.to_be_bytes());
        o[32..40].copy_from_slice(&self.prior_remaining.to_be_bytes());
        o[40..48].copy_from_slice(&self.fill_qty.to_be_bytes());
        o[48..56].copy_from_slice(&self.fill_price.to_be_bytes());
        o[56..64].copy_from_slice(&self.account_handle.to_be_bytes());
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn reorder_slot_offsets_match_arch_7_1() {
        assert_eq!(offset_of!(ReorderSlot, cold_index), 4);
        assert_eq!(offset_of!(ReorderSlot, nonce), 8);
        assert_eq!(offset_of!(ReorderSlot, arrival_ns), 16);
        assert_eq!(offset_of!(ReorderSlot, price_ticks), 24);
        assert_eq!(offset_of!(ReorderSlot, qty), 32);
        assert_eq!(offset_of!(ReorderSlot, market_id), 40);
        assert_eq!(offset_of!(ReorderSlot, side), 44);
        assert_eq!(offset_of!(ReorderSlot, order_type), 45);
        assert_eq!(offset_of!(ReorderSlot, flags), 46);
        assert_eq!(offset_of!(ReorderSlot, kind), 47);
        assert_eq!(offset_of!(ReorderSlot, client_ref), 48);
        assert_eq!(offset_of!(ReorderSlot, state_word), 56);
    }

    #[test]
    fn verdict_entry_offsets_match_arch_7_2() {
        assert_eq!(offset_of!(VerdictEntry, model_version), 4);
        assert_eq!(offset_of!(VerdictEntry, key), 8);
        assert_eq!(offset_of!(VerdictEntry, snapshot_time_ns), 16);
        assert_eq!(offset_of!(VerdictEntry, expires_at_ns), 24);
        assert_eq!(offset_of!(VerdictEntry, score_q16), 32);
        assert_eq!(offset_of!(VerdictEntry, conf_q16), 34);
        assert_eq!(offset_of!(VerdictEntry, overlay), 36);
        assert_eq!(offset_of!(VerdictEntry, label), 38);
        assert_eq!(offset_of!(VerdictEntry, flags), 39);
        assert_eq!(offset_of!(VerdictEntry, reserved), 40);
    }

    #[test]
    fn delta_record_offsets_match_arch_7_3() {
        assert_eq!(offset_of!(DeltaRecord, kind), 8);
        assert_eq!(offset_of!(DeltaRecord, target_slot), 16);
        assert_eq!(offset_of!(DeltaRecord, prior_remaining), 32);
        assert_eq!(offset_of!(DeltaRecord, account_handle), 56);
    }

    #[test]
    fn state_word_round_trip_and_ticket_cas() {
        let w = pack_state(0x00ab_cdef_0123_4567, SlotState::Valid);
        assert_eq!(
            unpack_state(w),
            (0x00ab_cdef_0123_4567, Some(SlotState::Valid))
        );
        let slot = ReorderSlot {
            trader_handle: 0,
            cold_index: 0,
            nonce: 0,
            arrival_ns: 0,
            price_ticks: 0,
            qty: 0,
            market_id: 0,
            side: 0,
            order_type: 0,
            flags: 0,
            kind: 0,
            client_ref: 0,
            state_word: AtomicU64::new(pack_state(7, SlotState::Pending)),
        };
        assert!(
            !slot.transition(6, SlotState::Pending, SlotState::Valid),
            "stale ticket must not write"
        );
        assert!(slot.transition(7, SlotState::Pending, SlotState::Valid));
        assert!(
            !slot.transition(7, SlotState::Pending, SlotState::Skipped),
            "only one terminal transition"
        );
        assert_eq!(slot.observe(), (7, Some(SlotState::Valid)));
    }
}
