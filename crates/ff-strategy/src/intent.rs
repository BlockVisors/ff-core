//! Order intents a module emits through `emit_order`, and the book/position views it reads.
//! All little-endian (the guest's native order). The host turns each intent into an ordinary
//! `Request` from the module's vault account, which then goes through the same sequenced risk
//! checks as any client request. A module has no other way to act.
//!
//! Intent (32 bytes): kind u8 · side u8 · order_type u8 · 5 zero bytes · price_ticks u64 ·
//! qty u64 · client_ref u64.  Book view (32 bytes): best bid px, bid qty, best ask px, ask qty
//! (0 when empty).  Position view (32 bytes): base available, base locked, quote available,
//! quote locked.

use ff_book::Engine as Book;
use ff_wire::{Kind, OrderType, Request, Side};

pub fn decode_intent(b: &[u8]) -> Option<(Kind, Side, OrderType, u64, u64, u64)> {
    if b.len() != ff_wasm_runtime::ORDER_LEN || b[3..8].iter().any(|x| *x != 0) {
        return None;
    }
    let u = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().expect("8"));
    Some((
        Kind::from_u8(b[0])?,
        Side::from_u8(b[1])?,
        OrderType::from_u8(b[2])?,
        u(8),
        u(16),
        u(24),
    ))
}

pub fn encode_intent(
    kind: Kind,
    side: Side,
    ot: OrderType,
    px: u64,
    qty: u64,
    cref: u64,
) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[0] = kind as u8;
    o[1] = side as u8;
    o[2] = ot as u8;
    o[8..16].copy_from_slice(&px.to_le_bytes());
    o[16..24].copy_from_slice(&qty.to_le_bytes());
    o[24..32].copy_from_slice(&cref.to_le_bytes());
    o
}

/// Converts a module's output into requests. Malformed intents are dropped and counted. Every
/// request carries the signed expiry the runner chose (request format v2).
pub fn to_requests(
    output: &[u8],
    account: u32,
    market: u32,
    mut next_nonce: u64,
    expires_at_ns: u64,
) -> (Vec<Request>, u32) {
    let mut reqs = Vec::new();
    let mut bad = 0;
    for chunk in output.chunks(ff_wasm_runtime::ORDER_LEN) {
        match decode_intent(chunk) {
            Some((kind, side, order_type, price_ticks, qty, client_ref)) => {
                reqs.push(Request {
                    trader_handle: account,
                    nonce: next_nonce,
                    market_id: market,
                    side,
                    order_type,
                    kind,
                    price_ticks,
                    qty,
                    client_ref,
                    expires_at_ns,
                });
                next_nonce += 1;
            }
            None => bad += 1,
        }
    }
    (reqs, bad)
}

pub fn book_view(book: &Book, market: u32) -> Vec<u8> {
    let mut o = Vec::with_capacity(32);
    for side in [Side::Buy, Side::Sell] {
        let (px, q) = book.best(market, side).unwrap_or((0, 0));
        o.extend_from_slice(&px.to_le_bytes());
        o.extend_from_slice(&q.to_le_bytes());
    }
    o
}

pub fn position_view(book: &Book, account: u32, base: u8, quote: u8) -> Vec<u8> {
    let mut o = Vec::with_capacity(32);
    for a in [base, quote] {
        let (avail, locked) = book.balance(account, a);
        o.extend_from_slice(&avail.to_le_bytes());
        o.extend_from_slice(&locked.to_le_bytes());
    }
    o
}
