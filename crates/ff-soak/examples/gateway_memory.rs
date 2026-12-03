//! G-1 measurement: heap held by the gateway's duplicate cache at the soak's commit rate
//! (about 16,700 receipts per second in 10 ms batches), with the full cache and with the
//! retention cap, for the soak's 5-second client expiry and for the 60-second maximum.
//! Each case runs in its own process and reports its peak resident memory above the baseline
//! taken before the cache is filled.
//!
//! `cargo run --release -p ff-soak --example gateway_memory -- <expiry_s> <full|capped>`

use ff_book::{FillInfo, Outcome, Status};
use ff_replica::gateway::{Gateway, Limits};
use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};
fn rss() -> usize {
    ff_soak::rss_bytes().unwrap_or(0) as usize
}

const PER_BATCH: u64 = 167;
const BATCH_NS: u64 = 10_000_000;

fn run(expiry_ns: u64, limits: Limits, seconds: u64) -> (usize, usize, usize) {
    // ff:synthetic-begin: synthetic trader key for the measurement.
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    // ff:synthetic-end
    let base = rss();
    let mut g = Gateway::with_limits(limits);
    let mut peak = 0usize;
    let mut i = 0u64;
    for b in 0..seconds * 1_000_000_000 / BATCH_NS {
        let t = (b + 1) * BATCH_NS;
        g.on_batch_time(t);
        for _ in 0..PER_BATCH {
            i += 1;
            let req = Request {
                trader_handle: (i % 1_000) as u32,
                nonce: i,
                market_id: 0,
                side: Side::Buy,
                order_type: OrderType::Limit,
                kind: Kind::New,
                price_ticks: 100,
                qty: 1,
                client_ref: i,
                expires_at_ns: t + expiry_ns,
            };
            let s = SignedRequest::sign(req, &key);
            let fills = if i % 3 == 0 {
                vec![FillInfo {
                    maker_account: 1,
                    maker_client_ref: i,
                    qty: 1,
                    price: 100,
                }]
            } else {
                Vec::new()
            };
            let o = Outcome {
                status: if fills.is_empty() {
                    Status::Accepted
                } else {
                    Status::Filled
                },
                fills,
            };
            g.record(&ff_replica::receipt::build(&s, &o, b, [1; 32], t));
        }
        peak = peak.max(rss().saturating_sub(base));
    }
    (peak, g.len(), g.full_len())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let expiry_s: u64 = args.first().and_then(|a| a.parse().ok()).unwrap_or(60);
    let limits = match args.get(1).map(String::as_str) {
        Some("full") => Limits {
            full_retention_ns: u64::MAX,
            max_full: usize::MAX,
        },
        _ => Limits::default(),
    };
    // Run past the expiry so the cache reaches its steady size.
    let (peak, len, full) = run(expiry_s * 1_000_000_000, limits, expiry_s + 15);
    let tenths = (peak * 10) >> 20;
    println!(
        "{expiry_s} s | {} | {}.{} MiB | {len} | {full}",
        args.get(1).map_or("capped", String::as_str),
        tenths / 10,
        tenths % 10
    );
}
