//! Local cost measurements for the node's per-batch and per-checkpoint work: state root,
//! book image (snapshot) encode/decode and write, safety-state and log fsyncs, and encrypted
//! peer frames. Numbers are for the machine it runs on, not reference hardware.
//!
//! `cargo run --release -p ff-node --example costs [-- <dir on the disk to measure>]`
// ff:synthetic-begin (lab book, keys and sizes)

use ff_book::{AccountLimits, Engine, MarketCfg, Verdict};
use ff_wire::{Kind, OrderType, Request, Side};
use std::io::Write;
use std::time::{Duration, Instant};

struct Stats(Vec<Duration>);
impl Stats {
    fn pct(&self, p: usize) -> Duration {
        let mut v = self.0.clone();
        v.sort();
        v[(v.len() * p / 100).min(v.len() - 1)]
    }
    fn line(&self, what: &str) {
        println!(
            "{what:<44} p50 {:>10.1?}  p99 {:>10.1?}  max {:>10.1?}  (n={})",
            self.pct(50),
            self.pct(99),
            self.0.iter().max().unwrap(),
            self.0.len()
        );
    }
}

fn time(n: usize, mut f: impl FnMut()) -> Stats {
    Stats(
        (0..n)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed()
            })
            .collect(),
    )
}

/// A book with `max_orders` slots: `resting` orders placed, then every other one cancelled,
/// so the free list is long and scattered.
fn book(max_orders: u32, resting: u32) -> Engine {
    let accounts = 256u32;
    let mut e = Engine::new(accounts + 1, max_orders, 1 << 22, 0);
    e.config_add_market(MarketCfg {
        base: 0,
        quote: 1,
        window_lo: 10_000,
        window: 1024,
        band_ticks: 0,
        maker_bps: 2,
        taker_bps: 5,
        open: true,
    });
    for a in 1..=accounts {
        e.config_account(
            a,
            AccountLimits {
                max_order_qty: 1_000_000,
                max_notional: u64::MAX / 4,
                max_open_orders: u32::MAX,
            },
        );
        e.config_credit(a, 0, u64::MAX / 1024);
        e.config_credit(a, 1, u64::MAX / 1024);
    }
    let mut nonces = vec![0u64; accounts as usize + 1];
    let mut req = |e: &mut Engine, i: u32, kind: Kind| {
        let a = 1 + i % accounts;
        // Buys below 10_512, sells above: nothing crosses.
        let buy = i % 2 < 1;
        let r = Request {
            trader_handle: a,
            nonce: nonces[a as usize],
            market_id: 0,
            side: if buy { Side::Buy } else { Side::Sell },
            order_type: OrderType::Limit,
            kind,
            price_ticks: if buy {
                10_000 + u64::from(i % 500)
            } else {
                10_524 + u64::from(i % 500)
            },
            qty: 1 + u64::from(i % 7),
            client_ref: u64::from(i),
            expires_at_ns: u64::MAX,
        };
        nonces[a as usize] += 1;
        e.apply(&r, Verdict::Valid);
        if i % 1_000 == 999 {
            let p = e.journal.producer_idx();
            e.journal.commit_to(p);
        }
    };
    for i in 0..resting {
        req(&mut e, i, Kind::New);
    }
    for i in (0..resting).step_by(2) {
        req(&mut e, i, Kind::Cancel);
    }
    let p = e.journal.producer_idx();
    e.journal.commit_to(p);
    e
}

fn sync_dir(d: &std::path::Path) {
    if let Ok(f) = std::fs::File::open(d) {
        let _ = f.sync_all();
    }
}

/// A fresh link over loopback: (dialer's sealer, acceptor's opener).
async fn link_pair(l: &tokio::net::TcpListener) -> (ff_node::net::Sealer, ff_node::net::Sealer) {
    let network = [3u8; 32];
    let keys: Vec<_> = (0..2u8)
        .map(|i| k256::ecdsa::SigningKey::from_slice(&[i + 1; 32]).unwrap())
        .collect();
    let peers: Vec<_> = keys.iter().map(|k| *k.verifying_key()).collect();
    let addr = l.local_addr().unwrap();
    let (accepted, dialed) = tokio::join!(
        async {
            let (mut s, _) = l.accept().await.unwrap();
            ff_node::net::accept_hello(&mut s, 0, &network, &keys[0], &peers)
                .await
                .unwrap()
        },
        async {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            ff_node::net::dial_hello(&mut s, 1, 0, &network, &keys[1], &peers[0])
                .await
                .unwrap()
        }
    );
    (dialed, accepted.1)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("ff-costs-{}", std::process::id())));
    std::fs::create_dir_all(&dir).unwrap();
    println!(
        "ff-node costs on this machine; disk under {}",
        dir.display()
    );
    println!();

    for (slots, resting) in [(4_096u32, 4_000u32), (65_536, 64_000)] {
        let e = book(slots, resting);
        println!("book: {slots} order slots, {} live orders", resting / 2);
        let mut e = e;
        e.state_root();
        // A batch of 64 requests (32 new orders and their cancels, so the book keeps its
        // size), then the root: only the root is timed.
        let mut nonce = e.nonce(1);
        let mut roots = Vec::new();
        let mut placed = 0;
        for b in 0..200u64 {
            for k in 0..64u64 {
                let r = Request {
                    trader_handle: 1,
                    nonce,
                    market_id: 0,
                    side: Side::Buy,
                    order_type: OrderType::Limit,
                    kind: if k % 2 < 1 { Kind::New } else { Kind::Cancel },
                    price_ticks: 10_000 + (b * 7 + k / 2) % 500,
                    qty: 1,
                    client_ref: 10_000_000 + b * 64 + k / 2,
                    expires_at_ns: u64::MAX,
                };
                nonce += 1;
                let o = e.apply(&r, Verdict::Valid);
                placed += usize::from(o.status == ff_book::Status::Accepted);
            }
            let p = e.journal.producer_idx();
            e.journal.commit_to(p);
            let t = Instant::now();
            std::hint::black_box(e.state_root());
            roots.push(t.elapsed());
        }
        assert_eq!(placed, 200 * 32, "every new order rests");
        Stats(roots).line("  state root after a 64-request batch");
        // Spread out: 64 orders from 64 accounts at 64 prices, then their cancels in the next
        // batch, so every batch touches about 64 accounts, 64 slots and 64 levels.
        let mut roots = Vec::new();
        for b in 0..200u64 {
            for k in 0..64u64 {
                let a = 2 + k as u32;
                let r = Request {
                    trader_handle: a,
                    nonce: e.nonce(a),
                    market_id: 0,
                    side: Side::Buy,
                    order_type: OrderType::Limit,
                    kind: if b % 2 < 1 { Kind::New } else { Kind::Cancel },
                    price_ticks: 10_000 + (k * 7) % 500,
                    qty: 1,
                    client_ref: 20_000_000 + (b / 2) * 64 + k,
                    expires_at_ns: u64::MAX,
                };
                e.apply(&r, Verdict::Valid);
            }
            let p = e.journal.producer_idx();
            e.journal.commit_to(p);
            let t = Instant::now();
            std::hint::black_box(e.state_root());
            roots.push(t.elapsed());
        }
        Stats(roots).line("  state root after a spread-out 64-request batch");
        time(10, || {
            std::hint::black_box(e.state_root_full());
        })
        .line("  state root rebuilt from nothing");
        let img = e.encode_image().unwrap();
        time(20, || {
            std::hint::black_box(e.encode_image().unwrap());
        })
        .line(&format!("  image encode ({} KiB)", img.len() / 1024));
        time(20, || {
            std::hint::black_box(Engine::decode_image(&img, 1 << 16).unwrap());
        })
        .line("  image decode + derivation checks");
        let mut n = 0;
        time(10, || {
            let tmp = dir.join("snap.tmp");
            let mut f = std::fs::File::create(&tmp).unwrap();
            f.write_all(&img).unwrap();
            f.sync_all().unwrap();
            std::fs::rename(&tmp, dir.join(format!("snap-{n}.bin"))).unwrap();
            sync_dir(&dir);
            n += 1;
        })
        .line("  snapshot file write + fsync + rename");
        println!();
    }

    // One replica signature check (a vote; a commit certificate carries 2f+1 of them).
    {
        use k256::ecdsa::signature::{Signer, Verifier};
        let sk = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let vk = *sk.verifying_key();
        let msg = [0x42u8; 120];
        let sig: k256::ecdsa::Signature = sk.sign(&msg);
        time(200, || assert!(vk.verify(&msg, &sig).is_ok()))
            .line("replica signature verify (secp256k1 ECDSA)");
        time(200, || {
            let _: k256::ecdsa::Signature = sk.sign(&msg);
        })
        .line("replica signature sign (secp256k1 ECDSA)");
    }

    // Safety state and log: the two fsyncs on the vote and commit paths.
    let mut store =
        ff_node::store::Store::open(&dir.join("store"), [1; 32], 0, |_| Ok(())).unwrap();
    let safety = vec![0x5a; 2_048];
    time(200, || store.write_safety(&safety).unwrap())
        .line("safety.log append (2 KiB, one fdatasync)");
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("log.bin"))
        .unwrap();
    let batch = vec![0xa5; 64 * 148];
    time(200, || {
        log.write_all(&batch).unwrap();
        log.sync_data().unwrap();
    })
    .line("log append 64 requests + fdatasync");
    println!();

    // Encrypted peer links: handshake, and sealing/opening frames.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut hs = Vec::new();
    for _ in 0..50 {
        let t = Instant::now();
        link_pair(&l).await;
        hs.push(t.elapsed());
    }
    Stats(hs).line("peer handshake (loopback, both sides)");
    for size in [148usize, 64 * 1024, 1024 * 1024] {
        let (mut tx, mut rx) = link_pair(&l).await;
        let msg = vec![7u8; size];
        let mut frames = Vec::with_capacity(200);
        time(200, || frames.push(tx.seal(&msg).unwrap())).line(&format!("  seal frame ({size} B)"));
        let mut it = frames.iter();
        time(200, || {
            let f = it.next().unwrap();
            let len = u32::from_be_bytes(f[..4].try_into().unwrap());
            std::hint::black_box(rx.open(len, &f[4..]).unwrap());
        })
        .line(&format!("  open frame ({size} B)"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
// ff:synthetic-end
