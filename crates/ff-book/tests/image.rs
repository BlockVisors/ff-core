//! Book images: a restored book is the same book. Same root, same bytes, and the same outcome
//! for every request that follows. Malformed images are refused without a panic.
// ff:synthetic-begin (test keys and values)

use ed25519_dalek::{Signer, SigningKey};
use ff_book::{registration_message, AccountLimits, Engine, ImageError, MarketCfg, Verdict};
use ff_wire::{Kind, OrderType, Request, Side};

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 17
    }
}

const LIMITS: AccountLimits = AccountLimits {
    max_order_qty: 1_000_000,
    max_notional: u64::MAX / 4,
    max_open_orders: 500,
};

/// A book that uses every part of the state: two markets, resting orders on both sides,
/// tombstones in the id map, bridged assets, held deposits, a registration and provisioning
/// records (one refused).
fn busy_book() -> Engine {
    let mut e = Engine::new(64, 4096, 1 << 20, 0);
    for (base, quote, lo) in [(0, 1, 1_000), (2, 1, 500)] {
        e.config_add_market(MarketCfg {
            base,
            quote,
            window_lo: lo,
            window: 256,
            band_ticks: 0,
            maker_bps: 3,
            taker_bps: 7,
            open: true,
        });
    }
    for a in 1..=8 {
        e.config_account(a, LIMITS);
        for asset in 0..3 {
            e.config_credit(a, asset, 1_000_000_000);
        }
        e.config_settlement_address(a, [a as u8; 20]);
    }
    e.config_bridged_asset(0, [0x70; 20], 1);
    e.config_bridged_asset(1, [0x71; 20], 2);
    let invite = SigningKey::from_bytes(&[0x5a; 32]);
    assert!(e
        .provision(1, 20, LIMITS, invite.verifying_key().to_bytes())
        .is_ok());
    assert!(e
        .provision(2, 3, LIMITS, invite.verifying_key().to_bytes())
        .is_err());
    let owner = [0xd1; 20];
    assert!(e.hold_unclaimed(owner, 0, 700));
    assert!(e.hold_unclaimed([0xd2; 20], 1, 9));
    let sig = invite.sign(&registration_message(&owner, 20)).to_bytes();
    assert!(e.register(owner, 20, &sig).is_ok());
    assert!(e.deposit(4, 1, 5_000));
    let p = e.journal.producer_idx();
    e.journal.commit_to(p);
    e
}

fn random_req(r: &mut Lcg, nonces: &mut [u64; 9]) -> Request {
    let id = 1 + (r.next() % 8) as u32;
    let side = if r.next() % 2 < 1 {
        Side::Buy
    } else {
        Side::Sell
    };
    let market = (r.next() % 2) as u32;
    let kind = match r.next() % 12 {
        0 | 1 => Kind::Cancel,
        2 => Kind::Replace,
        3 => Kind::Withdraw,
        _ => Kind::New,
    };
    let base_px = if market == 0 { 1_100 } else { 600 };
    let req = Request {
        trader_handle: id,
        nonce: nonces[id as usize],
        market_id: market,
        side,
        order_type: if r.next() % 5 < 1 {
            OrderType::Ioc
        } else {
            OrderType::Limit
        },
        kind,
        price_ticks: if kind == Kind::Withdraw {
            r.next() % 2
        } else {
            base_px + (r.next() % 40) - 20 + if side == Side::Sell { 3 } else { 0 }
        },
        qty: 1 + r.next() % 50,
        client_ref: r.next() % 40,
        expires_at_ns: u64::MAX,
    };
    nonces[id as usize] += 1;
    req
}

fn run(e: &mut Engine, r: &mut Lcg, nonces: &mut [u64; 9], n: usize) {
    for _ in 0..n {
        let q = random_req(r, nonces);
        e.apply(&q, Verdict::Valid);
    }
    let p = e.journal.producer_idx();
    e.journal.commit_to(p);
}

#[test]
fn a_restored_book_is_the_same_book() {
    let mut e = busy_book();
    let mut r = Lcg(11);
    let mut nonces = [0u64; 9];
    run(&mut e, &mut r, &mut nonces, 3_000);
    let img = e.encode_image().unwrap();
    let mut d = Engine::decode_image(&img, 1 << 20).unwrap();
    assert_eq!(d.state_root(), e.state_root());
    assert_eq!(d.encode_image().unwrap(), img, "canonical bytes");
    assert_eq!(d.journal.producer_idx(), e.journal.producer_idx());
    // Everything that follows comes out the same, record for record.
    let mut fills = 0;
    for i in 0..3_000 {
        let q = random_req(&mut r, &mut nonces);
        let (m1, m2) = (e.journal.producer_idx(), d.journal.producer_idx());
        let a = e.apply(&q, Verdict::Valid);
        let b = d.apply(&q, Verdict::Valid);
        assert_eq!(a, b, "outcome {i}");
        fills += a.fills.len();
        assert_eq!(
            e.result_commitment(m1, e.journal.producer_idx()),
            d.result_commitment(m2, d.journal.producer_idx()),
            "journal records {i}"
        );
        if i % 100 == 99 {
            let p = e.journal.producer_idx();
            e.journal.commit_to(p);
            let p = d.journal.producer_idx();
            d.journal.commit_to(p);
        }
    }
    assert!(fills > 200, "only {fills} fills");
    assert_eq!(d.state_root(), e.state_root());
}

#[test]
fn images_exist_only_at_commit_boundaries() {
    let mut e = busy_book();
    let mut r = Lcg(5);
    let mut nonces = [0u64; 9];
    let q = random_req(&mut r, &mut nonces);
    e.apply(&q, Verdict::Valid);
    assert_eq!(e.encode_image(), Err(ImageError::NotCommitted));
}

#[test]
fn malformed_images_are_refused_without_panicking() {
    let mut e = busy_book();
    let mut r = Lcg(3);
    let mut nonces = [0u64; 9];
    run(&mut e, &mut r, &mut nonces, 500);
    let img = e.encode_image().unwrap();
    // Every truncation (sampled: the image is large).
    let step = (img.len() / 2_000).max(1);
    for cut in (0..img.len()).step_by(step) {
        assert!(
            Engine::decode_image(&img[..cut], 1 << 10).is_err(),
            "cut {cut}"
        );
    }
    let mut t = img.clone();
    t.push(0);
    assert_eq!(
        Engine::decode_image(&t, 1 << 10).err(),
        Some(ImageError::Trailing(1))
    );
    // Flipped bytes decode to something else or are refused; never a panic.
    for i in (0..img.len()).step_by(step) {
        let mut f = img.clone();
        f[i] ^= 0xff;
        if let Ok(d) = Engine::decode_image(&f, 1 << 10) {
            assert_ne!(d.encode_image().unwrap(), img);
        }
    }
    assert!(Engine::decode_image(&img, 0).is_err());
}
// ff:synthetic-end

// --- Internals the state root does not hash directly must match what it does. ---

fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}

/// Offsets in an image (`ff-book-image/v1` layout): market 0's buy-side levels and bitmap,
/// the free-list head, and the id map's first entry and entry count.
struct Offsets {
    levels: usize,
    bits: usize,
    free_head: usize,
    ids: usize,
    ids_n: usize,
}

fn offsets(img: &[u8]) -> Offsets {
    let mut i = 16 + 8 + 4;
    let markets = be64(img, i) as usize;
    i += 8;
    let m0 = i;
    let window = u32::from_be_bytes(img[m0 + 10..m0 + 14].try_into().unwrap()) as usize;
    let side = window * 16 + window / 8;
    i += markets * (31 + 8 + 2 * side);
    let accounts = be64(img, i) as usize;
    i += 8 + accounts * (2 + 8 + 4 + 20 + 16 * 8);
    let slab = be64(img, i) as usize;
    i += 8 + slab * 42;
    let free_head = i;
    i += 4;
    let ids_n = be64(img, i) as usize;
    Offsets {
        levels: m0 + 31 + 8,
        bits: m0 + 31 + 8 + window * 16,
        free_head,
        ids: i + 8,
        ids_n,
    }
}

fn busy_image() -> (Engine, Vec<u8>) {
    let mut e = busy_book();
    let mut r = Lcg(23);
    let mut nonces = [0u64; 9];
    run(&mut e, &mut r, &mut nonces, 2_000);
    let img = e.encode_image().unwrap();
    (e, img)
}

#[test]
fn images_whose_internals_disagree_with_their_orders_are_refused() {
    let (_, img) = busy_image();
    let o = offsets(&img);
    assert!(Engine::decode_image(&img, 1 << 20).is_ok());
    let refused = |b: &[u8], why: &str| {
        assert_eq!(
            Engine::decode_image(b, 1 << 20).err(),
            Some(ImageError::BadValue(match why {
                "bitmap" => "price level bitmap",
                "empty" => "empty price level",
                "free" => "free list",
                "ids" => "id map",
                "chain" => "price level chain",
                _ => unreachable!(),
            })),
            "{why}"
        );
    };
    let level_qty = |li: usize| be64(&img, o.levels + li * 16 + 8);
    let empty = (0..256).find(|li| level_qty(*li) == 0).unwrap();
    let full = (0..256)
        .find(|li| level_qty(*li) > 0)
        .expect("a resting buy");

    // A bitmap bit for an empty level, or a cleared bit for a full one.
    let mut b = img.clone();
    b[o.bits + empty / 64 * 8 + 7 - (empty % 64) / 8] ^= 1 << (empty % 8);
    refused(&b, "bitmap");
    let mut b = img.clone();
    b[o.bits + full / 64 * 8 + 7 - (full % 64) / 8] ^= 1 << (full % 8);
    refused(&b, "bitmap");

    // An empty level that still points at a slot: the next order resting there would link to it.
    let mut b = img.clone();
    b[o.levels + empty * 16 + 4..o.levels + empty * 16 + 8].copy_from_slice(&0u32.to_be_bytes());
    refused(&b, "empty");

    // A level whose quantity is not the sum of its orders.
    let mut b = img.clone();
    let q = level_qty(full) + 1;
    b[o.levels + full * 16 + 8..o.levels + full * 16 + 16].copy_from_slice(&q.to_be_bytes());
    refused(&b, "chain");

    // A free list that skips a dead slot (its head moved one link on).
    let mut b = img.clone();
    let nil = u32::MAX.to_be_bytes();
    b[o.free_head..o.free_head + 4].copy_from_slice(&nil);
    refused(&b, "free");

    // An id map entry moved where lookups cannot reach it.
    let entry = |k: usize| o.ids + k * 17;
    let full_e = (0..o.ids_n).find(|k| img[entry(*k)] == 1).unwrap();
    let mut b = img.clone();
    let moved: Vec<u8> = img[entry(full_e)..entry(full_e) + 17].to_vec();
    let to = (full_e + o.ids_n / 2..)
        .map(|k| k % o.ids_n)
        .find(|k| img[entry(*k)] == 0)
        .unwrap();
    b[entry(to)..entry(to) + 17].copy_from_slice(&moved);
    b[entry(full_e)..entry(full_e) + 17].fill(0);
    refused(&b, "ids");
    // Or dropped.
    let mut b = img.clone();
    b[entry(full_e)] = 2;
    refused(&b, "ids");
}

#[test]
fn the_root_covers_free_list_order_and_configuration() {
    // Two books with the same orders and balances, whose free lists differ in order: the next
    // resting order lands in a different slot, so their roots must differ.
    let place = |e: &mut Engine, nonce: u64, client_ref: u64| {
        e.apply(
            &Request {
                trader_handle: 1,
                nonce,
                market_id: 0,
                side: Side::Buy,
                order_type: OrderType::Limit,
                kind: Kind::New,
                price_ticks: 1_050,
                qty: 1,
                client_ref,
                expires_at_ns: u64::MAX,
            },
            Verdict::Valid,
        )
    };
    let cancel = |e: &mut Engine, nonce: u64, client_ref: u64| {
        e.apply(
            &Request {
                trader_handle: 1,
                nonce,
                market_id: 0,
                side: Side::Buy,
                order_type: OrderType::Limit,
                kind: Kind::Cancel,
                price_ticks: 1_050,
                qty: 1,
                client_ref,
                expires_at_ns: u64::MAX,
            },
            Verdict::Valid,
        )
    };
    let mut a = busy_book();
    let mut b = busy_book();
    for e in [&mut a, &mut b] {
        place(e, 0, 1);
        place(e, 1, 2);
    }
    for (n, r) in [(2, 1), (3, 2)] {
        assert_eq!(cancel(&mut a, n, r).status, ff_book::Status::Cancelled);
    }
    for (n, r) in [(2, 2), (3, 1)] {
        assert_eq!(cancel(&mut b, n, r).status, ff_book::Status::Cancelled);
    }
    assert_ne!(a.state_root(), b.state_root(), "free-list order");
    // Same requests from here, different slots: the order slot is in the root anyway.
    place(&mut a, 4, 3);
    place(&mut b, 4, 3);
    assert_ne!(a.state_root(), b.state_root());

    // Configuration: a different fee, limit or bridge binding is a different book.
    let base = busy_book().state_root();
    let mut c = busy_book();
    c.config_set_market_open(1, false);
    assert_ne!(c.state_root(), base, "market config");
    let mut c = busy_book();
    c.config_account(
        5,
        AccountLimits {
            max_open_orders: 1,
            ..LIMITS
        },
    );
    assert_ne!(c.state_root(), base, "account limits");
    let mut c = busy_book();
    c.config_bridged_asset(2, [0x72; 20], 3);
    assert_ne!(c.state_root(), base, "bridged asset");
}

#[test]
fn the_incremental_root_always_equals_a_full_rebuild() {
    let mut e = busy_book();
    assert_eq!(e.state_root(), e.state_root_full());
    let mut r = Lcg(77);
    let mut nonces = [0u64; 9];
    let invite = SigningKey::from_bytes(&[0x6b; 32]);
    for round in 0..60u64 {
        // A run of requests, sometimes reverted (a refused batch), sometimes committed.
        let mark = e.journal.producer_idx();
        let saved = nonces;
        for _ in 0..(20 + r.next() % 80) {
            let q = random_req(&mut r, &mut nonces);
            e.apply(&q, Verdict::Valid);
            if r.next() % 7 < 1 {
                assert_eq!(
                    e.state_root(),
                    e.state_root_full(),
                    "round {round}, speculative"
                );
            }
        }
        // Bridge flows, held deposits and runtime provisioning ride the same journal.
        if round % 5 == 1 {
            e.deposit(1 + (round % 8) as u32, 1, 10 + round as u128);
            e.hold_unclaimed([0xc0 + (round % 4) as u8; 20], (round % 2) as u8, 3);
        }
        if round % 11 == 3 {
            let a = 30 + round as u32;
            let _ = e.provision(1_000 + round, a, LIMITS, invite.verifying_key().to_bytes());
            let addr = [0xe0 + (round % 16) as u8; 20];
            let sig = invite.sign(&registration_message(&addr, a)).to_bytes();
            let _ = e.register(addr, a, &sig);
        }
        assert_eq!(e.state_root(), e.state_root_full(), "round {round}");
        if r.next() % 3 < 1 {
            e.revert_to(mark);
            nonces = saved;
            assert_eq!(
                e.state_root(),
                e.state_root_full(),
                "round {round}, reverted"
            );
        } else {
            let p = e.journal.producer_idx();
            e.journal.commit_to(p);
        }
        // Clones, images and genesis configuration keep it exact too.
        if round % 13 == 6 {
            let c = e.clone();
            assert_eq!(c.state_root(), e.state_root_full());
            let img = e.encode_image().unwrap();
            let d = Engine::decode_image(&img, 1 << 20).unwrap();
            assert_eq!(d.state_root(), e.state_root());
            e.config_kill(2, round % 2 < 1);
            assert_eq!(e.state_root(), e.state_root_full(), "after config");
        }
    }
}
