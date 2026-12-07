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
