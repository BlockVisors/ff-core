use ed25519_dalek::{Signer, SigningKey};
use ff_book::{
    registration_message, AccountLimits, Engine, MarketCfg, ProvisionRefusal, RegisterRefusal,
    RejectReason, Status, Verdict,
};
use ff_wire::{Kind, OrderType, Request, Side};

const FEE: u32 = 0;
const BASE: u8 = 0;
const QUOTE: u8 = 1;

fn engine(taker_bps: u32, maker_bps: u32) -> Engine {
    let mut e = Engine::new(64, 4096, 1 << 20, FEE);
    e.config_add_market(MarketCfg {
        base: BASE,
        quote: QUOTE,
        window_lo: 1_000,
        window: 256,
        band_ticks: 0,
        maker_bps,
        taker_bps,
        open: true,
    });
    for a in 1..=8 {
        e.config_account(
            a,
            AccountLimits {
                max_order_qty: 1_000_000,
                max_notional: u64::MAX / 4,
                max_open_orders: 500,
            },
        );
        e.config_credit(a, BASE, 1_000_000);
        e.config_credit(a, QUOTE, 1_000_000_000);
    }
    e
}

struct Trader {
    id: u32,
    nonce: u64,
}
impl Trader {
    fn req(
        &mut self,
        side: Side,
        ty: OrderType,
        kind: Kind,
        px: u64,
        qty: u64,
        cref: u64,
    ) -> Request {
        let r = Request {
            trader_handle: self.id,
            nonce: self.nonce,
            market_id: 0,
            side,
            order_type: ty,
            kind,
            price_ticks: px,
            qty,
            client_ref: cref,
            expires_at_ns: u64::MAX,
        };
        self.nonce += 1;
        r
    }
}

#[test]
fn price_time_priority_and_price_improvement() {
    let mut e = engine(0, 0);
    let (mut a, mut b, mut c) = (
        Trader { id: 1, nonce: 0 },
        Trader { id: 2, nonce: 0 },
        Trader { id: 3, nonce: 0 },
    );
    assert_eq!(
        e.apply(
            &a.req(Side::Sell, OrderType::Limit, Kind::New, 1_010, 5, 1),
            Verdict::Valid
        )
        .status,
        Status::Accepted
    );
    assert_eq!(
        e.apply(
            &b.req(Side::Sell, OrderType::Limit, Kind::New, 1_010, 5, 1),
            Verdict::Valid
        )
        .status,
        Status::Accepted
    );
    assert_eq!(
        e.apply(
            &b.req(Side::Sell, OrderType::Limit, Kind::New, 1_005, 2, 2),
            Verdict::Valid
        )
        .status,
        Status::Accepted
    );
    let o = e.apply(
        &c.req(Side::Buy, OrderType::Limit, Kind::New, 1_020, 8, 1),
        Verdict::Valid,
    );
    assert_eq!(o.status, Status::Filled);
    // Best price first (1005 from b), then time priority at 1010 (a before b).
    let seq: Vec<(u32, u64, u64)> = o
        .fills
        .iter()
        .map(|f| (f.maker_account, f.price, f.qty))
        .collect();
    assert_eq!(seq, vec![(2, 1_005, 2), (1, 1_010, 5), (2, 1_010, 1)]);
    // c locked at 1020 and paid maker prices: improvement released.
    let paid = 1_005 * 2 + 1_010 * 6;
    assert_eq!(e.balance(3, QUOTE), (1_000_000_000 - paid, 0));
    assert_eq!(e.balance(3, BASE), (1_000_000 + 8, 0));
    assert_eq!(e.best(0, Side::Sell), Some((1_010, 4)));
}

#[test]
fn fees_round_toward_venue_and_conserve() {
    let mut e = engine(25, 10);
    let (mut a, mut c) = (Trader { id: 1, nonce: 0 }, Trader { id: 3, nonce: 0 });
    e.apply(
        &a.req(Side::Sell, OrderType::Limit, Kind::New, 1_001, 3, 1),
        Verdict::Valid,
    );
    e.apply(
        &c.req(Side::Buy, OrderType::Ioc, Kind::New, 1_001, 3, 1),
        Verdict::Valid,
    );
    // Taker (buyer) receives 3 base: fee ceil(3*25/10000) = 1. Maker receives 3003 quote: fee ceil(3003*10/10000) = 4.
    assert_eq!(e.balance(FEE, BASE).0, 1);
    assert_eq!(e.balance(FEE, QUOTE).0, 4);
    assert_eq!(e.total(BASE), 8 * 1_000_000);
    assert_eq!(e.total(QUOTE), 8 * 1_000_000_000);
}

#[test]
fn ioc_postonly_stp_cancel_replace_and_nonce() {
    let mut e = engine(0, 0);
    let (mut a, mut b) = (Trader { id: 1, nonce: 0 }, Trader { id: 2, nonce: 0 });
    e.apply(
        &a.req(Side::Sell, OrderType::Limit, Kind::New, 1_010, 5, 1),
        Verdict::Valid,
    );
    assert_eq!(
        e.apply(
            &b.req(Side::Buy, OrderType::PostOnly, Kind::New, 1_010, 1, 1),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::PostOnlyWouldCross)
    );
    assert_eq!(
        e.apply(
            &b.req(Side::Buy, OrderType::Ioc, Kind::New, 1_000, 1, 2),
            Verdict::Valid
        )
        .status,
        Status::Cancelled
    );
    // STP: a's own buy would hit a's own sell -> taker cancelled, maker untouched.
    assert_eq!(
        e.apply(
            &a.req(Side::Buy, OrderType::Limit, Kind::New, 1_020, 2, 9),
            Verdict::Valid
        )
        .status,
        Status::Cancelled
    );
    assert_eq!(e.best(0, Side::Sell), Some((1_010, 5)));
    // Replace moves the order (loses priority) and keeps the client_ref.
    assert_eq!(
        e.apply(
            &a.req(Side::Sell, OrderType::Limit, Kind::Replace, 1_012, 4, 1),
            Verdict::Valid
        )
        .status,
        Status::Accepted
    );
    assert_eq!(e.best(0, Side::Sell), Some((1_012, 4)));
    assert_eq!(e.balance(1, BASE), (1_000_000 - 4, 4));
    assert_eq!(
        e.apply(
            &a.req(Side::Sell, OrderType::Limit, Kind::Cancel, 0, 0, 1),
            Verdict::Valid
        )
        .status,
        Status::Cancelled
    );
    assert_eq!(e.balance(1, BASE), (1_000_000, 0));
    // Replayed nonce rejected; invalid signature and timeout never touch the nonce.
    let stale = Request {
        nonce: 0,
        ..a.req(Side::Sell, OrderType::Limit, Kind::New, 1_010, 1, 50)
    };
    assert_eq!(
        e.apply(&stale, Verdict::Valid).status,
        Status::Rejected(RejectReason::Nonce)
    );
    let n = e.nonce(1);
    let r = Request { nonce: n, ..stale };
    assert_eq!(
        e.apply(&r, Verdict::Invalid).status,
        Status::Rejected(RejectReason::InvalidSig)
    );
    assert_eq!(
        e.apply(&r, Verdict::Skipped).status,
        Status::Rejected(RejectReason::VerifyTimeout)
    );
    assert_eq!(e.nonce(1), n);
}

#[test]
fn risk_limits_are_enforced() {
    let mut e = engine(0, 0);
    e.config_account(
        4,
        AccountLimits {
            max_order_qty: 10,
            max_notional: 5_000,
            max_open_orders: 1,
        },
    );
    let mut d = Trader { id: 4, nonce: 0 };
    assert_eq!(
        e.apply(
            &d.req(Side::Buy, OrderType::Limit, Kind::New, 1_000, 11, 1),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::QtyLimit)
    );
    assert_eq!(
        e.apply(
            &d.req(Side::Buy, OrderType::Limit, Kind::New, 1_000, 6, 1),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::NotionalLimit)
    );
    assert_eq!(
        e.apply(
            &d.req(Side::Buy, OrderType::Limit, Kind::New, 999, 1, 1),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::PriceOutOfWindow)
    );
    assert_eq!(
        e.apply(
            &d.req(Side::Buy, OrderType::Limit, Kind::New, 1_000, 1, 1),
            Verdict::Valid
        )
        .status,
        Status::Accepted
    );
    assert_eq!(
        e.apply(
            &d.req(Side::Buy, OrderType::Limit, Kind::New, 1_000, 1, 2),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::MaxOpenOrders)
    );
    assert_eq!(
        e.apply(
            &d.req(Side::Buy, OrderType::Limit, Kind::New, 1_001, 1, 1),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::DuplicateClientRef)
    );
    e.config_kill(4, true);
    assert_eq!(
        e.apply(
            &d.req(Side::Sell, OrderType::Limit, Kind::New, 1_050, 1, 3),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::Killed)
    );
    e.config_set_market_open(0, false);
    let mut a = Trader { id: 1, nonce: 0 };
    assert_eq!(
        e.apply(
            &a.req(Side::Sell, OrderType::Limit, Kind::New, 1_050, 1, 3),
            Verdict::Valid
        )
        .status,
        Status::Rejected(RejectReason::MarketHalted)
    );
}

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

fn random_req(r: &mut Lcg, nonces: &mut [u64; 9]) -> (Request, Verdict) {
    let id = 1 + (r.next() % 8) as u32;
    let side = if r.next() % 2 == 0 {
        Side::Buy
    } else {
        Side::Sell
    };
    let ty = match r.next() % 5 {
        0 => OrderType::Ioc,
        1 => OrderType::PostOnly,
        _ => OrderType::Limit,
    };
    let kind = match r.next() % 10 {
        0 | 1 => Kind::Cancel,
        2 => Kind::Replace,
        _ => Kind::New,
    };
    let px = 1_100 + (r.next() % 40) - 20 + if side == Side::Sell { 3 } else { 0 };
    let verdict = match r.next() % 50 {
        0 => Verdict::Invalid,
        1 => Verdict::Skipped,
        _ => Verdict::Valid,
    };
    let nonce = if r.next() % 60 == 0 {
        nonces[id as usize] + 1
    } else {
        nonces[id as usize]
    };
    let req = Request {
        trader_handle: id,
        nonce,
        market_id: 0,
        side,
        order_type: ty,
        kind,
        price_ticks: px,
        qty: 1 + r.next() % 50,
        client_ref: r.next() % 40,
        expires_at_ns: u64::MAX,
    };
    (req, verdict)
}

/// Property test: conservation, nonce monotonicity, determinism, and exact undo.
#[test]
fn random_sequences_conserve_revert_and_replay_identically() {
    for seed in 1..=6u64 {
        let mut e1 = engine(7, 3);
        let mut e2 = engine(7, 3);
        let mut r = Lcg(seed);
        let mut nonces = [0u64; 9];
        let (tb, tq) = (e1.total(BASE), e1.total(QUOTE));
        let mut fills = 0usize;
        for i in 0..6_000 {
            let mark = e1.journal.producer_idx();
            let root_before = e1.state_root();
            let (req, v) = random_req(&mut r, &mut nonces);
            let before = e1.nonce(req.trader_handle);
            let o1 = e1.apply(&req, v);
            let o2 = e2.apply(&req, v);
            assert_eq!(o1, o2, "determinism at {i}");
            fills += o1.fills.len();
            let after = e1.nonce(req.trader_handle);
            assert!(after == before || after == before + 1);
            nonces[req.trader_handle as usize] = after;
            assert_eq!(
                (e1.total(BASE), e1.total(QUOTE)),
                (tb, tq),
                "conservation at {i}"
            );
            if i % 97 == 0 {
                // Exact undo of the last request, then re-apply.
                e1.revert_to(mark);
                assert_eq!(e1.state_root(), root_before, "undo at {i}");
                assert_eq!(e1.apply(&req, v), o1);
            }
            if i % 500 == 499 {
                let p = e1.journal.producer_idx();
                e1.journal.commit_to(p);
                let p = e2.journal.producer_idx();
                e2.journal.commit_to(p);
            }
        }
        assert_eq!(e1.state_root(), e2.state_root());
        assert!(fills > 500, "seed {seed}: only {fills} fills");
    }
}

#[test]
fn long_speculative_window_reverts_to_golden_root() {
    let mut e = engine(5, 5);
    let mut r = Lcg(99);
    let mut nonces = [0u64; 9];
    for _ in 0..2_000 {
        let (q, v) = random_req(&mut r, &mut nonces);
        e.apply(&q, v);
        for a in 1..=8 {
            nonces[a] = e.nonce(a as u32);
        }
    }
    let golden = e.state_root();
    let mark = e.journal.producer_idx();
    for _ in 0..3_000 {
        let (q, v) = random_req(&mut r, &mut nonces);
        e.apply(&q, v);
        for a in 1..=8 {
            nonces[a] = e.nonce(a as u32);
        }
    }
    assert_ne!(e.state_root(), golden);
    e.revert_to(mark);
    assert_eq!(e.state_root(), golden);
}

// ---- Bridge flows: L1 deposits and withdrawals ----

#[test]
fn deposits_credit_available_and_unknown_targets_change_nothing() {
    let mut e = engine(0, 0);
    let before = e.state_root();
    let total = e.total(QUOTE);
    assert!(e.deposit(3, QUOTE, 5_000));
    assert_eq!(e.balance(3, QUOTE), (1_000_005_000, 0));
    assert_eq!(e.total(QUOTE), total + 5_000);
    assert_ne!(e.state_root(), before);
    let root = e.state_root();
    // Unknown account, unknown asset, an amount beyond u64, and an overflowing credit.
    assert!(!e.deposit(40, QUOTE, 1));
    assert!(!e.deposit(3, 200, 1));
    assert!(!e.deposit(3, QUOTE, u128::from(u64::MAX) + 1));
    assert!(!e.deposit(3, QUOTE, u128::from(u64::MAX)));
    assert_eq!(e.state_root(), root);
}

#[test]
fn withdrawals_debit_available_only() {
    let mut e = engine(0, 0);
    let mut t = Trader { id: 2, nonce: 0 };
    // Rest a buy so part of the quote balance is locked.
    let o = e.apply(
        &t.req(Side::Buy, OrderType::Limit, Kind::New, 1_100, 100, 1),
        Verdict::Valid,
    );
    assert_eq!(o.status, Status::Accepted);
    let (av, lk) = e.balance(2, QUOTE);
    assert_eq!(lk, 110_000);
    let total = e.total(QUOTE);

    // Not bridged yet: no settlement address, no L1 token.
    let probe = t.req(
        Side::Buy,
        OrderType::Limit,
        Kind::Withdraw,
        QUOTE as u64,
        1,
        8,
    );
    let o = e.apply(&probe, Verdict::Valid);
    assert_eq!(o.status, Status::Rejected(RejectReason::NotBridged));
    e.config_settlement_address(2, [0xa2; 20]);
    e.config_bridged_asset(QUOTE, [0x71; 20], 1);
    assert_eq!(e.account_of_address(&[0xa2; 20]), Some(2));
    assert_eq!(e.asset_of_token(&[0x71; 20], 1), Some(QUOTE));
    assert_eq!(e.asset_of_token(&[0x71; 20], 2), None);
    let w = |t: &mut Trader, asset: u64, qty: u64| {
        t.req(Side::Buy, OrderType::Limit, Kind::Withdraw, asset, qty, 9)
    };
    // More than the available balance (the locked part does not count).
    let o = e.apply(&w(&mut t, QUOTE as u64, av + 1), Verdict::Valid);
    assert_eq!(o.status, Status::Rejected(RejectReason::Insufficient));
    let o = e.apply(&w(&mut t, 99, 1), Verdict::Valid);
    assert_eq!(o.status, Status::Rejected(RejectReason::UnknownAsset));
    let o = e.apply(&w(&mut t, QUOTE as u64, 0), Verdict::Valid);
    assert_eq!(o.status, Status::Rejected(RejectReason::ZeroQty));
    // A rejected withdrawal still consumes its nonce, like any other rejected valid request.
    let n = e.nonce(2);
    let o = e.apply(&w(&mut t, QUOTE as u64, av), Verdict::Valid);
    assert_eq!(o.status, Status::Withdrawn);
    assert_eq!(e.balance(2, QUOTE), (0, lk));
    assert_eq!(e.total(QUOTE), total - u128::from(av));
    assert_eq!(e.nonce(2), n + 1);
}

#[test]
fn bridge_flows_revert_exactly() {
    let mut e = engine(0, 0);
    e.config_settlement_address(1, [0xa1; 20]);
    e.config_bridged_asset(BASE, [0x70; 20], 1);
    // Configuration is part of the root, so the baseline is taken after it.
    let root = e.state_root();
    let mark = e.journal.producer_idx();
    assert!(e.deposit(1, BASE, 777));
    let mut t = Trader { id: 1, nonce: 0 };
    let o = e.apply(
        &t.req(
            Side::Sell,
            OrderType::Limit,
            Kind::Withdraw,
            BASE as u64,
            500,
            3,
        ),
        Verdict::Valid,
    );
    assert_eq!(o.status, Status::Withdrawn);
    let b = ff_book::BridgeState {
        deposits_consumed: 7,
        deposit_head: [0xd1; 32],
        withdrawals: 1,
        withdrawal_head: [0x3e; 32],
        forced_processed: 3,
        forced_head: [0xf0; 32],
    };
    e.set_bridge(b);
    assert_eq!(e.bridge(), b);
    let with_bridge = e.state_root();
    e.revert_to(mark);
    assert_eq!(e.bridge(), ff_book::BridgeState::default());
    assert_eq!(e.state_root(), root);
    // The registers are part of the state root.
    e.set_bridge(b);
    assert_ne!(e.state_root(), root);
    assert_ne!(
        e.state_root(),
        with_bridge,
        "balances differ from the reverted run"
    );
    // The forced-inclusion registers are covered too.
    let before = e.state_root();
    let mut b2 = b;
    b2.forced_head[31] ^= 1;
    e.set_bridge(b2);
    assert_ne!(e.state_root(), before);
}

#[test]
fn unclaimed_deposits_count_in_totals_and_revert_exactly() {
    let mut e = engine(0, 0);
    e.config_bridged_asset(BASE, [0x70; 20], 1);
    let root = e.state_root();
    let total = e.total(BASE);
    let stranger = [0xee; 20];
    // An asset with no bridged token cannot be held.
    assert!(!e.hold_unclaimed(stranger, QUOTE, 5));
    let mark = e.journal.producer_idx();
    assert!(e.hold_unclaimed(stranger, BASE, 40));
    assert!(e.hold_unclaimed(stranger, BASE, 2));
    assert!(e.hold_unclaimed([0xef; 20], BASE, u128::from(u64::MAX) + 9));
    assert_eq!(e.unclaimed_of(&stranger, BASE), 42);
    assert_eq!(e.unclaimed().len(), 2);
    assert_eq!(e.total(BASE), total + 42 + u128::from(u64::MAX) + 9);
    // Overflow changes nothing.
    assert!(!e.hold_unclaimed([0xef; 20], BASE, u128::MAX));
    let held = e.state_root();
    assert_ne!(held, root, "unclaimed deposits are part of the state root");
    e.revert_to(mark);
    assert!(e.unclaimed().is_empty());
    assert_eq!(e.unclaimed_of(&stranger, BASE), 0);
    assert_eq!(e.total(BASE), total);
    assert_eq!(e.state_root(), root);
    // Replaying the same holds reaches the same root.
    assert!(e.hold_unclaimed(stranger, BASE, 40));
    assert!(e.hold_unclaimed(stranger, BASE, 2));
    assert!(e.hold_unclaimed([0xef; 20], BASE, u128::from(u64::MAX) + 9));
    assert_eq!(e.state_root(), held);
}

/// The invite key's signature registering `address` for account `a`.
fn reg_sig(key: &SigningKey, address: &[u8; 20], a: u32) -> [u8; 64] {
    key.sign(&registration_message(address, a)).to_bytes()
}

const LATE_LIMITS: AccountLimits = AccountLimits {
    max_order_qty: 1_000,
    max_notional: 1_000_000,
    max_open_orders: 10,
};

#[test]
fn registration_binds_with_the_invite_signature_and_moves_held_deposits() {
    let mut e = engine(0, 0);
    e.config_bridged_asset(BASE, [0x70; 20], 1);
    e.config_bridged_asset(QUOTE, [0x71; 20], 2);
    // ff:synthetic-begin
    let invite = SigningKey::from_bytes(&[0x5a; 32]);
    let other = SigningKey::from_bytes(&[0x5b; 32]);
    let owner = [0xd1; 20];
    let thief = [0xd2; 20];
    // ff:synthetic-end
    // Account 20: provisioned with an invite key, no balance and no settlement address.
    e.config_account(20, LATE_LIMITS);
    e.config_invite(20, invite.verifying_key().to_bytes());
    // Held at the owner's address before registering, plus one amount that cannot fit a balance.
    assert!(e.hold_unclaimed(owner, BASE, 700));
    assert!(e.hold_unclaimed(owner, QUOTE, u128::from(u64::MAX) + 1));
    let totals = (e.total(BASE), e.total(QUOTE));
    // Configuration is part of the root: bind account 3 before the baseline.
    e.config_settlement_address(3, [0x33; 20]);
    let before = e.state_root();
    let mark = e.journal.producer_idx();
    let sig = reg_sig(&invite, &owner, 20);
    // A copied signature is worthless from another address; another key's signature is refused;
    // a signature is bound to its account.
    assert_eq!(
        e.register(thief, 20, &sig),
        Err(RegisterRefusal::BadSignature)
    );
    assert_eq!(
        e.register(owner, 20, &reg_sig(&other, &owner, 20)),
        Err(RegisterRefusal::BadSignature)
    );
    assert_eq!(
        e.register(owner, 21, &reg_sig(&invite, &owner, 21)),
        Err(RegisterRefusal::NoInvite)
    );
    // An address already bound elsewhere cannot register.
    assert_eq!(
        e.register([0x33; 20], 20, &reg_sig(&invite, &[0x33; 20], 20)),
        Err(RegisterRefusal::AddressBound)
    );
    assert_eq!(
        e.state_root(),
        before,
        "a refused registration changes nothing"
    );
    assert_eq!(e.register(owner, 20, &sig), Ok(()));
    assert_eq!(e.account_of_address(&owner), Some(20));
    assert_eq!(e.settlement_address(20), Some(owner));
    assert_eq!(e.registered(), &[(20, owner)]);
    assert_eq!(e.balance(20, BASE), (700, 0));
    assert_eq!(e.unclaimed_of(&owner, BASE), 0);
    // The amount that does not fit a balance stays held.
    assert_eq!(e.balance(20, QUOTE), (0, 0));
    assert_eq!(e.unclaimed_of(&owner, QUOTE), u128::from(u64::MAX) + 1);
    assert_eq!((e.total(BASE), e.total(QUOTE)), totals);
    // Once bound, the account cannot register again (from any address).
    assert_eq!(
        e.register(thief, 20, &reg_sig(&invite, &thief, 20)),
        Err(RegisterRefusal::AccountBound)
    );
    let bound = e.state_root();
    assert_ne!(bound, before, "registrations are part of the state root");
    // The registered account withdraws like any other.
    let mut t = Trader { id: 20, nonce: 0 };
    let w = t.req(
        Side::Buy,
        OrderType::Limit,
        Kind::Withdraw,
        BASE as u64,
        300,
        1,
    );
    assert_eq!(e.apply(&w, Verdict::Valid).status, Status::Withdrawn);
    assert_eq!(e.balance(20, BASE), (400, 0));
    // Revert undoes the binding exactly, and replaying reaches the same root.
    e.revert_to(mark);
    assert_eq!(e.state_root(), before);
    assert_eq!(e.account_of_address(&owner), None);
    assert_eq!(e.settlement_address(20), None);
    assert!(e.registered().is_empty());
    assert_eq!(e.unclaimed_of(&owner, BASE), 700);
    assert_eq!(e.register(owner, 20, &sig), Ok(()));
    assert_eq!(e.state_root(), bound);
}

#[test]
fn provisioning_records_create_accounts_once_and_revert_exactly() {
    let mut e = engine(0, 0);
    e.config_bridged_asset(BASE, [0x70; 20], 1);
    let invite = SigningKey::from_bytes(&[0x5c; 32]); // ff:synthetic
    let key = invite.verifying_key().to_bytes();
    let root = e.state_root();
    let mark = e.journal.producer_idx();
    let bad_key = (0..=255u8)
        .map(|b| [b; 32])
        .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err())
        .expect("some byte pattern is not a curve point");
    // Existing accounts, the fee account, handles outside the book and invalid keys create
    // nothing; each record is still consumed (so leaders stop carrying it), once.
    let refusals = [
        (1, 3, key, ProvisionRefusal::AccountExists),
        (2, FEE, key, ProvisionRefusal::BadHandle),
        (3, 64, key, ProvisionRefusal::BadHandle),
        (4, 30, bad_key, ProvisionRefusal::BadInviteKey),
    ];
    for (id, a, k, why) in refusals {
        assert_eq!(e.provision(id, a, LATE_LIMITS, k), Err(why));
    }
    assert_eq!(
        e.provision(1, 30, LATE_LIMITS, key),
        Err(ProvisionRefusal::AlreadyApplied)
    );
    assert_eq!(e.provisioned().len(), 4);
    assert!(e.provisioned().iter().all(|p| p.refused.is_some()));
    assert_eq!(
        e.register([0xd3; 20], 30, &[0; 64]),
        Err(RegisterRefusal::NoInvite)
    );
    let refused = e.state_root();
    assert_ne!(refused, root, "consumed records are part of the state root");
    // Applied: the account exists with its limits and can register.
    assert_eq!(e.provision(5, 30, LATE_LIMITS, key), Ok(()));
    assert_eq!(
        e.provision(5, 31, LATE_LIMITS, key),
        Err(ProvisionRefusal::AlreadyApplied)
    );
    assert_eq!(
        e.provision(6, 30, LATE_LIMITS, key),
        Err(ProvisionRefusal::AccountExists)
    );
    assert_eq!(e.provisioned().len(), 6);
    let provisioned = e.state_root();
    let owner = [0xd3; 20]; // ff:synthetic
    assert!(e.hold_unclaimed(owner, BASE, 50));
    assert_eq!(e.register(owner, 30, &reg_sig(&invite, &owner, 30)), Ok(()));
    assert_eq!(e.balance(30, BASE), (50, 0));
    // Its limits apply: an order over the limit is refused.
    let mut t = Trader { id: 30, nonce: 0 };
    let big = t.req(Side::Sell, OrderType::Limit, Kind::New, 1_010, 1_001, 1);
    assert_eq!(
        e.apply(&big, Verdict::Valid).status,
        Status::Rejected(RejectReason::QtyLimit)
    );
    // Revert removes the account, its invite and its binding; replay reaches the same roots.
    e.revert_to(mark);
    assert_eq!(e.state_root(), root);
    assert!(e.provisioned().is_empty());
    assert_eq!(
        e.register(owner, 30, &reg_sig(&invite, &owner, 30)),
        Err(RegisterRefusal::NoInvite)
    );
    for (id, a, k, why) in refusals {
        assert_eq!(e.provision(id, a, LATE_LIMITS, k), Err(why));
    }
    assert_eq!(e.state_root(), refused);
    assert_eq!(e.provision(5, 30, LATE_LIMITS, key), Ok(()));
    assert!(e.provision(6, 30, LATE_LIMITS, key).is_err());
    assert_eq!(e.state_root(), provisioned);
}
