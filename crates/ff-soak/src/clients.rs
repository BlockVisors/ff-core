//! Client workload (P5-4): market makers quoting a ladder around a drifting reference price, and
//! takers crossing it. Each client tracks its own resting orders from committed outcomes (what a
//! real client learns from its receipts), so cancels and replaces target orders it believes are
//! live. Its view lags by whatever it has in flight, so some cancels still race with fills, as
//! they would in production.
//!
//! Traders `1..=MAKERS` are makers; the rest are takers. All prices stay inside the market's
//! price window.

use ff_book::{Outcome, Status};
use ff_wire::{Kind, OrderType, Request, Side};
use std::collections::BTreeMap;

pub const MAKERS: u32 = 8;
/// Resting quotes a maker keeps per side.
const LADDER: usize = 4;
const MID_LO: u64 = 1_060;
const MID_HI: u64 = 1_190;

#[derive(Clone, Copy, Debug)]
struct Resting {
    side: Side,
    price: u64,
    remaining: u64,
}

/// What the generator asks the soak to sign and send.
#[derive(Clone, Copy, Debug)]
pub struct Intent {
    pub kind: Kind,
    pub order_type: OrderType,
    pub side: Side,
    pub price: u64,
    pub qty: u64,
    pub client_ref: u64,
}

pub struct Clients {
    /// Per trader: resting orders by client_ref, as the client believes from committed outcomes.
    open: Vec<BTreeMap<u64, Resting>>,
    next_ref: Vec<u64>,
    pub mid: u64,
}

impl Clients {
    pub fn new(traders: u32) -> Self {
        Self {
            open: vec![BTreeMap::new(); traders as usize + 1],
            next_ref: vec![1; traders as usize + 1],
            mid: 1_120,
        }
    }

    /// Random-walk the reference price by one tick (called every few virtual ms).
    pub fn drift(&mut self, coin: u64) {
        self.mid = match coin % 3 {
            0 => self.mid.saturating_sub(1).max(MID_LO),
            1 => (self.mid + 1).min(MID_HI),
            _ => self.mid,
        };
    }

    pub fn open_orders(&self, t: u32) -> usize {
        self.open[t as usize].len()
    }

    fn fresh_ref(&mut self, t: u32) -> u64 {
        let r = self.next_ref[t as usize];
        self.next_ref[t as usize] += 1;
        r
    }

    /// Next intent for trader `t`. `rnd` supplies randomness.
    pub fn next(&mut self, t: u32, mut rnd: impl FnMut() -> u64) -> Intent {
        if t <= MAKERS {
            self.maker(t, &mut rnd)
        } else {
            self.taker(t, &mut rnd)
        }
    }

    fn maker(&mut self, t: u32, rnd: &mut impl FnMut() -> u64) -> Intent {
        let side = if rnd() % 2 == 0 {
            Side::Buy
        } else {
            Side::Sell
        };
        let quote = |mid: u64, depth: u64| match side {
            Side::Buy => mid - 1 - depth,
            Side::Sell => mid + 1 + depth,
        };
        let book = &self.open[t as usize];
        let on_side: Vec<(u64, Resting)> = book
            .iter()
            .filter(|(_, o)| o.side == side)
            .map(|(k, o)| (*k, *o))
            .collect();
        let qty = 5 + rnd() % 36;
        if on_side.len() < LADDER {
            let price = quote(self.mid, rnd() % LADDER as u64);
            return Intent {
                kind: Kind::New,
                order_type: OrderType::PostOnly,
                side,
                price,
                qty,
                client_ref: self.fresh_ref(t),
            };
        }
        // Full ladder: requote the order furthest from the current mid (stale quotes first), or
        // occasionally pull one.
        let (cref, _) = on_side
            .iter()
            .max_by_key(|(_, o)| o.price.abs_diff(self.mid))
            .copied()
            .expect("non-empty");
        if rnd() % 20 == 0 {
            return Intent {
                kind: Kind::Cancel,
                order_type: OrderType::Limit,
                side,
                price: 0,
                qty: 0,
                client_ref: cref,
            };
        }
        Intent {
            kind: Kind::Replace,
            order_type: OrderType::PostOnly,
            side,
            price: quote(self.mid, rnd() % LADDER as u64),
            qty,
            client_ref: cref,
        }
    }

    fn taker(&mut self, t: u32, rnd: &mut impl FnMut() -> u64) -> Intent {
        let side = if rnd() % 2 == 0 {
            Side::Buy
        } else {
            Side::Sell
        };
        let roll = rnd() % 10;
        if roll == 0 {
            if let Some((&cref, o)) = self.open[t as usize].iter().next() {
                return Intent {
                    kind: Kind::Cancel,
                    order_type: OrderType::Limit,
                    side: o.side,
                    price: 0,
                    qty: 0,
                    client_ref: cref,
                };
            }
        }
        // Marketable IOC most of the time; sometimes a passive limit that may rest.
        let (order_type, price) = if roll < 8 {
            let reach = 2 + rnd() % 4;
            (
                OrderType::Ioc,
                match side {
                    Side::Buy => self.mid + reach,
                    Side::Sell => self.mid - reach,
                },
            )
        } else {
            (
                OrderType::Limit,
                match side {
                    Side::Buy => self.mid - rnd() % 3,
                    Side::Sell => self.mid + rnd() % 3,
                },
            )
        };
        Intent {
            kind: Kind::New,
            order_type,
            side,
            price,
            qty: 1 + rnd() % 20,
            client_ref: self.fresh_ref(t),
        }
    }

    /// Update client views from one committed request and its outcome.
    pub fn observe(&mut self, req: &Request, o: &Outcome) {
        for f in &o.fills {
            if let Some(book) = self.open.get_mut(f.maker_account as usize) {
                if let Some(m) = book.get_mut(&f.maker_client_ref) {
                    m.remaining = m.remaining.saturating_sub(f.qty);
                    if m.remaining == 0 {
                        book.remove(&f.maker_client_ref);
                    }
                }
            }
        }
        let Some(book) = self.open.get_mut(req.trader_handle as usize) else {
            return;
        };
        let ok = !matches!(o.status, Status::Rejected(_));
        match req.kind {
            Kind::Cancel => {
                // Cancelled, or already gone (UnknownOrder): either way not resting any more.
                if ok || o.status == Status::Rejected(ff_book::RejectReason::UnknownOrder) {
                    book.remove(&req.client_ref);
                }
            }
            Kind::New | Kind::Replace => {
                if req.kind == Kind::Replace
                    && (ok || o.status == Status::Rejected(ff_book::RejectReason::UnknownOrder))
                {
                    book.remove(&req.client_ref);
                }
                let filled: u64 = o.fills.iter().map(|f| f.qty).sum();
                let rests = ok
                    && req.order_type != OrderType::Ioc
                    && matches!(o.status, Status::Accepted | Status::Partial)
                    && filled < req.qty;
                if rests {
                    book.insert(
                        req.client_ref,
                        Resting {
                            side: req.side,
                            price: req.price_ticks,
                            remaining: req.qty - filled,
                        },
                    );
                }
            }
            // A withdrawal never rests an order.
            Kind::Withdraw => {}
        }
    }
}
