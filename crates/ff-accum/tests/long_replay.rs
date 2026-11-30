//! Phase 0 gate: native-vs-model root divergence on a long random replay must be 0%.
use ff_accum::differential::{rebuild_roots, RootModel, WitnessReplay};
use ff_accum::state::{Order, Transition, TransitionError};
use ff_accum::{Accumulator, Sha256Placeholder};
use std::collections::BTreeMap;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
}

const AD: u32 = 32;
const OD: u32 = 32;

fn run(n: usize, seed: u64) -> (usize, usize, usize) {
    let mut acc = Accumulator::new(Sha256Placeholder, AD, OD, [9u8; 32]);
    for a in 0..16 {
        acc.register_key(a, [a as u8 + 1; 32]);
    }
    let mut model = WitnessReplay::new(
        Sha256Placeholder,
        acc.accounts_root(),
        acc.orders_root(),
        acc.params_hash(),
    );
    let mut r = Lcg(seed);
    let (mut applied, mut rejected, mut divergences) = (0, 0, 0);
    let mut next_order = 1u64;
    for i in 0..n {
        let a = (r.next() % 16) as u32;
        let b = (r.next() % 16) as u32;
        let asset = (r.next() % 3) as u8;
        let amt = 1 + r.next() % 1_000;
        let t = match r.next() % 7 {
            0 | 1 => Transition::Deposit {
                account: a,
                asset,
                amount: amt * 10,
            },
            2 => Transition::Withdraw {
                account: a,
                asset,
                amount: amt,
                nonce: acc.nonce(a),
            },
            3 => Transition::Transfer {
                from: a,
                to: b,
                asset,
                amount: amt,
                nonce: acc.nonce(a),
            },
            4 => {
                let id = next_order;
                next_order += 1;
                Transition::Place {
                    order_id: id,
                    order: Order {
                        account: a,
                        base: asset,
                        quote: (asset + 1) % 3,
                        price: 1 + r.next() % 5,
                        qty: amt,
                    },
                    nonce: acc.nonce(a),
                }
            }
            5 => match acc
                .book()
                .keys()
                .nth((r.next() as usize) % acc.book().len().max(1))
                .copied()
            {
                Some(id) => {
                    if r.next() % 2 == 0 {
                        Transition::Cancel {
                            order_id: id,
                            nonce: acc.nonce(acc.book()[&id].account),
                        }
                    } else {
                        Transition::Fill {
                            order_id: id,
                            taker: b,
                            qty: 1 + r.next() % acc.book()[&id].qty,
                        }
                    }
                }
                None => Transition::Noop,
            },
            _ => Transition::Noop,
        };
        let before_totals: BTreeMap<u8, u128> = acc.totals().clone();
        match acc.apply(t) {
            Ok(w) => {
                applied += 1;
                let (ar, or, sg) = model.step(&w).expect("witness consistent");
                if ar != acc.accounts_root()
                    || or != acc.orders_root()
                    || sg != acc.sigma()
                    || sg != w.sigma_after
                {
                    divergences += 1;
                }
                // Conservation: only deposits and withdrawals change totals.
                if !matches!(t, Transition::Deposit { .. } | Transition::Withdraw { .. }) {
                    assert_eq!(&before_totals, acc.totals(), "conservation at {i}");
                }
            }
            Err(e) => {
                rejected += 1;
                assert!(
                    matches!(
                        e,
                        TransitionError::Insufficient
                            | TransitionError::SelfTrade
                            | TransitionError::NoOrder
                    ),
                    "{e:?}"
                );
            }
        }
        if i % 1_000 == 999 {
            let (ar, or) = rebuild_roots(&acc, AD, OD);
            if ar != acc.accounts_root() || or != acc.orders_root() {
                divergences += 1;
            }
            // Totals equal the sum of all balances.
            let mut sum: BTreeMap<u8, u128> = BTreeMap::new();
            for ((_, asset), (av, lk)) in acc.balances() {
                *sum.entry(*asset).or_default() += (*av + *lk) as u128;
            }
            assert_eq!(&sum, acc.totals());
        }
    }
    (applied, rejected, divergences)
}

#[test]
fn zero_divergence_on_long_replay() {
    let (applied, rejected, divergences) = run(20_000, 0xF1A5_4F1A_5000_0001);
    eprintln!("applied={applied} rejected={rejected} divergences={divergences}");
    assert!(applied > 10_000);
    assert_eq!(divergences, 0);
}

#[test]
fn rejected_transition_changes_nothing() {
    let mut acc = Accumulator::new(Sha256Placeholder, AD, OD, [0u8; 32]);
    acc.apply(Transition::Deposit {
        account: 1,
        asset: 0,
        amount: 5,
    })
    .unwrap();
    let s = acc.sigma();
    assert_eq!(
        acc.apply(Transition::Withdraw {
            account: 1,
            asset: 0,
            amount: 6,
            nonce: 0
        }),
        Err(TransitionError::Insufficient)
    );
    assert_eq!(
        acc.apply(Transition::Withdraw {
            account: 1,
            asset: 0,
            amount: 1,
            nonce: 7
        }),
        Err(TransitionError::BadNonce)
    );
    assert_eq!(acc.sigma(), s);
}

#[test]
fn tampered_witness_is_caught_by_model() {
    let mut acc = Accumulator::new(Sha256Placeholder, AD, OD, [0u8; 32]);
    let mut model = WitnessReplay::new(
        Sha256Placeholder,
        acc.accounts_root(),
        acc.orders_root(),
        acc.params_hash(),
    );
    let mut w = acc
        .apply(Transition::Deposit {
            account: 1,
            asset: 0,
            amount: 5,
        })
        .unwrap();
    w.account_updates[0].siblings[3][0] ^= 1;
    // The tampered path no longer proves membership of the old leaf, so the model rejects it.
    assert!(model.step(&w).is_err());
}
