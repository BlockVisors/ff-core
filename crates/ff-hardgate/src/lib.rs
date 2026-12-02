//! Hard-Limit Gate (Arch §6.1 item 5). Runs as its own process (`ffd-hardgate`) in its own memory
//! domain, reading replicated limit tables from read-only shared memory. It is an early filter:
//! the authoritative check is the sequenced risk check inside the state machine (`ff-book`).
//!
//! Invariant I2: this crate depends only on the wire format. `ff-guardrail-lint` fails the build
//! if any crate depends on `ff-hardgate`, or if this crate depends on judgment or modulation code.

use ff_wire::{Kind, Request};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_order_qty: u64,
    pub max_notional: u64,
    /// Max requests per account per rate window.
    pub max_rate: u32,
    pub kill: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deny {
    GlobalKill,
    AccountKill,
    UnknownAccount,
    QtyLimit,
    NotionalLimit,
    Rate,
    StaleData,
}

/// Fixed-capacity per-account state; window counters reset on window change.
pub struct HardGate {
    limits: Vec<Option<Limits>>,
    window: Vec<(u64, u32)>,
    window_ns: u64,
    pub global_kill: bool,
    pub max_stale_ns: u64,
}

impl HardGate {
    pub fn new(max_accounts: usize, window_ns: u64, max_stale_ns: u64) -> Self {
        Self {
            limits: vec![None; max_accounts],
            window: vec![(0, 0); max_accounts],
            window_ns,
            global_kill: false,
            max_stale_ns,
        }
    }

    /// Mirrors the replicated limit table (written by the table loader, never by ingress).
    pub fn set_limits(&mut self, account: u32, l: Limits) {
        self.limits[account as usize] = Some(l);
    }

    /// `table_age_ns`: age of the mirrored limit table. Stale tables deny (fail closed, I8).
    pub fn check(&mut self, r: &Request, now_ns: u64, table_age_ns: u64) -> Result<(), Deny> {
        if self.global_kill {
            return Err(Deny::GlobalKill);
        }
        if table_age_ns > self.max_stale_ns {
            return Err(Deny::StaleData);
        }
        let a = r.trader_handle as usize;
        let l = self
            .limits
            .get(a)
            .copied()
            .flatten()
            .ok_or(Deny::UnknownAccount)?;
        if l.kill {
            return Err(Deny::AccountKill);
        }
        let w = now_ns / self.window_ns;
        let (ws, n) = self.window[a];
        let n = if ws == w { n } else { 0 };
        if n >= l.max_rate {
            return Err(Deny::Rate);
        }
        self.window[a] = (w, n + 1);
        if r.kind != Kind::Cancel {
            if r.qty > l.max_order_qty {
                return Err(Deny::QtyLimit);
            }
            let notional = (r.price_ticks as u128) * (r.qty as u128);
            if notional > l.max_notional as u128 {
                return Err(Deny::NotionalLimit);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff_wire::{OrderType, Side};
    fn req(qty: u64, kind: Kind) -> Request {
        Request {
            trader_handle: 1,
            nonce: 0,
            market_id: 0,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind,
            price_ticks: 100,
            qty,
            client_ref: 0,
            expires_at_ns: u64::MAX,
        }
    }
    #[test]
    fn limits_rate_kill_and_stale() {
        let mut g = HardGate::new(4, 1_000, 500);
        assert_eq!(g.check(&req(1, Kind::New), 0, 0), Err(Deny::UnknownAccount));
        g.set_limits(
            1,
            Limits {
                max_order_qty: 10,
                max_notional: 500,
                max_rate: 3,
                kill: false,
            },
        );
        assert_eq!(g.check(&req(11, Kind::New), 0, 0), Err(Deny::QtyLimit));
        assert_eq!(g.check(&req(6, Kind::New), 0, 0), Err(Deny::NotionalLimit));
        assert_eq!(g.check(&req(1, Kind::Cancel), 0, 0), Ok(()));
        assert_eq!(g.check(&req(1, Kind::New), 1, 0), Err(Deny::Rate));
        assert_eq!(g.check(&req(1, Kind::New), 1_000, 0), Ok(()));
        assert_eq!(
            g.check(&req(1, Kind::New), 1_000, 501),
            Err(Deny::StaleData)
        );
        g.global_kill = true;
        assert_eq!(g.check(&req(1, Kind::New), 2_000, 0), Err(Deny::GlobalKill));
    }
}
