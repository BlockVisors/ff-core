//! Window controller (Arch §6.9). A proof window closes on the earliest of:
//! * N_max transitions (raised while the compression backlog exceeds B, so the prover catches up
//!   with fewer, larger windows),
//! * T_max since the window opened,
//! * the oldest pending forced-inclusion or withdrawal entry reaching A_max (well below T_force,
//!   so a withdrawal never waits long enough to trigger Exit Mode).
//!
//! Deterministic: driven only by the times and counts it is given.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowParams {
    pub n_max: u64,
    /// N_max while backlog > B.
    pub n_max_backlogged: u64,
    pub backlog_bound: u64,
    pub t_max_ns: u64,
    pub a_max_ns: u64,
    pub t_force_ns: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParamError {
    AMaxNotBelowTForce,
    RaisedNMaxSmaller,
    Zero,
}

impl WindowParams {
    pub fn validate(&self) -> Result<(), ParamError> {
        if self.n_max == 0 || self.t_max_ns == 0 || self.a_max_ns == 0 {
            return Err(ParamError::Zero);
        }
        if self.n_max_backlogged < self.n_max {
            return Err(ParamError::RaisedNMaxSmaller);
        }
        // A window must close (and its proof land) well before T_force.
        if self.a_max_ns.saturating_mul(2) > self.t_force_ns
            || self.t_max_ns.saturating_mul(2) > self.t_force_ns
        {
            return Err(ParamError::AMaxNotBelowTForce);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    Count,
    Time,
    ForcedAge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedWindow {
    pub window_id: u64,
    pub transitions: u64,
    pub first_batch_seq: u64,
    pub last_batch_seq: u64,
    pub opened_ns: u64,
    pub closed_ns: u64,
    pub reason: CloseReason,
}

#[derive(Clone, Debug)]
pub struct WindowController {
    p: WindowParams,
    window_id: u64,
    opened_ns: Option<u64>,
    transitions: u64,
    first_batch: u64,
    last_batch: u64,
    /// Enqueue time of the oldest pending forced/withdrawal entry in this window.
    oldest_pending_ns: Option<u64>,
}

impl WindowController {
    pub fn new(p: WindowParams, first_window_id: u64) -> Result<Self, ParamError> {
        p.validate()?;
        Ok(Self {
            p,
            window_id: first_window_id,
            opened_ns: None,
            transitions: 0,
            first_batch: 0,
            last_batch: 0,
            oldest_pending_ns: None,
        })
    }

    fn n_max(&self, backlog: u64) -> u64 {
        if backlog > self.p.backlog_bound {
            self.p.n_max_backlogged
        } else {
            self.p.n_max
        }
    }

    /// A committed batch joins the open window. `pending_since_ns`: enqueue time of the oldest
    /// forced/withdrawal entry the batch carries, if any.
    pub fn on_batch(
        &mut self,
        batch_seq: u64,
        transitions: u64,
        now_ns: u64,
        pending_since_ns: Option<u64>,
        backlog: u64,
    ) -> Option<ClosedWindow> {
        if self.opened_ns.is_none() {
            self.opened_ns = Some(now_ns);
            self.first_batch = batch_seq;
        }
        self.last_batch = batch_seq;
        self.transitions += transitions;
        if let Some(t) = pending_since_ns {
            self.oldest_pending_ns = Some(self.oldest_pending_ns.map_or(t, |o| o.min(t)));
        }
        if self.transitions >= self.n_max(backlog) {
            return Some(self.close(now_ns, CloseReason::Count));
        }
        self.on_tick(now_ns)
    }

    /// Timer path: closes on T_max or A_max even with no new batches.
    pub fn on_tick(&mut self, now_ns: u64) -> Option<ClosedWindow> {
        let opened = self.opened_ns?;
        if let Some(t) = self.oldest_pending_ns {
            if now_ns.saturating_sub(t) >= self.p.a_max_ns {
                return Some(self.close(now_ns, CloseReason::ForcedAge));
            }
        }
        if now_ns.saturating_sub(opened) >= self.p.t_max_ns {
            return Some(self.close(now_ns, CloseReason::Time));
        }
        None
    }

    fn close(&mut self, now_ns: u64, reason: CloseReason) -> ClosedWindow {
        let w = ClosedWindow {
            window_id: self.window_id,
            transitions: self.transitions,
            first_batch_seq: self.first_batch,
            last_batch_seq: self.last_batch,
            opened_ns: self.opened_ns.unwrap_or(now_ns),
            closed_ns: now_ns,
            reason,
        };
        self.window_id += 1;
        self.opened_ns = None;
        self.transitions = 0;
        self.oldest_pending_ns = None;
        w
    }
}
