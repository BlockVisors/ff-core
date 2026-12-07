//! Book images on disk and between nodes (`ff-book-image/v1`).
//!
//! An image is the committed book: every field of [`Engine`] except the journal ring, which a
//! restore allocates fresh ([`Engine::from_image`]). Encoding is canonical (big-endian, fields in
//! declaration order, maps in key order), so two replicas at the same committed batch produce
//! the same bytes. Decoding is strict: every count must fit the remaining bytes, every index
//! must point inside its table, enum bytes must be known, and nothing may follow.
//!
//! The state root does not cover every internal structure (the free list, the id map, the
//! price-level bitmaps). An image from a peer is installed only with 2f+1 checkpoint votes on
//! its state root; a peer that alters internals the root does not cover makes the receiving
//! replica diverge at its next batch, which its own result commitments expose.

use super::*;

const MAGIC: &[u8] = b"ff-book-image/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageError {
    /// The book has speculative records outstanding; images exist only at commit boundaries.
    NotCommitted,
    BadMagic,
    Truncated,
    BadValue(&'static str),
    Trailing(usize),
}

struct W(Vec<u8>);
impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn b(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }
    fn u32(&mut self, v: u32) {
        self.0.extend(v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend(v.to_be_bytes());
    }
    fn u128(&mut self, v: u128) {
        self.0.extend(v.to_be_bytes());
    }
    fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn len(&mut self, n: usize) {
        self.u64(n as u64);
    }
    fn limits(&mut self, l: &AccountLimits) {
        self.u64(l.max_order_qty);
        self.u64(l.max_notional);
        self.u32(l.max_open_orders);
    }
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ImageError> {
        if self.b.len() - self.i < n {
            return Err(ImageError::Truncated);
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], ImageError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn u8(&mut self) -> Result<u8, ImageError> {
        Ok(self.take(1)?[0])
    }
    fn b(&mut self, what: &'static str) -> Result<bool, ImageError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ImageError::BadValue(what)),
        }
    }
    fn u32(&mut self) -> Result<u32, ImageError> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, ImageError> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn u128(&mut self) -> Result<u128, ImageError> {
        Ok(u128::from_be_bytes(self.arr()?))
    }
    /// A count of items of at least `min` bytes each that the remaining bytes can hold.
    fn count(&mut self, min: usize, what: &'static str) -> Result<usize, ImageError> {
        let n = self.u64()?;
        let left = (self.b.len() - self.i) as u64;
        if n.saturating_mul(min.max(1) as u64) > left {
            return Err(ImageError::BadValue(what));
        }
        Ok(n as usize)
    }
    fn limits(&mut self) -> Result<AccountLimits, ImageError> {
        Ok(AccountLimits {
            max_order_qty: self.u64()?,
            max_notional: self.u64()?,
            max_open_orders: self.u32()?,
        })
    }
}

fn refusal_byte(r: &Option<ProvisionRefusal>) -> u8 {
    match r {
        None => 0,
        Some(ProvisionRefusal::AlreadyApplied) => 1,
        Some(ProvisionRefusal::BadHandle) => 2,
        Some(ProvisionRefusal::AccountExists) => 3,
        Some(ProvisionRefusal::BadInviteKey) => 4,
    }
}

impl Engine {
    /// The committed book as bytes. `Err(NotCommitted)` while speculative records are
    /// outstanding.
    pub fn encode_image(&self) -> Result<Vec<u8>, ImageError> {
        let img = self.checkpoint_image().ok_or(ImageError::NotCommitted)?;
        let mut w = W(MAGIC.to_vec());
        w.u64(img.journal.commit_idx());
        w.u32(img.fee_account);
        w.len(img.markets.len());
        for m in &img.markets {
            let c = &m.cfg;
            w.u8(c.base);
            w.u8(c.quote);
            w.u64(c.window_lo);
            w.u32(c.window);
            w.u64(c.band_ticks);
            w.u32(c.maker_bps);
            w.u32(c.taker_bps);
            w.b(c.open);
            w.u64(m.ref_price);
            for side in 0..2 {
                for l in &m.levels[side] {
                    w.u32(l.head);
                    w.u32(l.tail);
                    w.u64(l.qty);
                }
                for x in &m.bits[side] {
                    w.u64(*x);
                }
            }
        }
        w.len(img.accounts.len());
        for a in &img.accounts {
            w.b(a.exists);
            w.b(a.killed);
            w.u64(a.nonce);
            w.u32(a.open_orders);
            w.limits(&a.limits);
            for (x, y) in &a.bal {
                w.u64(*x);
                w.u64(*y);
            }
        }
        w.len(img.slab.len());
        for s in &img.slab {
            w.b(s.live);
            w.u8(s.side);
            w.u32(s.account);
            w.u32(s.market);
            w.u64(s.price);
            w.u64(s.remaining);
            w.u64(s.client_ref);
            w.u32(s.prev);
            w.u32(s.next);
        }
        w.u32(img.free_head);
        w.len(img.ids.t.len());
        for e in &img.ids.t {
            w.u8(e.state);
            w.u32(e.trader);
            w.u64(e.client_ref);
            w.u32(e.idx);
        }
        let br = &img.bridge;
        w.u64(br.deposits_consumed);
        w.raw(&br.deposit_head);
        w.u64(br.withdrawals);
        w.raw(&br.withdrawal_head);
        w.u64(br.forced_processed);
        w.raw(&br.forced_head);
        w.len(img.l1_accounts.len());
        for (addr, a) in &img.l1_accounts {
            w.raw(addr);
            w.u32(*a);
        }
        w.len(img.l1_address.len());
        for (a, addr) in &img.l1_address {
            w.u32(*a);
            w.raw(addr);
        }
        for x in &img.l1_assets {
            match x {
                None => w.u8(0),
                Some((t, d)) => {
                    w.u8(1);
                    w.raw(t);
                    w.u32(*d);
                }
            }
        }
        w.len(img.unclaimed.len());
        for (addr, asset, amount) in &img.unclaimed {
            w.raw(addr);
            w.u8(*asset);
            w.u128(*amount);
        }
        w.len(img.invites.len());
        for (a, k) in &img.invites {
            w.u32(*a);
            w.raw(k);
        }
        w.len(img.registered.len());
        for (a, addr) in &img.registered {
            w.u32(*a);
            w.raw(addr);
        }
        w.len(img.provisioned.len());
        for p in &img.provisioned {
            w.u64(p.proposal_id);
            w.u32(p.account);
            w.limits(&p.limits);
            w.raw(&p.invite_key);
            w.u8(refusal_byte(&p.refused));
        }
        Ok(w.0)
    }

    /// Restores a runnable book from [`Engine::encode_image`] bytes, with a fresh journal ring
    /// of `journal_cap` records.
    pub fn decode_image(b: &[u8], journal_cap: usize) -> Result<Engine, ImageError> {
        if !b.starts_with(MAGIC) {
            return Err(ImageError::BadMagic);
        }
        if journal_cap == 0 {
            return Err(ImageError::BadValue("journal capacity"));
        }
        let mut r = Rd { b, i: MAGIC.len() };
        let journal = Journal::detached_at(r.u64()?);
        let fee_account = r.u32()?;
        let n = r.count(46, "markets")?;
        let mut markets = Vec::with_capacity(n);
        for _ in 0..n {
            let cfg = MarketCfg {
                base: r.u8()?,
                quote: r.u8()?,
                window_lo: r.u64()?,
                window: r.u32()?,
                band_ticks: r.u64()?,
                maker_bps: r.u32()?,
                taker_bps: r.u32()?,
                open: r.b("market open")?,
            };
            if !(64..=1024).contains(&cfg.window) || !cfg.window.is_power_of_two() {
                return Err(ImageError::BadValue("market window"));
            }
            if usize::from(cfg.base) >= ASSETS || usize::from(cfg.quote) >= ASSETS {
                return Err(ImageError::BadValue("market asset"));
            }
            let ref_price = r.u64()?;
            let w = cfg.window as usize;
            let mut levels: [Vec<Level>; 2] = [Vec::new(), Vec::new()];
            let mut bits: [Vec<u64>; 2] = [Vec::new(), Vec::new()];
            for side in 0..2 {
                if (b.len() - r.i) < w * 16 + (w / 64) * 8 {
                    return Err(ImageError::Truncated);
                }
                levels[side] = (0..w)
                    .map(|_| {
                        Ok(Level {
                            head: r.u32()?,
                            tail: r.u32()?,
                            qty: r.u64()?,
                        })
                    })
                    .collect::<Result<_, ImageError>>()?;
                bits[side] = (0..w / 64).map(|_| r.u64()).collect::<Result<_, _>>()?;
            }
            markets.push(Market {
                cfg,
                levels,
                bits,
                ref_price,
            });
        }
        let n = r.count(2 + 8 + 4 + 20 + 16 * ASSETS, "accounts")?;
        let mut accounts = Vec::with_capacity(n);
        for _ in 0..n {
            let exists = r.b("account exists")?;
            let killed = r.b("account killed")?;
            let nonce = r.u64()?;
            let open_orders = r.u32()?;
            let limits = r.limits()?;
            let mut bal = [(0u64, 0u64); ASSETS];
            for x in bal.iter_mut() {
                *x = (r.u64()?, r.u64()?);
            }
            accounts.push(Account {
                exists,
                killed,
                nonce,
                open_orders,
                limits,
                bal,
            });
        }
        if fee_account as usize >= accounts.len() {
            return Err(ImageError::BadValue("fee account"));
        }
        let n = r.count(42, "slab")?;
        let mut slab = Vec::with_capacity(n);
        for _ in 0..n {
            slab.push(OrderSlot {
                live: r.b("order live")?,
                side: r.u8()?,
                account: r.u32()?,
                market: r.u32()?,
                price: r.u64()?,
                remaining: r.u64()?,
                client_ref: r.u64()?,
                prev: r.u32()?,
                next: r.u32()?,
            });
        }
        let in_slab = |i: u32| i == NIL || (i as usize) < slab.len();
        for s in &slab {
            if s.side > 1
                || !in_slab(s.prev)
                || !in_slab(s.next)
                || (s.live
                    && (s.account as usize >= accounts.len() || s.market as usize >= markets.len()))
            {
                return Err(ImageError::BadValue("order slot"));
            }
        }
        for m in &markets {
            if m.levels
                .iter()
                .flatten()
                .any(|l| !in_slab(l.head) || !in_slab(l.tail))
            {
                return Err(ImageError::BadValue("price level"));
            }
        }
        let free_head = r.u32()?;
        if !in_slab(free_head) {
            return Err(ImageError::BadValue("free list"));
        }
        let n = r.count(17, "id map")?;
        let mut t = Vec::with_capacity(n);
        for _ in 0..n {
            let e = Entry {
                state: r.u8()?,
                trader: r.u32()?,
                client_ref: r.u64()?,
                idx: r.u32()?,
            };
            if e.state == idmap::FULL && !in_slab(e.idx) {
                return Err(ImageError::BadValue("id map entry"));
            }
            t.push(e);
        }
        let ids = IdMap::from_table(t).ok_or(ImageError::BadValue("id map"))?;
        let bridge = BridgeState {
            deposits_consumed: r.u64()?,
            deposit_head: r.arr()?,
            withdrawals: r.u64()?,
            withdrawal_head: r.arr()?,
            forced_processed: r.u64()?,
            forced_head: r.arr()?,
        };
        let mut l1_accounts = std::collections::BTreeMap::new();
        for _ in 0..r.count(24, "l1 accounts")? {
            let addr = r.arr::<20>()?;
            l1_accounts.insert(addr, r.u32()?);
        }
        let mut l1_address = std::collections::BTreeMap::new();
        for _ in 0..r.count(24, "l1 addresses")? {
            let a = r.u32()?;
            l1_address.insert(a, r.arr::<20>()?);
        }
        let mut l1_assets = [None; ASSETS];
        for x in l1_assets.iter_mut() {
            *x = if r.b("bridged asset")? {
                Some((r.arr::<20>()?, r.u32()?))
            } else {
                None
            };
        }
        let n = r.count(37, "unclaimed")?;
        let mut unclaimed = Vec::with_capacity(n);
        let mut unclaimed_index = std::collections::BTreeMap::new();
        for i in 0..n {
            let addr = r.arr::<20>()?;
            let asset = r.u8()?;
            let amount = r.u128()?;
            if unclaimed_index.insert((addr, asset), i).is_some() {
                return Err(ImageError::BadValue("unclaimed entry repeated"));
            }
            unclaimed.push((addr, asset, amount));
        }
        let mut invites = std::collections::BTreeMap::new();
        for _ in 0..r.count(36, "invites")? {
            let a = r.u32()?;
            invites.insert(a, r.arr::<32>()?);
        }
        let n = r.count(24, "registered")?;
        let mut registered = Vec::with_capacity(n);
        for _ in 0..n {
            registered.push((r.u32()?, r.arr::<20>()?));
        }
        let n = r.count(65, "provisioned")?;
        let mut provisioned = Vec::with_capacity(n);
        for _ in 0..n {
            provisioned.push(Provisioned {
                proposal_id: r.u64()?,
                account: r.u32()?,
                limits: r.limits()?,
                invite_key: r.arr()?,
                refused: match r.u8()? {
                    0 => None,
                    1 => Some(ProvisionRefusal::AlreadyApplied),
                    2 => Some(ProvisionRefusal::BadHandle),
                    3 => Some(ProvisionRefusal::AccountExists),
                    4 => Some(ProvisionRefusal::BadInviteKey),
                    _ => return Err(ImageError::BadValue("provision refusal")),
                },
            });
        }
        if r.i != b.len() {
            return Err(ImageError::Trailing(b.len() - r.i));
        }
        let img = Engine {
            markets,
            accounts,
            slab,
            free_head,
            ids,
            journal,
            fee_account,
            bridge,
            l1_accounts,
            l1_address,
            l1_assets,
            unclaimed,
            unclaimed_index,
            invites,
            registered,
            provisioned,
        };
        Ok(Engine::from_image(&img, journal_cap))
    }
}
