//! Book images on disk and between nodes (`ff-book-image/v1`).
//!
//! An image is the committed book: every field of [`Engine`] except the journal ring, which a
//! restore allocates fresh ([`Engine::from_image`]). Encoding is canonical (big-endian, fields in
//! declaration order, maps in key order), so two replicas at the same committed batch produce
//! the same bytes. Decoding is strict: every count must fit the remaining bytes, every index
//! must point inside its table, enum bytes must be known, and nothing may follow.
//!
//! Nothing in an image escapes the state root. The root covers the free-list order (each dead
//! slot's link) and the configuration directly ([`Engine::state_root`]). Everything else an image carries is a
//! function of what the root covers, and decoding refuses an image where it is not:
//! - dead slots are blank apart from their free-list link, and the free list holds exactly them;
//! - each price level's chain holds exactly its live orders, in a consistent doubly linked
//!   list, with the level's quantity; an empty level points nowhere;
//! - the bitmaps mark exactly the non-empty levels;
//! - the id map finds exactly the live orders, each at its slot;
//! - the address → account map is the exact inverse of the accounts' settlement addresses.
//!
//! So an image with 2f+1 checkpoint votes on its root is the book the voters had, up to the id
//! map's table layout, which lookups cannot observe.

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
        check_derived(&markets, &slab, free_head, &ids).map_err(ImageError::BadValue)?;
        // The root holds each account's settlement address; the reverse map must be its exact
        // inverse.
        if l1_accounts.len() != l1_address.len()
            || l1_address
                .iter()
                .any(|(a, addr)| l1_accounts.get(addr) != Some(a) || *a as usize >= accounts.len())
        {
            return Err(ImageError::BadValue("settlement addresses"));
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
            roots: Default::default(),
        };
        Ok(Engine::from_image(&img, journal_cap))
    }
}

/// The checks that make an image's uncovered internals a function of what the root covers.
fn check_derived(
    markets: &[Market],
    slab: &[OrderSlot],
    free_head: u32,
    ids: &IdMap,
) -> Result<(), &'static str> {
    let mut seen = vec![false; slab.len()];
    // Free list: exactly the dead slots, each blank apart from its link.
    let mut i = free_head;
    while i != NIL {
        let o = slab.get(i as usize).ok_or("free list")?;
        if o.live
            || seen[i as usize]
            || *o
                != (OrderSlot {
                    next: o.next,
                    ..FREE_SLOT
                })
        {
            return Err("free list");
        }
        seen[i as usize] = true;
        i = o.next;
    }
    // Levels: each chain is its live orders, linked both ways, summing to the level quantity.
    for (m, mk) in markets.iter().enumerate() {
        for side in 0..2 {
            let mut bits = vec![0u64; mk.bits[side].len()];
            for (li, l) in mk.levels[side].iter().enumerate() {
                if l.qty == 0 {
                    if l.head != NIL || l.tail != NIL {
                        return Err("empty price level");
                    }
                    continue;
                }
                bits[li / 64] |= 1 << (li % 64);
                let price = mk.cfg.window_lo + li as u64;
                let (mut i, mut prev, mut qty) = (l.head, NIL, 0u64);
                while i != NIL {
                    let o = slab.get(i as usize).ok_or("price level")?;
                    if !o.live
                        || seen[i as usize]
                        || o.prev != prev
                        || o.market as usize != m
                        || usize::from(o.side) != side
                        || o.price != price
                        || o.remaining == 0
                    {
                        return Err("price level chain");
                    }
                    seen[i as usize] = true;
                    qty = qty.checked_add(o.remaining).ok_or("price level quantity")?;
                    prev = i;
                    i = o.next;
                }
                if prev != l.tail || qty != l.qty {
                    return Err("price level chain");
                }
            }
            if bits != mk.bits[side] {
                return Err("price level bitmap");
            }
        }
    }
    if seen.iter().zip(slab).any(|(s, o)| !s && !o.live) {
        return Err("free list");
    }
    if seen.iter().zip(slab).any(|(s, o)| !s && o.live) {
        return Err("order outside its level");
    }
    // Id map: finds exactly the live orders, each at its own slot.
    let live = slab.iter().filter(|o| o.live).count();
    if ids.t.iter().filter(|e| e.state == idmap::FULL).count() != live {
        return Err("id map");
    }
    for (i, o) in slab.iter().enumerate() {
        if o.live && ids.find(o.account, o.client_ref).map(|x| x.1) != Some(i as u32) {
            return Err("id map");
        }
    }
    Ok(())
}
