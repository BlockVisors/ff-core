//! A replica's view of the L1 bridge, read from its own L1 node over JSON-RPC.
//!
//! The watcher polls `eth_blockNumber` and `eth_getLogs` and takes only blocks at least
//! `confirmations` deep, so it never has to undo what it took (a reorg deeper than that is out
//! of the model). From those blocks it reads, in (block, log index) order:
//!
//! - `Bridge.Deposited` and `Bridge.Registered`: the deposit chain. Ids must run 1, 2, 3, … and
//!   each event's `head` must equal the chain the watcher recomputes with
//!   [`ff_settle::chains::deposit_next`]. A mismatch means the L1 node, or the parsing, is wrong:
//!   the watcher stops taking anything and reports why.
//! - `SettlementVerifier.ForcedInclusionQueued`: the forced queue, indexed from 1 in order.
//!
//! [`L1Watch`] implements [`ff_replica::bridge::L1View`]: an entry counts as confirmed at batch
//! time `at_ns` once its block's timestamp plus `confirm_delay` is at or before `at_ns`. Batch
//! time is in the batch header, so every replica decides the same way, provided its own L1 node
//! has caught up; one that has not refuses the batch and the protocol moves on without it.
//!
//! Local Hardhat only until the filing gate lifts: plain http is accepted only for loopback
//! addresses, and only when allowed.

use ff_replica::bridge::{ForcedEntry, L1View};
use ff_settle::chains::{deposit_next, Deposit, Registration};
use ff_settle::eth::{hex, keccak, Address};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Blocks per `eth_getLogs` request.
pub const MAX_RANGE: u64 = 1_000;
/// Every request times out after this long.
pub const TIMEOUT: Duration = Duration::from_secs(10);

pub fn topic(signature: &str) -> [u8; 32] {
    keccak(&[signature.as_bytes()])
}

pub fn deposited_topic() -> [u8; 32] {
    topic("Deposited(uint64,address,address,uint32,uint256,bytes32)")
}
pub fn registered_topic() -> [u8; 32] {
    topic("Registered(uint64,address,uint32,bytes32,bytes32,bytes32)")
}
pub fn forced_topic() -> [u8; 32] {
    topic("ForcedInclusionQueued(bytes32,uint8,uint64)")
}

#[derive(Clone, Debug)]
pub struct L1Config {
    pub rpc_url: String,
    pub bridge: Address,
    /// The settlement verifier holding the forced queue; `None`: no forced entries.
    pub settlement: Option<Address>,
    pub confirmations: u64,
    pub confirm_delay_ns: u64,
    /// First block to scan (the bridge's deployment block).
    pub from_block: u64,
    pub allow_http_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Error {
    InsecureUrl,
    Transport(String),
    Rpc(String),
    Malformed(String),
    /// What the L1 node returned contradicts the on-chain chain; the watcher stopped.
    Refused(String),
}

/// What the watcher has taken so far.
#[derive(Clone, Debug, Default)]
pub struct L1State {
    /// Deposit chain entries, id = position + 1, with their block timestamps (ns).
    pub deposits: Vec<(Deposit, u64)>,
    pub deposit_head: [u8; 32],
    /// Forced-queue entries, index = position + 1, with their block timestamps (ns).
    pub forced: Vec<(ForcedEntry, u64)>,
    /// Blocks up to here have been read.
    pub scanned_to: u64,
    /// Latest block number the L1 node reported.
    pub head: u64,
    /// Why the watcher stopped, if it did.
    pub refused: Option<String>,
    pub polls_ok: u64,
    /// Polls that failed (transport, RPC error, malformed answer); the next poll retries.
    pub poll_errors: u64,
}

/// The replica-facing view; cheap to clone.
#[derive(Clone)]
pub struct L1Watch {
    pub state: Arc<RwLock<L1State>>,
    confirm_delay_ns: u64,
}

impl L1Watch {
    pub fn new(confirm_delay_ns: u64, from_block: u64) -> Self {
        Self {
            state: Arc::new(RwLock::new(L1State {
                scanned_to: from_block.saturating_sub(1),
                ..Default::default()
            })),
            confirm_delay_ns,
        }
    }
    pub fn snapshot(&self) -> L1State {
        self.state.read().expect("not poisoned").clone()
    }
}

impl L1View for L1Watch {
    fn confirmed_deposit(&self, id: u64, at_ns: u64) -> Option<Deposit> {
        let s = self.state.read().ok()?;
        let (d, ts) = s.deposits.get(usize::try_from(id.checked_sub(1)?).ok()?)?;
        (ts.saturating_add(self.confirm_delay_ns) <= at_ns).then_some(*d)
    }
    fn confirmed_forced(&self, index: u64, at_ns: u64) -> Option<ForcedEntry> {
        let s = self.state.read().ok()?;
        let (e, ts) = s.forced.get(usize::try_from(index.checked_sub(1)?).ok()?)?;
        (ts.saturating_add(self.confirm_delay_ns) <= at_ns).then_some(*e)
    }
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, L1Error> {
    let s = s
        .strip_prefix("0x")
        .ok_or_else(|| L1Error::Malformed("hex without 0x".into()))?;
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(L1Error::Malformed("bad hex".into()));
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex checked"))
        .collect())
}

fn hex_u64(v: &serde_json::Value) -> Result<u64, L1Error> {
    let s = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or_else(|| L1Error::Malformed("quantity".into()))?;
    u64::from_str_radix(s, 16).map_err(|_| L1Error::Malformed("quantity".into()))
}

fn hex_of(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn word(data: &[u8], i: usize) -> Result<[u8; 32], L1Error> {
    data.get(i * 32..i * 32 + 32)
        .map(|w| w.try_into().expect("32 bytes"))
        .ok_or_else(|| L1Error::Malformed("log data too short".into()))
}

/// The low `n` bytes of a word, refusing anything above them.
fn word_uint(w: &[u8; 32], n: usize, what: &str) -> Result<u128, L1Error> {
    if w[..32 - n].iter().any(|b| *b != 0) {
        return Err(L1Error::Malformed(format!("{what} out of range")));
    }
    Ok(w[32 - n..]
        .iter()
        .fold(0u128, |a, b| (a << 8) | u128::from(*b)))
}

fn word_address(w: &[u8; 32]) -> Result<Address, L1Error> {
    if w[..12].iter().any(|b| *b != 0) {
        return Err(L1Error::Malformed("address out of range".into()));
    }
    Ok(w[12..].try_into().expect("20 bytes"))
}

/// One log, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Deposit {
        d: Deposit,
        head: [u8; 32],
    },
    Forced {
        digest: [u8; 32],
        kind: u8,
        queued_at_s: u64,
    },
}

/// Decodes a log of one of the three events. `None` for a log of another event.
pub fn decode_log(topics: &[[u8; 32]], data: &[u8]) -> Result<Option<Event>, L1Error> {
    let Some(t0) = topics.first() else {
        return Ok(None);
    };
    if *t0 == deposited_topic() || *t0 == registered_topic() {
        if topics.len() != 3 {
            return Err(L1Error::Malformed("deposit topics".into()));
        }
        let id = word_uint(&topics[1], 8, "id")? as u64;
        let account = word_address(&topics[2])?;
        if *t0 == deposited_topic() {
            if data.len() != 4 * 32 {
                return Err(L1Error::Malformed("deposit data".into()));
            }
            let token = word_address(&word(data, 0)?)?;
            let domain = word_uint(&word(data, 1)?, 4, "domain")? as u32;
            let amount = word_uint(&word(data, 2)?, 16, "amount")?;
            let head = word(data, 3)?;
            Ok(Some(Event::Deposit {
                d: Deposit {
                    id,
                    account,
                    token,
                    domain,
                    amount,
                    register: None,
                },
                head,
            }))
        } else {
            if data.len() != 4 * 32 {
                return Err(L1Error::Malformed("registration data".into()));
            }
            let handle = word_uint(&word(data, 0)?, 4, "handle")? as u32;
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&word(data, 1)?);
            sig[32..].copy_from_slice(&word(data, 2)?);
            let head = word(data, 3)?;
            let d = Deposit::registration(id, account, handle, sig);
            debug_assert_eq!(d.register, Some(Registration { handle, sig }));
            Ok(Some(Event::Deposit { d, head }))
        }
    } else if *t0 == forced_topic() {
        if topics.len() != 2 || data.len() != 2 * 32 {
            return Err(L1Error::Malformed("forced log".into()));
        }
        Ok(Some(Event::Forced {
            digest: topics[1],
            kind: word_uint(&word(data, 0)?, 1, "kind")? as u8,
            queued_at_s: word_uint(&word(data, 1)?, 8, "queuedAt")? as u64,
        }))
    } else {
        Ok(None)
    }
}

impl L1State {
    /// Takes the events of one confirmed block, in log order. Stops (and records why) at the
    /// first event that contradicts the chain.
    pub fn take(&mut self, events: Vec<Event>, block_ts_ns: u64) -> Result<(), L1Error> {
        if let Some(r) = &self.refused {
            return Err(L1Error::Refused(r.clone()));
        }
        for e in events {
            match e {
                Event::Deposit { d, head } => {
                    let want = self.deposits.len() as u64 + 1;
                    let next = deposit_next(&self.deposit_head, &d);
                    let why = if d.id != want {
                        Some(format!("deposit id {} where {want} was next", d.id))
                    } else if next != head {
                        Some(format!("deposit {} does not continue the chain", d.id))
                    } else {
                        None
                    };
                    if let Some(w) = why {
                        self.refused = Some(w.clone());
                        return Err(L1Error::Refused(w));
                    }
                    self.deposit_head = next;
                    self.deposits.push((d, block_ts_ns));
                }
                Event::Forced {
                    digest,
                    kind,
                    queued_at_s,
                } => {
                    let index = self.forced.len() as u64 + 1;
                    self.forced.push((
                        ForcedEntry {
                            index,
                            digest,
                            kind,
                            queued_at_ns: queued_at_s.saturating_mul(1_000_000_000),
                        },
                        block_ts_ns,
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Polls one L1 node and feeds an [`L1Watch`].
pub struct Poller {
    cfg: L1Config,
    http: reqwest::Client,
    pub watch: L1Watch,
    next_id: u64,
}

fn loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    host == "127.0.0.1" || host == "localhost" || rest.starts_with("[::1]")
}

impl Poller {
    pub fn new(cfg: L1Config) -> Result<Self, L1Error> {
        if !(cfg.rpc_url.starts_with("https://")
            || (cfg.allow_http_loopback && loopback_http(&cfg.rpc_url)))
        {
            return Err(L1Error::InsecureUrl);
        }
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| L1Error::Transport(e.to_string()))?;
        let watch = L1Watch::new(cfg.confirm_delay_ns, cfg.from_block);
        Ok(Self {
            cfg,
            http,
            watch,
            next_id: 1,
        })
    }

    async fn rpc(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, L1Error> {
        let id = self.next_id;
        self.next_id += 1;
        let body =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let r = self
            .http
            .post(&self.cfg.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| L1Error::Transport(e.without_url().to_string()))?;
        if !r.status().is_success() {
            return Err(L1Error::Transport(format!(
                "status {}",
                r.status().as_u16()
            )));
        }
        let v: serde_json::Value = r
            .json()
            .await
            .map_err(|_| L1Error::Malformed("not json".into()))?;
        if let Some(e) = v.get("error") {
            return Err(L1Error::Rpc(e.to_string()));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| L1Error::Malformed("no result".into()))
    }

    /// Reads up to [`MAX_RANGE`] newly confirmed blocks. Returns how many blocks it read.
    pub async fn poll(&mut self) -> Result<u64, L1Error> {
        let r = self.poll_once().await;
        let mut s = self.watch.state.write().expect("not poisoned");
        match &r {
            Ok(_) => s.polls_ok += 1,
            Err(L1Error::Refused(_)) => {}
            Err(_) => s.poll_errors += 1,
        }
        r
    }

    async fn poll_once(&mut self) -> Result<u64, L1Error> {
        let head = hex_u64(&self.rpc("eth_blockNumber", serde_json::json!([])).await?)?;
        let (scanned, refused) = {
            let mut s = self.watch.state.write().expect("not poisoned");
            s.head = head;
            (s.scanned_to, s.refused.clone())
        };
        if let Some(r) = refused {
            return Err(L1Error::Refused(r));
        }
        let Some(safe) = head.checked_sub(self.cfg.confirmations) else {
            return Ok(0);
        };
        if safe <= scanned {
            return Ok(0);
        }
        let from = scanned + 1;
        let to = safe.min(scanned + MAX_RANGE);
        let mut addresses = vec![hex_of(&self.cfg.bridge)];
        if let Some(s) = &self.cfg.settlement {
            addresses.push(hex_of(s));
        }
        let topics = [deposited_topic(), registered_topic(), forced_topic()]
            .iter()
            .map(|t| hex_of(t))
            .collect::<Vec<_>>();
        let logs = self
            .rpc(
                "eth_getLogs",
                serde_json::json!([{
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "address": addresses,
                    "topics": [topics],
                }]),
            )
            .await?;
        let logs = logs
            .as_array()
            .ok_or_else(|| L1Error::Malformed("logs".into()))?;
        // (block, log index, event)
        let mut evs = Vec::new();
        for l in logs {
            let block = hex_u64(&l["blockNumber"])?;
            let idx = hex_u64(&l["logIndex"])?;
            if block < from || block > to {
                return Err(L1Error::Malformed("log outside the range asked".into()));
            }
            let addr = hex_to_bytes(l["address"].as_str().unwrap_or(""))?;
            let from_bridge = addr == self.cfg.bridge;
            let from_settlement = self.cfg.settlement.is_some_and(|s| addr == s);
            let topics = l["topics"]
                .as_array()
                .ok_or_else(|| L1Error::Malformed("topics".into()))?
                .iter()
                .map(|t| {
                    hex_to_bytes(t.as_str().unwrap_or(""))?
                        .try_into()
                        .map_err(|_| L1Error::Malformed("topic".into()))
                })
                .collect::<Result<Vec<[u8; 32]>, _>>()?;
            let data = hex_to_bytes(l["data"].as_str().unwrap_or(""))?;
            match decode_log(&topics, &data)? {
                Some(e @ Event::Deposit { .. }) if from_bridge => evs.push((block, idx, e)),
                Some(e @ Event::Forced { .. }) if from_settlement => evs.push((block, idx, e)),
                _ => {}
            }
        }
        evs.sort_by_key(|(b, i, _)| (*b, *i));
        let mut i = 0;
        while i < evs.len() {
            let block = evs[i].0;
            let ts = self.block_time_ns(block).await?;
            let mut these = Vec::new();
            while i < evs.len() && evs[i].0 == block {
                these.push(evs[i].2.clone());
                i += 1;
            }
            // Whole blocks only, and marked read as they are taken, so a transport error
            // part-way never makes the next poll take a block twice.
            let mut s = self.watch.state.write().expect("not poisoned");
            s.take(these, ts)?;
            s.scanned_to = block;
        }
        self.watch.state.write().expect("not poisoned").scanned_to = to;
        Ok(to - scanned)
    }

    async fn block_time_ns(&mut self, n: u64) -> Result<u64, L1Error> {
        let b = self
            .rpc(
                "eth_getBlockByNumber",
                serde_json::json!([format!("0x{n:x}"), false]),
            )
            .await?;
        Ok(hex_u64(&b["timestamp"])?.saturating_mul(1_000_000_000))
    }
}

/// Sends signed proof windows to the `SettlementVerifier` from an account the L1 node holds the
/// key for (`eth_sendTransaction`). Local Hardhat only until the filing gate lifts: it refuses
/// any chain but 31337, and the node holds no L1 key of its own.
pub struct Submitter {
    rpc_url: String,
    http: reqwest::Client,
    verifier: Address,
    from: Address,
    next_id: u64,
}

/// The local development chain, the only one a submitter sends to.
pub const LOCAL_CHAIN_ID: u64 = 31_337;

/// A window transaction the chain included and executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submitted {
    pub tx: [u8; 32],
    pub gas_used: u64,
}

impl Submitter {
    pub fn new(
        rpc_url: &str,
        allow_http_loopback: bool,
        verifier: Address,
        from: Address,
    ) -> Result<Self, L1Error> {
        if !(rpc_url.starts_with("https://") || (allow_http_loopback && loopback_http(rpc_url))) {
            return Err(L1Error::InsecureUrl);
        }
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| L1Error::Transport(e.to_string()))?;
        Ok(Self {
            rpc_url: rpc_url.into(),
            http,
            verifier,
            from,
            next_id: 1,
        })
    }

    async fn rpc(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, L1Error> {
        let id = self.next_id;
        self.next_id += 1;
        let body =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let r = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| L1Error::Transport(e.without_url().to_string()))?;
        if !r.status().is_success() {
            return Err(L1Error::Transport(format!(
                "status {}",
                r.status().as_u16()
            )));
        }
        let v: serde_json::Value = r
            .json()
            .await
            .map_err(|_| L1Error::Malformed("not json".into()))?;
        if let Some(e) = v.get("error") {
            return Err(L1Error::Rpc(e.to_string()));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| L1Error::Malformed("no result".into()))
    }

    /// Refuses unless the L1 node is the local development chain.
    pub async fn check_local_chain(&mut self) -> Result<(), L1Error> {
        let id = hex_u64(&self.rpc("eth_chainId", serde_json::json!([])).await?)?;
        if id != LOCAL_CHAIN_ID {
            return Err(L1Error::Refused(format!(
                "chain {id} is not the local chain"
            )));
        }
        Ok(())
    }

    async fn call_u64(&mut self, signature: &str) -> Result<u64, L1Error> {
        let data = hex(&keccak(&[signature.as_bytes()])[..4]);
        let to = hex(&self.verifier);
        let r = self
            .rpc(
                "eth_call",
                serde_json::json!([{"to": to, "data": data}, "latest"]),
            )
            .await?;
        let s = r
            .as_str()
            .ok_or_else(|| L1Error::Malformed("call result".into()))?
            .trim_start_matches("0x");
        if s.len() != 64
            || !s.bytes().all(|c| c.is_ascii_hexdigit())
            || !s[..48].bytes().all(|c| c == b'0')
        {
            return Err(L1Error::Malformed("call result".into()));
        }
        u64::from_str_radix(&s[48..], 16).map_err(|_| L1Error::Malformed("call result".into()))
    }

    /// The verifier's last accepted window id and its last batch.
    pub async fn last_window(&mut self) -> Result<(u64, u64), L1Error> {
        Ok((
            self.call_u64("lastWindowId()").await?,
            self.call_u64("lastBatchSeq()").await?,
        ))
    }

    /// Sends `calldata` to the verifier and waits for the receipt. A reverted transaction is
    /// an error.
    pub async fn submit(&mut self, calldata: &[u8]) -> Result<Submitted, L1Error> {
        let tx = serde_json::json!([{
            "from": hex(&self.from),
            "to": hex(&self.verifier),
            "data": hex(calldata),
        }]);
        let h = self.rpc("eth_sendTransaction", tx).await?;
        let hs = h
            .as_str()
            .ok_or_else(|| L1Error::Malformed("tx hash".into()))?
            .to_string();
        let tx_hash: [u8; 32] = parse_hex(&hs)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| L1Error::Malformed("tx hash".into()))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let r = self
                .rpc("eth_getTransactionReceipt", serde_json::json!([hs]))
                .await?;
            if !r.is_null() {
                if hex_u64(&r["status"])? != 1 {
                    return Err(L1Error::Refused("window transaction reverted".into()));
                }
                return Ok(Submitted {
                    tx: tx_hash,
                    gas_used: hex_u64(&r["gasUsed"])?,
                });
            }
            if tokio::time::Instant::now() > deadline {
                return Err(L1Error::Transport("no receipt in 30 s".into()));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_start_matches("0x");
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
