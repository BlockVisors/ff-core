//! The watcher against a stub JSON-RPC server: depth, ordering, the chain-head check and the
//! confirmation rule.

use axum::{extract::State, routing::post, Json, Router};
use ff_l1_watch::*;
use ff_replica::bridge::L1View;
use ff_settle::chains::{deposit_next, Deposit};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const BRIDGE: [u8; 20] = [0xb1; 20];
const SETTLE: [u8; 20] = [0x5e; 20];
const SEC: u64 = 1_000_000_000;

fn hx(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
fn w(v: u128) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(&v.to_be_bytes());
    o
}
fn wa(a: &[u8; 20]) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[12..].copy_from_slice(a);
    o
}

/// (block, log index, address, topics, data)
type Log = (u64, u64, [u8; 20], Vec<[u8; 32]>, Vec<u8>);

#[derive(Default)]
struct Chain {
    head: u64,
    logs: Vec<Log>,
    calls: Vec<String>,
}

fn deposit_log(d: &Deposit, head: [u8; 32]) -> (Vec<[u8; 32]>, Vec<u8>) {
    let topics = vec![deposited_topic(), w(u128::from(d.id)), wa(&d.account)];
    let data = [wa(&d.token), w(u128::from(d.domain)), w(d.amount), head].concat();
    (topics, data)
}

async fn rpc(State(c): State<Arc<Mutex<Chain>>>, Json(req): Json<Value>) -> Json<Value> {
    let mut c = c.lock().unwrap();
    let m = req["method"].as_str().unwrap().to_string();
    c.calls.push(m.clone());
    let result = match m.as_str() {
        "eth_blockNumber" => json!(format!("0x{:x}", c.head)),
        "eth_getBlockByNumber" => {
            let n = u64::from_str_radix(
                req["params"][0].as_str().unwrap().trim_start_matches("0x"),
                16,
            )
            .unwrap();
            json!({"number": format!("0x{n:x}"), "timestamp": format!("0x{:x}", 1_000 + 12 * n)})
        }
        "eth_getLogs" => {
            let f = &req["params"][0];
            let p = |k: &str| {
                u64::from_str_radix(f[k].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
            };
            let (from, to) = (p("fromBlock"), p("toBlock"));
            // Returned newest first, to check the watcher sorts.
            let mut out: Vec<Value> = c
                .logs
                .iter()
                .filter(|l| l.0 >= from && l.0 <= to)
                .map(|(b, i, a, t, d)| {
                    json!({
                        "blockNumber": format!("0x{b:x}"),
                        "logIndex": format!("0x{i:x}"),
                        "address": hx(a),
                        "topics": t.iter().map(|x| hx(x)).collect::<Vec<_>>(),
                        "data": hx(d),
                    })
                })
                .collect();
            out.reverse();
            json!(out)
        }
        _ => return Json(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601}})),
    };
    Json(json!({"jsonrpc": "2.0", "id": req["id"], "result": result}))
}

async fn serve(c: Arc<Mutex<Chain>>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, Router::new().route("/", post(rpc)).with_state(c))
            .await
            .unwrap()
    });
    format!("http://{a}/")
}

fn cfg(url: String) -> L1Config {
    L1Config {
        rpc_url: url,
        bridge: BRIDGE,
        settlement: Some(SETTLE),
        confirmations: 2,
        confirm_delay_ns: 30 * SEC,
        from_block: 1,
        allow_http_loopback: true,
    }
}

fn deposits(n: u64) -> Vec<(Deposit, [u8; 32])> {
    let mut head = [0u8; 32];
    (1..=n)
        .map(|id| {
            let d = Deposit {
                id,
                account: [id as u8; 20],
                token: [0xee; 20],
                domain: 7,
                amount: 1_000 * u128::from(id),
                register: None,
            };
            head = deposit_next(&head, &d);
            (d, head)
        })
        .collect()
}

#[tokio::test]
async fn takes_confirmed_blocks_in_order_and_confirms_by_time() {
    let c = Arc::new(Mutex::new(Chain::default()));
    {
        let mut ch = c.lock().unwrap();
        let ds = deposits(3);
        // Deposits 1 and 2 in block 3 (logs 4, 9); deposit 3 in block 5.
        for (blk, idx, (d, h)) in [(3, 4, &ds[0]), (3, 9, &ds[1]), (5, 0, &ds[2])] {
            let (t, dat) = deposit_log(d, *h);
            ch.logs.push((blk, idx, BRIDGE, t, dat));
        }
        // A forced entry in block 4, and a look-alike from another address that must be ignored.
        let forced = (vec![forced_topic(), [0xd1; 32]], [w(1), w(2_000)].concat());
        ch.logs
            .push((4, 1, SETTLE, forced.0.clone(), forced.1.clone()));
        ch.logs.push((4, 2, [0x99; 20], forced.0, forced.1));
        let (t, dat) = deposit_log(&ds[0].0, ds[0].1);
        ch.logs.push((4, 3, [0x99; 20], t, dat));
        ch.head = 6;
    }
    let mut p = Poller::new(cfg(serve(c.clone()).await)).unwrap();
    assert_eq!(p.poll().await, Ok(4)); // blocks 1..=4 (head 6, depth 2)
    let s = p.watch.snapshot();
    assert_eq!(s.deposits.len(), 2);
    assert_eq!(s.forced.len(), 1);
    assert_eq!(s.forced[0].0.queued_at_ns, 2_000 * SEC);
    assert_eq!(s.forced[0].0.kind, 1);

    let t3 = (1_000 + 12 * 3) * SEC;
    assert_eq!(p.watch.confirmed_deposit(1, t3 + 30 * SEC - 1), None);
    assert_eq!(
        p.watch.confirmed_deposit(1, t3 + 30 * SEC).unwrap().amount,
        1_000
    );
    assert_eq!(p.watch.confirmed_deposit(2, t3 + 30 * SEC).unwrap().id, 2);
    assert_eq!(p.watch.confirmed_deposit(3, u64::MAX), None);
    assert_eq!(p.watch.confirmed_deposit(0, u64::MAX), None);
    assert!(p.watch.confirmed_forced(1, u64::MAX).is_some());

    assert_eq!(p.poll().await, Ok(0)); // nothing new is deep enough
    c.lock().unwrap().head = 8;
    assert_eq!(p.poll().await, Ok(2));
    assert_eq!(
        p.watch.confirmed_deposit(3, u64::MAX).unwrap().amount,
        3_000
    );
    assert_eq!(p.watch.snapshot().deposit_head, deposits(3)[2].1);
}

#[tokio::test]
async fn a_lying_head_stops_the_watcher() {
    let c = Arc::new(Mutex::new(Chain::default()));
    {
        let mut ch = c.lock().unwrap();
        let ds = deposits(2);
        let (t, dat) = deposit_log(&ds[0].0, ds[0].1);
        ch.logs.push((1, 0, BRIDGE, t, dat));
        // Deposit 2 claims a larger amount than the head commits to.
        let mut lie = ds[1].0;
        lie.amount += 1;
        let (t, dat) = deposit_log(&lie, ds[1].1);
        ch.logs.push((2, 0, BRIDGE, t, dat));
        ch.head = 10;
    }
    let mut p = Poller::new(cfg(serve(c.clone()).await)).unwrap();
    assert!(matches!(p.poll().await, Err(L1Error::Refused(_))));
    let s = p.watch.snapshot();
    assert_eq!(s.deposits.len(), 1);
    assert!(s.refused.is_some());
    assert_eq!(
        s.scanned_to, 1,
        "only the block before the lie is marked read"
    );
    assert!(matches!(p.poll().await, Err(L1Error::Refused(_))));
    assert_eq!(p.watch.confirmed_deposit(2, u64::MAX), None);
}

#[tokio::test]
async fn a_gap_in_ids_stops_the_watcher() {
    let c = Arc::new(Mutex::new(Chain::default()));
    {
        let mut ch = c.lock().unwrap();
        let ds = deposits(2);
        let (t, dat) = deposit_log(&ds[1].0, ds[1].1);
        ch.logs.push((1, 0, BRIDGE, t, dat));
        ch.head = 10;
    }
    let mut p = Poller::new(cfg(serve(c).await)).unwrap();
    assert!(matches!(p.poll().await, Err(L1Error::Refused(r)) if r.contains("id 2")));
}

#[test]
fn only_https_or_allowed_loopback_http() {
    let mut c = cfg("http://10.0.0.1:8545".into());
    assert_eq!(Poller::new(c.clone()).err(), Some(L1Error::InsecureUrl));
    c.rpc_url = "http://127.0.0.1:8545".into();
    assert!(Poller::new(c.clone()).is_ok());
    c.rpc_url = "http://127.0.0.1.evil.example:8545".into();
    assert_eq!(Poller::new(c.clone()).err(), Some(L1Error::InsecureUrl));
    c.allow_http_loopback = false;
    c.rpc_url = "http://127.0.0.1:8545".into();
    assert_eq!(Poller::new(c.clone()).err(), Some(L1Error::InsecureUrl));
}

#[test]
fn decodes_registrations_and_refuses_wide_values() {
    let sig = [0x42u8; 64];
    let d = Deposit::registration(1, [3; 20], 77, sig);
    let head = deposit_next(&[0; 32], &d);
    let topics = vec![registered_topic(), w(1), wa(&[3; 20])];
    let mut r = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    let data = [w(77), r, s, head].concat();
    assert_eq!(
        decode_log(&topics, &data),
        Ok(Some(Event::Deposit { d, head }))
    );

    // An amount above u128 is refused rather than truncated.
    let mut big = w(5);
    big[0] = 1;
    let topics = vec![deposited_topic(), w(1), wa(&[3; 20])];
    let data = [wa(&[1; 20]), w(1), big, head].concat();
    assert!(matches!(
        decode_log(&topics, &data),
        Err(L1Error::Malformed(_))
    ));
    // Other events are skipped.
    assert_eq!(decode_log(&[[9; 32]], &[]), Ok(None));
}
