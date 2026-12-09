//! Against a real local Hardhat node, set up by `contracts/scripts/l1-watch-smoke.js`.
//! Ignored by default; run with
//! `FF_L1_SMOKE=/tmp/l1.json cargo test -p ff-l1-watch --test hardhat -- --ignored`.
// ff:synthetic-begin (local Hardhat addresses and amounts)

use ff_l1_watch::{L1Config, Poller};
use ff_replica::bridge::L1View;

fn addr(v: &serde_json::Value) -> [u8; 20] {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    let b: Vec<u8> = (0..40)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    b.try_into().unwrap()
}

#[tokio::test]
#[ignore = "needs a local Hardhat node and the smoke script"]
async fn reads_the_deposit_chain_from_local_hardhat() {
    let path = std::env::var("FF_L1_SMOKE").expect("FF_L1_SMOKE");
    let want: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut p = Poller::new(L1Config {
        rpc_url: std::env::var("FF_L1_RPC").unwrap_or("http://127.0.0.1:8545".into()),
        bridge: addr(&want["bridge"]),
        settlement: None,
        confirmations: 2,
        confirm_delay_ns: 0,
        from_block: want["from_block"].as_u64().unwrap(),
        allow_http_loopback: true,
    })
    .unwrap();
    p.poll().await.unwrap();
    let s = p.watch.snapshot();
    let n = want["deposit_count"].as_u64().unwrap();
    assert_eq!(s.deposits.len() as u64, n);
    let head = want["deposit_head"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x");
    let got: String = s.deposit_head.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        got, head,
        "recomputed chain head matches Bridge.depositHead"
    );
    let d1 = p.watch.confirmed_deposit(1, u64::MAX).unwrap();
    assert_eq!(
        (d1.account, d1.token, d1.domain, d1.amount),
        (addr(&want["alice"]), addr(&want["token"]), 3, 1_500)
    );
    let r = p.watch.confirmed_deposit(2, u64::MAX).unwrap();
    assert_eq!(
        (r.account, r.register.unwrap().handle),
        (addr(&want["bob"]), 9)
    );
    assert_eq!(
        p.watch.confirmed_deposit(3, u64::MAX).unwrap().amount,
        2_500
    );
    eprintln!(
        "read {n} entries up to block {}; head 0x{got}",
        s.scanned_to
    );
}
// ff:synthetic-end
