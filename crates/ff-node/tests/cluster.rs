//! Four `ff-node` replicas on loopback: they fetch governed records, refuse a lying feed,
//! commit client requests, keep going with one node down, and a node restarted from genesis
//! catches up from its peers. Also: the peer handshake refuses impostors.
// ff:synthetic-begin (test keys, ports and values)

use ed25519_dalek::{Signer, SigningKey as EdKey};
use ff_book::governed::AccountProvision;
use ff_book::AccountLimits;
use ff_node::driver::SubmitSettings;
use ff_node::node::{
    encode_signed_request, start_with, BridgedAssetSpec, FeedSettings, GenesisConfig, L1Settings,
    Loaded, MarketSpec, NodeConfig, NodeHandle, OpsConfig, PeerConfig, ReplicaParams,
    SettlementAsset, SettlementSettings, Status, StorageParams, WindowJson,
};
use ff_replica::config::SignedBookConfig;
use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};
use k256::ecdsa::SigningKey;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

fn vote_key(i: u32) -> SigningKey {
    SigningKey::from_slice(&[i as u8 + 1; 32]).unwrap()
}
fn ops_key(i: u8) -> EdKey {
    EdKey::from_bytes(&[200 + i; 32])
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn record(id: u64, account: u32, signers: &[u8]) -> SignedBookConfig {
    let mut c = SignedBookConfig {
        proposal_id: id,
        activate_at_batch: 1,
        provision: AccountProvision {
            tenant: 1,
            account,
            limits: AccountLimits {
                max_order_qty: 1_000,
                max_notional: 1 << 40,
                max_open_orders: 50,
            },
            invite_key: EdKey::from_bytes(&[account as u8 + 50; 32])
                .verifying_key()
                .to_bytes(),
        },
        signatures: vec![],
    };
    let d = c.digest();
    c.signatures = signers
        .iter()
        .map(|&i| (i, ops_key(i).sign(&d).to_bytes()))
        .collect();
    c
}

fn records() -> Vec<SignedBookConfig> {
    vec![
        record(1, 1, &[0, 2]),
        record(2, 2, &[1, 2]),
        record(3, 3, &[0, 1]),
    ]
}

/// A stand-in for the console's replica feed. When `lie` is set, the first response alters one
/// record's limits (its signatures no longer match) and the feed is honest afterwards.
async fn feed_server(lie: bool) -> (SocketAddr, Arc<AtomicU64>) {
    use axum::{extract::Query, routing, Json, Router};
    #[derive(serde::Deserialize)]
    struct Q {
        after: u64,
    }
    let served = Arc::new(AtomicU64::new(0));
    let lying = Arc::new(AtomicBool::new(lie));
    let s2 = served.clone();
    let app = Router::new().route(
        "/api/v1/replica/book-records",
        routing::get(move |Query(q): Query<Q>| {
            let served = s2.clone();
            let lying = lying.clone();
            async move {
                served.fetch_add(1, Ordering::SeqCst);
                let mut v: Vec<_> = records()
                    .into_iter()
                    .filter(|r| r.proposal_id > q.after)
                    .collect();
                if lying.swap(false, Ordering::SeqCst) && !v.is_empty() {
                    v[0].provision.limits.max_order_qty += 1;
                }
                Json(ff_config_feed::wire::encode_feed(&v))
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (a, served)
}

struct Cluster {
    dir: std::path::PathBuf,
    /// Nodes keep state on disk, commit one request per batch and keep few batches in memory.
    on_disk: bool,
    /// Held for the whole test, so a stopped node's ports stay reserved for its restart.
    peer_listeners: Vec<std::net::TcpListener>,
    api_listeners: Vec<std::net::TcpListener>,
    peer_addrs: Vec<SocketAddr>,
    api_addrs: Vec<SocketAddr>,
    feeds: Vec<SocketAddr>,
    /// Each node's L1 settings, by id; empty: no L1.
    l1: Vec<L1Settings>,
}

impl Cluster {
    async fn new(tag: &str) -> Self {
        Self::with(tag, false).await
    }

    async fn with(tag: &str, on_disk: bool) -> Self {
        let dir = std::env::temp_dir().join(format!("ff-node-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bind = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.set_nonblocking(true).unwrap();
            l
        };
        let peer_listeners: Vec<_> = (0..4).map(|_| bind()).collect();
        let api_listeners: Vec<_> = (0..4).map(|_| bind()).collect();
        let peer_addrs = peer_listeners
            .iter()
            .map(|l| l.local_addr().unwrap())
            .collect();
        let api_addrs = api_listeners
            .iter()
            .map(|l| l.local_addr().unwrap())
            .collect();
        let mut feeds = vec![];
        for i in 0..4 {
            feeds.push(feed_server(i == 3).await.0);
        }
        std::fs::write(dir.join("feed.token"), "synthetic-feed-token\n").unwrap();
        for i in 0..4u32 {
            std::fs::write(
                dir.join(format!("vote-{i}.key")),
                hex(&vote_key(i).to_bytes()),
            )
            .unwrap();
        }
        Self {
            dir,
            on_disk,
            peer_listeners,
            api_listeners,
            peer_addrs,
            api_addrs,
            feeds,
            l1: vec![],
        }
    }

    fn config(&self, i: u32) -> NodeConfig {
        NodeConfig {
            id: i,
            peer_listen: self.peer_addrs[i as usize].to_string(),
            api_listen: self.api_addrs[i as usize].to_string(),
            peers: (0..4u32)
                .map(|p| PeerConfig {
                    addr: self.peer_addrs[p as usize].to_string(),
                    vote_key: hex(&vote_key(p).verifying_key().to_sec1_bytes()),
                })
                .collect(),
            key_file: self.dir.join(format!("vote-{i}.key")).display().to_string(),
            genesis: genesis(),
            replica: ReplicaParams {
                batch_max: if self.on_disk { 1 } else { 64 },
                t_vc_ms: 300,
                max_skew_ms: 500,
                checkpoint_every: 10,
            },
            ops: OpsConfig {
                keys: (0..3)
                    .map(|k| hex(ops_key(k).verifying_key().as_bytes()))
                    .collect(),
                threshold: 2,
            },
            feed: Some(FeedSettings {
                base_url: format!("http://{}", self.feeds[i as usize]),
                token_file: self.dir.join("feed.token").display().to_string(),
                allow_http_loopback: true,
                poll_ms: 100,
            }),
            data_dir: self.on_disk.then(|| self.data_dir(i).display().to_string()),
            l1: self.l1.get(i as usize).cloned(),
            settlement: None,
            storage: StorageParams {
                retain_batches: 128,
                fsync: false,
                snapshot_every: 100,
            },
        }
    }

    fn data_dir(&self, i: u32) -> std::path::PathBuf {
        self.dir.join(format!("data-{i}"))
    }

    async fn start(&self, i: u32) -> NodeHandle {
        self.try_start(self.config(i)).await.expect("node starts")
    }

    async fn try_start(&self, cfg: NodeConfig) -> Result<NodeHandle, ff_node::node::StartError> {
        let i = cfg.id;
        let l: Loaded = cfg.load().expect("valid config");
        let take = |l: &std::net::TcpListener| {
            TcpListener::from_std(l.try_clone().expect("clone listener")).expect("tokio listener")
        };
        start_with(
            l,
            take(&self.peer_listeners[i as usize]),
            take(&self.api_listeners[i as usize]),
        )
    }
}

fn genesis() -> GenesisConfig {
    GenesisConfig {
        max_accounts: 64,
        max_orders: 4096,
        journal_cap: 1 << 16,
        fee_account: 0,
        markets: vec![MarketSpec {
            base: 0,
            quote: 1,
            window_lo: 1_000,
            window: 256,
            band_ticks: 0,
            maker_bps: 2,
            taker_bps: 5,
            open: true,
        }],
        bridged_assets: vec![],
    }
}

async fn status(http: &reqwest::Client, a: SocketAddr) -> Option<Status> {
    http.get(format!("http://{a}/v1/status"))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()
}

async fn wait_for<F: Fn(&[Status]) -> bool>(
    http: &reqwest::Client,
    addrs: &[SocketAddr],
    what: &str,
    f: F,
) -> Vec<Status> {
    let t = Instant::now();
    loop {
        let mut v = vec![];
        for a in addrs {
            if let Some(s) = status(http, *a).await {
                v.push(s);
            }
        }
        if v.len() == addrs.len() && f(&v) {
            return v;
        }
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "timed out: {what}: {v:#?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn agree(v: &[Status]) -> bool {
    v.iter()
        .all(|s| s.committed_seq == v[0].committed_seq && s.committed_root == v[0].committed_root)
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn order(trader: u32, nonce: u64) -> SignedRequest {
    SignedRequest::sign(
        Request {
            trader_handle: trader,
            nonce,
            market_id: 0,
            side: if nonce % 2 == 0 {
                Side::Buy
            } else {
                Side::Sell
            },
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 1_100,
            qty: 1,
            client_ref: nonce,
            expires_at_ns: now_ns() + 30_000_000_000,
        },
        &EdKey::from_bytes(&[trader as u8 + 100; 32]),
    )
}

/// Submits to every listed node, as a gateway does.
async fn submit(http: &reqwest::Client, addrs: &[SocketAddr], r: &SignedRequest) {
    for a in addrs {
        let resp = http
            .post(format!("http://{a}/v1/requests"))
            .body(encode_signed_request(r))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{}", resp.status());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_nodes_fetch_records_commit_and_recover_a_restarted_node() {
    let c = Cluster::new("cluster").await;
    let http = reqwest::Client::new();
    let mut nodes: Vec<Option<NodeHandle>> = vec![];
    for i in 0..4 {
        nodes.push(Some(c.start(i).await));
    }
    let all = c.api_addrs.clone();

    // 1. The records reach every node through its feed, and batch 1 applies all three.
    // Consumed records show as soon as a replica executes the batch, before it commits, so
    // also wait for the commit.
    let v = wait_for(&http, &all, "records consumed everywhere", |v| {
        agree(v) && v[0].committed_seq >= 1 && v.iter().all(|s| s.records_consumed == vec![1, 2, 3])
    })
    .await;
    assert!(v[0].committed_seq >= 1);
    assert_eq!(
        v[0].genesis_root,
        hex(&nodes[0].as_ref().unwrap().genesis_root)
    );
    // Node 3's feed lied once: that response was refused whole, then it fetched again.
    let v = wait_for(&http, &all, "node 3 refetched", |v| v[3].feed.polls_ok > 0).await;
    assert_eq!(v[3].feed.refused, 1);
    assert!(v[..3].iter().all(|s| s.feed.refused == 0));
    assert!(v.iter().all(|s| s.feed.cursor == 3));

    // 2. Client requests commit on all four.
    let mut nonce = 0;
    for _ in 0..40 {
        submit(&http, &all, &order(1 + (nonce % 3) as u32, nonce / 3)).await;
        nonce += 1;
    }
    let v = wait_for(&http, &all, "requests committed", |v| {
        agree(v) && v.iter().all(|s| s.mempool == 0) && v[0].committed_seq >= 2
    })
    .await;
    let before = v[0].committed_seq;
    let epoch = v[0].epoch;

    // 3. The current leader stops. The other three change view and keep committing (quorum 3
    // of 4).
    let leader = (epoch % 4) as usize;
    nodes[leader].take().unwrap().stop().await;
    let up: Vec<_> = (0..4).filter(|&i| i != leader).map(|i| all[i]).collect();
    for _ in 0..40 {
        submit(&http, &up, &order(1 + (nonce % 3) as u32, nonce / 3)).await;
        nonce += 1;
    }
    let v = wait_for(&http, &up, "three nodes commit", |v| {
        agree(v) && v.iter().all(|s| s.mempool == 0) && v[0].committed_seq > before
    })
    .await;
    assert!(v.iter().all(|s| s.epoch > epoch));
    let target = v[0].committed_seq;

    // 4. The stopped node restarts from genesis (no state kept) and catches up from its peers'
    // logs.
    nodes[leader] = Some(c.start(leader as u32).await);
    for _ in 0..10 {
        submit(&http, &all, &order(1 + (nonce % 3) as u32, nonce / 3)).await;
        nonce += 1;
    }
    let v = wait_for(&http, &all, "restarted node caught up", |v| {
        agree(v) && v.iter().all(|s| s.mempool == 0) && v[0].committed_seq > target
    })
    .await;
    assert_eq!(v[leader].records_consumed, vec![1, 2, 3]);

    for n in nodes.into_iter().flatten() {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_that_cannot_prove_their_key_or_network_are_refused() {
    use ff_node::net::{accept_hello, dial_hello, LinkError};
    use tokio::io::AsyncReadExt;
    let c = Cluster::new("handshake").await;
    let node = c.start(0).await;
    let me = node.genesis_root;
    let node0 = vote_key(0).verifying_key().to_owned();
    let connect = || tokio::net::TcpStream::connect(c.peer_addrs[0]);

    // Claims to be replica 1 but signs with replica 2's key: the node closes the link.
    let mut s = connect().await.unwrap();
    dial_hello(&mut s, 1, 0, &me, &vote_key(2), &node0)
        .await
        .unwrap();
    assert!(s.read_u8().await.is_err());

    // Right key, other genesis book: the node's signature does not verify for the dialer.
    let mut s = connect().await.unwrap();
    assert!(matches!(
        dial_hello(&mut s, 1, 0, &[7; 32], &vote_key(1), &node0).await,
        Err(LinkError::BadSignature(0))
    ));

    // Claims to be the node itself: refused before the node answers.
    let mut s = connect().await.unwrap();
    assert!(dial_hello(&mut s, 0, 0, &me, &vote_key(0), &node0)
        .await
        .is_err());

    // Expects another replica at the node's address: the node is not replica 2, and says so
    // by refusing; a dialer that names it as 0 but expects replica 2's key refuses it.
    let mut s = connect().await.unwrap();
    assert!(dial_hello(&mut s, 1, 2, &me, &vote_key(1), &node0)
        .await
        .is_err());
    let mut s = connect().await.unwrap();
    assert!(matches!(
        dial_hello(
            &mut s,
            1,
            0,
            &me,
            &vote_key(1),
            &vote_key(2).verifying_key().to_owned()
        )
        .await,
        Err(LinkError::BadSignature(0))
    ));

    // An impostor acceptor (replica 2's key at replica 0's address) is refused by the dialer.
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let peers: Vec<_> = (0..4)
        .map(|i| vote_key(i).verifying_key().to_owned())
        .collect();
    tokio::spawn(async move {
        let (mut s, _) = fake.accept().await.unwrap();
        let _ = accept_hello(&mut s, 0, &me, &vote_key(2), &peers).await;
    });
    let mut s = tokio::net::TcpStream::connect(fake_addr).await.unwrap();
    assert!(matches!(
        dial_hello(&mut s, 1, 0, &me, &vote_key(1), &node0).await,
        Err(LinkError::BadSignature(0))
    ));

    // A frame that is not sealed with the link key closes the link.
    let mut s = connect().await.unwrap();
    dial_hello(&mut s, 1, 0, &me, &vote_key(1), &node0)
        .await
        .unwrap();
    let plain = ff_node::codec::encode(&ff_replica::Msg::ViewChange {
        from: 1,
        new_epoch: 1,
        locked: None,
        committed_seq: 0,
    });
    tokio::io::AsyncWriteExt::write_all(&mut s, &((plain.len() + 16) as u32).to_be_bytes())
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut s, &plain)
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut s, &[0u8; 16])
        .await
        .unwrap();
    assert!(s.read_u8().await.is_err());

    // An authenticated peer that names another replica as the sender is refused.
    let mut s = connect().await.unwrap();
    let mut link = dial_hello(&mut s, 1, 0, &me, &vote_key(1), &node0)
        .await
        .unwrap();
    let forged = ff_replica::Msg::ViewChange {
        from: 2,
        new_epoch: 1,
        locked: None,
        committed_seq: 0,
    };
    link.write(&mut s, &ff_node::codec::encode(&forged))
        .await
        .unwrap();
    let http = reqwest::Client::new();
    wait_for(&http, &c.api_addrs[..1], "forged sender refused", |v| {
        v[0].peer_msgs_refused == 1
    })
    .await;

    // A configuration with a public API address, or a key that is not its own, is refused.
    let mut bad = c.config(0);
    bad.api_listen = "0.0.0.0:7500".into();
    assert!(bad.load().is_err());
    let mut bad = c.config(0);
    bad.key_file = c.dir.join("vote-1.key").display().to_string();
    let e = bad.load().err().unwrap();
    assert!(!e.0.contains(&hex(&vote_key(1).to_bytes())));

    // The API refuses a request whose signature does not verify.
    let mut r = order(1, 0);
    r.signature[3] ^= 1;
    let resp = http
        .post(format!("http://{}/v1/requests", c.api_addrs[0]))
        .body(encode_signed_request(&r))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    // So does the forced-inclusion endpoint, and it holds a good one.
    let resp = http
        .post(format!("http://{}/v1/forced", c.api_addrs[0]))
        .body(encode_signed_request(&r))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let good = order(1, 1);
    let resp = http
        .post(format!("http://{}/v1/forced", c.api_addrs[0]))
        .body(encode_signed_request(&good))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    node.stop().await;
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Submits one more request to `addrs` until `f` holds: catching up needs live proposals,
/// which is when a lagging replica asks for what it missed.
async fn drive_until<F: Fn(&[Status]) -> bool>(
    http: &reqwest::Client,
    addrs: &[SocketAddr],
    nonce: &mut u64,
    what: &str,
    f: F,
) -> Vec<Status> {
    let t = Instant::now();
    loop {
        let mut v = vec![];
        for a in addrs {
            if let Some(s) = status(http, *a).await {
                v.push(s);
            }
        }
        if v.len() == addrs.len() && f(&v) {
            return v;
        }
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "timed out: {what}: {v:#?}"
        );
        submit(http, addrs, &order(1 + (*nonce % 3) as u32, *nonce / 3)).await;
        *nonce += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_restart_from_disk_and_serve_old_batches_from_it() {
    use ff_node::store::{Record, Store};
    let c = Cluster::with("disk", true).await;
    let http = reqwest::Client::new();
    let mut nodes: Vec<Option<NodeHandle>> = vec![];
    for i in 0..4 {
        nodes.push(Some(c.start(i).await));
    }
    let all = c.api_addrs.clone();
    wait_for(&http, &all, "records consumed", |v| {
        agree(v) && v.iter().all(|s| s.records_consumed == vec![1, 2, 3])
    })
    .await;

    // 1. Enough batches (one request each) that memory holds only the newest of them.
    let mut nonce = 0;
    for _ in 0..400 {
        submit(&http, &all, &order(1 + (nonce % 3) as u32, nonce / 3)).await;
        nonce += 1;
    }
    // Also waits for the snapshot due at the newest hundred: it is written in the background
    // once that checkpoint is stable, and one that lands after this status read but before the
    // node stops would be the one the restart starts from.
    let v = wait_for(
        &http,
        &all,
        "400 batches committed, stored and snapshotted",
        |v| {
            agree(v)
                && v.iter().all(|s| {
                    s.mempool == 0
                        && s.storage.stored_seq == s.committed_seq
                        && s.storage.snapshot_seq + 100 > s.committed_seq
                })
                && v[0].committed_seq >= 400
        },
    )
    .await;
    for s in &v {
        assert!(s.storage.on_disk && s.storage.checkpoint_seq > 0);
        assert!(s.storage.log_base > 0, "old batches left memory: {s:?}");
        assert!(s.storage.retained_batches < 200, "{s:?}");
        // Snapshots every 100 batches; the log on disk starts at the newest.
        assert!(s.storage.snapshot_seq >= 300, "{s:?}");
        assert_eq!(s.storage.disk_log_base, s.storage.snapshot_seq);
    }

    // 2. A follower stops, and restarts from its own disk: replay alone brings it back to the
    // state it stopped at, before it has heard from any peer.
    let leader = (v[0].epoch % 4) as usize;
    let a = (leader + 1) % 4;
    let stopped_at = v[a].clone();
    nodes[a].take().unwrap().stop().await;
    let up: Vec<_> = (0..4).filter(|&i| i != a).map(|i| all[i]).collect();
    for _ in 0..50 {
        submit(&http, &up, &order(1 + (nonce % 3) as u32, nonce / 3)).await;
        nonce += 1;
    }
    nodes[a] = Some(c.start(a as u32).await);
    let s = status(&http, all[a]).await.unwrap();
    // It installed its newest snapshot, then replayed only the log after it.
    assert_eq!(
        s.storage.started_from_snapshot,
        stopped_at.storage.snapshot_seq
    );
    assert_eq!(
        s.storage.replayed,
        stopped_at.committed_seq - stopped_at.storage.snapshot_seq
    );
    assert!(s.storage.replayed < 100);
    // Its view came back from its safety file: it does not drop to an older view.
    assert_eq!(s.storage.restored_epoch, stopped_at.epoch);
    assert!(s.epoch >= stopped_at.epoch);
    assert!(stopped_at.storage.safety_writes > 0);
    assert!(s.committed_seq >= stopped_at.committed_seq);
    if s.committed_seq == stopped_at.committed_seq {
        assert_eq!(s.committed_root, stopped_at.committed_root);
    }
    assert!(s.storage.log_base > 0, "replay pruned memory too: {s:?}");
    assert_eq!(s.records_consumed, vec![1, 2, 3]);
    drive_until(&http, &all, &mut nonce, "restarted node caught up", |v| {
        agree(v) && v[a].committed_seq > stopped_at.committed_seq
    })
    .await;

    // 3. Another follower loses its disk and starts empty. No peer holds the early batches any
    // more, in memory or on disk, so a peer ships it the stable checkpoint, and it takes the
    // rest from the log.
    let v = wait_for(&http, &all, "quiet", agree).await;
    let leader = (v[0].epoch % 4) as usize;
    let b = (0..4).find(|&i| i != leader && i != a).unwrap();
    nodes[b].take().unwrap().stop().await;
    std::fs::remove_dir_all(c.data_dir(b as u32)).unwrap();
    nodes[b] = Some(c.start(b as u32).await);
    let v = drive_until(&http, &all, &mut nonce, "emptied node caught up", |v| {
        agree(v) && v[b].storage.stored_seq == v[b].committed_seq
    })
    .await;
    assert_eq!(v[b].storage.replayed, 0);
    assert!(v[b].storage.checkpoints_installed >= 1, "{:?}", v[b]);
    assert!(v.iter().map(|s| s.storage.checkpoints_sent).sum::<u64>() >= 1);
    // The installed checkpoint became its first snapshot.
    assert!(v[b].storage.snapshot_seq > 0, "{:?}", v[b]);
    assert_eq!(v[b].records_consumed, vec![1, 2, 3]);

    // 4. A stored batch after the snapshot altered, with its record hash recomputed so the
    // file itself looks sound, is caught by replay: the node refuses to start.
    let x = (0..4).find(|&i| i != b && nodes[i].is_some()).unwrap();
    let root = nodes[x].as_ref().unwrap().genesis_root;
    nodes[x].take().unwrap().stop().await;
    let src = c.data_dir(x as u32);
    let forged = c.dir.join("forged");
    let mut records = vec![];
    Store::open(&src, root, x as u32, |r| {
        records.push(r);
        Ok(())
    })
    .unwrap();
    let mut w = Store::open(&forged, root, x as u32, |_| Ok(())).unwrap();
    let mut altered = None;
    for r in records {
        match r {
            Record::Snapshot(cp) => w.write_snapshot(&cp).unwrap(),
            Record::Batch(mut bt) => {
                if altered.is_none() {
                    bt.0.batch_time_ns += 1;
                    altered = Some(bt.0.batch_seq);
                }
                w.append_batch(&bt).unwrap();
            }
            Record::Checkpoint(v) => w.append_checkpoint(&[v]).unwrap(),
            Record::Adopt(bt) => w.append_adopt(&bt).unwrap(),
        }
    }
    let altered = altered.expect("the log holds batches after the snapshot");
    w.sync().unwrap();
    drop(w);
    let mut cfg = c.config(x as u32);
    cfg.data_dir = Some(forged.display().to_string());
    match c.try_start(cfg).await {
        Err(ff_node::node::StartError::Store(ff_node::store::StoreError::Replay { seq })) => {
            assert_eq!(seq, altered)
        }
        Err(e) => panic!("unexpected error {e:?}"),
        Ok(_) => panic!("a forged log was accepted"),
    }

    for n in nodes.into_iter().flatten() {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}
// ff:synthetic-end

// --- L1: each node reads deposits from its own (stub) L1 node. ---

/// A stub L1 JSON-RPC node holding a deposit chain in blocks 1..=n (one per block). With
/// `lie`, deposit 2 claims an amount its head does not commit to.
async fn l1_server(lie: bool) -> SocketAddr {
    use axum::{routing::post, Json, Router};
    use ff_settle::chains::{deposit_next, Deposit};
    use serde_json::{json, Value};
    let w = |v: u128| {
        let mut o = [0u8; 32];
        o[16..].copy_from_slice(&v.to_be_bytes());
        o
    };
    let wa = |a: &[u8; 20]| {
        let mut o = [0u8; 32];
        o[12..].copy_from_slice(a);
        o
    };
    let mut head = [0u8; 32];
    let mut logs = vec![];
    for id in 1..=3u64 {
        let d = Deposit {
            id,
            account: [0x40 + id as u8; 20],
            token: [0xee; 20],
            domain: 1,
            amount: 1_000 * u128::from(id),
            register: None,
        };
        head = deposit_next(&head, &d);
        let amount = if lie && id == 2 {
            d.amount + 1
        } else {
            d.amount
        };
        logs.push(json!({
            "blockNumber": format!("0x{id:x}"),
            "logIndex": "0x0",
            "address": format!("0x{}", hex(&[0xb1; 20])),
            "topics": [
                format!("0x{}", hex(&ff_l1_watch::deposited_topic())),
                format!("0x{}", hex(&w(u128::from(id)))),
                format!("0x{}", hex(&wa(&d.account))),
            ],
            "data": format!("0x{}", hex(&[wa(&d.token), w(1), w(amount), head].concat())),
        }));
    }
    // Blocks are an hour old, so every batch time is past them.
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 3_600;
    let logs = Arc::new(logs);
    let app = Router::new().route(
        "/",
        post(move |Json(req): Json<Value>| {
            let logs = logs.clone();
            async move {
                let result = match req["method"].as_str().unwrap_or("") {
                    "eth_blockNumber" => json!("0x6"),
                    "eth_getBlockByNumber" => json!({"timestamp": format!("0x{t0:x}")}),
                    "eth_getLogs" => json!(*logs),
                    _ => json!(null),
                };
                Json(json!({"jsonrpc": "2.0", "id": req["id"], "result": result}))
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_take_deposits_from_their_own_l1_and_one_lying_l1_is_refused() {
    let mut c = Cluster::new("l1").await;
    for i in 0..4 {
        let a = l1_server(i == 3).await;
        c.l1.push(L1Settings {
            rpc_url: format!("http://{a}/"),
            bridge: hex(&[0xb1; 20]),
            settlement: None,
            confirmations: 2,
            confirm_delay_ms: 0,
            poll_ms: 50,
            from_block: 1,
            allow_http_loopback: true,
        });
    }
    let mut nodes = vec![];
    for i in 0..4 {
        nodes.push(c.start(i).await);
    }
    let http = reqwest::Client::new();
    // Head 6 at depth 2: blocks 1..=4 are read, so all three deposits.
    let st = wait_for(
        &http,
        &c.api_addrs[..3],
        "honest nodes consume 3 deposits",
        |s| {
            s.iter()
                .all(|s| s.l1.as_ref().is_some_and(|l| l.deposits_consumed == 3))
        },
    )
    .await;
    for s in &st {
        let l = s.l1.as_ref().unwrap();
        assert_eq!((l.head, l.scanned_to, l.deposits), (6, 4, 3));
        assert!(l.refused.is_none());
    }
    let liar = wait_for(&http, &c.api_addrs[3..], "the lying L1 is refused", |s| {
        s[0].l1.as_ref().is_some_and(|l| l.refused.is_some())
    })
    .await;
    // It took deposit 1 and nothing after the lie.
    assert_eq!(liar[0].l1.as_ref().unwrap().deposits, 1);
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Four nodes on one local Hardhat node, set up by `contracts/scripts/l1-watch-smoke.js`.
/// `FF_L1_SMOKE=/tmp/l1.json cargo test -p ff-node --test cluster hardhat -- --ignored`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node and the smoke script"]
async fn four_nodes_take_deposits_from_local_hardhat() {
    let want: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(std::env::var("FF_L1_SMOKE").unwrap()).unwrap(),
    )
    .unwrap();
    let n = want["deposit_count"].as_u64().unwrap();
    let mut c = Cluster::new("l1-hardhat").await;
    for _ in 0..4 {
        c.l1.push(L1Settings {
            rpc_url: std::env::var("FF_L1_RPC").unwrap_or("http://127.0.0.1:8545".into()),
            bridge: want["bridge"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x")
                .into(),
            settlement: None,
            confirmations: 2,
            confirm_delay_ms: 0,
            poll_ms: 100,
            from_block: want["from_block"].as_u64().unwrap(),
            allow_http_loopback: true,
        });
    }
    let mut nodes = vec![];
    for i in 0..4 {
        nodes.push(c.start(i).await);
    }
    let http = reqwest::Client::new();
    let st = wait_for(
        &http,
        &c.api_addrs,
        "all nodes consume the deposit chain",
        |s| {
            s.iter()
                .all(|s| s.l1.as_ref().is_some_and(|l| l.deposits_consumed == n))
        },
    )
    .await;
    assert!(st.iter().all(|s| s.committed_root == st[0].committed_root));
    eprintln!(
        "4 nodes consumed {n} entries at batch {}; root {}",
        st[0].committed_seq, st[0].committed_root
    );
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Four nodes on one local Hardhat node with the settlement verifier deployed by
/// `contracts/scripts/l1-watch-smoke.js`: the entry queued by the script (no request behind
/// it), and one this test queues for a request it signs and hands to the nodes. Every node
/// covers all of them, in queue order, and they agree.
/// `FF_L1_SMOKE=/tmp/l1.json cargo test -p ff-node --test cluster hardhat -- --ignored`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node and the smoke script"]
async fn four_nodes_cover_forced_entries_from_local_hardhat() {
    use serde_json::{json, Value};
    let want: Value = serde_json::from_str(
        &std::fs::read_to_string(std::env::var("FF_L1_SMOKE").unwrap()).unwrap(),
    )
    .unwrap();
    let rpc_url = std::env::var("FF_L1_RPC").unwrap_or("http://127.0.0.1:8545".into());
    let http = reqwest::Client::new();
    let rpc = |method: &'static str, params: Value| {
        let (http, url) = (http.clone(), rpc_url.clone());
        async move {
            let v: Value = http
                .post(url)
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(v.get("error").is_none(), "{method}: {v}");
            v["result"].clone()
        }
    };

    // A withdrawal request, signed, and its digest queued on L1 (kind 1: withdraw).
    let r = SignedRequest::sign(
        Request {
            trader_handle: 3,
            nonce: 0,
            market_id: 0,
            side: Side::Sell,
            order_type: OrderType::Limit,
            kind: Kind::Withdraw,
            price_ticks: 0,
            qty: 5,
            client_ref: 0,
            expires_at_ns: u64::MAX,
        },
        &EdKey::from_bytes(&[103; 32]),
    );
    let digest = r.req.digest();
    let selector = &ff_settle::eth::keccak(&[b"enqueueForced(bytes32,uint8)"])[..4];
    let mut kind = [0u8; 32];
    kind[31] = 1;
    let data = format!("0x{}{}{}", hex(selector), hex(&digest), hex(&kind));
    let settlement = want["settlement"].as_str().unwrap().to_string();
    // Entries already queued (the script's, and any from an earlier run on the same node).
    let len_call = format!(
        "0x{}",
        hex(&ff_settle::eth::keccak(&[b"forcedLength()"])[..4])
    );
    let before = rpc(
        "eth_call",
        json!([{"to": settlement, "data": len_call}, "latest"]),
    )
    .await;
    let before =
        u64::from_str_radix(before.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let total = before + 1;
    rpc(
        "eth_sendTransaction",
        json!([{"from": want["bob"], "to": settlement, "value": want["forced_bond"], "data": data}]),
    )
    .await;
    for _ in 0..3 {
        rpc("evm_mine", json!([])).await;
    }

    let mut c = Cluster::new("forced-hardhat").await;
    for _ in 0..4 {
        c.l1.push(L1Settings {
            rpc_url: rpc_url.clone(),
            bridge: want["bridge"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x")
                .into(),
            settlement: Some(settlement.trim_start_matches("0x").into()),
            confirmations: 2,
            confirm_delay_ms: 0,
            poll_ms: 100,
            from_block: want["from_block"].as_u64().unwrap(),
            allow_http_loopback: true,
        });
    }
    let mut nodes = vec![];
    for i in 0..4 {
        nodes.push(c.start(i).await);
    }
    for a in &c.api_addrs {
        let resp = http
            .post(format!("http://{a}/v1/forced"))
            .body(encode_signed_request(&r))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    let st = wait_for(
        &http,
        &c.api_addrs,
        "all nodes cover every forced entry",
        |s| {
            s.iter().all(|s| {
                s.l1.as_ref().is_some_and(|l| {
                    l.forced == total && l.forced_consumed == total && l.deposits_consumed == 3
                })
            }) && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
        },
    )
    .await;
    assert!(st.iter().all(|s| s.committed_root == st[0].committed_root));
    eprintln!(
        "4 nodes covered {total} forced entries and 3 deposits at batch {}; root {}",
        st[0].committed_seq, st[0].committed_root
    );
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Runs a Hardhat script against the local node (`--network localhost`, port 8545).
fn hardhat_script(script: &str, env: &[(&str, &str)]) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let out = std::process::Command::new("npx")
        .args(["hardhat", "run", "--network", "localhost", script])
        .current_dir(dir)
        .envs(env.iter().copied())
        .output()
        .expect("npx runs");
    assert!(
        out.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A neighborhood on local Hardhat (chain 31337) for settlement tests: the script deploys a
/// bridge, deposits and a registration, then a settlement verifier whose starting root is
/// these nodes' genesis root (it depends on the token address, hence two phases). Alice's
/// address is bound to account 3 with a valid registration, which moves her 1,500 deposit into
/// the account. Returns once all 4 nodes have taken the 4 deposit-chain entries and the forced
/// entry. Node i gets `submit[i]`, if any.
struct HardhatNet {
    c: Cluster,
    nodes: Vec<NodeHandle>,
    http: reqwest::Client,
    want: serde_json::Value,
    settlement: String,
    alice: String,
    sigma0: String,
    forced: u64,
    /// Committed batch all nodes agreed on at return.
    seq: u64,
}

async fn hardhat_net(tag: &str, submit: &[Option<SubmitSettings>]) -> HardhatNet {
    use serde_json::{json, Value};
    let c = Cluster::new(tag).await;
    let smoke = c.dir.join("l1.json");
    let smoke_s = smoke.display().to_string();
    hardhat_script(
        "scripts/l1-watch-smoke.js",
        &[("FF_SMOKE_PHASE", "bridge"), ("FF_L1_SMOKE_OUT", &smoke_s)],
    );
    let read = |p: &std::path::Path| -> Value {
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let token = read(&smoke)["token"].as_str().unwrap().to_string();
    let mut g = genesis();
    g.bridged_assets = vec![BridgedAssetSpec {
        asset: 1,
        token: token.clone(),
        domain: 3,
    }];
    let sigma0 = hex(&g.engine().unwrap().state_root());
    hardhat_script(
        "scripts/l1-watch-smoke.js",
        &[
            ("FF_SMOKE_PHASE", "settlement"),
            ("FF_L1_SMOKE_OUT", &smoke_s),
            ("FF_SIGMA0", &format!("0x{sigma0}")),
        ],
    );
    let want = read(&smoke);
    let settlement = want["settlement"].as_str().unwrap().to_string();
    // Alice registers for account 3 with the account's invite key (the feed's record 3).
    let alice = want["alice"].as_str().unwrap().to_string();
    let alice_addr: [u8; 20] = ff_node::node::hex_bytes(&alice, "alice")
        .unwrap()
        .try_into()
        .unwrap();
    let sig = EdKey::from_bytes(&[53; 32])
        .sign(&ff_book::registration_message(&alice_addr, 3))
        .to_bytes();
    let mut handle = [0u8; 32];
    handle[31] = 3;
    let data = format!(
        "0x{}{}{}",
        hex(&ff_settle::eth::keccak(&[b"register(uint32,bytes32,bytes32)"])[..4]),
        hex(&handle),
        hex(&sig)
    );
    let http = reqwest::Client::new();
    let rpc = |method: &'static str, params: Value| {
        let http = http.clone();
        async move {
            let v: Value = http
                .post("http://127.0.0.1:8545")
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(v.get("error").is_none(), "{method}: {v}");
            v["result"].clone()
        }
    };

    let mut nodes = vec![];
    for i in 0..4u32 {
        // The registry lists keccak256("ff-smoke-replica-<i+1>") as replica i's key.
        let key = ff_settle::eth::keccak(&[format!("ff-smoke-replica-{}", i + 1).as_bytes()]);
        let key_file = c.dir.join(format!("settle-{i}.key"));
        std::fs::write(&key_file, hex(&key)).unwrap();
        let mut cfg = c.config(i);
        cfg.genesis = g.clone();
        cfg.l1 = Some(L1Settings {
            rpc_url: "http://127.0.0.1:8545".into(),
            bridge: want["bridge"].as_str().unwrap().into(),
            settlement: Some(settlement.clone()),
            confirmations: 2,
            confirm_delay_ms: 0,
            poll_ms: 100,
            from_block: want["from_block"].as_u64().unwrap(),
            allow_http_loopback: true,
        });
        cfg.settlement = Some(SettlementSettings {
            key_file: key_file.display().to_string(),
            chain_id: 31_337,
            verifier: settlement.clone(),
            accounts: vec![],
            assets: vec![SettlementAsset {
                asset: 1,
                token: token.clone(),
                domain: 3,
            }],
            keep_batches: 4_096,
            submit: submit.get(i as usize).cloned().flatten(),
        });
        nodes.push(c.try_start(cfg).await.expect("node starts"));
    }
    // Once account 3 exists (the feed's records), Alice registers for it.
    wait_for(&http, &c.api_addrs, "records consumed", |v| {
        v.iter().all(|s| s.records_consumed == vec![1, 2, 3])
            && v.iter().all(|s| s.committed_seq >= 1)
    })
    .await;
    rpc(
        "eth_sendTransaction",
        json!([{"from": alice, "to": want["bridge"], "data": data}]),
    )
    .await;
    for _ in 0..3 {
        rpc("evm_mine", json!([])).await;
    }
    let forced = want["forced_count"].as_u64().unwrap();
    let st = wait_for(
        &http,
        &c.api_addrs,
        "deposits and forced entry covered",
        |s| {
            s.iter().all(|s| {
                s.l1.as_ref()
                    .is_some_and(|l| l.deposits_consumed == 4 && l.forced_consumed == forced)
            }) && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
        },
    )
    .await;
    HardhatNet {
        seq: st[0].committed_seq,
        c,
        nodes,
        http,
        want,
        settlement,
        alice,
        sigma0,
        forced,
    }
}

/// A withdrawal of 100 from account 3 (Alice's, after her registration), as nonce `nonce`.
fn withdrawal_from_3(nonce: u64) -> SignedRequest {
    SignedRequest::sign(
        Request {
            trader_handle: 3,
            nonce,
            market_id: 0,
            side: Side::Sell,
            order_type: OrderType::Limit,
            kind: Kind::Withdraw,
            price_ticks: 1,
            qty: 100,
            client_ref: 0,
            expires_at_ns: now_ns() + 30_000_000_000,
        },
        &EdKey::from_bytes(&[103; 32]),
    )
}

/// Proof windows, end to end on local Hardhat, driven by the test: for each window node 0
/// proposes it from its own records, every node checks and signs it, and the script submits
/// it; the verifier accepts it with the dev stand-in proof. Window 2 pays a withdrawal from
/// account 3 to Alice on L1. Needs `npx hardhat node` on port 8545; fresh contracts each run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node"]
async fn four_nodes_settle_a_window_on_local_hardhat() {
    use serde_json::json;
    let HardhatNet {
        c,
        nodes,
        http,
        want,
        settlement,
        alice,
        sigma0,
        forced,
        seq,
    } = hardhat_net("settle-hardhat", &[]).await;
    let read = |p: &std::path::Path| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let mut first = 1;
    let mut last = seq;
    for id in 1..=2u64 {
        if id == 2 {
            // A withdrawal of 100 of the 1,500 Alice's registration moved into account 3, then
            // trading between accounts 1 and 2: window 2 moves the root on from window 1's.
            let wd = withdrawal_from_3(0);
            submit(&http, &c.api_addrs, &wd).await;
            for k in 0..30u64 {
                submit(&http, &c.api_addrs, &order(1 + (k % 2) as u32, k / 2)).await;
            }
            let st = wait_for(&http, &c.api_addrs, "orders committed", |s| {
                s.iter().all(|x| x.committed_requests >= 31)
                    && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
            })
            .await;
            first = last + 1;
            last = st[0].committed_seq;
        }
        let w = settle_one(&http, &c.api_addrs, &c.dir, &settlement, id, first, last).await;
        let got = read(&c.dir.join("window-out.json"));
        if id == 1 {
            assert_eq!(
                w.sigma_prev, sigma0,
                "window 1 starts at the verifier's root"
            );
            assert_eq!(w.forced_processed, forced);
            assert_eq!(w.domain_totals, vec!["4000".to_string()]);
            assert!(w.withdrawals.is_empty());
            // The script's forced entry had no request behind it: covered INVALID, bond
            // forfeited.
            assert_eq!(got["forfeited_bonds"], want["forced_bond"]);
        } else {
            assert_eq!(w.forced_processed, 0);
            // The withdrawal leaves the book's totals and is paid on L1 out of the reserves.
            assert_eq!(w.domain_totals, vec!["3900".to_string()]);
            assert_eq!(w.withdrawals.len(), 1);
            assert_eq!(
                w.withdrawals[0].account,
                alice.trim_start_matches("0x").to_lowercase()
            );
            assert_eq!(w.withdrawals[0].amount, "100");
            assert_eq!(got["paid"], json!(["100"]));
            assert_eq!(got["reserves"], json!(["3900"]));
        }
        assert_eq!(
            got["withdrawal_head"],
            format!("0x{}", w.withdrawal_chain_head)
        );
        assert_eq!(got["sigma"], format!("0x{}", w.sigma_next));
        assert_eq!(got["exit_root"], format!("0x{}", w.exit_root));
        assert_eq!(got["last_window_id"], id);
        assert_eq!(got["last_batch_seq"], last);
        assert_eq!(got["deposits_consumed"], 4);
        assert_eq!(got["forced_front"], forced);
        eprintln!(
            "window {id} (batches {first}..={last}) settled on local Hardhat: sigma {}, {} gas",
            w.sigma_next, got["gas_used"]
        );
    }
    let st = wait_for(&http, &c.api_addrs, "status", |_| true).await;
    assert!(st
        .iter()
        .all(|s| s.settlement.as_ref().is_some_and(|x| x.signatures == 2)));
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Window driver settings for the Hardhat tests; `takeover_after_ms` makes a standby.
fn submitter(takeover_after_ms: Option<u64>) -> SubmitSettings {
    SubmitSettings {
        rpc_url: "http://127.0.0.1:8545".into(),
        // Hardhat's first local account (the deployer); the L1 node holds its key.
        from: "f39fd6e51aad88f6f4ce6ab8827279cfffb92266".into(),
        allow_http_loopback: true,
        n_max: 16,
        t_max_ms: 500,
        a_max_ms: 300,
        takeover_after_ms,
        t_force_ms: 6 * 3_600_000,
    }
}

/// An `eth_call` on local Hardhat returning one word, as 64 hex characters.
async fn eth_call_word(http: &reqwest::Client, to: &str, sig: &str, args: &str) -> String {
    use serde_json::{json, Value};
    let data = format!(
        "0x{}{args}",
        hex(&ff_settle::eth::keccak(&[sig.as_bytes()])[..4])
    );
    let v: Value = http
        .post("http://127.0.0.1:8545")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call",
            "params": [{"to": to, "data": data}, "latest"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["result"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_string()
}

/// The node closes windows itself: node 0 runs the window driver, gathers each window's
/// certificate from its peers over the encrypted links and submits it to local Hardhat. The
/// test only sends traffic and reads L1: the verifier ends at the nodes' committed root, the
/// withdrawal is paid, and every node signed every window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node"]
async fn a_node_closes_and_submits_windows_on_local_hardhat() {
    use serde_json::{json, Value};
    let net = hardhat_net("driver-hardhat", &[Some(submitter(None))]).await;
    let (c, http) = (&net.c, &net.http);
    submit(http, &c.api_addrs, &withdrawal_from_3(0)).await;
    for k in 0..40u64 {
        submit(http, &c.api_addrs, &order(1 + (k % 2) as u32, k / 2)).await;
    }
    // Every committed batch ends up in an accepted window.
    let st = wait_for(http, &c.api_addrs, "every batch settled on L1", |s| {
        s.iter().all(|x| x.committed_requests >= 41)
            && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
            && s[0]
                .windows
                .as_ref()
                .is_some_and(|w| w.last_batch_seq == s[0].committed_seq)
    })
    .await;
    let w = st[0].windows.clone().unwrap();
    assert_eq!(w.started_after, Some(0));
    assert!(w.submitted >= 2, "{w:?}");
    assert_eq!(w.submitted, w.last_window_id);
    assert_eq!(w.errors, 0, "{w:?}");
    assert!(st.iter().all(|s| s.windows.is_none() == (s.id != 0)));
    // Each node signed each window (2f+1 suffice, but all 4 are honest and up).
    for s in &st {
        assert!(
            s.settlement.as_ref().unwrap().signatures >= w.submitted - 1,
            "{s:?}"
        );
    }
    let call = |sig: &str| {
        let data = hex(&ff_settle::eth::keccak(&[sig.as_bytes()])[..4]);
        let (http, to) = (http.clone(), net.settlement.clone());
        async move {
            let v: Value = http
                .post("http://127.0.0.1:8545")
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                    "params": [{"to": to, "data": format!("0x{data}")}, "latest"]}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            v["result"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x")
                .to_string()
        }
    };
    assert_eq!(
        call("sigma()").await,
        st[0].committed_root,
        "Σ on L1 is the nodes' root"
    );
    let word = |x: u64| format!("{x:064x}");
    assert_eq!(call("lastWindowId()").await, word(w.last_window_id));
    assert_eq!(call("lastBatchSeq()").await, word(st[0].committed_seq));
    assert_eq!(call("depositsConsumed()").await, word(4));
    assert_eq!(call("forcedFront()").await, word(net.forced));
    // The withdrawal was paid: the bridge holds 3,900 of the 4,000 deposited.
    let reserves = {
        let mut d = hex(&ff_settle::eth::keccak(&[b"reservesAt(uint256)"])[..4]);
        d.push_str(&word(0));
        let v: Value = http
            .post("http://127.0.0.1:8545")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                "params": [{"to": net.want["bridge"], "data": format!("0x{d}")}, "latest"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        u128::from_str_radix(v["result"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    assert_eq!(reserves, 3_900);
    eprintln!(
        "node 0 closed and submitted {} windows through batch {}; last window {} gas; root {}",
        w.submitted, st[0].committed_seq, w.last_gas_used, st[0].committed_root
    );
    let HardhatNet { c, nodes, .. } = net;
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Submitter failover: node 0 submits, node 1 stands by. Node 0 settles windows, then stops.
/// Nodes 1 to 3 keep committing; node 1 sees L1 stand still, takes over, and settles every
/// batch the three committed (they are 2f+1, so they still certify windows).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node"]
async fn a_standby_takes_over_submitting_when_the_submitter_stops() {
    let net = hardhat_net(
        "failover-hardhat",
        &[Some(submitter(None)), Some(submitter(Some(1_500)))],
    )
    .await;
    let (c, http) = (&net.c, &net.http);
    for k in 0..20u64 {
        submit(http, &c.api_addrs, &order(1 + (k % 2) as u32, k / 2)).await;
    }
    let st = wait_for(
        http,
        &c.api_addrs,
        "node 0 settled the first batches",
        |s| {
            s.iter().all(|x| x.committed_requests >= 20)
                && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
                && s[0]
                    .windows
                    .as_ref()
                    .is_some_and(|w| w.last_batch_seq == s[0].committed_seq)
        },
    )
    .await;
    let before = st[0].windows.clone().unwrap();
    assert!(before.active && before.submitted >= 1, "{before:?}");
    let standby = st[1].windows.clone().unwrap();
    assert!(!standby.active && standby.submitted == 0, "{standby:?}");

    let HardhatNet {
        c,
        mut nodes,
        http,
        settlement,
        ..
    } = net;
    nodes.remove(0).stop().await;
    let rest = &c.api_addrs[1..];
    // The withdrawal and more orders, after the submitter is gone.
    submit(&http, rest, &withdrawal_from_3(0)).await;
    for k in 20..40u64 {
        submit(&http, rest, &order(1 + (k % 2) as u32, k / 2)).await;
    }
    let st = wait_for(&http, rest, "node 1 took over and settled the rest", |s| {
        s.iter().all(|x| x.committed_requests >= 41)
            && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
            && s[0]
                .windows
                .as_ref()
                .is_some_and(|w| w.active && w.last_batch_seq == s[0].committed_seq)
    })
    .await;
    let w = st[0].windows.clone().unwrap();
    assert_eq!(w.takeovers, 1, "{w:?}");
    assert!(w.submitted >= 1, "{w:?}");
    assert_eq!(w.last_window_id, before.last_window_id + w.submitted);
    let word = |x: u64| format!("{x:064x}");
    assert_eq!(
        eth_call_word(&http, &settlement, "sigma()", "").await,
        st[0].committed_root
    );
    assert_eq!(
        eth_call_word(&http, &settlement, "lastBatchSeq()", "").await,
        word(st[0].committed_seq)
    );
    eprintln!(
        "node 0 settled {} windows through batch {}; after it stopped node 1 took over and \
         settled {} more through batch {}",
        before.submitted, before.last_batch_seq, w.submitted, st[0].committed_seq
    );
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Two submitters at once (a standby that took over while the first came back, say): they race
/// for each window id, the verifier takes each id once, and the loser's window reverts. It
/// reads L1 again and carries on, so L1 still ends at the nodes' root with every batch settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node"]
async fn two_submitters_settle_each_window_once() {
    let net = hardhat_net(
        "two-submitters-hardhat",
        &[Some(submitter(None)), Some(submitter(None))],
    )
    .await;
    let (c, http) = (&net.c, &net.http);
    submit(http, &c.api_addrs, &withdrawal_from_3(0)).await;
    for k in 0..40u64 {
        submit(http, &c.api_addrs, &order(1 + (k % 2) as u32, k / 2)).await;
    }
    let st = wait_for(http, &c.api_addrs, "every batch settled on L1", |s| {
        s.iter().all(|x| x.committed_requests >= 41)
            && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
            && s[..2].iter().any(|x| {
                x.windows
                    .as_ref()
                    .is_some_and(|w| w.last_batch_seq == s[0].committed_seq)
            })
    })
    .await;
    let (a, b) = (
        st[0].windows.clone().unwrap(),
        st[1].windows.clone().unwrap(),
    );
    let word = |x: u64| format!("{x:064x}");
    assert_eq!(
        eth_call_word(http, &net.settlement, "sigma()", "").await,
        st[0].committed_root
    );
    assert_eq!(
        eth_call_word(http, &net.settlement, "lastBatchSeq()", "").await,
        word(st[0].committed_seq)
    );
    let last = u64::from_str_radix(
        &eth_call_word(http, &net.settlement, "lastWindowId()", "").await,
        16,
    )
    .unwrap();
    // Each accepted window was submitted by exactly one of the two.
    assert_eq!(a.submitted + b.submitted, last, "{a:?} {b:?}");
    eprintln!(
        "two submitters settled {last} windows through batch {}: {} and {} each, {} and {} \
         re-reads of L1 after a revert",
        st[0].committed_seq, a.submitted, b.submitted, a.resyncs, b.resyncs
    );
    let HardhatNet { c, nodes, .. } = net;
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Exit Mode from what live nodes settled: node 0 submits windows until every batch so far is
/// settled, then stops. Nodes 1 to 3 keep going (more orders, and a deposit no window will
/// consume), so the tree under the verifier's last window is no longer their latest. Node 1
/// serves that tree from its records; once T_force passes on L1, every leaf is claimed with
/// its proof and the late deposit is reclaimed, which empties the bridge exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Hardhat node"]
async fn exit_mode_pays_out_what_live_nodes_settled() {
    use serde_json::{json, Value};
    let net = hardhat_net("exit-hardhat", &[Some(submitter(None))]).await;
    let (c, http) = (&net.c, &net.http);
    submit(http, &c.api_addrs, &withdrawal_from_3(0)).await;
    for k in 0..20u64 {
        submit(http, &c.api_addrs, &order(1 + (k % 2) as u32, k / 2)).await;
    }
    let st = wait_for(http, &c.api_addrs, "every batch settled on L1", |s| {
        s.iter().all(|x| x.committed_requests >= 21)
            && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
            && s[0]
                .windows
                .as_ref()
                .is_some_and(|w| w.last_batch_seq == s[0].committed_seq)
    })
    .await;
    let settled = st[0].committed_seq;
    let HardhatNet {
        c,
        mut nodes,
        http,
        want,
        settlement,
        ..
    } = net;
    nodes.remove(0).stop().await;
    let rest = &c.api_addrs[1..];

    // Bob deposits 700 more; the nodes take it, but no window will.
    let bridge = want["bridge"].as_str().unwrap().to_string();
    let prev_head = eth_call_word(&http, &bridge, "depositHead()", "").await;
    let id = u64::from_str_radix(
        &eth_call_word(&http, &bridge, "depositCount()", "").await,
        16,
    )
    .unwrap()
        + 1;
    let mut args = format!("{:064x}{:064x}", 3, 700);
    args.insert_str(
        0,
        &hex(&ff_settle::eth::keccak(&[b"deposit(uint32,uint256)"])[..4]),
    );
    let rpc = |method: &'static str, params: Value| {
        let http = http.clone();
        async move {
            let v: Value = http
                .post("http://127.0.0.1:8545")
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(v.get("error").is_none(), "{method}: {v}");
            v["result"].clone()
        }
    };
    rpc(
        "eth_sendTransaction",
        json!([{"from": want["bob"], "to": bridge, "data": format!("0x{args}")}]),
    )
    .await;
    for _ in 0..3 {
        rpc("evm_mine", json!([])).await;
    }
    for k in 20..30u64 {
        submit(&http, rest, &order(1 + (k % 2) as u32, k / 2)).await;
    }
    let st = wait_for(
        &http,
        rest,
        "the nodes moved on past the settled batch",
        |s| {
            s.iter().all(|x| x.committed_requests >= 30)
                && s.iter().all(|x| x.committed_seq == s[0].committed_seq)
                && s.iter()
                    .all(|x| x.l1.as_ref().is_some_and(|l| l.deposits_consumed == id))
        },
    )
    .await;
    assert!(st[0].committed_seq > settled);

    // The tree under the verifier's last window, from node 1's records.
    let tree: ff_node::node::ExitTreeJson = http
        .get(format!("http://{}/v1/exit/{settled}", rest[0]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        tree.exit_root,
        eth_call_word(&http, &settlement, "exitRoot()", "").await
    );
    let total: u128 = tree
        .entries
        .iter()
        .map(|e| e.available.parse::<u128>().unwrap() + e.locked.parse::<u128>().unwrap())
        .sum();
    assert_eq!(
        total, 3_900,
        "every unit the bridge holds for settled state"
    );
    let input = c.dir.join("exit.json");
    let output = c.dir.join("exit-out.json");
    std::fs::write(
        &input,
        json!({
            "settlement": settlement,
            "tree": tree,
            "reclaim": [{"prev_head": prev_head, "id": id, "account": want["bob"],
                "domain": 3, "amount": "700"}],
            "consumed": 1,
        })
        .to_string(),
    )
    .unwrap();
    hardhat_script(
        "scripts/l1-exit-drill.js",
        &[
            ("FF_EXIT", &input.display().to_string()),
            ("FF_EXIT_OUT", &output.display().to_string()),
        ],
    );
    let got: Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    assert_eq!(got["claimed"], "3900");
    assert_eq!(got["reclaimed"], "700");
    assert_eq!(got["reserves_after"], "0", "the bridge is emptied exactly");
    eprintln!(
        "Exit Mode at window {}: {} claims paid 3,900, 700 reclaimed, {} bad attempts refused",
        got["exit_epoch"], got["claims"], got["refused"]
    );
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

/// Node 0 proposes the window, a tampered copy is refused, every node signs the real one, and
/// the script submits it. The verifier's state after it is in `dir/window-out.json`.
async fn settle_one(
    http: &reqwest::Client,
    addrs: &[SocketAddr],
    dir: &std::path::Path,
    settlement: &str,
    id: u64,
    first: u64,
    last: u64,
) -> WindowJson {
    use serde_json::{json, Value};
    let w: WindowJson = http
        .post(format!("http://{}/v1/window/propose", addrs[0]))
        .json(&json!({"window_id": id, "first_batch_seq": first, "last_batch_seq": last}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut bad = w.clone();
    bad.exit_root = hex(&[7; 32]);
    let r = http
        .post(format!("http://{}/v1/window/attest", addrs[1]))
        .json(&bad)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409, "a window that differs from a node's state");
    let mut sigs = vec![];
    for a in addrs {
        let v: Value = http
            .post(format!("http://{a}/v1/window/attest"))
            .json(&w)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        sigs.push(v["signature"].as_str().expect("node signs").to_string());
    }
    let input = dir.join("window.json");
    std::fs::write(
        &input,
        json!({"settlement": settlement, "window": w, "signatures": sigs}).to_string(),
    )
    .unwrap();
    hardhat_script(
        "scripts/l1-settle-window.js",
        &[
            ("FF_WINDOW", &input.display().to_string()),
            (
                "FF_WINDOW_OUT",
                &dir.join("window-out.json").display().to_string(),
            ),
        ],
    );
    w
}

/// Submit-to-commit latency on four local nodes with fsync, encrypted links and snapshots on.
/// Dev-VM measurement, not a target; prints a table. A request counts as committed when node
/// 0's `committed_requests` reaches it (requests from one stream commit in order).
/// `cargo test --release -p ff-node --test cluster commit_latency -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement; prints numbers"]
async fn commit_latency_on_four_nodes() {
    let c = Cluster::with("latency", true).await;
    let mut nodes = vec![];
    for i in 0..4 {
        let mut cfg = c.config(i);
        cfg.replica.batch_max = 64;
        cfg.storage.fsync = true;
        cfg.storage.retain_batches = 1_000;
        cfg.storage.snapshot_every = 100;
        nodes.push(c.try_start(cfg).await.expect("node starts"));
    }
    let http = reqwest::Client::new();
    let all = c.api_addrs.clone();
    // Accounts 1..=3 come from the feed records in batch 1.
    wait_for(&http, &all, "records consumed", |v| {
        agree(v) && v[0].committed_seq >= 1 && v.iter().all(|s| s.records_consumed == vec![1, 2, 3])
    })
    .await;
    let mut nonces = [0u64; 4];
    let next = |nonces: &mut [u64; 4], k: usize| {
        let t = 1 + (k % 3) as u32;
        let r = order(t, nonces[t as usize]);
        nonces[t as usize] += 1;
        r
    };
    let a0 = all[0];
    let pct = |v: &mut Vec<Duration>, p: usize| {
        v.sort();
        v[(v.len() * p / 100).min(v.len() - 1)]
    };
    println!("submit -> commit on 4 nodes (fsync on, encrypted links, snapshots every 100)");
    println!("stages: mean / p99 (p99 to 25%), every node's samples together");

    // Closed loop: one request at a time.
    let mut lat = vec![];
    let mut posts = vec![];
    let mut k = 0usize;
    let before = statuses(&http, &all).await;
    for _ in 0..200 {
        let base = committed_at(&http, a0).await;
        let r = next(&mut nonces, k);
        k += 1;
        let t = Instant::now();
        submit(&http, &all, &r).await;
        posts.push(t.elapsed());
        while committed_at(&http, a0).await <= base {}
        lat.push(t.elapsed());
    }
    println!(
        "  one at a time         p50 {:>8.2?}  p99 {:>8.2?}  max {:>8.2?}  (n={})",
        pct(&mut lat, 50),
        pct(&mut lat, 99),
        lat.iter().max().unwrap(),
        lat.len()
    );
    println!(
        "    client posts to all 4 nodes   p50 {:>8.2?}  p99 {:>8.2?}",
        pct(&mut posts, 50),
        pct(&mut posts, 99)
    );
    print_stages(&before, &statuses(&http, &all).await);

    // Open loop at fixed rates for 3 s each; a poller records when the count moves.
    for rate in [100u64, 500, 2_000] {
        let before = statuses(&http, &all).await;
        let base = committed_at(&http, a0).await;
        let n = (rate * 3) as usize;
        let reqs: Vec<_> = (0..n)
            .map(|_| {
                let r = next(&mut nonces, k);
                k += 1;
                r
            })
            .collect();
        let start = Instant::now();
        let done = Arc::new(AtomicBool::new(false));
        let poller = {
            let (http, done) = (http.clone(), done.clone());
            tokio::spawn(async move {
                let mut seen = vec![];
                while !done.load(Ordering::Relaxed) {
                    if let Some(s) = status(&http, a0).await {
                        seen.push((start.elapsed(), s.committed_requests));
                    }
                }
                seen
            })
        };
        let mut sent = Vec::with_capacity(n);
        for (i, r) in reqs.iter().enumerate() {
            let at = Duration::from_micros(i as u64 * 1_000_000 / rate);
            if let Some(w) = at.checked_sub(start.elapsed()) {
                tokio::time::sleep(w).await;
            }
            sent.push(start.elapsed());
            let (http, r, all) = (http.clone(), *r, all.clone());
            tokio::spawn(async move { submit(&http, &all, &r).await });
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while committed_at(&http, a0).await < base + n as u64 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        done.store(true, Ordering::Relaxed);
        let seen = poller.await.unwrap();
        let mut lat: Vec<Duration> = sent
            .iter()
            .enumerate()
            .filter_map(|(i, t)| {
                seen.iter()
                    .find(|(_, c)| *c > base + i as u64)
                    .map(|(at, _)| at.saturating_sub(*t))
            })
            .collect();
        let got = lat.len();
        println!(
            "  {rate:>5} req/s, 3 s     p50 {:>8.2?}  p99 {:>8.2?}  max {:>8.2?}  ({got}/{n} committed)",
            pct(&mut lat, 50),
            pct(&mut lat, 99),
            lat.iter().max().unwrap(),
        );
        print_stages(&before, &statuses(&http, &all).await);
    }
    for n in nodes {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}

async fn statuses(http: &reqwest::Client, all: &[SocketAddr]) -> Vec<Status> {
    let mut v = vec![];
    for a in all {
        v.push(status(http, *a).await.expect("status"));
    }
    v
}

/// Each stage of the node timing over the time between two snapshots of every node, with the
/// nodes' samples pooled.
fn print_stages(before: &[Status], after: &[Status]) {
    use ff_node::timing::{Stage, TimingStatus};
    type Pick = fn(&TimingStatus) -> &Stage;
    let pick: [(&str, Pick); 16] = [
        ("waiting for a batch", |t| &t.queue_wait),
        ("batch proposed -> committed", |t| &t.propose_to_commit),
        ("execute as leader", |t| &t.execute_leader),
        ("execute as follower", |t| &t.execute_follower),
        ("disk write + fsync", |t| &t.disk_write),
        ("safety state write", |t| &t.safety_write),
        ("handle: proposal", |t| &t.handle_propose),
        ("handle: vote", |t| &t.handle_vote),
        ("handle: prepare/commit QC", |t| &t.handle_qc),
        ("handle: other", |t| &t.handle_other),
        ("send: queued -> link takes", |t| &t.links.send_queue_wait),
        ("send: encode + seal", |t| &t.links.send_encode),
        ("send: socket write", |t| &t.links.send_write),
        ("recv: open + decode", |t| &t.links.recv_decode),
        ("recv: signature checks", |t| &t.links.recv_verify),
        ("recv: decoded -> loop takes", |t| &t.recv_loop_wait),
    ];
    for (name, f) in pick {
        let mut pooled = Stage::default();
        for (b, a) in before.iter().zip(after) {
            let w = f(&a.timing).since(f(&b.timing));
            pooled.n += w.n;
            pooled.sum_ns += w.sum_ns;
            pooled.max_ns = pooled.max_ns.max(w.max_ns);
            if pooled.buckets.len() < w.buckets.len() {
                pooled.buckets.resize(w.buckets.len(), 0);
            }
            for (i, c) in w.buckets.iter().enumerate() {
                pooled.buckets[i] += c;
            }
        }
        println!(
            "    {name:<29} {:>8.2?} / {:>8.2?}  (n={})",
            Duration::from_nanos(pooled.mean_ns()),
            Duration::from_nanos(pooled.percentile_ns(99)),
            pooled.n
        );
    }
}

async fn committed_at(http: &reqwest::Client, a: std::net::SocketAddr) -> u64 {
    status(http, a).await.map_or(0, |s| s.committed_requests)
}

/// Resident memory of this test process (all 4 nodes), in KiB, from /proc (Linux only).
/// Test-side relays for every link (dialer, peer), so a test can cut nodes off from each other
/// while they keep running and answering clients. A node only writes on links it dialed and only
/// reads on links it accepted, so relaying each dialer's connections covers all its traffic. The
/// handshake and frames pass through untouched (the relay sees only ciphertext).
struct Links {
    /// `addr[i][p]`: where node `i` dials peer `p`.
    addr: Vec<Vec<SocketAddr>>,
    /// `path[i][p]`: what happens to traffic node `i` sends to peer `p`. Each node sends to a
    /// peer only on the connection it dialed, so each entry is one direction.
    path: Arc<std::sync::Mutex<[[Path; 4]; 4]>>,
    conns: Arc<std::sync::Mutex<Vec<(usize, usize, tokio::task::AbortHandle)>>>,
}

/// What a relay does with one direction of traffic.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Path {
    Open,
    /// Connections close and new ones are refused: the sender sees the link fail.
    Refused,
    /// Connections stay up but everything sent is discarded: the sender sees nothing wrong.
    Silent,
    /// Every chunk is delivered this many milliseconds late, in order.
    Slow(u64),
}

/// Delay of a slow node's links, each way.
const SLOW_MS: u64 = 150;

/// One fault the partition soak injects.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// One node cut off from all three others.
    Node(usize),
    /// Two nodes on each side: no side holds a quorum, so nothing commits until it heals.
    Split([usize; 2]),
    /// The link between two nodes only, both ways.
    Link(usize, usize),
    /// Everything the first node sends the second is silently lost; the other way works.
    OneWay(usize, usize),
    /// Every link to and from the node delivers [`SLOW_MS`] late.
    Slow(usize),
}

impl Cut {
    fn paths(self) -> Vec<(usize, usize, Path)> {
        let all = (0..4)
            .flat_map(|i| (0..4).map(move |p| (i, p)))
            .filter(|(i, p)| i != p);
        match self {
            Cut::Node(x) => all
                .filter(|(i, p)| *i == x || *p == x)
                .map(|(i, p)| (i, p, Path::Refused))
                .collect(),
            Cut::Split(g) => all
                .filter(|(i, p)| g.contains(i) != g.contains(p))
                .map(|(i, p)| (i, p, Path::Refused))
                .collect(),
            Cut::Link(a, b) => vec![(a, b, Path::Refused), (b, a, Path::Refused)],
            Cut::OneWay(a, b) => vec![(a, b, Path::Silent)],
            Cut::Slow(x) => all
                .filter(|(i, p)| *i == x || *p == x)
                .map(|(i, p)| (i, p, Path::Slow(SLOW_MS)))
                .collect(),
        }
    }

    /// Whether node `i` can be expected to commit while this cut holds.
    fn can_commit(self, i: usize) -> bool {
        match self {
            Cut::Node(x) => i != x,
            Cut::Split(_) => false,
            Cut::Link(..) | Cut::OneWay(..) | Cut::Slow(_) => true,
        }
    }
}

impl Links {
    // `i` and `p` name the dialer and the peer in each relay task as well as index `addr`.
    #[allow(clippy::needless_range_loop)]
    async fn new(peers: &[SocketAddr]) -> Self {
        let path = Arc::new(std::sync::Mutex::new([[Path::Open; 4]; 4]));
        let conns: Arc<std::sync::Mutex<Vec<(usize, usize, tokio::task::AbortHandle)>>> =
            Default::default();
        let mut addr = vec![vec![peers[0]; 4]; 4];
        for i in 0..4 {
            for p in 0..4 {
                if i == p {
                    addr[i][p] = peers[p];
                    continue;
                }
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                addr[i][p] = l.local_addr().unwrap();
                let (to, path, conns) = (peers[p], path.clone(), conns.clone());
                tokio::spawn(async move {
                    while let Ok((a, _)) = l.accept().await {
                        if path.lock().unwrap()[i][p] == Path::Refused {
                            continue; // dropped: the dial fails and the node retries later
                        }
                        let path = path.clone();
                        let h = tokio::spawn(async move {
                            if let Ok(b) = tokio::net::TcpStream::connect(to).await {
                                relay(a, b, move || path.lock().unwrap()[i][p]).await;
                            }
                        });
                        let mut v = conns.lock().unwrap();
                        v.retain(|x| !x.2.is_finished());
                        v.push((i, p, h.abort_handle()));
                    }
                });
            }
        }
        Self { addr, path, conns }
    }

    /// Apply a cut: refused links close and new ones are refused, silent ones discard what is
    /// sent, slow ones delay it, until [`Links::heal`].
    fn cut(&self, c: Cut) {
        let paths = c.paths();
        {
            let mut m = self.path.lock().unwrap();
            for (i, p, x) in &paths {
                m[*i][*p] = *x;
            }
        }
        for (i, p, h) in self.conns.lock().unwrap().iter() {
            if paths.contains(&(*i, *p, Path::Refused)) {
                h.abort();
            }
        }
    }

    /// Every link usable again.
    fn heal(&self) {
        *self.path.lock().unwrap() = [[Path::Open; 4]; 4];
    }

    /// Node `i`'s configuration, dialing its peers through the relays.
    fn route(&self, cfg: &mut NodeConfig) {
        let i = cfg.id as usize;
        for (p, peer) in cfg.peers.iter_mut().enumerate() {
            peer.addr = self.addr[i][p].to_string();
        }
    }
}

/// Relays one connection: the dialer's traffic `a` to `b` as `path` says at the moment each
/// chunk arrives, and the replies (the handshake) back unchanged.
async fn relay(
    a: tokio::net::TcpStream,
    b: tokio::net::TcpStream,
    path: impl Fn() -> Path + Send + 'static,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut ar, mut aw) = a.into_split();
    let (mut br, mut bw) = b.into_split();
    let back = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut br, &mut aw).await;
    });
    // Chunks wait here until due, so a slow path keeps their order.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let writer = tokio::spawn(async move {
        while let Some((due, chunk)) = rx.recv().await {
            tokio::time::sleep_until(due.into()).await;
            if bw.write_all(&chunk).await.is_err() {
                return;
            }
        }
    });
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match ar.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let due = match path() {
            Path::Open => Instant::now(),
            Path::Slow(ms) => Instant::now() + Duration::from_millis(ms),
            Path::Silent => continue,
            Path::Refused => break,
        };
        if tx.send((due, buf[..n].to_vec())).is_err() {
            break;
        }
    }
    drop(tx);
    let _ = writer.await;
    back.abort();
}

// The soak tells live heap (what the program holds) apart from what the allocator keeps, so the
// cluster tests run under jemalloc, whose statistics say both.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Bytes the program holds on the heap, in KiB.
fn heap_kib() -> u64 {
    use tikv_jemalloc_ctl::{epoch, stats};
    let _ = epoch::advance();
    stats::allocated::read().map_or(0, |b| b as u64 / 1024)
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

/// Four disk nodes (fsync on, encrypted links, batches of up to 64) under steady load for
/// `FF_SOAK_SECS` seconds (default 60). Every `FF_SOAK_RESTART_SECS` (default 60) one node is
/// stopped and restarted from its disk, alternating between a follower and the leader. Every
/// 5 s it prints the commit rate, the time since each node last committed, mempools, the
/// process's resident memory and the stage timing. It checks that commits never stall for
/// long, that the nodes agree at the end and that memory stops growing. Run with
/// `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn four_nodes_soak_with_restarts() {
    let secs: u64 = std::env::var("FF_SOAK_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let restart_every: u64 = std::env::var("FF_SOAK_RESTART_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let rate: u64 = 300;
    // `FF_SOAK_FAULT`: instead of restarting a node, cut links for `FF_SOAK_CUT_SECS` (default
    // 10) while every node keeps running and taking client requests. `partition`: one node cut
    // off; `split`: two and two; `link`: the link between two nodes; `oneway`: one direction of
    // a link silently lost; `slow`: one node's links delayed; `mixed`: those in turn.
    let fault = std::env::var("FF_SOAK_FAULT").unwrap_or_default();
    let partition = matches!(
        fault.as_str(),
        "partition" | "split" | "link" | "oneway" | "slow" | "mixed"
    );
    let cut_secs: u64 = std::env::var("FF_SOAK_CUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    // `FF_SOAK_CUT_RESTART=1`: with a cut, also restart one node from its disk, at a moment that
    // rotates through mid-cut, the heal itself and 1 s after the heal (while the nodes are
    // reconciling the batches they committed apart), so restarts land on adopted headers.
    let cut_restart = partition && std::env::var("FF_SOAK_CUT_RESTART").is_ok_and(|v| v == "1");
    // A node that runs throughout: it commits every batch itself, so its count of committed
    // requests covers the whole run.
    const WITNESS: usize = 0;
    let c = Arc::new(Cluster::with("soak", true).await);
    let links = Links::new(&c.peer_addrs).await;
    let cfg = |c: &Cluster, i: u32| {
        let mut cfg = c.config(i);
        links.route(&mut cfg);
        cfg.replica.batch_max = 64;
        cfg.storage.fsync = true;
        cfg.storage.retain_batches = 1_000;
        cfg.storage.snapshot_every = 100;
        cfg
    };
    let mut nodes: Vec<Option<NodeHandle>> = vec![];
    for i in 0..4 {
        nodes.push(Some(c.try_start(cfg(&c, i)).await.expect("node starts")));
    }
    let http = reqwest::Client::new();
    let all = c.api_addrs.clone();
    wait_for(&http, &all, "records consumed", |v| {
        agree(v) && v[0].committed_seq >= 1 && v.iter().all(|s| s.records_consumed == vec![1, 2, 3])
    })
    .await;

    // Load: `rate` requests a second, each posted to every node that is up.
    let up: Arc<std::sync::Mutex<Vec<bool>>> = Arc::new(std::sync::Mutex::new(vec![true; 4]));
    let stop = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(AtomicU64::new(0));
    let inflight = Arc::new(AtomicU64::new(0));
    let loader = {
        let (http, all, up, stop, accepted, inflight) = (
            http.clone(),
            all.clone(),
            up.clone(),
            stop.clone(),
            accepted.clone(),
            inflight.clone(),
        );
        tokio::spawn(async move {
            let start = Instant::now();
            let mut nonces = [0u64; 4];
            let mut k = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let at = Duration::from_micros(k * 1_000_000 / rate);
                if let Some(w) = at.checked_sub(start.elapsed()) {
                    tokio::time::sleep(w).await;
                }
                let t = 1 + (k % 3) as u32;
                let r = order(t, nonces[t as usize]);
                nonces[t as usize] += 1;
                k += 1;
                let targets: Vec<SocketAddr> = {
                    let u = up.lock().unwrap();
                    (0..4).filter(|&i| u[i]).map(|i| all[i]).collect()
                };
                let (http, accepted, inflight) = (http.clone(), accepted.clone(), inflight.clone());
                inflight.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    // Accepted: some node queued it (the others answer that it is pending).
                    let mut ok = false;
                    for a in targets {
                        if let Ok(resp) = http
                            .post(format!("http://{a}/v1/requests"))
                            .body(encode_signed_request(&r))
                            .send()
                            .await
                        {
                            if let Ok(j) = resp.json::<serde_json::Value>().await {
                                ok |= j["admission"] == "Queued";
                            }
                        }
                    }
                    if ok {
                        accepted.fetch_add(1, Ordering::Relaxed);
                    }
                    inflight.fetch_sub(1, Ordering::Relaxed);
                });
            }
            k
        })
    };

    println!(
        "soak: 4 disk nodes, fsync on, {rate} req/s, {secs} s, {} every {restart_every} s",
        if partition {
            format!("a {cut_secs} s cut ({fault})")
        } else {
            "a restart".into()
        }
    );
    println!(
        "  {:>5} {:>8} {:>9} {:>22} {:>9} {:>9} {:>9} {:>9} {:>9} {:>10} {:>10}",
        "t(s)",
        "commits",
        "req/s",
        "since last commit (ms)",
        "mempool",
        "forwarded",
        "expired",
        "rss MiB",
        "heap MiB",
        "p2c mean",
        "queue mean"
    );
    let start = Instant::now();
    let mut last_seen: Vec<(u64, Instant)> = vec![(0, Instant::now()); 4];
    let mut worst_gap = Duration::ZERO;
    let mut prev: Option<Vec<Status>> = None;
    let mut prev_t = Instant::now();
    let mut rss_samples: Vec<(u64, u64)> = vec![];
    let mut heap_samples: Vec<u64> = vec![];
    // The witness's in-memory table sizes, sampled with the memory.
    let mut table_samples: Vec<(u64, std::collections::BTreeMap<String, usize>)> = vec![];
    let mut next_restart = restart_every;
    let mut restarts = 0u32;
    let mut next_print = 5u64;
    // The cut in force now, and when its links come back.
    let mut cut_now: Option<(Cut, u64)> = None;
    // Around each cut, every node's view and committed batch once a second.
    let (mut last_heal, mut last_trace) = (0u64, u64::MAX);
    let mut cuts_of_kind = [0u32; 5];
    // A restart planned with the cut in force: the node, and when.
    let mut cut_restarts = 0u32;
    let mut restart_at: Option<(usize, u64)> = None;
    while start.elapsed() < Duration::from_secs(secs) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let el = start.elapsed().as_secs();
        if let Some((c, until)) = cut_now {
            if el >= until {
                links.heal();
                cut_now = None;
                println!("  {el:>5} heal {c:?}");
                last_heal = el;
                // From here, the time to each node's next commit counts as a gap.
                for x in last_seen.iter_mut() {
                    x.1 = x.1.max(Instant::now());
                }
            }
        }
        if let Some((victim, at)) = restart_at {
            if el >= at {
                restart_at = None;
                println!(
                    "  {el:>5} restart node {victim} ({})",
                    if cut_now.is_some() {
                        "under the cut"
                    } else {
                        "after the heal"
                    }
                );
                up.lock().unwrap()[victim] = false;
                nodes[victim].take().unwrap().stop().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                nodes[victim] = Some(c.try_start(cfg(&c, victim as u32)).await.expect("restarts"));
                up.lock().unwrap()[victim] = true;
                last_seen[victim].1 = Instant::now();
                prev = None;
                continue;
            }
        }
        // Commit gaps, per node that is up (one that cannot commit under the cut in force is left
        // out; the gap after the cut heals counts from the heal).
        let ups = up.lock().unwrap().clone();
        let mut now_status: Vec<Option<Status>> = vec![None; 4];
        for i in 0..4 {
            if !ups[i] {
                continue;
            }
            if let Some(s) = status(&http, all[i]).await {
                if s.committed_seq > last_seen[i].0 || cut_now.is_some_and(|c| !c.0.can_commit(i)) {
                    last_seen[i] = (s.committed_seq, Instant::now());
                } else {
                    let g = last_seen[i].1.elapsed();
                    // Each new longest gap past 1 s, with where and when, to trace its cause.
                    if g > worst_gap && g > Duration::from_secs(1) {
                        println!(
                            "  {el:>5} longest gap so far: node {i} {g:.2?} (view {})",
                            s.epoch
                        );
                    }
                    worst_gap = worst_gap.max(g);
                }
                now_status[i] = Some(s);
            }
        }
        if partition && (cut_now.is_some() || el < last_heal + 10) && el != last_trace {
            last_trace = el;
            let v: Vec<String> = now_status
                .iter()
                .map(|s| {
                    s.as_ref().map_or("-".into(), |s| {
                        let k = &s.consensus;
                        format!(
                            "v{}@{}:{} (f{} j{} h{} r{} s{} a{}{})",
                            s.epoch,
                            s.committed_seq,
                            k.last_header,
                            k.faults,
                            k.views_joined,
                            k.views_handed_on,
                            k.proposals_resent,
                            k.batches_synced,
                            k.headers_adopted,
                            k.last_fault
                                .as_ref()
                                .map_or(String::new(), |f| format!(" {f}"))
                        )
                    })
                })
                .collect();
            println!("  {el:>5}   views {}", v.join(" "));
        }
        if el >= next_restart && el + 5 + if partition { cut_secs + 10 } else { 0 } < secs {
            next_restart += restart_every;
            let s0 = now_status
                .iter()
                .flatten()
                .next()
                .cloned()
                .expect("a node is up");
            let leader = (s0.epoch % 4) as usize;
            // The witness never restarts; on its turn as leader a follower goes instead.
            let follower = if (leader + 1) % 4 == WITNESS {
                (leader + 2) % 4
            } else {
                (leader + 1) % 4
            };
            let victim = if restarts % 2 == 1 && leader != WITNESS {
                leader
            } else {
                follower
            };
            restarts += 1;
            if partition {
                let kind = match fault.as_str() {
                    "partition" => 0,
                    "split" => 1,
                    "link" => 2,
                    "oneway" => 3,
                    "slow" => 4,
                    _ => (restarts as usize - 1) % 5,
                };
                // The other node that is neither the victim nor the witness, for the split's
                // far side and the dropped link's other end.
                let other = (0..4).find(|&x| x != victim && x != WITNESS && x != leader);
                let peer = if victim == leader {
                    other.unwrap_or(follower)
                } else {
                    leader
                };
                let c = match kind {
                    0 => Cut::Node(victim),
                    // The witness and the victim on one side, the other two on the other.
                    1 => Cut::Split([WITNESS, victim]),
                    2 => Cut::Link(victim, peer),
                    // The victim alternates between leader and follower, so this covers each
                    // direction from and to the leader.
                    3 if (cuts_of_kind[3] / 2) % 2 == 0 => Cut::OneWay(victim, peer),
                    3 => Cut::OneWay(peer, victim),
                    // A slow node is not cut off, so the witness may be the slow one; every
                    // other slow spell slows the leader, whoever it is.
                    _ if cuts_of_kind[4] % 2 == 1 => Cut::Slow(leader),
                    _ => Cut::Slow(follower),
                };
                cuts_of_kind[kind] += 1;
                println!(
                    "  {el:>5} cut {c:?} for {cut_secs} s (leader {leader}, victim {})",
                    if victim == leader {
                        "leader"
                    } else {
                        "follower"
                    }
                );
                if cut_now.take().is_some() {
                    links.heal();
                }
                links.cut(c);
                cut_now = Some((c, el + cut_secs));
                if cut_restart {
                    // Mid-cut, at the heal, or 1 s after it.
                    let at = match cut_restarts % 3 {
                        0 => el + cut_secs / 2,
                        1 => el + cut_secs,
                        _ => el + cut_secs + 1,
                    };
                    cut_restarts += 1;
                    restart_at = Some((victim, at));
                }
                continue;
            }
            println!(
                "  {el:>5} restart node {victim} ({})",
                if victim == leader {
                    "leader"
                } else {
                    "follower"
                }
            );
            up.lock().unwrap()[victim] = false;
            nodes[victim].take().unwrap().stop().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            nodes[victim] = Some(c.try_start(cfg(&c, victim as u32)).await.expect("restarts"));
            up.lock().unwrap()[victim] = true;
            last_seen[victim].1 = Instant::now();
            prev = None;
            continue;
        }
        if el >= next_print {
            next_print += 5;
            let v: Vec<Status> = now_status.into_iter().flatten().collect();
            if v.len() < 4 {
                continue;
            }
            let rss = rss_kib();
            rss_samples.push((el, rss));
            let heap = heap_kib();
            heap_samples.push(heap);
            if let Some(w) = v.iter().find(|s| s.id as usize == WITNESS) {
                table_samples.push((el, w.tables.clone()));
            }
            let gaps: Vec<String> = last_seen
                .iter()
                .map(|(_, t)| t.elapsed().as_millis().to_string())
                .collect();
            let (rate_now, p2c, qw) = match &prev {
                Some(p) => {
                    let dt = prev_t.elapsed().as_millis().max(1) as u64;
                    let dc = v[0]
                        .committed_requests
                        .saturating_sub(p[0].committed_requests);
                    let pc = v[0]
                        .timing
                        .propose_to_commit
                        .since(&p[0].timing.propose_to_commit);
                    let q = v[0].timing.queue_wait.since(&p[0].timing.queue_wait);
                    (dc * 1_000 / dt, pc.mean_ns(), q.mean_ns())
                }
                None => (0, 0, 0),
            };
            println!(
                "  {el:>5} {:>8} {:>9} {:>22} {:>9} {:>9} {:>9} {:>9} {:>9} {:>10.2?} {:>10.2?}",
                v[0].committed_seq,
                rate_now,
                gaps.join("/"),
                v.iter().map(|s| s.mempool).max().unwrap(),
                v.iter().map(|s| s.forwarded).sum::<u64>(),
                v.iter().map(|s| s.mempool_expired).sum::<u64>(),
                rss / 1024,
                heap / 1024,
                Duration::from_nanos(p2c),
                Duration::from_nanos(qw),
            );
            prev = Some(v);
            prev_t = Instant::now();
        }
    }
    stop.store(true, Ordering::Relaxed);
    let sent = loader.await.unwrap();
    while inflight.load(Ordering::Relaxed) > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let v = wait_for(&http, &all, "nodes agree after the soak", |v| {
        agree(v) && v.iter().all(|s| s.mempool == 0)
    })
    .await;
    let accepted = accepted.load(Ordering::Relaxed);
    let w = &v[WITNESS];
    println!(
        "  end: {} batches, {sent} requests sent, {accepted} accepted (queued by a node), {} \
         committed (witness node {WITNESS}), {restarts} {}, longest commit gap on a \
         running node {worst_gap:.2?}",
        w.committed_seq,
        w.committed_requests,
        if partition {
            format!(
                "cuts (node {}, split {}, link {}, one-way {}, slow {})",
                cuts_of_kind[0], cuts_of_kind[1], cuts_of_kind[2], cuts_of_kind[3], cuts_of_kind[4]
            )
        } else {
            "restarts".into()
        }
    );
    if cut_restart {
        println!("  {cut_restarts} restarts during or just after a cut");
    }
    // No accepted request was lost, and none committed twice: the witness committed every
    // batch itself (it never restarted and installed no checkpoint), and it counts each
    // committed batch's requests once.
    assert_eq!(
        w.storage.checkpoints_installed, 0,
        "the witness skipped batches"
    );
    assert_eq!(
        w.committed_requests, accepted,
        "accepted requests and commits differ"
    );
    // Memory: the last third of the run against the middle third.
    if rss_samples.len() >= 6 {
        let n = rss_samples.len();
        let mid = rss_samples[n / 3..2 * n / 3]
            .iter()
            .map(|x| x.1)
            .max()
            .unwrap();
        let end = rss_samples[2 * n / 3..].iter().map(|x| x.1).max().unwrap();
        // Each table at the start of the middle third, the start of the last third and the end:
        // a table that only grows is the first suspect for memory that keeps rising.
        if table_samples.len() >= 3 {
            let k = table_samples.len();
            let at = |i: usize| &table_samples[i];
            let (a, b, c) = (at(k / 3), at(2 * k / 3), at(k - 1));
            println!(
                "  witness tables at {} s / {} s / {} s (largest over the run):",
                a.0, b.0, c.0
            );
            for name in c.1.keys() {
                let get = |m: &std::collections::BTreeMap<String, usize>| {
                    m.get(name).copied().unwrap_or(0)
                };
                let max = table_samples.iter().map(|x| get(&x.1)).max().unwrap_or(0);
                println!(
                    "    {name:<18} {:>9} {:>9} {:>9} ({max})",
                    get(&a.1),
                    get(&b.1),
                    get(&c.1)
                );
            }
        }
        // The check compares the thirds' medians: a node catching up after a cut or restart
        // makes resident memory spike for a sample or two, and in a short run one spike can land
        // in the last third. Memory that keeps growing moves the median too.
        let median = |v: &[(u64, u64)]| {
            let mut m: Vec<u64> = v.iter().map(|x| x.1).collect();
            m.sort_unstable();
            m[m.len() / 2]
        };
        let (mid_med, end_med) = (
            median(&rss_samples[n / 3..2 * n / 3]),
            median(&rss_samples[2 * n / 3..]),
        );
        println!(
            "  rss: first {} MiB, middle-third max {} MiB (median {}), last-third max {} MiB \
             (median {})",
            rss_samples[0].1 / 1024,
            mid / 1024,
            mid_med / 1024,
            end / 1024,
            end_med / 1024
        );
        assert!(
            end_med <= mid_med + mid_med / 4,
            "memory still growing: median {mid_med} KiB -> {end_med} KiB"
        );
        // Live heap, the same way: a leak or an unbounded table shows here even when the
        // allocator's own overhead hides it in (or adds to) the resident figure.
        let hmid = heap_samples[n / 3..2 * n / 3]
            .iter()
            .max()
            .copied()
            .unwrap();
        let hend = heap_samples[2 * n / 3..].iter().max().copied().unwrap();
        println!(
            "  heap: first {} MiB, middle-third max {} MiB, last-third max {} MiB",
            heap_samples[0] / 1024,
            hmid / 1024,
            hend / 1024
        );
        assert!(
            hend <= hmid + hmid / 4,
            "live heap still growing: {hmid} KiB -> {hend} KiB"
        );
    }
    // A running node never went 10 s without committing (a leader restart costs a view change).
    assert!(worst_gap < Duration::from_secs(10), "stalled {worst_gap:?}");
    for n in nodes.into_iter().flatten() {
        n.stop().await;
    }
    let _ = std::fs::remove_dir_all(&c.dir);
}
