//! `ff-node <config.json>`: runs one replica until stopped.

#[tokio::main]
async fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: ff-node <config.json>");
        std::process::exit(2);
    };
    let cfg: ff_node::node::NodeConfig = match std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(c) => c,
        None => {
            eprintln!("ff-node: {path} is not a readable node configuration");
            std::process::exit(2);
        }
    };
    let loaded = match cfg.load() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ff-node: configuration error: {}", e.0);
            std::process::exit(2);
        }
    };
    let id = loaded.cfg.id;
    let h = match ff_node::node::start(loaded).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("ff-node: could not start: {e:?}");
            std::process::exit(2);
        }
    };
    let root: String = h.genesis_root.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!(
        "ff-node {id}: peers on {}, API on http://{}, genesis root {root}",
        h.peer_addr, h.api_addr
    );
    let _ = tokio::signal::ctrl_c().await;
    h.stop().await;
}
