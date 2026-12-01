//! `ff-console-api`: dev-only console API. Always binds to 127.0.0.1 (port from
//! FF_CONSOLE_API_PORT, default 7341).

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("FF_CONSOLE_API_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7341);
    let state = ff_console_api::new_state();
    ff_console_api::spawn_soak(state.clone(), 120_000);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 127.0.0.1");
    eprintln!("ff-console-api (dev only) on http://127.0.0.1:{port}");
    axum::serve(listener, ff_console_api::app(state))
        .await
        .expect("serve");
}
