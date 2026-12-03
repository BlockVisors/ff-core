//! `ff-console-api`: console API. Always binds to 127.0.0.1 (port from FF_CONSOLE_API_PORT,
//! default 7341); a reverse proxy terminates TLS in front of it in the pilot. Auth configuration
//! comes from the environment (`AuthConfig::from_env`: dev by default, `FF_AUTH_MODE=pilot`).

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("FF_CONSOLE_API_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7341);
    let cfg = match ff_console_api::auth::AuthConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ff-console-api: configuration error: {}", e.0);
            std::process::exit(2);
        }
    };
    let state = match ff_console_api::new_state_with(cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ff-console-api: auth state could not be loaded: {e:?}");
            std::process::exit(2);
        }
    };
    if let Some(r) = &state.auth_cfg.remote {
        // Reach the identity provider once at start, so a wrong issuer shows up in the log now
        // rather than at the first sign-in. Not fatal: the provider may be briefly unreachable.
        if let Err(e) = r.discovery().await {
            eprintln!(
                "ff-console-api: warning: identity provider {} not reachable yet: {e}",
                r.issuer()
            );
        }
    }
    ff_console_api::spawn_soak(state.clone(), 120_000);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 127.0.0.1");
    eprintln!(
        "ff-console-api ({:?} mode) on http://127.0.0.1:{port}",
        state.auth_cfg.mode
    );
    axum::serve(listener, ff_console_api::app(state))
        .await
        .expect("serve");
}
