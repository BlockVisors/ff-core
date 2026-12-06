//! Console API: redaction on every response, governed proposal flow end to end, Family 3
//! refused, audit chain verified, credential passport labels.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::Signer;
use ff_auth::{b64, dev};
use ff_console_api::{app, new_state};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(
    state: &ff_console_api::Shared,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call_as(state, None, method, uri, body).await
}

async fn call_as(
    state: &ff_console_api::Shared,
    token: Option<&str>,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = req
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let res = app(state.clone()).oneshot(req).await.unwrap();
    let st = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

const ORIGIN: &str = "http://localhost:3100";

/// Full dev sign-in: OIDC through the dev provider, then the user's software passkey
/// (registered on first use, asserted afterwards). Returns the session token.
async fn sign_in(s: &ff_console_api::Shared, user: &str) -> String {
    let (st, start) = call(s, "POST", "/api/v1/auth/oidc/start", None).await;
    assert_eq!(st, StatusCode::OK);
    let nonce = start["nonce"].as_str().unwrap();
    let (_, tok) = call(
        s,
        "GET",
        &format!("/dev/idp/token?user={user}&nonce={nonce}"),
        None,
    )
    .await;
    let (st, fin) = call(
        s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": tok["id_token"], "nonce": nonce})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fin}");
    let t = fin["token"].as_str().unwrap().to_string();
    let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
    let key = dev::dev_passkey(user);
    // Before the passkey step the session is not usable.
    let (st, _) = call_as(s, Some(&t), "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    if fin["registered"] == true {
        let (cd, ad, sig) = dev::passkey_assert(&key, "localhost", ORIGIN, &ch, 0);
        let id = fin["credential_ids"][0].as_str().unwrap();
        let (st, r) = call_as(
            s,
            Some(&t),
            "POST",
            "/api/v1/auth/passkey/assert",
            Some(json!({
            "credential_id": id, "client_data_json": b64::encode(&cd),
            "authenticator_data": b64::encode(&ad), "signature": b64::encode(&sig)})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r}");
    } else {
        let (cd, ad, id, spki) = dev::passkey_register(&key, "localhost", ORIGIN, &ch);
        let (st, r) = call_as(
            s,
            Some(&t),
            "POST",
            "/api/v1/auth/passkey/register",
            Some(json!({
            "client_data_json": b64::encode(&cd), "authenticator_data": b64::encode(&ad),
            "credential_id": b64::encode(&id), "public_key": b64::encode(&spki)})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r}");
    }
    t
}

/// Exit-path session: sign the server's challenge with the account's settlement key.
async fn account_session(s: &ff_console_api::Shared, key: &k256::ecdsa::SigningKey) -> String {
    let account = ff_settle::eth::hex(&ff_settle::eth::address_of(key.verifying_key()));
    let (st, ch) = call(
        s,
        "GET",
        &format!("/api/v1/exit/challenge?account={account}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch}");
    let d = hex32(ch["digest"].as_str().unwrap());
    let sig = ff_settle::eth::sign_recoverable(key, &d);
    let (st, r) = call(
        s,
        "POST",
        "/api/v1/exit/session",
        Some(json!({
        "account": account, "nonce": ch["nonce"], "expires_s": ch["expires_s"],
        "signature": ff_settle::eth::hex(&sig)})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    r["token"].as_str().unwrap().to_string()
}

/// Approver's wallet: sign the proposal digest the API lists (dev software wallet key).
async fn wallet_sig(s: &ff_console_api::Shared, t: &str, id: u64, ops_key: u8) -> String {
    let (_, ps) = call_as(s, Some(t), "GET", "/api/v1/proposals", None).await;
    let p = ps["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .unwrap();
    let d = hex32(p["digest"].as_str().unwrap());
    let sig = ff_console_api::dev_ops_key(ops_key).sign(&d).to_bytes();
    sig.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(h: &str) -> [u8; 32] {
    let h = h.trim_start_matches("0x");
    let mut o = [0u8; 32];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}

#[tokio::test]
async fn control_plane_needs_a_signed_in_session() {
    let s = new_state();
    for (m, uri) in [
        ("GET", "/api/v1/tenants"),
        ("GET", "/api/v1/proposals"),
        ("GET", "/api/v1/audit"),
        ("GET", "/api/v1/auth/me"),
    ] {
        let (st, _) = call(&s, m, uri, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let (st, _) = call_as(&s, Some(&"00".repeat(32)), "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "unknown token");
    // A nonce is single use; a token for another audience or a forged one is refused.
    let (_, start) = call(&s, "POST", "/api/v1/auth/oidc/start", None).await;
    let nonce = start["nonce"].as_str().unwrap();
    let forged = dev::sign_jwt(
        &p256::ecdsa::SigningKey::from_slice(&[0x2e; 32]).unwrap(),
        dev::DEV_KID,
        &json!({"iss": dev::DEV_ISSUER, "aud": "ff-console-dev", "sub": "ops-admin", "nonce": nonce,
                "iat": ff_console_api::auth::now_s(), "exp": ff_console_api::auth::now_s() + 60}),
    );
    let (st, e) = call(
        &s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": forged, "nonce": nonce})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{e}");
    let (_, tok) = call(
        &s,
        "GET",
        &format!("/dev/idp/token?user=ops-admin&nonce={nonce}"),
        None,
    )
    .await;
    let (st, _) = call(
        &s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": tok["id_token"], "nonce": nonce})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "nonce already used");
    // Unknown identity.
    let (_, start) = call(&s, "POST", "/api/v1/auth/oidc/start", None).await;
    let nonce = start["nonce"].as_str().unwrap();
    let (_, tok) = call(
        &s,
        "GET",
        &format!("/dev/idp/token?user=stranger&nonce={nonce}"),
        None,
    )
    .await;
    let (st, _) = call(
        &s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": tok["id_token"], "nonce": nonce})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Sign in twice: register, then assert with the same passkey.
    let t = sign_in(&s, "approver-1").await;
    let (st, me) = call_as(&s, Some(&t), "GET", "/api/v1/auth/me", None).await;
    assert_eq!(
        (st, me["user"]["id"].as_str()),
        (StatusCode::OK, Some("approver-1"))
    );
    let t2 = sign_in(&s, "approver-1").await;
    assert_ne!(t, t2);
    // Someone with only the OIDC step cannot add a second passkey without an enrollment code.
    let (_, start) = call(&s, "POST", "/api/v1/auth/oidc/start", None).await;
    let nonce = start["nonce"].as_str().unwrap();
    let (_, tok) = call(
        &s,
        "GET",
        &format!("/dev/idp/token?user=approver-1&nonce={nonce}"),
        None,
    )
    .await;
    let (_, fin) = call(
        &s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": tok["id_token"], "nonce": nonce})),
    )
    .await;
    let pt = fin["token"].as_str().unwrap();
    let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
    let rogue = p256::ecdsa::SigningKey::from_slice(&[0x44; 32]).unwrap();
    let (cd, ad, id, spki) = dev::passkey_register(&rogue, "localhost", ORIGIN, &ch);
    let (st, _) = call_as(
        &s,
        Some(pt),
        "POST",
        "/api/v1/auth/passkey/register",
        Some(json!({
        "client_data_json": b64::encode(&cd), "authenticator_data": b64::encode(&ad),
        "credential_id": b64::encode(&id), "public_key": b64::encode(&spki)})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Logout ends the session.
    let (st, _) = call_as(&s, Some(&t), "POST", "/api/v1/auth/logout", None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call_as(&s, Some(&t), "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Pilot mode serves no dev identity provider.
    let pilot = ff_console_api::new_state_with(ff_console_api::auth::AuthConfig {
        mode: ff_console_api::auth::Mode::Pilot,
        ..ff_console_api::auth::AuthConfig::dev()
    })
    .unwrap();
    let (st, _) = call(
        &pilot,
        "GET",
        &format!("/dev/idp/token?user=ops-admin&nonce={nonce}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn proposal_flow_and_audit() {
    let s = new_state();
    let op = sign_in(&s, "operator-a").await;
    let a1 = sign_in(&s, "approver-1").await;
    let a3 = sign_in(&s, "approver-3").await;
    let (st, t) = call_as(&s, Some(&op), "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t["tenants"].as_array().unwrap().len(), 2);
    assert_eq!(t["family3"]["visible"], false);
    // Reference module admitted through a proposal at bootstrap.
    assert_eq!(t["tenants"][0]["modules"]["0"][1], 900);
    // Keys are trade-only.
    assert_eq!(t["tenants"][0]["keys"][0]["scopes"], json!(["Trade"]));

    // The proposer is whoever is signed in; an `actor` field in the body is ignored.
    let (st, p) = call_as(
        &s,
        Some(&op),
        "POST",
        "/api/v1/proposals",
        Some(json!({"actor": "approver-2", "kind": {"type": "family1_profile", "tenant": 1, "profile": "Strict"}, "activate_in_batches": 10})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let id = p["id"].as_u64().unwrap();
    let (_, ps) = call_as(&s, Some(&op), "GET", "/api/v1/proposals", None).await;
    assert_eq!(ps["proposals"][0]["proposer"], "operator-a");
    let uri = format!("/api/v1/proposals/{id}/approve");
    let sig = wallet_sig(&s, &op, id, 0).await;
    let (st, _) = call(&s, "POST", &uri, Some(json!({"signature": sig}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "no session");
    let (st, _) = call_as(&s, Some(&op), "POST", &uri, Some(json!({"signature": sig}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "operators cannot approve");
    // approver-1 holds ops key 0; a signature from another wallet is refused.
    let wrong = wallet_sig(&s, &a1, id, 1).await;
    let (st, e) = call_as(
        &s,
        Some(&a1),
        "POST",
        &uri,
        Some(json!({"signature": wrong})),
    )
    .await;
    assert_eq!(
        (st, e["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("BadSignature"))
    );
    let (_, a) = call_as(&s, Some(&a1), "POST", &uri, Some(json!({"signature": sig}))).await;
    assert_eq!(a["status"], "Pending");
    let sig3 = wallet_sig(&s, &a3, id, 2).await;
    let (_, a) = call_as(
        &s,
        Some(&a3),
        "POST",
        &uri,
        Some(json!({"signature": sig3})),
    )
    .await;
    assert_eq!(a["status"], "Approved");

    let (st, e) = call_as(
        &s,
        Some(&op),
        "POST",
        "/api/v1/proposals",
        Some(json!({"kind": {"type": "family3_params", "tenant": 1}, "activate_in_batches": 10})),
    )
    .await;
    assert_eq!(
        (st, e["error"].as_str()),
        (StatusCode::CONFLICT, Some("Family3ShadowMode"))
    );
    let (st, _) = call_as(
        &s,
        Some(&op),
        "POST",
        "/api/v1/proposals",
        Some(json!({"kind": {"type": "family1_enable", "tenant": 1, "on": false}, "activate_in_batches": 2})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "activation lead enforced");

    let (_, au) = call_as(&s, Some(&op), "GET", "/api/v1/audit?limit=5", None).await;
    assert_eq!(au["verified"], true);
    assert_eq!(au["entries"][0]["action"], "proposal.approve");
}

#[tokio::test]
async fn credential_passport_and_redacted_snapshot() {
    let s = new_state();
    let (st, _) = call(&s, "GET", "/api/v1/crucible/credentials", None).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "telemetry reads need a session too"
    );
    let (st, _) = call(&s, "GET", "/api/v1/snapshot", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&s, "GET", "/api/v1/stream", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let v = sign_in(&s, "viewer").await;
    let (_, c) = call_as(&s, Some(&v), "GET", "/api/v1/crucible/credentials", None).await;
    let cred = &c["credentials"][0];
    assert_eq!(cred["status"], "CREDENTIAL ISSUED");
    assert_eq!(cred["threshold"], "3 of 5");
    assert!(c["determinism_label"]
        .as_str()
        .unwrap()
        .contains("WebAssembly tier"));

    // Run a little soak, publish, and check the snapshot has no [TS] names.
    let mut soak = ff_soak::Soak::new(ff_soak::SoakConfig {
        load_ms: 1_500,
        drain_ms: 500,
        ..Default::default()
    });
    while !soak.done() {
        soak.step();
    }
    let mut snap = soak.snapshot();
    // ff:synthetic-begin: a handler mistake the redaction must catch.
    snap["firewall"]["f_max_q16"] = json!(1);
    // ff:synthetic-end
    *s.snapshot.write().unwrap() = snap;
    *s.metrics.write().unwrap() = soak.telemetry().prometheus();
    let res = app(s.clone())
        .oneshot(
            Request::builder()
                .uri("/api/v1/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/plain"));
    let text =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(text.contains("# TYPE ff_verdict_stale_total counter"));
    assert!(text.contains("ff_commit_latency_ns{quantile=\"0.99\"}"));
    let (_, v) = call_as(&s, Some(&v), "GET", "/api/v1/snapshot", None).await;
    assert!(v["firewall"].get("f_max_q16").is_none());
    assert_eq!(v["neighborhood"]["n"], 4);
    assert!(v["settlement"]["windows"].as_array().is_some());
}

/// S6 / DA mode 1: the node serves one account's exit path from the latest accepted window,
/// and the path verifies against the window's exit root. The response is also the fixture the
/// TypeScript SDK test replays (`sdk/golden/exit-path.json`; `FF_WRITE_GOLDEN=1` rewrites it).
#[tokio::test]
async fn exit_path_from_latest_accepted_window() {
    let s = new_state();
    let (st, _) = call(&s, "GET", "/api/v1/exit/latest", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "nothing accepted yet");

    let mut soak = ff_soak::Soak::new(ff_soak::SoakConfig {
        load_ms: 3_000,
        drain_ms: 500,
        l1_delay_ms: 200,
        ..Default::default()
    });
    let mut published = None;
    while !soak.done() {
        soak.step();
        ff_console_api::publish_exit(&s, &soak, &mut published);
    }
    let (st, latest) = call(&s, "GET", "/api/v1/exit/latest", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(latest["finality"], "GLOBALLY_FINAL");

    let account = ff_settle::eth::hex(&ff_soak::Soak::account(3));
    let token = ff_settle::eth::hex(&ff_soak::Soak::token(1));
    let uri = format!("/api/v1/exit/path?account={account}&token={token}&domain=2");
    // H-2: no path without the account owner's session.
    let (st, _) = call(&s, "GET", &uri, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let op = sign_in(&s, "operator-a").await;
    let (st, _) = call_as(&s, Some(&op), "GET", &uri, None).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "a console session is not an account session"
    );
    let key3 = ff_soak::account_key(3);
    let t3 = account_session(&s, &key3).await;
    let (st, p) = call_as(&s, Some(&t3), "GET", &uri, None).await;
    assert_eq!(st, StatusCode::OK, "{p}");
    // The same session cannot read another account's path.
    let account4 = ff_settle::eth::hex(&ff_soak::Soak::account(4));
    let (st, _) = call_as(
        &s,
        Some(&t3),
        "GET",
        &format!("/api/v1/exit/path?account={account4}&token={token}&domain=2"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // A signature by another key, or a replayed challenge, opens nothing.
    let (_, ch) = call(
        &s,
        "GET",
        &format!("/api/v1/exit/challenge?account={account}"),
        None,
    )
    .await;
    let d = hex32(ch["digest"].as_str().unwrap());
    let other = k256::ecdsa::SigningKey::from_slice(&[0x55; 32]).unwrap();
    let bad = ff_settle::eth::sign_recoverable(&other, &d);
    let body = |sig: &[u8; 65]| json!({"account": account, "nonce": ch["nonce"], "expires_s": ch["expires_s"], "signature": ff_settle::eth::hex(sig)});
    let (st, _) = call(&s, "POST", "/api/v1/exit/session", Some(body(&bad))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // The old personal_sign form over the same digest is not the typed-data signature.
    let legacy = ff_settle::eth::sign_recoverable(&key3, &ff_settle::eth::eip191(&d));
    let (st, _) = call(&s, "POST", "/api/v1/exit/session", Some(body(&legacy))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let good = ff_settle::eth::sign_recoverable(&key3, &d);
    let (st, _) = call(&s, "POST", "/api/v1/exit/session", Some(body(&good))).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(&s, "POST", "/api/v1/exit/session", Some(body(&good))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "challenge is single use");
    assert_eq!(p["window_id"], latest["window_id"]);
    assert_eq!(p["exit_root"], latest["exit_root"]);
    assert_eq!(p["entry"]["account"], account.as_str());

    // Independent check with the settlement crate's verifier.
    let unhex = |v: &Value| -> [u8; 32] {
        let h = v.as_str().unwrap().trim_start_matches("0x");
        let mut o = [0u8; 32];
        for (i, b) in o.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    };
    let proof: Vec<[u8; 32]> = p["proof"].as_array().unwrap().iter().map(unhex).collect();
    assert!(ff_settle::exit_tree::verify(
        &unhex(&p["exit_root"]),
        unhex(&p["leaf"]),
        &proof
    ));

    // Errors: an account not in the tree (its owner signed in), malformed address.
    let stranger = k256::ecdsa::SigningKey::from_slice(&[0x56; 32]).unwrap();
    let ts = account_session(&s, &stranger).await;
    let other = ff_settle::eth::hex(&ff_settle::eth::address_of(stranger.verifying_key()));
    let (st, _) = call_as(
        &s,
        Some(&ts),
        "GET",
        &format!("/api/v1/exit/path?account={other}&token={token}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, e) = call(
        &s,
        "GET",
        &format!("/api/v1/exit/path?account=0x12&token={token}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(e["error"].as_str().unwrap().starts_with("account"));

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../sdk/golden/exit-path.json"
    );
    let pretty = serde_json::to_string_pretty(&p).unwrap() + "\n";
    if std::env::var_os("FF_WRITE_GOLDEN").is_some() {
        std::fs::write(path, &pretty).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        pretty,
        "golden exit path drifted (rerun with FF_WRITE_GOLDEN=1 if intended)"
    );
}

/// Raw request with arbitrary headers; returns status, response headers and JSON body.
async fn raw(
    state: &ff_console_api::Shared,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let req = req
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let res = app(state.clone()).oneshot(req).await.unwrap();
    let (st, h) = (res.status(), res.headers().clone());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (st, h, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// OIDC step only (pilot-style: the token is minted directly, as the provider would).
async fn oidc_only(s: &ff_console_api::Shared, sub: &str, aud: &str) -> Value {
    let (_, start) = call(s, "POST", "/api/v1/auth/oidc/start", None).await;
    let nonce = start["nonce"].as_str().unwrap();
    let tok = dev::dev_id_token(sub, aud, nonce, ff_console_api::auth::now_s());
    let (st, fin) = call(
        s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": tok, "nonce": nonce})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fin}");
    fin
}

/// A-1 / A-3: the cookie carries the session for the browser (reads and the event stream),
/// cookie-only writes need the CSRF header, metrics need the scraper token, and passkeys,
/// counters and sessions survive a restart. The state file holds no token or code in clear.
#[tokio::test]
async fn cookie_session_csrf_metrics_and_persistence() {
    let dir = std::env::temp_dir().join(format!("ff-auth-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("auth-state.json");
    let _ = std::fs::remove_file(&path);
    let cfg = || ff_console_api::auth::AuthConfig {
        state_path: Some(path.clone()),
        metrics_token: Some("scrape-token-for-tests-only".into()),
        ..ff_console_api::auth::AuthConfig::dev()
    };
    let s = ff_console_api::new_state_with(cfg()).unwrap();

    // Sign in; the passkey step sets the HttpOnly, SameSite=Strict session cookie.
    let fin = oidc_only(&s, "operator-a", "ff-console-dev").await;
    let t = fin["token"].as_str().unwrap();
    let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
    let key = dev::dev_passkey("operator-a");
    let (cd, ad, id, spki) = dev::passkey_register(&key, "localhost", ORIGIN, &ch);
    let (st, h, _) = raw(
        &s,
        "POST",
        "/api/v1/auth/passkey/register",
        &[("authorization", format!("Bearer {t}"))],
        Some(json!({
        "client_data_json": b64::encode(&cd), "authenticator_data": b64::encode(&ad),
        "credential_id": b64::encode(&id), "public_key": b64::encode(&spki)})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let set = h["set-cookie"].to_str().unwrap().to_string();
    assert!(
        set.starts_with(&format!("ff_session={t};"))
            && set.contains("HttpOnly")
            && set.contains("SameSite=Strict"),
        "{set}"
    );
    let ck = format!("ff_session={t}");

    let (st, _, _) = raw(
        &s,
        "GET",
        "/api/v1/snapshot",
        &[("cookie", ck.clone())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "cookie works for reads");
    // The event stream never ends: check the status and headers only.
    let res = app(s.clone())
        .oneshot(
            Request::builder()
                .uri("/api/v1/stream")
                .header("cookie", ck.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "and for the event stream");
    assert!(res.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let prop = json!({"kind": {"type": "family1_profile", "tenant": 1, "profile": "Strict"}, "activate_in_batches": 10});
    let (st, _, e) = raw(
        &s,
        "POST",
        "/api/v1/proposals",
        &[("cookie", ck.clone())],
        Some(prop.clone()),
    )
    .await;
    assert_eq!(
        (st, e["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("missing x-ff-csrf header"))
    );
    let (st, _, _) = raw(
        &s,
        "POST",
        "/api/v1/proposals",
        &[("cookie", ck.clone()), ("x-ff-csrf", "1".into())],
        Some(prop),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = raw(&s, "GET", "/api/v1/metrics", &[], None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = raw(
        &s,
        "GET",
        "/api/v1/metrics",
        &[("authorization", "Bearer wrong".into())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = raw(
        &s,
        "GET",
        "/api/v1/metrics",
        &[("authorization", "Bearer scrape-token-for-tests-only".into())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // An admin-issued enrollment code is stored hashed.
    let admin = sign_in(&s, "ops-admin").await;
    let (st, code) = call_as(
        &s,
        Some(&admin),
        "POST",
        "/api/v1/auth/enrollment",
        Some(json!({"user": "approver-2"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let code = code["code"].as_str().unwrap().to_string();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        !text.contains(t) && !text.contains(&admin) && !text.contains(&code),
        "no token or code in clear"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Restart: the session still works, the passkey is known, and its counter is enforced.
    drop(s);
    let s2 = ff_console_api::new_state_with(cfg()).unwrap();
    let (st, _) = call_as(&s2, Some(t), "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::OK, "session survived the restart");
    let fin = oidc_only(&s2, "operator-a", "ff-console-dev").await;
    assert_eq!(fin["registered"], true, "passkey survived the restart");
    let pt = fin["token"].as_str().unwrap();
    let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
    let (cd, ad, sig) = dev::passkey_assert(&key, "localhost", ORIGIN, &ch, 7);
    let (st, _) = call_as(
        &s2,
        Some(pt),
        "POST",
        "/api/v1/auth/passkey/assert",
        Some(json!({
        "credential_id": fin["credential_ids"][0], "client_data_json": b64::encode(&cd),
        "authenticator_data": b64::encode(&ad), "signature": b64::encode(&sig)})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    drop(s2);
    let s3 = ff_console_api::new_state_with(cfg()).unwrap();
    let fin = oidc_only(&s3, "operator-a", "ff-console-dev").await;
    let pt = fin["token"].as_str().unwrap();
    let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
    let (cd, ad, sig) = dev::passkey_assert(&key, "localhost", ORIGIN, &ch, 7);
    let (st, e) = call_as(
        &s3,
        Some(pt),
        "POST",
        "/api/v1/auth/passkey/assert",
        Some(json!({
        "credential_id": fin["credential_ids"][0], "client_data_json": b64::encode(&cd),
        "authenticator_data": b64::encode(&ad), "signature": b64::encode(&sig)})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "persisted counter 7 refuses a replayed 7: {e}"
    );

    // Logout clears the cookie and the persisted session.
    let (st, h, _) = raw(
        &s3,
        "POST",
        "/api/v1/auth/logout",
        &[("authorization", format!("Bearer {t}"))],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(h["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    drop(s3);
    let s4 = ff_console_api::new_state_with(cfg()).unwrap();
    let (st, _) = call_as(&s4, Some(t), "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // A damaged state file stops the API from starting instead of forgetting every passkey.
    std::fs::write(&path, b"{not json").unwrap();
    assert!(ff_console_api::new_state_with(cfg()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A-5: in pilot mode the first admin registers with the bootstrap code from configuration;
/// nobody registers without a code, and a code works once.
#[tokio::test]
async fn pilot_bootstrap_enrollment_for_the_first_admin() {
    let code = "bootstrap-code-for-tests-only-0123456789".to_string();
    let cfg = ff_console_api::auth::AuthConfig {
        mode: ff_console_api::auth::Mode::Pilot,
        rp: ff_auth::webauthn::RpConfig {
            rp_id: "console.ff.internal".into(),
            origins: vec!["https://console.ff.internal".into()],
        },
        subjects: [("idp|0001", "ops-admin"), ("idp|0002", "approver-1")]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        secure_cookie: true,
        bootstrap: Some(("ops-admin".into(), code.clone())),
        ..ff_console_api::auth::AuthConfig::dev()
    };
    let s = ff_console_api::new_state_with(cfg).unwrap();
    let origin = "https://console.ff.internal";
    let register = |fin: Value, user: &'static str, code: Option<String>| {
        let s = s.clone();
        async move {
            let t = fin["token"].as_str().unwrap().to_string();
            let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
            let (cd, ad, id, spki) =
                dev::passkey_register(&dev::dev_passkey(user), "console.ff.internal", origin, &ch);
            raw(
                &s,
                "POST",
                "/api/v1/auth/passkey/register",
                &[("authorization", format!("Bearer {t}"))],
                Some(json!({
                "client_data_json": b64::encode(&cd), "authenticator_data": b64::encode(&ad),
                "credential_id": b64::encode(&id), "public_key": b64::encode(&spki),
                "enrollment_code": code})),
            )
            .await
        }
    };
    // An identity the subject map does not know is refused.
    let (_, start) = call(&s, "POST", "/api/v1/auth/oidc/start", None).await;
    let nonce = start["nonce"].as_str().unwrap();
    let tok = dev::dev_id_token(
        "idp|9999",
        "ff-console-dev",
        nonce,
        ff_console_api::auth::now_s(),
    );
    let (st, _) = call(
        &s,
        "POST",
        "/api/v1/auth/oidc/finish",
        Some(json!({"id_token": tok, "nonce": nonce})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = register(
        oidc_only(&s, "idp|0001", "ff-console-dev").await,
        "ops-admin",
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "pilot: no registration without a code"
    );
    let (st, _, _) = register(
        oidc_only(&s, "idp|0002", "ff-console-dev").await,
        "approver-1",
        Some(code.clone()),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "the bootstrap code is for the admin only"
    );
    let (st, h, r) = register(
        oidc_only(&s, "idp|0001", "ff-console-dev").await,
        "ops-admin",
        Some(code.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert!(h["set-cookie"].to_str().unwrap().contains("; Secure"));
    let (st, _, _) = register(
        oidc_only(&s, "idp|0001", "ff-console-dev").await,
        "ops-admin",
        Some(code),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "the code works once");
    let (st, _, _) = raw(&s, "GET", "/api/v1/metrics", &[], None).await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "pilot without a scraper token serves no metrics"
    );
}

/// A provisioning proposal: proposed by an operator, approved by 2 of 3 ops wallets, served as a
/// book record the replicas verify against the ops keys. Only the invite's public key is in it.
#[tokio::test]
async fn provisioning_proposal_becomes_a_verified_book_record() {
    let s = new_state();
    let op = sign_in(&s, "operator-a").await;
    let a1 = sign_in(&s, "approver-1").await;
    let a3 = sign_in(&s, "approver-3").await;
    // ff:synthetic-begin
    let invite = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]);
    // ff:synthetic-end
    let key = invite.verifying_key().to_bytes();
    let hexkey: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let body = |k: &str| {
        json!({"kind": {"type": "provision_account", "tenant": 1, "account": 50,
            "max_order_qty": 1000, "max_notional": 1000000, "max_open_orders": 10,
            "invite_key": k}, "activate_in_batches": 10})
    };
    let (st, _) = call_as(
        &s,
        Some(&op),
        "POST",
        "/api/v1/proposals",
        Some(body("0x12")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "invite key must be 32 bytes");
    let (st, p) = call_as(
        &s,
        Some(&op),
        "POST",
        "/api/v1/proposals",
        Some(body(&hexkey)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let id = p["id"].as_u64().unwrap();
    let (st, e) = call_as(
        &s,
        Some(&op),
        "POST",
        "/api/v1/proposals",
        Some(body(&hexkey)),
    )
    .await;
    assert_eq!(
        (st, e["error"].as_str()),
        (StatusCode::CONFLICT, Some("AccountAlreadyProposed"))
    );
    let uri = format!("/api/v1/proposals/{id}/approve");
    for (t, k) in [(&a1, 0u8), (&a3, 2)] {
        let sig = wallet_sig(&s, t, id, k).await;
        let (st, _) = call_as(&s, Some(t), "POST", &uri, Some(json!({"signature": sig}))).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, _) = call(&s, "GET", "/api/v1/book-records", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "no session");
    let (st, r) = call_as(&s, Some(&op), "GET", "/api/v1/book-records", None).await;
    assert_eq!(st, StatusCode::OK);
    let recs = r["records"].as_array().unwrap();
    assert_eq!(recs.len(), 1, "{r}");
    let rec = &recs[0];
    assert_eq!(rec["proposal_id"], id);
    assert_eq!(rec["provision"]["account"], 50);
    assert_eq!(
        rec["provision"]["invite_key"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        hexkey
    );
    assert_eq!(rec["signatures"].as_array().unwrap().len(), 2);
    // The record the replicas get verifies against the ops keys.
    let c = s.control.lock().unwrap();
    let book = c
        .signed_configs()
        .iter()
        .find_map(ff_control::governance::to_book_record)
        .unwrap();
    let ops = ff_replica::config::OpsKeys {
        keys: (0..3)
            .map(|i| ff_console_api::dev_ops_key(i).verifying_key())
            .collect(),
        threshold: 2,
    };
    assert!(book.verify(&ops));
}

/// Replicas fetch approved records themselves: the feed serves them behind the replica token,
/// the fetcher takes only records signed by the threshold of its own ops keys, keeps a cursor,
/// and refuses a feed that forges or reorders records without moving past them.
#[tokio::test]
async fn replicas_fetch_approved_records_and_trust_only_the_signatures() {
    use ff_config_feed::{wire, FeedConfig, FeedError, Fetcher};
    let token = "synthetic-replica-feed-token"; // ff:synthetic
    let s = ff_console_api::new_state_with(ff_console_api::auth::AuthConfig {
        replica_feed_token: Some(token.into()),
        ..ff_console_api::auth::AuthConfig::dev()
    })
    .unwrap();
    let op = sign_in(&s, "operator-a").await;
    let a1 = sign_in(&s, "approver-1").await;
    let a3 = sign_in(&s, "approver-3").await;
    let invite = ed25519_dalek::SigningKey::from_bytes(&[0x63; 32]); // ff:synthetic
    let hexkey: String = invite
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut ids = Vec::new();
    for account in [51u32, 52] {
        let (st, p) = call_as(
            &s,
            Some(&op),
            "POST",
            "/api/v1/proposals",
            Some(json!({
            "kind": {"type": "provision_account", "tenant": 1, "account": account,
                "max_order_qty": 1000, "max_notional": 1000000, "max_open_orders": 10,
                "invite_key": hexkey}, "activate_in_batches": 10})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{p}");
        ids.push(p["id"].as_u64().unwrap());
    }
    // Only the first is approved so far.
    let uri = format!("/api/v1/proposals/{}/approve", ids[0]);
    for (t, k) in [(&a1, 0u8), (&a3, 2)] {
        let sig = wallet_sig(&s, t, ids[0], k).await;
        let (st, _) = call_as(&s, Some(t), "POST", &uri, Some(json!({"signature": sig}))).await;
        assert_eq!(st, StatusCode::OK);
    }
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let served = app(s.clone());
    tokio::spawn(async move { axum::serve(l, served).await.unwrap() });
    let ops = || ff_replica::config::OpsKeys {
        keys: (0..3)
            .map(|i| ff_console_api::dev_ops_key(i).verifying_key())
            .collect(),
        threshold: 2,
    };
    let fetcher = |url: &str, tok: &str, loopback: bool| {
        Fetcher::new(
            FeedConfig {
                base_url: url.into(),
                token: tok.into(),
                allow_http_loopback: loopback,
            },
            ops(),
        )
    };
    // Plain HTTP only to loopback, and only where allowed (tests).
    assert_eq!(
        fetcher(&base, token, false).err(),
        Some(FeedError::InsecureUrl)
    );
    let mut wrong = fetcher(&base, "not-the-token", true).unwrap();
    assert_eq!(wrong.poll().await, Err(FeedError::Status(401)));
    let mut f = fetcher(&base, token, true).unwrap();
    let got = f.poll().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].proposal_id, ids[0]);
    assert_eq!(f.cursor(), ids[0]);
    assert!(
        f.poll().await.unwrap().is_empty(),
        "nothing new after the cursor"
    );
    // The second proposal is approved later; the next poll brings only it.
    let uri = format!("/api/v1/proposals/{}/approve", ids[1]);
    for (t, k) in [(&a1, 0u8), (&a3, 2)] {
        let sig = wallet_sig(&s, t, ids[1], k).await;
        call_as(&s, Some(t), "POST", &uri, Some(json!({"signature": sig}))).await;
    }
    let later = f.poll().await.unwrap();
    assert_eq!(
        later.iter().map(|r| r.proposal_id).collect::<Vec<_>>(),
        vec![ids[1]]
    );
    // A replica holds what the fetcher delivers, once.
    let mut replica = ff_replica::Replica::new(
        0,
        ff_replica::replica::Config {
            n: 4,
            batch_max: 64,
            t_vc_ns: 20_000_000,
            max_skew_ns: 50_000_000,
            checkpoint_every: 25,
            retain_batches: 200,
        },
        k256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap(),
        Vec::new(),
        ff_soak::genesis_engine(),
    );
    replica.set_ops_keys(ops());
    let all = [got.clone(), later.clone()].concat();
    assert_eq!(ff_config_feed::deliver(&mut replica, all.clone()), 2);
    assert_eq!(replica.config_held(), 2);
    assert_eq!(
        ff_config_feed::deliver(&mut replica, all.clone()),
        2,
        "re-offers replace"
    );
    assert_eq!(replica.config_held(), 2);

    // A lying feed: altered and reordered records are refused, and the cursor does not move.
    let mut altered = all.clone();
    altered[0].provision.limits.max_order_qty += 1;
    let mut reordered = all.clone();
    reordered.reverse();
    for (bad, first_bad) in [(altered, ids[0]), (reordered, ids[0])] {
        let body = wire::encode_feed(&bad);
        let stub = axum::Router::new().route(
            "/api/v1/replica/book-records",
            axum::routing::get(move || {
                let b = body.clone();
                async move { axum::Json(b) }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, stub).await.unwrap() });
        let mut liar = fetcher(&url, token, true).unwrap();
        let e = liar.poll().await.unwrap_err();
        assert!(matches!(e, FeedError::BadRecord(_)), "{e:?}");
        if let FeedError::BadRecord(id) = e {
            assert!(id == first_bad || id == ids[1]);
        }
        assert_eq!(liar.cursor(), 0);
    }
    // A feed that is down: a transport error, cursor unchanged.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let mut down = fetcher(&dead, token, true).unwrap();
    assert!(matches!(down.poll().await, Err(FeedError::Transport(_))));
    assert_eq!(down.cursor(), 0);
    // With a token configured, the feed needs it.
    let (st, _) = call(&s, "GET", "/api/v1/replica/book-records", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "token configured: required");
}
