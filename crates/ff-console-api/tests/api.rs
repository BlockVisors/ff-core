//! Console API: redaction on every response, governed proposal flow end to end, Family 3
//! refused, audit chain verified, credential passport labels.

use axum::body::Body;
use axum::http::{Request, StatusCode};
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
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let res = app(state.clone()).oneshot(req).await.unwrap();
    let st = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn proposal_flow_and_audit() {
    let s = new_state();
    let (st, t) = call(&s, "GET", "/api/v1/tenants", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t["tenants"].as_array().unwrap().len(), 2);
    assert_eq!(t["family3"]["visible"], false);
    // Reference module admitted through a proposal at bootstrap.
    assert_eq!(t["tenants"][0]["modules"]["0"][1], 900);
    // Keys are trade-only.
    assert_eq!(t["tenants"][0]["keys"][0]["scopes"], json!(["Trade"]));

    let (st, p) = call(
        &s,
        "POST",
        "/api/v1/proposals",
        Some(json!({"actor": "operator-a", "kind": {"type": "family1_profile", "tenant": 1, "profile": "Strict"}, "activate_in_batches": 10})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let id = p["id"].as_u64().unwrap();
    let uri = format!("/api/v1/proposals/{id}/approve");
    let (st, _) = call(&s, "POST", &uri, Some(json!({"actor": "operator-a"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (_, a) = call(&s, "POST", &uri, Some(json!({"actor": "approver-1"}))).await;
    assert_eq!(a["status"], "Pending");
    let (_, a) = call(&s, "POST", &uri, Some(json!({"actor": "approver-3"}))).await;
    assert_eq!(a["status"], "Approved");

    let (st, e) = call(
        &s,
        "POST",
        "/api/v1/proposals",
        Some(json!({"actor": "operator-a", "kind": {"type": "family3_params", "tenant": 1}, "activate_in_batches": 10})),
    )
    .await;
    assert_eq!(
        (st, e["error"].as_str()),
        (StatusCode::CONFLICT, Some("Family3ShadowMode"))
    );
    let (st, _) = call(
        &s,
        "POST",
        "/api/v1/proposals",
        Some(json!({"actor": "operator-a", "kind": {"type": "family1_enable", "tenant": 1, "on": false}, "activate_in_batches": 2})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "activation lead enforced");

    let (_, au) = call(&s, "GET", "/api/v1/audit?limit=5", None).await;
    assert_eq!(au["verified"], true);
    assert_eq!(au["entries"][0]["action"], "proposal.approve");
}

#[tokio::test]
async fn credential_passport_and_redacted_snapshot() {
    let s = new_state();
    let (_, c) = call(&s, "GET", "/api/v1/crucible/credentials", None).await;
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
    let (_, v) = call(&s, "GET", "/api/v1/snapshot", None).await;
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
    let uri = format!("/api/v1/exit/path?account={account}&token={token}&domain=1");
    let (st, p) = call(&s, "GET", &uri, None).await;
    assert_eq!(st, StatusCode::OK, "{p}");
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

    // Errors: unknown account, malformed address.
    let other = format!("0x{}", "ab".repeat(20));
    let (st, _) = call(
        &s,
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
