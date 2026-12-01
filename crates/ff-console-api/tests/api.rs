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
    let (_, v) = call(&s, "GET", "/api/v1/snapshot", None).await;
    assert!(v["firewall"].get("f_max_q16").is_none());
    assert_eq!(v["neighborhood"]["n"], 4);
    assert!(v["settlement"]["windows"].as_array().is_some());
}
