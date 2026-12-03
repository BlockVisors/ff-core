//! A-2: sign-in with the authorization-code flow and PKCE, against the dev provider and against
//! a local stand-in for Google (discovery, rotating signing keys, token endpoint) reached over
//! real HTTP on 127.0.0.1. Nothing here talks to Google.

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ff_auth::{b64, dev, oidc};
use ff_console_api::auth::{AuthConfig, Mode};
use ff_console_api::oidc_client::{Remote, RemoteConfig};
use http_body_util::BodyExt;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Resp = (StatusCode, HashMap<String, String>, Value);

async fn req(
    s: &ff_console_api::Shared,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> Resp {
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    let r = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    let res = ff_console_api::app(s.clone()).oneshot(r).await.unwrap();
    let st = res.status();
    let h = res
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (st, h, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn query(url: &str) -> HashMap<String, String> {
    let q = url.split_once('?').map_or("", |(_, q)| q);
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (unpct(k), unpct(v)))
        .collect()
}

fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                o.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
            }
            b'+' => {
                o.push(b' ');
                i += 1;
            }
            c => {
                o.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(o).unwrap()
}

/// The `ff_oidc` binding cookie from `oidc/start`, as the browser would send it back.
fn login_cookie(h: &HashMap<String, String>) -> String {
    let c = &h["set-cookie"];
    assert!(c.contains("HttpOnly") && c.contains("SameSite=Lax"), "{c}");
    c.split(';').next().unwrap().to_string()
}

// ------------------------------------------------------------------ dev provider

#[tokio::test]
async fn dev_code_flow_binds_the_browser_and_checks_pkce() {
    let s = ff_console_api::new_state_with(AuthConfig::dev()).unwrap();
    let start = |s: ff_console_api::Shared| async move {
        let (st, h, v) = req(&s, "POST", "/api/v1/auth/oidc/start", &[], None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        (
            login_cookie(&h),
            v["authorize_url"].as_str().unwrap().to_string(),
        )
    };
    let authorize = |s: ff_console_api::Shared, url: String| async move {
        let (st, h, _) = req(&s, "GET", &format!("{url}&user=operator-a"), &[], None).await;
        assert_eq!(st, StatusCode::FOUND);
        let q = query(&h["location"]);
        assert!(h["location"].starts_with("/signin/callback?"));
        (q["code"].clone(), q["state"].clone())
    };
    let finish = |s: ff_console_api::Shared,
                  cookie: Option<String>,
                  code: String,
                  state: String| async move {
        let hs: Vec<(&str, String)> = cookie.into_iter().map(|c| ("cookie", c)).collect();
        req(
            &s,
            "POST",
            "/api/v1/auth/oidc/finish",
            &hs,
            Some(json!({"code": code, "state": state})),
        )
        .await
    };

    let (cookie, url) = start(s.clone()).await;
    assert!(url.starts_with("/dev/idp/authorize?response_type=code&client_id=ff-console-dev"));
    let q = query(&url);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["scope"], "openid email");
    let (code, state) = authorize(s.clone(), url.clone()).await;
    // Without the binding cookie (another browser), and with another attempt's cookie: refused.
    let (other_cookie, _) = start(s.clone()).await;
    let (st, _, _) = finish(s.clone(), Some(other_cookie), code.clone(), state.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // The attempt is spent by that refusal; a fresh one completes.
    let (_cookie2, url2) = start(s.clone()).await;
    let (code2, state2) = authorize(s.clone(), url2).await;
    let (st, _, _) = finish(s.clone(), None, code2.clone(), state2.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "no binding cookie");
    let _ = (cookie, code);

    let (cookie3, url3) = start(s.clone()).await;
    let (code3, state3) = authorize(s.clone(), url3).await;
    let (st, h, v) = finish(
        s.clone(),
        Some(cookie3.clone()),
        code3.clone(),
        state3.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["user"], "operator-a");
    assert!(
        h["set-cookie"].starts_with("ff_oidc=;"),
        "binding cookie cleared"
    );
    let (st, _, _) = finish(s.clone(), Some(cookie3), code3, state3).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "state and code are single use"
    );

    // A code issued for another PKCE challenge does not redeem with this attempt's verifier.
    let (cookie4, url4) = start(s.clone()).await;
    let tampered = url4.replace(
        &format!("code_challenge={}", query(&url4)["code_challenge"]),
        &format!(
            "code_challenge={}",
            oidc::pkce_challenge("someone-elses-verifier")
        ),
    );
    let (code4, state4) = authorize(s.clone(), tampered).await;
    let (st, _, v) = finish(s.clone(), Some(cookie4), code4, state4).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert!(v.to_string().contains("PKCE"), "{v}");

    // The dev provider only redirects to the configured callback.
    let (_, url5) = start(s.clone()).await;
    let evil = url5.replace("%2Fsignin%2Fcallback", "https%3A%2F%2Fevil.example%2Fcb");
    let (st, _, _) = req(&s, "GET", &format!("{evil}&user=operator-a"), &[], None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------------ stand-in for Google

// ff:synthetic-begin: synthetic provider signing keys for the stand-in.
fn provider_key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[0x40 + i; 32]).unwrap()
}
// ff:synthetic-end

fn jwk(i: u8) -> Value {
    let p = provider_key(i).verifying_key().to_encoded_point(false);
    json!({"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": format!("k{i}"),
           "x": b64::encode(p.x().unwrap()), "y": b64::encode(p.y().unwrap())})
}

#[derive(Default)]
struct Provider {
    base: String,
    /// Key currently signing (and published, with the previous one).
    key: u8,
    jwks_hits: u32,
    /// code -> (sub, hd, nonce, code_challenge)
    codes: HashMap<String, (String, Option<String>, String, String)>,
}

type P = Arc<Mutex<Provider>>;

const CLIENT_ID: &str = "client-1.apps.example.test";
const CLIENT_SECRET: &str = "stand-in-client-secret";
const REDIRECT: &str = "https://console.example.test/signin/callback";

async fn discovery(State(p): State<P>) -> Json<Value> {
    let b = p.lock().unwrap().base.clone();
    Json(
        json!({"issuer": b, "authorization_endpoint": format!("{b}/auth"),
                "token_endpoint": format!("{b}/token"), "jwks_uri": format!("{b}/jwks")}),
    )
}

async fn jwks(State(p): State<P>) -> Json<Value> {
    let mut g = p.lock().unwrap();
    g.jwks_hits += 1;
    let k = g.key;
    let keys = if k > 1 {
        vec![jwk(k), jwk(k - 1)]
    } else {
        vec![jwk(k)]
    };
    Json(json!({ "keys": keys }))
}

async fn token(State(p): State<P>, body: String) -> (StatusCode, Json<Value>) {
    let f: HashMap<String, String> = query(&format!("?{body}"));
    let mut g = p.lock().unwrap();
    let err = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": e})));
    if f.get("client_id").map(String::as_str) != Some(CLIENT_ID)
        || f.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET)
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        );
    }
    if f.get("grant_type").map(String::as_str) != Some("authorization_code")
        || f.get("redirect_uri").map(String::as_str) != Some(REDIRECT)
    {
        return err("invalid_request");
    }
    let Some((sub, hd, nonce, ch)) = g.codes.remove(f.get("code").map_or("", String::as_str))
    else {
        return err("invalid_grant");
    };
    if oidc::pkce_challenge(f.get("code_verifier").map_or("", String::as_str)) != ch {
        return err("invalid_grant");
    }
    let now = ff_console_api::auth::now_s();
    let mut c = json!({"iss": "accounts.google.com", "aud": CLIENT_ID, "azp": CLIENT_ID,
                       "sub": sub, "nonce": nonce, "iat": now, "exp": now + 3600,
                       "email_verified": true});
    if let Some(hd) = hd {
        c["hd"] = json!(hd);
    }
    let k = g.key;
    let id_token = dev::sign_jwt(&provider_key(k), &format!("k{k}"), &c);
    (
        StatusCode::OK,
        Json(json!({"id_token": id_token, "access_token": "unused"})),
    )
}

async fn stand_in() -> P {
    let p: P = Arc::new(Mutex::new(Provider {
        key: 1,
        ..Provider::default()
    }));
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(p.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    p.lock().unwrap().base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    p
}

fn pilot(p: &P, bootstrap: &str) -> AuthConfig {
    let base = p.lock().unwrap().base.clone();
    let remote = Remote::new(RemoteConfig {
        issuer: base.clone(),
        client_id: CLIENT_ID.into(),
        client_secret: CLIENT_SECRET.into(),
        pinned_jwks: None,
        allow_http_loopback: true,
    })
    .unwrap();
    let mut cfg = AuthConfig {
        mode: Mode::Pilot,
        rp: ff_auth::webauthn::RpConfig {
            rp_id: "console.example.test".into(),
            origins: vec!["https://console.example.test".into()],
        },
        subjects: [("g-1001", "ops-admin"), ("g-1002", "approver-1")]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        secure_cookie: true,
        bootstrap: Some(("ops-admin".into(), bootstrap.into())),
        redirect_uri: REDIRECT.into(),
        remote: Some(Arc::new(remote)),
        ..AuthConfig::dev()
    };
    cfg.oidc.issuer = base;
    cfg.oidc.audience = CLIENT_ID.into();
    cfg.oidc.alt_issuers = vec!["accounts.google.com".into()];
    cfg.oidc.hosted_domain = Some("example.test".into());
    cfg
}

/// One sign-in through the stand-in: start, the provider's consent (simulated by issuing a
/// code for `sub`), then finish. Returns finish's response.
async fn google_sign_in(s: &ff_console_api::Shared, p: &P, sub: &str, hd: Option<&str>) -> Resp {
    let (st, h, v) = req(s, "POST", "/api/v1/auth/oidc/start", &[], None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let cookie = login_cookie(&h);
    assert!(cookie.len() > 20);
    assert!(h["set-cookie"].contains("; Secure"));
    let url = v["authorize_url"].as_str().unwrap();
    let base = p.lock().unwrap().base.clone();
    assert!(
        url.starts_with(&format!("{base}/auth?response_type=code")),
        "{url}"
    );
    let q = query(url);
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["redirect_uri"], REDIRECT);
    assert_eq!(q["hd"], "example.test");
    assert_eq!(q["code_challenge_method"], "S256");
    let code = b64::encode(&ff_auth::session::random32());
    p.lock().unwrap().codes.insert(
        code.clone(),
        (
            sub.into(),
            hd.map(String::from),
            q["nonce"].clone(),
            q["code_challenge"].clone(),
        ),
    );
    req(
        s,
        "POST",
        "/api/v1/auth/oidc/finish",
        &[("cookie", cookie)],
        Some(json!({"code": code, "state": q["state"]})),
    )
    .await
}

#[tokio::test]
async fn google_workspace_sign_in_with_rotating_keys() {
    let p = stand_in().await;
    let boot = "bootstrap-code-for-tests-only-0123456789";
    let s = ff_console_api::new_state_with(pilot(&p, boot)).unwrap();

    // The admin signs in with Google, then registers a passkey with the bootstrap code.
    let (st, _, fin) = google_sign_in(&s, &p, "g-1001", Some("example.test")).await;
    assert_eq!(st, StatusCode::OK, "{fin}");
    assert_eq!(fin["user"], "ops-admin");
    assert_eq!(p.lock().unwrap().jwks_hits, 1, "keys fetched once");
    let t = fin["token"].as_str().unwrap();
    let ch = b64::decode(fin["challenge"].as_str().unwrap()).unwrap();
    let (cd, ad, id, spki) = dev::passkey_register(
        &dev::dev_passkey("ops-admin"),
        "console.example.test",
        "https://console.example.test",
        &ch,
    );
    let (st, _, r) = req(
        &s,
        "POST",
        "/api/v1/auth/passkey/register",
        &[("authorization", format!("Bearer {t}"))],
        Some(
            json!({"client_data_json": b64::encode(&cd), "authenticator_data": b64::encode(&ad),
                    "credential_id": b64::encode(&id), "public_key": b64::encode(&spki),
                    "enrollment_code": boot}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");

    // A personal Google account (no hd) or another organisation's account is refused.
    let (st, _, v) = google_sign_in(&s, &p, "g-1001", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert!(v.to_string().contains("WrongDomain"), "{v}");
    let (st, _, _) = google_sign_in(&s, &p, "g-1001", Some("other.test")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // A Workspace account the subject map does not list: refused, and told which subject to add.
    let (st, _, v) = google_sign_in(&s, &p, "g-7777", Some("example.test")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(v.to_string().contains("g-7777"), "{v}");
    assert_eq!(p.lock().unwrap().jwks_hits, 1, "cached keys reused");

    // Google rolls its key: the next sign-in fetches the new keys once and succeeds.
    p.lock().unwrap().key = 2;
    let (st, _, v) = google_sign_in(&s, &p, "g-1002", Some("example.test")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(p.lock().unwrap().jwks_hits, 2);
    // Another roll within 5 minutes: no second early fetch, so that sign-in is refused until
    // the rate limit allows a fetch (the hourly refresh, or 5 minutes later).
    p.lock().unwrap().key = 3;
    let (st, _, v) = google_sign_in(&s, &p, "g-1002", Some("example.test")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert!(v.to_string().contains("UnknownKey"), "{v}");
    assert_eq!(p.lock().unwrap().jwks_hits, 2);

    // With the network provider, the browser cannot hand over an ID token directly.
    let (_, _, start) = req(&s, "POST", "/api/v1/auth/oidc/start", &[], None).await;
    let tok = dev::dev_id_token("g-1001", CLIENT_ID, start["nonce"].as_str().unwrap(), 0);
    let (st, _, _) = req(
        &s,
        "POST",
        "/api/v1/auth/oidc/finish",
        &[],
        Some(json!({"id_token": tok, "nonce": start["nonce"]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Nor can it use the dev provider.
    let (st, _, _) = req(&s, "GET", "/dev/idp/authorize?client_id=x", &[], None).await;
    assert_ne!(st, StatusCode::FOUND);
}

#[tokio::test]
async fn a_wrong_client_secret_or_unreachable_provider_fails_closed() {
    let p = stand_in().await;
    let mut cfg = pilot(&p, "bootstrap-code-for-tests-only-0123456789");
    let base = p.lock().unwrap().base.clone();
    cfg.remote = Some(Arc::new(
        Remote::new(RemoteConfig {
            issuer: base,
            client_id: CLIENT_ID.into(),
            client_secret: "wrong".into(),
            pinned_jwks: None,
            allow_http_loopback: true,
        })
        .unwrap(),
    ));
    let s = ff_console_api::new_state_with(cfg).unwrap();
    let (st, _, v) = google_sign_in(&s, &p, "g-1001", Some("example.test")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert!(
        !v.to_string().contains("wrong"),
        "no secret in the error: {v}"
    );

    // An issuer nobody answers on: start says the provider is unavailable.
    let dead = Remote::new(RemoteConfig {
        issuer: "http://127.0.0.1:9".into(),
        client_id: CLIENT_ID.into(),
        client_secret: CLIENT_SECRET.into(),
        pinned_jwks: None,
        allow_http_loopback: true,
    })
    .unwrap();
    let mut cfg = pilot(&p, "bootstrap-code-for-tests-only-0123456789");
    cfg.remote = Some(Arc::new(dead));
    let s = ff_console_api::new_state_with(cfg).unwrap();
    let (st, _, _) = req(&s, "POST", "/api/v1/auth/oidc/start", &[], None).await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    // Plain HTTP to anything but loopback is refused at configuration.
    assert!(Remote::new(RemoteConfig {
        issuer: "http://accounts.example.test".into(),
        client_id: CLIENT_ID.into(),
        client_secret: CLIENT_SECRET.into(),
        pinned_jwks: None,
        allow_http_loopback: false,
    })
    .is_err());
}
