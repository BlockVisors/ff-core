//! P5-6 / H-2 access control: every check the relying party makes, each with the forged or
//! stale input it must refuse.

use ff_auth::dev::{
    dev_id_token, dev_jwks_json, dev_passkey, passkey_assert, passkey_register, sign_jwt,
    DEV_ISSUER, DEV_KID,
};
use ff_auth::oidc::{verify_id_token, Jwks, OidcConfig, OidcError};
use ff_auth::session::{Sessions, Subject};
use ff_auth::webauthn::{verify_assertion, verify_registration, RpConfig, WebAuthnError};
use ff_auth::{account, b64};
use serde_json::json;

const NOW: u64 = 1_764_633_600;

fn cfg() -> OidcConfig {
    OidcConfig {
        issuer: DEV_ISSUER.into(),
        audience: "ff-console".into(),
        skew_s: 60,
        max_age_s: 600,
        alt_issuers: vec![],
        hosted_domain: None,
    }
}

fn claims() -> serde_json::Value {
    json!({"iss": DEV_ISSUER, "aud": "ff-console", "sub": "approver-1", "nonce": "n1", "iat": NOW, "exp": NOW + 300})
}

#[test]
fn oidc_accepts_a_valid_token_and_refuses_each_defect() {
    let jwks = Jwks::parse(&dev_jwks_json()).unwrap();
    let key = ff_auth::dev::dev_idp_key();
    let ok = dev_id_token("approver-1", "ff-console", "n1", NOW);
    let c = verify_id_token(&ok, &jwks, &cfg(), NOW + 10, "n1").unwrap();
    assert_eq!(c.sub, "approver-1");

    let with = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut c = claims();
        f(&mut c);
        sign_jwt(&key, DEV_KID, &c)
    };
    let v = |t: &str| verify_id_token(t, &jwks, &cfg(), NOW + 10, "n1");
    assert_eq!(
        v(&with(&|c| c["iss"] = json!("https://evil.example"))),
        Err(OidcError::WrongIssuer)
    );
    assert_eq!(
        v(&with(&|c| c["aud"] = json!("other-client"))),
        Err(OidcError::WrongAudience)
    );
    assert_eq!(
        v(&with(&|c| c["aud"] = json!(["other", "ff-console"]))),
        Err(OidcError::WrongAudience),
        "multi-aud needs azp"
    );
    assert!(v(&with(&|c| {
        c["aud"] = json!(["other", "ff-console"]);
        c["azp"] = json!("ff-console");
    }))
    .is_ok());
    assert_eq!(
        v(&with(&|c| c["nonce"] = json!("n2"))),
        Err(OidcError::NonceMismatch)
    );
    assert_eq!(
        v(&with(&|c| {
            c.as_object_mut().unwrap().remove("nonce");
        })),
        Err(OidcError::NonceMismatch)
    );
    assert_eq!(
        v(&with(&|c| c["exp"] = json!(NOW - 100))),
        Err(OidcError::Expired)
    );
    assert_eq!(
        v(&with(&|c| c["iat"] = json!(NOW + 3600))),
        Err(OidcError::NotYetValid)
    );
    assert_eq!(
        v(&with(&|c| c["nbf"] = json!(NOW + 3600))),
        Err(OidcError::NotYetValid)
    );
    assert_eq!(
        v(&with(&|c| {
            c["iat"] = json!(NOW - 7200);
            c["exp"] = json!(NOW + 300);
        })),
        Err(OidcError::TooOld)
    );

    // Forged with another key under the same kid; payload swapped after signing.
    let other = p256::ecdsa::SigningKey::from_slice(&[0x2e; 32]).unwrap();
    assert_eq!(
        v(&sign_jwt(&other, DEV_KID, &claims())),
        Err(OidcError::BadSignature)
    );
    let parts: Vec<&str> = ok.split('.').collect();
    let mut c = claims();
    c["sub"] = json!("ops-admin");
    let swapped = format!(
        "{}.{}.{}",
        parts[0],
        b64::encode(c.to_string().as_bytes()),
        parts[2]
    );
    assert_eq!(v(&swapped), Err(OidcError::BadSignature));
    assert_eq!(
        v(&sign_jwt(&key, "unknown-kid", &claims())),
        Err(OidcError::UnknownKey)
    );
    // alg none and HS256 (key confusion) are refused outright.
    for alg in ["none", "HS256"] {
        let h = b64::encode(json!({"alg": alg, "kid": DEV_KID}).to_string().as_bytes());
        let t = format!("{h}.{}.{}", parts[1], parts[2]);
        assert_eq!(v(&t), Err(OidcError::UnsupportedAlg), "{alg}");
    }
    assert_eq!(v("a.b"), Err(OidcError::Malformed));
}

#[test]
fn oidc_rs256_with_a_provider_rsa_key() {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::traits::PublicKeyParts;
    let sk = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
    let pk = sk.to_public_key();
    let jwks = Jwks::parse(
        &json!({"keys": [{"kty": "RSA", "kid": "r1", "use": "sig",
        "n": b64::encode(&pk.n().to_bytes_be()), "e": b64::encode(&pk.e().to_bytes_be())}]})
        .to_string(),
    )
    .unwrap();
    let h = b64::encode(json!({"alg": "RS256", "kid": "r1"}).to_string().as_bytes());
    let p = b64::encode(claims().to_string().as_bytes());
    let sig = SigningKey::<sha2::Sha256>::new(sk).sign(format!("{h}.{p}").as_bytes());
    let t = format!("{h}.{p}.{}", b64::encode(&sig.to_bytes()));
    assert_eq!(
        verify_id_token(&t, &jwks, &cfg(), NOW, "n1").unwrap().sub,
        "approver-1"
    );
    // An ES256 header against an RSA key does not verify.
    let h2 = b64::encode(json!({"alg": "ES256", "kid": "r1"}).to_string().as_bytes());
    assert_eq!(
        verify_id_token(
            &format!("{h2}.{p}.{}", b64::encode(&[0; 64])),
            &jwks,
            &cfg(),
            NOW,
            "n1"
        ),
        Err(OidcError::BadSignature)
    );
    // Short RSA keys are not accepted into the key set.
    assert!(Jwks::parse(
        &json!({"keys": [{"kty": "RSA", "n": b64::encode(&[0xff; 128]), "e": "AQAB"}]}).to_string()
    )
    .is_err());
}

fn rp() -> RpConfig {
    RpConfig {
        rp_id: "console.ff.internal".into(),
        origins: vec!["https://console.ff.internal".into()],
    }
}

#[test]
fn webauthn_register_then_assert_and_refuse_each_defect() {
    let rp = rp();
    let k = dev_passkey("approver-1");
    let ch = [7u8; 32];
    let (cd, ad, id, spki) = passkey_register(&k, &rp.rp_id, &rp.origins[0], &ch);
    let reg = |cd: &[u8], ad: &[u8], id: &[u8]| {
        verify_registration(&rp, &ch, "approver-1", cd, ad, id, &spki)
    };
    let mut cred = reg(&cd, &ad, &id).unwrap();
    assert_eq!(
        reg(&cd, &ad, &[1, 2, 3]),
        Err(WebAuthnError::CredentialMismatch)
    );
    let (cd2, ..) = passkey_register(&k, &rp.rp_id, "https://evil.example", &ch);
    assert_eq!(reg(&cd2, &ad, &id), Err(WebAuthnError::WrongOrigin));
    let (_, ad2, ..) = passkey_register(&k, "evil.example", &rp.origins[0], &ch);
    assert_eq!(reg(&cd, &ad2, &id), Err(WebAuthnError::WrongRp));
    assert_eq!(
        verify_registration(&rp, &[8; 32], "approver-1", &cd, &ad, &id, &spki),
        Err(WebAuthnError::ChallengeMismatch)
    );

    let ch2 = [9u8; 32];
    let (cd, ad, sig) = passkey_assert(&k, &rp.rp_id, &rp.origins[0], &ch2, 0);
    // A registration response is not an assertion.
    let (rcd, ..) = passkey_register(&k, &rp.rp_id, &rp.origins[0], &ch2);
    assert_eq!(
        verify_assertion(&rp, &ch2, &mut cred.clone(), &rcd, &ad, &sig),
        Err(WebAuthnError::WrongType)
    );
    verify_assertion(&rp, &ch2, &mut cred, &cd, &ad, &sig).unwrap();

    // Counting authenticator: must increase.
    let (cd, ad, sig) = passkey_assert(&k, &rp.rp_id, &rp.origins[0], &ch2, 5);
    verify_assertion(&rp, &ch2, &mut cred, &cd, &ad, &sig).unwrap();
    assert_eq!(cred.sign_count, 5);
    let (cd, ad, sig) = passkey_assert(&k, &rp.rp_id, &rp.origins[0], &ch2, 5);
    assert_eq!(
        verify_assertion(&rp, &ch2, &mut cred, &cd, &ad, &sig),
        Err(WebAuthnError::CounterRegressed)
    );

    // Another key, a flipped flag, a cross-origin frame.
    let (cd, ad, sig) = passkey_assert(
        &dev_passkey("approver-2"),
        &rp.rp_id,
        &rp.origins[0],
        &ch2,
        9,
    );
    assert_eq!(
        verify_assertion(&rp, &ch2, &mut cred, &cd, &ad, &sig),
        Err(WebAuthnError::BadSignature)
    );
    let (cd, mut ad, sig) = passkey_assert(&k, &rp.rp_id, &rp.origins[0], &ch2, 9);
    ad[32] &= !0x04;
    assert_eq!(
        verify_assertion(&rp, &ch2, &mut cred, &cd, &ad, &sig),
        Err(WebAuthnError::UserNotVerified)
    );
    let cd = json!({"type": "webauthn.get", "challenge": b64::encode(&ch2), "origin": rp.origins[0], "crossOrigin": true}).to_string();
    let (_, ad, sig) = passkey_assert(&k, &rp.rp_id, &rp.origins[0], &ch2, 9);
    assert_eq!(
        verify_assertion(&rp, &ch2, &mut cred, cd.as_bytes(), &ad, &sig),
        Err(WebAuthnError::CrossOrigin)
    );
}

#[test]
fn account_session_signature_binds_account_and_challenge() {
    let k = k256::ecdsa::SigningKey::from_slice(&[0x31; 32]).unwrap();
    let a = ff_settle::eth::address_of(k.verifying_key());
    let mut other = a;
    other[0] ^= 1;
    let d = account::challenge_digest(
        31_337,
        "https://console.ff.internal",
        &a,
        &[3; 32],
        NOW + 300,
    );
    let sig = ff_settle::eth::sign_recoverable(&k, &d);
    let mut sig01 = sig;
    sig01[64] -= 27;
    assert!(account::verify(&d, &sig01, &a), "v as 0/1 is accepted");
    assert!(
        !account::verify(&ff_settle::eth::eip191(&d), &sig, &a),
        "a personal_sign over the digest is not an EIP-712 signature"
    );
    assert!(account::verify(&d, &sig, &a));
    assert!(!account::verify(&d, &sig, &other));
    let d2 = account::challenge_digest(
        31_337,
        "https://console.ff.internal",
        &a,
        &[4; 32],
        NOW + 300,
    );
    assert!(
        !account::verify(&d2, &sig, &a),
        "a signature answers one challenge only"
    );
}

#[test]
fn nonces_and_challenges_are_single_use_and_expire() {
    let mut s = Sessions::default();
    let (n, exp) = s.new_nonce(NOW, None).unwrap();
    assert!(
        !s.take_nonce(&n, NOW, Some([1; 20])),
        "bound value must match"
    );
    assert!(s.take_nonce(&n, NOW, None));
    assert!(!s.take_nonce(&n, NOW, None), "single use");
    let (n, _) = s.new_nonce(NOW, None).unwrap();
    assert!(!s.take_nonce(&n, exp + 1, None), "expired");

    let t = s.open(Subject::Console("approver-1".into()), NOW, true, false);
    assert!(
        !s.get(&t, NOW).unwrap().complete(),
        "OIDC alone is not a usable session"
    );
    assert!(
        s.get(&t, NOW + ff_auth::session::PENDING_TTL_S + 1)
            .is_none(),
        "pending sessions are short"
    );
    let c = s.issue_challenge(&t, NOW).unwrap();
    assert_eq!(s.take_challenge(&t, NOW), Some(c));
    assert_eq!(s.take_challenge(&t, NOW), None, "challenge single use");
    assert!(s.passkey_done(&t, NOW).unwrap().complete());
    assert!(
        s.get(&t, NOW + 3600).is_some(),
        "full lifetime after both factors"
    );
    // Export holds token hashes only, and restores into a working store.
    let pending = s.open(Subject::Console("approver-2".into()), NOW, true, false);
    let exported = s.export(NOW);
    assert_eq!(exported.len(), 1, "pending sessions are not persisted");
    assert!(!serde_json::to_string(&exported)
        .unwrap()
        .contains(&ff_auth::session::token_hex(&t)));
    let mut restored = Sessions::default();
    restored.import(exported, NOW);
    assert!(restored.get(&t, NOW).unwrap().complete());
    assert!(restored.get(&pending, NOW).is_none());
    s.close(&t);
    assert!(s.get(&t, NOW).is_none());
}

/// A-2 (Google Workspace): the `hd` claim must name the organisation's domain when one is
/// configured, and Google's scheme-less issuer spelling is accepted only when listed.
#[test]
fn workspace_domain_and_issuer_spellings() {
    let jwks = Jwks::parse(&dev_jwks_json()).unwrap();
    let key = ff_auth::dev::dev_idp_key();
    let mut c = cfg();
    c.hosted_domain = Some("example.test".into());
    let tok = |extra: serde_json::Value| {
        let mut v = claims();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        ff_auth::dev::sign_jwt(&key, DEV_KID, &v)
    };
    let ok = verify_id_token(&tok(json!({"hd": "example.test"})), &jwks, &c, NOW, "n1").unwrap();
    assert_eq!(ok.hd.as_deref(), Some("example.test"));
    for bad in [
        json!({}),
        json!({"hd": "other.test"}),
        json!({"hd": "Example.test"}),
    ] {
        assert_eq!(
            verify_id_token(&tok(bad), &jwks, &c, NOW, "n1"),
            Err(OidcError::WrongDomain)
        );
    }
    let alt = tok(json!({"hd": "example.test", "iss": "accounts.example.test"}));
    assert_eq!(
        verify_id_token(&alt, &jwks, &c, NOW, "n1"),
        Err(OidcError::WrongIssuer)
    );
    c.alt_issuers = vec!["accounts.example.test".into()];
    assert!(verify_id_token(&alt, &jwks, &c, NOW, "n1").is_ok());
}

#[test]
fn pkce_authorize_url_and_discovery() {
    use ff_auth::oidc::{
        authorize_url, pkce_challenge, AuthorizeRequest, Discovery, DiscoveryError,
    };
    // RFC 7636 appendix B.
    assert_eq!(
        pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let u = authorize_url(
        "https://idp.example.test/auth",
        &AuthorizeRequest {
            client_id: "c1",
            redirect_uri: "https://console.example.test/signin/callback",
            state: "s1",
            nonce: "n/1",
            code_challenge: "ch",
            hosted_domain: Some("example.test"),
        },
    );
    assert_eq!(
        u,
        "https://idp.example.test/auth?response_type=code&client_id=c1&redirect_uri=https%3A%2F%2Fconsole.example.test%2Fsignin%2Fcallback&scope=openid%20email&state=s1&nonce=n%2F1&code_challenge=ch&code_challenge_method=S256&hd=example.test"
    );
    let doc = |iss: &str, tok: &str| {
        json!({"issuer": iss, "authorization_endpoint": "https://idp.example.test/auth",
               "token_endpoint": tok, "jwks_uri": "https://idp.example.test/jwks"})
        .to_string()
    };
    let iss = "https://idp.example.test";
    let d = Discovery::parse(&doc(iss, "https://idp.example.test/token"), iss, false).unwrap();
    assert_eq!(d.jwks_uri, "https://idp.example.test/jwks");
    assert_eq!(
        Discovery::parse(
            &doc("https://evil.test", "https://idp.example.test/token"),
            iss,
            false
        ),
        Err(DiscoveryError::IssuerMismatch)
    );
    assert_eq!(
        Discovery::parse(&doc(iss, "http://idp.example.test/token"), iss, false),
        Err(DiscoveryError::NotHttps("token_endpoint"))
    );
    assert_eq!(
        Discovery::parse(&doc(iss, "http://127.0.0.1:9/token"), iss, false),
        Err(DiscoveryError::NotHttps("token_endpoint")),
        "loopback http only for the tests' stand-in provider"
    );
    assert!(Discovery::parse(&doc(iss, "http://127.0.0.1:9/token"), iss, true).is_ok());
}

/// Signing keys: refreshed hourly, early (at most every 5 minutes) for a key not yet held,
/// and the last good keys survive a failed fetch.
#[test]
fn signing_key_refresh_policy() {
    use ff_auth::oidc::{KeyAction, KeyCache, KEY_FORCE_MIN_S, KEY_REFRESH_S};
    let jwks = Jwks::parse(&dev_jwks_json()).unwrap();
    let mut k = KeyCache::default();
    assert_eq!(
        k.action(Some(DEV_KID), NOW),
        KeyAction::Refresh,
        "nothing cached"
    );
    k.record(KeyAction::Refresh, Err(()), NOW);
    assert!(k.jwks().is_none());
    assert_eq!(k.action(Some(DEV_KID), NOW), KeyAction::Refresh);
    k.record(KeyAction::Refresh, Ok(jwks.clone()), NOW);
    assert_eq!(k.action(Some(DEV_KID), NOW + 10), KeyAction::UseCached);
    // A token signed with a key the cache does not hold: one early fetch, then rate limited.
    assert_eq!(k.action(Some("rolled"), NOW + 10), KeyAction::ForceRefresh);
    k.record(KeyAction::ForceRefresh, Err(()), NOW + 10);
    assert!(
        k.jwks().is_some(),
        "a failed fetch keeps the last good keys"
    );
    assert_eq!(k.action(Some("rolled"), NOW + 20), KeyAction::UseCached);
    assert_eq!(
        k.action(Some("rolled"), NOW + 10 + KEY_FORCE_MIN_S),
        KeyAction::ForceRefresh
    );
    // On schedule.
    assert_eq!(
        k.action(Some(DEV_KID), NOW + KEY_REFRESH_S),
        KeyAction::Refresh
    );
    k.record(KeyAction::Refresh, Err(()), NOW + KEY_REFRESH_S);
    assert!(k.jwks().is_some());
}
