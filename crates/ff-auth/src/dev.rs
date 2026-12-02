//! Dev-only stand-ins: a synthetic identity provider and a software passkey. The console API
//! enables them only in dev mode; the pilot configuration has neither.

use crate::b64;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

// ff:synthetic-begin: synthetic dev identity-provider and passkey keys.
pub fn dev_idp_key() -> SigningKey {
    SigningKey::from_slice(&[0x1d; 32]).expect("valid scalar")
}

pub fn dev_passkey(user: &str) -> SigningKey {
    let d = Sha256::digest([b"ff-dev-passkey/".as_slice(), user.as_bytes()].concat());
    SigningKey::from_slice(&d).expect("valid scalar")
}
// ff:synthetic-end

pub const DEV_ISSUER: &str = "http://127.0.0.1:7341/dev/idp";
pub const DEV_KID: &str = "dev-idp-1";

/// The dev provider's JWKS document.
pub fn dev_jwks_json() -> String {
    let p = dev_idp_key().verifying_key().to_encoded_point(false);
    json!({"keys": [{
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": DEV_KID,
        "x": b64::encode(p.x().expect("x")), "y": b64::encode(p.y().expect("y")),
    }]})
    .to_string()
}

/// Sign arbitrary claims as an ES256 JWT with `key` (tests also use this to forge tokens).
pub fn sign_jwt(key: &SigningKey, kid: &str, claims: &Value) -> String {
    let h = b64::encode(
        json!({"alg": "ES256", "typ": "JWT", "kid": kid})
            .to_string()
            .as_bytes(),
    );
    let p = b64::encode(claims.to_string().as_bytes());
    let sig: Signature = key.sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", b64::encode(&sig.to_bytes()))
}

/// What the dev provider returns for `user` after "signing in".
pub fn dev_id_token(user: &str, audience: &str, nonce: &str, now_s: u64) -> String {
    sign_jwt(
        &dev_idp_key(),
        DEV_KID,
        &json!({"iss": DEV_ISSUER, "aud": audience, "sub": user, "nonce": nonce,
                "iat": now_s, "exp": now_s + 300}),
    )
}

/// Software authenticator output for registration: (clientDataJSON, authenticatorData,
/// credential id, SubjectPublicKeyInfo DER).
pub fn passkey_register(
    key: &SigningKey,
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let cred_id =
        Sha256::digest(key.verifying_key().to_encoded_point(true).as_bytes())[..16].to_vec();
    let cd =
        json!({"type": "webauthn.create", "challenge": b64::encode(challenge), "origin": origin})
            .to_string()
            .into_bytes();
    let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
    ad.push(0x01 | 0x04 | 0x40);
    ad.extend_from_slice(&0u32.to_be_bytes());
    ad.extend_from_slice(&[0u8; 16]);
    ad.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    ad.extend_from_slice(&cred_id);
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .expect("spki")
        .as_bytes()
        .to_vec();
    (cd, ad, cred_id, spki)
}

/// Software authenticator output for an assertion: (clientDataJSON, authenticatorData,
/// DER signature).
pub fn passkey_assert(
    key: &SigningKey,
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
    counter: u32,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let cd = json!({"type": "webauthn.get", "challenge": b64::encode(challenge), "origin": origin})
        .to_string()
        .into_bytes();
    let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
    ad.push(0x01 | 0x04);
    ad.extend_from_slice(&counter.to_be_bytes());
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(&cd));
    let sig: Signature = key.sign(&msg);
    (cd, ad, sig.to_der().as_bytes().to_vec())
}
