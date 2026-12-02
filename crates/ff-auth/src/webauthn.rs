//! WebAuthn (passkey / hardware key) ceremonies, relying-party side, ES256 credentials only.
//!
//! Registration takes the public key the browser exposes through
//! `AuthenticatorAttestationResponse.getPublicKey()` (SubjectPublicKeyInfo DER) and
//! `getAuthenticatorData()`, so no CBOR parsing is needed. Attestation is not checked
//! (attestation "none"): the registration is trusted because it happens inside an
//! OIDC-authenticated session with an enrollment code, not because of the authenticator's
//! make and model.

use p256::ecdsa::signature::Verifier;
use p256::pkcs8::DecodePublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct RpConfig {
    /// Relying-party id, the console's registrable domain (e.g. "console.example").
    pub rp_id: String,
    /// Exact origins the console is served from (e.g. "https://console.example").
    pub origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    pub user: String,
    pub key: p256::ecdsa::VerifyingKey,
    pub sign_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebAuthnError {
    ClientData,
    WrongType,
    ChallengeMismatch,
    WrongOrigin,
    CrossOrigin,
    AuthData,
    WrongRp,
    UserNotPresent,
    UserNotVerified,
    CredentialMismatch,
    BadKey,
    BadSignature,
    CounterRegressed,
}

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

fn check_client_data(
    cfg: &RpConfig,
    challenge: &[u8],
    client_data_json: &[u8],
    ty: &str,
) -> Result<(), WebAuthnError> {
    let c: Value =
        serde_json::from_slice(client_data_json).map_err(|_| WebAuthnError::ClientData)?;
    if c["type"].as_str() != Some(ty) {
        return Err(WebAuthnError::WrongType);
    }
    let got = c["challenge"]
        .as_str()
        .and_then(crate::b64::decode)
        .ok_or(WebAuthnError::ClientData)?;
    if got != challenge {
        return Err(WebAuthnError::ChallengeMismatch);
    }
    if !c["origin"]
        .as_str()
        .is_some_and(|o| cfg.origins.iter().any(|x| x == o))
    {
        return Err(WebAuthnError::WrongOrigin);
    }
    if c["crossOrigin"].as_bool() == Some(true) {
        return Err(WebAuthnError::CrossOrigin);
    }
    Ok(())
}

/// rpIdHash, flags and counter; user presence and user verification are both required.
fn check_auth_data(cfg: &RpConfig, auth_data: &[u8]) -> Result<(u8, u32), WebAuthnError> {
    if auth_data.len() < 37 {
        return Err(WebAuthnError::AuthData);
    }
    if auth_data[..32] != Sha256::digest(cfg.rp_id.as_bytes())[..] {
        return Err(WebAuthnError::WrongRp);
    }
    let flags = auth_data[32];
    if flags & UP == 0 {
        return Err(WebAuthnError::UserNotPresent);
    }
    if flags & UV == 0 {
        return Err(WebAuthnError::UserNotVerified);
    }
    let count = u32::from_be_bytes(auth_data[33..37].try_into().expect("4 bytes"));
    Ok((flags, count))
}

/// Registration (`navigator.credentials.create`). `credential_id` and `spki_der` come from the
/// browser's response; the credential id must match the one in the attested credential data.
pub fn verify_registration(
    cfg: &RpConfig,
    challenge: &[u8],
    user: &str,
    client_data_json: &[u8],
    auth_data: &[u8],
    credential_id: &[u8],
    spki_der: &[u8],
) -> Result<Credential, WebAuthnError> {
    check_client_data(cfg, challenge, client_data_json, "webauthn.create")?;
    let (flags, count) = check_auth_data(cfg, auth_data)?;
    // Attested credential data: aaguid(16) ‖ credIdLen(2) ‖ credId ‖ COSE key.
    if flags & AT == 0 || auth_data.len() < 37 + 18 {
        return Err(WebAuthnError::AuthData);
    }
    let n = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let id = auth_data.get(55..55 + n).ok_or(WebAuthnError::AuthData)?;
    if id != credential_id || credential_id.is_empty() {
        return Err(WebAuthnError::CredentialMismatch);
    }
    let key = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der)
        .map_err(|_| WebAuthnError::BadKey)?;
    Ok(Credential {
        id: credential_id.to_vec(),
        user: user.to_string(),
        key,
        sign_count: count,
    })
}

/// Assertion (`navigator.credentials.get`). Updates the stored counter on success.
pub fn verify_assertion(
    cfg: &RpConfig,
    challenge: &[u8],
    cred: &mut Credential,
    client_data_json: &[u8],
    auth_data: &[u8],
    signature_der: &[u8],
) -> Result<(), WebAuthnError> {
    check_client_data(cfg, challenge, client_data_json, "webauthn.get")?;
    let (_, count) = check_auth_data(cfg, auth_data)?;
    let sig =
        p256::ecdsa::Signature::from_der(signature_der).map_err(|_| WebAuthnError::BadSignature)?;
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data_json));
    cred.key
        .verify(&msg, &sig)
        .map_err(|_| WebAuthnError::BadSignature)?;
    // Authenticators that do not count report 0 every time; otherwise it must increase
    // (a lower or equal value suggests a cloned authenticator).
    if (count != 0 || cred.sign_count != 0) && count <= cred.sign_count {
        return Err(WebAuthnError::CounterRegressed);
    }
    cred.sign_count = count;
    Ok(())
}
