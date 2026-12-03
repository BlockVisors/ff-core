//! Pilot access control for the operator console and the exit-path API (P5-6, H-2).
//!
//! * [`oidc`]: ID-token verification against the identity provider's published keys (ES256 and
//!   RS256), issuer, audience, time window, nonce and Workspace domain; the authorization-code
//!   request with PKCE, the discovery document and the signing-key refresh policy. The provider does the password and SSO
//!   part; this crate only accepts its signed statement of who the user is.
//! * [`webauthn`]: passkey (hardware key) registration and assertion, ES256 only. The server
//!   checks the challenge, origin, relying-party hash, user presence and verification flags,
//!   the signature counter and the signature.
//! * [`session`]: single-use challenges and bearer sessions. A console session is usable only
//!   after both factors (OIDC and a passkey assertion) succeeded.
//! * [`account`]: an exit-path session proves control of an account's settlement key by an
//!   EIP-712 typed-data signature over a server challenge; it grants that account's paths and
//!   nothing else.
//!
//! Verification only: no private key of a user or of the identity provider is ever handled here,
//! apart from the clearly marked synthetic dev signer in [`dev`].

pub mod account;
pub mod b64;
pub mod dev;
pub mod oidc;
pub mod session;
pub mod webauthn;
