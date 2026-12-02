//! base64url without padding (JOSE, WebAuthn).

use base64ct::{Base64UrlUnpadded, Encoding};

pub fn decode(s: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(s).ok()
}

pub fn encode(b: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(b)
}
