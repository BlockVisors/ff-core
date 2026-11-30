//! Byte parity with the p9 golden vector (the TypeScript mirror is tested against the same file).
use ff_crucible_harness::payload::{golden_fixture, to_hex, PAYLOAD_LEN};

#[test]
fn encoder_matches_p9_golden_vector() {
    let v = include_str!("golden/p9-vectors.json");
    let key = "\"payload_hex\":\"";
    let start = v.find(key).unwrap() + key.len();
    let expected = &v[start..start + v[start..].find('"').unwrap()];
    assert_eq!(to_hex(&golden_fixture().encode()), expected);
    assert_eq!(PAYLOAD_LEN, 183);
}
