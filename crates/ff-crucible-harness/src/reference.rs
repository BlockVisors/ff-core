//! Public reference modules and the fixed Phase 0 parity workload.

pub const REFERENCE_CLASSIFIER_WAT: &str = include_str!("../modules/reference_classifier.wat");

pub fn reference_classifier_wasm() -> Vec<u8> {
    wat::parse_str(REFERENCE_CLASSIFIER_WAT).expect("reference module parses")
}
