//! Public reference modules and the fixed Phase 0 parity workload.

pub const REFERENCE_CLASSIFIER_WAT: &str = include_str!("../modules/reference_classifier.wat");

pub fn reference_classifier_wasm() -> Vec<u8> {
    wat::parse_str(REFERENCE_CLASSIFIER_WAT).expect("reference module parses")
}

pub const REFERENCE_MM_WAT: &str = include_str!("../modules/reference_mm.wat");

/// Reference market-making module for the strategy host interface.
pub fn reference_mm_wasm() -> Vec<u8> {
    wat::parse_str(REFERENCE_MM_WAT).expect("reference mm compiles")
}
