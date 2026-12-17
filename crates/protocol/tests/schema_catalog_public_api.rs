#![forbid(unsafe_code)]

use wobbegong_protocol::{CiphertextFrame, OpaqueEnvelope};

fn require_public_type<T>() {}

#[test]
fn catalogued_protocol_evidence_is_public() {
    require_public_type::<CiphertextFrame>();
    require_public_type::<OpaqueEnvelope>();
}
