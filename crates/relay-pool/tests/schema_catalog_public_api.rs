#![forbid(unsafe_code)]

use wobbegong_relay_pool::{RelayOffer, RelayReservation};

fn require_public_type<T>() {}

#[test]
fn catalogued_relay_evidence_is_public() {
    require_public_type::<RelayOffer>();
    require_public_type::<RelayReservation>();
}
