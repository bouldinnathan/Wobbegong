#![forbid(unsafe_code)]

use wobbegong_storage_match::{
    StorageEvidence, StorageMatchAccount, StorageMatchReservation, StorageSlashRecord,
};

fn require_public_type<T>() {}

#[test]
fn catalogued_storage_match_evidence_is_public() {
    require_public_type::<StorageEvidence>();
    require_public_type::<StorageMatchAccount>();
    require_public_type::<StorageMatchReservation>();
    require_public_type::<StorageSlashRecord>();
}
