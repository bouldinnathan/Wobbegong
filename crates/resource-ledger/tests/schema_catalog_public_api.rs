#![forbid(unsafe_code)]

use wobbegong_resource_ledger::InstallationResourceLedger;

fn require_public_type<T>() {}

#[test]
fn catalogued_resource_ledger_evidence_is_public() {
    require_public_type::<InstallationResourceLedger>();
}
