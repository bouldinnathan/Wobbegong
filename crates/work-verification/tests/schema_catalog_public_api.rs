#![forbid(unsafe_code)]

use wobbegong_work_verification::WorkUnitManifest;

fn require_public_type<T>() {}

#[test]
fn catalogued_work_manifest_evidence_is_public() {
    require_public_type::<WorkUnitManifest>();
}
