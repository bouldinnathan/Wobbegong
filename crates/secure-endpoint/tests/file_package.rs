#![cfg(feature = "integration-evidence")]
//! Public evidence seam remains bounded and provides no product authority.
use wobbegong_secure_endpoint::integration_evidence::{
    FilePackageError, PRODUCTION_ENCRYPTED_FILE_PACKAGE_ENABLED,
};

#[test]
fn file_package_gate_and_errors_remain_content_free() {
    assert!(!std::hint::black_box(
        PRODUCTION_ENCRYPTED_FILE_PACKAGE_ENABLED
    ));
    assert_eq!(
        format!("{FilePackageError}"),
        "encrypted file package rejected"
    );
    assert_eq!(format!("{FilePackageError:?}"), "FilePackageError");
}
