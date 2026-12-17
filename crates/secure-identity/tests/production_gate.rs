use wobbegong_secure_identity::{IdentityError, create_identity};

#[test]
fn downstream_code_cannot_create_production_identity_state() {
    assert!(matches!(
        create_identity(),
        Err(IdentityError::ProductionGateClosed)
    ));
}
