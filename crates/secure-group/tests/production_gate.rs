use wobbegong_secure_group::{GroupError, create_group};

#[test]
fn downstream_code_cannot_construct_group_state() {
    assert!(matches!(
        create_group(),
        Err(GroupError::ProductionGateClosed)
    ));
}
