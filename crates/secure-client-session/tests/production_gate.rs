#[test]
fn protocol_composition_cannot_enable_native_or_production_runtime() {
    const { assert!(!wobbegong_secure_client_session::SECURE_CLIENT_SESSION_RUNTIME_ENABLED) };
}

#[test]
fn owned_buffers_cannot_enable_semantic_resources_or_native_dispatch() {
    const { assert!(!wobbegong_secure_client_session::SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED) };
}

#[test]
fn sealed_public_code_cannot_authorize_execution_or_native_admission() {
    const { assert!(!wobbegong_secure_client_session::SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED) };
}

#[test]
fn owned_child_lifetime_cannot_admit_a_gui_or_native_command() {
    const { assert!(!wobbegong_secure_client_session::SECURE_CLIENT_CHILD_RUNTIME_ENABLED) };
}
