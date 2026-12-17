#[test]
fn a_command_codec_never_enables_a_secure_client_runtime() {
    const { assert!(!wobbegong_secure_client_contract::SECURE_CLIENT_RUNTIME_ENABLED) };
}

#[cfg(feature = "display-bootstrap-v2-evidence")]
#[test]
fn display_bootstrap_syntax_never_enables_a_secure_client_runtime() {
    const { assert!(!wobbegong_secure_client_contract::SECURE_CLIENT_RUNTIME_ENABLED) };
}

#[cfg(feature = "response-contract-evidence")]
#[test]
fn response_control_and_hello_syntax_never_enable_a_secure_client_runtime() {
    const { assert!(!wobbegong_secure_client_contract::SECURE_CLIENT_RUNTIME_ENABLED) };
}
