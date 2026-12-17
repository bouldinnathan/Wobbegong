#![cfg(all(feature = "native-linux-integration-evidence", target_os = "linux"))]

use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_secure_endpoint::integration_evidence::{
    NativeLifecycleControllerV1, NativeLogindErrorV1,
};

/// Run explicitly from an authorized SSH test account whose current login1
/// session has independently been observed as remote/TTY. This is a live
/// refusal test, not a desktop lock/suspend or fixture acceptance test.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires explicit native SSH-session opt-in and live system login1"]
async fn native_ssh_session_cannot_start_desktop_authority() {
    assert!(
        std::env::var_os("WOBBEGONG_RUN_NATIVE_LOGIND_SSH_TEST").as_deref()
            == Some(std::ffi::OsStr::new("1")),
        "native SSH refusal test requires explicit opt-in"
    );
    let local = LocalSet::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        local.run_until(async {
            match NativeLifecycleControllerV1::start_logind_in(&local, Duration::from_secs(60))
                .await
            {
                Err(error) => assert_eq!(error, NativeLogindErrorV1::UnsupportedSession),
                Ok((controller, guard)) => {
                    // A misselected supported desktop must not retain the
                    // adapter's delay FD. No identity or data store is opened.
                    let _ = guard.shutdown().await;
                    controller.shutdown().await;
                    panic!("remote caller unexpectedly admitted as desktop");
                }
            }
            println!("NATIVE_LOGIND_SSH_REFUSAL_OK");
        }),
    )
    .await
    .expect("native SSH refusal deadline exceeded");
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_configuration_cannot_reach_the_system_bus() {
    let local = LocalSet::new();
    local
        .run_until(async {
            assert!(matches!(
                NativeLifecycleControllerV1::start_logind_in(&local, Duration::ZERO).await,
                Err(NativeLogindErrorV1::Configuration)
            ));
        })
        .await;
}

#[test]
fn public_adapter_errors_have_no_raw_os_details() {
    for error in [
        NativeLogindErrorV1::Configuration,
        NativeLogindErrorV1::SourceUnavailable,
        NativeLogindErrorV1::UnsupportedSession,
        NativeLogindErrorV1::SourceLost,
        NativeLogindErrorV1::InhibitorUnavailable,
        NativeLogindErrorV1::CleanupUnconfirmed,
    ] {
        assert!(error.to_string().starts_with("native login1: "));
        assert!(format!("{error:?}").len() < 32);
        assert!(!error.to_string().contains('/'));
    }
}
