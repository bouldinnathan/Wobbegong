//! The ordinary retained content driver runs both complete stored operations.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::client_content::Contents;

#[allow(clippy::too_many_arguments)] // Exact existing owners; no fixture authority provider.
pub(super) async fn drive(
    contents: &mut Contents,
    child: &mut LinuxClientAttachmentV1,
    native: &mut NativeProfileLifecycleV1,
    host: &HostOwner,
    intent: &CoreUnlockIntentV1,
    desktop: &TrustedDesktopWaylandV1,
    root: &std::path::Path,
    end: Instant,
) {
    let mut started = 0;
    let mut finished = 0;
    let mut previously_pending = false;
    while finished != 2 {
        host.check(child).unwrap();
        child.poll_once().unwrap();
        contents
            .advance(child, native, intent, desktop)
            .await
            .unwrap();
        host.check(child).unwrap();
        let pending = host.has_request();
        if pending && !previously_pending {
            assert_eq!(started, finished);
            assert!(started < 2);
            // Coordinate only the existing private protected-counter fixture.
            // The driver receives no readiness, account, consent or completion flag.
            std::fs::write(
                root.join(if started == 0 { "ready" } else { "ready-2" }),
                b"ready\n",
            )
            .unwrap();
            started += 1;
        } else if !pending && previously_pending {
            finished += 1;
            assert_eq!(started, finished);
            native.check_unlock_intent(child, intent, None).unwrap();
            assert_eq!(
                native.state(),
                crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
            );
        }
        previously_pending = pending;
        pause(end).await;
    }
    assert_eq!((started, finished), (2, 2));
    assert!(!host.has_request());
}
