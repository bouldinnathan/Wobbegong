use super::*;
use sha2::{Digest, Sha256};
use std::io::Write;

#[test]
fn selected_dispatch_observations_cannot_revive_a_cancelled_shared_owner() {
    let owner = ContactOwner::default();
    let driver = owner.clone();
    assert_eq!(driver.has_selection(), Ok(false));
    assert_eq!(driver.collect_selection(), Ok(()));
    owner.begin_cleanup();
    assert!(driver.has_selection().is_err());
    assert!(driver.collect_selection().is_err());
    assert!(owner.failed());
    assert!(owner.poll_cleanup());
    assert!(!owner.has_job());
    assert!(driver.has_selection().is_err());
}

fn artifact(tag: u8) -> LinuxClientExecutableV1 {
    let mut file = std::fs::File::from(
        rustix::fs::memfd_create(
            c"contact-admission-shape-fixture",
            rustix::fs::MemfdFlags::CLOEXEC,
        )
        .unwrap(),
    );
    let mut bytes = [tag; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    file.write_all(&bytes).unwrap();
    LinuxClientExecutableV1::stage_authorized_local_build(file, Sha256::digest(bytes).into())
        .unwrap()
}
fn desktop() -> TrustedDesktopWaylandV1 {
    TrustedDesktopWaylandV1::new("/synthetic-unopened-contact-display").unwrap()
}

#[test]
fn contact_supervision_missing_configuration_is_not_intake_or_work() {
    let owner = ContactOwner::default();
    assert_eq!(owner.configured(), Ok(false));
    assert_eq!(owner.phase(), Ok(None));
    assert!(!owner.has_job());
    assert!(!owner.failed());
    assert!(!owner.late());
}

#[test]
fn contact_supervision_reconfiguration_stops_every_shared_handle() {
    let owner = ContactOwner::default();
    let driver = owner.clone();
    owner.configure(artifact(1), desktop()).unwrap();
    assert_eq!(driver.configured(), Ok(true));
    assert!(!driver.has_job());
    assert!(driver.configure(artifact(2), desktop()).is_err());
    assert!(owner.configured().is_err());
    assert!(owner.phase().is_err());
    assert!(owner.failed());
    assert!(owner.poll_cleanup());
    assert!(driver.configure(artifact(3), desktop()).is_err());
    assert!(driver.failed());
}

#[test]
fn contact_supervision_cancelled_driver_cannot_reconfigure_or_restart_clock() {
    let owner = ContactOwner::default();
    owner.configure(artifact(1), desktop()).unwrap();
    let driver = owner.clone();
    driver.begin_cleanup();
    let stopped = owner.0.borrow().stopped_at.unwrap();
    drop(driver);
    owner.begin_cleanup();
    assert!(owner.poll_cleanup());
    assert_eq!(owner.0.borrow().stopped_at, Some(stopped));
    assert!(owner.configured().is_err());
    assert!(owner.configure(artifact(2), desktop()).is_err());
    assert!(!owner.has_job());
}

#[test]
fn contact_supervision_empty_cleanup_does_not_erase_failed_or_late_observations() {
    for late in [false, true] {
        let owner = ContactOwner::default();
        owner.0.borrow_mut().failed = !late;
        owner.0.borrow_mut().late = late;
        assert!(owner.poll_cleanup());
        assert_eq!(owner.failed(), !late);
        assert_eq!(owner.late(), late);
        assert!(owner.configure(artifact(1), desktop()).is_err());
    }
}

#[test]
fn contact_supervision_fixed_slot_fits_original_prompt_reservation() {
    // Matches the additional accounting in prepare_native, not a new ceiling.
    // State includes Job/Configuration; reserve Rc headers, desktop and slack.
    assert!(std::mem::size_of::<State>() + 2 * std::mem::size_of::<usize>() + 108 + 512 <= 1024);
}
