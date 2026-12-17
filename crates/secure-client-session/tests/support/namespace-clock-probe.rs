//! Explicit disposable-guest probe. Requires a different namespace path
//! supplied by the test runner and permission to setns; never a product launcher.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use age::{LinuxViewAgeClockV1, UntrustedViewScopeV1};
#[cfg(target_os = "linux")]
use channel::TlsChannelErrorV1;
#[cfg(target_os = "linux")]
use rustix::{
    fd::AsFd,
    fs::{Mode, OFlags, fstat, open, stat},
    thread::{LinkNameSpaceType, move_into_link_name_space},
};

#[cfg(target_os = "linux")]
mod linux {
    pub use wobbegong_secure_client_session::ProtocolErrorV1;
}

// Exercise the exact private clock source in a single-thread process. The
// ordinary Rust test harness creates threads, which prevents this setns test.
#[allow(dead_code)]
#[cfg(target_os = "linux")]
#[path = "../../src/clock.rs"]
mod clock;

#[allow(dead_code)]
#[cfg(target_os = "linux")]
#[path = "../../../secure-client-channel/src/linux_owner_clock.rs"]
mod owner_clock;

#[cfg(target_os = "linux")]
fn main() {
    let target = std::env::args_os()
        .nth(1)
        .expect("destination namespace required");
    #[cfg(feature = "linux-core-profile-evidence")]
    if let Some(mode) = std::env::args_os().nth(2) {
        profile_namespace(&target, mode.to_str().expect("fixed probe mode required"));
        return;
    }
    let original = open(
        c"/proc/thread-self/ns/time",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let destination = open(target, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
    let before = fstat(&original).unwrap();
    let pid = std::process::id();
    let mut protocol = clock::ProtocolClock::new().unwrap();
    let mut channel = owner_clock::OwnerClock::new().unwrap();
    channel.read().unwrap();
    let mut age = LinuxViewAgeClockV1::new([1; 16]).unwrap();
    let scope = UntrustedViewScopeV1::new([1; 16], [2; 16], 1).unwrap();
    protocol.check().unwrap();
    protocol.completed().unwrap(); // Prevent handshake expiry from masking namespace loss.
    let captured = age.capture_view(&scope).unwrap();
    move_into_link_name_space(destination.as_fd(), Some(LinkNameSpaceType::Time)).unwrap();
    assert_eq!(std::process::id(), pid);
    let after = stat(c"/proc/thread-self/ns/time").unwrap();
    assert_ne!((before.st_dev, before.st_ino), (after.st_dev, after.st_ino));
    assert!(protocol.check().is_err());
    assert!(channel.read().is_err());
    assert!(age.consume_core_view(captured, 1).is_err());
    assert!(age.is_closed());
    move_into_link_name_space(original.as_fd(), Some(LinkNameSpaceType::Time)).unwrap();
    assert!(age.capture_view(&scope).is_err());
    assert!(age.is_closed());
    println!("channel/session/age reject same-process namespace change; age stays closed");
}

#[cfg(all(target_os = "linux", feature = "linux-core-profile-evidence"))]
fn profile_namespace(target: &std::ffi::OsStr, mode: &str) {
    use profiles::{NativeProfileRegistryV1, ProfileRegistryErrorV1};
    use rustix::process::{getegid, geteuid, getgid, getuid};

    let (link, kind, restore) = match mode {
        "mount" => (c"/proc/thread-self/ns/mnt", LinkNameSpaceType::Mount, true),
        "user" => (c"/proc/thread-self/ns/user", LinkNameSpaceType::User, false),
        _ => panic!("unknown fixed probe mode"),
    };
    let original = open(link, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
    let destination = open(target, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
    let before = fstat(&original).unwrap();
    let credentials = || {
        [
            getuid().as_raw(),
            geteuid().as_raw(),
            getgid().as_raw(),
            getegid().as_raw(),
        ]
    };
    let original_credentials = credentials();
    let pid = std::process::id();
    let registry = NativeProfileRegistryV1::new(std::array::from_fn(|_| None)).unwrap();
    let owner = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    assert_eq!(watch.observe().unwrap().configured_slots(), [false; 4]);
    move_into_link_name_space(destination.as_fd(), Some(kind)).unwrap();
    assert_eq!(std::process::id(), pid);
    assert_eq!(credentials(), original_credentials);
    let after = stat(link).unwrap();
    assert_ne!((before.st_dev, before.st_ino), (after.st_dev, after.st_ino));
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    assert!(registry.is_closed());
    if restore {
        move_into_link_name_space(original.as_fd(), Some(kind)).unwrap();
    }
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    assert_eq!(
        registry.configured_slots(),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    println!("profile registry rejects same-process namespace change and stays closed");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("namespace-clock-probe requires Linux");
    std::process::exit(1);
}
