//! Runs in its own single-threaded process, never in the caller/test runner.
#[cfg(target_os = "linux")]
fn main() {
    use rustix::process::{
        DumpableBehavior, Resource, dumpable_behavior, getrlimit, set_dumpable_behavior,
    };
    use wobbegong_secure_endpoint::integration_evidence::NativePamWorkerV1;
    let mut worker = NativePamWorkerV1::harden().expect("owned worker hardening");
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    assert_eq!(getrlimit(Resource::Core).current, Some(0));
    assert_eq!(getrlimit(Resource::Core).maximum, Some(0));
    worker.check_environment().unwrap();
    assert!(NativePamWorkerV1::harden().is_err());
    worker.check_environment().unwrap();
    set_dumpable_behavior(DumpableBehavior::Dumpable).unwrap();
    assert!(worker.check_environment().is_err());
    set_dumpable_behavior(DumpableBehavior::NotDumpable).unwrap();
    assert!(worker.check_environment().is_err());
    drop(worker);
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    assert_eq!(getrlimit(Resource::Core).maximum, Some(0));
    println!("owned PAM process hardening and sticky refusal passed; no authentication attempted");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("native PAM process fixture requires Linux; no evidence produced");
}
