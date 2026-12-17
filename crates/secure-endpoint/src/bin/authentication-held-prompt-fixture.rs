//! Explicit test-only held child: no display, credential, PAM or worker operation.
#![forbid(unsafe_code)]

fn main() {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-core-unlock-context-tests",
        feature = "native-linux-authentication-prompt-evidence"
    ))]
    if std::env::args_os().len() == 1 {
        // Parent tests must positively observe spawn, then stop and reap this
        // exact child within the unchanged five-second prompt startup limit.
        std::thread::sleep(std::time::Duration::from_secs(25));
    }
    std::process::exit(71);
}
