//! Disposable guest diagnostic with public dummy input, never a user entry point.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use sha2::{Digest, Sha256};
    use std::{
        fs::File,
        io::Read,
        time::{Duration, Instant},
    };
    use wobbegong_secure_endpoint::integration_evidence::{
        NativePamPolicySnapshotV1, NativePamWorkerV1,
    };
    use zeroize::Zeroizing;

    fn observed_hash(path: &str, limit: u64) -> Result<[u8; 32], ()> {
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(|_| ())?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() as u64 > limit {
            return Err(());
        }
        Ok(Sha256::digest(&bytes).into())
    }
    // No supplied username, password, policy path or completion result. The
    // fixed public dummy credential belongs only to the disposable test account.
    let args: Vec<_> = std::env::args().skip(1).take(3).collect();
    let expected = match args.as_slice() {
        [scope, case] if scope == "--owned-disposable-guest" && case == "correct" => true,
        [scope, case] if scope == "--owned-disposable-guest" && case == "wrong" => false,
        _ => return Err(()),
    };
    let module = observed_hash(
        "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
        16 * 1024 * 1024,
    )?;
    let helper = observed_hash("/usr/sbin/unix_chkpwd", 4 * 1024 * 1024)?;
    // These observed hashes are diagnostic inputs, not independent review or
    // product execution admission. The coordinator authorizes this guest test.
    let policy = NativePamPolicySnapshotV1::open(module, helper).map_err(|_| ())?;
    let worker = NativePamWorkerV1::harden().map_err(|_| ())?;
    let password = if expected {
        b"wobbegong-public-disposable-pam-fixture-v1".as_slice()
    } else {
        b"wobbegong-public-deliberately-wrong-fixture".as_slice()
    };
    let accepted = worker
        .check_password_and_account_once(
            policy,
            "wbg_a1_auth",
            Zeroizing::new(password.to_vec()),
            Instant::now() + Duration::from_secs(10),
        )
        .is_ok();
    if accepted != expected {
        return Err(());
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        println!("Owned dummy-account PAM case passed; no operation authority issued.");
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Owned dummy-account PAM case refused or unexpected result.");
    std::process::ExitCode::FAILURE
}
