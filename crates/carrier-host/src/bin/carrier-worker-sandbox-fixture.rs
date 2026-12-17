//! Explicit native-test canary. Never built by the ordinary supervisor feature.
use std::process::ExitCode;

#[cfg(target_os = "linux")]
#[path = "carrier-worker-evidence/launcher.rs"]
mod launcher;
#[cfg(target_os = "linux")]
#[path = "carrier-worker-sandbox-fixture/oracle.rs"]
mod oracle;
#[cfg(target_os = "linux")]
#[path = "carrier-worker-sandbox-fixture/parent.rs"]
mod parent;
#[cfg(target_os = "linux")]
#[path = "carrier-worker-sandbox-fixture/processes.rs"]
mod processes;

#[cfg(target_os = "linux")]
mod fixture {
    use super::oracle;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use wobbegong_carrier_file::FileBundleAdapter;
    use wobbegong_carrier_host::{
        WORKER_BOOTSTRAP_BYTES_V1, WorkerServerV1, read_worker_frame_v1, write_worker_frame_v1,
    };
    use zeroize::Zeroizing;

    pub fn unshare_control() -> Result<bool, ()> {
        Command::new("/usr/bin/unshare")
            .args(["--user", "--", "/usr/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .map_err(|_| ())
    }

    fn bounded_proc(path: &str) -> Result<String, ()> {
        let mut text = String::new();
        File::open(path)
            .map_err(|_| ())?
            .take(65_537)
            .read_to_string(&mut text)
            .map_err(|_| ())?;
        if text.len() > 65_536 {
            return Err(());
        }
        Ok(text)
    }

    fn descriptors_are_private() -> Result<(), ()> {
        // Finish and close the directory iterator before checking its listed fd.
        // Do not reopen fd symlinks, which would create another descriptor.
        let names: Vec<_> = fs::read_dir("/proc/self/fd")
            .map_err(|_| ())?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()
            .map_err(|_| ())?;
        for name in names {
            let fd = name.to_str().ok_or(())?.parse::<u32>().map_err(|_| ())?;
            if fd <= 2 {
                continue;
            }
            match fs::symlink_metadata(std::path::Path::new("/proc/self/fd").join(name)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(()),
            }
        }
        Ok(())
    }

    fn check_canaries() -> Result<(), u8> {
        descriptors_are_private().map_err(|()| 60)?;
        let environment = std::env::vars_os()
            .take(3)
            .map(|(key, value)| {
                Ok((
                    key.into_string().map_err(|_| ())?,
                    value.into_string().map_err(|_| ())?,
                ))
            })
            .collect::<Result<Vec<_>, ()>>()
            .map_err(|()| 61)?;
        if !oracle::fixed_environment(&environment) {
            return Err(61);
        }
        if fs::read_dir("/tmp").map_err(|_| 62)?.next().is_some() {
            return Err(62);
        }
        if std::path::Path::new("/home").try_exists().map_err(|_| 63)? {
            return Err(63);
        }
        if !oracle::restricted_status(&bounded_proc("/proc/self/status").map_err(|()| 64)?) {
            return Err(64);
        }
        oracle::private_mount_result(bounded_proc("/proc/self/mountinfo"))?;
        if !oracle::loopback_only(
            &bounded_proc("/proc/net/dev").map_err(|()| 66)?,
            &bounded_proc("/proc/net/route").map_err(|()| 66)?,
        ) {
            return Err(66);
        }
        if unshare_control().map_err(|()| 67)? {
            return Err(67);
        }
        Ok(())
    }

    pub fn descendant() -> Result<(), ()> {
        // This child is not a process-group leader. Its descendant is detached
        // from the worker group but must remain within the private PID namespace.
        rustix::process::setsid().map_err(|_| ())?;
        let _grandchild = Command::new("/proc/self/exe")
            .arg("--canary-grandchild-v1")
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|_| ())?;
        Ok(())
    }

    pub fn grandchild() -> Result<(), ()> {
        // Fixed one-byte readiness on a private fixture pipe, never the IPC pipe.
        // Keep stdout open for longer than the parent's close/cleanup budgets.
        std::io::stderr().write_all(b"R").map_err(|_| ())?;
        std::thread::sleep(Duration::from_secs(30));
        Ok(())
    }

    pub fn worker() -> Result<(), u8> {
        check_canaries()?;
        let mut detached = Command::new("/proc/self/exe")
            .arg("--canary-descendant-v1")
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| 71)?;
        let mut ready = [0];
        detached
            .stderr
            .take()
            .ok_or(72)?
            .read_exact(&mut ready)
            .map_err(|_| 73)?;
        if ready != *b"R" {
            return Err(74);
        }
        if !detached.wait().map_err(|_| 75)?.success() {
            return Err(76);
        }
        let mut input = std::io::stdin().lock();
        let mut output = std::io::stdout().lock();
        let mut bootstrap = Zeroizing::new([0; WORKER_BOOTSTRAP_BYTES_V1]);
        input.read_exact(bootstrap.as_mut()).map_err(|_| 77)?;
        let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_ref()).map_err(|_| 78)?;
        drop(bootstrap);
        let mut adapter = FileBundleAdapter::new().map_err(|_| 79)?;
        let ready = server.ready(&mut adapter).map_err(|_| 80)?;
        // Explicit fault-fixture readiness barrier. A fast namespace launch must
        // not race the native controller's 5ms startup-cancellation cut.
        std::thread::sleep(Duration::from_millis(200));
        write_worker_frame_v1(&mut output, &ready).map_err(|_| 81)?;
        let mut first = true;
        while !server.is_closed() {
            let request = read_worker_frame_v1(&mut input)
                .map_err(|_| 82)?
                .ok_or(83)?;
            if first {
                first = false;
                // Makes the native dropped-request cut observable after readiness.
                std::thread::sleep(Duration::from_millis(500));
            }
            let reply = server
                .handle_file(request.as_bytes(), &mut adapter)
                .map_err(|_| 84)?;
            write_worker_frame_v1(&mut output, &reply).map_err(|_| 85)?;
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() != 2 {
            return ExitCode::FAILURE;
        }
        let result = match args[1].to_str() {
            Some("--sandbox-launch-v1") => return launcher::run(),
            Some("--worker-v1") => match fixture::worker() {
                Ok(()) => return ExitCode::SUCCESS,
                Err(stage) => return ExitCode::from(stage),
            },
            Some("--canary-descendant-v1") => fixture::descendant(),
            Some("--canary-grandchild-v1") => fixture::grandchild(),
            Some(
                mode @ ("--parent-close-v1"
                | "--parent-abort-v1"
                | "--parent-drop-request-v1"
                | "--parent-drop-startup-v1"
                | "--parent-drop-owner-v1"
                | "--parent-inherited-fd-v1"),
            ) => {
                return if parent::run(mode).is_ok() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(parent::failure_code())
                };
            }
            _ => Err(()),
        };
        if result.is_ok() {
            return ExitCode::SUCCESS;
        }
    }
    ExitCode::FAILURE
}
