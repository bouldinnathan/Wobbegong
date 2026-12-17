//! Bounded read-only observation of known fixed fixture roles, not process identity
//! authority or proof against arbitrary children that could change their argv.
use std::fs::{self, File};
use std::io::Read;

pub(super) struct Observation {
    pub total: usize,
    pub grandchild: usize,
}

pub(super) fn observe() -> Result<Observation, ()> {
    let mut observation = Observation {
        total: 0,
        grandchild: 0,
    };
    for entry in fs::read_dir("/proc").map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let mut bytes = Vec::new();
        match File::open(entry.path().join("cmdline")) {
            Ok(file) => {
                file.take(16_384).read_to_end(&mut bytes).map_err(|_| ())?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(()),
        }
        let args: Vec<_> = bytes
            .split(|byte| *byte == 0)
            .filter(|arg| !arg.is_empty())
            .collect();
        let named = args.len() == 2
            && matches!(
                args[1],
                b"--canary-descendant-v1"
                    | b"--canary-grandchild-v1"
                    | b"--sandbox-launch-v1"
                    | b"--parent-close-v1"
                    | b"--parent-abort-v1"
                    | b"--parent-drop-request-v1"
                    | b"--parent-drop-startup-v1"
                    | b"--parent-drop-owner-v1"
                    | b"--parent-inherited-fd-v1"
            );
        if named
            || args.as_slice() == [b"/worker".as_slice(), b"--worker-v1".as_slice()]
            || (args.contains(&b"--ro-bind-data".as_slice())
                && args.ends_with(&[b"/worker".as_slice(), b"--worker-v1".as_slice()]))
        {
            observation.total += 1;
            if args.len() == 2 && args[1] == b"--canary-grandchild-v1" {
                observation.grandchild += 1;
            }
        }
    }
    Ok(observation)
}
