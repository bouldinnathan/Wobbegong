//! Bounded predicates for fixed Linux canaries, not production admission policy.

const LIMIT: usize = 65_536;

pub fn fixed_environment(values: &[(String, String)]) -> bool {
    // Bubblewrap 0.12.0 reconstructs this public cwd after --clearenv.
    values.len() == 1 && values[0].0 == "PWD" && values[0].1 == "/"
}

fn bounded(text: &str) -> bool {
    !text.is_empty() && text.len() <= LIMIT && text.is_ascii() && !text.contains('\0')
}

pub fn restricted_status(text: &str) -> bool {
    if !bounded(text) {
        return false;
    }
    let required = [
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
    ];
    let mut seen = [false; 6];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let Some(index) = required.iter().position(|name| *name == key) else {
            continue;
        };
        let expected = if index == 5 { "1" } else { "0000000000000000" };
        if seen[index] || value.trim() != expected {
            return false;
        }
        seen[index] = true;
    }
    seen.iter().all(|item| *item)
}

pub fn private_mounts(text: &str) -> bool {
    private_mount_failure(text).is_none()
}

pub fn private_mount_result(text: Result<String, ()>) -> Result<(), u8> {
    let text = text.map_err(|()| 86)?;
    if private_mounts(&text) {
        Ok(())
    } else {
        Err(private_mount_failure(&text).unwrap_or(95))
    }
}

pub fn private_mount_failure(text: &str) -> Option<u8> {
    if !bounded(text) {
        return Some(87);
    }
    let required = ["/", "/usr", "/worker", "/proc", "/dev", "/tmp"];
    let mut seen = [false; 6];
    let mut seen_usr_bin_children: Vec<&str> = Vec::new();
    // Compare device identity in memory only; it is never part of a diagnostic.
    let usr_device = text.lines().find_map(|line| {
        let (left, _) = line.split_once(" - ")?;
        let fields: Vec<_> = left.split_ascii_whitespace().collect();
        (fields.len() >= 6 && fields[4] == "/usr").then_some(fields[2])
    });
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            return Some(88);
        };
        let left: Vec<_> = left.split_ascii_whitespace().collect();
        let right: Vec<_> = right.split_ascii_whitespace().collect();
        if left.len() < 6 || right.len() != 3 {
            return Some(88);
        }
        let super_options: Vec<_> = right[2].split(',').collect();
        if super_options.contains(&"ro") == super_options.contains(&"rw") {
            return Some(89);
        }
        let Some(index) = required.iter().position(|path| *path == left[4]) else {
            // The fixed --dev profile may supply additional device mounts only.
            if !left[4].starts_with("/dev/") {
                // Report only a fixed top-level class. Never retain or print the
                // mount target, which may contain guest-specific path data.
                return Some(match left[4].split('/').nth(1) {
                    Some("etc") => 96,
                    Some("run") => 97,
                    Some("sys") => 98,
                    Some("var") => 99,
                    Some("home") => 100,
                    Some("usr") => match left[4].split('/').nth(2) {
                        Some("bin") => {
                            if left[4] == "/usr/bin" {
                                118
                            } else {
                                let relative = left[4].strip_prefix("/usr/bin/").unwrap_or("");
                                let depth =
                                    relative.split('/').filter(|part| !part.is_empty()).count();
                                let options: Vec<_> = left[5].split(',').collect();
                                let read_only = options.contains(&"ro");
                                let writable = options.contains(&"rw");
                                if depth == 1
                                    && read_only
                                    && !writable
                                    && usr_device == Some(left[2])
                                {
                                    if seen_usr_bin_children.contains(&left[4]) {
                                        return Some(91);
                                    }
                                    seen_usr_bin_children.push(left[4]);
                                    continue;
                                }
                                match (depth <= 1, read_only, writable) {
                                    (true, true, false) => {
                                        if usr_device == Some(left[2]) {
                                            126
                                        } else {
                                            127
                                        }
                                    }
                                    (true, false, true) => 121,
                                    (true, _, _) => 122,
                                    (false, true, false) => 123,
                                    (false, false, true) => 124,
                                    (false, _, _) => 125,
                                }
                            }
                        }
                        Some("lib") => 109,
                        Some("lib64") => 110,
                        Some("share") => 111,
                        Some("local") => 112,
                        Some("include") => 113,
                        Some("libexec") => 114,
                        Some("src") => 115,
                        Some("sbin") => 116,
                        _ => 117,
                    },
                    Some("opt") => 102,
                    Some("root") => 103,
                    Some("tmp") => 104,
                    Some("proc") => 105,
                    Some("mnt" | "media") => 106,
                    _ => 107,
                });
            }
            continue;
        };
        if let Some(failure) = required_mount_failure(index, &left, &right, &mut seen) {
            return Some(failure);
        }
    }
    if seen.iter().all(|item| *item) {
        None
    } else {
        Some(95)
    }
}

fn required_mount_failure(
    index: usize,
    left: &[&str],
    right: &[&str],
    seen: &mut [bool; 6],
) -> Option<u8> {
    if seen[index] {
        return Some(91);
    }
    let options: Vec<_> = left[5].split(',').collect();
    let ro = options.contains(&"ro");
    let rw = options.contains(&"rw");
    if ro == rw {
        return Some(92);
    }
    match index {
        1 | 2 if !ro => return Some(93),
        0 | 4 | 5 if right[0] != "tmpfs" => return Some(94),
        3 if right[0] != "proc" => return Some(94),
        _ => {}
    }
    seen[index] = true;
    None
}

pub fn loopback_only(devices: &str, routes: &str) -> bool {
    if !bounded(devices) || !bounded(routes) {
        return false;
    }
    let mut lines = devices.lines();
    if !lines.next().is_some_and(|line| line.contains("Inter-"))
        || !lines.next().is_some_and(|line| line.contains("face"))
    {
        return false;
    }
    let Some((device, counters)) = lines.next().and_then(|line| line.split_once(':')) else {
        return false;
    };
    if device.trim() != "lo"
        || counters.split_ascii_whitespace().count() != 16
        || !counters
            .split_ascii_whitespace()
            .all(|item| item.parse::<u64>().is_ok())
        || lines.next().is_some()
    {
        return false;
    }
    let mut lines = routes.lines();
    lines.next().is_some_and(|line| {
        line.split_ascii_whitespace()
            .take(2)
            .eq(["Iface", "Destination"])
    }) && lines.next().is_none()
}
