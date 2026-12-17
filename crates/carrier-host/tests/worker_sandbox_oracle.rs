#![cfg(all(target_os = "linux", feature = "worker-supervisor-test-fixture"))]

#[path = "../src/bin/carrier-worker-sandbox-fixture/oracle.rs"]
mod oracle;

const STATUS: &str = "CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapBnd: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\n";

const MOUNTS: &str = "1 0 0:1 / / rw - tmpfs tmpfs rw\n2 1 0:2 / /usr ro - tmpfs tmpfs ro\n3 1 0:3 / /worker ro - tmpfs tmpfs ro\n4 1 0:4 / /proc rw - proc proc rw\n5 1 0:5 / /dev rw - tmpfs tmpfs rw\n6 1 0:6 / /tmp rw - tmpfs tmpfs rw\n";

const DEVICES: &str = "Inter-| Receive\n face | Transmit\nlo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
const ROUTES: &str = "Iface Destination\n";

#[test]
fn environment_allows_only_bubblewrap_reconstructed_public_cwd() {
    assert!(oracle::fixed_environment(&[(
        "PWD".to_owned(),
        "/".to_owned()
    )]));
    for values in [
        vec![],
        vec![("PWD", "/tmp")],
        vec![("WBG_PUBLIC_CANARY_ENV", "synthetic")],
        vec![("PWD", "/"), ("WBG_PUBLIC_CANARY_ENV", "synthetic")],
        vec![("PWD", "/"), ("PWD", "/")],
    ] {
        let values: Vec<_> = values
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        assert!(!oracle::fixed_environment(&values));
    }
}

#[test]
fn valid_synthetic_proc_status_mounts_and_loopback_are_admitted() {
    assert!(oracle::restricted_status(STATUS));
    assert!(oracle::private_mounts(MOUNTS));
    assert!(oracle::loopback_only(DEVICES, ROUTES));
}

#[test]
fn status_requires_all_unique_zero_caps_and_no_new_privs() {
    for needle in [
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
    ] {
        let value = STATUS.replacen(&format!("{needle}: "), "", 1);
        assert!(!oracle::restricted_status(&value));
    }
    assert!(!oracle::restricted_status(&STATUS.replacen(
        "NoNewPrivs: 1",
        "NoNewPrivs: 0",
        1
    )));
    assert!(!oracle::restricted_status(&STATUS.replacen(
        "CapEff: 0000000000000000",
        "CapEff: 0000000000000001",
        1
    )));
    assert!(!oracle::restricted_status(
        &(STATUS.to_owned() + "CapEff: 0000000000000000\n")
    ));
}

#[test]
fn status_rejects_malformed_unknown_and_unbounded_text() {
    for value in [
        "bad line\n",
        "CapInh 0000000000000000\n",
        "CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapBnd: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\n\0",
        "é",
    ] {
        assert!(!oracle::restricted_status(value));
    }
    assert!(!oracle::restricted_status(&"x".repeat(65_537)));
}

#[test]
fn mounts_require_fixed_targets_unique_entries_and_read_only_sensitive_mounts() {
    for path in ["/", "/usr", "/worker", "/proc", "/dev", "/tmp"] {
        let value = MOUNTS
            .lines()
            .filter(|line| {
                !line.ends_with(&format!(" {path} rw - tmpfs tmpfs rw"))
                    && !line.ends_with(&format!(" {path} ro - tmpfs tmpfs ro"))
                    && !line.ends_with(&format!(" {path} rw - proc proc rw"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!oracle::private_mounts(&value));
    }
    assert!(!oracle::private_mounts(
        &(MOUNTS.to_owned() + "7 1 0:7 / /usr ro - tmpfs tmpfs ro\n")
    ));
    assert!(!oracle::private_mounts(&MOUNTS.replacen(
        "/usr ro -",
        "/usr rw -",
        1
    )));
    assert!(!oracle::private_mounts(&MOUNTS.replacen(
        "/worker ro -",
        "/worker rw -",
        1
    )));
}

#[test]
fn mounts_reject_foreign_paths_fs_types_options_and_bad_shapes() {
    for value in [
        MOUNTS.replacen("/tmp rw - tmpfs", "/foreign rw - tmpfs", 1),
        MOUNTS.replacen("/dev rw - tmpfs", "/dev rw - proc", 1),
        MOUNTS.replacen("/proc rw - proc", "/proc rw - tmpfs", 1),
        MOUNTS.replacen("/ rw - tmpfs tmpfs rw", "/ rw - tmpfs tmpfs ro,rw", 1),
        "1 0 0:1 / / rw tmpfs tmpfs rw\n".to_string(),
    ] {
        assert!(!oracle::private_mounts(&value));
    }
    assert!(!oracle::private_mounts(&("x".repeat(65_537))));
    assert!(!oracle::private_mounts("é"));
    assert!(!oracle::private_mounts("\0"));
}

#[test]
fn mount_failure_classes_distinguish_only_fixed_failure_kinds() {
    assert_eq!(oracle::private_mount_result(Err(())), Err(86));
    assert_eq!(oracle::private_mount_failure("é"), Some(87));
    assert_eq!(oracle::private_mount_failure("malformed"), Some(88));
    assert_eq!(
        oracle::private_mount_failure(&MOUNTS.replacen(
            "tmpfs tmpfs rw\n",
            "tmpfs tmpfs ro,rw\n",
            1,
        )),
        Some(89)
    );
    assert_eq!(
        oracle::private_mount_failure(&MOUNTS.replacen(
            "/tmp rw - tmpfs",
            "/foreign rw - tmpfs",
            1,
        )),
        Some(107)
    );
    for (target, expected) in [
        ("/etc/resolv.conf", 96),
        ("/run/user/example", 97),
        ("/sys/kernel/example", 98),
        ("/var/lib/example", 99),
        ("/home/example", 100),
        ("/usr/bin", 118),
        ("/usr/bin/example", 127),
        ("/usr/bin/example", 121),
        ("/usr/bin/example", 122),
        ("/usr/bin/tool/child", 123),
        ("/usr/bin/tool/child", 124),
        ("/usr/bin/tool/child", 125),
        ("/usr/lib/example", 109),
        ("/usr/lib64/example", 110),
        ("/usr/share/example", 111),
        ("/usr/local/example", 112),
        ("/usr/include/example", 113),
        ("/usr/libexec/example", 114),
        ("/usr/src/example", 115),
        ("/usr/sbin/example", 116),
        ("/usr/future/example", 117),
        ("/opt/example", 102),
        ("/root/example", 103),
        ("/tmp/example", 104),
        ("/proc/example", 105),
        ("/mnt/example", 106),
        ("/srv/example", 107),
    ] {
        let options = match expected {
            120 | 123 | 126 | 127 => "ro",
            121 | 124 => "rw",
            _ => "relatime",
        };
        let device = if expected == 126 { "0:2" } else { "0:7" };
        let unexpected = format!("{MOUNTS}7 1 {device} / {target} {options} - tmpfs tmpfs rw\n");
        assert_eq!(oracle::private_mount_failure(&unexpected), Some(expected));
        assert!(!oracle::private_mounts(&unexpected));
    }
    let same_device_read_only = format!("{MOUNTS}7 1 0:2 / /usr/bin/example ro - tmpfs tmpfs rw\n");
    assert_eq!(oracle::private_mount_failure(&same_device_read_only), None);
    assert!(oracle::private_mounts(&same_device_read_only));
    let duplicate_same_device_read_only =
        format!("{same_device_read_only}8 1 0:2 / /usr/bin/example ro - tmpfs tmpfs rw\n");
    assert_eq!(
        oracle::private_mount_failure(&duplicate_same_device_read_only),
        Some(91)
    );
    assert_eq!(
        oracle::private_mount_failure(
            &(MOUNTS.to_owned() + "7 1 0:7 / /usr ro - tmpfs tmpfs ro\n")
        ),
        Some(91)
    );
    assert_eq!(
        oracle::private_mount_failure(
            &MOUNTS.replacen("/dev rw - tmpfs", "/dev ro,rw - tmpfs", 1,)
        ),
        Some(92)
    );
    assert_eq!(
        oracle::private_mount_failure(&MOUNTS.replacen("/usr ro -", "/usr rw -", 1,)),
        Some(93)
    );
    assert_eq!(
        oracle::private_mount_failure(&MOUNTS.replacen(
            "/proc rw - proc proc rw",
            "/proc rw - tmpfs tmpfs rw",
            1,
        )),
        Some(94)
    );
    let missing_required = MOUNTS
        .lines()
        .filter(|line| !line.ends_with(" /tmp rw - tmpfs tmpfs rw"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(oracle::private_mount_failure(&missing_required), Some(95));
    assert_eq!(oracle::private_mount_result(Ok(MOUNTS.to_owned())), Ok(()));
}

#[test]
fn loopback_oracle_rejects_non_loopback_multiple_interfaces_and_routes() {
    assert!(!oracle::loopback_only(
        &DEVICES.replace("lo:", "eth0:"),
        ROUTES
    ));
    assert!(!oracle::loopback_only(
        &(DEVICES.to_owned() + "eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"),
        ROUTES
    ));
    assert!(!oracle::loopback_only(
        DEVICES,
        "Iface Destination\nlo 00000000\n"
    ));
    assert!(!oracle::loopback_only(
        "Inter-| Receive\n face | Transmit\nlo: 0 0\n",
        ROUTES
    ));
    assert!(!oracle::loopback_only(
        &DEVICES.replace(
            "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
            "0 x 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
        ),
        ROUTES
    ));
}

#[test]
fn loopback_oracle_rejects_bad_headers_empty_oversized_nul_and_non_ascii() {
    for value in ["", "Inter-| Receive\n", "é", "\0"] {
        assert!(!oracle::loopback_only(value, ROUTES));
        assert!(!oracle::loopback_only(DEVICES, value));
    }
    assert!(!oracle::loopback_only(&"x".repeat(65_537), ROUTES));
    assert!(!oracle::loopback_only(DEVICES, &"x".repeat(65_537)));
    assert!(!oracle::loopback_only(
        "Inter-| Receive\n face | Transmit\nlo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\nextra\n",
        ROUTES
    ));
}
