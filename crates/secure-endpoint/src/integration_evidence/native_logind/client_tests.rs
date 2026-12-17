use super::enabled::namespace_pid;
use super::enabled::service_identity;
use std::{collections::HashMap, os::fd::OwnedFd};
use zbus::{
    Message,
    wire::{Fd, OwnedVariant as OwnedValue, Variant as Value},
};

fn credentials_message(sender: &str, values: &HashMap<&str, OwnedValue>) -> Message {
    let call = Message::method_call("/org/freedesktop/DBus", "GetConnectionCredentials")
        .sender(":1.10")
        .build(&(":1.42",))
        .unwrap();
    Message::method_return(&call.header())
        .sender(sender)
        .build(values)
        .unwrap()
}

fn process_properties(fd: OwnedFd) -> HashMap<&'static str, OwnedValue> {
    HashMap::from([
        (
            "UnixUserID",
            OwnedValue::from(rustix::process::getuid().as_raw()),
        ),
        ("ProcessID", OwnedValue::from(std::process::id())),
        (
            "ProcessFD",
            OwnedValue::try_from(Value::from(Fd::from(fd))).unwrap(),
        ),
    ])
}

#[test]
fn bus_process_identity_requires_exact_live_fd_and_authenticated_credentials() {
    const BUS: &str = "org.freedesktop.DBus";
    let uid = rustix::process::getuid().as_raw();
    // Kernel-only self observation: no session bus, child, keyring or profile.
    // The private-bus fixture separately proves the real daemon's credential reply.
    for fault in [
        "none",
        "sender",
        "uid",
        "pid",
        "missing-fd",
        "wrong-fd",
        "width",
        "extra-fd",
    ] {
        let fd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let mut values = process_properties(fd);
        match fault {
            "sender" | "none" => (),
            "uid" => {
                values.insert("UnixUserID", uid.wrapping_add(1).into());
            }
            "pid" => {
                values.insert("ProcessID", 0_u32.into());
            }
            "missing-fd" => {
                values.remove("ProcessFD");
            }
            "wrong-fd" => {
                values = process_properties(std::fs::File::open("/dev/null").unwrap().into());
            }
            "width" => {
                values.insert("ProcessID", u64::from(std::process::id()).into());
            }
            "extra-fd" => {
                let extra: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
                values.insert(
                    "example.ExtraFD",
                    OwnedValue::try_from(Value::from(Fd::from(extra))).unwrap(),
                );
            }
            _ => unreachable!(),
        }
        let message = credentials_message(if fault == "sender" { ":1.42" } else { BUS }, &values);
        let result = service_identity(&message, uid);
        if fault == "none" {
            assert_eq!(result.unwrap().1, std::process::id());
        } else {
            assert!(result.is_err(), "{fault}");
        }
    }
}

#[test]
fn namespace_identity_requires_one_exact_live_pid_in_both_fields() {
    for bytes in [
        b"Pid:\t42\nNSpid:\t42\n".as_slice(),
        b"Other: opaque\nNSpid: 42\nPid: 42\n",
    ] {
        assert_eq!(namespace_pid(bytes).unwrap(), 42);
    }
    for bytes in [
        b"".as_slice(),
        b"Pid: 42\n",
        b"NSpid: 42\n",
        b"Pid: 42\nNSpid: 42 1\n",
        b"Pid: 42\nNSpid: 43\n",
        b"Pid: -1\nNSpid: -1\n",
        b"Pid: 0\nNSpid: 0\n",
        b"Pid: 42\nPid: 42\nNSpid: 42\n",
        b"Pid: 42\nNSpid: 42\nNSpid: 42\n",
        b"Pid: +42\nNSpid: 42\n",
        b"Pid: 4294967295\nNSpid: 4294967295\n",
        b"Pid: 999999999999999999999\nNSpid: 42\n",
        b"Pid: 42\nNSpid: \xff\n",
        b"Pid: 42\nNSpid: 4\t2\n",
    ] {
        assert!(namespace_pid(bytes).is_err());
    }
    assert!(namespace_pid(&vec![b' '; 16_385]).is_err());
}
