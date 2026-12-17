//! Pure selector/entry parsing only; no desktop, environment mutation or authority.

use super::*;
use std::{cell::Cell, format, os::unix::ffi::OsStringExt, vec};

const SOCKET: &str = "/synthetic-fixture/wayland-0";

fn entry(name: &str, value: &str) -> (OsString, OsString) {
    (OsString::from(name), OsString::from(value))
}

#[test]
fn canonical_ascii_paths_are_preserved_without_normalization() {
    for path in [
        "/a",
        SOCKET,
        "/Mixed_Case-7/.hidden/wayland.socket",
        "/.../..name/name../-/_",
    ] {
        let selector = TrustedDesktopWaylandV1::new(path).unwrap();
        assert!(selector.socket_path().eq(path));
        assert_eq!(selector.clone(), selector);
        let parsed = parse_environment([entry(DISPLAY_VARIABLE, path)]).unwrap();
        assert_eq!(parsed, selector);
    }
}

#[test]
fn selector_accepts_107_bytes_but_refuses_108_bytes() {
    let maximum = format!("/{}", "a".repeat(106));
    let oversized = format!("/{}", "a".repeat(107));
    assert_eq!(maximum.len(), 107);
    assert_eq!(oversized.len(), 108);
    let selector = TrustedDesktopWaylandV1::new(&maximum).unwrap();
    assert!(selector.socket_path().eq(&maximum));
    assert!(parse_environment([entry(DISPLAY_VARIABLE, &maximum)]).is_ok());
    assert_eq!(
        TrustedDesktopWaylandV1::new(&oversized),
        Err(TrustedDesktopErrorV1)
    );
    assert_eq!(
        parse_environment([entry(DISPLAY_VARIABLE, &oversized)]),
        Err(TrustedDesktopErrorV1)
    );
}

#[test]
fn empty_relative_dot_and_noncanonical_separator_paths_are_refused() {
    for path in [
        "",
        "/",
        "wayland-0",
        "./wayland-0",
        "../wayland-0",
        "//wayland-0",
        "/tmp//wayland-0",
        "/tmp/wayland-0/",
        "/./wayland-0",
        "/../wayland-0",
        "/tmp/./wayland-0",
        "/tmp/../wayland-0",
        "/tmp/.",
        "/tmp/..",
    ] {
        assert_eq!(
            TrustedDesktopWaylandV1::new(path),
            Err(TrustedDesktopErrorV1)
        );
        assert_eq!(
            parse_environment([entry(DISPLAY_VARIABLE, path)]),
            Err(TrustedDesktopErrorV1)
        );
    }
}

#[test]
fn every_ascii_byte_obeys_the_narrow_component_and_separator_syntax() {
    for byte in 0_u8..=127 {
        // A slash here separates two nonempty canonical components; a dot
        // remains inside a component, not a standalone dot path component.
        let path = format!("/parent/x{}y", char::from(byte));
        let permitted = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/');
        let result = TrustedDesktopWaylandV1::new(&path);
        assert_eq!(result.is_ok(), permitted);
        assert_eq!(
            parse_environment([entry(DISPLAY_VARIABLE, &path)]).is_ok(),
            permitted
        );
        if let Ok(selector) = result {
            assert!(selector.socket_path().eq(&path));
        }
    }
}

#[test]
fn unicode_and_embedded_nul_paths_are_refused() {
    for path in [
        "/tmp/\u{80}",
        "/tmp/é",
        "/tmp/漢字",
        "/tmp/😀",
        "/tmp/wayland-0\0",
        "/tmp/way\0land-0",
        "\0/tmp/wayland-0",
    ] {
        assert_eq!(
            TrustedDesktopWaylandV1::new(path),
            Err(TrustedDesktopErrorV1)
        );
        assert_eq!(
            parse_environment([entry(DISPLAY_VARIABLE, path)]),
            Err(TrustedDesktopErrorV1)
        );
    }
}

#[test]
fn selector_validation_is_not_a_socket_or_filesystem_lookup() {
    // These are syntax inputs, not paths opened or inspected by this test.
    // Acceptance must not imply that a path exists or identifies a socket.
    for path in [
        "/dev/null",
        "/proc/self/fd/0",
        "/synthetic-fixture/no-lookup-required",
    ] {
        let selector = TrustedDesktopWaylandV1::new(path).unwrap();
        assert!(selector.socket_path().eq(path));
        assert!(parse_environment([entry(DISPLAY_VARIABLE, path)]).is_ok());
    }
}

#[test]
fn renderer_environment_requires_exactly_one_correctly_named_entry() {
    assert_eq!(
        parse_environment(std::iter::empty()),
        Err(TrustedDesktopErrorV1)
    );
    for name in [
        "",
        "wayland_display",
        "WAYLAND_DISPLAY ",
        "DISPLAY",
        "WAYLAND_SOCKET",
        "GDK_BACKEND",
    ] {
        assert_eq!(
            parse_environment([entry(name, SOCKET)]),
            Err(TrustedDesktopErrorV1)
        );
    }
    for extra in [
        DISPLAY_VARIABLE,
        "DISPLAY",
        "WAYLAND_SOCKET",
        "XDG_RUNTIME_DIR",
        "GDK_BACKEND",
        "GSK_RENDERER",
    ] {
        assert_eq!(
            parse_environment([entry(DISPLAY_VARIABLE, SOCKET), entry(extra, SOCKET)]),
            Err(TrustedDesktopErrorV1)
        );
        assert_eq!(
            parse_environment([entry(extra, SOCKET), entry(DISPLAY_VARIABLE, SOCKET)]),
            Err(TrustedDesktopErrorV1)
        );
    }
    let selector = parse_environment([entry(DISPLAY_VARIABLE, SOCKET)]).unwrap();
    assert!(selector.socket_path().eq(SOCKET));
}

#[test]
fn renderer_environment_refuses_nonunicode_names_and_values() {
    assert_eq!(
        parse_environment([(OsString::from_vec(vec![0xff]), OsString::from(SOCKET))]),
        Err(TrustedDesktopErrorV1)
    );
    for bytes in [
        vec![b'/', 0xff],
        vec![b'/', 0xc0, 0xaf],
        vec![b'/', 0xed, 0xa0, 0x80],
    ] {
        assert_eq!(
            parse_environment([(OsString::from(DISPLAY_VARIABLE), OsString::from_vec(bytes))]),
            Err(TrustedDesktopErrorV1)
        );
    }
}

#[test]
fn renderer_environment_reads_at_most_two_items_even_from_an_infinite_iterator() {
    let calls = Cell::new(0);
    let entries = std::iter::from_fn(|| {
        calls.set(calls.get() + 1);
        assert!(
            calls.get() <= 2,
            "environment iterator exceeded its fixed bound"
        );
        Some(entry(DISPLAY_VARIABLE, SOCKET))
    });
    assert_eq!(parse_environment(entries), Err(TrustedDesktopErrorV1));
    assert_eq!(calls.get(), 2);

    let calls = Cell::new(0);
    let entries = std::iter::from_fn(|| {
        calls.set(calls.get() + 1);
        assert_eq!(calls.get(), 1, "wrong-name entry read an unnecessary item");
        Some(entry("DISPLAY", SOCKET))
    });
    assert_eq!(parse_environment(entries), Err(TrustedDesktopErrorV1));
    assert_eq!(calls.get(), 1);
}

#[test]
fn renderer_environment_checks_end_of_iterator_without_extra_reads() {
    for present in [false, true] {
        let calls = Cell::new(0);
        let entries = std::iter::from_fn(|| {
            calls.set(calls.get() + 1);
            assert!(calls.get() <= if present { 2 } else { 1 });
            (present && calls.get() == 1).then(|| entry(DISPLAY_VARIABLE, SOCKET))
        });
        assert_eq!(parse_environment(entries).is_ok(), present);
        assert_eq!(calls.get(), if present { 2 } else { 1 });
    }
}

#[test]
fn debug_and_error_diagnostics_do_not_contain_the_selector() {
    let selector = TrustedDesktopWaylandV1::new(SOCKET).unwrap();
    for diagnostic in [format!("{selector:?}"), format!("{selector:#?}")] {
        assert_eq!(diagnostic, "TrustedDesktopWaylandV1([REDACTED])");
        assert!(!diagnostic.contains(SOCKET));
    }
    assert_eq!(
        format!("{TrustedDesktopErrorV1:?}"),
        "TrustedDesktopErrorV1"
    );
    assert_eq!(
        format!("{TrustedDesktopErrorV1}"),
        "trusted desktop selection refused"
    );
}
