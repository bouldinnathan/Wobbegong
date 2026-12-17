use super::*;

#[test]
fn local_file_uri_preserves_encoded_bytes_without_network_authority() {
    assert_eq!(
        local_path("file:///tmp/report%20one%25.txt").unwrap(),
        PathBuf::from("/tmp/report one%.txt")
    );
    assert_eq!(
        local_path("file:///tmp/%FF")
            .unwrap()
            .into_os_string()
            .into_vec(),
        b"/tmp/\xff"
    );
    for value in [
        "https://example/test",
        "file://host/tmp/file",
        "file:/tmp/file",
        "file:///",
        "file:///tmp/",
        "file:///tmp/../file",
        "file:///tmp/%2e/file",
        "file:///tmp/%00",
        "file:///tmp/%",
        "file:///tmp/%gg",
        "file:///tmp/file?query",
        "file:///tmp/file#fragment",
        "file:////tmp/file",
    ] {
        assert!(local_path(value).is_err());
    }
}

#[test]
fn selection_path_bounds_apply_before_and_after_decoding() {
    assert!(local_path(&format!("file:///{}", "a".repeat(4095))).is_ok());
    assert!(local_path(&format!("file:///{}", "a".repeat(4096))).is_err());
    assert!(local_path(&format!("file:///{}", "%61".repeat(4096))).is_err());
}

#[test]
fn parent_is_required_and_bounded() {
    for parent in [
        "",
        "wayland:",
        "x11:",
        "x11:xyz",
        "wayland:bad\nparent",
        "https://host",
        "wayland:has space",
    ] {
        assert!(!parent_valid(parent));
    }
    assert!(parent_valid("wayland:synthetic-parent"));
    assert!(parent_valid("x11:123abc"));
    assert!(!parent_valid(&format!("wayland:{}", "a".repeat(4096))));
}

#[test]
fn stopped_expired_or_unparented_request_cannot_connect() {
    let stop = AtomicBool::new(true);
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    for (cancelled, deadline, parent) in [
        (
            true,
            Instant::now() + Duration::from_secs(60),
            "wayland:test",
        ),
        (false, Instant::now(), "wayland:test"),
        (false, Instant::now() + Duration::from_secs(60), ""),
    ] {
        stop.store(cancelled, Ordering::Release);
        assert_eq!(
            futures_lite::future::block_on(retain_open(&stop, deadline, parent, &sender)),
            Err(Failure::Unavailable)
        );
        assert!(receiver.try_recv().is_err());
    }
}

#[test]
fn response_requires_one_bounded_local_path_and_success() {
    fn response(code: u32, uris: Vec<String>) -> zbus::Message {
        let values = HashMap::from([("uris", Value::from(uris))]);
        zbus::Message::signal("/test", "org.example.Test", "Response")
            .build(&(code, values))
            .unwrap()
    }
    assert_eq!(
        selected(&response(0, vec!["file:///tmp/test".into()])).unwrap(),
        PathBuf::from("/tmp/test")
    );
    for (code, uris) in [
        (1, vec!["file:///tmp/test".into()]),
        (0, vec![]),
        (0, vec!["file:///tmp/a".into(), "file:///tmp/b".into()]),
        (0, vec!["file://remote/tmp/test".into()]),
        (0, vec![format!("file:///{}", "a".repeat(20_000))]),
    ] {
        assert!(selected(&response(code, uris)).is_err());
    }
    let wrong = zbus::Message::signal("/test", "org.example.Test", "Response")
        .build(&"wrong body")
        .unwrap();
    assert!(selected(&wrong).is_err());
}
