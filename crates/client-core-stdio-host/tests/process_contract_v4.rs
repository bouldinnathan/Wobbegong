use std::io::{Read, Write};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const BINARY: &str = env!("CARGO_BIN_EXE_wobbegong-client-core-host");
const PIPE_LIMIT: usize = 262_144;

struct OwnedChild(Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn read_bounded(reader: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    reader
        .take(u64::try_from(PIPE_LIMIT + 1).unwrap())
        .read_to_end(&mut bytes)
        .expect("owned host pipe reads");
    bytes
}

fn run(input: &[u8], arguments: &[&str]) -> Output {
    assert!(input.len() <= 131_072, "test input is bounded");
    let mut child = OwnedChild(
        Command::new(BINARY)
            .args(arguments)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the fixed host binary starts"),
    );
    let mut stdin = child.0.stdin.take().unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let stderr = child.0.stderr.take().unwrap();
    let input = input.to_vec();
    let writer = thread::spawn(move || stdin.write_all(&input));
    let output_reader = thread::spawn(move || read_bounded(stdout));
    let error_reader = thread::spawn(move || read_bounded(stderr));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("owned host can be polled") {
            break status;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            child.0.kill().expect("timed-out owned host is stopped");
            break child.0.wait().expect("timed-out owned host is reaped");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let write_result = writer.join().expect("bounded input writer joins");
    let stdout = output_reader.join().expect("bounded output reader joins");
    let stderr = error_reader.join().expect("bounded error reader joins");
    assert!(!timed_out, "owned host exceeded its five-second deadline");
    assert!(stdout.len() <= PIPE_LIMIT && stderr.len() <= PIPE_LIMIT);
    if status.success() {
        write_result.expect("successful host received the complete test input");
    }
    Output {
        status,
        stdout,
        stderr,
    }
}

fn payload(major: u16, request_id: u64, operation: &str, arguments: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "arguments": arguments,
        "operation": operation,
        "protocol": format!("org.wobbegong.client-core-stdio/v{major}"),
        "request_id": request_id,
        "version": {"major": major, "minor": 0}
    }))
    .unwrap()
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn frames(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        assert!(bytes.len() >= 4);
        let length = usize::try_from(u32::from_be_bytes(bytes[..4].try_into().unwrap())).unwrap();
        bytes = &bytes[4..];
        assert!((1..=65_536).contains(&length));
        assert!(bytes.len() >= length);
        result.push(&bytes[..length]);
        bytes = &bytes[length..];
    }
    result
}

#[test]
fn prior_protocol_status_and_modeled_error_bytes_remain_exact() {
    for major in 1..=3 {
        let mut input = frame(&payload(major, 1, "get_status", &json!({})));
        input.extend(frame(&payload(major, 2, "unlock_profile", &json!({}))));
        let switch = format!("--stdio-protocol-v{major}");
        let output = run(&input, &[&switch]);
        assert!(output.status.success());
        assert_eq!(output.stderr.len(), 0);
        let responses = frames(&output.stdout);
        assert_eq!(responses.len(), 2);
        let status = format!(
            "{{\"ok\":true,\"protocol\":\"org.wobbegong.client-core-stdio/v{major}\",\"request_id\":1,\"result\":{{\"status\":{{\"experimental_linux_spike\":true,\"local_only\":true,\"network_io_available\":false,\"platform_supported\":false,\"stable_projection\":false}}}},\"version\":{{\"major\":{major},\"minor\":0}}}}"
        );
        let error = format!(
            "{{\"error\":{{\"code\":\"ApprovalRequired\"}},\"ok\":false,\"protocol\":\"org.wobbegong.client-core-stdio/v{major}\",\"request_id\":2,\"version\":{{\"major\":{major},\"minor\":0}}}}"
        );
        assert_eq!(responses[0], status.as_bytes());
        assert_eq!(responses[1], error.as_bytes());
    }
}

#[test]
fn prior_protocols_never_admit_the_new_view_operations() {
    for major in 1..=3 {
        for (operation, arguments) in [
            ("capture_attachment_view", json!({})),
            ("consume_attachment_view", json!({"view_id": 1})),
            ("release_attachment_view", json!({"view_id": 1})),
            ("invalidate_views", json!({})),
        ] {
            let switch = format!("--stdio-protocol-v{major}");
            let output = run(
                &frame(&payload(major, 1, operation, &arguments)),
                &[&switch],
            );
            assert!(!output.status.success());
            assert_eq!(output.stdout.len(), 0);
            assert_eq!(output.stderr.len(), 0);
        }
    }
}

#[cfg(not(feature = "response-lifetime-evidence"))]
#[test]
fn default_host_does_not_admit_v4_cli() {
    let output = run(&[], &["--stdio-protocol-v4"]);
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, b"");
}

#[cfg(feature = "response-lifetime-evidence")]
mod enabled {
    use super::*;
    use wobbegong_client_core_stdio_host::{HostErrorCode, MAX_INTEGER, StdioHost};

    fn envelope(value: &Value, request_id: u64, generation: u64) {
        let object = value.as_object().unwrap();
        let expected = if value["ok"] == true {
            vec![
                "ok",
                "protocol",
                "request_id",
                "result",
                "version",
                "view_generation",
            ]
        } else {
            vec![
                "error",
                "ok",
                "protocol",
                "request_id",
                "version",
                "view_generation",
            ]
        };
        assert_eq!(
            object.keys().map(String::as_str).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(value["protocol"], "org.wobbegong.client-core-stdio/v4");
        assert_eq!(value["version"], json!({"major": 4, "minor": 0}));
        assert_eq!(value["request_id"], request_id);
        assert_eq!(value["view_generation"], generation);
        let bytes = serde_json::to_string(value).unwrap();
        for forbidden in [
            "RequestViewLease",
            "RequestViewOwner",
            "SessionHandle",
            "ProfileHandle",
            "<opaque>",
            "null",
        ] {
            assert!(!bytes.contains(forbidden), "opaque/core data is absent");
        }
        private_fields_absent(value);
    }

    fn private_fields_absent(value: &Value) {
        match value {
            Value::Object(object) => {
                for (name, child) in object {
                    assert!(
                        ![
                            "handle",
                            "session",
                            "secret",
                            "credential",
                            "key",
                            "core_request",
                            "deadline_ms",
                            "now_ms"
                        ]
                        .contains(&name.as_str())
                    );
                    private_fields_absent(child);
                }
            }
            Value::Array(items) => {
                for child in items {
                    private_fields_absent(child);
                }
            }
            _ => {}
        }
    }

    fn error(value: &Value, code: &str) {
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"], json!({"code": code}));
        assert!(value.get("result").is_none());
    }

    fn image(state: Value) -> Value {
        let mut attachment = json!({
            "declared_size_bytes": 32_768,
            "display_name": "synthetic-image-metadata.bin",
            "kind": "synthetic-image-metadata",
            "media_type": "image"
        });
        attachment["state"] = state;
        json!({"attachment": attachment})
    }

    struct Fixture {
        host: StdioHost,
        next: u64,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                host: StdioHost::new_v4().unwrap(),
                next: 1,
            }
        }

        fn call(&mut self, generation: u64, operation: &str, arguments: Value) -> Value {
            let request_id = self.next;
            self.next += 1;
            let mut request = json!({
                "operation": operation,
                "protocol": "org.wobbegong.client-core-stdio/v4",
                "request_id": request_id,
                "version": {"major": 4, "minor": 0}
            });
            request["arguments"] = arguments;
            let response = self
                .host
                .handle_payload(&serde_json::to_vec(&request).unwrap())
                .unwrap();
            let value = serde_json::from_slice(&response).unwrap();
            envelope(&value, request_id, generation);
            value
        }

        fn ready(completion: &str) -> Self {
            let mut fixture = Self::new();
            for (generation, operation, arguments) in [
                (1, "create_profile", json!({})),
                (1, "approve_second_device", json!({})),
                (2, "unlock_profile", json!({})),
                (3, "select_room", json!({"room": "synthetic-general"})),
                (
                    4,
                    "start_attachment",
                    json!({"attachment": "synthetic-image-metadata", "completion": completion}),
                ),
            ] {
                assert_eq!(fixture.call(generation, operation, arguments)["ok"], true);
            }
            fixture
        }

        fn capture(&mut self, generation: u64) -> u64 {
            let id = self.next;
            let captured = self.call(generation, "capture_attachment_view", json!({}));
            assert_eq!(captured["ok"], true);
            assert_eq!(captured["result"], json!({"view": {"view_id": id}}));
            id
        }

        fn pad_until(&mut self, next: u64, generation: u64) {
            assert!(next >= self.next && next - self.next <= 5_000);
            while self.next < next {
                assert_eq!(self.call(generation, "get_status", json!({}))["ok"], true);
            }
        }
    }

    #[test]
    fn fixed_child_transcript_captures_consumes_releases_and_invalidates() {
        let operations = [
            (1, "create_profile", json!({})),
            (1, "approve_second_device", json!({})),
            (2, "unlock_profile", json!({})),
            (3, "select_room", json!({"room": "synthetic-general"})),
            (
                4,
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
            ),
            (4, "capture_attachment_view", json!({})),
            (4, "consume_attachment_view", json!({"view_id": 6})),
            (4, "consume_attachment_view", json!({"view_id": 6})),
            (4, "capture_attachment_view", json!({})),
            (4, "release_attachment_view", json!({"view_id": 9})),
            (4, "release_attachment_view", json!({"view_id": 9})),
            (5, "invalidate_views", json!({})),
            (5, "capture_attachment_view", json!({})),
            (5, "get_attachment", json!({})),
            (5, "consume_attachment_view", json!({"view_id": 13})),
        ];
        let mut input = Vec::new();
        for (index, (_, operation, arguments)) in operations.iter().enumerate() {
            input.extend(frame(&payload(
                4,
                u64::try_from(index + 1).unwrap(),
                operation,
                arguments,
            )));
        }
        let output = run(&input, &["--stdio-protocol-v4"]);
        assert!(output.status.success());
        assert_eq!(output.stderr.len(), 0);
        let responses: Vec<Value> = frames(&output.stdout)
            .into_iter()
            .map(|bytes| serde_json::from_slice(bytes).unwrap())
            .collect();
        assert_eq!(responses.len(), operations.len());
        for (index, (response, (generation, _, _))) in responses.iter().zip(&operations).enumerate()
        {
            envelope(response, u64::try_from(index + 1).unwrap(), *generation);
        }
        assert_eq!(responses[5]["result"], json!({"view": {"view_id": 6}}));
        assert_eq!(responses[6]["result"], image(json!({"status": "queued"})));
        error(&responses[7], "StaleView");
        assert_eq!(responses[8]["result"], json!({"view": {"view_id": 9}}));
        assert_eq!(responses[9]["result"], json!({"released": true}));
        error(&responses[10], "StaleView");
        assert_eq!(responses[11]["result"], json!({"invalidated": true}));
        assert_eq!(responses[12]["result"], json!({"view": {"view_id": 13}}));
        assert_eq!(responses[13]["result"], responses[6]["result"]);
        assert_eq!(responses[14]["result"], responses[6]["result"]);
    }

    #[test]
    fn all_inherited_v3_operations_keep_their_closed_results_in_v4() {
        let mut operations = vec![
            ("get_status", json!({})),
            ("create_profile", json!({})),
            ("approve_second_device", json!({})),
            ("unlock_profile", json!({})),
            ("select_room", json!({"room": "synthetic-general"})),
            ("timeline_page", json!({"count": 3, "start": 0})),
            (
                "search_room",
                json!({"term": "status", "maximum_results": 1}),
            ),
            ("mark_room_read", json!({})),
            (
                "composer_preview",
                json!({"attachments": ["synthetic-document-metadata"], "template": "status-check"}),
            ),
            (
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "retryable-failure"}),
            ),
        ];
        for _ in 0..4 {
            operations.push(("advance_attachment", json!({})));
        }
        operations.extend([
            ("get_attachment", json!({})),
            ("retry_attachment", json!({})),
            ("advance_attachment", json!({})),
            ("cancel_attachment", json!({})),
            ("get_attachment", json!({})),
            (
                "verify_contribution_disabled",
                json!({"resource": "storage"}),
            ),
            (
                "verify_contribution_disabled",
                json!({"resource": "bandwidth"}),
            ),
            (
                "verify_contribution_disabled",
                json!({"resource": "compute"}),
            ),
            ("lock_profile", json!({})),
        ]);
        let mut results = Vec::new();
        for major in [3, 4] {
            let mut input = Vec::new();
            for (index, (operation, arguments)) in operations.iter().enumerate() {
                input.extend(frame(&payload(
                    major,
                    u64::try_from(index + 1).unwrap(),
                    operation,
                    arguments,
                )));
            }
            let switch = format!("--stdio-protocol-v{major}");
            let output = run(&input, &[&switch]);
            assert!(output.status.success());
            assert_eq!(output.stderr.len(), 0);
            let values: Vec<Value> = frames(&output.stdout)
                .into_iter()
                .map(|bytes| serde_json::from_slice(bytes).unwrap())
                .collect();
            assert_eq!(values.len(), operations.len());
            results.push(values);
        }
        let generations = [
            1, 1, 1, 2, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8, 8, 9, 10, 11, 11, 11, 11, 11, 12,
        ];
        for (index, (old, new)) in results[0].iter().zip(&results[1]).enumerate() {
            envelope(new, u64::try_from(index + 1).unwrap(), generations[index]);
            assert!(old.get("view_generation").is_none());
            assert_eq!(new["ok"], old["ok"]);
            assert_eq!(new.get("result"), old.get("result"));
            assert_eq!(new.get("error"), old.get("error"));
        }
    }

    #[test]
    fn every_mutating_attempt_invalidates_even_failed_or_same_value_attempts() {
        for (operation, arguments, expected_error) in [
            ("unlock_profile", json!({}), Some("AlreadyUnlocked")),
            ("lock_profile", json!({}), None),
            ("select_room", json!({"room": "synthetic-general"}), None),
            (
                "select_room",
                json!({"room": "synthetic-accessibility"}),
                None,
            ),
            (
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
                Some("AttachmentRequestPending"),
            ),
            ("advance_attachment", json!({}), None),
            ("cancel_attachment", json!({}), None),
            ("retry_attachment", json!({}), Some("RequestNotRetryable")),
            ("invalidate_views", json!({}), None),
        ] {
            let mut fixture = Fixture::ready("succeed");
            let view = fixture.capture(4);
            let changed = fixture.call(5, operation, arguments);
            if let Some(code) = expected_error {
                error(&changed, code);
            } else {
                assert_eq!(changed["ok"], true);
            }
            error(
                &fixture.call(5, "consume_attachment_view", json!({"view_id": view})),
                "StaleView",
            );
            error(
                &fixture.call(5, "release_attachment_view", json!({"view_id": view})),
                "StaleView",
            );
        }
    }

    #[test]
    fn failed_attempts_before_profile_also_advance_generation() {
        let mut fixture = Fixture::new();
        for (generation, operation, arguments, code) in [
            (2, "unlock_profile", json!({}), "ApprovalRequired"),
            (3, "lock_profile", json!({}), "AlreadyLocked"),
            (
                4,
                "select_room",
                json!({"room": "synthetic-general"}),
                "ProfileLocked",
            ),
            (
                5,
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
                "ProfileLocked",
            ),
            (6, "advance_attachment", json!({}), "ProfileLocked"),
            (7, "cancel_attachment", json!({}), "ProfileLocked"),
            (8, "retry_attachment", json!({}), "ProfileLocked"),
        ] {
            error(&fixture.call(generation, operation, arguments), code);
        }
        assert_eq!(
            fixture.call(9, "invalidate_views", json!({}))["result"],
            json!({"invalidated": true})
        );
        error(
            &fixture.call(9, "capture_attachment_view", json!({})),
            "ProfileLocked",
        );
        assert_eq!(fixture.call(9, "get_status", json!({}))["ok"], true);
    }

    #[test]
    fn lock_reunlock_and_same_room_selection_require_fresh_attachment() {
        let mut fixture = Fixture::ready("succeed");
        let prior = fixture.capture(4);
        assert_eq!(
            fixture.call(5, "lock_profile", json!({}))["result"]["profile"]["lock_state"],
            "locked"
        );
        error(
            &fixture.call(5, "consume_attachment_view", json!({"view_id": prior})),
            "StaleView",
        );
        error(
            &fixture.call(5, "capture_attachment_view", json!({})),
            "ProfileLocked",
        );
        error(&fixture.call(6, "lock_profile", json!({})), "AlreadyLocked");
        assert_eq!(fixture.call(7, "unlock_profile", json!({}))["ok"], true);
        error(
            &fixture.call(7, "capture_attachment_view", json!({})),
            "RoomSelectionRequired",
        );
        assert_eq!(
            fixture.call(8, "select_room", json!({"room": "synthetic-general"}))["ok"],
            true
        );
        error(
            &fixture.call(8, "capture_attachment_view", json!({})),
            "AttachmentRequestRequired",
        );
        assert_eq!(
            fixture.call(
                9,
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "succeed"})
            )["ok"],
            true
        );
        let fresh = fixture.capture(9);
        assert_eq!(
            fixture.call(9, "consume_attachment_view", json!({"view_id": fresh}))["result"],
            image(json!({"status": "queued"}))
        );
    }

    #[test]
    fn capacity_release_consume_and_repeated_invalidation_are_exact() {
        let mut fixture = Fixture::ready("succeed");
        let views: Vec<_> = (0..8).map(|_| fixture.capture(4)).collect();
        error(
            &fixture.call(4, "capture_attachment_view", json!({})),
            "ViewCapacityExceeded",
        );
        error(
            &fixture.call(
                4,
                "release_attachment_view",
                json!({"view_id": MAX_INTEGER}),
            ),
            "StaleView",
        );
        error(
            &fixture.call(4, "capture_attachment_view", json!({})),
            "ViewCapacityExceeded",
        );
        assert_eq!(
            fixture.call(4, "release_attachment_view", json!({"view_id": views[0]}))["result"],
            json!({"released": true})
        );
        let replacement = fixture.capture(4);
        error(
            &fixture.call(4, "capture_attachment_view", json!({})),
            "ViewCapacityExceeded",
        );
        error(
            &fixture.call(4, "consume_attachment_view", json!({"view_id": views[0]})),
            "StaleView",
        );
        assert_eq!(
            fixture.call(
                4,
                "consume_attachment_view",
                json!({"view_id": replacement})
            )["result"],
            image(json!({"status": "queued"}))
        );
        error(
            &fixture.call(
                4,
                "consume_attachment_view",
                json!({"view_id": replacement}),
            ),
            "StaleView",
        );
        fixture.capture(4);
        for generation in [5, 6] {
            assert_eq!(
                fixture.call(generation, "invalidate_views", json!({}))["result"],
                json!({"invalidated": true})
            );
        }
        for view in views {
            error(
                &fixture.call(6, "consume_attachment_view", json!({"view_id": view})),
                "StaleView",
            );
        }
        for _ in 0..8 {
            fixture.capture(6);
        }
        error(
            &fixture.call(6, "capture_attachment_view", json!({})),
            "ViewCapacityExceeded",
        );
    }

    #[test]
    fn valid_version_mismatch_consumes_envelope_id_but_does_not_invalidate() {
        let mut fixture = Fixture::ready("succeed");
        let view = fixture.capture(4);
        let mut request: Value =
            serde_json::from_slice(&payload(4, fixture.next, "advance_attachment", &json!({})))
                .unwrap();
        request["version"]["minor"] = json!(1);
        let bytes = fixture
            .host
            .handle_payload(&serde_json::to_vec(&request).unwrap())
            .unwrap();
        let response: Value = serde_json::from_slice(&bytes).unwrap();
        envelope(&response, fixture.next, 4);
        fixture.next += 1;
        error(&response, "VersionMismatch");
        assert_eq!(
            fixture.call(4, "consume_attachment_view", json!({"view_id": view}))["result"],
            image(json!({"status": "queued"}))
        );
    }

    #[test]
    fn pending_expiry_uses_start_deadline_and_does_not_install_a_terminal_result() {
        let mut fixture = Fixture::ready("succeed");
        let before = fixture.capture(4);
        let at = fixture.capture(4);
        fixture.pad_until(104, 4);
        assert_eq!(
            fixture.call(4, "consume_attachment_view", json!({"view_id": before}))["result"],
            image(json!({"status": "queued"}))
        );
        error(
            &fixture.call(4, "consume_attachment_view", json!({"view_id": at})),
            "ViewExpired",
        );
        error(
            &fixture.call(4, "release_attachment_view", json!({"view_id": at})),
            "StaleView",
        );
        error(
            &fixture.call(4, "capture_attachment_view", json!({})),
            "ViewExpired",
        );
        assert_eq!(
            fixture.call(4, "get_attachment", json!({}))["result"],
            image(json!({"status": "queued"}))
        );
        let failed = fixture.call(5, "advance_attachment", json!({}));
        assert_eq!(
            failed["result"],
            image(json!({"status": "failed", "code": "deadline-expired", "retryable": true}))
        );
        let terminal = fixture.capture(5);
        assert_eq!(
            fixture.call(5, "consume_attachment_view", json!({"view_id": terminal}))["result"],
            failed["result"]
        );
    }

    #[test]
    fn retry_after_old_deadline_gets_a_fresh_envelope_based_deadline() {
        let mut fixture = Fixture::ready("retryable-failure");
        for generation in 5..=8 {
            fixture.call(generation, "advance_attachment", json!({}));
        }
        fixture.pad_until(150, 8);
        assert_eq!(
            fixture.call(9, "retry_attachment", json!({}))["result"],
            image(json!({"status": "queued"}))
        );
        let before = fixture.capture(9);
        let at = fixture.capture(9);
        fixture.pad_until(249, 9);
        assert_eq!(
            fixture.call(9, "consume_attachment_view", json!({"view_id": before}))["result"],
            image(json!({"status": "queued"}))
        );
        error(
            &fixture.call(9, "consume_attachment_view", json!({"view_id": at})),
            "ViewExpired",
        );
        assert_eq!(
            fixture.call(9, "get_attachment", json!({}))["result"],
            image(json!({"status": "queued"}))
        );
    }

    #[test]
    fn terminal_capture_has_exact_five_thousand_envelope_lifetime() {
        let mut fixture = Fixture::ready("succeed");
        for generation in 5..=8 {
            fixture.call(generation, "advance_attachment", json!({}));
        }
        let before = fixture.capture(8);
        let at = fixture.capture(8);
        assert_eq!((before, at), (10, 11));
        fixture.pad_until(5_009, 8);
        assert_eq!(
            fixture.call(8, "consume_attachment_view", json!({"view_id": before}))["result"],
            image(json!({"status": "ready"}))
        );
        fixture.call(8, "get_status", json!({}));
        error(
            &fixture.call(8, "consume_attachment_view", json!({"view_id": at})),
            "ViewExpired",
        );
        error(
            &fixture.call(8, "consume_attachment_view", json!({"view_id": at})),
            "StaleView",
        );
        let fresh = fixture.capture(8);
        assert_eq!(
            fixture.call(8, "consume_attachment_view", json!({"view_id": fresh}))["result"],
            image(json!({"status": "ready"}))
        );
        error(
            &fixture.call(9, "advance_attachment", json!({})),
            "DuplicateTerminalResult",
        );
    }

    #[test]
    fn retry_and_terminal_replacement_make_previous_views_stale() {
        let mut fixture = Fixture::ready("retryable-failure");
        for generation in 5..=8 {
            fixture.call(generation, "advance_attachment", json!({}));
        }
        let failed = fixture.capture(8);
        assert_eq!(
            fixture.call(9, "retry_attachment", json!({}))["result"],
            image(json!({"status": "queued"}))
        );
        error(
            &fixture.call(9, "consume_attachment_view", json!({"view_id": failed})),
            "StaleView",
        );
        let pending = fixture.capture(9);
        error(
            &fixture.call(10, "retry_attachment", json!({})),
            "RequestNotRetryable",
        );
        error(
            &fixture.call(10, "consume_attachment_view", json!({"view_id": pending})),
            "StaleView",
        );
        assert_eq!(fixture.call(11, "cancel_attachment", json!({}))["ok"], true);
        let cancelled = fixture.capture(11);
        assert_eq!(
            fixture.call(
                12,
                "start_attachment",
                json!({"attachment": "synthetic-document-metadata", "completion": "succeed"})
            )["ok"],
            true
        );
        error(
            &fixture.call(12, "consume_attachment_view", json!({"view_id": cancelled})),
            "StaleView",
        );
        let fresh = fixture.capture(12);
        let current = fixture.call(12, "consume_attachment_view", json!({"view_id": fresh}));
        assert_eq!(
            current["result"]["attachment"]["kind"],
            "synthetic-document-metadata"
        );
        assert_eq!(
            current["result"]["attachment"]["state"],
            json!({"status": "queued"})
        );
    }

    #[test]
    fn host_state_is_independent_but_bare_wire_ids_are_connection_local() {
        let mut first = Fixture::ready("succeed");
        let mut second = Fixture::ready("succeed");
        let first_view = first.capture(4);
        let second_view = second.capture(4);
        assert_eq!(
            first_view, second_view,
            "wire numbers carry no origin claim"
        );
        first.call(5, "invalidate_views", json!({}));
        error(
            &first.call(5, "consume_attachment_view", json!({"view_id": first_view})),
            "StaleView",
        );
        assert_eq!(
            second.call(4, "consume_attachment_view", json!({"view_id": first_view}))["result"],
            image(json!({"status": "queued"}))
        );
        let fresh = first.capture(5);
        drop(first);
        error(
            &second.call(4, "consume_attachment_view", json!({"view_id": fresh})),
            "StaleView",
        );
        let current = second.capture(4);
        assert_eq!(
            second.call(4, "consume_attachment_view", json!({"view_id": current}))["result"],
            image(json!({"status": "queued"}))
        );
    }

    #[test]
    fn malformed_reference_shapes_poison_the_public_host_without_echo() {
        let mut hostile = vec![
            ("capture_attachment_view", json!({"view_id": 1})),
            ("invalidate_views", json!({"generation": 1})),
            ("consume_attachment_view", json!({})),
            (
                "release_attachment_view",
                json!({"view_id": 1, "extra": true}),
            ),
        ];
        for operation in ["consume_attachment_view", "release_attachment_view"] {
            for id in [
                json!(0),
                json!(-1),
                json!(1.0),
                json!(true),
                json!(null),
                json!("1"),
                json!([1]),
                json!({"id": 1}),
                json!(MAX_INTEGER + 1),
            ] {
                hostile.push((operation, json!({"view_id": id})));
            }
        }
        for (operation, arguments) in hostile {
            let mut fixture = Fixture::ready("succeed");
            let view = fixture.capture(4);
            assert!(
                fixture
                    .host
                    .handle_payload(&payload(4, fixture.next, operation, &arguments))
                    .is_err()
            );
            for id in [fixture.next, fixture.next + 1] {
                assert_eq!(
                    fixture
                        .host
                        .handle_payload(&payload(
                            4,
                            id,
                            "consume_attachment_view",
                            &json!({"view_id": view})
                        ))
                        .unwrap_err()
                        .code(),
                    HostErrorCode::ProtocolViolation
                );
            }
        }
    }

    #[test]
    fn child_rejects_hostile_json_frames_and_envelopes_silently() {
        let mut hostile = vec![
            vec![0, 0, 0, 0],
            65_537_u32.to_be_bytes().to_vec(),
            vec![0, 0],
            vec![0, 0, 0, 2, b'{'],
            frame(br#"{"arguments":{"view_id":1,"view_id":2},"operation":"consume_attachment_view","protocol":"org.wobbegong.client-core-stdio/v4","request_id":1,"version":{"major":4,"minor":0}}"#),
            frame(br#"{"arguments":{},"operation":"invalidate_views","protocol":"org.wobbegong.client-core-stdio/v4","request_id":1,"version":{"major":4,"minor":0}} false"#),
            frame(&payload(4, 2, "get_status", &json!({}))),
            frame(&payload(3, 1, "get_status", &json!({}))),
            frame(&payload(4, 1, "consume_attachment_view", &json!({"view_id": 0}))),
            frame(&payload(4, 1, "capture_attachment_view", &json!({"now_ms": 10}))),
            frame(&payload(4, 1, "release_attachment_view", &json!({"view_id": 1, "path": "/untrusted-input"}))),
            frame(&payload(4, 1, "send_message", &json!({"body": "untrusted-input"}))),
            frame(&payload(4, 1, "capture_attachment_view", &json!({"text": "x".repeat(4_097)}))),
        ];
        let mut duplicate_id = frame(&payload(4, 1, "get_status", &json!({})));
        duplicate_id.extend(frame(&payload(4, 1, "get_status", &json!({}))));
        let duplicate_output = run(&duplicate_id, &["--stdio-protocol-v4"]);
        assert!(!duplicate_output.status.success());
        assert_eq!(duplicate_output.stderr.len(), 0);
        assert_eq!(frames(&duplicate_output.stdout).len(), 1);
        for input in &mut hostile {
            input.extend(frame(&payload(4, 2, "get_status", &json!({}))));
            let output = run(input, &["--stdio-protocol-v4"]);
            assert!(!output.status.success());
            assert_eq!(output.stdout.len(), 0);
            assert_eq!(output.stderr.len(), 0);
        }
    }

    #[test]
    fn v4_cli_is_exact_explicit_and_silent() {
        let accepted = run(&[], &["--stdio-protocol-v4"]);
        assert!(accepted.status.success());
        assert!(accepted.stdout.is_empty() && accepted.stderr.is_empty());
        for arguments in [
            vec![],
            vec!["--stdio-protocol-v4=true"],
            vec!["--stdio-protocol-v4", "extra"],
            vec!["--stdio-protocol-v4", "--stdio-protocol-v3"],
            vec!["--stdio-protocol-v5"],
        ] {
            let output = run(&[], &arguments);
            assert!(!output.status.success());
            assert_eq!(output.stdout.len(), 0);
            assert_eq!(output.stderr.len(), 0);
        }
    }
}
