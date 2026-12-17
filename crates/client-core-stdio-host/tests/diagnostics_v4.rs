use std::io::{Read, Write};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const BINARY: &str = env!("CARGO_BIN_EXE_wobbegong-client-core-host");
const PIPE_LIMIT: usize = 131_072;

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
        .expect("owned pipe reads");
    bytes
}

fn run(input: &[u8], arguments: &[&str]) -> Output {
    assert!(input.len() <= 65_536, "fixed test input is bounded");
    let mut child = OwnedChild(
        Command::new(BINARY)
            .args(arguments)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("fixed host starts"),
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
        if let Some(status) = child.0.try_wait().expect("owned host is polled") {
            break status;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            child.0.kill().expect("owned timed-out host stops");
            break child.0.wait().expect("owned timed-out host is reaped");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let write_result = writer.join().expect("owned input writer joins");
    let stdout = output_reader.join().expect("owned output reader joins");
    let stderr = error_reader.join().expect("owned error reader joins");
    assert!(!timed_out, "fixed child exceeded its deadline");
    assert!(stdout.len() <= PIPE_LIMIT && stderr.len() <= PIPE_LIMIT);
    if status.success() {
        write_result.expect("successful host received all fixed input");
    }
    Output {
        status,
        stdout,
        stderr,
    }
}

fn payload(major: u16, id: u64, operation: &str, arguments: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "arguments": arguments, "operation": operation,
        "protocol": format!("org.wobbegong.client-core-stdio/v{major}"),
        "request_id": id, "version": {"major": major, "minor": 0}
    }))
    .unwrap()
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut result = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    result.extend_from_slice(payload);
    result
}

#[test]
fn legacy_modes_reject_diagnostics_without_response_or_later_dispatch() {
    for major in 1..=3 {
        let mut input = frame(&payload(major, 1, "export_diagnostics", &json!({})));
        input.extend(frame(&payload(major, 2, "get_status", &json!({}))));
        let switch = format!("--stdio-protocol-v{major}");
        let output = run(&input, &[&switch]);
        assert!(!output.status.success());
        assert_eq!(output.stdout.len(), 0);
        assert_eq!(output.stderr.len(), 0);
    }
    let output = run(
        &frame(&payload(1, 1, "export_diagnostics", &json!({}))),
        &[],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

#[cfg(not(feature = "response-lifetime-evidence"))]
#[test]
fn default_build_does_not_admit_v4_diagnostics() {
    let output = run(
        &frame(&payload(4, 1, "export_diagnostics", &json!({}))),
        &["--stdio-protocol-v4"],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

#[cfg(feature = "response-lifetime-evidence")]
mod enabled {
    use super::*;
    use wobbegong_client_core_stdio_host::{HostErrorCode, StdioHost};

    fn diagnostics_text(pending: u64, terminal: u64) -> String {
        format!(
            concat!(
                "wobbegong-client-core-api-diagnostics-v1\n",
                "api=1.0\n",
                "fixture=synthetic-linux-boundary\n",
                "network=absent\n",
                "stable_projection=false\n",
                "platform_support=false\n",
                "crypto_economic_moratorium=active\n",
                "workload_safety_moratorium=active\n",
                "scope=authorized-profile\n",
                "active_profiles=1\n",
                "active_sessions=1\n",
                "pending_actions=0\n",
                "pending_requests={}\n",
                "terminal_requests={}\n"
            ),
            pending, terminal,
        )
    }

    fn assert_diagnostics(value: &Value, id: u64, generation: u64, pending: u64, terminal: u64) {
        let text = diagnostics_text(pending, terminal);
        assert_eq!(text.lines().count(), 14);
        assert!(text.ends_with('\n') && text.len() <= 1_024);
        assert_eq!(
            value,
            &json!({
                "ok": true, "protocol": "org.wobbegong.client-core-stdio/v4",
                "request_id": id, "version": {"major": 4, "minor": 0},
                "view_generation": generation,
                "result": {"diagnostics": {"format_version": {"major": 1, "minor": 0}, "text": text}}
            })
        );
        let actual = value["result"]["diagnostics"]["text"].as_str().unwrap();
        for forbidden in [
            "ProfileHandle",
            "SessionHandle",
            "RoomHandle",
            "RequestId",
            "ViewLease",
            "Synthetic general",
            "synthetic-general",
            "attachment",
            "private-state",
            "token",
        ] {
            assert!(
                !actual.contains(forbidden),
                "only the exact diagnostics fields are exported"
            );
        }
    }

    struct Fixture {
        host: StdioHost,
        next: u64,
        generation: u64,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                host: StdioHost::new_v4().unwrap(),
                next: 1,
                generation: 1,
            }
        }

        fn call(&mut self, operation: &str, arguments: Value) -> Value {
            if matches!(
                operation,
                "unlock_profile"
                    | "lock_profile"
                    | "select_room"
                    | "start_attachment"
                    | "advance_attachment"
                    | "cancel_attachment"
                    | "retry_attachment"
                    | "invalidate_views"
            ) {
                self.generation += 1;
            }
            let id = self.next;
            self.next += 1;
            let mut request = json!({
                "operation": operation, "protocol": "org.wobbegong.client-core-stdio/v4",
                "request_id": id, "version": {"major": 4, "minor": 0}
            });
            request["arguments"] = arguments;
            let bytes = self
                .host
                .handle_payload(&serde_json::to_vec(&request).unwrap())
                .unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["protocol"], "org.wobbegong.client-core-stdio/v4");
            assert_eq!(value["version"], json!({"major": 4, "minor": 0}));
            assert_eq!(value["request_id"], id);
            assert_eq!(value["view_generation"], self.generation);
            value
        }

        fn success(&mut self, operation: &str, arguments: Value) -> Value {
            let value = self.call(operation, arguments);
            assert_eq!(value["ok"], true);
            value["result"].clone()
        }

        fn error(&mut self, operation: &str, arguments: Value, code: &str) {
            let value = self.call(operation, arguments);
            assert_eq!(
                value,
                json!({
                    "error": {"code": code}, "ok": false,
                    "protocol": "org.wobbegong.client-core-stdio/v4", "request_id": self.next - 1,
                    "version": {"major": 4, "minor": 0}, "view_generation": self.generation
                })
            );
        }

        fn diagnostics(&mut self, pending: u64, terminal: u64) {
            let id = self.next;
            let value = self.call("export_diagnostics", json!({}));
            assert_diagnostics(&value, id, self.generation, pending, terminal);
        }

        fn unlocked() -> Self {
            let mut fixture = Self::new();
            for operation in ["create_profile", "approve_second_device", "unlock_profile"] {
                fixture.success(operation, json!({}));
            }
            fixture
        }

        fn ready(completion: &str) -> Self {
            let mut fixture = Self::unlocked();
            fixture.success("select_room", json!({"room": "synthetic-general"}));
            fixture.start(completion);
            fixture
        }

        fn start(&mut self, completion: &str) {
            self.success(
                "start_attachment",
                json!({
                    "attachment": "synthetic-image-metadata", "completion": completion
                }),
            );
        }

        fn capture(&mut self) -> u64 {
            let id = self.next;
            assert_eq!(
                self.success("capture_attachment_view", json!({})),
                json!({"view": {"view_id": id}})
            );
            id
        }
    }

    #[test]
    fn locked_refusals_are_nonterminal_and_unlocked_export_needs_no_room() {
        let mut fixture = Fixture::new();
        fixture.error("export_diagnostics", json!({}), "ProfileLocked");
        fixture.success("get_status", json!({}));
        fixture.success("create_profile", json!({}));
        fixture.error("export_diagnostics", json!({}), "ProfileLocked");
        fixture.success("approve_second_device", json!({}));
        fixture.error("export_diagnostics", json!({}), "ProfileLocked");
        fixture.success("unlock_profile", json!({}));
        for _ in 0..3 {
            fixture.diagnostics(0, 0);
        }
        fixture.error("get_attachment", json!({}), "RoomSelectionRequired");
        fixture.success("lock_profile", json!({}));
        fixture.error("export_diagnostics", json!({}), "ProfileLocked");
        fixture.success("unlock_profile", json!({}));
        fixture.diagnostics(0, 0);
    }

    #[test]
    fn actual_child_exports_exact_utf8_without_file_or_room_arguments() {
        let operations = [
            "export_diagnostics",
            "create_profile",
            "export_diagnostics",
            "approve_second_device",
            "unlock_profile",
            "export_diagnostics",
            "export_diagnostics",
            "lock_profile",
            "export_diagnostics",
        ];
        let mut input = Vec::new();
        for (index, operation) in operations.iter().enumerate() {
            input.extend(frame(&payload(
                4,
                u64::try_from(index + 1).unwrap(),
                operation,
                &json!({}),
            )));
        }
        let output = run(&input, &["--stdio-protocol-v4"]);
        assert!(output.status.success() && output.stderr.is_empty());
        let mut bytes = output.stdout.as_slice();
        let mut responses = Vec::new();
        while !bytes.is_empty() {
            assert!(bytes.len() >= 4);
            let length =
                usize::try_from(u32::from_be_bytes(bytes[..4].try_into().unwrap())).unwrap();
            assert!((1..=65_536).contains(&length) && bytes.len() >= length + 4);
            responses.push(serde_json::from_slice::<Value>(&bytes[4..length + 4]).unwrap());
            bytes = &bytes[length + 4..];
        }
        assert_eq!(responses.len(), operations.len());
        assert_diagnostics(&responses[5], 6, 2, 0, 0);
        assert_diagnostics(&responses[6], 7, 2, 0, 0);
        for index in [0, 2, 8] {
            assert_eq!(responses[index]["ok"], false);
            assert_eq!(responses[index]["error"], json!({"code": "ProfileLocked"}));
        }
    }

    #[test]
    fn counts_follow_retained_requests_not_room_projection_or_polling() {
        let mut fixture = Fixture::ready("succeed");
        fixture.diagnostics(1, 0);
        let progressing = fixture.success("advance_attachment", json!({}));
        assert_eq!(
            progressing["attachment"]["state"]["progress_basis_points"],
            2_500
        );
        fixture.diagnostics(1, 0);
        for _ in 0..3 {
            fixture.success("advance_attachment", json!({}));
        }
        fixture.diagnostics(0, 1);
        fixture.success("select_room", json!({"room": "synthetic-accessibility"}));
        fixture.diagnostics(0, 1);
        fixture.start("retryable-failure");
        fixture.diagnostics(1, 1);
        for _ in 0..4 {
            fixture.success("advance_attachment", json!({}));
        }
        fixture.diagnostics(0, 2);
        fixture.success("retry_attachment", json!({}));
        fixture.diagnostics(1, 2);
        fixture.success("select_room", json!({"room": "synthetic-diagnostics"}));
        fixture.diagnostics(1, 2);
        fixture.success("lock_profile", json!({}));
        fixture.error("export_diagnostics", json!({}), "ProfileLocked");
        fixture.success("unlock_profile", json!({}));
        fixture.diagnostics(0, 0);
    }

    #[test]
    fn reading_diagnostics_preserves_leases_and_allocates_no_request_or_view() {
        let mut fixture = Fixture::ready("succeed");
        let attachment = fixture.success("get_attachment", json!({}));
        let first = fixture.capture();
        fixture.diagnostics(1, 0);
        assert_eq!(
            fixture.success("consume_attachment_view", json!({"view_id": first})),
            attachment
        );
        fixture.error(
            "consume_attachment_view",
            json!({"view_id": first}),
            "StaleView",
        );
        let leases: Vec<_> = (0..8).map(|_| fixture.capture()).collect();
        fixture.diagnostics(1, 0);
        fixture.error("capture_attachment_view", json!({}), "ViewCapacityExceeded");
        fixture.diagnostics(1, 0);
        for lease in leases {
            assert_eq!(
                fixture.success("release_attachment_view", json!({"view_id": lease})),
                json!({"released": true})
            );
        }
        let replacement = fixture.capture();
        fixture.diagnostics(1, 0);
        assert_eq!(
            fixture.success("consume_attachment_view", json!({"view_id": replacement})),
            attachment
        );
        fixture.success("invalidate_views", json!({}));
        fixture.diagnostics(1, 0);
    }

    #[test]
    fn diagnostics_ticks_do_not_advance_work_or_renew_capture_deadlines() {
        let mut fixture = Fixture::ready("succeed");
        // Start is envelope 5; its existing fixed deadline is 105.
        assert_eq!(fixture.next, 6);
        let lease = fixture.capture();
        while fixture.next < 105 {
            fixture.diagnostics(1, 0);
        }
        fixture.error(
            "consume_attachment_view",
            json!({"view_id": lease}),
            "ViewExpired",
        );
        let pending = fixture.success("get_attachment", json!({}));
        assert_eq!(pending["attachment"]["state"], json!({"status": "queued"}));
        fixture.diagnostics(1, 0);
        let failed = fixture.success("advance_attachment", json!({}));
        assert_eq!(
            failed["attachment"]["state"],
            json!({
                "status": "failed", "code": "deadline-expired", "retryable": true
            })
        );
        fixture.diagnostics(0, 1);
        let terminal = fixture.capture();
        fixture.diagnostics(0, 1);
        assert_eq!(
            fixture.success("consume_attachment_view", json!({"view_id": terminal})),
            failed
        );
    }

    #[test]
    fn exact_empty_arguments_reject_paths_limits_and_type_confusion_terminally() {
        for arguments in [
            json!({"path": "/private-state"}),
            json!({"maximum_bytes": 1_024}),
            json!({"session": 1}),
            json!({"profile": 1}),
            json!({"room": "synthetic-general"}),
            json!({"text": "private-content"}),
            json!({"view_id": 1}),
            json!({"extra": false}),
            json!([]),
            json!(true),
            json!(false),
            json!(0),
            json!(""),
            Value::Null,
        ] {
            let mut fixture = Fixture::unlocked();
            let error = fixture
                .host
                .handle_payload(&payload(4, fixture.next, "export_diagnostics", &arguments))
                .unwrap_err();
            let expected = if arguments.is_null() {
                HostErrorCode::InvalidJson
            } else {
                HostErrorCode::ProtocolViolation
            };
            assert_eq!(error.code(), expected);
            assert_eq!(
                fixture
                    .host
                    .handle_payload(&payload(
                        4,
                        fixture.next + 1,
                        "export_diagnostics",
                        &json!({})
                    ))
                    .unwrap_err()
                    .code(),
                HostErrorCode::ProtocolViolation
            );
        }
    }

    #[test]
    fn actual_child_malformed_diagnostics_never_echoes_input_or_continues() {
        let malformed = [
            payload(4, 1, "export_diagnostics", &json!({"path": "/private-state", "text": "private-content"})),
            br#"{"arguments":{},"arguments":{},"operation":"export_diagnostics","protocol":"org.wobbegong.client-core-stdio/v4","request_id":1,"version":{"major":4,"minor":0}}"#.to_vec(),
        ];
        for input in malformed {
            let mut framed = frame(&input);
            framed.extend(frame(&payload(4, 2, "get_status", &json!({}))));
            let output = run(&framed, &["--stdio-protocol-v4"]);
            assert!(!output.status.success());
            assert!(output.stdout.is_empty() && output.stderr.is_empty());
        }
    }

    #[test]
    fn version_mismatch_export_does_not_invalidate_or_consume_existing_lease() {
        let mut fixture = Fixture::ready("succeed");
        let lease = fixture.capture();
        let id = fixture.next;
        fixture.next += 1;
        let mut request: Value =
            serde_json::from_slice(&payload(4, id, "export_diagnostics", &json!({}))).unwrap();
        request["version"]["minor"] = json!(1);
        let value: Value = serde_json::from_slice(
            &fixture
                .host
                .handle_payload(&serde_json::to_vec(&request).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(value["error"], json!({"code": "VersionMismatch"}));
        assert_eq!(value["view_generation"], fixture.generation);
        fixture.diagnostics(1, 0);
        fixture.success("consume_attachment_view", json!({"view_id": lease}));
    }
}
