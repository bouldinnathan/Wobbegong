use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const PROTOCOL: &str = "org.wobbegong.client-core-stdio/v3";
const BINARY: &str = env!("CARGO_BIN_EXE_wobbegong-client-core-host");

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(payload.len() + 4);
    framed.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("test payload fits u32")
            .to_be_bytes(),
    );
    framed.extend_from_slice(payload);
    framed
}

fn request(request_id: u64, operation: &str, arguments: &Value) -> Vec<u8> {
    frame(
        &serde_json::to_vec(&json!({
            "arguments": arguments,
            "operation": operation,
            "protocol": PROTOCOL,
            "request_id": request_id,
            "version": {"major": 3, "minor": 0}
        }))
        .expect("request fixture serializes"),
    )
}

fn run(input: &[u8], arguments: &[&str]) -> Output {
    let mut child = Command::new(BINARY)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("host process starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(input)
        .expect("test writes host input");
    child.wait_with_output().expect("host process exits")
}

fn decode_frames(mut bytes: &[u8]) -> Vec<Value> {
    let mut values = Vec::new();
    while !bytes.is_empty() {
        assert!(bytes.len() >= 4, "response header is complete");
        let header: [u8; 4] = bytes[..4].try_into().expect("four-byte slice");
        let length = usize::try_from(u32::from_be_bytes(header)).expect("u32 fits usize");
        bytes = &bytes[4..];
        assert!(length > 0 && length <= 65_536, "response length is bounded");
        assert!(bytes.len() >= length, "response payload is complete");
        values.push(serde_json::from_slice(&bytes[..length]).expect("response JSON is valid"));
        bytes = &bytes[length..];
    }
    values
}

#[test]
#[allow(clippy::too_many_lines)]
fn piped_v3_process_runs_closed_composer_failure_retry_cancel_and_moratoria() {
    let mut input = Vec::new();
    input.extend(request(1, "create_profile", &json!({})));
    input.extend(request(2, "approve_second_device", &json!({})));
    input.extend(request(3, "unlock_profile", &json!({})));
    input.extend(request(
        4,
        "select_room",
        &json!({"room": "synthetic-general"}),
    ));
    input.extend(request(
        5,
        "composer_preview",
        &json!({
            "attachments": [
                "synthetic-image-metadata",
                "synthetic-document-metadata",
                "synthetic-image-metadata",
                "synthetic-document-metadata"
            ],
            "template": "retry-path-check"
        }),
    ));
    input.extend(request(
        6,
        "start_attachment",
        &json!({
            "attachment": "synthetic-document-metadata",
            "completion": "retryable-failure"
        }),
    ));
    for request_id in 7..=10 {
        input.extend(request(request_id, "advance_attachment", &json!({})));
    }
    input.extend(request(11, "get_attachment", &json!({})));
    input.extend(request(12, "retry_attachment", &json!({})));
    for request_id in 13..=16 {
        input.extend(request(request_id, "advance_attachment", &json!({})));
    }
    input.extend(request(
        17,
        "start_attachment",
        &json!({
            "attachment": "synthetic-image-metadata",
            "completion": "succeed"
        }),
    ));
    input.extend(request(18, "advance_attachment", &json!({})));
    input.extend(request(19, "cancel_attachment", &json!({})));
    input.extend(request(20, "get_attachment", &json!({})));
    for (request_id, resource) in [(21, "storage"), (22, "bandwidth"), (23, "compute")] {
        input.extend(request(
            request_id,
            "verify_contribution_disabled",
            &json!({"resource": resource}),
        ));
    }

    let output = run(&input, &["--stdio-protocol-v3"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "host emits no diagnostics");
    let responses = decode_frames(&output.stdout);
    assert_eq!(responses.len(), 23);
    for (index, response) in responses.iter().enumerate() {
        assert_eq!(response["protocol"], PROTOCOL);
        assert_eq!(response["request_id"], index + 1);
        assert_eq!(response["version"], json!({"major": 3, "minor": 0}));
        let encoded = serde_json::to_string(response).expect("response serializes");
        assert!(!encoded.contains("handle"));
        assert!(!encoded.contains("null"));
    }

    assert_eq!(
        responses[4]["result"]["composer"]["room"],
        "synthetic-general"
    );
    assert_eq!(
        responses[4]["result"]["composer"]["template"],
        "retry-path-check"
    );
    assert_eq!(
        responses[4]["result"]["composer"]["attachments"]
            .as_array()
            .map(Vec::len),
        Some(4)
    );
    assert_eq!(
        responses[4]["result"]["composer"]["attachments"][0],
        json!({
            "declared_size_bytes": 32_768,
            "display_name": "synthetic-image-metadata.bin",
            "kind": "synthetic-image-metadata",
            "media_type": "image",
            "state": {"status": "queued"}
        })
    );
    assert_eq!(
        responses[5]["result"]["attachment"]["state"],
        json!({"status": "queued"})
    );
    for (response_index, progress) in [(6, 2_500), (7, 5_000), (8, 7_500)] {
        assert_eq!(
            responses[response_index]["result"]["attachment"]["state"],
            json!({"progress_basis_points": progress, "status": "in-progress"})
        );
    }
    assert_eq!(
        responses[9]["result"]["attachment"]["state"],
        json!({"code": "synthetic-transient", "retryable": true, "status": "failed"})
    );
    assert_eq!(responses[10]["result"], responses[9]["result"]);
    assert_eq!(
        responses[11]["result"]["attachment"]["state"],
        json!({"status": "queued"})
    );
    assert_eq!(
        responses[15]["result"]["attachment"]["state"],
        json!({"status": "ready"})
    );
    assert_eq!(
        responses[18]["result"]["attachment"]["state"],
        json!({"reason": "user", "status": "cancelled"})
    );
    assert_eq!(responses[19]["result"], responses[18]["result"]);
    for response in &responses[20..23] {
        assert_eq!(response["ok"], false);
        assert_eq!(
            response["error"],
            json!({"code": "MoratoriumActive", "moratorium": "both"})
        );
    }
}

#[test]
fn piped_v3_room_switch_lock_and_reunlock_clear_attachment_authority() {
    let mut input = Vec::new();
    input.extend(request(1, "create_profile", &json!({})));
    input.extend(request(2, "approve_second_device", &json!({})));
    input.extend(request(3, "unlock_profile", &json!({})));
    input.extend(request(
        4,
        "select_room",
        &json!({"room": "synthetic-general"}),
    ));
    input.extend(request(
        5,
        "start_attachment",
        &json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
    ));
    input.extend(request(6, "advance_attachment", &json!({})));
    input.extend(request(
        7,
        "select_room",
        &json!({"room": "synthetic-accessibility"}),
    ));
    input.extend(request(8, "get_attachment", &json!({})));
    input.extend(request(
        9,
        "start_attachment",
        &json!({"attachment": "synthetic-document-metadata", "completion": "succeed"}),
    ));
    input.extend(request(10, "lock_profile", &json!({})));
    input.extend(request(11, "get_attachment", &json!({})));
    input.extend(request(12, "unlock_profile", &json!({})));
    input.extend(request(13, "get_attachment", &json!({})));
    input.extend(request(
        14,
        "select_room",
        &json!({"room": "synthetic-diagnostics"}),
    ));
    input.extend(request(15, "get_attachment", &json!({})));

    let output = run(&input, &["--stdio-protocol-v3"]);
    assert!(output.status.success());
    assert_eq!(output.stderr.len(), 0);
    let responses = decode_frames(&output.stdout);
    assert_eq!(responses.len(), 15);
    assert_eq!(
        responses[7]["error"],
        json!({"code": "AttachmentRequestRequired"})
    );
    assert_eq!(responses[10]["error"], json!({"code": "ProfileLocked"}));
    assert!(responses[10].get("result").is_none());
    assert_eq!(
        responses[12]["error"],
        json!({"code": "RoomSelectionRequired"})
    );
    assert_eq!(
        responses[14]["error"],
        json!({"code": "AttachmentRequestRequired"})
    );
}

#[test]
fn v3_process_rejects_hostile_open_or_type_confused_shapes_without_a_response() {
    let hostile = [
        request(
            1,
            "composer_preview",
            &json!({"attachments": "file", "template": "status-check"}),
        ),
        request(
            1,
            "composer_preview",
            &json!({"attachments": ["/tmp/file"], "template": "status-check"}),
        ),
        request(
            1,
            "composer_preview",
            &json!({
                "attachments": [
                    "synthetic-image-metadata",
                    "synthetic-image-metadata",
                    "synthetic-image-metadata",
                    "synthetic-image-metadata",
                    "synthetic-image-metadata"
                ],
                "template": "status-check"
            }),
        ),
        request(
            1,
            "composer_preview",
            &json!({"attachments": [], "template": "status-check", "body": "hello"}),
        ),
        request(
            1,
            "start_attachment",
            &json!({"attachment": "synthetic-image-metadata", "completion": false}),
        ),
        request(1, "get_attachment", &json!({"request": 1})),
        request(1, "advance_attachment", &json!({"now_ms": 1})),
        request(1, "cancel_attachment", &json!({"path": "/tmp/file"})),
        request(1, "retry_attachment", &json!({"deadline_ms": 100})),
        request(1, "send_message", &json!({"body": "hello"})),
        request(1, "submit_workload", &json!({"job": "train"})),
        request(1, "transfer_value", &json!({"amount": 1})),
    ];
    for input in hostile {
        let output = run(&input, &["--stdio-protocol-v3"]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "terminal failure emits no frame");
        assert!(output.stderr.is_empty(), "terminal failure is silent");
    }
}

#[test]
fn v3_cli_switch_is_exact_and_prior_switches_remain_distinct() {
    let v3 = run(
        &request(1, "get_status", &json!({})),
        &["--stdio-protocol-v3"],
    );
    assert!(v3.status.success());
    assert_eq!(decode_frames(&v3.stdout)[0]["protocol"], PROTOCOL);

    for arguments in [
        vec!["--stdio-protocol-v3", "extra"],
        vec!["--stdio-protocol-v3=true"],
        #[cfg(not(feature = "response-lifetime-evidence"))]
        vec!["--stdio-protocol-v4"],
        Vec::new(),
    ] {
        let output = run(&[], &arguments);
        assert!(!output.status.success());
        assert_eq!(output.stdout.len(), 0);
        assert_eq!(output.stderr.len(), 0);
    }

    for arguments in [["--stdio-protocol-v1"], ["--stdio-protocol-v2"]] {
        let output = run(&[], &arguments);
        assert!(
            output.status.success(),
            "prior exact switch remains accepted"
        );
        assert_eq!(output.stdout.len(), 0);
        assert_eq!(output.stderr.len(), 0);
    }
}
