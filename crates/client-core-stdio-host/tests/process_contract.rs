use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const PROTOCOL: &str = "org.wobbegong.client-core-stdio/v1";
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
            "version": {"major": 1, "minor": 0}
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
fn piped_process_matches_frozen_state_projection_and_all_moratorium_denials() {
    let mut input = Vec::new();
    input.extend(request(1, "get_status", &json!({})));
    input.extend(request(2, "create_profile", &json!({})));
    input.extend(request(3, "approve_second_device", &json!({})));
    input.extend(request(4, "unlock_profile", &json!({})));
    for (request_id, resource) in [(5, "storage"), (6, "bandwidth"), (7, "compute")] {
        input.extend(request(
            request_id,
            "verify_contribution_disabled",
            &json!({"resource": resource}),
        ));
    }
    input.extend(request(8, "lock_profile", &json!({})));
    input.extend(request(9, "get_status", &json!({})));

    let output = run(&input, &["--stdio-protocol-v1"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "host emits no diagnostics");
    let responses = decode_frames(&output.stdout);
    assert_eq!(responses.len(), 9);
    for (index, response) in responses.iter().enumerate() {
        assert_eq!(response["protocol"], PROTOCOL);
        assert_eq!(response["request_id"], index + 1);
        assert_eq!(response["version"], json!({"major": 1, "minor": 0}));
        let expected_keys = if (4..=6).contains(&index) {
            ["error", "ok", "protocol", "request_id", "version"].as_slice()
        } else {
            ["ok", "protocol", "request_id", "result", "version"].as_slice()
        };
        let object = response.as_object().expect("response root is an object");
        assert_eq!(object.len(), expected_keys.len());
        assert!(expected_keys.iter().all(|key| object.contains_key(*key)));
    }

    assert_eq!(
        responses[0]["result"],
        json!({"status": {
            "experimental_linux_spike": true,
            "local_only": true,
            "network_io_available": false,
            "platform_supported": false,
            "stable_projection": false
        }})
    );
    assert_eq!(
        responses[1]["result"],
        json!({
            "profile": {
                "approval": "pending",
                "lock_state": "locked",
                "recovery_warning": "Synthetic fixture only: no recovery secret exists or is accepted."
            },
            "status": responses[0]["result"]["status"]
        })
    );
    assert_eq!(responses[2]["result"]["profile"]["approval"], "approved");
    assert_eq!(
        responses[2]["result"].as_object().map(serde_json::Map::len),
        Some(2)
    );

    let unlocked = &responses[3]["result"];
    assert_eq!(unlocked["community_title"], "Synthetic local community");
    assert_eq!(
        unlocked["rooms"],
        json!([
            {"title": "Synthetic general", "unread_count": 5},
            {"title": "Synthetic accessibility", "unread_count": 2},
            {"title": "Synthetic diagnostics", "unread_count": 0}
        ])
    );
    assert_eq!(
        unlocked["timeline"],
        json!([
            {"accessible_label": "Synthetic local status row", "kind": "status", "ordinal": 0},
            {"accessible_label": "Synthetic attachment metadata row", "kind": "attachment", "ordinal": 1},
            {"accessible_label": "Synthetic retry-path announcement row", "kind": "retry_notice", "ordinal": 2}
        ])
    );
    assert_eq!(unlocked["timeline_total"], 10_000);
    assert_eq!(
        unlocked["contributions"],
        json!([
            {"enabled": false, "explanation": "Storage contribution is explanatory only; no offer is created.", "resource": "storage"},
            {"enabled": false, "explanation": "Bandwidth contribution is explanatory only; no relay is opened.", "resource": "bandwidth"},
            {"enabled": false, "explanation": "Compute contribution is explanatory only; no work is accepted.", "resource": "compute"}
        ])
    );

    for response in &responses[4..7] {
        assert_eq!(response["ok"], false);
        assert_eq!(
            response["error"],
            json!({"code": "MoratoriumActive", "moratorium": "both"})
        );
    }
    let relocked = &responses[7]["result"];
    assert_eq!(relocked.as_object().map(serde_json::Map::len), Some(2));
    assert!(relocked.get("community_title").is_none());
    assert!(relocked.get("rooms").is_none());
    assert!(relocked.get("timeline").is_none());
    assert!(relocked.get("contributions").is_none());
    assert_eq!(responses[8]["result"], responses[0]["result"]);
}

#[test]
fn hostile_framing_json_and_envelopes_exit_nonzero_without_a_response() {
    let oversized = u32::try_from(65_537_usize)
        .expect("fixture fits u32")
        .to_be_bytes()
        .to_vec();
    let hostile = [
        vec![0, 0, 0, 0],
        oversized,
        vec![0, 0],
        vec![0, 0, 0, 4, b'{'],
        frame(br"{"),
        frame(br#"{"arguments":{},"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":1,"version":{"major":1,"minor":0}}"#),
        frame(br#"{"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":1,"version":{"major":1,"minor":0}} false"#),
        frame(br#"{"arguments":{"extra":true},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":1,"version":{"major":1,"minor":0}}"#),
        frame(br#"{"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":2,"version":{"major":1,"minor":0}}"#),
        frame(br#"{"arguments":{},"operation":"get_status","protocol":"wrong","request_id":1,"version":{"major":1,"minor":0}}"#),
        frame(br#"{"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":1.0,"version":{"major":1,"minor":0}}"#),
    ];
    for input in hostile {
        let output = run(&input, &["--stdio-protocol-v1"]);
        assert!(!output.status.success());
        assert!(
            output.stdout.is_empty(),
            "terminal failures emit no response"
        );
        assert!(
            output.stderr.is_empty(),
            "terminal failures emit no diagnostics"
        );
    }
}

#[test]
fn invocation_surface_is_exact_and_silent() {
    for arguments in [
        Vec::<&str>::new(),
        vec!["--wrong"],
        vec!["--stdio-protocol-v1", "extra"],
    ] {
        let output = run(&[], &arguments);
        assert!(!output.status.success());
        assert_eq!(output.stdout.len(), 0);
        assert_eq!(output.stderr.len(), 0);
    }
}
