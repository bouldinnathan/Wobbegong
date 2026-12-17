use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const PROTOCOL: &str = "org.wobbegong.client-core-stdio/v2";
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
            "version": {"major": 2, "minor": 0}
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
fn piped_v2_process_runs_the_full_closed_room_browsing_slice() {
    let mut input = Vec::new();
    input.extend(request(1, "get_status", &json!({})));
    input.extend(request(2, "create_profile", &json!({})));
    input.extend(request(3, "approve_second_device", &json!({})));
    input.extend(request(4, "unlock_profile", &json!({})));
    input.extend(request(
        5,
        "select_room",
        &json!({"room": "synthetic-general"}),
    ));
    input.extend(request(
        6,
        "timeline_page",
        &json!({"start": 0, "count": 64}),
    ));
    input.extend(request(
        7,
        "timeline_page",
        &json!({"start": 64, "count": 64}),
    ));
    input.extend(request(
        8,
        "search_room",
        &json!({"term": "attachment", "maximum_results": 20}),
    ));
    input.extend(request(9, "mark_room_read", &json!({})));
    for (request_id, resource) in [(10, "storage"), (11, "bandwidth"), (12, "compute")] {
        input.extend(request(
            request_id,
            "verify_contribution_disabled",
            &json!({"resource": resource}),
        ));
    }
    input.extend(request(13, "lock_profile", &json!({})));
    input.extend(request(
        14,
        "timeline_page",
        &json!({"start": 0, "count": 64}),
    ));

    let output = run(&input, &["--stdio-protocol-v2"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "host emits no diagnostics");
    let responses = decode_frames(&output.stdout);
    assert_eq!(responses.len(), 14);
    for (index, response) in responses.iter().enumerate() {
        assert_eq!(response["protocol"], PROTOCOL);
        assert_eq!(response["request_id"], index + 1);
        assert_eq!(response["version"], json!({"major": 2, "minor": 0}));
        let encoded = serde_json::to_string(response).expect("response serializes");
        assert!(!encoded.contains("handle"));
        assert!(!encoded.contains("null"));
    }

    assert_eq!(
        responses[4]["result"],
        json!({"selected_room": {
            "selector": "synthetic-general",
            "title": "Synthetic general",
            "unread_count": 5
        }})
    );
    let page_zero = &responses[5]["result"]["page"];
    assert_eq!(page_zero["has_more"], true);
    assert_eq!(page_zero["next_start"], 64);
    assert_eq!(page_zero["total_items"], 10_000);
    assert_eq!(page_zero["items"].as_array().map(Vec::len), Some(64));
    assert_eq!(page_zero["items"][0]["ordinal"], 0);
    assert_eq!(page_zero["items"][63]["ordinal"], 63);

    let page_sixty_four = &responses[6]["result"]["page"];
    assert_eq!(page_sixty_four["next_start"], 128);
    assert_eq!(page_sixty_four["items"][0]["ordinal"], 64);
    assert_eq!(page_sixty_four["items"][63]["ordinal"], 127);

    let search = &responses[7]["result"]["search"];
    assert_eq!(search["truncated"], true);
    assert_eq!(search["items"].as_array().map(Vec::len), Some(20));
    assert_eq!(search["items"][0]["ordinal"], 1);
    assert_eq!(search["items"][19]["ordinal"], 58);

    assert_eq!(
        responses[8]["result"],
        json!({"unread": {
            "rooms": [
                {"selector": "synthetic-general", "unread_count": 0},
                {"selector": "synthetic-accessibility", "unread_count": 2},
                {"selector": "synthetic-diagnostics", "unread_count": 0}
            ],
            "total_unread": 2
        }})
    );
    for response in &responses[9..12] {
        assert_eq!(response["ok"], false);
        assert_eq!(
            response["error"],
            json!({"code": "MoratoriumActive", "moratorium": "both"})
        );
    }
    assert_eq!(responses[13]["ok"], false);
    assert_eq!(responses[13]["error"], json!({"code": "ProfileLocked"}));
    assert!(responses[13].get("result").is_none());
}

#[test]
fn piped_v2_reunlock_requires_a_fresh_closed_room_selection() {
    let mut input = Vec::new();
    input.extend(request(1, "create_profile", &json!({})));
    input.extend(request(2, "approve_second_device", &json!({})));
    input.extend(request(3, "unlock_profile", &json!({})));
    input.extend(request(
        4,
        "select_room",
        &json!({"room": "synthetic-general"}),
    ));
    input.extend(request(5, "lock_profile", &json!({})));
    input.extend(request(
        6,
        "timeline_page",
        &json!({"start": 0, "count": 64}),
    ));
    input.extend(request(7, "unlock_profile", &json!({})));
    input.extend(request(
        8,
        "timeline_page",
        &json!({"start": 0, "count": 64}),
    ));
    input.extend(request(
        9,
        "select_room",
        &json!({"room": "synthetic-diagnostics"}),
    ));
    input.extend(request(
        10,
        "timeline_page",
        &json!({"start": 0, "count": 64}),
    ));

    let output = run(&input, &["--stdio-protocol-v2"]);
    assert!(output.status.success());
    assert_eq!(output.stderr.len(), 0);
    let responses = decode_frames(&output.stdout);
    assert_eq!(responses.len(), 10);
    assert_eq!(responses[5]["error"], json!({"code": "ProfileLocked"}));
    assert!(responses[5].get("result").is_none());
    assert_eq!(responses[6]["ok"], true);
    assert_eq!(
        responses[7]["error"],
        json!({"code": "RoomSelectionRequired"})
    );
    assert!(responses[7].get("result").is_none());
    assert_eq!(
        responses[8]["result"]["selected_room"]["selector"],
        "synthetic-diagnostics"
    );
    assert_eq!(responses[9]["result"]["page"]["next_start"], 64);
}

#[test]
fn v2_process_rejects_hostile_new_operation_shapes_without_a_response() {
    let hostile = [
        request(1, "select_room", &json!({"room": "general"})),
        request(1, "select_room", &json!({"room": true})),
        request(
            1,
            "timeline_page",
            &json!({"start": 0, "count": 0}),
        ),
        request(
            1,
            "timeline_page",
            &json!({"start": 0, "count": 65}),
        ),
        request(
            1,
            "search_room",
            &json!({"term": "body", "maximum_results": 1}),
        ),
        request(
            1,
            "search_room",
            &json!({"term": "status", "maximum_results": 21}),
        ),
        request(1, "mark_room_read", &json!({"extra": true})),
        frame(br#"{"arguments":{"count":1,"start":-1},"operation":"timeline_page","protocol":"org.wobbegong.client-core-stdio/v2","request_id":1,"version":{"major":2,"minor":0}}"#),
        frame(br#"{"arguments":{"count":1.0,"start":0},"operation":"timeline_page","protocol":"org.wobbegong.client-core-stdio/v2","request_id":1,"version":{"major":2,"minor":0}}"#),
    ];
    for input in hostile {
        let output = run(&input, &["--stdio-protocol-v2"]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "terminal failure emits no frame");
        assert!(output.stderr.is_empty(), "terminal failure is silent");
    }
}

#[test]
fn v2_cli_switch_is_exact_and_does_not_change_the_v1_switch() {
    let v2 = run(
        &request(1, "get_status", &json!({})),
        &["--stdio-protocol-v2"],
    );
    assert!(v2.status.success());
    assert_eq!(decode_frames(&v2.stdout)[0]["protocol"], PROTOCOL);

    for arguments in [
        vec!["--stdio-protocol-v2", "extra"],
        vec!["--stdio-protocol-v2=true"],
        #[cfg(not(feature = "response-lifetime-evidence"))]
        vec!["--stdio-protocol-v4"],
    ] {
        let output = run(&[], &arguments);
        assert!(!output.status.success());
        assert_eq!(output.stdout.len(), 0);
        assert_eq!(output.stderr.len(), 0);
    }
}
