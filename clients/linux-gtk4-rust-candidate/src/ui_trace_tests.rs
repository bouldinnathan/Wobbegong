//! Independent frozen-fixture comparison through real controls and label text.
//! No core/model view is used as the result oracle. No runtime JSON interface.
use super::*;
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("../../linux-desktop-spike-fixture/fixture.v3.json");

fn string(value: &Value) -> &str {
    value.as_str().expect("fixed fixture string")
}

fn pair(text: &str, separator: &str) -> (String, String) {
    let (left, right) = text.split_once(separator).expect("exact displayed format");
    (left.into(), right.into())
}

fn boolean(text: &str) -> bool {
    match text {
        "true" => true,
        "false" => false,
        _ => panic!("exact displayed boolean"),
    }
}

fn service(state: &State) -> Value {
    let text = state.controls.service.text();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 5);
    let names = [
        ("Experimental Linux spike: ", "experimental_linux_spike"),
        ("Local only: ", "local_only"),
        ("Network I/O available: ", "network_io_available"),
        ("Platform supported: ", "platform_supported"),
        ("Stable projection: ", "stable_projection"),
    ];
    let mut result = serde_json::Map::new();
    for (line, (label, field)) in lines.iter().zip(names) {
        result.insert(
            field.into(),
            json!(boolean(line.strip_prefix(label).unwrap())),
        );
    }
    Value::Object(result)
}

fn profile(state: &State) -> Value {
    let text = state.controls.profile.text();
    let (first, warning) = pair(&text, "\n");
    let (lock, approval) = pair(&first, " / approval: ");
    json!({"lock_state": match lock.as_str() {
        "Locked" => "locked", "Unlocked" => "unlocked", _ => panic!("lock label")
    }, "approval": match approval.as_str() {
        "Pending" => "pending", "Approved" => "approved", _ => panic!("approval label")
    }, "recovery_warning": warning})
}

fn room(text: &str, selected: bool) -> Value {
    let (title, count) = pair(text.strip_suffix(')').expect("room count end"), " (");
    let unread: u64 = count.parse().expect("room unread integer");
    if selected {
        let selector = match title.as_str() {
            "Synthetic general" => "synthetic-general",
            "Synthetic accessibility" => "synthetic-accessibility",
            "Synthetic diagnostics" => "synthetic-diagnostics",
            _ => panic!("fixed displayed room"),
        };
        json!({"selector":selector,"title":title,"unread_count":unread})
    } else {
        json!({"title":title,"unread_count":unread})
    }
}

fn selected_room(state: &State) -> Value {
    room(
        state
            .controls
            .navigation
            .text()
            .strip_prefix("Selected room: ")
            .unwrap(),
        true,
    )
}

fn overview(state: &State) -> (Value, Value, u64) {
    assert!(state.controls.overview.is_visible());
    assert!(state.controls.overview.is_mapped());
    let text = state.controls.overview.text();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[0], "Session overview (read-only):");
    let total = lines[1]
        .strip_prefix("Timeline total: ")
        .unwrap()
        .parse()
        .unwrap();
    let timeline: Vec<_> = lines[2..5]
        .iter()
        .map(|line| {
            let (ordinal, rest) = pair(line, ": ");
            let (kind, label) = pair(&rest, " — ");
            json!({"ordinal":ordinal.parse::<u64>().unwrap(),"accessible_label":label,
            "kind":match kind.as_str() { "Status"=>"status", "Attachment"=>"attachment",
                "RetryNotice"=>"retry_notice", _=>panic!("fixed row kind") }})
        })
        .collect();
    let contributions: Vec<_> = lines[5..]
        .iter()
        .map(|line| {
            let (resource, rest) = pair(line, " enabled: ");
            let (enabled, explanation) = pair(&rest, " — ");
            json!({"enabled":boolean(&enabled),"explanation":explanation,
            "resource":match resource.as_str() { "Storage"=>"storage", "Bandwidth"=>"bandwidth",
                "Compute"=>"compute", _=>panic!("fixed contribution kind") }})
        })
        .collect();
    (json!(timeline), json!(contributions), total)
}

fn snapshot(state: &State, unlocked: bool) -> Value {
    let mut result = json!({"profile":profile(state),"status":service(state)});
    if unlocked {
        let (timeline, contributions, total) = overview(state);
        result["community_title"] = json!(state.controls.community.text().as_str());
        result["rooms"] = json!(
            state
                .controls
                .rooms
                .iter()
                .map(|button| {
                    assert!(button.is_sensitive());
                    room(&button.label().unwrap(), false)
                })
                .collect::<Vec<_>>()
        );
        result["timeline"] = timeline;
        result["timeline_total"] = json!(total);
        result["contributions"] = contributions;
        assert_eq!(
            state.controls.navigation.text(),
            "Select a synthetic destination."
        );
        assert!(state.controls.request.text().is_empty());
        assert!(!state.controls.list.is_visible());
    } else {
        assert!(state.controls.overview.text().is_empty());
        assert!(!state.controls.overview.is_visible());
        assert!(state.controls.community.text().is_empty());
        assert!(state.controls.request.text().is_empty());
        assert!(state.controls.detail.text().is_empty());
        for button in &state.controls.rooms {
            assert!(!button.is_sensitive());
            assert!(button.label().unwrap().is_empty());
        }
        assert!(!has_rows(state));
    }
    result
}

fn attachment_status(text: &str) -> Value {
    match text {
        "Queued" => json!({"status":"queued"}),
        "Ready" => json!({"status":"ready"}),
        "Cancelled { reason: User }" => json!({"status":"cancelled","reason":"user"}),
        "Failed { code: SyntheticTransient, retryable: true }" => {
            json!({"status":"failed","code":"synthetic-transient","retryable":true})
        }
        "Failed { code: SyntheticTransient, retryable: false }" => {
            json!({"status":"failed","code":"synthetic-transient","retryable":false})
        }
        _ => {
            let progress: u64 = text
                .strip_prefix("InProgress { progress: ProgressBasisPoints(")
                .and_then(|s| s.strip_suffix(") }"))
                .expect("exact displayed progress")
                .parse()
                .unwrap();
            assert!(progress <= 10_000);
            json!({"status":"in-progress","progress_basis_points":progress})
        }
    }
}

fn attachment(text: &str) -> Value {
    let (name, rest) = pair(text, " — ");
    let mut fields = rest.splitn(3, ", ");
    let (media, kind) = match fields.next().unwrap() {
        "Image" => ("image", "synthetic-image-metadata"),
        "Document" => ("document", "synthetic-document-metadata"),
        _ => panic!("fixed displayed media"),
    };
    let size: u64 = fields
        .next()
        .unwrap()
        .strip_suffix(" bytes")
        .unwrap()
        .parse()
        .unwrap();
    json!({"display_name":name,"media_type":media,"kind":kind,"declared_size_bytes":size,
        "state":attachment_status(fields.next().unwrap())})
}

fn request(state: &State) -> Value {
    let text = state.controls.request.text();
    request_text(&text)
}

fn request_text(text: &str) -> Value {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let projected = attachment(lines[1]);
    let expected_prefix = match string(&projected["media_type"]) {
        "image" => "Attachment(ImageMetadata): ",
        "document" => "Attachment(DocumentMetadata): ",
        _ => panic!("fixed request operation"),
    };
    assert!(lines[0].starts_with(expected_prefix));
    let summary = lines[0].strip_prefix(expected_prefix).unwrap();
    let state = &projected["state"];
    let expected_summary = match string(&state["status"]) {
        "queued" => "Pending { progress: ProgressBasisPoints(0) }".into(),
        "in-progress" => format!(
            "Pending {{ progress: ProgressBasisPoints({}) }}",
            state["progress_basis_points"]
        ),
        "ready" => "Completed { output: AttachmentMetadataReady }".into(),
        "cancelled" => "Cancelled { reason: User }".into(),
        "failed" => format!(
            "Failed {{ code: SyntheticTransient, retryable: {} }}",
            state["retryable"]
        ),
        _ => panic!("fixed request state"),
    };
    assert_eq!(summary, expected_summary);
    json!({"attachment":projected})
}

fn composer(state: &State) -> Value {
    let text = state.controls.detail.text();
    composer_text(&text, &selected_room(state)["selector"])
}

fn composer_text(text: &str, selected: &Value) -> Value {
    let mut lines = text.lines();
    let template = match lines
        .next()
        .unwrap()
        .strip_prefix("Preview only: ")
        .unwrap()
    {
        "StatusCheck" => "status-check",
        "AccessibilityCheck" => "accessibility-check",
        "RetryPathCheck" => "retry-path-check",
        _ => panic!("fixed displayed template"),
    };
    let count: usize = lines
        .next()
        .unwrap()
        .strip_suffix(" metadata attachments. Nothing sent.")
        .unwrap()
        .parse()
        .unwrap();
    let mut remaining: Vec<_> = lines.collect();
    let destination = match remaining
        .pop()
        .unwrap()
        .strip_prefix("Preview room: ")
        .unwrap()
    {
        "Synthetic general" => "synthetic-general",
        "Synthetic accessibility" => "synthetic-accessibility",
        "Synthetic diagnostics" => "synthetic-diagnostics",
        _ => panic!("fixed preview destination"),
    };
    let attachments: Vec<_> = remaining.into_iter().map(attachment).collect();
    assert_eq!(attachments.len(), count);
    assert_eq!(&json!(destination), selected);
    json!({"composer":{"room":destination,"template":template,
        "attachments":attachments}})
}

fn emit(state: &State, name: &str, must_be_enabled: bool, deadline: Instant) {
    let button = action(state, name);
    if must_be_enabled {
        assert!(button.is_sensitive());
    }
    assert!(
        fresh_result(state, deadline, || button.emit_clicked()),
        "each action requires a fresh displayed result"
    );
}

fn fresh_result(state: &State, deadline: Instant, event: impl FnOnce()) -> bool {
    let cleared = Rc::new(Cell::new(false));
    let published = Rc::new(Cell::new(false));
    let seen = cleared.clone();
    let fresh = published.clone();
    let id = state.controls.status.connect_label_notify(move |label| {
        if label.text().is_empty() {
            seen.set(true);
        } else if seen.get() {
            fresh.set(true);
        }
    });
    let handler = Handler(state.controls.status.clone().upcast(), Some(id));
    event();
    settled(state, deadline);
    drop(handler);
    cleared.get() && published.get()
}

fn perform(state: &State, step: &Value, deadline: Instant) {
    let args = &step["arguments"];
    let success = step["ok"].as_bool().unwrap();
    let button = match string(&step["operation"]) {
        "get_status" => "Refresh local status",
        "create_profile" => "Create profile",
        "approve_second_device" => "Approve (simulated)",
        "unlock_profile" => "Unlock",
        "lock_profile" => "Lock",
        "advance_attachment" => "Advance",
        "cancel_attachment" => "Cancel",
        "retry_attachment" => "Retry",
        "get_attachment" => "Refresh request",
        "select_room" => {
            let index = match string(&args["room"]) {
                "synthetic-general" => 0,
                "synthetic-accessibility" => 1,
                _ => panic!("fixture room"),
            };
            assert!(state.controls.rooms[index].is_sensitive());
            state.controls.rooms[index].emit_clicked();
            settled(state, deadline);
            return;
        }
        "composer_preview" => {
            // Refusal cases deliberately emit the disabled controls too: neither
            // presentation sensitivity nor incomplete drafts are authorization.
            emit(state, "Clear metadata", success, deadline);
            state
                .controls
                .template
                .set_selected(match string(&args["template"]) {
                    "status-check" => 0,
                    "accessibility-check" => 1,
                    "retry-path-check" => 2,
                    _ => panic!("fixture template"),
                });
            settled(state, deadline);
            for kind in args["attachments"].as_array().unwrap() {
                emit(
                    state,
                    match string(kind) {
                        "synthetic-image-metadata" => "Add image metadata",
                        "synthetic-document-metadata" => "Add document metadata",
                        _ => panic!("fixture metadata"),
                    },
                    success,
                    deadline,
                );
            }
            "Preview only"
        }
        "start_attachment" => {
            assert!(state.controls.attachment_target.is_sensitive());
            state
                .controls
                .attachment_target
                .set_selected(match string(&args["attachment"]) {
                    "synthetic-image-metadata" => 1,
                    "synthetic-document-metadata" => 2,
                    _ => panic!("fixture request target"),
                });
            settled(state, deadline);
            match string(&args["completion"]) {
                "succeed" => "Start request",
                "retryable-failure" => "Start retryable failure",
                _ => panic!("fixture completion"),
            }
        }
        "verify_contribution_disabled" => match string(&args["resource"]) {
            "storage" => "Storage denied",
            "bandwidth" => "Bandwidth denied",
            "compute" => "Compute denied",
            _ => panic!("fixture contribution"),
        },
        _ => panic!("unimplemented frozen step"),
    };
    if !success && string(&step["operation"]) != "verify_contribution_disabled" {
        assert!(!action(state, button).is_sensitive());
    }
    emit(state, button, success, deadline);
}

fn result(state: &State, step: &Value) -> Value {
    if !step["ok"].as_bool().unwrap() {
        let status = state.controls.status.text();
        let code = status
            .strip_prefix("Refused: ")
            .expect("actual displayed refusal");
        if code == "MoratoriumActive" {
            assert_eq!(state.controls.detail.text(), "Moratorium: both");
            return json!({"code":code,"moratorium":"both"});
        }
        assert!(state.controls.detail.text().is_empty());
        assert!(state.controls.request.text().is_empty());
        return json!({"code":code});
    }
    assert!(!state.controls.status.text().starts_with("Refused:"));
    match string(&step["operation"]) {
        "get_status" => json!({"status":service(state)}),
        "create_profile" | "approve_second_device" | "lock_profile" => snapshot(state, false),
        "unlock_profile" => snapshot(state, true),
        "select_room" => json!({"selected_room":selected_room(state)}),
        "composer_preview" => composer(state),
        "start_attachment" | "advance_attachment" | "get_attachment" | "cancel_attachment"
        | "retry_attachment" => request(state),
        _ => panic!("unimplemented result projection"),
    }
}

#[test]
fn oracle_accepts_complete_attachment_terminal_summary() {
    let actual = request_text(
        "Attachment(ImageMetadata): Completed { output: AttachmentMetadataReady }\nsynthetic-image-metadata.bin — Image, 32768 bytes, Ready",
    );
    assert_eq!(actual["attachment"]["state"], json!({"status":"ready"}));
}

#[test]
#[should_panic(expected = "assertion `left == right` failed")]
fn oracle_refuses_contradictory_request_summary() {
    request_text(
        "Attachment(ImageMetadata): Pending { progress: ProgressBasisPoints(7500) }\nsynthetic-image-metadata.bin — Image, 32768 bytes, InProgress { progress: ProgressBasisPoints(2500) }",
    );
}

#[test]
#[should_panic(expected = "assertion `left == right` failed")]
fn oracle_refuses_preview_for_another_destination() {
    composer_text(
        "Preview only: StatusCheck\n0 metadata attachments. Nothing sent.\nPreview room: Synthetic diagnostics",
        &json!("synthetic-general"),
    );
}

#[test]
#[should_panic(expected = "assertion `left == right` failed")]
fn oracle_refuses_missing_composer_metadata() {
    composer_text(
        "Preview only: StatusCheck\n1 metadata attachments. Nothing sent.\nPreview room: Synthetic general",
        &json!("synthetic-general"),
    );
}

#[test]
#[ignore = "requires the explicitly opted-in owned headless GTK candidate harness"]
fn frozen_v3_displayed_trace() {
    assert_eq!(
        std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
        Ok("1")
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let fixture_value: Value = serde_json::from_str(FIXTURE).expect("frozen canonical fixture");
    assert_eq!(
        fixture_value["fixture_id"],
        "org.wobbegong.linux-desktop-spike-fixture/v3"
    );
    let steps = fixture_value["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 36);
    gtk::init().expect("opted-in owned display");
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.Trace")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>)
        .expect("synthetic app");
    let (window, state) = build(&app, Model::new().expect("synthetic model"));
    let fixture = Fixture { window, state };
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    let state = &fixture.state;
    for (index, step) in steps.iter().enumerate() {
        assert_eq!(
            step["sequence"].as_u64(),
            Some(u64::try_from(index + 1).unwrap())
        );
        perform(state, step, deadline);
        let show_overview = string(&step["operation"]) == "unlock_profile";
        after_paint(&fixture.window, deadline, || {
            state.controls.overview_panel.set_expanded(show_overview);
        });
        let actual = result(state, step);
        let expected = &step[if step["ok"].as_bool().unwrap() {
            "result"
        } else {
            "error"
        }];
        assert_eq!(&actual, expected, "frozen displayed step {}", index + 1);
        if index == 25 {
            // A disconnected later denial button must not pass by reusing
            // this identical existing MoratoriumActive/both display.
            let inert = gtk::Button::with_label("Unconnected test button");
            assert!(!fresh_result(state, deadline, || inert.emit_clicked()));
        }
    }
    let weak_state = Rc::downgrade(&fixture.state);
    let weak_window = fixture.window.downgrade();
    drop(fixture);
    pump_until(deadline, || {
        weak_state.upgrade().is_none() && weak_window.upgrade().is_none()
    });
}
