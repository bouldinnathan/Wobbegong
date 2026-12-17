use super::*;
use std::collections::HashMap;
use std::time::Duration;
use zbus::message::Message;
use zbus::wire::OwnedVariant as OwnedValue;

fn binding() -> Binding {
    Binding {
        owner: ":1.42".try_into().unwrap(),
        owner_uid: 0,
        path: "/org/freedesktop/login1/session/_7".try_into().unwrap(),
        uid: 1000,
        id: "7".into(),
        incarnation: Some(incarnation()),
    }
}

fn incarnation() -> Incarnation {
    Incarnation {
        created: 42,
        leader: 123,
        scope: "session-7.scope".into(),
        seat: (
            "seat0".into(),
            "/org/freedesktop/login1/seat/seat0".try_into().unwrap(),
        ),
        vt: 1,
        kind: "wayland".into(),
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        account: account::AccountName::parse("fixture").unwrap(),
    }
}

fn text_property(value: &str) -> OwnedValue {
    OwnedValue::try_from(zbus::wire::Variant::from(value)).unwrap()
}

fn seat_property(id: &str, path: &str) -> OwnedValue {
    let path: OwnedObjectPath = path.try_into().unwrap();
    OwnedValue::try_from(zbus::wire::Variant::from((id, path))).unwrap()
}

fn incarnation_properties() -> HashMap<String, OwnedValue> {
    HashMap::from([
        ("TimestampMonotonic".into(), OwnedValue::from(42_u64)),
        ("Leader".into(), OwnedValue::from(123_u32)),
        ("Scope".into(), text_property("session-7.scope")),
        (
            "Seat".into(),
            seat_property("seat0", "/org/freedesktop/login1/seat/seat0"),
        ),
        ("VTNr".into(), OwnedValue::from(1_u32)),
        ("Type".into(), text_property("wayland")),
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        ("Name".into(), text_property("fixture")),
    ])
}

fn incarnation_refused(values: &HashMap<String, OwnedValue>) {
    assert!(matches!(
        Incarnation::from_properties(values),
        Err(NativeLogindErrorV1::SourceLost)
    ));
}

fn signal(
    path: &str,
    interface: &str,
    member: &str,
    body: impl zbus::wire::Type + zbus::export::serde::Serialize,
) -> Message {
    Message::signal(path, interface, member)
        .sender(":1.42")
        .build(&body)
        .unwrap()
}

fn snap(locked: bool) -> Snapshot {
    Snapshot {
        id: "7".into(),
        uid: 1000,
        remote: false,
        kind: "wayland".into(),
        class: "user".into(),
        active: true,
        state: "active".into(),
        locked,
        idle: false,
        sleeping: false,
        incarnation: incarnation(),
    }
}

#[test]
fn incarnation_properties_preserve_the_exact_six_required_fields() {
    let values = incarnation_properties();
    assert_eq!(
        values.len(),
        6 + usize::from(cfg!(feature = "native-linux-core-unlock-context-evidence"))
    );
    let parsed = Incarnation::from_properties(&values).unwrap();
    assert!(parsed.eq(&incarnation()), "incarnation fixture changed");
}

#[test]
fn incarnation_properties_refuse_each_missing_or_mistyped_field() {
    for name in [
        "TimestampMonotonic",
        "Leader",
        "Scope",
        "Seat",
        "VTNr",
        "Type",
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        "Name",
    ] {
        let mut values = incarnation_properties();
        assert!(values.remove(name).is_some());
        incarnation_refused(&values);

        let mut values = incarnation_properties();
        assert!(
            values
                .insert(name.into(), OwnedValue::from(false))
                .is_some()
        );
        incarnation_refused(&values);
    }
}

#[test]
fn incarnation_integer_fields_refuse_zero_identity_and_wrong_wire_widths() {
    for (name, replacement) in [
        ("TimestampMonotonic", OwnedValue::from(0_u64)),
        ("Leader", OwnedValue::from(0_u32)),
        ("TimestampMonotonic", OwnedValue::from(42_u32)),
        ("TimestampMonotonic", OwnedValue::from(-1_i64)),
        ("Leader", OwnedValue::from(123_u64)),
        ("Leader", OwnedValue::from(-1_i32)),
        ("VTNr", OwnedValue::from(1_u64)),
        ("VTNr", OwnedValue::from(-1_i32)),
    ] {
        let mut values = incarnation_properties();
        assert!(values.insert(name.into(), replacement).is_some());
        incarnation_refused(&values);
    }
}

#[test]
fn incarnation_integer_boundaries_do_not_narrow_valid_os_fields() {
    let mut values = incarnation_properties();
    values.insert("TimestampMonotonic".into(), OwnedValue::from(u64::MAX));
    values.insert("Leader".into(), OwnedValue::from(u32::MAX));
    values.insert("VTNr".into(), OwnedValue::from(0_u32));
    let parsed = Incarnation::from_properties(&values).unwrap();
    assert_eq!(parsed.created, u64::MAX);
    assert_eq!(parsed.leader, u32::MAX);
    assert_eq!(parsed.vt, 0);
    values.insert("VTNr".into(), OwnedValue::from(u32::MAX));
    assert_eq!(Incarnation::from_properties(&values).unwrap().vt, u32::MAX);
}

#[test]
fn incarnation_scope_and_type_strings_refuse_empty_oversized_or_wrong_scope_suffix() {
    for scope in ["", "session-7", "session-7.slice", "session-7.SCOPE"] {
        let mut values = incarnation_properties();
        values.insert("Scope".into(), text_property(scope));
        incarnation_refused(&values);
    }
    let mut values = incarnation_properties();
    values.insert(
        "Scope".into(),
        text_property(&format!("{}.scope", "x".repeat(123))),
    );
    incarnation_refused(&values);
    for kind in [String::new(), "x".repeat(129)] {
        let mut values = incarnation_properties();
        values.insert("Type".into(), text_property(&kind));
        incarnation_refused(&values);
    }
}

#[test]
fn incarnation_seat_pair_refuses_inconsistent_or_wrong_shape_values() {
    for (id, path) in [
        ("", "/org/freedesktop/login1/seat/seat0"),
        ("seat0", "/"),
        ("seat0", "/org/freedesktop/login1/session/seat0"),
    ] {
        let mut values = incarnation_properties();
        values.insert("Seat".into(), seat_property(id, path));
        incarnation_refused(&values);
    }
    let mut values = incarnation_properties();
    values.insert(
        "Seat".into(),
        seat_property(&"s".repeat(129), "/org/freedesktop/login1/seat/seat0"),
    );
    incarnation_refused(&values);
    let mut values = incarnation_properties();
    values.insert(
        "Seat".into(),
        seat_property(
            "seat0",
            &format!("/org/freedesktop/login1/seat/{}", "s".repeat(256)),
        ),
    );
    incarnation_refused(&values);
    for replacement in [
        text_property("seat0"),
        OwnedValue::try_from(zbus::wire::Variant::from(("seat0",))).unwrap(),
        OwnedValue::try_from(zbus::wire::Variant::from((
            "seat0",
            OwnedObjectPath::try_from("/org/freedesktop/login1/seat/seat0").unwrap(),
            0_u32,
        )))
        .unwrap(),
        OwnedValue::try_from(zbus::wire::Variant::from((
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        )))
        .unwrap(),
        OwnedValue::try_from(zbus::wire::Variant::from((
            0_u32,
            OwnedObjectPath::try_from("/").unwrap(),
        )))
        .unwrap(),
    ] {
        let mut values = incarnation_properties();
        values.insert("Seat".into(), replacement);
        incarnation_refused(&values);
    }
}

#[test]
fn incarnation_empty_seat_is_only_the_explicit_root_path_pair() {
    let mut values = incarnation_properties();
    values.insert("Seat".into(), seat_property("", "/"));
    let parsed = Incarnation::from_properties(&values).unwrap();
    assert_eq!(parsed.seat.0.len(), 0);
    assert_eq!(parsed.seat.1.as_str(), "/");
}

#[test]
fn incarnation_type_keeps_unsupported_session_distinct_from_malformed_properties() {
    for kind in ["tty", "unspecified"] {
        let mut values = incarnation_properties();
        values.insert("Type".into(), text_property(kind));
        assert!(matches!(
            Incarnation::from_properties(&values),
            Err(NativeLogindErrorV1::UnsupportedSession)
        ));
    }
    let mut values = incarnation_properties();
    values.insert("Type".into(), text_property("x11"));
    assert_eq!(Incarnation::from_properties(&values).unwrap().kind, "x11");
}

#[test]
fn same_session_id_path_and_uid_do_not_hide_any_incarnation_field_change() {
    let b = binding();
    for field in 0..7 {
        let mut snapshot = snap(false);
        match field {
            0 => snapshot.incarnation.created += 1,
            1 => snapshot.incarnation.leader += 1,
            2 => snapshot.incarnation.scope = "session-8.scope".into(),
            3 => snapshot.incarnation.seat.0 = "seat1".into(),
            4 => {
                snapshot.incarnation.seat.1 =
                    "/org/freedesktop/login1/seat/seat1".try_into().unwrap();
            }
            5 => snapshot.incarnation.vt += 1,
            6 => snapshot.incarnation.kind = "x11".into(),
            _ => unreachable!(),
        }
        assert_eq!(snapshot.id, b.id);
        assert_eq!(snapshot.uid, b.uid);
        assert_eq!(snapshot.validate(&b), Err(NativeLogindErrorV1::SourceLost));
    }
}

#[test]
fn snapshot_without_a_pinned_incarnation_is_not_admitted() {
    let mut b = binding();
    b.incarnation = None;
    assert_eq!(
        snap(false).validate(&b),
        Err(NativeLogindErrorV1::SourceLost)
    );
}

#[cfg(feature = "native-linux-core-unlock-context-evidence")]
#[test]
fn session_account_name_change_invalidates_even_the_same_uid_and_incarnation() {
    let binding = binding();
    let mut snapshot = snap(false);
    assert!(snapshot.validate(&binding).is_ok());
    snapshot.incarnation.account = account::AccountName::parse("Fixture").unwrap();
    assert_eq!(
        snapshot.validate(&binding),
        Err(NativeLogindErrorV1::SourceLost)
    );
}

#[test]
fn validates_only_bound_local_graphical_active_identity() {
    let b = binding();
    assert!(snap(false).validate(&b).is_ok());
    let mut s = snap(false);
    s.remote = true;
    assert_eq!(s.validate(&b), Err(NativeLogindErrorV1::UnsupportedSession));
    let mut s = snap(false);
    s.kind = "tty".into();
    assert_eq!(s.validate(&b), Err(NativeLogindErrorV1::UnsupportedSession));
    let mut s = snap(false);
    s.class = "greeter".into();
    assert_eq!(s.validate(&b), Err(NativeLogindErrorV1::UnsupportedSession));
    let mut s = snap(false);
    s.state = "closing".into();
    assert_eq!(s.validate(&b), Err(NativeLogindErrorV1::SourceLost));
}

#[test]
fn rejects_identity_mismatch() {
    let b = binding();
    let mut s = snap(false);
    s.uid = 1001;
    assert_eq!(s.validate(&b), Err(NativeLogindErrorV1::SourceLost));
    let mut s = snap(false);
    s.id = "8".into();
    assert_eq!(s.validate(&b), Err(NativeLogindErrorV1::SourceLost));
}

#[test]
fn lock_request_requires_fresh_locked_observation_then_clear() {
    let mut p = Policy::default();
    let local = LocalSet::new();
    let (_controller, observer) =
        NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
    assert_eq!(p.project(&snap(true)), Observed::SessionLocked);
    p.apply(Event::Lock, &observer);
    assert_eq!(p.project(&snap(false)), Observed::SessionLocked);
    p.apply(Event::Changed { locked: None }, &observer);
    assert_eq!(p.project(&snap(false)), Observed::SessionLocked);
    p.apply(Event::Changed { locked: Some(true) }, &observer);
    assert_eq!(p.project(&snap(false)), Observed::Active);
    assert!(!p.lock_requested);
    p.apply(Event::Lock, &observer);
    assert_eq!(p.project(&snap(false)), Observed::SessionLocked);
}

#[test]
fn sleeping_dominates_other_snapshot_state() {
    let mut p = Policy::default();
    let mut s = snap(false);
    s.sleeping = true;
    assert_eq!(p.project(&s), Observed::Suspending);
}

#[test]
fn lock_signal_is_bound_and_decodes() {
    let b = binding();
    let m = signal(b.path.as_str(), SESSION, "Lock", ());
    assert_eq!(event(&m, Some(&b)).unwrap(), Some(Event::Lock));
    let wrong = Message::signal(b.path.as_str(), SESSION, "Lock")
        .sender(":1.99")
        .build(&())
        .unwrap();
    assert_eq!(event(&wrong, Some(&b)).unwrap(), None);
}

#[test]
fn unbound_login1_signal_fails_closed() {
    let m = signal(MANAGER_PATH, MANAGER, "PrepareForSleep", (true,));
    assert_eq!(event(&m, None), Err(NativeLogindErrorV1::SourceLost));
}

#[test]
fn sleep_signal_and_session_removal_are_checked() {
    let b = binding();
    let m = signal(MANAGER_PATH, MANAGER, "PrepareForSleep", (true,));
    assert_eq!(event(&m, Some(&b)).unwrap(), Some(Event::Sleep(true)));
    let removed = signal(
        MANAGER_PATH,
        MANAGER,
        "SessionRemoved",
        ("7", b.path.clone()),
    );
    assert_eq!(
        event(&removed, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
}

#[test]
fn properties_changed_locked_hint_is_bounded_and_typed() {
    let b = binding();
    let mut changed = HashMap::new();
    changed.insert("LockedHint", OwnedValue::from(true));
    let m = signal(
        b.path.as_str(),
        PROPERTIES,
        "PropertiesChanged",
        (SESSION, changed, Vec::<&str>::new()),
    );
    assert_eq!(
        event(&m, Some(&b)).unwrap(),
        Some(Event::Changed { locked: Some(true) })
    );
    let bad = signal(
        b.path.as_str(),
        PROPERTIES,
        "PropertiesChanged",
        (
            SESSION,
            HashMap::<&str, OwnedValue>::new(),
            vec!["LockedHint"],
        ),
    );
    assert_eq!(
        event(&bad, Some(&b)).unwrap(),
        Some(Event::Changed { locked: None })
    );
}

#[test]
fn manager_inhibitor_bookkeeping_does_not_interrupt_guarded_calls() {
    let b = binding();
    let inhibitor_change = signal(
        MANAGER_PATH,
        PROPERTIES,
        "PropertiesChanged",
        (
            MANAGER,
            HashMap::from([("Inhibitors", OwnedValue::from(true))]),
            Vec::<&str>::new(),
        ),
    );
    assert_eq!(event(&inhibitor_change, Some(&b)).unwrap(), None);

    let unrelated_invalidation = signal(
        MANAGER_PATH,
        PROPERTIES,
        "PropertiesChanged",
        (
            MANAGER,
            HashMap::<&str, OwnedValue>::new(),
            vec!["Inhibitors"],
        ),
    );
    assert_eq!(event(&unrelated_invalidation, Some(&b)).unwrap(), None);

    let sleep_hint = signal(
        MANAGER_PATH,
        PROPERTIES,
        "PropertiesChanged",
        (
            MANAGER,
            HashMap::from([("PreparingForSleep", OwnedValue::from(true))]),
            Vec::<&str>::new(),
        ),
    );
    assert_eq!(
        event(&sleep_hint, Some(&b)).unwrap(),
        Some(Event::Changed { locked: None })
    );
    let invalidated_sleep_hint = signal(
        MANAGER_PATH,
        PROPERTIES,
        "PropertiesChanged",
        (
            MANAGER,
            HashMap::<&str, OwnedValue>::new(),
            vec!["PreparingForSleep"],
        ),
    );
    assert_eq!(
        event(&invalidated_sleep_hint, Some(&b)).unwrap(),
        Some(Event::Changed { locked: None })
    );
}

#[test]
fn malformed_or_wrong_property_messages_reject() {
    let b = binding();
    let malformed = signal(
        b.path.as_str(),
        PROPERTIES,
        "PropertiesChanged",
        (
            "wrong.interface",
            HashMap::<&str, OwnedValue>::new(),
            Vec::<&str>::new(),
        ),
    );
    assert_eq!(
        event(&malformed, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
    let wrong_body = signal(b.path.as_str(), SESSION, "Lock", (true,));
    assert_eq!(
        event(&wrong_body, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
}

#[test]
fn helper_limits_and_redacted_errors_hold() {
    let mut values = HashMap::new();
    assert_eq!(string(&values, "Id"), Err(NativeLogindErrorV1::SourceLost));
    values.insert("Id".into(), zbus::wire::Str::from("x").into());
    assert_eq!(string(&values, "Id").unwrap(), "x");
    assert_eq!(
        boolean(&values, "Missing"),
        Err(NativeLogindErrorV1::SourceLost)
    );
    assert!(!NativeLogindErrorV1::SourceLost.to_string().contains('/'));
}

#[test]
fn every_clear_condition_is_required_and_resume_never_directly_clears() {
    let local = LocalSet::new();
    let (_controller, observer) =
        NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
    let mut p = Policy::default();
    let mut s = snap(false);
    assert_eq!(p.project(&s), Observed::Active);
    s.idle = true;
    assert_eq!(p.project(&s), Observed::Idle);
    s.active = false;
    assert_eq!(p.project(&s), Observed::SessionInactive);
    p.apply(Event::Sleep(true), &observer);
    assert_eq!(p.project(&snap(false)), Observed::Suspending);
    p.apply(Event::Sleep(false), &observer);
    assert_eq!(observer.sender.borrow().value, Observed::Resumed);
    assert_eq!(p.project(&snap(false)), Observed::Active);
}

#[test]
fn owner_changes_and_oversized_messages_are_refused() {
    let b = binding();
    let changed = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .sender(BUS)
        .build(&(SERVICE, ":1.42", ":1.99"))
        .unwrap();
    assert_eq!(
        event(&changed, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
    let oversized = signal(b.path.as_str(), SESSION, "Lock", "x".repeat(MAX_MESSAGE));
    assert_eq!(
        event(&oversized, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
}

#[test]
fn raw_replies_require_pinned_sender_return_type_and_exact_fd_count() {
    let call = Message::method_call(MANAGER_PATH, "GetSessionByPID")
        .sender(":1.10")
        .build(&(0_u32,))
        .unwrap();
    let response = Message::method_return(&call.header())
        .sender(":1.42")
        .build(&(false,))
        .unwrap();
    assert_eq!(reply(&response, ":1.42", 0), Ok(()));
    assert_eq!(
        reply(&response, ":1.99", 0),
        Err(NativeLogindErrorV1::SourceLost)
    );
    assert_eq!(
        reply(&response, ":1.42", 1),
        Err(NativeLogindErrorV1::SourceLost)
    );
    assert_eq!(
        reply(&call, ":1.10", 0),
        Err(NativeLogindErrorV1::SourceLost)
    );
}

#[test]
fn duplicate_and_excessive_property_maps_are_not_normalized() {
    use zbus::export::serde::ser::SerializeMap;
    struct RepeatedProperties(usize);
    impl zbus::wire::Type for RepeatedProperties {
        const SIGNATURE: &'static zbus::wire::Signature = PropertyMap::SIGNATURE;
    }
    impl zbus::export::serde::Serialize for RepeatedProperties {
        fn serialize<S: zbus::export::serde::Serializer>(
            &self,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(Some(self.0))?;
            for _ in 0..self.0 {
                map.serialize_entry("LockedHint", &OwnedValue::from(false))?;
            }
            map.end()
        }
    }
    let b = binding();
    let duplicate = signal(
        b.path.as_str(),
        PROPERTIES,
        "PropertiesChanged",
        (SESSION, RepeatedProperties(2), Vec::<&str>::new()),
    );
    assert_eq!(
        event(&duplicate, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
    let excessive: HashMap<String, OwnedValue> = (0..65)
        .map(|i| (format!("hint{i}"), false.into()))
        .collect();
    let message = signal(
        b.path.as_str(),
        PROPERTIES,
        "PropertiesChanged",
        (SESSION, excessive, Vec::<&str>::new()),
    );
    assert_eq!(
        event(&message, Some(&b)),
        Err(NativeLogindErrorV1::SourceLost)
    );
}
