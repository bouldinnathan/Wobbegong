use super::*;
use std::os::unix::ffi::OsStringExt;

fn parse(values: &[&str]) -> Result<Option<Input>, IntakeError> {
    arguments(values.iter().map(OsString::from))
}

#[test]
fn command_line_accepts_one_bounded_input_without_canonicalizing_it() {
    assert!(parse(&["app"]).unwrap().is_none());
    for values in [
        vec!["app", "wobbegong-spike://inbox"],
        vec!["app", "--", "wobbegong-spike://inbox"],
    ] {
        assert_eq!(
            parse(&values).unwrap().unwrap().argument(),
            Some("wobbegong-spike://inbox")
        );
    }
    // The core, not this transport, decides scheme/route/query validity.
    let raw = "wobbegong-spike://inbox?private#value";
    assert_eq!(parse(&["app", raw]).unwrap().unwrap().argument(), Some(raw));
    for values in [
        vec![],
        vec!["app", "--"],
        vec!["app", "one", "two"],
        vec!["app", "--", "one", "two"],
    ] {
        assert!(matches!(parse(&values), Err(IntakeError::Arguments)));
    }
}

#[test]
fn command_line_rejects_nontext_nul_and_oversize_before_retaining_bytes() {
    for bytes in [vec![0xff], vec![b'a', 0, b'b']] {
        assert!(matches!(
            arguments([OsString::from("app"), OsString::from_vec(bytes)]),
            Err(IntakeError::Text)
        ));
    }
    assert!(matches!(
        parse(&["app", &"x".repeat(core_api::MAX_DEEP_LINK_BYTES + 1)]),
        Err(IntakeError::Limit)
    ));
    assert_eq!(
        parse(&["app", &"x".repeat(core_api::MAX_DEEP_LINK_BYTES)])
            .unwrap()
            .unwrap()
            .argument()
            .unwrap()
            .len(),
        core_api::MAX_DEEP_LINK_BYTES
    );
}

#[test]
fn startup_slot_cannot_overwrite_replay_or_reopen_after_failure() {
    let mut pending = Pending::default();
    pending
        .offer(Input::copy(ExternalInput::Link(b"wobbegong-spike://inbox")).unwrap())
        .unwrap();
    assert_eq!(
        pending.offer(Input::copy(ExternalInput::Notification).unwrap()),
        Err(IntakeError::Busy)
    );
    assert_eq!(
        pending.input.take().unwrap().argument(),
        Some("wobbegong-spike://inbox")
    );
    assert!(pending.input.take().is_none());
    pending
        .offer(Input::copy(ExternalInput::Notification).unwrap())
        .unwrap();
    pending.close();
    assert!(pending.input.is_none());
    assert_eq!(
        pending.offer(Input::copy(ExternalInput::Notification).unwrap()),
        Err(IntakeError::Closed)
    );
}
