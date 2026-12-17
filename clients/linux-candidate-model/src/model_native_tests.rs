use super::*;

fn profile() -> Model {
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    model
}

#[test]
fn native_receipt_is_inert_and_requires_fresh_authorization_after_lock() {
    for input in [
        ExternalInput::Link(b"wobbegong-spike://inbox"),
        ExternalInput::Notification,
    ] {
        let mut model = profile();
        model.receive_external(input).unwrap();
        let pending = model.external_action;
        assert!(!model.view().unlocked && !model.view().inbox && !model.view().external_authorized);
        assert!(model.dispatch(Action::ExecuteExternal).is_err());
        model.dispatch(Action::Unlock).unwrap();
        assert_eq!(
            model.dispatch(Action::ExecuteExternal),
            Err(ErrorCode::AuthorizationRequired)
        );
        model.dispatch(Action::AuthorizeExternal).unwrap();
        model.dispatch(Action::Lock).unwrap();
        model.dispatch(Action::Unlock).unwrap();
        assert!(model.dispatch(Action::ExecuteExternal).is_err());
        assert_eq!(model.external_action, pending);
        model.dispatch(Action::AuthorizeExternal).unwrap();
        model.dispatch(Action::ExecuteExternal).unwrap();
        assert!(model.view().inbox && !model.view().external_pending);
        assert!(model.dispatch(Action::ExecuteExternal).is_err());
    }
}

#[test]
fn native_link_bytes_are_bounded_rejected_without_echo_and_do_not_replace_pending() {
    for (input, code) in [
        (
            b"https://example.invalid/private".as_slice(),
            ErrorCode::DeepLinkRejected,
        ),
        (
            b"wobbegong-spike://inbox?private".as_slice(),
            ErrorCode::DeepLinkRejected,
        ),
        (
            b"wobbegong-spike://inbox#private".as_slice(),
            ErrorCode::DeepLinkRejected,
        ),
        (
            b"wobbegong-spike://inbox\0".as_slice(),
            ErrorCode::EmbeddedNul,
        ),
        (&[0xff], ErrorCode::InvalidUtf8),
        (
            &[b'x'; core_api::MAX_DEEP_LINK_BYTES + 1],
            ErrorCode::LimitExceeded,
        ),
    ] {
        let mut model = profile();
        assert_eq!(
            model.receive_external(ExternalInput::Link(input)),
            Err(code)
        );
        assert_eq!(model.view().status, format!("Refused: {code:?}"));
        assert!(!model.view().external_pending && !model.view().unlocked);
    }
    let mut model = profile();
    model
        .receive_external(ExternalInput::Link(
            b"wobbegong-spike://room/synthetic-general",
        ))
        .unwrap();
    let pending = model.external_action;
    assert_eq!(
        model.receive_external(ExternalInput::Notification),
        Err(ErrorCode::ActiveSession)
    );
    assert_eq!(model.external_action, pending);
    model.dispatch(Action::Close).unwrap();
    assert_eq!(
        model.receive_external(ExternalInput::Notification),
        Err(ErrorCode::StaleHandle)
    );
    assert!(!model.view().external_pending);
}
