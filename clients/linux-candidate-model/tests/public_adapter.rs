use wobbegong_linux_candidate_model::model::{Action, ExternalInput, Model};

#[test]
fn framework_consumer_uses_only_public_commands_and_owned_views() {
    let mut model = Model::new().unwrap();
    assert!(!model.view().unlocked);
    for action in [
        Action::Create,
        Action::Approve,
        Action::Unlock,
        Action::SelectRoom(0),
    ] {
        model.dispatch(action).unwrap();
    }
    let selected = model.view();
    assert!(selected.unlocked && selected.selected);
    let epoch = selected.timeline_epoch;
    assert!(model.row(epoch, 0).is_some());
    let picker = model.file_picker_context().unwrap();
    let export = model.diagnostics_context().unwrap();
    model.dispatch(Action::Template(1)).unwrap();
    model.dispatch(Action::Preview).unwrap();
    assert_ne!(model.view().detail, "");
    model.dispatch(Action::Lock).unwrap();
    let locked = model.view();
    assert!(!locked.unlocked && !locked.selected);
    assert!(locked.detail.is_empty() && model.row(epoch, 0).is_none());
    assert!(model.file_picker_context() != Some(picker));
    assert!(model.diagnostics_export(export).is_err());
    model.receive_external(ExternalInput::Notification).unwrap();
    assert!(model.view().external_pending && !model.view().external_authorized);
    assert!(model.dispatch(Action::ExecuteExternal).is_err());
    model.dispatch(Action::Close).unwrap();
    assert!(model.view().closed);
    assert!(model.dispatch(Action::Unlock).is_err());
}
