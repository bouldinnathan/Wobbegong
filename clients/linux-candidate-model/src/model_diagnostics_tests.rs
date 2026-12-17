use super::*;
use crate::file_picker_owner::{Error, Owner};
use std::time::{Duration, Instant};

fn unlocked() -> Model {
    let mut model = Model::new().unwrap();
    for action in [Action::Create, Action::Approve, Action::Unlock] {
        model.dispatch(action).unwrap();
    }
    model
}

#[test]
fn export_requires_fresh_unlocked_core_without_room_selection() {
    let mut model = Model::new().unwrap();
    assert!(model.diagnostics_context().is_none());
    model.dispatch(Action::Create).unwrap();
    assert!(model.diagnostics_context().is_none());
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    let context = model.diagnostics_context().unwrap();
    let export = model.diagnostics_export(context).unwrap();
    assert_ne!(export.as_bytes(), []);
    assert!(export.as_bytes().len() <= MAX_DIAGNOSTICS_EXPORT_BYTES);
    assert_eq!(
        export,
        model
            .core
            .export_diagnostics(model.session.unwrap(), MAX_DIAGNOSTICS_EXPORT_BYTES)
            .unwrap()
    );
    model.dispatch(Action::Diagnostics).unwrap();
    assert_eq!(model.detail.as_bytes(), export.as_bytes());
    model.core.close_session(model.session.unwrap()).unwrap();
    assert!(model.diagnostics_context().is_none());
    assert_eq!(
        model.diagnostics_export(context),
        Err(ErrorCode::InvalidHandle)
    );
}

#[test]
fn export_cannot_use_another_models_context_or_an_old_navigation() {
    let mut model = unlocked();
    let other = unlocked();
    assert_eq!(
        model.diagnostics_export(other.diagnostics_context().unwrap()),
        Err(ErrorCode::InvalidHandle)
    );
    let original = model.diagnostics_context().unwrap();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert_eq!(
        model.diagnostics_export(original),
        Err(ErrorCode::InvalidHandle)
    );
    assert!(
        model
            .diagnostics_export(model.diagnostics_context().unwrap())
            .is_ok()
    );
}

#[test]
fn unobserved_lock_unlock_and_close_retire_export_handoff() {
    let mut model = unlocked();
    let original = model.diagnostics_context().unwrap();
    model.dispatch(Action::Lock).unwrap();
    assert!(model.diagnostics_context().is_none());
    model.dispatch(Action::Unlock).unwrap();
    assert_eq!(
        model.diagnostics_export(original),
        Err(ErrorCode::InvalidHandle)
    );
    let current = model.diagnostics_context().unwrap();
    model.dispatch(Action::Close).unwrap();
    assert!(model.diagnostics_context().is_none());
    assert_eq!(
        model.diagnostics_export(current),
        Err(ErrorCode::InvalidHandle)
    );
}

#[test]
fn original_export_owner_deadline_and_cancellation_survive_fresh_context_checks() {
    let model = unlocked();
    let context = model.diagnostics_context().unwrap();
    let mut owner = Owner::new().unwrap();
    let now = Instant::now();
    let ticket = owner.begin(context, now).unwrap();
    assert_eq!(
        owner.check(
            ticket,
            model.diagnostics_context(),
            now + Duration::from_secs(60)
        ),
        Err(Error::Expired)
    );
    assert_eq!(
        owner.check(ticket, model.diagnostics_context(), now),
        Err(Error::Expired)
    );
    assert!(matches!(owner.begin(context, now), Err(Error::Busy)));
    owner.terminal(ticket).unwrap();
    let ticket = owner.begin(context, now).unwrap();
    owner.cancel(ticket).unwrap();
    assert_eq!(
        owner.check(ticket, model.diagnostics_context(), now),
        Err(Error::Cancelled)
    );
    owner.terminal(ticket).unwrap();
}
