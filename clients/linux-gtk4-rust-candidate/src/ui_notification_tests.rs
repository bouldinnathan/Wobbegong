use super::*;

#[test]
#[ignore = "requires owned Wayland display, real notification daemon and pointer input"]
fn actual_notification_display_click_and_authorization() {
    assert_eq!(std::env::var("WBG_RUN_NOTIFICATION").as_deref(), Ok("1"));
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.NotificationTest")
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    assert!(!app.is_remote());
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    let (window, state) = build(&app, model);
    let fixture = Fixture { window, state };
    fixture.window.present();
    let deadline = Instant::now() + Duration::from_secs(30);
    pump_until(deadline, || fixture.window.is_mapped());
    // Use the same action as the real "Send test notification" button.
    app.activate_action("test-notification", None);
    let state = &fixture.state;
    // Only the external supervisor's pointer click on the real daemon popup
    // may produce this pending action; this test never invokes the receive action.
    pump_until(deadline, || state.model.borrow().view().external_pending);
    let view = state.model.borrow().view();
    assert!(!view.unlocked && !view.external_authorized && !view.selected && !view.inbox);
    settled(state, deadline);
    click(state, "Unlock", deadline);
    assert!(!state.model.borrow().view().external_authorized);
    state.act(Action::ExecuteExternal);
    settled(state, deadline);
    assert_eq!(
        state.model.borrow().view().status,
        "Refused: AuthorizationRequired"
    );
    state.act(Action::AuthorizeExternal);
    state.act(Action::ExecuteExternal);
    settled(state, deadline);
    assert!(state.model.borrow().view().inbox);
    assert!(!state.model.borrow().view().external_pending);
    fixture.window.close();
    pump_until(deadline, || app.windows().is_empty());
    assert!(state.model.borrow().view().closed);
    println!("WBG_NOTIFICATION_COMPLETE");
}
