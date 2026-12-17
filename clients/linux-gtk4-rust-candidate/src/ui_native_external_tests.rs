use super::*;

fn replacement_survives_retirement(app: &gtk::Application) {
    let old = crate::native_external::install(app, |_| {});
    let replacement = Rc::new(RefCell::new(None));
    let slot = replacement.clone();
    let weak = app.downgrade();
    let old_link = app.lookup_action("native-link").unwrap();
    let signal = old_link.connect_notify_local(Some("enabled"), move |_, _| {
        if slot.borrow().is_none() {
            *slot.borrow_mut() = Some(crate::native_external::install(
                &weak.upgrade().unwrap(),
                |_| {},
            ));
        }
    });
    old.retire();
    assert!(replacement.borrow().is_some());
    for name in ["native-link", "native-notification", "test-notification"] {
        assert!(app.lookup_action(name).unwrap().is_enabled());
    }
    assert_ne!(app.lookup_action("native-link").unwrap(), old_link);
    drop(old);
    assert!(app.has_action("native-link"));
    old_link.disconnect(signal);
    replacement.borrow_mut().take();
    assert!(!app.has_action("native-link"));
}

#[test]
#[ignore = "requires owned Wayland display and private session bus"]
fn actual_bus_actions_remain_inert_until_explicit_authorization() {
    assert_eq!(std::env::var("WBG_RUN_NATIVE_EXTERNAL").as_deref(), Ok("1"));
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.NativeExternalTest")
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
    let connection = gio::DBusConnection::for_address_sync(
        &std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap(),
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        None::<&gio::Cancellable>,
    )
    .unwrap();
    assert_ne!(
        connection.unique_name(),
        app.dbus_connection().unwrap().unique_name()
    );
    let remote = gio::DBusActionGroup::get(
        &connection,
        Some("org.wobbegong.NativeExternalTest"),
        "/org/wobbegong/NativeExternalTest",
    );
    pump_until(deadline, || remote.has_action("native-link"));
    let state = &fixture.state;
    remote.activate_action(
        "native-link",
        Some(&"wobbegong-spike://inbox?private".to_variant()),
    );
    pump_until(deadline, || {
        state.model.borrow().view().status == "Refused: DeepLinkRejected"
    });
    assert!(!state.model.borrow().view().external_pending);
    remote.activate_action(
        "native-link",
        Some(&"wobbegong-spike://room/synthetic-general".to_variant()),
    );
    pump_until(deadline, || state.model.borrow().view().external_pending);
    assert!(!state.model.borrow().view().unlocked);
    assert!(!state.model.borrow().view().selected);
    remote.activate_action("native-notification", None);
    pump_until(deadline, || {
        state.model.borrow().view().status == "Refused: ActiveSession"
    });
    settled(state, deadline);
    click(state, "Unlock", deadline);
    assert!(!state.model.borrow().view().external_authorized);
    state.act(Action::AuthorizeExternal);
    settled(state, deadline);
    state.act(Action::Lock);
    settled(state, deadline);
    click(state, "Unlock", deadline);
    assert!(!state.model.borrow().view().external_authorized);
    state.act(Action::AuthorizeExternal);
    state.act(Action::ExecuteExternal);
    settled(state, deadline);
    assert!(state.model.borrow().view().selected);
    assert!(!state.model.borrow().view().inbox);
    remote.activate_action("native-notification", None);
    pump_until(deadline, || state.model.borrow().view().external_pending);
    assert!(!state.model.borrow().view().external_authorized);
    state.act(Action::AuthorizeExternal);
    state.act(Action::ExecuteExternal);
    settled(state, deadline);
    assert!(state.model.borrow().view().inbox);
    assert!(!state.model.borrow().view().external_pending);
    fixture.window.close();
    pump_until(deadline, || app.windows().is_empty());
    assert!(state.model.borrow().view().closed);
    // A late remote event cannot recreate authority in the closed model.
    remote.activate_action("native-notification", None);
    connection.flush_sync(None::<&gio::Cancellable>).unwrap();
    for _ in 0..10 {
        glib::MainContext::default().iteration(false);
    }
    assert!(!state.model.borrow().view().external_pending);
    connection.close_sync(None::<&gio::Cancellable>).unwrap();
    replacement_survives_retirement(&app);
    println!("WBG_NATIVE_EXTERNAL_COMPLETE");
}
