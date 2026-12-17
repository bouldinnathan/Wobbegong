//! Live native action delivery for the synthetic candidate, never authorization.
use crate::model::ExternalInput;
use gtk::{gio, glib, prelude::*};
use std::rc::Rc;

const NOTICE: &str = "synthetic-navigation";

pub struct Registration {
    app: glib::WeakRef<gtk::Application>,
    actions: Vec<gio::SimpleAction>,
}

impl Registration {
    pub fn retire(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        for action in &self.actions {
            // An old window must never unregister a replacement window's actions.
            if app.lookup_action(&action.name()).as_ref() == Some(action.upcast_ref()) {
                action.set_enabled(false);
                // Disabling emits synchronous notifications: a callback may
                // have installed a replacement while this registration retires.
                if app.lookup_action(&action.name()).as_ref() == Some(action.upcast_ref()) {
                    app.remove_action(&action.name());
                    if action.name() == "native-notification"
                        && app.lookup_action(&action.name()).is_none()
                    {
                        app.withdraw_notification(NOTICE);
                    }
                }
            }
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.retire();
    }
}

pub fn install(
    app: &gtk::Application,
    receive: impl Fn(ExternalInput<'_>) + 'static,
) -> Registration {
    let receive = Rc::new(receive);
    let link = gio::SimpleAction::new("native-link", Some(glib::VariantTy::STRING));
    let receiver = receive.clone();
    link.connect_activate(move |_, parameter| {
        if let Some(bytes) = parameter.and_then(glib::Variant::str) {
            // No copy, logging or persistence of input. The core enforces its
            // byte bound and exact scheme/route grammar before retaining a handle.
            receiver(ExternalInput::Link(bytes.as_bytes()));
        }
    });
    let notification = gio::SimpleAction::new("native-notification", None);
    notification.connect_activate(move |_, _| receive(ExternalInput::Notification));
    let show = gio::SimpleAction::new("test-notification", None);
    let weak = app.downgrade();
    show.connect_activate(move |_, _| {
        if let Some(app) = weak.upgrade() {
            let notice = gio::Notification::new("Wobbegong synthetic navigation");
            notice.set_body(Some("Open a pending synthetic inbox action. Unlock and authorization are still required."));
            notice.set_default_action("app.native-notification");
            notice.add_button("Open synthetic inbox", "app.native-notification");
            app.send_notification(Some(NOTICE), &notice);
        }
    });
    let actions = vec![link, notification, show];
    for action in &actions {
        app.add_action(action);
    }
    Registration {
        app: app.downgrade(),
        actions,
    }
}
