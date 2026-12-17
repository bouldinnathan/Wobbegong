//! Stock GTK synthetic candidate. No secure-client connection; explicit native portal selection only.
use crate::model::{Action, ExternalInput, Model, View};
use core_api::candidate_media::{
    SyntheticAudioDeviceV1 as AudioDevice, SyntheticCallControlV1 as CallControl,
};
use core_api::{ContributionResource, SyntheticAttachmentKind};
use gtk::{gio, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

const BANNER: &str = "SYNTHETIC COMPARISON • NOT ENCRYPTED\nThe application saves synthetic profile approval and unread counts locally; diagnostics export writes only on request. No network, real accounts, or message sending.";
const UNAVAILABLE: &str = "Unavailable: real audio/video calls, remote screen delivery, real attachments, encrypted storage, account recovery, and secure-client admission.";

#[derive(Clone, Copy)]
struct Row {
    epoch: u64,
    position: u32,
}

#[derive(Clone, Copy)]
enum Enable {
    Live,
    CallStart,
    CallLive,
    Create,
    Profile,
    Locked,
    Unlocked,
    Selected,
    Start,
    Pending,
    Retry,
    Request,
    ExternalReceive,
    ExternalAuthorize,
    ExternalExecute,
}

struct Controls {
    storage: gtk::Label,
    call_status: gtk::Label,
    #[cfg(test)]
    call_panel: gtk::Expander,
    call_preview: gtk::DrawingArea,
    service: gtk::Label,
    overview: gtk::Label,
    #[cfg(test)]
    overview_panel: gtk::Expander,
    profile: gtk::Label,
    community: gtk::Label,
    status: gtk::Label,
    detail: gtk::Label,
    request: gtk::Label,
    navigation: gtk::Label,
    external: gtk::Label,
    #[cfg(test)]
    external_panel: gtk::Expander,
    external_choice: gtk::DropDown,
    external_receive: gtk::Button,
    #[cfg(test)]
    sidebar_scroll: gtk::ScrolledWindow,
    rooms: [gtk::Button; 3],
    actions: Vec<(gtk::Button, Action, Enable)>,
    search: gtk::Entry,
    search_button: gtk::Button,
    template: gtk::DropDown,
    attachment_target: gtk::DropDown,
    close: gtk::Button,
    list: gtk::ListView,
}

struct State {
    focus_return: RefCell<Option<FocusReturn>>,
    persistence: RefCell<Option<crate::persistence::Worker>>,
    persistence_source: RefCell<Option<glib::SourceId>>,
    closing: Cell<bool>,
    diagnostics: RefCell<Option<Rc<crate::diagnostics_ui::Controller>>>,
    picker: RefCell<Option<Rc<crate::file_picker_ui::Controller>>>,
    portal: RefCell<Option<Rc<crate::portal_ui::Controller>>>,
    preview_source: RefCell<Option<glib::SourceId>>,
    preview_phase: Cell<u8>,
    model: RefCell<Model>,
    controls: Controls,
    rows: gio::ListStore,
    epoch: Cell<Option<u64>>,
    labels: RefCell<Vec<glib::WeakRef<gtk::Label>>>,
    window: glib::WeakRef<gtk::ApplicationWindow>,
    idle: RefCell<Option<glib::SourceId>>,
    clearing: Cell<bool>,
    syncing: Cell<bool>,
    poisoned: Cell<bool>,
    row_binds: Cell<u64>,
}

struct FocusReturn {
    revision: u64,
    button: glib::WeakRef<gtk::Button>,
    displaced: Option<glib::WeakRef<gtk::Widget>>,
}

struct SyncGuard<'a> {
    flag: &'a Cell<bool>,
    previous: bool,
}

impl Drop for SyncGuard<'_> {
    fn drop(&mut self) {
        self.flag.set(self.previous);
    }
}

impl State {
    fn synced(&self, update: impl FnOnce()) {
        let _guard = SyncGuard {
            flag: &self.syncing,
            previous: self.syncing.replace(true),
        };
        update();
    }

    fn current(&self, revision: u64) -> bool {
        !self.poisoned.get()
            && self
                .model
                .try_borrow()
                .is_ok_and(|m| m.view().revision == revision)
    }

    fn act(self: &Rc<Self>, action: Action) {
        self.update_model(|model| {
            let _ = model.dispatch(action);
        });
    }

    fn receive_external(self: &Rc<Self>, input: ExternalInput<'_>) {
        self.update_model(|model| {
            let _ = model.receive_external(input);
        });
    }

    fn update_model(self: &Rc<Self>, update: impl FnOnce(&mut Model)) {
        if self.closing.get() {
            return;
        }
        let focused = self.window.upgrade().and_then(|window| {
            gtk::prelude::GtkWindowExt::focus(&window)?
                .downcast::<gtk::Button>()
                .ok()
        });
        let mut focus_revision = None;
        let mut retire_rows = true;
        if let Ok(mut model) = self.model.try_borrow_mut() {
            let before = model.view();
            // Refusal is already a fixed ErrorCode projection in the model.
            update(&mut model);
            let after = model.view();
            retire_rows = before.timeline_epoch != after.timeline_epoch
                || before.selected != after.selected
                || after.closed;
            if !retire_rows {
                focus_revision = Some(after.revision);
            }
        } else {
            self.poisoned.set(true);
        }
        if let Some(worker) = self.persistence.borrow_mut().as_mut() {
            match self
                .model
                .try_borrow()
                .ok()
                .and_then(|m| m.restart_snapshot().ok())
            {
                Some(snapshot) => worker.queue(snapshot),
                None => worker.refuse(),
            }
        }
        let portal = self.portal.borrow().clone();
        let picker = self.picker.borrow().clone();
        let diagnostics = self.diagnostics.borrow().clone();
        if let Some(diagnostics) = diagnostics {
            diagnostics.refresh();
        }
        if let Some(picker) = picker {
            picker.refresh();
        }
        if let Some(portal) = portal {
            portal.refresh();
        }
        // Never hold a model/label-list borrow across a GTK call. In particular,
        // nested lock/close during publication clears old text synchronously.
        if retire_rows {
            self.clear_projection();
        } else {
            self.clear_controls();
        }
        if let (Some(button), Some(revision), Some(window)) =
            (focused, focus_revision, self.window.upgrade())
            && self.current(revision)
        {
            *self.focus_return.borrow_mut() = Some(FocusReturn {
                revision,
                button: button.downgrade(),
                displaced: gtk::prelude::GtkWindowExt::focus(&window).map(|w| w.downgrade()),
            });
        }
        self.schedule();
    }

    fn reset_search(&self, selected: bool) {
        self.controls
            .search
            .set_text(if selected { "status" } else { "" });
    }

    fn clear_projection(&self) {
        self.controls.search.set_text("");
        let weak_labels = self.labels.borrow().clone();
        let labels: Vec<_> = weak_labels
            .iter()
            .filter_map(glib::WeakRef::upgrade)
            .collect();
        for label in labels {
            label.set_text("");
        }
        self.controls.list.set_visible(false);
        self.clear_controls();
    }

    fn clear_controls(&self) {
        self.focus_return.borrow_mut().take();
        self.stop_preview();
        // Do this before the recursion guard: a nested lock/close must retire
        // the overview even while another setter is already clearing controls.
        self.controls.overview.set_text("");
        self.controls.overview.set_visible(false);
        if self.clearing.replace(true) {
            self.clear_target();
            return;
        }
        for label in [
            &self.controls.call_status,
            &self.controls.service,
            &self.controls.profile,
            &self.controls.community,
            &self.controls.status,
            &self.controls.detail,
            &self.controls.request,
            &self.controls.navigation,
            &self.controls.external,
        ] {
            label.set_text("");
        }
        for button in &self.controls.rooms {
            button.set_visible(false);
            button.set_label("");
            button.set_sensitive(false);
        }
        for (button, _, _) in &self.controls.actions {
            button.set_sensitive(false);
        }
        self.controls.search.set_sensitive(false);
        self.controls.search_button.set_sensitive(false);
        self.controls.template.set_sensitive(false);
        self.controls.external_choice.set_sensitive(false);
        self.controls.external_receive.set_sensitive(false);
        self.clear_target();
        self.clearing.set(false);
    }

    fn stop_preview(&self) {
        let source = self.preview_source.borrow_mut().take();
        if let Some(source) = source {
            source.remove();
        }
        self.preview_phase.set(0);
        self.controls.call_preview.set_visible(false);
    }

    fn sync_preview(self: &Rc<Self>, revision: u64, active: bool) {
        if !active || !self.current(revision) {
            self.stop_preview();
            return;
        }
        self.controls.call_preview.set_visible(true);
        // Visibility notifications can synchronously lock/close the core.
        if !self.current(revision) {
            self.stop_preview();
            return;
        }
        if self.preview_source.borrow().is_some() {
            return;
        }
        let weak = Rc::downgrade(self);
        let source = glib::timeout_add_local(std::time::Duration::from_millis(100), move || {
            let Some(state) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let active = state
                .model
                .borrow()
                .view()
                .call
                .is_some_and(|call| call.preview);
            if !active {
                let _ = state.preview_source.borrow_mut().take();
                state.clear_controls();
                state.schedule();
                return glib::ControlFlow::Break;
            }
            state.preview_phase.set(state.preview_phase.get() ^ 1);
            state.controls.call_preview.queue_draw();
            glib::ControlFlow::Continue
        });
        *self.preview_source.borrow_mut() = Some(source);
    }

    fn clear_target(&self) {
        self.controls.attachment_target.set_sensitive(false);
        // Preserve the canonical selector for same-room updates; locked/closed
        // projections use a non-content placeholder. Recheck after callbacks.
        let view = self.model.borrow().view();
        self.sync_target(view.revision, view.attachment_target);
    }

    fn sync_target(&self, revision: u64, target: Option<u32>) {
        let choice = &self.controls.attachment_target;
        self.synced(|| {
            // Keep one stable GTK selection model even inside notify callbacks.
            // Index zero is a non-content placeholder, never a request kind.
            choice.set_selected(target.map_or(0, |index| index + 1));
            if !self.current(revision) {
                choice.set_selected(0);
            }
        });
    }

    fn schedule(self: &Rc<Self>) {
        if self.model.borrow().view().closed {
            return;
        }
        if self.idle.borrow().is_some() {
            return;
        }
        let weak = Rc::downgrade(self);
        let source = glib::idle_add_local_once(move || {
            if let Some(state) = weak.upgrade() {
                let _ = state.idle.borrow_mut().take();
                state.paint();
            }
        });
        *self.idle.borrow_mut() = Some(source);
    }

    fn stop_idle(&self) {
        let source = self.idle.borrow_mut().take();
        if let Some(source) = source {
            source.remove();
        }
    }

    fn close(self: &Rc<Self>) {
        self.act(Action::Close);
        self.stop_idle();
        // Removing ordinal metadata is not necessary for immediate text
        // retirement. Do not reenter ListStore mutation from a bind callback.
        self.clear_projection();
    }

    fn request_close(self: &Rc<Self>) -> glib::Propagation {
        if !self.closing.get() {
            self.close();
            self.closing.set(true);
            if let Some(worker) = self.persistence.borrow_mut().as_mut() {
                worker.finish();
            }
        }
        if self
            .persistence
            .borrow()
            .as_ref()
            .is_none_or(crate::persistence::Worker::terminal)
        {
            glib::Propagation::Proceed
        } else {
            glib::Propagation::Stop
        }
    }

    fn attach_persistence(self: &Rc<Self>, mut worker: crate::persistence::Worker) {
        match self.model.borrow().restart_snapshot() {
            Ok(snapshot) => worker.queue(snapshot),
            Err(_) => worker.refuse(),
        }
        let label = worker.label();
        *self.persistence.borrow_mut() = Some(worker);
        self.controls.storage.set_text(label);
        let weak = Rc::downgrade(self);
        let source = glib::timeout_add_local(std::time::Duration::from_millis(20), move || {
            let Some(state) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let (label, healthy, terminal) = {
                let mut slot = state.persistence.borrow_mut();
                let Some(worker) = slot.as_mut() else {
                    return glib::ControlFlow::Break;
                };
                worker.poll();
                (worker.label(), worker.healthy(), worker.terminal())
            };
            state.controls.storage.set_text(label);
            if !healthy && !state.model.borrow().view().closed {
                state.act(Action::Close);
            }
            if terminal {
                state.persistence_source.borrow_mut().take();
                if state.closing.get()
                    && healthy
                    && let Some(window) = state.window.upgrade()
                {
                    window.close();
                }
                // Preserve the visible save failure until the user closes again.
                if !healthy {
                    state.closing.set(false);
                }
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
        *self.persistence_source.borrow_mut() = Some(source);
    }

    fn enabled(view: &View, enable: Enable) -> bool {
        if view.closed {
            return false;
        }
        match enable {
            Enable::Live => true,
            Enable::CallStart => view.unlocked && view.call.is_none(),
            Enable::CallLive => view.call.is_some(),
            Enable::Create => !view.profile_exists,
            Enable::Profile => view.profile_exists,
            Enable::Locked => view.profile_exists && !view.unlocked,
            Enable::Unlocked => view.unlocked && !view.pending,
            Enable::Selected => view.selected,
            Enable::Start => view.selected && !view.pending,
            Enable::Pending => view.pending,
            Enable::Retry => view.retryable,
            Enable::Request => view.has_request,
            Enable::ExternalReceive => view.profile_exists && !view.external_pending,
            Enable::ExternalAuthorize => {
                view.unlocked && view.external_pending && !view.external_authorized
            }
            Enable::ExternalExecute => view.unlocked && view.external_authorized && !view.pending,
        }
    }

    fn publish_status(&self, label: &gtk::Label, value: &str, revision: u64) {
        let changed = label.text().as_str() != value;
        label.set_text(value);
        if changed && !value.is_empty() && self.current(revision) {
            label.announce(value, gtk::AccessibleAnnouncementPriority::Medium);
        }
    }

    fn restore_focus(&self, revision: u64) {
        let pending = self.focus_return.borrow_mut().take();
        let Some(pending) = pending else { return };
        let (Some(button), Some(window)) = (pending.button.upgrade(), self.window.upgrade()) else {
            return;
        };
        let displaced = pending.displaced.as_ref().and_then(glib::WeakRef::upgrade);
        if pending.revision == revision
            && self.current(revision)
            && !self.closing.get()
            && (pending.displaced.is_none() || displaced.is_some())
            && gtk::prelude::GtkWindowExt::focus(&window) == displaced
            && button.is_mapped()
            && button.is_sensitive()
            && button.root().as_ref() == Some(window.upcast_ref())
        {
            button.grab_focus();
        }
    }

    fn paint(self: &Rc<Self>) {
        if self.poisoned.get() {
            self.close();
            if let Some(window) = self.window.upgrade() {
                window.destroy();
            }
            return;
        }
        let view = self.model.borrow().view();
        if view.closed {
            self.clear_projection();
            self.rows.remove_all();
            return;
        }
        // Every setter may synchronously invoke external GTK callbacks. Stop
        // the old publication immediately if a callback changes the revision.
        macro_rules! publish {
            ($work:expr) => {{
                if !self.current(view.revision) {
                    self.clear_projection();
                    return;
                }
                $work;
                if !self.current(view.revision) {
                    self.clear_projection();
                    return;
                }
            }};
        }
        publish!(self.sync_target(view.revision, view.attachment_target));
        publish!(self.controls.service.set_text(&view.service));
        let overview = &self.controls.overview;
        publish!(overview.set_text(&view.overview));
        publish!(overview.set_visible(view.unlocked && !view.overview.is_empty()));
        publish!(self.controls.profile.set_text(&view.profile));
        publish!(self.controls.community.set_text(&view.community));
        publish!(self.publish_status(&self.controls.status, &view.status, view.revision));
        publish!(
            self.controls
                .call_status
                .set_text(&view.call.map_or_else(String::new, |call| {
                    format!(
                        "Synthetic call: muted={} deafened={} preview={} device={:?}",
                        call.muted, call.deafened, call.preview, call.audio_device
                    )
                }))
        );
        publish!(self.sync_preview(view.revision, view.call.is_some_and(|call| call.preview)));
        publish!(self.controls.detail.set_text(&view.detail));
        publish!(self.publish_status(&self.controls.request, &view.request, view.revision));
        publish!(self.controls.navigation.set_text(if view.inbox {
            "Synthetic inbox — empty; no notifications are imported."
        } else if view.selected {
            &view.selected_room
        } else {
            "Select a synthetic destination."
        }));
        publish!(self.controls.external.set_text(&view.external));
        for (index, button) in self.controls.rooms.iter().enumerate() {
            publish!(button.set_visible(view.unlocked && view.rooms.get(index).is_some()));
            publish!(button.set_label(view.rooms.get(index).map_or("", String::as_str)));
            publish!(button.set_sensitive(
                view.rooms.get(index).is_some() && Self::enabled(&view, Enable::Unlocked)
            ));
        }
        for (button, _, enable) in &self.controls.actions {
            publish!(button.set_sensitive(Self::enabled(&view, *enable)));
        }
        publish!(self.controls.search.set_sensitive(view.selected));
        publish!(self.controls.search_button.set_sensitive(view.selected));
        publish!(self.controls.template.set_sensitive(view.selected));
        publish!(
            self.controls
                .attachment_target
                .set_sensitive(view.selected && !view.pending)
        );
        publish!(
            self.controls
                .external_choice
                .set_sensitive(Self::enabled(&view, Enable::ExternalReceive))
        );
        publish!(
            self.controls
                .external_receive
                .set_sensitive(Self::enabled(&view, Enable::ExternalReceive))
        );
        if self.epoch.get() != Some(view.timeline_epoch) || self.rows.n_items() != view.rows {
            self.epoch.set(Some(view.timeline_epoch));
            publish!(self.reset_search(view.selected));
            publish!(self.synced(|| self.controls.template.set_selected(0)));
            // Only ordinal/epoch metadata is materialized. Content labels are
            // fetched one at a time by the ListView factory's bind callback.
            let ordinals: Vec<_> = (0..view.rows)
                .map(|position| {
                    glib::BoxedAnyObject::new(Row {
                        epoch: view.timeline_epoch,
                        position,
                    })
                })
                .collect();
            publish!(self.rows.splice(0, self.rows.n_items(), &ordinals));
        }
        publish!(self.controls.list.set_visible(view.selected));
        publish!(self.restore_focus(view.revision));
    }

    fn bind(&self, item: &gtk::ListItem) {
        let Some(label) = item.child().and_downcast::<gtk::Label>() else {
            return;
        };
        let Some(object) = item.item().and_downcast::<glib::BoxedAnyObject>() else {
            label.set_text("");
            return;
        };
        let row = *object.borrow::<Row>();
        let (revision, content) = {
            let model = self.model.borrow();
            (model.view().revision, model.row(row.epoch, row.position))
        };
        self.row_binds.set(self.row_binds.get().saturating_add(1));
        label.set_text(content.as_deref().unwrap_or(""));
        if !self.current(revision) {
            label.set_text("");
            self.clear_projection();
        }
    }
}

fn set_expander_body(panel: &gtk::Expander, body: &impl IsA<gtk::Widget>) {
    // Collapsed GtkExpander bodies are detached but can still be visited by
    // focus traversal. Keep their descendants out of the focus chain until
    // expansion; the header remains reachable and keyboard-activatable.
    body.set_can_focus(panel.is_expanded());
    panel.set_child(Some(body));
    panel.connect_expanded_notify(|panel| {
        if let Some(body) = panel.child() {
            body.set_can_focus(panel.is_expanded());
        }
    });
}

fn text() -> gtk::Label {
    let label = gtk::Label::new(None);
    label.set_xalign(0.0);
    label.set_wrap(true);
    label.set_selectable(true);
    label
}

fn button_row() -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Horizontal, 6)
}

fn add_action(
    row: &gtk::Box,
    actions: &mut Vec<(gtk::Button, Action, Enable)>,
    name: &str,
    action: Action,
    enable: Enable,
) {
    let button = gtk::Button::with_label(name);
    row.append(&button);
    actions.push((button, action, enable));
}

#[cfg(test)]
fn build(app: &gtk::Application, model: Model) -> (gtk::ApplicationWindow, Rc<State>) {
    build_inner(app, model, true)
}

#[allow(clippy::too_many_lines)] // One fixed widget tree; no dynamic commands.
fn build_inner(
    app: &gtk::Application,
    model: Model,
    native_actions: bool,
) -> (gtk::ApplicationWindow, Rc<State>) {
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title("Wobbegong — synthetic GTK Rust candidate")
        .default_width(1120)
        .default_height(820)
        .build();
    let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
    root.set_margin_top(12);
    root.set_margin_bottom(12);
    root.set_margin_start(12);
    root.set_margin_end(12);
    let banner = text();
    banner.set_text(BANNER);
    banner.add_css_class("warning");
    root.append(&banner);
    let storage = text();
    storage.set_text("Transient test session; synthetic persistence is not attached.");
    root.append(&storage);
    let panes = gtk::Paned::new(gtk::Orientation::Horizontal);
    panes.set_vexpand(true);
    panes.set_position(300);
    let sidebar = gtk::Box::new(gtk::Orientation::Vertical, 8);
    let profile = text();
    sidebar.append(&profile);
    let mut actions = Vec::new();
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Create profile",
        Action::Create,
        Enable::Create,
    );
    add_action(
        &row,
        &mut actions,
        "Approve (simulated)",
        Action::Approve,
        Enable::Locked,
    );
    sidebar.append(&row);
    let row = button_row();
    add_action(&row, &mut actions, "Unlock", Action::Unlock, Enable::Locked);
    add_action(&row, &mut actions, "Lock", Action::Lock, Enable::Profile);
    sidebar.append(&row);
    let community = text();
    let notification = gtk::Button::with_label("Send test notification");
    notification.set_action_name(Some("app.test-notification"));
    sidebar.append(&notification);
    community.add_css_class("heading");
    sidebar.append(&community);
    let rooms = std::array::from_fn(|_| {
        let button = gtk::Button::new();
        sidebar.append(&button);
        button
    });
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Mark read",
        Action::MarkRead,
        Enable::Selected,
    );
    sidebar.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Redacted diagnostics",
        Action::Diagnostics,
        Enable::Profile,
    );
    sidebar.append(&row);
    let denial = text();
    denial.set_text("Contributor controls remain denied:");
    sidebar.append(&denial);
    for (name, resource) in [
        ("Storage denied", ContributionResource::Storage),
        ("Bandwidth denied", ContributionResource::Bandwidth),
        ("Compute denied", ContributionResource::Compute),
    ] {
        let row = button_row();
        add_action(
            &row,
            &mut actions,
            name,
            Action::Contribution(resource),
            Enable::Profile,
        );
        sidebar.append(&row);
    }
    let service_heading = text();
    service_heading.set_text("Local service status (synthetic)");
    sidebar.append(&service_heading);
    let service = text();
    sidebar.append(&service);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Refresh local status",
        Action::InspectStatus,
        Enable::Live,
    );
    sidebar.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Check incompatible adapter (synthetic)",
        Action::CheckIncompatibleAdapter,
        Enable::Live,
    );
    sidebar.append(&row);
    let overview_panel = gtk::Expander::new(Some("Read-only synthetic overview"));
    let overview = text();
    overview.set_visible(false);
    set_expander_body(&overview_panel, &overview);
    sidebar.append(&overview_panel);
    let call_panel = gtk::Expander::new(Some("Synthetic call — no devices"));
    let call_body = gtk::Box::new(gtk::Orientation::Vertical, 6);
    let call_status = text();
    call_body.append(&call_status);
    for (name, action, enable) in [
        ("Start synthetic call", Action::BeginCall, Enable::CallStart),
        (
            "Mute synthetic audio",
            Action::CallControl(CallControl::Mute(true)),
            Enable::CallLive,
        ),
        (
            "Unmute synthetic audio",
            Action::CallControl(CallControl::Mute(false)),
            Enable::CallLive,
        ),
        (
            "Deafen synthetic audio",
            Action::CallControl(CallControl::Deafen(true)),
            Enable::CallLive,
        ),
        (
            "Enable synthetic playback",
            Action::CallControl(CallControl::Deafen(false)),
            Enable::CallLive,
        ),
        (
            "Built-in fixture device",
            Action::CallControl(CallControl::AudioDevice(AudioDevice::BuiltIn)),
            Enable::CallLive,
        ),
        (
            "Headset fixture device",
            Action::CallControl(CallControl::AudioDevice(AudioDevice::Headset)),
            Enable::CallLive,
        ),
        (
            "Show test-pattern preview",
            Action::CallControl(CallControl::Preview(true)),
            Enable::CallLive,
        ),
        (
            "Hide test-pattern preview",
            Action::CallControl(CallControl::Preview(false)),
            Enable::CallLive,
        ),
        ("End synthetic call", Action::EndCall, Enable::CallLive),
    ] {
        let row = button_row();
        add_action(&row, &mut actions, name, action, enable);
        call_body.append(&row);
    }
    let call_preview = gtk::DrawingArea::new();
    call_preview.set_content_width(160);
    call_preview.set_content_height(90);
    call_preview.set_halign(gtk::Align::Start);
    call_preview.set_valign(gtk::Align::Start);
    call_preview.set_visible(false);
    call_body.append(&call_preview);
    set_expander_body(&call_panel, &call_body);
    sidebar.append(&call_panel);
    let external_panel = gtk::Expander::new(Some("Simulated external navigation"));
    let external_body = gtk::Box::new(gtk::Orientation::Vertical, 6);
    let external = text();
    external_body.append(&external);
    let external_choice = gtk::DropDown::from_strings(&[
        "Room",
        "Inbox",
        "Reject scheme",
        "Reject query",
        "Reject fragment",
        "Reject route",
        "Reject NUL",
        "Reject UTF-8",
        "Reject oversize",
    ]);
    let external_receive = gtk::Button::with_label("Receive selection");
    let row = button_row();
    row.append(&external_choice);
    row.append(&external_receive);
    external_body.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Receive notification",
        Action::Notification,
        Enable::ExternalReceive,
    );
    external_body.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Authorize navigation",
        Action::AuthorizeExternal,
        Enable::ExternalAuthorize,
    );
    external_body.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Execute navigation",
        Action::ExecuteExternal,
        Enable::ExternalExecute,
    );
    external_body.append(&row);
    set_expander_body(&external_panel, &external_body);
    sidebar.append(&external_panel);
    // The expandable simulation controls may scroll, but Close remains visible.
    let sidebar_scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(&sidebar)
        .build();
    let sidebar_frame = gtk::Box::new(gtk::Orientation::Vertical, 8);
    sidebar_frame.append(&sidebar_scroll);
    let close = gtk::Button::with_label("Close candidate");
    sidebar_frame.append(&close);
    panes.set_start_child(Some(&sidebar_frame));
    let content = gtk::Box::new(gtk::Orientation::Vertical, 8);
    let status = text();
    status.set_accessible_role(gtk::AccessibleRole::Status);
    status.add_css_class("heading");
    content.append(&status);
    let navigation = text();
    content.append(&navigation);
    let rows = gio::ListStore::new::<glib::BoxedAnyObject>();
    let selection = gtk::NoSelection::new(Some(rows.clone()));
    let factory = gtk::SignalListItemFactory::new();
    let list = gtk::ListView::new(Some(selection), Some(factory.clone()));
    list.set_single_click_activate(false);
    // Tab leaves the timeline; arrow keys navigate its potentially many rows.
    list.set_tab_behavior(gtk::ListTabBehavior::Item);
    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .min_content_height(220)
        .child(&list)
        .build();
    content.append(&scroll);
    let search = gtk::Entry::builder()
        .max_length(128)
        .placeholder_text("status, attachment, or retry")
        .build();
    search.update_property(&[gtk::accessible::Property::Label("Synthetic search query")]);
    let search_button = gtk::Button::with_label("Search");
    let row = button_row();
    row.append(&gtk::Label::new(Some("Synthetic search")));
    row.append(&search);
    row.append(&search_button);
    content.append(&row);
    let template =
        gtk::DropDown::from_strings(&["Status check", "Accessibility check", "Retry-path check"]);
    let row = button_row();
    row.append(&gtk::Label::new(Some("Composer template")));
    row.append(&template);
    content.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Add image metadata",
        Action::AddAttachment(SyntheticAttachmentKind::ImageMetadata),
        Enable::Selected,
    );
    add_action(
        &row,
        &mut actions,
        "Add document metadata",
        Action::AddAttachment(SyntheticAttachmentKind::DocumentMetadata),
        Enable::Selected,
    );
    add_action(
        &row,
        &mut actions,
        "Clear metadata",
        Action::ClearAttachments,
        Enable::Selected,
    );
    add_action(
        &row,
        &mut actions,
        "Preview only",
        Action::Preview,
        Enable::Selected,
    );
    content.append(&row);
    let attachment_target =
        gtk::DropDown::from_strings(&["Select a room", "Image metadata", "Document metadata"]);
    let row = button_row();
    row.append(&gtk::Label::new(Some("Next request target")));
    row.append(&attachment_target);
    add_action(
        &row,
        &mut actions,
        "Refresh request",
        Action::InspectAttachment,
        Enable::Request,
    );
    content.append(&row);
    let row = button_row();
    add_action(
        &row,
        &mut actions,
        "Start request",
        Action::StartAttachment(false),
        Enable::Start,
    );
    add_action(
        &row,
        &mut actions,
        "Start retryable failure",
        Action::StartAttachment(true),
        Enable::Start,
    );
    add_action(
        &row,
        &mut actions,
        "Advance",
        Action::Advance,
        Enable::Pending,
    );
    add_action(
        &row,
        &mut actions,
        "Cancel",
        Action::Cancel,
        Enable::Pending,
    );
    add_action(&row, &mut actions, "Retry", Action::Retry, Enable::Retry);
    content.append(&row);
    let request = text();
    request.set_accessible_role(gtk::AccessibleRole::Status);
    content.append(&request);
    let detail = text();
    let detail_scroll = gtk::ScrolledWindow::builder()
        .min_content_height(120)
        .max_content_height(160)
        .child(&detail)
        .build();
    content.append(&detail_scroll);
    panes.set_end_child(Some(&content));
    root.append(&panes);
    let unavailable = text();
    unavailable.set_text(UNAVAILABLE);
    root.append(&unavailable);
    window.set_child(Some(&root));
    let state = Rc::new(State {
        persistence: RefCell::new(None),
        persistence_source: RefCell::new(None),
        closing: Cell::new(false),
        diagnostics: RefCell::new(None),
        picker: RefCell::new(None),
        portal: RefCell::new(None),
        preview_source: RefCell::new(None),
        preview_phase: Cell::new(0),
        model: RefCell::new(model),
        controls: Controls {
            storage,
            call_status,
            #[cfg(test)]
            call_panel,
            call_preview,
            service,
            overview,
            #[cfg(test)]
            overview_panel,
            profile,
            community,
            status,
            detail,
            request,
            navigation,
            external,
            #[cfg(test)]
            external_panel,
            external_choice,
            external_receive,
            #[cfg(test)]
            sidebar_scroll,
            rooms,
            actions,
            search,
            search_button,
            template,
            attachment_target,
            close,
            list,
        },
        focus_return: RefCell::new(None),
        rows,
        epoch: Cell::new(None),
        labels: RefCell::new(Vec::new()),
        window: window.downgrade(),
        idle: RefCell::new(None),
        clearing: Cell::new(false),
        syncing: Cell::new(false),
        poisoned: Cell::new(false),
        row_binds: Cell::new(0),
    });
    if native_actions {
        let weak = Rc::downgrade(&state);
        let native = crate::native_external::install(app, move |input| {
            if let Some(state) = weak.upgrade() {
                state.receive_external(input);
            }
        });
        window.connect_destroy(move |_| {
            native.retire();
        });
    }
    let weak = Rc::downgrade(&state);
    let portal = crate::portal_ui::Controller::new(&window, &call_body, move || {
        let state = weak.upgrade()?;
        if state.poisoned.get() {
            return None;
        }
        state.model.try_borrow().ok()?.portal_call()
    });
    *state.portal.borrow_mut() = portal;
    let weak = Rc::downgrade(&state);
    let picker = crate::file_picker_ui::Controller::new(&window, &sidebar, move || {
        let state = weak.upgrade()?;
        if state.poisoned.get() {
            return None;
        }
        state.model.try_borrow().ok()?.file_picker_context()
    });
    *state.picker.borrow_mut() = picker;
    let current = Rc::downgrade(&state);
    let export = Rc::downgrade(&state);
    let diagnostics = crate::diagnostics_ui::Controller::new(
        &window,
        &sidebar,
        move || {
            let state = current.upgrade()?;
            if state.poisoned.get() {
                return None;
            }
            state.model.try_borrow().ok()?.diagnostics_context()
        },
        move |context| {
            let state = export.upgrade()?;
            if state.poisoned.get() {
                return None;
            }
            state
                .model
                .try_borrow()
                .ok()?
                .diagnostics_export(context)
                .ok()
        },
    );
    *state.diagnostics.borrow_mut() = diagnostics;
    let weak = Rc::downgrade(&state);
    state
        .controls
        .call_preview
        .set_draw_func(move |_, context, _, _| {
            let Some(state) = weak.upgrade() else {
                return;
            };
            if !state
                .model
                .borrow()
                .view()
                .call
                .is_some_and(|call| call.preview)
            {
                return;
            }
            // Two fixed rectangles; no file, frame buffer or camera input.
            context.rectangle(0.0, 0.0, 160.0, 90.0);
            context.clip();
            let phase = f64::from(state.preview_phase.get());
            context.set_source_rgb(0.1, 0.2 + phase * 0.4, 0.7);
            let _ = context.paint();
            context.set_source_rgb(0.9, 0.6, 0.1);
            context.rectangle(phase * 80.0, 0.0, 80.0, 90.0);
            let _ = context.fill();
        });
    let weak = Rc::downgrade(&state);
    factory.connect_setup(move |_, object| {
        let Some(item) = object.downcast_ref::<gtk::ListItem>() else {
            return;
        };
        let label = text();
        label.set_margin_top(6);
        label.set_margin_bottom(6);
        item.set_child(Some(&label));
        if let Some(state) = weak.upgrade() {
            let old = state.labels.borrow().clone();
            let mut labels: Vec<_> = old
                .into_iter()
                .filter(|label| label.upgrade().is_some())
                .collect();
            labels.push(label.downgrade());
            *state.labels.borrow_mut() = labels;
        }
    });
    let weak = Rc::downgrade(&state);
    factory.connect_bind(move |_, object| {
        if let Some(state) = weak.upgrade()
            && let Some(item) = object.downcast_ref::<gtk::ListItem>()
        {
            state.bind(item);
        }
    });
    factory.connect_unbind(|_, object| {
        if let Some(item) = object.downcast_ref::<gtk::ListItem>()
            && let Some(label) = item.child().and_downcast::<gtk::Label>()
        {
            label.set_text("");
        }
    });
    for (button, action, _) in &state.controls.actions {
        let weak = Rc::downgrade(&state);
        let action = *action;
        button.connect_clicked(move |_| {
            if let Some(state) = weak.upgrade() {
                state.act(action);
            }
        });
    }
    for (index, button) in (0_u32..).zip(&state.controls.rooms) {
        let weak = Rc::downgrade(&state);
        button.connect_clicked(move |_| {
            if let Some(state) = weak.upgrade() {
                state.act(Action::SelectRoom(index));
            }
        });
    }
    let weak = Rc::downgrade(&state);
    state.controls.search_button.connect_clicked(move |_| {
        if let Some(state) = weak.upgrade() {
            let index = match state.controls.search.text().as_str() {
                "status" => 0,
                "attachment" => 1,
                "retry" => 2,
                _ => u32::MAX,
            };
            state.act(Action::Search(index));
        }
    });
    let weak = Rc::downgrade(&state);
    state.controls.external_receive.connect_clicked(move |_| {
        if let Some(state) = weak.upgrade() {
            state.act(Action::DeepLink(state.controls.external_choice.selected()));
        }
    });
    let weak = Rc::downgrade(&state);
    state
        .controls
        .attachment_target
        .connect_selected_notify(move |choice| {
            if let Some(state) = weak.upgrade()
                && !state.syncing.get()
            {
                let selected = choice.selected();
                let expected = state
                    .model
                    .borrow()
                    .view()
                    .attachment_target
                    .map_or(0, |index| index + 1);
                // GObject may defer a nested notify until an outer notification
                // returns. A now-canonical value is not a new user action either.
                if selected != expected {
                    state.act(Action::AttachmentTarget(
                        selected.checked_sub(1).unwrap_or(u32::MAX),
                    ));
                }
            }
        });
    let weak = Rc::downgrade(&state);
    state
        .controls
        .template
        .connect_selected_notify(move |choice| {
            if let Some(state) = weak.upgrade()
                && !state.syncing.get()
            {
                state.act(Action::Template(choice.selected()));
            }
        });
    let weak = window.downgrade();
    state.controls.close.connect_clicked(move |_| {
        if let Some(window) = weak.upgrade() {
            window.close();
        }
    });
    // This root callback owns the state. State owns only a weak window and all
    // child-widget callbacks are weak, so closing cannot leave a window cycle.
    let retained = state.clone();
    window.connect_close_request(move |_| retained.request_close());
    state.paint();
    (window, state)
}

#[derive(Clone)]
pub struct ExternalReceiver(std::rc::Weak<State>);
impl ExternalReceiver {
    pub fn deliver(&self, input: ExternalInput<'_>) -> bool {
        let Some(state) = self.0.upgrade() else {
            return false;
        };
        if state.closing.get()
            || state.poisoned.get()
            || !state
                .model
                .try_borrow()
                .is_ok_and(|model| !model.view().closed)
        {
            return false;
        }
        state.receive_external(input);
        true
    }
}

type StartupCallback = Box<dyn FnOnce(Option<ExternalReceiver>)>;
struct StartupCompletion(Option<StartupCallback>);
impl StartupCompletion {
    fn ready(&mut self, state: &Rc<State>) {
        if let Some(callback) = self.0.take() {
            callback(Some(ExternalReceiver(Rc::downgrade(state))));
        }
    }
}
impl Drop for StartupCompletion {
    fn drop(&mut self) {
        if let Some(callback) = self.0.take() {
            callback(None);
        }
    }
}

#[cfg(test)]
pub fn launch_persistent(app: &gtk::Application, path: std::path::PathBuf) {
    launch_inner(app, path, true, StartupCompletion(None));
}

pub fn launch_managed(
    app: &gtk::Application,
    path: std::path::PathBuf,
    ready: impl FnOnce(Option<ExternalReceiver>) + 'static,
) {
    launch_inner(app, path, false, StartupCompletion(Some(Box::new(ready))));
}

fn launch_inner(
    app: &gtk::Application,
    path: std::path::PathBuf,
    native_actions: bool,
    mut completion: StartupCompletion,
) {
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title("Wobbegong synthetic store")
        .default_width(640)
        .default_height(160)
        .build();
    let label = text();
    label.set_text("Opening synthetic local store…");
    window.set_child(Some(&label));
    let Ok(worker) = crate::persistence::Worker::start(path) else {
        label.set_text("Synthetic storage worker unavailable. No profile was opened.");
        window.present();
        return;
    };
    let slot = Rc::new(RefCell::new(Some(worker)));
    let closing = Rc::new(Cell::new(false));
    let handed_off = Rc::new(Cell::new(false));
    let close_slot = slot.clone();
    let close_flag = closing.clone();
    let close_handoff = handed_off.clone();
    window.connect_close_request(move |_| {
        if close_handoff.get() {
            return glib::Propagation::Proceed;
        }
        close_flag.set(true);
        let mut slot = close_slot.borrow_mut();
        let Some(worker) = slot.as_mut() else {
            return glib::Propagation::Proceed;
        };
        worker.finish();
        if worker.terminal() {
            glib::Propagation::Proceed
        } else {
            glib::Propagation::Stop
        }
    });
    let weak_window = window.downgrade();
    let weak_app = app.downgrade();
    glib::timeout_add_local(std::time::Duration::from_millis(20), move || {
        let (boot, healthy, terminal, status) = {
            let mut slot = slot.borrow_mut();
            let Some(worker) = slot.as_mut() else {
                return glib::ControlFlow::Break;
            };
            (
                worker.poll(),
                worker.healthy(),
                worker.terminal(),
                worker.label(),
            )
        };
        let Some(window) = weak_window.upgrade() else {
            if let Some(worker) = slot.borrow_mut().as_mut() {
                worker.finish();
            }
            return if terminal {
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            };
        };
        label.set_text(status);
        if closing.get() {
            if terminal {
                if healthy {
                    window.close();
                } else {
                    closing.set(false);
                }
                return glib::ControlFlow::Break;
            }
        } else if healthy && let Some(boot) = boot {
            let model = match boot.restored {
                Some(restored) => Model::from_restored(restored),
                None => Model::new(),
            };
            if let (Ok(model), Some(app)) = (model, weak_app.upgrade()) {
                let (next, state) = build_inner(&app, model, native_actions);
                if let Some(worker) = slot.borrow_mut().take() {
                    state.attach_persistence(worker);
                }
                handed_off.set(true);
                next.present();
                completion.ready(&state);
                window.close();
                return glib::ControlFlow::Break;
            }
            if let Some(worker) = slot.borrow_mut().as_mut() {
                worker.refuse();
            }
        }
        if terminal {
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    });
    window.present();
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(source) = self.persistence_source.get_mut().take() {
            source.remove();
        }
        if let Some(source) = self.preview_source.get_mut().take() {
            source.remove();
        }
    }
}

#[cfg(test)]
#[path = "ui_tests.rs"]
mod tests;
