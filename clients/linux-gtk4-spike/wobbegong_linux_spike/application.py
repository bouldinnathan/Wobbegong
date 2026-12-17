"""Lazy GTK runtime check and experimental control-window implementation."""

from __future__ import annotations

import json
import threading
from typing import Any

from .controller_v3 import SpikeControllerV3
from .core_session_v3 import CoreSessionError, V3StdioCoreSession
from .model import ContributionResource, SearchTerm
from .model_v3 import AttachmentStatus


MIN_GTK_VERSION = (4, 14, 0)
MIN_PYGOBJECT_VERSION = (3, 48, 0)
APPLICATION_ID = "org.wobbegong.Client.Spike"


def _version_tuple(encoded: str) -> tuple[int, int, int]:
    parts = encoded.split(".")
    if len(parts) < 2 or any(not part.isdecimal() for part in parts[:3]):
        raise ValueError("unrecognized runtime version")
    values = [int(part, 10) for part in parts[:3]]
    while len(values) < 3:
        values.append(0)
    return tuple(values)  # type: ignore[return-value]


def _import_gtk() -> tuple[Any, Any, Any, Any, str, tuple[int, int, int]]:
    try:
        import gi

        gi.require_version("Gdk", "4.0")
        gi.require_version("Gtk", "4.0")
        from gi.repository import Gdk, Gio, GLib, Gtk
    except (ImportError, ValueError) as error:
        raise CoreSessionError(
            "GtkRuntimeUnavailable", "The required GTK runtime is unavailable."
        ) from error

    gtk_version = (
        int(Gtk.get_major_version()),
        int(Gtk.get_minor_version()),
        int(Gtk.get_micro_version()),
    )
    try:
        pygobject_version = _version_tuple(gi.__version__)
    except (AttributeError, ValueError):
        raise CoreSessionError(
            "GtkRuntimeUnavailable", "The required GTK runtime is unavailable."
        ) from None
    if gtk_version < MIN_GTK_VERSION or pygobject_version < MIN_PYGOBJECT_VERSION:
        raise CoreSessionError(
            "GtkRuntimeTooOld", "The installed GTK runtime is below the spike floor."
        )
    return Gtk, Gdk, Gio, GLib, gi.__version__, gtk_version


def check_runtime() -> int:
    """Import/version-check GTK without initializing or opening a display."""

    try:
        _gtk, _gdk, _gio, _glib, pygobject, gtk_version = _import_gtk()
    except CoreSessionError as error:
        print(
            json.dumps(
                {
                    "display_opened": False,
                    "error": error.code,
                    "passed": False,
                },
                sort_keys=True,
            )
        )
        return 1
    print(
        json.dumps(
            {
                "display_opened": False,
                "gtk": ".".join(str(part) for part in gtk_version),
                "minimum_gtk": ".".join(str(part) for part in MIN_GTK_VERSION),
                "minimum_pygobject": ".".join(
                    str(part) for part in MIN_PYGOBJECT_VERSION
                ),
                "passed": True,
                "pygobject": pygobject,
            },
            sort_keys=True,
        )
    )
    return 0


def run_gui(core_host: str) -> int:
    """Run the experimental window; this function is the only GTK initializer."""

    return _run_gui(core_host, lambda path: SpikeControllerV3(V3StdioCoreSession(path)))


def _run_gui(core_host: str, controller_factory: Any) -> int:
    """Internal runner; the normal entry point fixes its v3 controller factory."""

    try:
        Gtk, Gdk, Gio, GLib, _pygobject, _gtk_version = _import_gtk()
    except CoreSessionError as error:
        print(error.safe_message)
        return 1

    class SpikeWindow(Gtk.ApplicationWindow):
        def __init__(self, application: Any, controller: SpikeControllerV3):
            super().__init__(application=application)
            self._controller = controller
            self._busy = False
            self._closed = False
            self._action_ticket: object | None = None
            self._close_worker_started = False
            self.set_title("Wobbegong — local synthetic Linux spike")
            self.set_default_size(840, 680)

            scroller = Gtk.ScrolledWindow()
            scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            self._root = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=14,
                margin_top=20,
                margin_bottom=20,
                margin_start=20,
                margin_end=20,
            )
            scroller.set_child(self._root)
            self.set_child(scroller)

            title = Gtk.Label(label="Local synthetic ClientCoreApi control")
            title.set_xalign(0.0)
            title.add_css_class("title-1")
            self._root.append(title)

            warning = Gtk.Label(
                label=(
                    "Experimental only. No network, secrets, real messages, "
                    "valuable credits, or external work."
                )
            )
            warning.set_wrap(True)
            warning.set_xalign(0.0)
            self._root.append(warning)

            self._status_box = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL, spacing=4
            )
            self._root.append(self._status_box)
            self._root.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))

            self._actions = Gtk.Box(
                orientation=Gtk.Orientation.HORIZONTAL, spacing=8
            )
            self._root.append(self._actions)

            self._notice = Gtk.Label()
            self._notice.set_wrap(True)
            self._notice.set_xalign(0.0)
            self._root.append(self._notice)

            self._content = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL, spacing=12
            )
            self._root.append(self._content)
            self.connect("destroy", self._on_destroy)
            self._render()
            self._start_action(self._controller.initialize)

        @staticmethod
        def _clear(box: Any) -> None:
            child = box.get_first_child()
            while child is not None:
                following = child.get_next_sibling()
                box.remove(child)
                child = following

        @staticmethod
        def _label(text: str, *, heading: bool = False) -> Any:
            label = Gtk.Label(label=text)
            label.set_xalign(0.0)
            label.set_wrap(True)
            if heading:
                label.add_css_class("heading")
            return label

        def _button(
            self,
            label: str,
            action: Any,
            sensitive: bool,
            *,
            redact_before_lock: bool = False,
        ) -> Any:
            button = Gtk.Button(label=label)
            button.set_sensitive(
                sensitive and not self._controller.session_ended
                and (redact_before_lock or not self._busy)
            )
            button.connect(
                "clicked",
                lambda _button: self._start_action(
                    action, redact_before_lock=redact_before_lock
                ),
            )
            return button

        def _start_action(self, action: Any, *, redact_before_lock: bool = False) -> None:
            if self._closed:
                return
            if redact_before_lock and (self._busy or self._controller.session_ended):
                # Stdio is single-flight: do not enqueue or forge a lock reply.
                # Remove both published and mounted views before slow cleanup.
                self._controller.end_local_session()
                self._action_ticket = None
                self._busy = False
                self._render()
                self._close_session_in_background()
                return
            if self._busy or self._controller.session_ended:
                return
            if redact_before_lock:
                self._controller.redact_for_lock_attempt()
            try:
                action_ticket = self._controller.begin_async_action()
            except CoreSessionError:
                return
            self._busy = True
            self._action_ticket = action_ticket
            self._render()

            def worker() -> None:
                error_code: str | None = None
                try:
                    self._controller.run_async_action(action_ticket, action)
                except CoreSessionError as error:
                    error_code = error.code
                except Exception:
                    error_code = "Failure"
                GLib.idle_add(self._finish_action, action_ticket, error_code)

            try:
                threading.Thread(target=worker, name="wobbegong-core-call", daemon=True).start()
            except Exception:
                self._finish_action(action_ticket, "Failure")

        def _close_session_in_background(self) -> None:
            if self._close_worker_started:
                return
            self._close_worker_started = True

            def close_owned() -> None:
                try:
                    self._controller.close()
                except Exception:
                    # Remain terminal; never print backend exception details or
                    # claim confirmed core shutdown after a failed attempt.
                    pass

            try:
                threading.Thread(
                    target=close_owned, name="wobbegong-core-close", daemon=True
                ).start()
            except Exception:
                # Resource exhaustion can prevent worker creation. Keep local
                # redaction and attempt bounded core cleanup synchronously.
                close_owned()

        def _finish_action(self, action_ticket: object, error_code: str | None) -> bool:
            if self._closed or action_ticket is not self._action_ticket:
                return GLib.SOURCE_REMOVE
            self._action_ticket = None
            self._controller.complete_async_action(action_ticket, error_code)
            self._busy = False
            self._render()
            return GLib.SOURCE_REMOVE

        def _render_status(self) -> None:
            self._clear(self._status_box)
            if self._controller.session_ended:
                self._status_box.append(self._label("Core session ended locally"))
                return
            status = self._controller.state.status
            if status is None:
                self._status_box.append(self._label("Core status: pending"))
                return
            rows = (
                ("Mode", "local synthetic spike"),
                ("Network I/O", "absent" if not status.network_io_available else "invalid"),
                ("Stable projection", "no" if not status.stable_projection else "invalid"),
                ("Platform supported", "no" if not status.platform_supported else "invalid"),
            )
            for name, value in rows:
                self._status_box.append(self._label(f"{name}: {value}"))

        def _render_actions(self) -> None:
            self._clear(self._actions)
            profile = self._controller.state.profile
            self._actions.append(
                self._button(
                    "Create synthetic profile",
                    self._controller.create_profile,
                    profile is None,
                )
            )
            self._actions.append(
                self._button(
                    "Simulate second-device approval",
                    self._controller.approve_second_device,
                    profile is not None
                    and profile.locked
                    and profile.approval == "pending",
                )
            )
            self._actions.append(
                self._button(
                    "Unlock synthetic profile",
                    self._controller.unlock_profile,
                    profile is not None
                    and profile.locked
                    and profile.approval == "approved",
                )
            )
            self._actions.append(
                self._button(
                    "Lock and remove content",
                    self._controller.lock_profile,
                    self._busy or (profile is not None and not profile.locked),
                    redact_before_lock=True,
                )
            )

        def _render_unlocked_content(self) -> None:
            state = self._controller.state
            self._content.append(self._label(state.community_title, heading=True))

            rooms_heading = self._label(
                f"Host-provided synthetic rooms — {state.total_unread} total unread",
                heading=True,
            )
            self._content.append(rooms_heading)
            for room in state.rooms:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                room_label = self._label(
                    f"{room.title} — {room.unread_count} synthetic unread"
                )
                room_label.set_hexpand(True)
                row.append(room_label)
                selector = room.selector
                selected = (
                    state.selected_room is not None
                    and state.selected_room.selector == selector
                )
                row.append(
                    self._button(
                        (
                            f"Selected {room.title}"
                            if selected
                            else f"Select {room.title}"
                        ),
                        lambda chosen=selector: self._controller.select_room(chosen),
                        not selected,
                    )
                )
                self._content.append(row)

            selected_room = state.selected_room
            if selected_room is None:
                self._content.append(
                    self._label(
                        "Select one fixed synthetic room to enable paging, search, and mark-read."
                    )
                )
            else:
                self._content.append(
                    self._label(
                        f"Selected room: {selected_room.title}", heading=True
                    )
                )
                browse_actions = Gtk.Box(
                    orientation=Gtk.Orientation.HORIZONTAL, spacing=8
                )
                browse_actions.append(
                    self._button(
                        "Load first 64 timeline rows",
                        lambda: self._controller.load_timeline_page(0),
                        True,
                    )
                )
                browse_actions.append(
                    self._button(
                        "Load next 64 timeline rows",
                        self._controller.load_next_timeline_page,
                        state.timeline_start is not None and state.timeline_has_more,
                    )
                )
                browse_actions.append(
                    self._button(
                        f"Mark {selected_room.title} read",
                        self._controller.mark_selected_room_read,
                        selected_room.unread_count > 0,
                    )
                )
                self._content.append(browse_actions)

                page_description = (
                    "No timeline page loaded"
                    if state.timeline_start is None
                    else (
                        f"Timeline rows {state.timeline_start} through "
                        f"{state.timeline_next_start - 1} "
                        f"({len(state.timeline)} of {state.timeline_total})"
                    )
                )
                self._content.append(self._label(page_description, heading=True))
                timeline = Gtk.ListBox()
                timeline.set_selection_mode(Gtk.SelectionMode.NONE)
                for item in state.timeline:
                    timeline.append(
                        self._label(
                            f"Row {item.ordinal}: {item.accessible_label}"
                        )
                    )
                self._content.append(timeline)

                self._content.append(
                    self._label("Closed synthetic room search", heading=True)
                )
                search_actions = Gtk.Box(
                    orientation=Gtk.Orientation.HORIZONTAL, spacing=8
                )
                for term in SearchTerm:
                    search_actions.append(
                        self._button(
                            f"Search for {term.value}",
                            lambda chosen=term: self._controller.search_room(chosen),
                            True,
                        )
                    )
                self._content.append(search_actions)
                if state.search_term is not None:
                    self._content.append(
                        self._label(
                            f"{len(state.search_results)} results for "
                            f"{state.search_term.value}",
                            heading=True,
                        )
                    )
                search_results = Gtk.ListBox()
                search_results.set_selection_mode(Gtk.SelectionMode.NONE)
                for item in state.search_results:
                    search_results.append(
                        self._label(
                            f"Search result row {item.ordinal}: {item.accessible_label}"
                        )
                    )
                self._content.append(search_results)

                self._content.append(
                    self._label(
                        "Fixed composer preview — nothing is stored or sent",
                        heading=True,
                    )
                )
                composer_actions = Gtk.Box(
                    orientation=Gtk.Orientation.HORIZONTAL, spacing=8
                )
                composer_actions.append(
                    self._button(
                        "Prepare fixed accessibility preview",
                        self._controller.prepare_fixed_composer_preview,
                        True,
                    )
                )
                attachment = state.attachment
                may_start = attachment is None or not attachment.state.pending
                composer_actions.append(
                    self._button(
                        "Start cancellable image metadata",
                        self._controller.start_cancellable_image_attachment,
                        may_start,
                    )
                )
                composer_actions.append(
                    self._button(
                        "Start retry-path document metadata",
                        self._controller.start_retryable_document_attachment,
                        may_start,
                    )
                )
                self._content.append(composer_actions)

                preview = state.composer_preview
                if preview is None:
                    self._content.append(
                        self._label("No fixed composer preview is prepared.")
                    )
                else:
                    self._content.append(
                        self._label(
                            f"Preview template: {preview.template.value}; "
                            f"destination: {preview.room.value}"
                        )
                    )
                    preview_list = Gtk.ListBox()
                    preview_list.set_selection_mode(Gtk.SelectionMode.NONE)
                    for item in preview.attachments:
                        preview_list.append(
                            self._label(
                                f"Queued metadata only: {item.display_name}; "
                                f"{item.media_type.value}; "
                                f"{item.declared_size_bytes} declared bytes"
                            )
                        )
                    self._content.append(preview_list)

                if attachment is not None:
                    attachment_actions = Gtk.Box(
                        orientation=Gtk.Orientation.HORIZONTAL, spacing=8
                    )
                    attachment_actions.append(
                        self._button(
                            "Refresh fixed attachment state",
                            self._controller.refresh_attachment,
                            True,
                        )
                    )
                    attachment_actions.append(
                        self._button(
                            "Advance one synthetic step",
                            self._controller.advance_attachment,
                            attachment.state.pending,
                        )
                    )
                    attachment_actions.append(
                        self._button(
                            "Cancel synthetic attachment",
                            self._controller.cancel_attachment,
                            attachment.state.pending,
                        )
                    )
                    attachment_actions.append(
                        self._button(
                            "Retry failed attachment once",
                            self._controller.retry_attachment,
                            attachment.state.status is AttachmentStatus.FAILED
                            and attachment.state.retryable is True,
                        )
                    )
                    self._content.append(attachment_actions)

                    state_view = attachment.state
                    if state_view.status is AttachmentStatus.IN_PROGRESS:
                        progress_value = state_view.progress_basis_points or 0
                        state_text = (
                            f"Synthetic attachment progress: "
                            f"{progress_value // 100} percent"
                        )
                    elif state_view.status is AttachmentStatus.READY:
                        progress_value = 10_000
                        state_text = "Synthetic attachment state: ready"
                    elif state_view.status is AttachmentStatus.CANCELLED:
                        progress_value = 0
                        state_text = "Synthetic attachment state: cancelled by user"
                    elif state_view.status is AttachmentStatus.FAILED:
                        progress_value = 0
                        failure = (
                            "unknown"
                            if state_view.failure_code is None
                            else state_view.failure_code.value
                        )
                        state_text = (
                            f"Synthetic attachment state: failed ({failure}); "
                            f"retryable: {'yes' if state_view.retryable else 'no'}"
                        )
                    else:
                        progress_value = 0
                        state_text = "Synthetic attachment state: queued"
                    self._content.append(self._label(state_text))
                    progress = Gtk.ProgressBar()
                    progress.set_fraction(progress_value / 10_000)
                    progress.set_show_text(True)
                    progress.set_text(state_text)
                    self._content.append(progress)

            self._content.append(
                self._label("Contribution activation remains disabled", heading=True)
            )
            for setting in state.contributions:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                explanation = self._label(
                    f"{setting.resource.value.title()}: {setting.explanation}"
                )
                explanation.set_hexpand(True)
                row.append(explanation)
                disabled_control = Gtk.CheckButton(
                    label=(
                        f"{setting.resource.value.title()} contribution activation unavailable"
                    )
                )
                disabled_control.set_active(False)
                disabled_control.set_sensitive(False)
                row.append(disabled_control)
                verify = Gtk.Button(
                    label=f"Verify {setting.resource.value} disabled"
                )
                verify.set_sensitive(not self._busy)
                resource = setting.resource
                verify.connect(
                    "clicked",
                    lambda _button, selected=resource: self._start_action(
                        lambda: self._controller.verify_contribution_disabled(selected)
                    ),
                )
                row.append(verify)
                self._content.append(row)

        def _render(self) -> None:
            self._render_status()
            self._render_actions()
            self._notice.set_text(self._controller.state.notice)
            self._clear(self._content)
            if self._controller.session_ended:
                self._content.append(self._label("Session ended locally", heading=True))
                self._content.append(self._label(
                    "No content widgets are mounted. Restart the client to reconnect."
                ))
                return
            profile = self._controller.state.profile
            if profile is None:
                self._content.append(
                    self._label("Create the explicit synthetic profile to continue.")
                )
                return
            if profile.locked:
                self._content.append(self._label("Profile state: locked", heading=True))
                self._content.append(self._label(profile.recovery_warning))
                self._content.append(
                    self._label(
                        "No community, room, timeline, composer, attachment, or "
                        "contribution widgets are mounted."
                    )
                )
                return
            self._render_unlocked_content()

        def _on_destroy(self, _window: Any) -> None:
            self._closed = True
            self._action_ticket = None
            self._controller.end_local_session()
            self._close_session_in_background()

    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        print("The Linux desktop display is unavailable; the core host was not started.")
        return 1
    try:
        controller = controller_factory(core_host)
    except CoreSessionError as error:
        print(error.safe_message)
        return 1
    application = Gtk.Application(
        application_id=None,
        flags=Gio.ApplicationFlags.NON_UNIQUE,
    )
    window_holder: dict[str, Any] = {}

    def activate(app: Any) -> None:
        window = window_holder.get("window")
        if window is None:
            window = SpikeWindow(app, controller)
            window_holder["window"] = window
        window.present()

    application.connect("activate", activate)
    try:
        return int(application.run([APPLICATION_ID]))
    finally:
        controller.close()
        # The event loop has exited: allow the single owned close attempt to
        # finish outside the normal live Lock/render path. Worker-start failure
        # has a deliberately synchronous, best-effort cleanup fallback above.
        controller._wait_for_session_close(1.0)
