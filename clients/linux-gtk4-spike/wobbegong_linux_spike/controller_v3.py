"""Display-independent v3 controller with staged, owned UI publication."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import TypeVar

from .controller import SpikeController, UiState, _TERMINAL_REDACTION_CODES
from .core_session import CoreSessionError
from .model import (
    ContributionResource,
    CoreSnapshot,
    RoomSelector,
    SearchTerm,
)
from .model_v3 import (
    AttachmentView,
    ComposerTemplate,
    ComposerView,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)


@dataclass(frozen=True, slots=True)
class UiStateV3(UiState):
    """Renderable v3 state; locked variants retain no composer or attachment."""

    composer_preview: ComposerView | None = None
    attachment: AttachmentView | None = None


_T = TypeVar("_T")


class _UiActionTicket:
    """Process-local callback identity, never core authority or a wire token."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<UiActionTicket>"


class SpikeControllerV3(SpikeController):
    """Adds the closed v3 slice while isolating the frozen v2 controller."""

    def __init__(self, session: object):
        self._session = session
        self.state = UiStateV3()
        self._state_guard = threading.RLock()
        self._epoch = 0
        self._closed_v3 = False
        self._staging = False
        self._in_flight = False
        self._callback: _UiActionTicket | None = None
        self._callback_thread: threading.Thread | None = None
        self._callback_epoch = 0
        self._ready_state: UiStateV3 | None = None
        self._terminal_code: str | None = None
        self._dispatch_context = threading.local()
        self._dispatch_started = False
        self._session_close_started = False
        self._session_close_finished = threading.Event()

    @property
    def session_ended(self) -> bool:
        """Local terminal state, not a core lock or process-exit receipt."""

        with self._state_guard:
            return self._closed_v3

    def _content_free(self, notice: str) -> UiStateV3:
        profile = self.state.profile
        if profile is not None and not profile.locked:
            profile = replace(profile, lock_state="locked")
        return UiStateV3(
            status=self.state.status,
            profile=profile,
            notice=notice,
        )

    def _apply_snapshot(self, snapshot: CoreSnapshot, notice: str) -> UiStateV3:
        if snapshot.profile.locked:
            self.state = UiStateV3(
                status=snapshot.status,
                profile=snapshot.profile,
                notice=notice,
            )
            return self.state
        self.state = UiStateV3(
            status=snapshot.status,
            profile=snapshot.profile,
            community_title=snapshot.community_title,
            rooms=tuple(snapshot.rooms),
            timeline_total=snapshot.timeline_total,
            total_unread=sum(room.unread_count for room in snapshot.rooms),
            contributions=tuple(snapshot.contributions),
            notice=notice,
        )
        return self.state

    def _redact_profile_locked(self) -> UiStateV3:
        self.state = self._content_free(
            "ProfileLocked: browsing, composer, and attachment content was removed."
        )
        return self.state

    def _redact_terminal_failure(self, code: str) -> UiStateV3:
        self._terminal_code = code
        self.state = self._content_free(
            f"{code}: the core session ended; all content was removed."
        )
        return self.state

    def begin_async_action(self) -> object:
        """Reserve the single UI completion slot before dispatching work."""

        with self._state_guard:
            if self._closed_v3:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
            if self._callback is not None or self._in_flight:
                raise CoreSessionError("SessionBusy", "A local core action is already active.")
            self._callback = _UiActionTicket()
            self._callback_thread = threading.current_thread()
            self._callback_epoch = self._epoch
            self._dispatch_started = False
            return self._callback

    def run_async_action(self, ticket: object, action: Callable[[], object]) -> bool:
        """Bind one worker dispatch to its original UI reservation.

        A delayed worker cannot fall back to a new synchronous action after
        invalidation. This is local scheduling ownership, not core authority.
        """

        if getattr(self._dispatch_context, "binding", None) is not None:
            raise CoreSessionError("SessionBusy", "A local core action is already active.")
        with self._state_guard:
            if (self._closed_v3 or self._callback is None
                    or ticket is not self._callback or self._dispatch_started
                    or self._callback_epoch != self._epoch):
                return False
            self._dispatch_started = True
            binding = (ticket, self._callback_epoch)
        self._dispatch_context.binding = binding
        try:
            action()
        finally:
            del self._dispatch_context.binding
        return True

    def complete_async_action(self, ticket: object, error_code: str | None = None) -> bool:
        """Accept once on the UI thread, never from a worker before delivery.

        Foreign, duplicate and invalidated completions cannot clear or replace
        another action's current state. Tickets do not authorize core operations.
        """

        close_session = False
        with self._state_guard:
            if (self._closed_v3 or self._callback is None
                    or ticket is not self._callback
                    or threading.current_thread() is not self._callback_thread
                    or self._callback_epoch != self._epoch or self._in_flight):
                return False
            ready = self._ready_state
            self._callback = None
            self._callback_thread = None
            self._ready_state = None
            if ready is None and error_code is None:
                error_code = "Failure"
            if error_code is not None:
                safe_code = self._safe_code(error_code)
                if safe_code in _TERMINAL_REDACTION_CODES:
                    self._fence_locked(safe_code)
                    close_session = True
                else:
                    if ready is not None:
                        self.state = ready
                    super().record_safe_error(safe_code)
            elif ready is not None:
                self.state = ready
        if close_session:
            self._close_session_once()
            return False
        return True

    def _run_guarded(self, action: Callable[[SpikeControllerV3], _T]) -> UiStateV3:
        if self._staging:
            action(self)
            return self.state
        with self._state_guard:
            if self._closed_v3:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
            binding = getattr(self._dispatch_context, "binding", None)
            if binding is not None and (
                binding[0] is not self._callback or binding[1] != self._epoch
            ):
                raise CoreSessionError("ActionInvalidated", "The local action was invalidated.")
            if self._in_flight or self._ready_state is not None:
                raise CoreSessionError("SessionBusy", "A local core action is already active.")
            self._in_flight = True
            epoch, callback = self._epoch, self._callback
            staged = SpikeControllerV3(self._session)
            staged._staging = True
            staged.state = self.state
        close_session = False
        try:
            action(staged)
        except BaseException as error:
            code = error.code if isinstance(error, CoreSessionError) else "Failure"
            if code in _TERMINAL_REDACTION_CODES:
                staged._terminal_code = code
            raise
        finally:
            with self._state_guard:
                self._in_flight = False
                if not self._closed_v3 and staged._terminal_code is not None:
                    # A terminal session failure remains terminal even if a
                    # local lock invalidated its worker epoch in the meantime.
                    self._fence_locked(staged._terminal_code)
                    close_session = True
                elif (not self._closed_v3 and epoch == self._epoch
                      and callback is self._callback):
                    if callback is None:
                        self.state = staged.state
                    else:
                        self._ready_state = staged.state
            if close_session:
                self._close_session_once()
        return self.state

    def initialize(self) -> UiStateV3:
        return self._run_guarded(lambda stage: SpikeController.initialize(stage))

    def create_profile(self) -> UiStateV3:
        return self._run_guarded(lambda stage: SpikeController.create_profile(stage))

    def approve_second_device(self) -> UiStateV3:
        return self._run_guarded(lambda stage: SpikeController.approve_second_device(stage))

    def unlock_profile(self) -> UiStateV3:
        return self._run_guarded(lambda stage: SpikeController.unlock_profile(stage))

    def lock_profile(self) -> UiStateV3:
        return self._run_guarded(lambda stage: SpikeController.lock_profile(stage))

    def select_room(self, selector: RoomSelector) -> UiStateV3:
        def action(stage: SpikeControllerV3) -> None:
            SpikeController.select_room(stage, selector)
            stage.state = replace(
                stage.state,
                composer_preview=None,
                attachment=None,
            )

        return self._run_guarded(action)

    def load_timeline_page(self, start: int = 0) -> UiStateV3:
        return self._run_guarded(
            lambda stage: SpikeController.load_timeline_page(stage, start)
        )

    def load_next_timeline_page(self) -> UiStateV3:
        if self.state.timeline_start is None or not self.state.timeline_has_more:
            raise CoreSessionError(
                "InvalidState", "No additional bounded timeline page is available."
            )
        return self.load_timeline_page(self.state.timeline_next_start)

    def search_room(self, term: SearchTerm) -> UiStateV3:
        return self._run_guarded(
            lambda stage: SpikeController.search_room(stage, term)
        )

    def mark_selected_room_read(self) -> UiStateV3:
        return self._run_guarded(lambda stage: SpikeController.mark_selected_room_read(stage))

    def verify_contribution_disabled(
        self, resource: ContributionResource
    ) -> UiStateV3:
        return self._run_guarded(
            lambda stage: SpikeController.verify_contribution_disabled(
                stage, resource
            )
        )

    def prepare_fixed_composer_preview(self) -> UiStateV3:
        """Prepare one fixed preview with both metadata-only attachments."""

        def action(stage: SpikeControllerV3) -> None:
            try:
                preview = stage._session.composer_preview(
                    ComposerTemplate.ACCESSIBILITY_CHECK,
                    (
                        SyntheticAttachmentKind.IMAGE_METADATA,
                        SyntheticAttachmentKind.DOCUMENT_METADATA,
                    ),
                )
            except CoreSessionError as error:
                redacted = stage._redact_for_boundary_error(error)
                if redacted is not None:
                    return
                raise
            stage.state = replace(
                stage.state,
                composer_preview=preview,
                notice=(
                    "Prepared a fixed local composer preview; nothing was stored or sent."
                ),
            )

        return self._run_guarded(action)

    def _start_attachment(
        self,
        kind: SyntheticAttachmentKind,
        completion: SyntheticCompletion,
        notice: str,
    ) -> UiStateV3:
        def action(stage: SpikeControllerV3) -> None:
            try:
                attachment = stage._session.start_attachment(kind, completion)
            except CoreSessionError as error:
                redacted = stage._redact_for_boundary_error(error)
                if redacted is not None:
                    return
                raise
            stage.state = replace(
                stage.state,
                attachment=attachment,
                notice=notice,
            )

        return self._run_guarded(action)

    def start_cancellable_image_attachment(self) -> UiStateV3:
        """Start a successful image-metadata fixture that may be cancelled."""

        return self._start_attachment(
            SyntheticAttachmentKind.IMAGE_METADATA,
            SyntheticCompletion.SUCCEED,
            "Started the cancellable synthetic image-metadata fixture.",
        )

    def start_retryable_document_attachment(self) -> UiStateV3:
        """Start the fixed document-metadata transient-failure fixture."""

        return self._start_attachment(
            SyntheticAttachmentKind.DOCUMENT_METADATA,
            SyntheticCompletion.RETRYABLE_FAILURE,
            "Started the retry-path synthetic document-metadata fixture.",
        )

    def _replace_attachment(
        self, operation: Callable[[], AttachmentView], notice: str
    ) -> UiStateV3:
        def action(stage: SpikeControllerV3) -> None:
            try:
                attachment = operation()
            except CoreSessionError as error:
                redacted = stage._redact_for_boundary_error(error)
                if redacted is not None:
                    return
                raise
            stage.state = replace(stage.state, attachment=attachment, notice=notice)

        return self._run_guarded(action)

    def refresh_attachment(self) -> UiStateV3:
        return self._replace_attachment(
            self._session.get_attachment,
            "Refreshed the fixed synthetic attachment state.",
        )

    def advance_attachment(self) -> UiStateV3:
        return self._replace_attachment(
            self._session.advance_attachment,
            "Advanced one fixed synthetic progress step.",
        )

    def cancel_attachment(self) -> UiStateV3:
        return self._replace_attachment(
            self._session.cancel_attachment,
            "Cancelled the synthetic attachment fixture; no real work existed.",
        )

    def retry_attachment(self) -> UiStateV3:
        return self._replace_attachment(
            self._session.retry_attachment,
            "Consumed the one-use retry and created a fresh synthetic request.",
        )

    def redact_for_lock_attempt(self) -> UiStateV3:
        """Invalidate prior worker epochs and synchronously remove every v3 view."""

        with self._state_guard:
            if self._closed_v3:
                return self.state
            self._epoch += 1
            self._callback = None
            self._callback_thread = None
            self._ready_state = None
            self.state = self._content_free(
                "Lock requested; all content was removed before core acknowledgement."
            )
            return self.state

    @staticmethod
    def _safe_code(code: str) -> str:
        if (isinstance(code, str) and code.isascii()
                and code.isalnum() and len(code) <= 32):
            return code
        return "Failure"

    def _fence_locked(self, code: str) -> None:
        self._closed_v3 = True
        self._epoch += 1
        self._callback = None
        self._callback_thread = None
        self._ready_state = None
        self.state = self._content_free(
            f"{code}: all content was removed; late results are discarded."
        )

    def record_safe_error(self, code: str) -> UiStateV3:
        if self._staging:
            super().record_safe_error(code)
            return self.state
        close_session = False
        with self._state_guard:
            if self._closed_v3:
                return self.state
            safe_code = self._safe_code(code)
            if safe_code in _TERMINAL_REDACTION_CODES:
                self._fence_locked(safe_code)
                close_session = True
            elif safe_code == "ProfileLocked":
                self._epoch += 1
                self._callback = None
                self._callback_thread = None
                self._ready_state = None
                self._redact_profile_locked()
            else:
                super().record_safe_error(safe_code)
        if close_session:
            self._close_session_once()
        return self.state

    def end_local_session(self) -> UiStateV3:
        """Revoke UI publication immediately, without waiting for core I/O.

        The owner must subsequently call close(), normally off the GUI thread.
        This is an irreversible local fallback, not an acknowledged core lock,
        cancellation, rollback, native revocation or memory-erasure guarantee.
        """

        with self._state_guard:
            if not self._closed_v3:
                self._fence_locked("SessionEnded")
                self.state = self._content_free(
                    "Local session ended; content removed. Core shutdown requested, "
                    "not a lock acknowledgement. Restart the client to reconnect."
                )
            return self.state

    def _close_session_once(self) -> None:
        with self._state_guard:
            if self._session_close_started:
                return
            self._session_close_started = True
        try:
            self._session.close()
        finally:
            # Completion of a close attempt is not proof of process containment.
            self._session_close_finished.set()

    def _wait_for_session_close(self, timeout: float) -> bool:
        """Bounded application-exit join only; never used by a GUI action."""

        return self._session_close_finished.wait(timeout)

    def close(self) -> None:
        """Synchronously redact, invalidate every action epoch, then close the host."""

        with self._state_guard:
            if not self._closed_v3:
                self._fence_locked("SessionClosed")
        self._close_session_once()
