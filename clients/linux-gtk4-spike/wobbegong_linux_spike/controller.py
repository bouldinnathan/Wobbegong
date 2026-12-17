"""Display-independent controller enforcing locked-state content redaction."""

from __future__ import annotations

from dataclasses import dataclass, replace

from .core_session import CoreSession, CoreSessionError
from .model import (
    ContributionResource,
    ContributionSettingView,
    CoreSnapshot,
    ProfileView,
    RoomSelector,
    RoomView,
    SearchTerm,
    SelectedRoomView,
    ServiceStatus,
    TimelineItemView,
)


_TERMINAL_REDACTION_CODES = frozenset(
    {
        "CoreTimeout",
        "CoreUnavailable",
        "Failure",
        "ProtocolViolation",
        "RequestIdExhausted",
        "SessionClosed",
    }
)


@dataclass(frozen=True, slots=True)
class UiState:
    """Current renderable state; locked states contain no content projection."""

    status: ServiceStatus | None = None
    profile: ProfileView | None = None
    community_title: str = ""
    rooms: tuple[RoomView, ...] = ()
    selected_room: SelectedRoomView | None = None
    timeline: tuple[TimelineItemView, ...] = ()
    timeline_total: int = 0
    timeline_start: int | None = None
    timeline_next_start: int = 0
    timeline_has_more: bool = False
    search_term: SearchTerm | None = None
    search_results: tuple[TimelineItemView, ...] = ()
    total_unread: int = 0
    contributions: tuple[ContributionSettingView, ...] = ()
    notice: str = "Local synthetic fixture; no profile has been created."

    @property
    def unlocked(self) -> bool:
        """Return whether the content surface may be rendered."""

        return self.profile is not None and not self.profile.locked


class SpikeController:
    """Coordinates one core session without importing GTK."""

    def __init__(self, session: CoreSession):
        self._session = session
        self.state = UiState()

    def initialize(self) -> UiState:
        """Load literal local-only/non-support status."""

        status = self._session.service_status()
        self.state = replace(self.state, status=status)
        return self.state

    def _apply_snapshot(self, snapshot: CoreSnapshot, notice: str) -> UiState:
        if snapshot.profile.locked:
            self.state = UiState(
                status=snapshot.status,
                profile=snapshot.profile,
                notice=notice,
            )
            return self.state
        self.state = UiState(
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

    def create_profile(self) -> UiState:
        """Explicitly create the fixed locked synthetic profile."""

        return self._apply_snapshot(
            self._session.create_profile(),
            "Synthetic profile created in the locked state.",
        )

    def approve_second_device(self) -> UiState:
        """Simulate the local second-device approval fixture."""

        return self._apply_snapshot(
            self._session.approve_second_device(),
            "Synthetic second-device approval completed.",
        )

    def unlock_profile(self) -> UiState:
        """Unlock and expose the bounded fixed content projection."""

        return self._apply_snapshot(
            self._session.unlock_profile(),
            "Synthetic profile unlocked; fixed local placeholders are visible.",
        )

    def lock_profile(self) -> UiState:
        """Lock and drop every content-bearing reference from renderable state."""

        return self._apply_snapshot(
            self._session.lock_profile(),
            "Synthetic profile locked; all content widgets were removed.",
        )

    def _redact_profile_locked(self) -> UiState:
        profile = self.state.profile
        self.state = UiState(
            status=self.state.status,
            profile=(
                replace(profile, lock_state="locked") if profile is not None else None
            ),
            notice="ProfileLocked: browsing content was removed.",
        )
        return self.state

    def _redact_terminal_failure(self, code: str) -> UiState:
        profile = self.state.profile
        self.state = UiState(
            status=self.state.status,
            profile=(
                replace(profile, lock_state="locked") if profile is not None else None
            ),
            notice=(
                f"{code}: the core session ended; browsing content was removed."
            ),
        )
        return self.state

    def _redact_for_boundary_error(self, error: CoreSessionError) -> UiState | None:
        if error.code == "ProfileLocked":
            return self._redact_profile_locked()
        if error.code in _TERMINAL_REDACTION_CODES:
            self._redact_terminal_failure(error.code)
        return None

    def select_room(self, selector: RoomSelector) -> UiState:
        """Select one fixed room and clear projections from any prior room."""

        try:
            selected = self._session.select_room(selector)
        except CoreSessionError as error:
            redacted = self._redact_for_boundary_error(error)
            if redacted is not None:
                return redacted
            raise
        self.state = replace(
            self.state,
            selected_room=selected,
            timeline=(),
            timeline_start=None,
            timeline_next_start=0,
            timeline_has_more=False,
            search_term=None,
            search_results=(),
            notice=f"Selected {selected.title}; load a bounded timeline page.",
        )
        return self.state

    def load_timeline_page(self, start: int = 0) -> UiState:
        """Replace the rendered timeline with one host-validated 64-row page."""

        try:
            page = self._session.timeline_page(start, 64)
        except CoreSessionError as error:
            redacted = self._redact_for_boundary_error(error)
            if redacted is not None:
                return redacted
            raise
        self.state = replace(
            self.state,
            timeline=tuple(page.items),
            timeline_total=page.total_items,
            timeline_start=start,
            timeline_next_start=page.next_start,
            timeline_has_more=page.has_more,
            notice=(
                f"Loaded synthetic timeline ordinals {start} through "
                f"{page.next_start - 1}."
            ),
        )
        return self.state

    def load_next_timeline_page(self) -> UiState:
        """Load the exact next 64-row page advertised by the prior response."""

        if self.state.timeline_start is None or not self.state.timeline_has_more:
            raise CoreSessionError(
                "InvalidState", "No additional bounded timeline page is available."
            )
        return self.load_timeline_page(self.state.timeline_next_start)

    def search_room(self, term: SearchTerm) -> UiState:
        """Replace prior results with at most 20 rows for one closed search term."""

        try:
            search = self._session.search_room(term, 20)
        except CoreSessionError as error:
            redacted = self._redact_for_boundary_error(error)
            if redacted is not None:
                return redacted
            raise
        self.state = replace(
            self.state,
            search_term=term,
            search_results=tuple(search.items),
            notice=f"Loaded {len(search.items)} fixed {term.value} search results.",
        )
        return self.state

    def mark_selected_room_read(self) -> UiState:
        """Mark the selected room read and replace every unread projection."""

        try:
            unread = self._session.mark_room_read()
        except CoreSessionError as error:
            redacted = self._redact_for_boundary_error(error)
            if redacted is not None:
                return redacted
            raise
        selected = self.state.selected_room
        if selected is None:
            raise CoreSessionError(
                "ProtocolViolation", "Unread state arrived without a selected room."
            )
        selected_room = next(
            (room for room in unread.rooms if room.selector == selected.selector), None
        )
        if selected_room is None:
            raise CoreSessionError(
                "ProtocolViolation", "Unread state omitted the selected room."
            )
        self.state = replace(
            self.state,
            rooms=tuple(unread.rooms),
            selected_room=SelectedRoomView(
                selected_room.selector,
                selected_room.title,
                selected_room.unread_count,
            ),
            total_unread=unread.total_unread,
            notice=f"Marked {selected_room.title} read in the synthetic fixture.",
        )
        return self.state

    def redact_for_lock_attempt(self) -> UiState:
        """Remove content synchronously before the host acknowledges a lock.

        A timeout, crash, EOF, or malformed response must leave the shell in
        this locally locked state instead of restoring prior content.
        """

        profile = self.state.profile
        if profile is None:
            return self.state
        self.state = UiState(
            status=self.state.status,
            profile=replace(profile, lock_state="locked"),
            notice="Lock requested; content was removed before core acknowledgement.",
        )
        return self.state

    def verify_contribution_disabled(
        self, resource: ContributionResource
    ) -> UiState:
        """Exercise the host denial behind a separate enabled verification control."""

        try:
            self._session.verify_contribution_disabled(resource)
        except CoreSessionError as error:
            if error.code == "MoratoriumActive":
                self.state = replace(
                    self.state,
                    notice=(
                        "MoratoriumActive: storage, bandwidth, and compute "
                        "activation remain disabled."
                    ),
                )
                return self.state
            if error.code == "ProfileLocked":
                return self._redact_profile_locked()
            if error.code in _TERMINAL_REDACTION_CODES:
                return self._redact_terminal_failure(error.code)
            self.state = replace(
                self.state,
                notice=f"The local core rejected the action safely ({error.code}).",
            )
            return self.state
        self.state = replace(
            self.state,
            notice="Protocol failure: contribution activation unexpectedly succeeded.",
        )
        return self.state

    def record_safe_error(self, code: str) -> UiState:
        """Render a bounded error category without raw host input."""

        if code == "ProfileLocked":
            return self._redact_profile_locked()

        safe_code = code if code.isascii() and code.isalnum() and len(code) <= 32 else "Failure"
        if safe_code in _TERMINAL_REDACTION_CODES:
            return self._redact_terminal_failure(safe_code)
        self.state = replace(
            self.state,
            notice=f"The local core action failed safely ({safe_code}).",
        )
        return self.state

    def close(self) -> None:
        """Terminally close the underlying session."""

        self._session.close()
