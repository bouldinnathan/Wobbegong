"""In-memory synthetic core used only by tests and the headless self-test."""

from __future__ import annotations

from .core_session import (
    COMMUNITY_TITLE,
    CONTRIBUTION_EXPLANATIONS,
    RECOVERY_WARNING,
    ROOM_TITLES,
    ROOM_UNREAD_COUNTS,
    TIMELINE_TOTAL,
    TIMELINE_LABELS,
    CoreSession,
    CoreSessionError,
)
from .model import (
    ContributionResource,
    ContributionSettingView,
    CoreSnapshot,
    ProfileView,
    RoomSelector,
    RoomView,
    SearchResultsView,
    SearchTerm,
    SelectedRoomView,
    ServiceStatus,
    TimelineItemView,
    TimelinePageView,
    UnreadStateView,
)


class FakeCoreSession(CoreSession):
    """Deterministic bounded fake with the same mandatory moratorium denial."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.verified_resources: list[ContributionResource] = []
        self._created = False
        self._approved = False
        self._locked = True
        self._closed = False
        self._selected_room: RoomSelector | None = None
        self._unread_counts = list(ROOM_UNREAD_COUNTS)

    @staticmethod
    def _status() -> ServiceStatus:
        return ServiceStatus(True, True, False, False, False)

    def _require_open(self) -> None:
        if self._closed:
            raise CoreSessionError("SessionClosed", "The local core session is closed.")

    def _require_profile(self) -> None:
        self._require_open()
        if not self._created:
            raise CoreSessionError(
                "InvalidState", "Create the synthetic profile before continuing."
            )

    def _require_unlocked(self) -> None:
        self._require_profile()
        if self._locked:
            raise CoreSessionError("ProfileLocked", "The synthetic profile is locked.")

    @staticmethod
    def _timeline_item(ordinal: int) -> TimelineItemView:
        kinds = tuple(TIMELINE_LABELS)
        kind = kinds[ordinal % len(kinds)]
        return TimelineItemView(
            ordinal=ordinal,
            kind=kind,
            accessible_label=TIMELINE_LABELS[kind],
        )

    def _snapshot(self) -> CoreSnapshot:
        profile = ProfileView(
            lock_state="locked" if self._locked else "unlocked",
            approval="approved" if self._approved else "pending",
            recovery_warning=RECOVERY_WARNING,
        )
        if self._locked:
            return CoreSnapshot(profile=profile, status=self._status())

        rooms = tuple(
            RoomView(
                selector=selector,
                title=ROOM_TITLES[index],
                unread_count=self._unread_counts[index],
            )
            for index, selector in enumerate(RoomSelector)
        )
        timeline = tuple(self._timeline_item(ordinal) for ordinal in range(3))
        contributions = tuple(
            ContributionSettingView(
                resource=resource,
                enabled=False,
                explanation=CONTRIBUTION_EXPLANATIONS[resource],
            )
            for resource in ContributionResource
        )
        return CoreSnapshot(
            profile=profile,
            status=self._status(),
            community_title=COMMUNITY_TITLE,
            rooms=rooms,
            timeline=timeline,
            timeline_total=TIMELINE_TOTAL,
            contributions=contributions,
        )

    def service_status(self) -> ServiceStatus:
        self._require_open()
        self.calls.append("get_status")
        return self._status()

    def create_profile(self) -> CoreSnapshot:
        self._require_open()
        self.calls.append("create_profile")
        if self._created:
            raise CoreSessionError("CapacityExceeded", "The synthetic profile already exists.")
        self._created = True
        self._approved = False
        self._locked = True
        self._selected_room = None
        self._unread_counts = list(ROOM_UNREAD_COUNTS)
        return self._snapshot()

    def approve_second_device(self) -> CoreSnapshot:
        self._require_profile()
        self.calls.append("approve_second_device")
        self._approved = True
        return self._snapshot()

    def unlock_profile(self) -> CoreSnapshot:
        self._require_profile()
        self.calls.append("unlock_profile")
        if not self._approved:
            raise CoreSessionError(
                "ApprovalRequired", "Synthetic second-device approval is required."
            )
        if not self._locked:
            raise CoreSessionError("AlreadyUnlocked", "The synthetic profile is unlocked.")
        self._locked = False
        self._selected_room = None
        return self._snapshot()

    def lock_profile(self) -> CoreSnapshot:
        self._require_profile()
        self.calls.append("lock_profile")
        if self._locked:
            raise CoreSessionError("AlreadyLocked", "The synthetic profile is locked.")
        self._locked = True
        return self._snapshot()

    def select_room(self, selector: RoomSelector) -> SelectedRoomView:
        self._require_unlocked()
        if type(selector) is not RoomSelector:
            raise CoreSessionError(
                "InvalidArgument", "The room selector is outside the closed set."
            )
        self.calls.append("select_room")
        self._selected_room = selector
        index = tuple(RoomSelector).index(selector)
        return SelectedRoomView(
            selector=selector,
            title=ROOM_TITLES[index],
            unread_count=self._unread_counts[index],
        )

    def timeline_page(self, start: int, count: int = 64) -> TimelinePageView:
        self._require_unlocked()
        if self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        if (
            type(start) is not int
            or type(count) is not int
            or not 0 <= start < TIMELINE_TOTAL
            or not 1 <= count <= 64
        ):
            raise CoreSessionError(
                "InvalidArgument", "The local core argument is outside its fixed bound."
            )
        self.calls.append("timeline_page")
        end = min(start + count, TIMELINE_TOTAL)
        return TimelinePageView(
            has_more=end < TIMELINE_TOTAL,
            items=tuple(self._timeline_item(ordinal) for ordinal in range(start, end)),
            next_start=end,
            total_items=TIMELINE_TOTAL,
        )

    def search_room(
        self, term: SearchTerm, maximum_results: int = 20
    ) -> SearchResultsView:
        self._require_unlocked()
        if self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        if (
            type(term) is not SearchTerm
            or type(maximum_results) is not int
            or not 1 <= maximum_results <= 20
        ):
            raise CoreSessionError(
                "InvalidArgument", "The local core argument is outside its fixed bound."
            )
        self.calls.append("search_room")
        first = tuple(SearchTerm).index(term)
        return SearchResultsView(
            items=tuple(
                self._timeline_item(first + (3 * index))
                for index in range(maximum_results)
            ),
            truncated=True,
        )

    def mark_room_read(self) -> UnreadStateView:
        self._require_unlocked()
        if self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        self.calls.append("mark_room_read")
        selected_index = tuple(RoomSelector).index(self._selected_room)
        self._unread_counts[selected_index] = 0
        rooms = tuple(
            RoomView(selector, ROOM_TITLES[index], self._unread_counts[index])
            for index, selector in enumerate(RoomSelector)
        )
        return UnreadStateView(rooms=rooms, total_unread=sum(self._unread_counts))

    def verify_contribution_disabled(
        self, resource: ContributionResource
    ) -> None:
        self._require_profile()
        if type(resource) is not ContributionResource:
            raise CoreSessionError(
                "InvalidArgument", "The contribution resource is outside the closed set."
            )
        self.calls.append("verify_contribution_disabled")
        self.verified_resources.append(resource)
        if self._locked:
            raise CoreSessionError("ProfileLocked", "The synthetic profile is locked.")
        raise CoreSessionError(
            "MoratoriumActive", "Both independent moratoria remain active."
        )

    def close(self) -> None:
        self._closed = True
