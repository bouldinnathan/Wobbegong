"""Owned, bounded view models exposed to the GTK shell."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ContributionResource(str, Enum):
    """Closed explanatory resource set; none can be activated."""

    STORAGE = "storage"
    BANDWIDTH = "bandwidth"
    COMPUTE = "compute"


class RoomSelector(str, Enum):
    """Closed synthetic room selector; no caller-defined identifier is accepted."""

    GENERAL = "synthetic-general"
    ACCESSIBILITY = "synthetic-accessibility"
    DIAGNOSTICS = "synthetic-diagnostics"


class SearchTerm(str, Enum):
    """Closed synthetic search terms accepted by protocol v2."""

    STATUS = "status"
    ATTACHMENT = "attachment"
    RETRY = "retry"


@dataclass(frozen=True, slots=True)
class ServiceStatus:
    """Literal non-support status supplied by the core host."""

    experimental_linux_spike: bool
    local_only: bool
    network_io_available: bool
    stable_projection: bool
    platform_supported: bool


@dataclass(frozen=True, slots=True)
class ProfileView:
    """Synthetic profile state containing no identity or secret."""

    lock_state: str
    approval: str
    recovery_warning: str

    @property
    def locked(self) -> bool:
        """Return whether content projections must be absent."""

        return self.lock_state == "locked"


@dataclass(frozen=True, slots=True)
class RoomView:
    """One fixed synthetic room label."""

    selector: RoomSelector
    title: str
    unread_count: int


@dataclass(frozen=True, slots=True)
class SelectedRoomView:
    """Selected synthetic room projection containing no opaque Rust handle."""

    selector: RoomSelector
    title: str
    unread_count: int


@dataclass(frozen=True, slots=True)
class TimelineItemView:
    """One fixed non-conversation timeline placeholder."""

    ordinal: int
    kind: str
    accessible_label: str


@dataclass(frozen=True, slots=True)
class TimelinePageView:
    """One exact bounded page from the fixed 10,000-row timeline."""

    has_more: bool
    items: tuple[TimelineItemView, ...]
    next_start: int
    total_items: int


@dataclass(frozen=True, slots=True)
class SearchResultsView:
    """Bounded results for one closed synthetic search term."""

    items: tuple[TimelineItemView, ...]
    truncated: bool


@dataclass(frozen=True, slots=True)
class UnreadStateView:
    """Complete ordered unread projection after a synthetic mark-read action."""

    rooms: tuple[RoomView, ...]
    total_unread: int


@dataclass(frozen=True, slots=True)
class ContributionSettingView:
    """One permanently disabled explanatory contribution setting."""

    resource: ContributionResource
    enabled: bool
    explanation: str


@dataclass(frozen=True, slots=True)
class CoreSnapshot:
    """One owned core projection; opaque core handles remain in the host."""

    profile: ProfileView
    status: ServiceStatus
    community_title: str = ""
    rooms: tuple[RoomView, ...] = ()
    timeline: tuple[TimelineItemView, ...] = ()
    timeline_total: int = 0
    contributions: tuple[ContributionSettingView, ...] = ()
