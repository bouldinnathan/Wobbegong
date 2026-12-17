"""Owned, closed protocol-v3 views for the synthetic GTK comparison shell."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .model import RoomSelector


class ComposerTemplate(str, Enum):
    """Closed composer templates; arbitrary message text is not representable."""

    STATUS_CHECK = "status-check"
    ACCESSIBILITY_CHECK = "accessibility-check"
    RETRY_PATH_CHECK = "retry-path-check"


class SyntheticAttachmentKind(str, Enum):
    """Metadata-only attachment fixtures; none names or opens a caller file."""

    IMAGE_METADATA = "synthetic-image-metadata"
    DOCUMENT_METADATA = "synthetic-document-metadata"


class SyntheticCompletion(str, Enum):
    """Closed deterministic terminal behavior for a synthetic request."""

    SUCCEED = "succeed"
    RETRYABLE_FAILURE = "retryable-failure"


class AttachmentMediaType(str, Enum):
    """Fixed media category for metadata-only attachment fixtures."""

    IMAGE = "image"
    DOCUMENT = "document"


class AttachmentStatus(str, Enum):
    """Closed attachment lifecycle state."""

    QUEUED = "queued"
    IN_PROGRESS = "in-progress"
    READY = "ready"
    CANCELLED = "cancelled"
    FAILED = "failed"


class AsyncFailureCode(str, Enum):
    """Privacy-safe deterministic failure category."""

    SYNTHETIC_TRANSIENT = "synthetic-transient"
    DEADLINE_EXPIRED = "deadline-expired"


@dataclass(frozen=True, slots=True)
class AttachmentStateView:
    """Exact tagged attachment state without a request identifier or clock."""

    status: AttachmentStatus
    progress_basis_points: int | None = None
    cancellation_reason: str | None = None
    failure_code: AsyncFailureCode | None = None
    retryable: bool | None = None

    @property
    def pending(self) -> bool:
        """Return whether one manual advance or cancellation remains valid."""

        return self.status in {AttachmentStatus.QUEUED, AttachmentStatus.IN_PROGRESS}


@dataclass(frozen=True, slots=True)
class AttachmentView:
    """Fixed metadata and current state; no file bytes or path are retained."""

    kind: SyntheticAttachmentKind
    display_name: str
    media_type: AttachmentMediaType
    declared_size_bytes: int
    state: AttachmentStateView


@dataclass(frozen=True, slots=True)
class ComposerView:
    """Preview-only fixed composer projection; nothing is stored or sent."""

    room: RoomSelector
    template: ComposerTemplate
    attachments: tuple[AttachmentView, ...]
