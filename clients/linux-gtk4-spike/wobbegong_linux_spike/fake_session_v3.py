"""Deterministic in-memory protocol-v3 fake for controller and self tests."""

from __future__ import annotations

from .core_session import CoreSessionError
from .fake_session import FakeCoreSession
from .model import CoreSnapshot, RoomSelector, SelectedRoomView
from .model_v3 import (
    AsyncFailureCode,
    AttachmentMediaType,
    AttachmentStateView,
    AttachmentStatus,
    AttachmentView,
    ComposerTemplate,
    ComposerView,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)


_METADATA = {
    SyntheticAttachmentKind.IMAGE_METADATA: (
        "synthetic-image-metadata.bin",
        AttachmentMediaType.IMAGE,
        32_768,
    ),
    SyntheticAttachmentKind.DOCUMENT_METADATA: (
        "synthetic-document-metadata.bin",
        AttachmentMediaType.DOCUMENT,
        65_536,
    ),
}


class FakeCoreSessionV3(FakeCoreSession):
    """Closed manual v3 lifecycle without tasks, clocks, files, or network I/O."""

    def __init__(self) -> None:
        super().__init__()
        self._active_attachment: AttachmentView | None = None
        self._active_completion: SyntheticCompletion | None = None

    def _clear_v3(self) -> None:
        self._active_attachment = None
        self._active_completion = None

    def create_profile(self) -> CoreSnapshot:
        snapshot = super().create_profile()
        self._clear_v3()
        return snapshot

    def unlock_profile(self) -> CoreSnapshot:
        snapshot = super().unlock_profile()
        self._clear_v3()
        return snapshot

    def lock_profile(self) -> CoreSnapshot:
        snapshot = super().lock_profile()
        self._selected_room = None
        self._clear_v3()
        return snapshot

    def select_room(self, selector: RoomSelector) -> SelectedRoomView:
        selected = super().select_room(selector)
        self._clear_v3()
        return selected

    def _require_selected(self) -> RoomSelector:
        self._require_unlocked()
        if self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        return self._selected_room

    @staticmethod
    def _metadata(
        kind: SyntheticAttachmentKind, state: AttachmentStateView
    ) -> AttachmentView:
        display_name, media_type, size = _METADATA[kind]
        return AttachmentView(kind, display_name, media_type, size, state)

    def composer_preview(
        self,
        template: ComposerTemplate,
        attachments: tuple[SyntheticAttachmentKind, ...],
    ) -> ComposerView:
        room = self._require_selected()
        if (
            type(template) is not ComposerTemplate
            or type(attachments) is not tuple
            or len(attachments) > 4
            or any(type(item) is not SyntheticAttachmentKind for item in attachments)
        ):
            raise CoreSessionError(
                "InvalidArgument", "The composer input is outside the closed set."
            )
        self.calls.append("composer_preview")
        return ComposerView(
            room,
            template,
            tuple(
                self._metadata(kind, AttachmentStateView(AttachmentStatus.QUEUED))
                for kind in attachments
            ),
        )

    def start_attachment(
        self,
        attachment: SyntheticAttachmentKind,
        completion: SyntheticCompletion,
    ) -> AttachmentView:
        self._require_selected()
        if (
            type(attachment) is not SyntheticAttachmentKind
            or type(completion) is not SyntheticCompletion
        ):
            raise CoreSessionError(
                "InvalidArgument", "The attachment request is outside the closed set."
            )
        if (
            self._active_attachment is not None
            and self._active_attachment.state.pending
        ):
            raise CoreSessionError(
                "AttachmentRequestPending",
                "The synthetic attachment request is still pending.",
            )
        self.calls.append("start_attachment")
        self._active_attachment = self._metadata(
            attachment, AttachmentStateView(AttachmentStatus.QUEUED)
        )
        self._active_completion = completion
        return self._active_attachment

    def _require_attachment(self) -> AttachmentView:
        self._require_selected()
        if self._active_attachment is None:
            raise CoreSessionError(
                "AttachmentRequestRequired",
                "Start one fixed synthetic attachment request first.",
            )
        return self._active_attachment

    def get_attachment(self) -> AttachmentView:
        attachment = self._require_attachment()
        self.calls.append("get_attachment")
        return attachment

    def advance_attachment(self) -> AttachmentView:
        attachment = self._require_attachment()
        if not attachment.state.pending:
            raise CoreSessionError(
                "DuplicateTerminalResult",
                "The synthetic attachment request is already terminal.",
            )
        self.calls.append("advance_attachment")
        progress = attachment.state.progress_basis_points or 0
        next_progress = progress + 2_500
        if next_progress < 10_000:
            state = AttachmentStateView(
                AttachmentStatus.IN_PROGRESS,
                progress_basis_points=next_progress,
            )
        elif self._active_completion is SyntheticCompletion.RETRYABLE_FAILURE:
            state = AttachmentStateView(
                AttachmentStatus.FAILED,
                failure_code=AsyncFailureCode.SYNTHETIC_TRANSIENT,
                retryable=True,
            )
        else:
            state = AttachmentStateView(AttachmentStatus.READY)
        self._active_attachment = self._metadata(attachment.kind, state)
        return self._active_attachment

    def cancel_attachment(self) -> AttachmentView:
        attachment = self._require_attachment()
        if not attachment.state.pending:
            raise CoreSessionError(
                "DuplicateTerminalResult",
                "The synthetic attachment request is already terminal.",
            )
        self.calls.append("cancel_attachment")
        self._active_attachment = self._metadata(
            attachment.kind,
            AttachmentStateView(
                AttachmentStatus.CANCELLED, cancellation_reason="user"
            ),
        )
        return self._active_attachment

    def retry_attachment(self) -> AttachmentView:
        attachment = self._require_attachment()
        if (
            attachment.state.status is not AttachmentStatus.FAILED
            or attachment.state.retryable is not True
        ):
            raise CoreSessionError(
                "RequestNotRetryable",
                "The synthetic attachment request cannot be retried.",
            )
        self.calls.append("retry_attachment")
        self._active_completion = SyntheticCompletion.SUCCEED
        self._active_attachment = self._metadata(
            attachment.kind, AttachmentStateView(AttachmentStatus.QUEUED)
        )
        return self._active_attachment
