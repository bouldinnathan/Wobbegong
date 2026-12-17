from __future__ import annotations

import copy
import struct
import threading
import time
import unittest
from collections.abc import Callable
from typing import Any

from tests.test_protocol import (
    _Factory,
    _ScriptedProcess,
    _frame,
    _locked_snapshot,
    _selected_room,
    _unlocked_snapshot,
)
from wobbegong_linux_spike.core_session_v3 import (
    PROTOCOL_V3_ID,
    PROTOCOL_V3_MAJOR,
    PROTOCOL_V3_MINOR,
    CoreSessionError,
    V3StdioCoreSession,
)
from wobbegong_linux_spike.model import RoomSelector
from wobbegong_linux_spike.model_v3 import (
    AttachmentStatus,
    ComposerTemplate,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)


def _success(request: dict[str, Any], result: Any) -> dict[str, Any]:
    return {
        "ok": True,
        "protocol": PROTOCOL_V3_ID,
        "request_id": request["request_id"],
        "result": result,
        "version": {"major": PROTOCOL_V3_MAJOR, "minor": PROTOCOL_V3_MINOR},
    }


def _error(request: dict[str, Any], code: str) -> dict[str, Any]:
    return {
        "error": {"code": code},
        "ok": False,
        "protocol": PROTOCOL_V3_ID,
        "request_id": request["request_id"],
        "version": {"major": PROTOCOL_V3_MAJOR, "minor": PROTOCOL_V3_MINOR},
    }


def _metadata(kind: str, state: dict[str, Any]) -> dict[str, Any]:
    if kind == "synthetic-image-metadata":
        display_name, media_type, size = (
            "synthetic-image-metadata.bin",
            "image",
            32_768,
        )
    else:
        display_name, media_type, size = (
            "synthetic-document-metadata.bin",
            "document",
            65_536,
        )
    return {
        "declared_size_bytes": size,
        "display_name": display_name,
        "kind": kind,
        "media_type": media_type,
        "state": copy.deepcopy(state),
    }


def _attachment_result(kind: str, state: dict[str, Any]) -> dict[str, Any]:
    return {"attachment": _metadata(kind, state)}


def _lifecycle(request: dict[str, Any]) -> dict[str, Any] | None:
    operation = request["operation"]
    if operation == "get_status":
        return _success(
            request,
            {
                "status": {
                    "experimental_linux_spike": True,
                    "local_only": True,
                    "network_io_available": False,
                    "platform_supported": False,
                    "stable_projection": False,
                }
            },
        )
    if operation == "create_profile":
        return _success(request, _locked_snapshot())
    if operation == "approve_second_device":
        return _success(request, _locked_snapshot("approved"))
    if operation == "unlock_profile":
        return _success(request, _unlocked_snapshot())
    if operation == "lock_profile":
        return _success(request, _locked_snapshot("approved"))
    if operation == "select_room":
        selector = RoomSelector(request["arguments"]["room"])
        unread = (5, 2, 0)[tuple(RoomSelector).index(selector)]
        return _success(request, _selected_room(selector, unread))
    return None


class ProtocolV3Tests(unittest.TestCase):
    def _session(
        self,
        handler: Callable[[dict[str, Any]], bytes | dict[str, Any] | None],
        *,
        timeout: float = 0.3,
    ) -> tuple[V3StdioCoreSession, _Factory]:
        factory = _Factory(handler)
        return (
            V3StdioCoreSession(
                "/opt/wobbegong/test-core-host",
                call_timeout_seconds=timeout,
                _popen_factory=factory,
            ),
            factory,
        )

    @staticmethod
    def _unlock_select(
        session: V3StdioCoreSession,
        selector: RoomSelector = RoomSelector.GENERAL,
    ) -> None:
        session.create_profile()
        session.approve_second_device()
        session.unlock_profile()
        session.select_room(selector)

    def _assert_stopped(self, process: _ScriptedProcess) -> None:
        process.wait(timeout=1)
        self.assertIsNotNone(process.poll())

    def test_spawn_and_v3_envelopes_are_fixed(self) -> None:
        session, factory = self._session(
            lambda request: _success(request, {"status": {
                "experimental_linux_spike": True,
                "local_only": True,
                "network_io_available": False,
                "platform_supported": False,
                "stable_projection": False,
            }})
        )
        try:
            session.service_status()
            self.assertEqual(
                factory.calls[0][0][0],
                ["/opt/wobbegong/test-core-host", "--stdio-protocol-v3"],
            )
            request = factory.process.requests[0]
            self.assertEqual(
                set(request),
                {"arguments", "operation", "protocol", "request_id", "version"},
            )
            self.assertEqual(request["protocol"], PROTOCOL_V3_ID)
            self.assertEqual(request["version"], {"major": 3, "minor": 0})
        finally:
            session.close()

    def test_adjacent_future_frame_after_response_is_terminal(self) -> None:
        status = {
            "status": {
                "experimental_linux_spike": True,
                "local_only": True,
                "network_io_available": False,
                "platform_supported": False,
                "stable_projection": False,
            }
        }

        def handler(request: dict[str, Any]) -> bytes:
            future_request = {"request_id": request["request_id"] + 1}
            return _frame(_success(request, status)) + _frame(
                _success(future_request, status)
            )

        session, factory = self._session(handler)
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_delayed_preloaded_future_frame_is_rejected_before_next_request(self) -> None:
        status = {
            "status": {
                "experimental_linux_spike": True,
                "local_only": True,
                "network_io_available": False,
                "platform_supported": False,
                "stable_projection": False,
            }
        }
        session, factory = self._session(
            lambda request: _success(request, status)
        )
        session.service_status()
        injected = threading.Event()

        def inject() -> None:
            time.sleep(0.02)
            factory.process._response.write(
                _frame(_success({"request_id": 2}, status))
            )
            injected.set()

        writer = threading.Thread(target=inject)
        writer.start()
        self.assertTrue(injected.wait(1))
        writer.join(1)
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertEqual(len(factory.process.requests), 1)
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_clean_fragmented_v3_response_remains_accepted(self) -> None:
        holder: dict[str, _Factory] = {}
        status = {
            "status": {
                "experimental_linux_spike": True,
                "local_only": True,
                "network_io_available": False,
                "platform_supported": False,
                "stable_projection": False,
            }
        }

        def handler(request: dict[str, Any]) -> None:
            framed = _frame(_success(request, status))
            process = holder["factory"].process
            start = 0
            for end in (1, 3, 4, 9, len(framed)):
                process._response.write(framed[start:end])
                start = end
                time.sleep(0.001)
            return None

        factory = _Factory(handler)
        session = V3StdioCoreSession(
            "/opt/wobbegong/test-core-host",
            call_timeout_seconds=0.3,
            _popen_factory=factory,
        )
        holder["factory"] = factory
        try:
            status_view = session.service_status()
            self.assertTrue(status_view.local_only)
            self.assertFalse(status_view.network_io_available)
            self.assertFalse(session._closed)
        finally:
            session.close()
        self._assert_stopped(factory.process)

    def test_full_closed_composer_cancel_failure_retry_and_ready_sequence(self) -> None:
        active_kind: str | None = None
        completion: str | None = None
        active_state: dict[str, Any] | None = None

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal active_kind, completion, active_state
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            operation = request["operation"]
            arguments = request["arguments"]
            if operation == "composer_preview":
                attachments = arguments["attachments"]
                return _success(
                    request,
                    {
                        "composer": {
                            "attachments": [
                                _metadata(kind, {"status": "queued"})
                                for kind in attachments
                            ],
                            "room": "synthetic-general",
                            "template": arguments["template"],
                        }
                    },
                )
            if operation == "start_attachment":
                if active_state is not None and active_state["status"] in {
                    "queued",
                    "in-progress",
                }:
                    return _error(request, "AttachmentRequestPending")
                active_kind = arguments["attachment"]
                completion = arguments["completion"]
                active_state = {"status": "queued"}
            elif operation == "get_attachment":
                if active_state is None:
                    return _error(request, "AttachmentRequestRequired")
            elif operation == "advance_attachment":
                if active_state is None:
                    return _error(request, "AttachmentRequestRequired")
                if active_state["status"] not in {"queued", "in-progress"}:
                    return _error(request, "DuplicateTerminalResult")
                progress = active_state.get("progress_basis_points", 0) + 2_500
                if progress < 10_000:
                    active_state = {
                        "progress_basis_points": progress,
                        "status": "in-progress",
                    }
                elif completion == "retryable-failure":
                    active_state = {
                        "code": "synthetic-transient",
                        "retryable": True,
                        "status": "failed",
                    }
                else:
                    active_state = {"status": "ready"}
            elif operation == "cancel_attachment":
                if active_state is None:
                    return _error(request, "AttachmentRequestRequired")
                if active_state["status"] not in {"queued", "in-progress"}:
                    return _error(request, "DuplicateTerminalResult")
                active_state = {"reason": "user", "status": "cancelled"}
            elif operation == "retry_attachment":
                if active_state is None:
                    return _error(request, "AttachmentRequestRequired")
                if active_state.get("retryable") is not True:
                    return _error(request, "RequestNotRetryable")
                completion = "succeed"
                active_state = {"status": "queued"}
            else:
                raise AssertionError(operation)
            assert active_kind is not None and active_state is not None
            return _success(request, _attachment_result(active_kind, active_state))

        session, factory = self._session(handler)
        try:
            self._unlock_select(session)
            preview = session.composer_preview(
                ComposerTemplate.ACCESSIBILITY_CHECK,
                (
                    SyntheticAttachmentKind.IMAGE_METADATA,
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                ),
            )
            self.assertEqual(len(preview.attachments), 2)
            self.assertTrue(
                all(item.state.status is AttachmentStatus.QUEUED for item in preview.attachments)
            )

            image = session.start_attachment(
                SyntheticAttachmentKind.IMAGE_METADATA,
                SyntheticCompletion.SUCCEED,
            )
            self.assertEqual(image.state.status, AttachmentStatus.QUEUED)
            with self.assertRaises(CoreSessionError) as raised:
                session.start_attachment(
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                    SyntheticCompletion.SUCCEED,
                )
            self.assertEqual(raised.exception.code, "AttachmentRequestPending")
            image = session.advance_attachment()
            self.assertEqual(image.state.progress_basis_points, 2_500)
            self.assertEqual(session.get_attachment(), image)
            image = session.cancel_attachment()
            self.assertEqual(image.state.status, AttachmentStatus.CANCELLED)

            document = session.start_attachment(
                SyntheticAttachmentKind.DOCUMENT_METADATA,
                SyntheticCompletion.RETRYABLE_FAILURE,
            )
            for _ in range(4):
                document = session.advance_attachment()
            self.assertEqual(document.state.status, AttachmentStatus.FAILED)
            self.assertTrue(document.state.retryable)
            document = session.retry_attachment()
            self.assertEqual(document.state.status, AttachmentStatus.QUEUED)
            for _ in range(4):
                document = session.advance_attachment()
            self.assertEqual(document.state.status, AttachmentStatus.READY)
            with self.assertRaises(CoreSessionError) as raised:
                session.advance_attachment()
            self.assertEqual(raised.exception.code, "DuplicateTerminalResult")
            self.assertFalse(session._closed)

            requests = factory.process.requests
            composer_request = next(
                item for item in requests if item["operation"] == "composer_preview"
            )
            self.assertEqual(
                composer_request["arguments"],
                {
                    "attachments": [
                        "synthetic-image-metadata",
                        "synthetic-document-metadata",
                    ],
                    "template": "accessibility-check",
                },
            )
            for request in requests:
                if request["operation"] in {
                    "advance_attachment",
                    "cancel_attachment",
                    "get_attachment",
                    "retry_attachment",
                }:
                    self.assertEqual(request["arguments"], {})
        finally:
            session.close()

    def test_all_closed_templates_attachment_lists_and_empty_preview(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            arguments = request["arguments"]
            return _success(
                request,
                {
                    "composer": {
                        "attachments": [
                            _metadata(kind, {"status": "queued"})
                            for kind in arguments["attachments"]
                        ],
                        "room": "synthetic-general",
                        "template": arguments["template"],
                    }
                },
            )

        session, _factory = self._session(handler)
        try:
            self._unlock_select(session)
            cases = (
                (ComposerTemplate.STATUS_CHECK, ()),
                (
                    ComposerTemplate.ACCESSIBILITY_CHECK,
                    (SyntheticAttachmentKind.IMAGE_METADATA,),
                ),
                (
                    ComposerTemplate.RETRY_PATH_CHECK,
                    (
                        SyntheticAttachmentKind.IMAGE_METADATA,
                        SyntheticAttachmentKind.DOCUMENT_METADATA,
                        SyntheticAttachmentKind.IMAGE_METADATA,
                        SyntheticAttachmentKind.DOCUMENT_METADATA,
                    ),
                ),
            )
            for template, attachments in cases:
                with self.subTest(template=template, count=len(attachments)):
                    view = session.composer_preview(template, attachments)
                    self.assertEqual(view.template, template)
                    self.assertEqual(
                        tuple(item.kind for item in view.attachments), attachments
                    )
        finally:
            session.close()

    def test_open_or_oversized_local_inputs_fail_before_protocol_io(self) -> None:
        session, factory = self._session(lambda request: _lifecycle(request))
        invalid = (
            lambda: session.composer_preview("status-check", ()),
            lambda: session.composer_preview(ComposerTemplate.STATUS_CHECK, []),
            lambda: session.composer_preview(
                ComposerTemplate.STATUS_CHECK,
                (SyntheticAttachmentKind.IMAGE_METADATA,) * 5,
            ),
            lambda: session.composer_preview(
                ComposerTemplate.STATUS_CHECK,
                ("/tmp/arbitrary",),
            ),
            lambda: session.start_attachment("file", SyntheticCompletion.SUCCEED),
            lambda: session.start_attachment(
                SyntheticAttachmentKind.IMAGE_METADATA, True
            ),
        )
        for call in invalid:
            with self.subTest(call=call):
                with self.assertRaises(CoreSessionError) as raised:
                    call()  # type: ignore[misc]
                self.assertEqual(raised.exception.code, "InvalidArgument")
        self.assertEqual(factory.process.requests, [])
        self.assertFalse(session._closed)
        session.close()

    def test_projection_and_envelope_drift_are_terminal(self) -> None:
        queued = _attachment_result(
            "synthetic-image-metadata", {"status": "queued"}
        )
        mutations: list[Callable[[dict[str, Any]], None]] = [
            lambda value: value["attachment"].__setitem__("display_name", "user.bin"),
            lambda value: value["attachment"].__setitem__("declared_size_bytes", True),
            lambda value: value["attachment"].__setitem__("media_type", "document"),
            lambda value: value["attachment"]["state"].__setitem__("extra", True),
            lambda value: value["attachment"].__setitem__(
                "state", {"progress_basis_points": 10_000, "status": "in-progress"}
            ),
            lambda value: value["attachment"].__setitem__(
                "state",
                {"code": "synthetic-transient", "retryable": 1, "status": "failed"},
            ),
        ]
        for mutate in mutations:
            def handler(request: dict[str, Any], mutate=mutate) -> dict[str, Any]:
                lifecycle = _lifecycle(request)
                if lifecycle is not None:
                    return lifecycle
                result = copy.deepcopy(queued)
                mutate(result)
                return _success(request, result)

            with self.subTest(mutation=mutate):
                session, factory = self._session(handler)
                self._unlock_select(session)
                with self.assertRaises(CoreSessionError) as raised:
                    session.start_attachment(
                        SyntheticAttachmentKind.IMAGE_METADATA,
                        SyntheticCompletion.SUCCEED,
                    )
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                self.assertTrue(session._closed)
                self._assert_stopped(factory.process)

        def old_v2(request: dict[str, Any]) -> dict[str, Any]:
            response = _success(request, {"status": {}})
            response["protocol"] = "org.wobbegong.client-core-stdio/v2"
            response["version"] = {"major": 2, "minor": 0}
            return response

        session, factory = self._session(old_v2)
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_composer_room_template_order_and_queued_state_drift_are_terminal(self) -> None:
        def base_result() -> dict[str, Any]:
            return {
                "composer": {
                    "attachments": [
                        _metadata(
                            "synthetic-image-metadata", {"status": "queued"}
                        ),
                        _metadata(
                            "synthetic-document-metadata", {"status": "queued"}
                        ),
                    ],
                    "room": "synthetic-general",
                    "template": "accessibility-check",
                }
            }

        def remove_attachment(value: dict[str, Any]) -> None:
            value["composer"]["attachments"].pop()

        mutations: tuple[Callable[[dict[str, Any]], None], ...] = (
            lambda value: value["composer"].__setitem__(
                "room", "synthetic-diagnostics"
            ),
            lambda value: value["composer"].__setitem__(
                "template", "status-check"
            ),
            remove_attachment,
            lambda value: value["composer"]["attachments"][0].__setitem__(
                "kind", "synthetic-document-metadata"
            ),
            lambda value: value["composer"]["attachments"][0].__setitem__(
                "state",
                {"progress_basis_points": 2_500, "status": "in-progress"},
            ),
        )
        for mutate in mutations:
            def handler(request: dict[str, Any], mutate=mutate) -> dict[str, Any]:
                lifecycle = _lifecycle(request)
                if lifecycle is not None:
                    return lifecycle
                result = base_result()
                mutate(result)
                return _success(request, result)

            with self.subTest(mutation=mutate):
                session, factory = self._session(handler)
                self._unlock_select(session)
                with self.assertRaises(CoreSessionError) as raised:
                    session.composer_preview(
                        ComposerTemplate.ACCESSIBILITY_CHECK,
                        (
                            SyntheticAttachmentKind.IMAGE_METADATA,
                            SyntheticAttachmentKind.DOCUMENT_METADATA,
                        ),
                    )
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                self.assertTrue(session._closed)
                self._assert_stopped(factory.process)

    def test_modeled_errors_are_operation_scoped_and_state_consistent(self) -> None:
        def missing(request: dict[str, Any]) -> dict[str, Any]:
            lifecycle = _lifecycle(request)
            return lifecycle if lifecycle is not None else _error(
                request, "AttachmentRequestRequired"
            )

        session, _factory = self._session(missing)
        try:
            self._unlock_select(session)
            with self.assertRaises(CoreSessionError) as raised:
                session.get_attachment()
            self.assertEqual(raised.exception.code, "AttachmentRequestRequired")
            self.assertFalse(session._closed)
        finally:
            session.close()

        def wrong_scope(request: dict[str, Any]) -> dict[str, Any]:
            lifecycle = _lifecycle(request)
            return lifecycle if lifecycle is not None else _error(
                request, "DuplicateTerminalResult"
            )

        session, factory = self._session(wrong_scope)
        self._unlock_select(session)
        with self.assertRaises(CoreSessionError) as raised:
            session.composer_preview(ComposerTemplate.STATUS_CHECK, ())
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_attachment_errors_cannot_bypass_selected_access_or_active_required(self) -> None:
        cases = (
            ("retry-no-active-capacity", "CapacityExceeded", "retry", True),
            (
                "retry-no-active-not-retryable",
                "RequestNotRetryable",
                "retry",
                True,
            ),
            (
                "missing-selection-required",
                "AttachmentRequestRequired",
                "get",
                False,
            ),
            (
                "locked-required",
                "AttachmentRequestRequired",
                "locked-get",
                True,
            ),
        )
        for name, code, action, select_room in cases:
            def handler(
                request: dict[str, Any], *, code: str = code
            ) -> dict[str, Any]:
                lifecycle = _lifecycle(request)
                return lifecycle if lifecycle is not None else _error(request, code)

            with self.subTest(case=name):
                session, factory = self._session(handler)
                session.create_profile()
                session.approve_second_device()
                session.unlock_profile()
                if select_room:
                    session.select_room(RoomSelector.GENERAL)
                if action == "locked-get":
                    session.lock_profile()
                with self.assertRaises(CoreSessionError) as raised:
                    if action == "retry":
                        session.retry_attachment()
                    else:
                        session.get_attachment()
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                self.assertTrue(session._closed)
                self._assert_stopped(factory.process)

    def test_access_errors_match_retained_lock_and_selection_precedence(self) -> None:
        cases = (
            ("unknown-locked", "unknown", "ProfileLocked", "ProfileLocked", False),
            (
                "unknown-room-required",
                "unknown",
                "RoomSelectionRequired",
                "ProtocolViolation",
                True,
            ),
            ("locked-locked", "locked", "ProfileLocked", "ProfileLocked", False),
            (
                "locked-room-required",
                "locked",
                "RoomSelectionRequired",
                "ProtocolViolation",
                True,
            ),
            (
                "unlocked-empty-locked",
                "unlocked-empty",
                "ProfileLocked",
                "ProtocolViolation",
                True,
            ),
            (
                "unlocked-empty-room-required",
                "unlocked-empty",
                "RoomSelectionRequired",
                "RoomSelectionRequired",
                False,
            ),
            (
                "selected-locked",
                "selected",
                "ProfileLocked",
                "ProtocolViolation",
                True,
            ),
            (
                "selected-room-required",
                "selected",
                "RoomSelectionRequired",
                "ProtocolViolation",
                True,
            ),
        )
        for name, retained, code, expected, terminal in cases:
            def handler(
                request: dict[str, Any], *, code: str = code
            ) -> dict[str, Any]:
                lifecycle = _lifecycle(request)
                return lifecycle if lifecycle is not None else _error(request, code)

            with self.subTest(case=name):
                session, factory = self._session(handler)
                if retained != "unknown":
                    session.create_profile()
                if retained in {"unlocked-empty", "selected"}:
                    session.approve_second_device()
                    session.unlock_profile()
                if retained == "selected":
                    session.select_room(RoomSelector.GENERAL)
                with self.assertRaises(CoreSessionError) as raised:
                    session._call(
                        "composer_preview",
                        {"attachments": [], "template": "status-check"},
                    )
                self.assertEqual(raised.exception.code, expected)
                self.assertEqual(session._closed, terminal)
                if terminal:
                    self._assert_stopped(factory.process)
                else:
                    session.close()

    def test_profile_capacity_is_nonterminal_and_not_attachment_capacity(self) -> None:
        creates = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal creates
            if request["operation"] == "create_profile":
                creates += 1
                if creates == 2:
                    return _error(request, "CapacityExceeded")
            lifecycle = _lifecycle(request)
            if lifecycle is None:
                raise AssertionError(request["operation"])
            return lifecycle

        session, _factory = self._session(handler)
        try:
            self.assertTrue(session.create_profile().profile.locked)
            with self.assertRaises(CoreSessionError) as raised:
                session.create_profile()
            self.assertEqual(raised.exception.code, "CapacityExceeded")
            self.assertFalse(session._capacity_exhausted)
            self.assertFalse(session._closed)
            self.assertTrue(session._profile_locked)
        finally:
            session.close()

    def test_retry_capacity_requires_active_and_dominates_not_retryable(self) -> None:
        retries = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal retries
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] == "start_attachment":
                return _success(
                    request,
                    _attachment_result(
                        "synthetic-image-metadata", {"status": "queued"}
                    ),
                )
            if request["operation"] == "retry_attachment":
                retries += 1
                return _error(
                    request,
                    "CapacityExceeded" if retries == 1 else "RequestNotRetryable",
                )
            raise AssertionError(request["operation"])

        session, factory = self._session(handler)
        self._unlock_select(session)
        session.start_attachment(
            SyntheticAttachmentKind.IMAGE_METADATA,
            SyntheticCompletion.SUCCEED,
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.retry_attachment()
        self.assertEqual(raised.exception.code, "CapacityExceeded")
        self.assertTrue(session._capacity_exhausted)
        self.assertFalse(session._closed)
        with self.assertRaises(CoreSessionError) as raised:
            session.retry_attachment()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_capacity_cannot_override_pending_start_precedence(self) -> None:
        starts = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal starts
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] != "start_attachment":
                raise AssertionError(request["operation"])
            starts += 1
            if starts == 1:
                return _success(
                    request,
                    _attachment_result(
                        "synthetic-image-metadata", {"status": "queued"}
                    ),
                )
            return _error(request, "CapacityExceeded")

        session, factory = self._session(handler)
        self._unlock_select(session)
        session.start_attachment(
            SyntheticAttachmentKind.IMAGE_METADATA,
            SyntheticCompletion.SUCCEED,
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.start_attachment(
                SyntheticAttachmentKind.DOCUMENT_METADATA,
                SyntheticCompletion.SUCCEED,
            )
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_success_cannot_replace_a_retained_pending_request(self) -> None:
        starts = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal starts
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] != "start_attachment":
                raise AssertionError(request["operation"])
            starts += 1
            kind = (
                "synthetic-image-metadata"
                if starts == 1
                else "synthetic-document-metadata"
            )
            return _success(
                request,
                _attachment_result(kind, {"status": "queued"}),
            )

        session, factory = self._session(handler)
        self._unlock_select(session)
        original = session.start_attachment(
            SyntheticAttachmentKind.IMAGE_METADATA,
            SyntheticCompletion.SUCCEED,
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.start_attachment(
                SyntheticAttachmentKind.DOCUMENT_METADATA,
                SyntheticCompletion.SUCCEED,
            )
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertIsNotNone(original)
        self.assertIsNone(session._active_attachment)
        self.assertIsNone(session._selected_room)
        self.assertFalse(session._capacity_exhausted)
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_start_capacity_is_sticky_until_lock_and_blocks_hostile_success(self) -> None:
        starts = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal starts
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] != "start_attachment":
                raise AssertionError(request["operation"])
            starts += 1
            if starts == 1:
                return _error(request, "CapacityExceeded")
            return _success(
                request,
                _attachment_result(
                    "synthetic-image-metadata", {"status": "queued"}
                ),
            )

        session, factory = self._session(handler)
        self._unlock_select(session)
        with self.assertRaises(CoreSessionError) as raised:
            session.start_attachment(
                SyntheticAttachmentKind.IMAGE_METADATA,
                SyntheticCompletion.SUCCEED,
            )
        self.assertEqual(raised.exception.code, "CapacityExceeded")
        self.assertTrue(session._capacity_exhausted)
        self.assertFalse(session._closed)
        with self.assertRaises(CoreSessionError) as raised:
            session.start_attachment(
                SyntheticAttachmentKind.IMAGE_METADATA,
                SyntheticCompletion.SUCCEED,
            )
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self.assertIsNone(session._active_attachment)
        self.assertFalse(session._capacity_exhausted)
        self._assert_stopped(factory.process)

    def test_successful_lock_resets_sticky_capacity(self) -> None:
        starts = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal starts
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] != "start_attachment":
                raise AssertionError(request["operation"])
            starts += 1
            if starts == 1:
                return _error(request, "CapacityExceeded")
            return _success(
                request,
                _attachment_result(
                    "synthetic-document-metadata", {"status": "queued"}
                ),
            )

        session, _factory = self._session(handler)
        try:
            self._unlock_select(session)
            with self.assertRaises(CoreSessionError) as raised:
                session.start_attachment(
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                    SyntheticCompletion.SUCCEED,
                )
            self.assertEqual(raised.exception.code, "CapacityExceeded")
            self.assertTrue(session._capacity_exhausted)
            self.assertTrue(session.lock_profile().profile.locked)
            self.assertIsNone(session._selected_room)
            self.assertFalse(session._capacity_exhausted)
            self.assertFalse(session.unlock_profile().profile.locked)
            session.select_room(RoomSelector.ACCESSIBILITY)
            started = session.start_attachment(
                SyntheticAttachmentKind.DOCUMENT_METADATA,
                SyntheticCompletion.SUCCEED,
            )
            self.assertIs(started.state.status, AttachmentStatus.QUEUED)
            self.assertFalse(session._capacity_exhausted)
            self.assertFalse(session._closed)
        finally:
            session.close()

    def test_retry_capacity_is_sticky_and_blocks_hostile_retry_success(self) -> None:
        advances = 0
        retries = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal advances, retries
            lifecycle = _lifecycle(request)
            if lifecycle is not None:
                return lifecycle
            operation = request["operation"]
            if operation == "start_attachment":
                return _success(
                    request,
                    _attachment_result(
                        "synthetic-document-metadata", {"status": "queued"}
                    ),
                )
            if operation == "advance_attachment":
                advances += 1
                if advances < 4:
                    state = {
                        "progress_basis_points": advances * 2_500,
                        "status": "in-progress",
                    }
                else:
                    state = {
                        "code": "synthetic-transient",
                        "retryable": True,
                        "status": "failed",
                    }
                return _success(
                    request,
                    _attachment_result("synthetic-document-metadata", state),
                )
            if operation == "retry_attachment":
                retries += 1
                if retries == 1:
                    return _error(request, "CapacityExceeded")
                return _success(
                    request,
                    _attachment_result(
                        "synthetic-document-metadata", {"status": "queued"}
                    ),
                )
            raise AssertionError(operation)

        session, factory = self._session(handler)
        self._unlock_select(session)
        session.start_attachment(
            SyntheticAttachmentKind.DOCUMENT_METADATA,
            SyntheticCompletion.RETRYABLE_FAILURE,
        )
        for _ in range(4):
            session.advance_attachment()
        with self.assertRaises(CoreSessionError) as raised:
            session.retry_attachment()
        self.assertEqual(raised.exception.code, "CapacityExceeded")
        self.assertTrue(session._capacity_exhausted)
        self.assertFalse(session._closed)
        with self.assertRaises(CoreSessionError) as raised:
            session.retry_attachment()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self.assertIsNone(session._active_attachment)
        self.assertFalse(session._capacity_exhausted)
        self._assert_stopped(factory.process)

    def test_timeout_and_concurrent_call_are_terminal_or_single_flight(self) -> None:
        session, factory = self._session(lambda _request: None, timeout=0.15)
        first: list[CoreSessionError] = []

        def call() -> None:
            try:
                session.service_status()
            except CoreSessionError as error:
                first.append(error)

        worker = threading.Thread(target=call)
        worker.start()
        deadline = time.monotonic() + 1
        while not session._call_lock.locked() and time.monotonic() < deadline:
            time.sleep(0.001)
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "SessionBusy")
        worker.join(1)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0].code, "CoreTimeout")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)

    def test_oversized_frame_is_terminal(self) -> None:
        session, factory = self._session(
            lambda _request: struct.pack(">I", 65_537)
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_stopped(factory.process)


if __name__ == "__main__":
    unittest.main()
