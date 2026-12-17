"""Bounded tests for the source-only v4 diagnostics projection."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import sys
import threading
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPIKE = ROOT / "clients/linux-gtk4-spike"
if str(SPIKE) not in sys.path:
    sys.path.insert(0, str(SPIKE))
_spec = importlib.util.spec_from_file_location(
    "_wobbegong_diagnostics_protocol_fixture", SPIKE / "tests/test_protocol.py"
)
assert _spec is not None and _spec.loader is not None
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)

from testing.gui_api.gtk_core_v4 import SyntheticDiagnostics, V4StdioCoreSession
from testing.gui_api import gtk_core_v4 as _v4
from testing.gui_api.tests.test_gtk_core_v4 import _Oracle
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.model_v3 import SyntheticAttachmentKind, SyntheticCompletion
from wobbegong_linux_spike.model import RoomSelector


_PREFIX = "wobbegong-client-core-api-diagnostics-v1\n"


def _diagnostic_text(*, pending: int = 0, terminal: int = 0) -> str:
    return (
        _PREFIX
        + "api=1.0\nfixture=synthetic-linux-boundary\nnetwork=absent\n"
        + "stable_projection=false\nplatform_support=false\n"
        + "crypto_economic_moratorium=active\nworkload_safety_moratorium=active\n"
        + "scope=authorized-profile\nactive_profiles=1\nactive_sessions=1\n"
        + f"pending_actions=0\npending_requests={pending}\n"
        + f"terminal_requests={terminal}\n"
    )


class _DiagnosticHandler(_Oracle):
    def __init__(self, text_factory=None, mutate=None):
        super().__init__()
        self.allocations = 0
        # The inherited oracle mutator applies to every operation. Diagnostics
        # mutations must be confined to the export response below.
        self.mutate = None
        self.diagnostic_mutate = mutate
        self.text_factory = text_factory or (lambda handler: _diagnostic_text(
            pending=handler.allocations,
        ))

    def __call__(self, request):
        operation = request["operation"]
        if operation == "export_diagnostics":
            if self.locked:
                response = {
                    "ok": False, "protocol": "org.wobbegong.client-core-stdio/v4",
                    "request_id": request["request_id"],
                    "version": {"major": 4, "minor": 0},
                    "view_generation": self.generation,
                    "error": {"code": "ProfileLocked"},
                }
            else:
                response = {
                    "ok": True, "protocol": "org.wobbegong.client-core-stdio/v4",
                    "request_id": request["request_id"],
                    "version": {"major": 4, "minor": 0},
                    "view_generation": self.generation,
                    "result": {"diagnostics": {
                        "format_version": {"major": 1, "minor": 0},
                        "text": self.text_factory(self),
                    }},
                }
            if self.diagnostic_mutate is not None:
                self.diagnostic_mutate(response)
            self.next_id += 1
            return response
        response = super().__call__(request)
        return response


class DiagnosticsV4Tests(unittest.TestCase):
    def session(self, handler=None):
        handler = _DiagnosticHandler() if handler is None else handler
        factory = _fixture._Factory(handler)
        session = V4StdioCoreSession(
            "/opt/wobbegong/test-core-host", _popen_factory=factory,
        )
        self.addCleanup(session.close)
        return session, handler, factory

    def ready(self, session):
        session.create_profile()
        session.approve_second_device()
        session.unlock_profile()

    def test_locked_and_unlocked_projection_is_frozen_and_redacted(self):
        session, handler, factory = self.session()
        with self.assertRaises(CoreSessionError) as raised:
            session.export_diagnostics()
        self.assertEqual(raised.exception.code, "ProfileLocked")
        self.ready(session)
        result = session.export_diagnostics()
        self.assertIsInstance(result, SyntheticDiagnostics)
        self.assertEqual(result.active_profiles, 1)
        self.assertEqual(result.active_sessions, 1)
        self.assertEqual(result.pending_actions, 0)
        self.assertEqual(result.pending_requests, 0)
        self.assertEqual(result.terminal_requests, 0)
        self.assertEqual(repr(result), "<SyntheticDiagnostics>")
        self.assertNotIn("synthetic-linux", repr(result))
        self.assertEqual(handler.allocations, 0)
        request = factory.process.requests[-1]
        self.assertEqual(request["operation"], "export_diagnostics")
        self.assertEqual(request["arguments"], {})
        self.assertEqual(request["protocol"], "org.wobbegong.client-core-stdio/v4")
        with self.assertRaises((AttributeError, TypeError)):
            result.active_sessions = 2
        self.assertIsNot(result, session.export_diagnostics())

    def test_counts_follow_current_allocation_snapshot(self):
        session, handler, _ = self.session()
        self.ready(session)
        session.select_room(RoomSelector.GENERAL)
        session.start_attachment(SyntheticAttachmentKind.IMAGE_METADATA, SyntheticCompletion.SUCCEED)
        result = session.export_diagnostics()
        self.assertEqual(result.pending_requests + result.terminal_requests, handler.allocations)
        self.assertEqual(result.pending_requests, 1)
        self.assertEqual(result.terminal_requests, 0)

    def test_malformed_export_is_terminal(self):
        mutations = (
            lambda value: value["result"].pop("diagnostics"),
            lambda value: value["result"]["diagnostics"].update(extra=True),
            lambda value: value["result"]["diagnostics"]["format_version"].update(major=2),
            lambda value: value["result"]["diagnostics"]["format_version"].update(minor=True),
            lambda value: value["result"]["diagnostics"].update(text="api=1.0\n"),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text().replace("\n", "\r\n")),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text()[:-1]),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text() + "x"),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text().replace("active_profiles=1", "active_profiles=true")),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text().replace("active_profiles=1", "active_profiles=-1")),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text().replace("active_profiles=1", "active_profiles=01")),
            lambda value: value["result"]["diagnostics"].update(text=_diagnostic_text().replace("fixture=synthetic-linux-boundary", "fixture=é")),
            lambda value: value["result"]["diagnostics"].update(text="x" * 1025),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                handler = _DiagnosticHandler(mutate=mutation)
                session, _, factory = self.session(handler)
                self.ready(session)
                with self.assertRaises(CoreSessionError) as raised:
                    session.export_diagnostics()
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                with self.assertRaises(CoreSessionError) as closed:
                    session.service_status()
                self.assertEqual(closed.exception.code, "SessionClosed")
                factory.process.wait(timeout=1)
                self.assertIsNotNone(factory.process.poll())

    def test_terminal_close_during_decode_cannot_publish_diagnostics(self):
        session, _, factory = self.session()
        self.ready(session)
        original_decode = _v4._decode_diagnostics
        close_entered, release_close = threading.Event(), threading.Event()
        decode_entered, release_decode = threading.Event(), threading.Event()
        close_errors, export_errors = [], []
        original_close = _v4._v2.StdioCoreSession.close
        first_close = True

        def blocked_close():
            nonlocal first_close
            if first_close:
                first_close = False
                close_entered.set()
                if not release_close.wait(2):
                    raise AssertionError("close barrier was not released")
            return original_close(session)

        def guarded_decode(result):
            decode_entered.set()
            if not release_decode.wait(2):
                raise AssertionError("decode barrier was not released")
            return original_decode(result)

        def close_worker():
            try:
                session.close()
            except BaseException as error:
                close_errors.append(error)

        def export_worker():
            try:
                session.export_diagnostics()
            except BaseException as error:
                export_errors.append(error)

        with mock.patch.object(_v4._v2.StdioCoreSession, "close", side_effect=blocked_close):
            with mock.patch.object(_v4, "_decode_diagnostics", side_effect=guarded_decode):
                closer = threading.Thread(target=close_worker, daemon=True)
                exporter = threading.Thread(target=export_worker, daemon=True)
                try:
                    exporter.start()
                    self.assertTrue(decode_entered.wait(1))
                    closer.start()
                    self.assertTrue(close_entered.wait(1))
                    self.assertTrue(session._v3_terminal)
                    self.assertFalse(session._closed)
                    release_decode.set()
                    exporter.join(1)
                    self.assertFalse(exporter.is_alive())
                    self.assertEqual(len(export_errors), 1)
                    self.assertIsInstance(export_errors[0], CoreSessionError)
                    self.assertEqual(export_errors[0].code, "SessionClosed")
                finally:
                    # Release and join before removing the patches, including
                    # failures before the second worker could be started.
                    release_decode.set()
                    release_close.set()
                    for worker in (exporter, closer):
                        if worker.ident is not None:
                            worker.join(2)
                        self.assertFalse(worker.is_alive())
        self.assertEqual(close_errors, [])
        factory.process.wait(timeout=1)
        self.assertIsNotNone(factory.process.poll())

    def test_forged_lock_and_unexpected_errors_are_terminal(self):
        valid_result = {"diagnostics": {
            "format_version": {"major": 1, "minor": 0},
            "text": _diagnostic_text(),
        }}

        def forged_success(response):
            response.pop("error", None)
            response.update(ok=True, result=valid_result)

        session, _, _ = self.session(_DiagnosticHandler(mutate=forged_success))
        with self.assertRaises(CoreSessionError) as raised:
            session.export_diagnostics()
        self.assertEqual(raised.exception.code, "ProtocolViolation")

        def unknown_error(response):
            response.pop("result", None)
            response.update(ok=False, error={"code": "UnexpectedDiagnosticError"})

        session, _, _ = self.session(_DiagnosticHandler(mutate=unknown_error))
        self.ready(session)
        with self.assertRaises(CoreSessionError) as raised:
            session.export_diagnostics()
        self.assertEqual(raised.exception.code, "ProtocolViolation")

        def spurious_locked(response):
            response.pop("result", None)
            response.update(ok=False, error={"code": "ProfileLocked"})

        session, _, _ = self.session(_DiagnosticHandler(mutate=spurious_locked))
        self.ready(session)
        with self.assertRaises(CoreSessionError) as raised:
            session.export_diagnostics()
        self.assertEqual(raised.exception.code, "ProtocolViolation")

    def test_export_rejects_allocation_count_mismatch(self):
        handler = _DiagnosticHandler(text_factory=lambda _: _diagnostic_text())
        session, _, _ = self.session(handler)
        self.ready(session)
        session.select_room(RoomSelector.GENERAL)
        session.start_attachment(SyntheticAttachmentKind.IMAGE_METADATA,
                                 SyntheticCompletion.SUCCEED)
        with self.assertRaises(CoreSessionError) as raised:
            session.export_diagnostics()
        self.assertEqual(raised.exception.code, "ProtocolViolation")


@unittest.skipUnless(os.environ.get("WOBBEGONG_RESPONSE_CORE_HOST"),
                     "explicit feature-host path required")
class DiagnosticsV4RealHostTests(unittest.TestCase):
    @staticmethod
    def host_path() -> str:
        path = Path(os.environ["WOBBEGONG_RESPONSE_CORE_HOST"])
        if not path.is_absolute() or not path.is_file():
            raise AssertionError("WOBBEGONG_RESPONSE_CORE_HOST must be an existing absolute file")
        return str(path)

    def test_actual_diagnostics_lock_room_progress_and_reset(self):
        with V4StdioCoreSession(self.host_path(), call_timeout_seconds=3.0) as session:
            with self.assertRaises(CoreSessionError) as raised:
                session.export_diagnostics()
            self.assertEqual(raised.exception.code, "ProfileLocked")

            DiagnosticsV4Tests.ready(self, session)
            initial = session.export_diagnostics()
            self.assertEqual((initial.active_profiles, initial.active_sessions,
                              initial.pending_actions), (1, 1, 0))
            self.assertEqual(initial.pending_requests + initial.terminal_requests, 0)

            session.select_room(RoomSelector.GENERAL)
            session.start_attachment(SyntheticAttachmentKind.IMAGE_METADATA,
                                     SyntheticCompletion.SUCCEED)
            pending = session.export_diagnostics()
            self.assertEqual(pending.pending_requests + pending.terminal_requests, 1)
            for _ in range(3):
                session.advance_attachment()
                progress = session.export_diagnostics()
                self.assertEqual(progress.pending_requests + progress.terminal_requests, 1)
            ready = session.advance_attachment()
            self.assertEqual(ready.state.status.value, "ready")
            terminal = session.export_diagnostics()
            self.assertEqual(terminal.pending_requests + terminal.terminal_requests, 1)
            self.assertEqual(terminal.terminal_requests, 1)

            session.select_room(RoomSelector.ACCESSIBILITY)
            switched = session.export_diagnostics()
            self.assertEqual(switched.pending_requests + switched.terminal_requests, 1)

            session.lock_profile()
            with self.assertRaises(CoreSessionError) as raised:
                session.export_diagnostics()
            self.assertEqual(raised.exception.code, "ProfileLocked")
            session.unlock_profile()
            reset = session.export_diagnostics()
            self.assertEqual((reset.pending_requests, reset.terminal_requests), (0, 0))



class DiagnosticsV3IsolationTests(unittest.TestCase):
    def test_v3_session_does_not_expose_diagnostics_export(self):
        from wobbegong_linux_spike.core_session_v3 import V3StdioCoreSession
        self.assertFalse(hasattr(V3StdioCoreSession, "export_diagnostics"))
