from __future__ import annotations

import unittest
from unittest import mock

try:
    from scripts import native_secret_service_fixture as fixture
except ImportError:  # pragma: no cover - platform dependency
    fixture = None


@unittest.skipUnless(fixture is not None, "fixture dependencies unavailable")
class CrashBarrierTests(unittest.TestCase):
    def test_all_fixed_sequences_reach_one_pending_reply(self) -> None:
        expected_sequences = {
            "create-stored": ("create-before", "create-after"),
            "create-ready-before": ("create-before", "create-after", "write-before"),
            "create-ready-after": ("create-before", "create-after", "write-before", "write-after"),
            "create-commit-before": ("create-before", "create-after", "write-before", "write-after", "write-before"),
            "create-commit-after": ("create-before", "create-after", "write-before", "write-after", "write-before", "write-after"),
            "resume-commit-before": ("write-before",),
            "resume-commit-after": ("write-before", "write-after"),
        }
        self.assertEqual(set(fixture.CrashBarrier.SEQUENCES), set(expected_sequences))
        for name, sequence in expected_sequences.items():
            barrier = fixture.CrashBarrier()
            generation = barrier.arm(name)
            self.assertEqual(generation, 1)
            callback = object()
            for position, event in enumerate(sequence):
                held = barrier.step(event, "caller", callback)
                self.assertEqual(held, position + 1 == len(sequence), name)
            self.assertEqual(barrier.state(generation), 2)
            self.assertIs(barrier.pending[1], callback)

    def test_invalid_and_out_of_order_events_are_refused(self) -> None:
        barrier = fixture.CrashBarrier()
        with self.assertRaises(fixture.Refused):
            barrier.arm("unknown")
        barrier.arm("create-stored")
        with self.assertRaises(fixture.Refused):
            barrier.step("create-after", "caller", object())
        with self.assertRaises(fixture.Refused):
            barrier.step("create-before", "", object())
        self.assertFalse(barrier.step("create-before", "caller", object()))

    def test_active_barrier_rejects_rearm_and_extra_events(self) -> None:
        barrier = fixture.CrashBarrier()
        generation = barrier.arm("resume-commit-after")
        self.assertFalse(barrier.step("write-before", "caller", object()))
        with self.assertRaises(fixture.Refused):
            barrier.arm("write-after")
        self.assertTrue(barrier.step("write-after", "caller", object()))
        with self.assertRaises(fixture.Refused):
            barrier.step("write-after", "caller", object())
        self.assertEqual(barrier.state(generation), 2)

    def test_stale_generation_and_generation_bound_are_refused(self) -> None:
        barrier = fixture.CrashBarrier()
        generation = barrier.arm("create-stored")
        with self.assertRaises(fixture.Refused):
            barrier.state(generation + 1)
        with self.assertRaises(fixture.Refused):
            barrier.reset(generation + 1)
        self.assertFalse(barrier.step("create-before", "caller", object()))
        barrier.disconnected("unrelated")
        self.assertEqual(barrier.state(generation), 1)
        self.assertTrue(barrier.step("create-after", "caller", object()))
        barrier.disconnected("caller")
        barrier.reset(generation)
        for _ in range(31):
            barrier.arm("create-stored")
            generation = barrier.generation
            barrier.step("create-before", "caller", object())
            barrier.step("create-after", "caller", object())
            barrier.disconnected("caller")
            barrier.reset(generation)
        self.assertEqual(barrier.generation, 32)
        with self.assertRaises(fixture.Refused):
            barrier.arm("create-stored")

    def test_reset_refuses_while_unique_caller_still_holds_reply(self) -> None:
        barrier = fixture.CrashBarrier()
        generation = barrier.arm("create-stored")
        barrier.step("create-before", "caller-a", object())
        barrier.step("create-after", "caller-a", object())
        with self.assertRaises(fixture.Refused):
            barrier.reset(generation)
        barrier.disconnected("caller-b")
        with self.assertRaises(fixture.Refused):
            barrier.reset(generation)
        barrier.disconnected("caller-a")
        barrier.reset(generation)
        self.assertFalse(barrier.active)

    def test_reset_discards_callback_without_replaying_it(self) -> None:
        calls = []
        callback = lambda error: calls.append(error)
        barrier = fixture.CrashBarrier()
        generation = barrier.arm("create-stored")
        barrier.step("create-before", "caller", callback)
        barrier.step("create-after", "caller", callback)
        barrier.disconnected("caller")
        barrier.reset(generation)
        self.assertEqual(calls, [])
        self.assertIsNone(barrier.pending)

    def test_set_secret_normal_and_barrier_preserve_reply_and_content_rules(self) -> None:
        service = mock_service()
        item = object.__new__(fixture.StoredItem)
        item.service, item.path, item.content = service, "/item", b"old"
        service.decrypt.return_value = b"new"
        replies, failures = [], []
        fixture.StoredItem.SetSecret(item, ("/session", b"iv", b"sealed", "application/octet-stream"),
                                     lambda: replies.append("reply"), lambda error: failures.append(error), sender="caller")
        self.assertEqual(item.content, b"new")
        self.assertEqual(replies, ["reply"])
        self.assertEqual(failures, [])

        service.barrier = fixture.CrashBarrier()
        service.barrier.arm("resume-commit-before")
        item.content = b"old"
        fixture.StoredItem.SetSecret(item, ("/session", b"iv", b"sealed", "application/octet-stream"),
                                     lambda: replies.append("held"), lambda error: failures.append(error), sender="caller")
        self.assertEqual(item.content, b"old")
        self.assertEqual(replies, ["reply"])
        service.barrier.disconnected("caller")
        service.barrier.reset(1)
        self.assertEqual(replies, ["reply"])

        service.barrier = fixture.CrashBarrier()
        service.barrier.arm("resume-commit-after")
        item.content = b"old"
        fixture.StoredItem.SetSecret(item, ("/session", b"iv", b"sealed", "application/octet-stream"),
                                     lambda: replies.append("held-after"), lambda error: failures.append(error), sender="caller")
        self.assertEqual(item.content, b"new")
        self.assertEqual(replies, ["reply"])
        service.barrier.disconnected("caller")
        service.barrier.reset(1)
        self.assertEqual(replies, ["reply"])

    def test_create_item_stores_content_but_barrier_withholds_reply(self) -> None:
        service = mock_service()
        collection = object.__new__(fixture.Collection)
        collection.service = service
        service.items, service.counter = {}, 0
        service.decrypt.return_value = b"payload"
        stored = []
        with unittest.mock.patch.object(fixture, "StoredItem", side_effect=lambda *args: stored.append(args) or args):
            service.barrier.arm("create-stored")
            replies, failures = [], []
            fixture.Collection.CreateItem(collection, {fixture.ITEM + ".Attributes": {"kind": "synthetic"}},
                                          ("/session", b"iv", b"sealed", "application/octet-stream"), False,
                                          lambda *args: replies.append(args), lambda error: failures.append(error), sender="caller")
            self.assertEqual(len(service.items), 1)
            self.assertEqual(len(stored), 1)
            self.assertEqual(stored[0][2], {"kind": "synthetic"})
            self.assertEqual(stored[0][3], b"payload")
            self.assertEqual(replies, [])
            service.barrier.disconnected("caller")
            service.barrier.reset(1)
            self.assertEqual(replies, [])

    def test_active_barrier_blocks_mode_and_owner_mutations(self) -> None:
        service = mock_service()
        service.barrier.arm("create-stored")
        with self.assertRaises(fixture.Refused):
            fixture.Service.SetMode(service, "locked")
        self.assertEqual(service.mode, "normal")
        with mock.patch.object(fixture.dbus.bus, "BusConnection") as connection:
            with self.assertRaises(fixture.Refused):
                fixture.Service.RotateOwner(service)
            connection.assert_not_called()

    def test_arm_refuses_non_normal_mode_or_pending_write(self) -> None:
        service = mock_service()
        service.mode = "locked"
        with self.assertRaises(fixture.Refused):
            fixture.Service.ArmCrashBarrier(service, "create-stored")
        service.mode, service.pending = "normal", [object()]
        with self.assertRaises(fixture.Refused):
            fixture.Service.ArmCrashBarrier(service, "create-stored")

    def test_missing_sender_and_repeated_completion_are_refused(self) -> None:
        barrier = fixture.CrashBarrier()
        barrier.arm("create-stored")
        with self.assertRaises(fixture.Refused):
            barrier.step("create-before", None, object())
        barrier.step("create-before", "caller", object())
        barrier.step("create-after", "caller", object())
        with self.assertRaises(fixture.Refused):
            barrier.step("create-after", "caller", object())

    def test_normal_create_and_inactive_events_reply_without_arming(self) -> None:
        service = mock_service()
        collection = object.__new__(fixture.Collection)
        collection.service = service
        reply, failure = mock.Mock(), mock.Mock()
        with mock.patch.object(fixture, "StoredItem", return_value=mock.sentinel.item) as item:
            fixture.Collection.CreateItem(collection, {fixture.ITEM + ".Attributes": {"kind": "synthetic"}},
                mock.sentinel.secret, False, reply, failure, sender="caller")
        service.decrypt.assert_called_once_with(mock.sentinel.secret, "caller")
        item.assert_called_once_with(service, fixture.COLL + "/item1", {"kind": "synthetic"}, b"payload")
        reply.assert_called_once_with(fixture.COLL + "/item1", "/")
        failure.assert_not_called()
        self.assertEqual(service.items, {fixture.COLL + "/item1": mock.sentinel.item})
        self.assertFalse(service.barrier.active)
        self.assertEqual(service.barrier.generation, 0)


def mock_service():
    service = object.__new__(fixture.Service)
    service.bus = mock.Mock()
    service.sessions, service.items = {}, {}
    service.counter, service.mode = 0, "normal"
    service.pending, service.generations = [], []
    service.barrier = fixture.CrashBarrier()
    service.late_write = fixture.LateWrite()
    service.decrypt = mock.Mock(return_value=b"payload")
    return service

if __name__ == "__main__":
    unittest.main()
