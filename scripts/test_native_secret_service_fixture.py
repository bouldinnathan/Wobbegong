from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

try:
    from scripts import native_secret_service_fixture as fixture
except ImportError:  # pragma: no cover - platform dependency
    fixture = None


@unittest.skipUnless(fixture is not None, "fixture dependencies unavailable")
class NativeSecretServiceFixtureCryptoTests(unittest.TestCase):
    def test_prime_is_1024_bits(self) -> None:
        self.assertEqual(fixture.PRIME.bit_length(), 1024)

    def test_dh_material_matches_for_deterministic_private_values(self) -> None:
        first, second = 17, 29
        public_first, key_first = fixture.session_material((pow(2, second, fixture.PRIME)).to_bytes(128, "big"), first)
        public_second, key_second = fixture.session_material((pow(2, first, fixture.PRIME)).to_bytes(128, "big"), second)
        self.assertEqual(public_first, pow(2, first, fixture.PRIME).to_bytes(128, "big"))
        self.assertEqual(public_second, pow(2, second, fixture.PRIME).to_bytes(128, "big"))
        self.assertEqual(key_first, key_second)

    def test_dh_rejects_invalid_peers(self) -> None:
        for peer in (b"", b"\x00" * 128, b"\x00" * 127 + b"\x01", (fixture.PRIME - 1).to_bytes(128, "big"), b"\x02" * 129):
            with self.assertRaises(Exception):
                fixture.session_material(peer, 7)

    def test_aes_pkcs7_roundtrips_boundaries(self) -> None:
        key = b"k" * 16
        for length in (0, 1, 16, 257, 4096):
            plain = bytes([length % 251]) * length
            iv, ciphertext = fixture.seal(key, plain)
            self.assertEqual(fixture.open_secret(key, iv, ciphertext), plain)

    def test_aes_rejects_oversize_and_malformed_inputs(self) -> None:
        key = b"k" * 16
        with self.assertRaises(Exception):
            fixture.seal(key, b"x" * 4097)
        for iv, ciphertext in ((b"", b"x" * 16), (b"x" * 15, b"x" * 16), (b"x" * 16, b""), (b"x" * 16, b"x" * 15), (b"x" * 16, b"x" * 4113)):
            with self.assertRaises(Exception):
                fixture.open_secret(key, iv, ciphertext)


@unittest.skipUnless(fixture is not None, "fixture dependencies unavailable")
class NativeSecretServiceFixtureLateWriteTests(unittest.TestCase):
    def item(self):
        item = mock.Mock(path="/public/synthetic", content=b"before")
        item.service.items = {item.path: item}
        return item

    def test_exact_accepted_write_survives_disconnect_without_reply_or_substitution(self):
        late = fixture.LateWrite()
        item, failure = self.item(), mock.Mock()
        generation = late.arm()
        self.assertEqual(late.state(generation), 1)
        self.assertTrue(late.capture(item, b"accepted", ":1.7", failure))
        self.assertEqual(late.state(generation), 2)
        self.assertEqual(item.content, b"before")
        self.assertFalse(late.capture(self.item(), b"replacement", ":1.8", mock.Mock()))
        with self.assertRaises(fixture.Refused):
            late.release(generation)
        late.disconnected(":1.8")
        self.assertEqual(late.state(generation), 2)
        late.disconnected(":1.7")
        self.assertEqual(late.state(generation), 3)
        late.release(generation)
        self.assertEqual(item.content, b"accepted")
        self.assertEqual(late.state(generation), 4)
        self.assertIsNone(late.pending)
        self.assertFalse(late.active)
        failure.assert_not_called()
        with self.assertRaises(fixture.Refused):
            late.release(generation)

    def test_generation_and_32_operation_bound_never_reuse_or_overwrite(self):
        late = fixture.LateWrite()
        for expected in range(1, 33):
            generation = late.arm()
            self.assertEqual(generation, expected)
            with self.assertRaises(fixture.Refused):
                late.arm()
            item = self.item()
            self.assertTrue(late.capture(item, b"exact", ":1.7", mock.Mock()))
            late.disconnected(":1.7")
            for wrong in (0, generation - 1, generation + 1):
                with self.assertRaises(fixture.Refused):
                    late.release(wrong)
            self.assertEqual(item.content, b"before")
            late.release(generation)
        with self.assertRaises(fixture.Refused):
            late.arm()
        self.assertEqual(late.generation, 32)

    def test_bound_and_missing_sender_refuse_before_retention(self):
        late = fixture.LateWrite()
        generation = late.arm()
        for plain, sender in ((b"x" * 4097, ":1.7"), (b"x", None), (b"x", "")):
            with self.assertRaises(fixture.Refused):
                late.capture(self.item(), plain, sender, mock.Mock())
            self.assertIsNone(late.pending)
            self.assertEqual(late.state(generation), 1)
        item = self.item()
        self.assertTrue(late.capture(item, b"x" * 4096, ":1.7", mock.Mock()))
        late.disconnected(":1.7")
        late.release(generation)
        self.assertEqual(len(item.content), 4096)

    def test_removed_or_replaced_item_never_receives_retained_write(self):
        for replaced in (False, True):
            late, item = fixture.LateWrite(), self.item()
            generation = late.arm()
            late.capture(item, b"accepted", ":1.7", mock.Mock())
            late.disconnected(":1.7")
            item.service.items = {item.path: self.item()} if replaced else {}
            with self.assertRaises(fixture.Refused):
                late.release(generation)
            self.assertEqual(item.content, b"before")
            self.assertEqual(late.state(generation), 3)

    def test_service_controls_exclude_other_modes_and_crash_barriers(self):
        with mock.patch.object(fixture.dbus.service.Object, "__init__", return_value=None):
            service = fixture.Service(mock.Mock())
        for mode, pending, barrier in (("locked", [], False), ("normal", [1], False),
                                        ("normal", [], True)):
            service.mode, service.pending = mode, pending
            service.barrier = mock.Mock(active=barrier)
            with self.assertRaises(fixture.Refused):
                fixture.Service.ArmLateWrite(service)
        service.mode, service.pending, service.barrier = "normal", [], fixture.CrashBarrier()
        generation = fixture.Service.ArmLateWrite(service)
        self.assertEqual(fixture.Service.LateWriteState(service, generation), 1)
        for action in (lambda: fixture.Service.SetMode(service, "normal"),
                       lambda: fixture.Service.ArmCrashBarrier(service, "create-stored"),
                       lambda: fixture.Service.RotateOwner(service)):
            with self.assertRaises(fixture.Refused):
                action()


@unittest.skipUnless(fixture is not None, "fixture dependencies unavailable")
class NativeSecretServiceFixtureRotationTests(unittest.TestCase):
    def service(self):
        service = object.__new__(fixture.Service)
        service.bus = mock.Mock()
        service.sessions = {"/session/old": mock.sentinel.session}
        service.items = {
            "/org/freedesktop/secrets/collection/item1": fixture.StoredItem(
                service, "/org/freedesktop/secrets/collection/item1",
                {"application": "synthetic"}, b"synthetic-content"
            )
        }
        service.counter = 7
        service.mode = "normal"
        service.pending = []
        service.barrier = fixture.CrashBarrier()
        service.late_write = fixture.LateWrite()
        service.generations = []
        service.capacity_observations = None
        return service

    def test_rotation_refuses_invalid_lineage_before_opening_bus(self) -> None:
        for mode, pending, generations in (
            ("locked", [], [(mock.sentinel.name, mock.sentinel.service)]),
            ("normal", [mock.sentinel.write], [(mock.sentinel.name, mock.sentinel.service)]),
            ("normal", [], []),
            ("normal", [], [(mock.sentinel.name, mock.sentinel.other)]),
        ):
            service = self.service()
            service.mode, service.pending, service.generations = mode, pending, generations
            with mock.patch.object(fixture.dbus.bus, "BusConnection") as connection:
                with self.assertRaises(fixture.Refused):
                    fixture.Service.RotateOwner(service)
            connection.assert_not_called()

    def test_rotation_refuses_after_three_generations_before_opening_bus(self) -> None:
        service = self.service()
        service.generations = [(mock.sentinel.name, service)] * 4
        with mock.patch.object(fixture.dbus.bus, "BusConnection") as connection:
            with self.assertRaises(fixture.Refused):
                fixture.Service.RotateOwner(service)
        connection.assert_not_called()

    def test_rotation_releases_old_name_and_copies_items_but_not_sessions(self) -> None:
        service = self.service()
        old_name = mock.sentinel.old_name
        service.generations = [(old_name, service)]
        service.capacity_observations = mock.sentinel.capacity_observations
        replacement_bus = mock.Mock()
        replacement_bus.close = mock.Mock()
        replacement_name = mock.sentinel.replacement_name
        service.bus.release_name.return_value = fixture.dbus.bus.RELEASE_NAME_REPLY_RELEASED
        rotate_owner = fixture.Service.RotateOwner
        service_type = fixture.Service
        stored_item_type = fixture.StoredItem
        replacements = []
        def replacement_factory(bus):
            replacement = object.__new__(service_type)
            replacement.bus, replacement.sessions, replacement.items = bus, {}, {}
            replacement.counter, replacement.mode = 0, "normal"
            replacement.pending, replacement.generations = [], []
            replacement.barrier = fixture.CrashBarrier()
            replacement.late_write = fixture.LateWrite()
            replacement.capacity_observations = None
            replacements.append(replacement)
            return replacement
        with mock.patch.dict(fixture.os.environ, {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/synthetic"}), \
                mock.patch.object(fixture.dbus.bus, "BusConnection", return_value=replacement_bus) as connection, \
                mock.patch.object(fixture.dbus.service, "BusName", return_value=replacement_name) as bus_name, \
                mock.patch.object(fixture, "Service", side_effect=replacement_factory), \
                mock.patch.object(fixture, "StoredItem", side_effect=lambda *args: mock.Mock(service=args[0], path=args[1], attrs=args[2], content=args[3])):
            rotate_owner(service)
        connection.assert_called_once_with("unix:path=/synthetic")
        service.bus.release_name.assert_called_once_with("org.freedesktop.secrets")
        bus_name.assert_called_once()
        replacement = replacements[0]
        self.assertIsNot(replacement, service)
        self.assertIs(replacement.bus, replacement_bus)
        self.assertEqual(replacement.counter, 7)
        self.assertEqual(replacement.items["/org/freedesktop/secrets/collection/item1"].attrs, {"application": "synthetic"})
        self.assertEqual(replacement.items["/org/freedesktop/secrets/collection/item1"].content, b"synthetic-content")
        self.assertEqual(replacement.sessions, {})
        self.assertIs(replacement.generations, service.generations)
        self.assertEqual(len(service.generations), 2)
        self.assertIs(service.generations[-1][0], replacement_name)
        self.assertIs(replacement.capacity_observations, service.capacity_observations)


@unittest.skipUnless(fixture is not None, "fixture dependencies unavailable")
class NativeSecretServiceFixtureCapacityTests(unittest.TestCase):
    records = {
        "ITEMS": ("fixture-capacity-items.ready", b"fixture-capacity-items-v1\n"),
        "SESSIONS": ("fixture-capacity-sessions.ready", b"fixture-capacity-sessions-v1\n"),
        "PENDING": ("fixture-capacity-pending.ready", b"fixture-capacity-pending-v1\n"),
    }

    def service(self):
        service = object.__new__(fixture.Service)
        service.bus = mock.Mock()
        service.sessions, service.items, service.pending = {}, {}, []
        service.counter, service.mode = 0, "normal"
        service.barrier = fixture.CrashBarrier()
        service.late_write = fixture.LateWrite()
        service.generations = []
        service.capacity_observations = None
        service.decrypt = mock.Mock(return_value=b"public synthetic fixture")
        return service

    def collection(self, service):
        collection = object.__new__(fixture.Collection)
        collection.service = service
        return collection

    def assert_record(self, root, kind):
        name, payload = self.records[kind]
        path = root / name
        metadata = path.lstat()
        self.assertTrue(stat.S_ISREG(metadata.st_mode))
        self.assertEqual(metadata.st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o600)
        self.assertEqual(metadata.st_nlink, 1)
        self.assertEqual(path.read_bytes(), payload)

    def assert_refusal(self, action, message):
        with self.assertRaises(fixture.Refused) as caught:
            action()
        self.assertEqual(caught.exception.get_dbus_message(), message)

    def test_capacity_records_are_exact_private_and_attempted_once_per_kind(self):
        self.assertEqual(fixture.CapacityObservations.RECORDS, self.records)
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            observations = fixture.CapacityObservations(root)
            for kind in self.records:
                with mock.patch.object(fixture.os, "open", wraps=os.open) as opened:
                    observations.observe(kind)
                    attempts = opened.call_count
                    self.assertGreater(attempts, 0)
                    observations.observe(kind)
                    self.assertEqual(opened.call_count, attempts)
                self.assert_record(root, kind)
            self.assertEqual({path.name for path in root.iterdir()},
                             {name for name, _ in self.records.values()})

    def test_unknown_capacity_kind_refuses_without_values_output_or_files(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            observations = fixture.CapacityObservations(root)
            messages = set()
            for kind in ("", "items", "ITEMS\n", "public-fixture-value\nRUN_OK", "../public-fixture",
                         None, True, b"ITEMS", [], {}):
                with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                    with self.assertRaises(ValueError) as caught:
                        observations.observe(kind)
                messages.add(str(caught.exception))
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "")
            self.assertEqual(messages, {"invalid capacity observation kind"})
            self.assertEqual(list(root.iterdir()), [])
            observations.observe("ITEMS")
            self.assert_record(root, "ITEMS")

    def test_capacity_constructor_refuses_nonprivate_noncanonical_or_linked_roots(self):
        with tempfile.TemporaryDirectory() as value:
            parent = Path(value)
            root = parent / "tests"
            root.mkdir(mode=0o700)
            link = parent / "linked-tests"
            link.symlink_to(root, target_is_directory=True)
            file = parent / "not-directory"
            file.write_bytes(b"public fixture")
            for invalid in (Path(os.path.relpath(root)), file, link, root / ".." / "tests"):
                with self.subTest(shape=invalid.name), self.assertRaises(ValueError):
                    fixture.CapacityObservations(invalid)
            with self.assertRaises(OSError):
                fixture.CapacityObservations(parent / "missing")
            for mode in (0o755, 0o770, 0o1700):
                root.chmod(mode)
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    fixture.CapacityObservations(root)
            root.chmod(0o700)
            with mock.patch.object(fixture.os, "getuid", return_value=os.getuid() + 1):
                with self.assertRaises(ValueError):
                    fixture.CapacityObservations(root)
            observations = fixture.CapacityObservations(root)
            observations.observe("ITEMS")
            self.assert_record(root, "ITEMS")

    def test_capacity_observation_never_replaces_preexisting_files_links_or_fifo(self):
        name, _ = self.records["ITEMS"]
        for shape in ("file", "symlink", "dangling", "hardlink", "directory", "fifo"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                path = root / name
                target = root / "public-target"
                if shape in ("file", "hardlink"):
                    path.write_bytes(b"public fixture must survive")
                    path.chmod(0o600)
                    if shape == "hardlink":
                        target.hardlink_to(path)
                elif shape in ("symlink", "dangling"):
                    if shape == "symlink":
                        target.write_bytes(b"public fixture must survive")
                    path.symlink_to(target)
                elif shape == "directory":
                    path.mkdir(mode=0o700)
                else:
                    os.mkfifo(path, 0o600)
                before = path.lstat()
                observations = fixture.CapacityObservations(root)
                real_open = os.open

                def exclusive_open(candidate, flags, *args, **kwargs):
                    if flags & os.O_CREAT:
                        self.assertTrue(flags & os.O_EXCL)
                        self.assertTrue(flags & os.O_NOFOLLOW)
                    return real_open(candidate, flags, *args, **kwargs)

                with mock.patch.object(fixture.os, "open", side_effect=exclusive_open) as opened:
                    observations.observe("ITEMS")
                    attempts = opened.call_count
                    observations.observe("ITEMS")
                    self.assertEqual(opened.call_count, attempts)
                after = path.lstat()
                self.assertEqual((before.st_dev, before.st_ino, before.st_mode, before.st_size),
                                 (after.st_dev, after.st_ino, after.st_mode, after.st_size))
                if shape in ("file", "hardlink"):
                    self.assertEqual(path.read_bytes(), b"public fixture must survive")
                if shape == "symlink":
                    self.assertEqual(target.read_bytes(), b"public fixture must survive")
                if shape == "dangling":
                    self.assertFalse(target.exists())

    def test_capacity_root_substitution_or_permissions_before_observe_writes_nowhere_and_is_not_retried(self):
        for shape in ("replacement", "symlink", "permissions"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as value:
                parent = Path(value)
                root, held = parent / "tests", parent / "original-tests"
                root.mkdir(mode=0o700)
                observations = fixture.CapacityObservations(root)
                if shape == "permissions":
                    root.chmod(0o755)
                else:
                    root.rename(held)
                    if shape == "replacement":
                        root.mkdir(mode=0o700)
                    else:
                        root.symlink_to(held, target_is_directory=True)
                observations.observe("ITEMS")
                self.assertFalse((root / self.records["ITEMS"][0]).exists())
                self.assertFalse((held / self.records["ITEMS"][0]).exists())
                if shape == "permissions":
                    root.chmod(0o700)
                else:
                    if shape == "replacement":
                        root.rmdir()
                    else:
                        root.unlink()
                    held.rename(root)
                with mock.patch.object(fixture.os, "open") as opened:
                    observations.observe("ITEMS")
                    opened.assert_not_called()
                observations.observe("SESSIONS")
                self.assert_record(root, "SESSIONS")
                self.assertFalse((root / self.records["ITEMS"][0]).exists())

    def test_capacity_file_creation_stays_anchored_after_verified_directory_is_renamed(self):
        with tempfile.TemporaryDirectory() as value:
            parent = Path(value)
            root, held = parent / "tests", parent / "original-tests"
            root.mkdir(mode=0o700)
            identity = root.stat()
            observations = fixture.CapacityObservations(root)
            real_open = os.open
            substituted = False

            def replace_before_create(candidate, flags, *args, **kwargs):
                nonlocal substituted
                if flags & os.O_CREAT:
                    self.assertFalse(substituted)
                    substituted = True
                    self.assertEqual(candidate, self.records["ITEMS"][0])
                    self.assertIn("dir_fd", kwargs)
                    opened = os.fstat(kwargs["dir_fd"])
                    self.assertEqual((opened.st_dev, opened.st_ino), (identity.st_dev, identity.st_ino))
                    root.rename(held)
                    root.mkdir(mode=0o700)
                    self.assertTrue(flags & os.O_EXCL)
                    self.assertTrue(flags & os.O_NOFOLLOW)
                return real_open(candidate, flags, *args, **kwargs)

            with mock.patch.object(fixture.os, "open", side_effect=replace_before_create):
                observations.observe("ITEMS")
            self.assertTrue(substituted)
            self.assert_record(held, "ITEMS")
            self.assertEqual(list(root.iterdir()), [])
            with mock.patch.object(fixture.os, "open") as opened:
                observations.observe("ITEMS")
                opened.assert_not_called()

    def test_capacity_fsync_error_is_silent_and_does_not_reopen_or_retry(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            observations = fixture.CapacityObservations(root)
            with mock.patch.object(fixture.os, "fsync", side_effect=OSError("public-fixture-error\nRUN_OK")) as synced, \
                 redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                observations.observe("ITEMS")
            synced.assert_called_once()
            with mock.patch.object(fixture.os, "open") as opened:
                observations.observe("ITEMS")
                opened.assert_not_called()
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")

    def test_failed_capacity_write_is_silent_and_not_retried(self):
        for kind in self.records:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                observations = fixture.CapacityObservations(root)
                with mock.patch.object(fixture.os, "open", side_effect=OSError("public-fixture-error\nRUN_OK")) as opened, \
                     redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                    observations.observe(kind)
                    attempts = opened.call_count
                    self.assertGreater(attempts, 0)
                    observations.observe(kind)
                    self.assertEqual(opened.call_count, attempts)
                observations.observe(kind)
                self.assertFalse((root / self.records[kind][0]).exists())
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "")

    def test_service_observation_is_optional_and_forwards_only_the_fixed_kind(self):
        with mock.patch.object(fixture.dbus.service.Object, "__init__", return_value=None):
            service = fixture.Service(mock.Mock())
        self.assertIsNone(service.capacity_observations)
        fixture.Service.observe_capacity(service, "ITEMS")
        observations = mock.Mock()
        service.capacity_observations = observations
        for kind in self.records:
            fixture.Service.observe_capacity(service, kind)
        self.assertEqual(observations.observe.call_args_list,
                         [mock.call(kind) for kind in self.records])

    def test_item_capacity_records_only_the_actual_512_bound_after_replace_refusal(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            service = self.service()
            service.capacity_observations = fixture.CapacityObservations(root)
            service.items = {f"/public/item/{index}": mock.sentinel.item for index in range(511)}
            collection = self.collection(service)
            reply, failure = mock.Mock(), mock.Mock()
            props = {fixture.ITEM + ".Attributes": {"application": "synthetic"}}
            with mock.patch.object(fixture, "StoredItem", return_value=mock.sentinel.new_item):
                fixture.Collection.CreateItem(collection, props, mock.sentinel.secret, False,
                                              reply, failure, sender=":1.7")
            self.assertEqual(len(service.items), 512)
            reply.assert_called_once()
            failure.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])
            service.decrypt.reset_mock()
            self.assert_refusal(lambda: fixture.Collection.CreateItem(
                collection, props, mock.sentinel.secret, True, reply, failure, sender=":1.7"), "fixture bound")
            self.assertEqual(list(root.iterdir()), [])
            self.assert_refusal(lambda: fixture.Collection.CreateItem(
                collection, props, mock.sentinel.secret, False, reply, failure, sender=":1.7"), "fixture bound")
            service.decrypt.assert_not_called()
            self.assertEqual(len(service.items), 512)
            self.assert_record(root, "ITEMS")

    def test_session_capacity_records_only_2048_after_algorithm_and_availability_refusals(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            service = self.service()
            service.capacity_observations = fixture.CapacityObservations(root)
            service.sessions = {f"/public/session/{index}": mock.sentinel.session for index in range(2047)}
            algorithm = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
            with mock.patch.object(fixture, "session_material", return_value=(b"\x02", b"k" * 16)) as crypto, \
                 mock.patch.object(fixture, "Session", return_value=mock.sentinel.new_session):
                fixture.Service.OpenSession(service, algorithm, b"\x02", sender=":1.7")
                self.assertEqual(len(service.sessions), 2048)
                self.assertEqual(list(root.iterdir()), [])
                crypto.reset_mock()
                self.assert_refusal(lambda: fixture.Service.OpenSession(
                    service, "wrong-public-algorithm", b"\x02", sender=":1.7"), "fixture refused")
                service.mode = "unavailable"
                self.assert_refusal(lambda: fixture.Service.OpenSession(
                    service, algorithm, b"\x02", sender=":1.7"), "fixture refused")
                self.assertEqual(list(root.iterdir()), [])
                service.mode = "normal"
                self.assert_refusal(lambda: fixture.Service.OpenSession(
                    service, algorithm, b"\x02", sender=":1.7"), "fixture refused")
                crypto.assert_not_called()
            self.assertEqual(len(service.sessions), 2048)
            self.assert_record(root, "SESSIONS")

    def test_pending_capacity_records_only_32_without_mutating_item_or_callbacks(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            service = self.service()
            service.capacity_observations = fixture.CapacityObservations(root)
            service.mode = "pause-write"
            service.pending = [mock.sentinel.pending] * 31
            item = object.__new__(fixture.StoredItem)
            item.service, item.content = service, b"public original content"
            reply, failure = mock.Mock(), mock.Mock()
            fixture.StoredItem.SetSecret(item, mock.sentinel.secret, reply, failure, sender=":1.7")
            self.assertEqual(len(service.pending), 32)
            self.assertIs(service.pending[-1], failure)
            self.assertEqual(list(root.iterdir()), [])
            self.assert_refusal(lambda: fixture.StoredItem.SetSecret(
                item, mock.sentinel.secret, reply, failure, sender=":1.7"), "fixture bound")
            self.assertEqual(len(service.pending), 32)
            self.assertEqual(item.content, b"public original content")
            reply.assert_not_called()
            failure.assert_not_called()
            self.assert_record(root, "PENDING")

    def test_filesystem_observation_failure_does_not_change_original_capacity_refusals(self):
        for kind, expected in (("ITEMS", "fixture bound"), ("SESSIONS", "fixture refused"),
                               ("PENDING", "fixture bound")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as value:
                service = self.service()
                service.capacity_observations = fixture.CapacityObservations(Path(value))
                service.items = {index: mock.sentinel.item for index in range(512)}
                service.sessions = {index: mock.sentinel.session for index in range(2048)}
                service.pending = [mock.sentinel.pending] * 32
                collection = self.collection(service)
                item = object.__new__(fixture.StoredItem)
                item.service, item.content = service, b"public original content"
                reply, failure = mock.Mock(), mock.Mock()
                if kind == "ITEMS":
                    action = lambda: fixture.Collection.CreateItem(
                        collection, {}, mock.sentinel.secret, False, reply, failure, sender=":1.7")
                elif kind == "SESSIONS":
                    action = lambda: fixture.Service.OpenSession(
                        service, "dh-ietf1024-sha256-aes128-cbc-pkcs7", b"\x02", sender=":1.7")
                else:
                    service.mode = "pause-write"
                    action = lambda: fixture.StoredItem.SetSecret(
                        item, mock.sentinel.secret, reply, failure, sender=":1.7")
                with mock.patch.object(fixture.os, "open", side_effect=OSError("public fixture failure")):
                    self.assert_refusal(action, expected)
                    self.assert_refusal(action, expected)
                self.assertEqual((len(service.items), len(service.sessions), len(service.pending)), (512, 2048, 32))
                reply.assert_not_called()
                failure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
