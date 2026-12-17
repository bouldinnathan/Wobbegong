"""Backend contract tests for the local-only Wobbegong client.

The suite intentionally uses only the Python standard library.  HTTP request
handlers are exercised through an in-memory harness; no test opens or binds a
socket.  Each store test uses a private temporary state file.

Run from the repository root with::

    python3 -m unittest discover \
        -s clients/wobbegong-local/tests \
        -t clients/wobbegong-local -v
"""

from __future__ import annotations

import argparse
import copy
import errno
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http import HTTPStatus
from http.client import HTTPMessage
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlencode


CLIENT_ROOT = Path(__file__).resolve().parents[1]
if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))

from wobbegong_local.demo import demo_state  # noqa: E402
from wobbegong_local.models import (  # noqa: E402
    MAX_BODY_CHARS,
    MAX_BODY_LINES,
    MAX_SEARCH_CHARS,
    MAX_TOPIC_CHARS,
    ConflictError,
    LimitError,
    NotFoundError,
    StateError,
    ValidationError,
)
from wobbegong_local import server as server_module  # noqa: E402
from wobbegong_local import store as store_module  # noqa: E402
from wobbegong_local.server import (  # noqa: E402
    MAX_REQUEST_BYTES,
    SECURITY_HEADERS,
    SESSION_HEADER,
    SESSION_SCRIPT_PATH,
    LocalClientHttpServer,
    LocalClientRequestHandler,
    _parse_port,
)
from wobbegong_local.store import LocalClientStore  # noqa: E402


TEST_AUTHORITY = "127.0.0.1:8765"
TEST_ORIGIN = f"http://{TEST_AUTHORITY}"
TEST_CAPABILITY = "test-only-local-session-capability"
PUBLIC_HEADERS = {"Host": TEST_AUTHORITY}
API_GET_HEADERS = {
    "Host": TEST_AUTHORITY,
    "Sec-Fetch-Site": "same-origin",
    SESSION_HEADER: TEST_CAPABILITY,
}


def find_record(state: dict[str, object], collection: str, record_id: str) -> dict:
    """Return a demo-state record by stable ID."""

    records = state[collection]
    if not isinstance(records, list):
        raise AssertionError(f"{collection} is not a list")
    return next(record for record in records if record.get("id") == record_id)


def write_state(path: Path, state: object) -> None:
    """Write one candidate state with the permissions used by the real store."""

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(
        # ASCII escaping also lets malformed Unicode-scalar cases reach the
        # loader rather than failing inside this test helper's UTF-8 encoder.
        json.dumps(state, ensure_ascii=True, separators=(",", ":"), sort_keys=True),
        encoding="utf-8",
    )
    path.chmod(0o600)


class HandlerHarness(LocalClientRequestHandler):
    """A request handler with byte streams instead of a network connection."""

    def __init__(
        self,
        store: LocalClientStore,
        web_root: Path,
        *,
        method: str = "GET",
        path: str = "/",
        body: bytes = b"",
        headers: dict[str, str] | list[tuple[str, str]] | None = None,
    ) -> None:
        # BaseHTTPRequestHandler.__init__ immediately begins socket I/O.  The
        # route methods only need the attributes supplied below.
        self.server = SimpleNamespace(
            store=store,
            web_root=web_root,
            store_lock=threading.RLock(),
            server_address=("127.0.0.1", 8765),
            capability=TEST_CAPABILITY,
        )
        self.command = method
        self.path = path
        self.request_version = "HTTP/1.1"
        self.close_connection = False
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.headers = HTTPMessage()
        header_items = headers.items() if isinstance(headers, dict) else (headers or [])
        for name, value in header_items:
            self.headers[name] = value
        self.response_status: HTTPStatus | None = None
        self.response_headers: dict[str, str] = {}

    def send_response(self, code: int, message: str | None = None) -> None:
        del message
        self.response_status = HTTPStatus(code)

    def send_header(self, keyword: str, value: str) -> None:
        self.response_headers[keyword] = value

    def end_headers(self) -> None:
        return

    def dispatch(self) -> "HandlerHarness":
        getattr(self, f"do_{self.command}")()
        return self

    def response_json(self) -> object:
        return json.loads(self.wfile.getvalue().decode("utf-8"))


def json_handler(
    store: LocalClientStore,
    web_root: Path,
    path: str,
    value: object,
    *,
    headers: dict[str, str] | None = None,
) -> HandlerHarness:
    body = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    request_headers = {
        "Host": TEST_AUTHORITY,
        "Origin": TEST_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        SESSION_HEADER: TEST_CAPABILITY,
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    request_headers.update(headers or {})
    return HandlerHarness(
        store,
        web_root,
        method="POST",
        path=path,
        body=body,
        headers=request_headers,
    )


class StoreTestCase(unittest.TestCase):
    """Create a fresh demo store for each behavior test."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state_path = self.root / "nested" / "local-client.json"
        self.store = LocalClientStore.create_demo(self.state_path)

    def assert_disk_matches(self, store: LocalClientStore | None = None) -> None:
        selected = store or self.store
        self.assertEqual(selected.snapshot(), LocalClientStore(selected.path).snapshot())


class PersistenceTests(StoreTestCase):
    def test_create_reload_owned_snapshot_and_non_overwrite(self) -> None:
        self.assertTrue(self.state_path.is_file())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.state_path.stat().st_mode), 0o600)
        self.assert_disk_matches()

        snapshot = self.store.snapshot()
        snapshot["profile"]["display_name"] = "tampered"
        snapshot["messages"].clear()
        clean = self.store.snapshot()
        self.assertEqual(clean["profile"]["display_name"], "Avery Morgan")
        self.assertTrue(clean["messages"])

        original = self.state_path.read_bytes()
        with self.assertRaises(ConflictError):
            LocalClientStore.create_demo(self.state_path)
        self.assertEqual(self.state_path.read_bytes(), original)

    def test_ambiguous_create_accepts_only_the_exact_complete_state(self) -> None:
        path = self.root / "ambiguous" / "local-client.json"
        with mock.patch.object(
            LocalClientStore,
            "_sync_parent",
            side_effect=OSError("simulated directory sync failure"),
        ):
            created = LocalClientStore.create_demo(path)
        self.assertEqual(created.snapshot(), LocalClientStore(path).snapshot())

    @unittest.skipIf(os.name == "nt", "Windows security uses inherited ACLs")
    def test_plaintext_state_permissions_fail_closed(self) -> None:
        permissive_file = self.root / "permissive.json"
        write_state(permissive_file, demo_state())
        permissive_file.chmod(0o644)
        with self.assertRaises(StateError):
            LocalClientStore(permissive_file)

        permissive_parent = self.root / "shared-parent"
        permissive_parent.mkdir(mode=0o755)
        permissive_parent.chmod(0o755)
        with self.assertRaises(StateError):
            LocalClientStore.create_demo(permissive_parent / "state.json")

    def test_failed_atomic_write_changes_neither_memory_nor_disk(self) -> None:
        before_snapshot = self.store.snapshot()
        before_bytes = self.state_path.read_bytes()
        with mock.patch.object(
            self.store,
            "_write_atomic",
            side_effect=StateError("simulated storage failure"),
        ):
            with self.assertRaises(StateError):
                self.store.send_message(
                    "channel-general", "member-you", "This must not leak into memory."
                )
        self.assertEqual(self.store.snapshot(), before_snapshot)
        self.assertEqual(self.state_path.read_bytes(), before_bytes)

    def test_stale_store_instance_cannot_overwrite_a_newer_generation(self) -> None:
        stale = LocalClientStore(self.state_path)
        before_generation = self.store.snapshot()["meta"]["generation"]
        self.store.send_message("channel-general", "member-you", "First writer wins")
        committed = self.state_path.read_bytes()
        self.assertEqual(
            self.store.snapshot()["meta"]["generation"], before_generation + 1
        )

        with self.assertRaises(ConflictError):
            stale.send_message("channel-general", "member-you", "Stale overwrite")
        self.assertEqual(self.state_path.read_bytes(), committed)
        self.assertNotIn(
            "Stale overwrite",
            [message["body"] for message in LocalClientStore(self.state_path).snapshot()["messages"]],
        )

    def test_missing_empty_invalid_and_oversized_files_are_rejected(self) -> None:
        missing = self.root / "missing.json"
        empty = self.root / "empty.json"
        invalid = self.root / "invalid.json"
        oversized = self.root / "oversized.json"
        empty.touch(mode=0o600)
        invalid.write_bytes(b"{not-json")
        with oversized.open("wb") as stream:
            stream.truncate(store_module.MAX_STATE_BYTES + 1)

        for name, path in {
            "missing": missing,
            "empty": empty,
            "invalid": invalid,
            "oversized": oversized,
        }.items():
            with self.subTest(name=name), self.assertRaises(StateError):
                LocalClientStore(path)

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_symlink_state_is_rejected(self) -> None:
        target = self.root / "real.json"
        link = self.root / "link.json"
        write_state(target, demo_state())
        try:
            link.symlink_to(target)
        except OSError as error:
            if os.name == "nt" and (
                error.errno in {errno.EACCES, errno.EPERM}
                or getattr(error, "winerror", None) == 1314
            ):
                self.skipTest("this Windows account cannot create symbolic links")
            raise
        with self.assertRaises(StateError):
            LocalClientStore(link)

    def test_duplicate_json_object_keys_are_rejected(self) -> None:
        path = self.root / "duplicate-key.json"
        valid = json.dumps(demo_state(), separators=(",", ":"), sort_keys=True)
        # The later, valid value must not make a shadowed key acceptable.
        path.write_text('{"format":"shadowed",' + valid[1:], encoding="utf-8")
        path.chmod(0o600)
        with self.assertRaises(StateError):
            LocalClientStore(path)

    def test_excessively_nested_json_is_reported_as_malformed_state(self) -> None:
        path = self.root / "deeply-nested.json"
        path.write_text("[" * 2_000 + "0" + "]" * 2_000, encoding="ascii")
        path.chmod(0o600)
        with self.assertRaises(StateError):
            LocalClientStore(path)

    def test_cross_links_and_bounded_fields_are_validated_on_load(self) -> None:
        def change(record_type: str, record_id: str, field: str, value: object):
            def mutate(state: dict) -> None:
                find_record(state, record_type, record_id)[field] = value

            return mutate

        def remove_member_id(state: dict) -> None:
            state["members"][0].pop("id")

        def duplicate_read_marker(state: dict) -> None:
            state["read_markers"].append(copy.deepcopy(state["read_markers"][0]))

        def unknown_community_member(state: dict) -> None:
            state["communities"][0]["member_ids"].append("member-ghost")

        def duplicate_reaction_kind(state: dict) -> None:
            message = find_record(state, "messages", "message-0004")
            message["reactions"].append(copy.deepcopy(message["reactions"][0]))

        def cyclic_replies(state: dict) -> None:
            find_record(state, "messages", "message-0004")["reply_to"] = "message-0005"
            find_record(state, "messages", "message-0005")["reply_to"] = "message-0004"

        def orphan_thread(state: dict) -> None:
            for message_id in ["message-0006", "message-0007", "message-0008"]:
                find_record(state, "messages", message_id)["thread_id"] = None

        def duplicate_thread_parent(state: dict) -> None:
            duplicate = copy.deepcopy(find_record(state, "threads", "thread-0001"))
            duplicate["id"] = "thread-copy"
            state["threads"].append(duplicate)

        def inverse_membership_mismatch(state: dict) -> None:
            find_record(state, "members", "member-riley")["community_ids"].append(
                "community-night-shift"
            )

        def duplicate_channel_name(state: dict) -> None:
            duplicate = copy.deepcopy(
                find_record(state, "channels", "channel-general")
            )
            duplicate["id"] = "channel-shadow"
            duplicate["name"] = "GENERAL"
            state["channels"].append(duplicate)

        def noncanonical_reaction(state: dict) -> None:
            find_record(state, "messages", "message-0004")["reactions"][0][
                "emoji"
            ] = " ❤️ "

        cases = {
            "record missing id": remove_member_id,
            "blank message body": change("messages", "message-0004", "body", ""),
            "overlong message body": change(
                "messages", "message-0004", "body", "x" * (MAX_BODY_CHARS + 1)
            ),
            "too many message lines": change(
                "messages",
                "message-0004",
                "body",
                "\n".join("x" for _ in range(MAX_BODY_LINES + 1)),
            ),
            "message control character": change(
                "messages", "message-0004", "body", "hello\x00world"
            ),
            "unknown delivery state": change(
                "messages", "message-0004", "delivery", "teleported"
            ),
            "lone surrogate in message body": change(
                "messages", "message-0004", "body", "unsafe-\ud800-scalar"
            ),
            "self-referential reply": change(
                "messages", "message-0004", "reply_to", "message-0004"
            ),
            "cyclic reply graph": cyclic_replies,
            "reply target in another channel": change(
                "messages", "message-0004", "reply_to", "message-0009"
            ),
            "thread channel differs from parent": change(
                "threads", "thread-0001", "channel_id", "channel-engineering"
            ),
            "thread lacks parent backlink": orphan_thread,
            "duplicate thread parent": duplicate_thread_parent,
            "active channel outside active community": lambda state: state.__setitem__(
                "active_community_id", "community-night-shift"
            ),
            "category outside channel community": change(
                "channels", "channel-general", "category_id", "category-direct"
            ),
            "unknown community member": unknown_community_member,
            "inverse community membership mismatch": inverse_membership_mismatch,
            "unknown channel participant": change(
                "channels", "dm-riley", "participant_ids", ["member-you", "member-ghost"]
            ),
            "duplicate channel name": duplicate_channel_name,
            "noncanonical channel name": change(
                "channels", "channel-general", "name", " general "
            ),
            "noncanonical reaction": noncanonical_reaction,
            "empty reaction label": lambda state: find_record(
                state, "messages", "message-0004"
            )["reactions"][0].__setitem__("emoji", ""),
            "duplicate reaction kind": duplicate_reaction_kind,
            "reaction by conversation outsider": lambda state: find_record(
                state, "messages", "message-0018"
            )["reactions"].append({"emoji": "👀", "member_ids": ["member-taylor"]}),
            "read marker unknown channel": lambda state: state["read_markers"][0].__setitem__(
                "channel_id", "channel-missing"
            ),
            "read marker points across channels": lambda state: next(
                marker
                for marker in state["read_markers"]
                if marker["channel_id"] == "channel-general"
            ).__setitem__("last_read_message_id", "message-0009"),
            "duplicate read marker": duplicate_read_marker,
        }

        for index, (name, mutate) in enumerate(cases.items()):
            with self.subTest(name=name):
                candidate = demo_state()
                mutate(candidate)
                path = self.root / f"bad-state-{index}.json"
                write_state(path, candidate)
                with self.assertRaises(StateError):
                    LocalClientStore(path)


class MessageAndReadTests(StoreTestCase):
    def test_message_is_normalized_local_and_persistent(self) -> None:
        created = self.store.send_message(
            "channel-general", "member-you", " first\r\nsecond\rthird "
        )
        self.assertEqual(created["id"], "message-0030")
        self.assertEqual(created["body"], " first\nsecond\nthird ")
        self.assertEqual(created["delivery"], "local")
        self.assertIsNone(created["reply_to"])
        self.assertIsNone(created["thread_id"])
        self.assert_disk_matches()

    def test_message_rejects_bounds_voice_outsider_and_cross_links_atomically(self) -> None:
        before = self.store.snapshot()
        before_bytes = self.state_path.read_bytes()
        failures = [
            (ValidationError, lambda: self.store.send_message(
                "channel-general", "member-you", "   \t"
            )),
            (LimitError, lambda: self.store.send_message(
                "channel-general", "member-you", "x" * (MAX_BODY_CHARS + 1)
            )),
            (LimitError, lambda: self.store.send_message(
                "channel-general",
                "member-you",
                "\n".join("x" for _ in range(MAX_BODY_LINES + 1)),
            )),
            (ConflictError, lambda: self.store.send_message(
                "channel-lounge", "member-you", "voice text"
            )),
            (ConflictError, lambda: self.store.send_message(
                "dm-riley", "member-sam", "not a participant"
            )),
            (ConflictError, lambda: self.store.send_message(
                "channel-general",
                "member-you",
                "cross-channel reply",
                reply_to="message-0009",
            )),
            (ConflictError, lambda: self.store.send_message(
                "channel-general",
                "member-you",
                "cross-channel thread",
                thread_id="thread-0002",
            )),
            (NotFoundError, lambda: self.store.send_message(
                "channel-missing", "member-you", "missing"
            )),
        ]
        for expected, operation in failures:
            with self.subTest(expected=expected.__name__), self.assertRaises(expected):
                operation()

        with mock.patch.object(
            store_module, "MAX_MESSAGES", len(demo_state()["messages"])
        ):
            with self.assertRaises(LimitError):
                self.store.send_message("channel-general", "member-you", "at capacity")

        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(self.state_path.read_bytes(), before_bytes)

    def test_reply_inherits_parent_channel_and_thread(self) -> None:
        reply = self.store.reply("message-0006", "member-you", "Thread reply")
        self.assertEqual(reply["channel_id"], "channel-general")
        self.assertEqual(reply["reply_to"], "message-0006")
        self.assertEqual(reply["thread_id"], "thread-0001")
        self.assert_disk_matches()

    def test_select_does_not_mark_read_and_partial_or_complete_read_persists(self) -> None:
        selected = self.store.select_channel("channel-engineering")
        engineering = find_record(selected, "channels", "channel-engineering")
        self.assertEqual(engineering["unread_count"], 3)

        partial = self.store.mark_read("channel-engineering", "message-0009")
        engineering = find_record(partial, "channels", "channel-engineering")
        self.assertEqual(engineering["unread_count"], 2)

        complete = self.store.mark_read("channel-engineering")
        engineering = find_record(complete, "channels", "channel-engineering")
        self.assertEqual(engineering["unread_count"], 0)
        self.assert_disk_matches()

    def test_read_marker_rejects_cross_channel_target_atomically(self) -> None:
        before = self.state_path.read_bytes()
        with self.assertRaises(NotFoundError):
            self.store.mark_read("channel-general", "message-0009")
        self.assertEqual(self.state_path.read_bytes(), before)


class ReactionThreadAndSearchTests(StoreTestCase):
    def test_reaction_toggle_membership_and_limits(self) -> None:
        removed = self.store.react("message-0004", "member-you", "❤️")
        self.assertEqual(removed["reactions"], [])
        added = self.store.react("message-0004", "member-riley", " ❤️ ")
        self.assertEqual(
            added["reactions"], [{"emoji": "❤️", "member_ids": ["member-riley"]}]
        )
        self.assert_disk_matches()

        stable = self.state_path.read_bytes()
        with self.assertRaises(ConflictError):
            self.store.react("message-0018", "member-taylor", "👀")
        with mock.patch.object(store_module, "MAX_REACTIONS_PER_MESSAGE", 1):
            with self.assertRaises(LimitError):
                self.store.react("message-0012", "member-sam", "👍")
        with mock.patch.object(store_module, "MAX_REACTORS_PER_REACTION", 3):
            with self.assertRaises(LimitError):
                self.store.react("message-0012", "member-sam", "😂")
        self.assertEqual(self.state_path.read_bytes(), stable)

    def test_thread_creation_is_linked_idempotent_bounded_and_persistent(self) -> None:
        created = self.store.create_thread("message-0005", "  Header details  ")
        self.assertEqual(created["id"], "thread-0010")
        self.assertEqual(created["channel_id"], "channel-general")
        self.assertEqual(created["title"], "Header details")
        message = find_record(self.store.snapshot(), "messages", "message-0005")
        self.assertEqual(message["thread_id"], created["id"])

        counter = self.store.snapshot()["meta"]["next_thread"]
        self.assertEqual(
            self.store.create_thread("message-0005", "Header details"), created
        )
        self.assertEqual(self.store.snapshot()["meta"]["next_thread"], counter)
        with self.assertRaises(ConflictError):
            self.store.create_thread("message-0005", "Different title")
        with mock.patch.object(
            store_module, "MAX_THREADS", len(self.store.snapshot()["threads"])
        ):
            with self.assertRaises(LimitError):
                self.store.create_thread("message-0004", "At capacity")
        self.assert_disk_matches()

    def test_search_is_literal_casefolded_scoped_newest_first_and_owned(self) -> None:
        first = self.store.send_message(
            "channel-general", "member-you", "Needle [alpha]"
        )
        second = self.store.send_message(
            "channel-engineering", "member-you", "newest NEEDLE [beta]"
        )
        results = self.store.search("needle")
        self.assertEqual([item["id"] for item in results[:2]], [second["id"], first["id"]])
        scoped = self.store.search("needle", channel_id="channel-general")
        self.assertEqual([item["id"] for item in scoped], [first["id"]])
        self.assertEqual(self.store.search("[alpha]")[0]["id"], first["id"])

        results[0]["body"] = "mutated result"
        self.assertEqual(self.store.search("needle")[0]["body"], "newest NEEDLE [beta]")

    def test_search_rejects_query_limit_and_unknown_channel_bounds(self) -> None:
        before = self.state_path.read_bytes()
        failures = [
            (ValidationError, lambda: self.store.search("")),
            (LimitError, lambda: self.store.search("x" * (MAX_SEARCH_CHARS + 1))),
            (ValidationError, lambda: self.store.search("x", limit=True)),
            (ValidationError, lambda: self.store.search("x", limit=0)),
            (ValidationError, lambda: self.store.search("x", limit=101)),
            (NotFoundError, lambda: self.store.search("x", channel_id="channel-missing")),
        ]
        for expected, operation in failures:
            with self.subTest(expected=expected.__name__), self.assertRaises(expected):
                operation()
        self.assertEqual(self.state_path.read_bytes(), before)


class ChannelTests(StoreTestCase):
    def test_channel_and_category_creation_is_bounded_linked_and_persistent(self) -> None:
        created = self.store.create_channel(
            "community-wobbegong",
            "  Accessibility Lab  ",
            kind="forum",
            category=" DESIGN ",
            topic="Keyboard and zoom checks",
        )
        self.assertEqual(created["id"], "channel-0020")
        self.assertEqual(created["name"], "Accessibility Lab")
        self.assertEqual(created["kind"], "forum")
        self.assertEqual(created["confidentiality"], "Local plaintext prototype")
        self.assertEqual(created["route"], "This device only")
        snapshot = self.store.snapshot()
        self.assertEqual(find_record(snapshot, "channels", created["id"])["category"], "DESIGN")
        marker = next(
            item for item in snapshot["read_markers"] if item["channel_id"] == created["id"]
        )
        self.assertIsNone(marker["last_read_message_id"])
        self.assert_disk_matches()

    def test_channel_rejects_duplicates_labels_routes_and_collection_caps(self) -> None:
        before = self.state_path.read_bytes()
        failures = [
            (ConflictError, lambda: self.store.create_channel(
                "community-wobbegong", "GENERAL"
            )),
            (ValidationError, lambda: self.store.create_channel(
                "community-wobbegong", "bad\nname"
            )),
            (LimitError, lambda: self.store.create_channel(
                "community-wobbegong", "topic-overflow", topic="x" * (MAX_TOPIC_CHARS + 1)
            )),
            (ValidationError, lambda: self.store.create_channel(
                "community-wobbegong", "bad-kind", kind="video"
            )),
            (ValidationError, lambda: self.store.create_channel(
                "community-direct", "participantless-dm", kind="dm"
            )),
            (ValidationError, lambda: self.store.create_channel(
                "community-wobbegong", "bad-confidentiality", confidentiality="Maybe private"
            )),
            (ValidationError, lambda: self.store.create_channel(
                "community-wobbegong", "bad-route", route="Public internet"
            )),
            (NotFoundError, lambda: self.store.create_channel(
                "community-missing", "missing"
            )),
        ]
        for expected, operation in failures:
            with self.subTest(expected=expected.__name__), self.assertRaises(expected):
                operation()

        with mock.patch.object(
            store_module, "MAX_CHANNELS", len(self.store.snapshot()["channels"])
        ):
            with self.assertRaises(LimitError):
                self.store.create_channel("community-wobbegong", "at-channel-cap")
        with mock.patch.object(
            store_module, "MAX_CATEGORIES", len(self.store.snapshot()["categories"])
        ):
            with self.assertRaises(LimitError):
                self.store.create_channel(
                    "community-wobbegong", "at-category-cap", category="NEW CATEGORY"
                )
        self.assertEqual(self.state_path.read_bytes(), before)


class HttpHandlerTests(StoreTestCase):
    @property
    def web_root(self) -> Path:
        return CLIENT_ROOT / "web"

    def test_static_get_head_errors_and_security_headers(self) -> None:
        get = HandlerHarness(
            self.store, self.web_root, path="/", headers=PUBLIC_HEADERS
        ).dispatch()
        self.assertEqual(get.response_status, HTTPStatus.OK)
        self.assertIn("text/html", get.response_headers["Content-Type"])
        self.assertEqual(
            int(get.response_headers["Content-Length"]), len(get.wfile.getvalue())
        )
        self.assertIn(b"<!doctype html", get.wfile.getvalue().lower())
        for name, value in SECURITY_HEADERS.items():
            self.assertEqual(get.response_headers.get(name), value)

        head = HandlerHarness(
            self.store,
            self.web_root,
            method="HEAD",
            path="/app.js",
            headers=PUBLIC_HEADERS,
        ).dispatch()
        self.assertEqual(head.response_status, HTTPStatus.OK)
        self.assertEqual(head.wfile.getvalue(), b"")
        self.assertEqual(
            int(head.response_headers["Content-Length"]),
            (self.web_root / "app.js").stat().st_size,
        )

        for path, expected in {
            "/app.js?v=1": HTTPStatus.BAD_REQUEST,
            "/not-found": HTTPStatus.NOT_FOUND,
        }.items():
            with self.subTest(path=path):
                response = HandlerHarness(
                    self.store, self.web_root, path=path, headers=PUBLIC_HEADERS
                ).dispatch()
                self.assertEqual(response.response_status, expected)
                self.assertIn("error", response.response_json())

    def test_public_assets_and_session_bootstrap_fail_closed(self) -> None:
        public_cases = {
            "missing host": ({}, HTTPStatus.FORBIDDEN),
            "localhost alias": ({"Host": "localhost:8765"}, HTTPStatus.FORBIDDEN),
            "wrong port": ({"Host": "127.0.0.1:9999"}, HTTPStatus.FORBIDDEN),
            "foreign origin": (
                {"Host": TEST_AUTHORITY, "Origin": "https://example.test"},
                HTTPStatus.FORBIDDEN,
            ),
        }
        for name, (headers, expected) in public_cases.items():
            with self.subTest(public=name):
                response = HandlerHarness(
                    self.store, self.web_root, path="/", headers=headers
                ).dispatch()
                self.assertEqual(response.response_status, expected)

        duplicate_host = HandlerHarness(
            self.store,
            self.web_root,
            path="/",
            headers=[("Host", TEST_AUTHORITY), ("Host", TEST_AUTHORITY)],
        ).dispatch()
        self.assertEqual(duplicate_host.response_status, HTTPStatus.FORBIDDEN)

        session = HandlerHarness(
            self.store,
            self.web_root,
            path=SESSION_SCRIPT_PATH,
            headers={"Host": TEST_AUTHORITY, "Sec-Fetch-Site": "same-origin"},
        ).dispatch()
        self.assertEqual(session.response_status, HTTPStatus.OK)
        self.assertIn(TEST_CAPABILITY.encode("ascii"), session.wfile.getvalue())
        self.assertEqual(session.response_headers["Cache-Control"], "no-store")

        session_head = HandlerHarness(
            self.store,
            self.web_root,
            method="HEAD",
            path=SESSION_SCRIPT_PATH,
            headers={"Host": TEST_AUTHORITY, "Origin": TEST_ORIGIN},
        ).dispatch()
        self.assertEqual(session_head.response_status, HTTPStatus.OK)
        self.assertEqual(session_head.wfile.getvalue(), b"")
        self.assertGreater(int(session_head.response_headers["Content-Length"]), 0)

        for name, headers in {
            "navigation metadata": {"Host": TEST_AUTHORITY, "Sec-Fetch-Site": "none"},
            "cross-site metadata": {
                "Host": TEST_AUTHORITY,
                "Sec-Fetch-Site": "cross-site",
            },
            "missing browser metadata": {"Host": TEST_AUTHORITY},
            "foreign origin": {
                "Host": TEST_AUTHORITY,
                "Origin": "http://example.test",
            },
        }.items():
            with self.subTest(session=name):
                response = HandlerHarness(
                    self.store,
                    self.web_root,
                    path=SESSION_SCRIPT_PATH,
                    headers=headers,
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.FORBIDDEN)
                self.assertNotIn(TEST_CAPABILITY.encode("ascii"), response.wfile.getvalue())

    def test_same_origin_and_strict_json_request_contract(self) -> None:
        allowed = frozenset({"x"})

        def read(
            raw: bytes,
            headers: dict[str, str] | list[tuple[str, str]],
        ):
            handler = HandlerHarness(
                self.store,
                self.web_root,
                method="POST",
                path="/api/messages",
                body=raw,
                headers=headers,
            )
            value = handler._read_json(allowed)
            return handler, value

        valid_raw = b'{"x":1}'
        valid_headers = {
            "Host": TEST_AUTHORITY,
            "Origin": TEST_ORIGIN,
            "Sec-Fetch-Site": "same-origin",
            SESSION_HEADER: TEST_CAPABILITY,
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(valid_raw)),
        }
        valid, value = read(valid_raw, valid_headers)
        self.assertEqual(value, {"x": 1})
        self.assertIsNone(valid.response_status)

        cases = {
            "foreign host": (
                valid_raw,
                {**valid_headers, "Host": "example.test:8765"},
                HTTPStatus.FORBIDDEN,
            ),
            "different origin port": (
                valid_raw,
                {**valid_headers, "Origin": "http://127.0.0.1:9999"},
                HTTPStatus.FORBIDDEN,
            ),
            "secure origin": (
                valid_raw,
                {**valid_headers, "Origin": "https://127.0.0.1:8765"},
                HTTPStatus.FORBIDDEN,
            ),
            "missing origin": (
                valid_raw,
                {key: value for key, value in valid_headers.items() if key != "Origin"},
                HTTPStatus.FORBIDDEN,
            ),
            "missing session capability": (
                valid_raw,
                {
                    key: value
                    for key, value in valid_headers.items()
                    if key != SESSION_HEADER
                },
                HTTPStatus.FORBIDDEN,
            ),
            "wrong session capability": (
                valid_raw,
                {**valid_headers, SESSION_HEADER: "wrong"},
                HTTPStatus.FORBIDDEN,
            ),
            "cross-site fetch metadata": (
                valid_raw,
                {**valid_headers, "Sec-Fetch-Site": "cross-site"},
                HTTPStatus.FORBIDDEN,
            ),
            "streaming": (
                valid_raw,
                {**valid_headers, "Transfer-Encoding": "chunked"},
                HTTPStatus.BAD_REQUEST,
            ),
            "wrong media type": (
                valid_raw,
                {**valid_headers, "Content-Type": "text/plain"},
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
            ),
            "missing length": (
                valid_raw,
                {key: value for key, value in valid_headers.items() if key != "Content-Length"},
                HTTPStatus.LENGTH_REQUIRED,
            ),
            "zero length": (
                b"",
                {**valid_headers, "Content-Length": "0"},
                HTTPStatus.BAD_REQUEST,
            ),
            "oversized": (
                b"",
                {**valid_headers, "Content-Length": str(MAX_REQUEST_BYTES + 1)},
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            ),
            "early end": (
                b"{}",
                {**valid_headers, "Content-Length": "3"},
                HTTPStatus.BAD_REQUEST,
            ),
            "bad utf8": (
                b"\xff",
                {**valid_headers, "Content-Length": "1"},
                HTTPStatus.BAD_REQUEST,
            ),
            "bad json": (
                b"{",
                {**valid_headers, "Content-Length": "1"},
                HTTPStatus.BAD_REQUEST,
            ),
            "non-standard JSON number": (
                b'{"x":NaN}',
                {**valid_headers, "Content-Length": "9"},
                HTTPStatus.BAD_REQUEST,
            ),
            "excessive JSON nesting": (
                (b'{"x":' + b"[" * 5_000 + b"0" + b"]" * 5_000 + b"}"),
                {
                    **valid_headers,
                    "Content-Length": str(10_007),
                },
                HTTPStatus.BAD_REQUEST,
            ),
            "non-object": (
                b"[]",
                {**valid_headers, "Content-Length": "2"},
                HTTPStatus.BAD_REQUEST,
            ),
            "unknown field": (
                b'{"y":1}',
                {**valid_headers, "Content-Length": "7"},
                HTTPStatus.BAD_REQUEST,
            ),
            "duplicate object key": (
                b'{"x":1,"x":2}',
                {**valid_headers, "Content-Length": "13"},
                HTTPStatus.BAD_REQUEST,
            ),
            "duplicate origin": (
                valid_raw,
                [*valid_headers.items(), ("Origin", TEST_ORIGIN)],
                HTTPStatus.FORBIDDEN,
            ),
            "duplicate session capability": (
                valid_raw,
                [*valid_headers.items(), (SESSION_HEADER, TEST_CAPABILITY)],
                HTTPStatus.FORBIDDEN,
            ),
            "duplicate content type": (
                valid_raw,
                [*valid_headers.items(), ("Content-Type", "application/json")],
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
            ),
            "duplicate content length": (
                valid_raw,
                [*valid_headers.items(), ("Content-Length", str(len(valid_raw)))],
                HTTPStatus.LENGTH_REQUIRED,
            ),
            "signed content length": (
                valid_raw,
                {**valid_headers, "Content-Length": f"+{len(valid_raw)}"},
                HTTPStatus.LENGTH_REQUIRED,
            ),
        }
        for name, (raw, headers, expected) in cases.items():
            with self.subTest(name=name):
                handler, value = read(raw, headers)
                self.assertIsNone(value)
                self.assertEqual(handler.response_status, expected)
                self.assertIn("error", handler.response_json())

    def test_request_targets_and_unknown_api_routes_fail_closed(self) -> None:
        for target in [
            "http://127.0.0.1:8765/",
            "//example.test/",
            "relative/path",
            "/#fragment",
        ]:
            with self.subTest(target=target):
                response = HandlerHarness(
                    self.store,
                    self.web_root,
                    path=target,
                    headers=PUBLIC_HEADERS,
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.BAD_REQUEST)

        unauthenticated = HandlerHarness(
            self.store,
            self.web_root,
            path="/api/private-route",
            headers=PUBLIC_HEADERS,
        ).dispatch()
        self.assertEqual(unauthenticated.response_status, HTTPStatus.FORBIDDEN)

        authenticated = HandlerHarness(
            self.store,
            self.web_root,
            path="/api/private-route",
            headers=API_GET_HEADERS,
        ).dispatch()
        self.assertEqual(authenticated.response_status, HTTPStatus.NOT_FOUND)

        head = HandlerHarness(
            self.store,
            self.web_root,
            method="HEAD",
            path="/api/snapshot",
            headers=API_GET_HEADERS,
        ).dispatch()
        self.assertEqual(head.response_status, HTTPStatus.METHOD_NOT_ALLOWED)
        self.assertEqual(head.wfile.getvalue(), b"")

    def test_snapshot_and_search_get_routes(self) -> None:
        snapshot = HandlerHarness(
            self.store,
            self.web_root,
            path="/api/snapshot",
            headers=API_GET_HEADERS,
        ).dispatch()
        self.assertEqual(snapshot.response_status, HTTPStatus.OK)
        self.assertEqual(snapshot.response_json()["active_channel_id"], "channel-general")

        query = urlencode({"q": "layout", "channel_id": "channel-general"})
        search = HandlerHarness(
            self.store,
            self.web_root,
            path=f"/api/search?{query}",
            headers=API_GET_HEADERS,
        ).dispatch()
        self.assertEqual(search.response_status, HTTPStatus.OK)
        self.assertEqual(
            [item["id"] for item in search.response_json()["results"]],
            ["message-0004"],
        )

        for path in [
            "/api/snapshot?extra=1",
            "/api/search?q=layout&q=again",
            "/api/search?q=layout&extra=1",
        ]:
            with self.subTest(path=path):
                response = HandlerHarness(
                    self.store,
                    self.web_root,
                    path=path,
                    headers=API_GET_HEADERS,
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.BAD_REQUEST)

    def test_api_get_requires_browser_context_and_exact_capability(self) -> None:
        valid_origin_headers = {
            "Host": TEST_AUTHORITY,
            "Origin": TEST_ORIGIN,
            SESSION_HEADER: TEST_CAPABILITY,
        }
        accepted = HandlerHarness(
            self.store,
            self.web_root,
            path="/api/snapshot",
            headers=valid_origin_headers,
        ).dispatch()
        self.assertEqual(accepted.response_status, HTTPStatus.OK)

        rejected_headers = {
            "no headers": {},
            "missing browser context": {
                "Host": TEST_AUTHORITY,
                SESSION_HEADER: TEST_CAPABILITY,
            },
            "missing capability": {
                "Host": TEST_AUTHORITY,
                "Sec-Fetch-Site": "same-origin",
            },
            "wrong capability": {
                **API_GET_HEADERS,
                SESSION_HEADER: "wrong",
            },
            "foreign origin": {
                **API_GET_HEADERS,
                "Origin": "https://example.test",
            },
        }
        for name, headers in rejected_headers.items():
            with self.subTest(name=name):
                response = HandlerHarness(
                    self.store,
                    self.web_root,
                    path="/api/snapshot",
                    headers=headers,
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.FORBIDDEN)

        duplicate_headers = [
            ("Host", TEST_AUTHORITY),
            ("Host", TEST_AUTHORITY),
            ("Sec-Fetch-Site", "same-origin"),
            (SESSION_HEADER, TEST_CAPABILITY),
        ]
        duplicate = HandlerHarness(
            self.store,
            self.web_root,
            path="/api/snapshot",
            headers=duplicate_headers,
        ).dispatch()
        self.assertEqual(duplicate.response_status, HTTPStatus.FORBIDDEN)

    def test_post_message_uses_profile_rejects_unknown_fields_and_persists(self) -> None:
        response = json_handler(
            self.store,
            self.web_root,
            "/api/messages",
            {"channel_id": "channel-general", "body": "From the handler"},
        ).dispatch()
        self.assertEqual(response.response_status, HTTPStatus.OK)
        created = find_record(response.response_json(), "messages", "message-0030")
        self.assertEqual(created["author_id"], "member-you")
        self.assertEqual(created["delivery"], "local")
        self.assert_disk_matches()

        before = self.state_path.read_bytes()
        rejected = json_handler(
            self.store,
            self.web_root,
            "/api/messages",
            {
                "channel_id": "channel-general",
                "body": "Spoof attempt",
                "author_id": "member-riley",
            },
        ).dispatch()
        self.assertEqual(rejected.response_status, HTTPStatus.BAD_REQUEST)
        self.assertEqual(self.state_path.read_bytes(), before)

    def test_select_channel_post_marks_through_latest_message(self) -> None:
        response = json_handler(
            self.store,
            self.web_root,
            "/api/select-channel",
            {"channel_id": "channel-engineering"},
        ).dispatch()
        self.assertEqual(response.response_status, HTTPStatus.OK)
        state = response.response_json()
        self.assertEqual(state["active_channel_id"], "channel-engineering")
        self.assertEqual(
            find_record(state, "channels", "channel-engineering")["unread_count"], 0
        )
        self.assert_disk_matches()

    def test_post_route_and_model_error_statuses(self) -> None:
        unknown = json_handler(
            self.store, self.web_root, "/api/unknown", {}
        ).dispatch()
        self.assertEqual(unknown.response_status, HTTPStatus.NOT_FOUND)

        cases = [
            (ValidationError("bad input"), HTTPStatus.BAD_REQUEST),
            (NotFoundError("missing"), HTTPStatus.NOT_FOUND),
            (ConflictError("conflict"), HTTPStatus.CONFLICT),
            (LimitError("limit"), HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
            (StateError("state"), HTTPStatus.INTERNAL_SERVER_ERROR),
        ]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                handler = HandlerHarness(self.store, self.web_root)
                handler._model_error(error)
                self.assertEqual(handler.response_status, expected)
                self.assertEqual(handler.response_json(), {"error": str(error)})


class ServerHelperTests(StoreTestCase):
    def test_port_parser_accepts_only_closed_numeric_range(self) -> None:
        self.assertEqual(_parse_port("0"), 0)
        self.assertEqual(_parse_port("8765"), 8765)
        self.assertEqual(_parse_port("65535"), 65535)
        for value in ["-1", "65536", "not-a-port"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                _parse_port(value)

    def test_non_loopback_server_is_rejected_before_socket_setup(self) -> None:
        with mock.patch.object(
            server_module.ThreadingHTTPServer,
            "__init__",
            side_effect=AssertionError("socket setup must not be reached"),
        ) as parent_init:
            with self.assertRaisesRegex(ValueError, "127\\.0\\.0\\.1"):
                LocalClientHttpServer(
                    ("0.0.0.0", 8765),
                    self.store,
                    CLIENT_ROOT / "web",
                )
        parent_init.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=0)
