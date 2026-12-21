#!/usr/bin/env python3
"""Comprehensive verification suite for clients/wobbegong-secure.

Tests:
- Loopback-only (127.0.0.1) binding enforcement and non-loopback refusal.
- Strict 401 rejection of any URL containing a query string (?) on all routes/methods.
- Ephemeral HttpOnly; SameSite=Strict session cookie + X-Wbg-Ui-Request: 1 CSRF gate,
  server-side X-Wbg-Capability injection, and direct X-Wbg-Capability auth.
- Strict Content-Security-Policy, zero external CDNs, zero inline scripts/handlers,
  DOM ID <-> app.js wiring consistency, and query-free static URLs.
- All REST endpoints in docs/WBG_E2E_SPEC.md Section 5 plus /api/v1/calls/*.
- Concurrent long-lived chunked NDJSON event streaming on POST /api/v1/events.
- Turnkey wbgd child-process spawning and --attach lifecycle.
- JavaScript syntax validation via `node --check` when Node.js is installed.
"""

from __future__ import annotations

import base64
import contextlib
from html.parser import HTMLParser
from http import cookies
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote
import unittest
from unittest.mock import patch

CLIENT_DIR = Path(__file__).resolve().parent
if str(CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(CLIENT_DIR))

import launch  # noqa: E402


SAFETY_CODE_FIXTURE = (
    "12345-67890-11111-22222-33333-44444-"
    "55555-66666-77777-88888-99999-00000"
)


class MockWbgdState:
    """In-memory state backing the mock wbgd loopback daemon."""

    def __init__(self, capability: str) -> None:
        self.capability = capability
        self.lock = threading.Lock()
        self.unlocked = False
        self.home_domain = "thedead.dog"
        self.public_handle_publication_enabled = True
        self.relay_addr: str | None = None
        self.account: dict[str, str] | None = None
        self.passphrase = ""
        self.peers: list[str] = []
        self.contacts: dict[str, dict[str, object]] = {}
        self.muted_dm_alerts: set[str] = set()
        self.dm_alerts_revision = 0
        self.blocked_dm_contacts: set[str] = set()
        self.removed_dm_contacts: dict[str, str] = {}
        self.dm_blocks_revision = 0
        self.relay_copy_goals: dict[str, int] = {}
        self.relay_copy_revision = 0
        self.relay_placements: dict[str, list[str]] = {}
        self.separate_contacts: set[str] = set()
        self.storage_groups: dict[str, int] = {}
        self.relay_placement_revision = 0
        self.active_invites: dict[str, dict[str, object]] = {}
        self.dm_messages: dict[str, list[dict[str, object]]] = {}
        self.spaces: dict[str, dict[str, object]] = {}
        self.channel_messages: dict[str, list[dict[str, object]]] = {}
        self.messages_index: dict[str, dict[str, object]] = {}
        self.media_blobs: dict[str, dict[str, str]] = {}
        self.offline_media: set[str] = set()
        self.relay_repair_jobs: dict[int, dict[str, object]] = {}
        self.saved_discord_channels: dict[str, dict[str, object]] = {}
        self.discord_change_id = 0
        self.active_calls: dict[str, list[str]] = {}
        self.call_frames: list[dict[str, object]] = []
        self.typing_events: list[dict[str, str]] = []
        self.watch_requests = 0
        self.subscribers: list[queue.Queue[dict[str, object] | None]] = []
        self._counter = 0
        self.vault_lock_generation = 0

    def next_id(self, prefix: str) -> str:
        with self.lock:
            self._counter += 1
            return f"{prefix}-{self._counter}"

    def dm_alerts_snapshot(self) -> dict[str, object]:
        return {"revision": self.dm_alerts_revision, "muted_contacts": sorted(self.muted_dm_alerts)}

    def dm_blocks_snapshot(self) -> dict[str, object]:
        snapshot = {"revision": self.dm_blocks_revision, "blocked_contacts": sorted(self.blocked_dm_contacts)}
        if self.removed_dm_contacts:
            snapshot["removed_contacts"] = self.removed_dm_contacts.copy()
        return snapshot

    def relay_copy_snapshot(self) -> dict[str, object]:
        return {"revision": self.relay_copy_revision, "goals": self.relay_copy_goals.copy()}

    def relay_placement_snapshot(self) -> dict[str, object]:
        return {
            "revision": self.relay_placement_revision,
            "placements": self.relay_placements.copy(),
            "separate_contacts": sorted(self.separate_contacts),
            "storage_groups": self.storage_groups.copy(),
        }

    def dm_history_from(self, contact_id: str, start_at: str | None = None) -> dict[str, object]:
        messages = sorted(
            self.dm_messages.get(contact_id, []),
            key=lambda msg: (msg.get("created_at_ms", 0), msg["message_id"]),
        )
        for index, msg in enumerate(messages):
            if start_at is not None:
                match = msg["message_id"] == start_at
            else:
                match = (
                    msg["sender_id"] == contact_id and not msg.get("deleted")
                    and msg.get("receipt_state") not in ("ReadByRecipient", "read_by_recipient")
                )
            if match:
                return {
                    "messages": messages[index : index + 32],
                    "start_message_id": msg["message_id"],
                    "next_before": f"{msg.get('created_at_ms', 0)}:{msg['message_id']}" if index else None,
                }
        return {"messages": [], "start_message_id": None, "next_before": None}

    def publish_event(self, event_name: str, data: dict[str, object]) -> None:
        event_obj = {"event": event_name, "data": data}
        with self.lock:
            subs = list(self.subscribers)
        for sub_q in subs:
            sub_q.put(event_obj)

    def close_subscribers(self) -> None:
        with self.lock:
            subs = list(self.subscribers)
            self.subscribers.clear()
        for sub_q in subs:
            sub_q.put(None)


class MockWbgdHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 handler emulating wbgd Section 5 + calls IPC contract."""

    protocol_version = "HTTP/1.1"
    server: "MockWbgdServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()
        self.close_connection = True

    def _check_auth_and_query(self) -> bool:
        if "?" in self.path:
            self._send_json(401, {"error": "unauthorized"})
            return False
        cap = self.headers.get("X-Wbg-Capability", "")
        if cap != self.server.state.capability:
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_auth_and_query():
            return
        st = self.server.state
        path = self.path

        if path == "/api/v1/status":
            self._send_json(
                200,
                {
                    "build_version": "0.1.0",
                    "build_source_commit": "0123456789abcdef0123456789abcdef01234567",
                    "unlocked": st.unlocked,
                    "dm_send_deduplication": True,
                    "dm_share_deduplication": True,
                    "vault_lock_generation": st.vault_lock_generation,
                    "vault_exists": st.account is not None,
                    "listen_addr": f"127.0.0.1:{self.server.server_port}",
                    "peer_count": len(st.peers),
                    "peers": list(st.peers),
                    "home_domain": st.home_domain,
                    "public_handle_publication_enabled": st.public_handle_publication_enabled,
                    "relay_addr": st.relay_addr,
                    "account": st.account if st.unlocked else None,
                    "media_storage": {
                        "used_bytes": 1048576,
                        "quota_bytes": 268435456,
                        "configured_quota_bytes": 536870912,
                        "available_bytes": 264241152,
                        "relay_local_reserve_bytes": 33554432,
                        "relay_available_bytes": 230686720,
                        "relay_reserved_bytes": 2097152,
                        "relay_free_upload_slots": 30,
                        "relay_new_copy_limit_bytes": 0,
                        "attachment_reserved_bytes": 1048576,
                        "relay_copy_limit": 2,
                        "configured_relay_copy_limit": 0,
                        "relay_retention_hours": 24,
                        "relay_uploads_paused": True,
                        "relay_active_copies": 1,
                        "relay_active_bytes": 262144,
                        "relay_expired_bytes": 1024,
                        "relay_next_expiry_ms": 1796083200000,
                    },
                },
            )
            return

        if path == "/api/v1/contacts":
            self._send_json(200, {
                "contacts": [contact for cid, contact in st.contacts.items() if cid not in st.removed_dm_contacts],
                "dm_alerts": st.dm_alerts_snapshot(),
                "dm_blocks": st.dm_blocks_snapshot(),
                "relay_copy_goals": st.relay_copy_snapshot(),
                "relay_placements": st.relay_placement_snapshot(),
            })
            return

        if path == "/api/v1/dms/unread":
            if not st.unlocked:
                self._send_json(403, {"error": "vault_locked"})
                return
            counts = {}
            for contact_id in st.contacts:
                count = sum(
                    msg.get("sender_id") == contact_id and not msg.get("deleted")
                    and msg.get("receipt_state") not in ("ReadByRecipient", "read_by_recipient")
                    for msg in st.dm_messages.get(contact_id, [])
                )
                if count:
                    counts[contact_id] = count
            self._send_json(200, {"unread_counts": counts})
            return

        if path.startswith("/api/v1/dms/") and path.endswith("/first-unread"):
            contact_id = unquote(path.rsplit("/", 2)[-2])
            self._send_json(200, st.dm_history_from(contact_id))
            return

        if path == "/api/v1/invites":
            if not st.unlocked:
                self._send_json(403, {"error": "vault_locked"})
            else:
                self._send_json(200, {"invites": list(st.active_invites.values())})
            return

        if path == "/api/v1/archives/discord":
            channels = [
                {"guild_id": saved["guild_id"], "channel_id": saved["channel_id"], "label": saved["channel"]}
                for saved in st.saved_discord_channels.values()
            ]
            used = sum(len(json.dumps(saved).encode()) for saved in st.saved_discord_channels.values())
            self._send_json(200, {"channels": channels, "usage": {
                "channels_used": len(channels), "channel_limit": 32,
                "used_bytes": used, "quota_bytes": 64 * 1024 * 1024,
            }})
            return

        if path.startswith("/api/v1/archives/discord/"):
            saved = st.saved_discord_channels.get(path.removeprefix("/api/v1/archives/discord/"))
            if saved is None:
                self._send_json(404, {"error": "not_found"})
            else:
                self._send_json(200, saved)
            return

        if path.startswith("/api/v1/dms/") and path.endswith("/messages"):
            contact_id = unquote(path[len("/api/v1/dms/") : -len("/messages")])
            self._send_json(200, {"messages": st.dm_messages.get(contact_id, [])})
            return

        if path == "/api/v1/media/relay-repairs":
            self._send_json(200, {"jobs": list(st.relay_repair_jobs.values())})
            return

        if path == "/api/v1/spaces":
            self._send_json(200, {"spaces": list(st.spaces.values())})
            return

        if path.startswith("/api/v1/channels/") and path.endswith("/messages"):
            channel_id = unquote(path[len("/api/v1/channels/") : -len("/messages")])
            self._send_json(200, {"messages": st.channel_messages.get(channel_id, [])})
            return

        if path == "/api/v1/calls/active":
            calls = [
                {"room_id": rid, "participants": members}
                for rid, members in st.active_calls.items()
            ]
            self._send_json(200, {"calls": calls})
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_auth_and_query():
            return
        st = self.server.state
        path = self.path
        body = self._read_json()

        if path.startswith("/api/v1/dms/") and path.endswith("/messages"):
            contact_id = unquote(path[len("/api/v1/dms/") : -len("/messages")])
            if "start_at" in body:
                self._send_json(200, st.dm_history_from(contact_id, str(body["start_at"])))
                return
            self._send_json(200, {"messages": st.dm_messages.get(contact_id, [])[-32:], "next_before": None})
            return

        if path == "/api/v1/events":
            sub_q: queue.Queue[dict[str, object] | None] = queue.Queue()
            with st.lock:
                st.subscribers.append(sub_q)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

            # Emit an initial peer_status event immediately upon stream attach
            initial = (
                json.dumps(
                    {
                        "event": "peer_status",
                        "data": {
                            "vault_lock_generation": st.vault_lock_generation,
                            "peer_count": len(st.peers),
                            "peers": st.peers,
                            "listen_addr": f"127.0.0.1:{self.server.server_port}",
                        },
                    }
                )
                + "\n"
            ).encode("utf-8")
            try:
                self.wfile.write(f"{len(initial):x}\r\n".encode("ascii") + initial + b"\r\n")
                self.wfile.flush()
                while True:
                    ev = sub_q.get()
                    if ev is None:
                        break
                    line = (json.dumps(ev) + "\n").encode("utf-8")
                    self.wfile.write(f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                pass
            finally:
                with st.lock:
                    if sub_q in st.subscribers:
                        st.subscribers.remove(sub_q)
            return

        if path == "/api/v1/account/create":
            alias = str(body.get("alias", "anon"))
            home_domain_raw = str(body.get("home_domain") or st.home_domain or "thedead.dog").strip()
            if ":" in home_domain_raw:
                home_domain = home_domain_raw.split(":", 1)[0]
            else:
                home_domain = home_domain_raw
            st.home_domain = home_domain
            st.passphrase = str(body.get("passphrase", ""))
            st.account = {
                "account_id": "WBG0:local_acct_01",
                "media_preference_scope": "a" * 32,
                "alias": alias,
                "identity_pk": "WBG0:ed25519_pk_01",
                "address": f"{alias.lower()}@{home_domain.lower()}",
            }
            st.unlocked = True
            self._send_json(200, {**st.account, "vault_lock_generation": st.vault_lock_generation})
            return

        if path == "/api/v1/server/select":
            domain_raw = str(body.get("domain", "")).strip()
            if not domain_raw:
                self._send_json(400, {"error": "missing_domain"})
                return
            if ":" in domain_raw:
                host_part = domain_raw.split(":", 1)[0]
                relay_sock = domain_raw
            else:
                host_part = domain_raw
                relay_sock = f"{domain_raw}:8080"
            st.home_domain = host_part
            st.relay_addr = relay_sock
            if relay_sock not in st.peers:
                st.peers.insert(0, relay_sock)
            if st.account is not None:
                st.account["address"] = f"{st.account['alias'].lower()}@{host_part.lower()}"
            relay_connections = {
                "reconnect_saved_after_unlock": True,
                "discovery_enabled": False,
                "entries": [
                    {"address": relay_sock, "role": "primary", "saved": True},
                    {"address": "127.0.0.1:45457", "role": "standby", "saved": False,
                     "save_spec": "127.0.0.1:45457#" + "p" * 43,
                     "prefer_spec": "127.0.0.1:45457#" + "p" * 43},
                    {"address": "unavailable.test:8080", "role": "unavailable", "saved": True},
                ],
            }
            st.publish_event(
                "peer_status",
                {
                    "peer_count": len(st.peers),
                    "peers": list(st.peers),
                    "listen_addr": f"127.0.0.1:{self.server.server_port}",
                    "home_domain": st.home_domain,
                    "relay_addr": st.relay_addr,
                    "relay_connections": relay_connections,
                },
            )
            self._send_json(
                200,
                {
                    "unlocked": st.unlocked,
                    "vault_lock_generation": st.vault_lock_generation,
                    "vault_exists": st.account is not None,
                    "listen_addr": f"127.0.0.1:{self.server.server_port}",
                    "peer_count": len(st.peers),
                    "peers": list(st.peers),
                    "home_domain": st.home_domain,
                    "relay_addr": st.relay_addr,
                    "relay_connections": relay_connections,
                    "account": st.account if st.unlocked else None,
                },
            )
            return

        if path == "/api/v1/account/unlock":
            if body.get("passphrase") == "invalid-vault-fixture":
                self._send_json(422, {"error": "invalid_vault"})
                return
            if str(body.get("passphrase", "")) != st.passphrase:
                self._send_json(403, {"error": "invalid_passphrase"})
                return
            st.unlocked = True
            assert st.account is not None
            self._send_json(
                200,
                {**st.account, "vault_lock_generation": st.vault_lock_generation},
            )
            return

        if path == "/api/v1/account/lock":
            if st.unlocked:
                st.unlocked = False
                st.vault_lock_generation += 1
                st.publish_event("vault_locked", {"vault_lock_generation": st.vault_lock_generation})
            self._send_json(200, {"locked": True, "vault_lock_generation": st.vault_lock_generation})
            return

        if path == "/api/v1/peers/connect":
            addr = str(body.get("addr", ""))
            if addr and addr not in st.peers:
                st.peers.append(addr)
            st.publish_event(
                "peer_status",
                {"peer_count": len(st.peers), "peers": list(st.peers)},
            )
            self._send_json(200, {"connected": True, "peers": list(st.peers)})
            return

        if path == "/api/v1/invites/create":
            invite_id = secrets.token_hex(32)
            invite = {"invite_id": invite_id, "expires_at_ms": int(time.time() * 1000) + 86400000}
            st.active_invites[invite_id] = invite
            self._send_json(
                200,
                {
                    "invite_code": "WBG0:inv_one_shot_token",
                    "has_router_route": False,
                    "safety_code": SAFETY_CODE_FIXTURE,
                    **invite,
                },
            )
            return

        if path == "/api/v1/invites/revoke":
            if not st.unlocked:
                self._send_json(403, {"error": "vault_locked"})
            elif st.active_invites.pop(str(body.get("invite_id", "")), None) is None:
                self._send_json(404, {"error": "not_found"})
            else:
                self._send_json(200, {"revoked": True})
            return

        if path == "/api/v1/contacts/resolve":
            address = str(body.get("address", "")).strip()
            if "@" not in address:
                self._send_json(400, {"error": "invalid_handle_address"})
                return
            user_part, _domain_part = address.split("@", 1)
            cid = f"WBG0:handle_{user_part.lower()}"
            alias = str(body.get("alias") or address)
            contact = {
                "contact_id": cid,
                "alias": alias,
                "safety_code": SAFETY_CODE_FIXTURE,
                "verified": False,
            }
            st.contacts[cid] = contact
            st.publish_event("contact_updated", {"contact": contact})
            self._send_json(200, contact)
            return

        if path == "/api/v1/invites/accept":
            raw_code = str(body.get("invite_code", "")).strip()
            if "@" in raw_code and not raw_code.startswith("WBG0:"):
                user_part, _domain_part = raw_code.split("@", 1)
                cid = f"WBG0:handle_{user_part.lower()}"
                alias = str(body.get("alias") or raw_code)
            else:
                cid = "WBG0:peer_bob_99"
                alias = str(body.get("alias") or "bob")
            contact = {
                "contact_id": cid,
                "alias": alias,
                "safety_code": SAFETY_CODE_FIXTURE,
                "verified": False,
            }
            st.contacts[cid] = contact
            st.publish_event("contact_updated", {"contact": contact})
            self._send_json(200, contact)
            return

        if path == "/api/v1/contacts/relay-copy-goal":
            cid = str(body["contact_id"])
            if body["copies"]:
                st.relay_copy_goals[cid] = body["copies"]
            else:
                st.relay_copy_goals.pop(cid, None)
            st.relay_copy_revision += 1
            snapshot = st.relay_copy_snapshot()
            st.publish_event("relay_copy_goals_updated", snapshot)
            self._send_json(200, snapshot)
            return

        if path == "/api/v1/contacts/relay-placement":
            if body["mode"] == "separate":
                if body.get("revision") != st.relay_placement_revision:
                    self._send_json(409, {"error": "changed"})
                    return
                if body["enabled"]:
                    st.separate_contacts.add(body["contact_id"])
                else:
                    st.separate_contacts.discard(body["contact_id"])
            elif body["mode"] == "storage_group":
                key, group = body.get("key"), body.get("group")
                if not (isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", key)
                        and type(group) is int and 0 <= group <= 32):
                    self._send_json(400, {"error": "bad_request"})
                    return
                if group:
                    st.storage_groups[key] = group
                else:
                    st.storage_groups.pop(key, None)
            elif body["mode"] == "default":
                st.relay_placements.pop(str(body["contact_id"]), None)
            else:
                st.relay_placements[str(body["contact_id"])] = body["keys"]
            st.relay_placement_revision += 1
            snapshot = st.relay_placement_snapshot()
            st.publish_event("relay_placements_updated", snapshot)
            self._send_json(200, snapshot)
            return

        if path == "/api/v1/contacts/removal":
            cid = str(body["contact_id"])
            if cid not in st.blocked_dm_contacts:
                self._send_json(409, {"error": "conflict"})
                return
            if body["removed"]:
                st.removed_dm_contacts[cid] = str(st.contacts[cid]["alias"])
            else:
                st.removed_dm_contacts.pop(cid, None)
            st.dm_blocks_revision += 1
            snapshot = st.dm_blocks_snapshot()
            st.publish_event("dm_blocks_updated", snapshot)
            self._send_json(200, snapshot)
            return

        if path == "/api/v1/contacts/dm-blocks":
            cid = str(body["contact_id"])
            if cid not in st.contacts or not isinstance(body.get("blocked"), bool):
                self._send_json(400, {"error": "bad_request"})
                return
            if body["blocked"]:
                st.blocked_dm_contacts.add(cid)
            elif cid in st.removed_dm_contacts:
                self._send_json(409, {"error": "conflict"})
                return
            else:
                st.blocked_dm_contacts.discard(cid)
            st.dm_blocks_revision += 1
            snapshot = st.dm_blocks_snapshot()
            st.publish_event("dm_blocks_updated", snapshot)
            self._send_json(200, snapshot)
            return

        if path == "/api/v1/contacts/dm-alerts":
            cid = str(body["contact_id"])
            if body["muted"]:
                st.muted_dm_alerts.add(cid)
            else:
                st.muted_dm_alerts.discard(cid)
            st.dm_alerts_revision += 1
            snapshot = st.dm_alerts_snapshot()
            st.publish_event("dm_alerts_updated", snapshot)
            self._send_json(200, snapshot)
            return

        if path == "/api/v1/fixture/incoming-dm":
            cid = str(body["contact_id"])
            msg_id = st.next_id("incoming-alert")
            message = {
                "message_id": msg_id, "scope_id": cid, "sender_id": cid,
                "sender_alias": "Private sender name", "body": "Private message body",
                "receipt_state": "DeliveredToRecipient", "created_at_ms": int(time.time() * 1000),
            }
            st.dm_messages.setdefault(cid, []).append(message)
            st.messages_index[msg_id] = message
            if not body.get("silent"):
                st.publish_event("dm_message", {"contact_id": cid, "message": message})
            self._send_json(200, {"message_id": msg_id})
            return

        if path == "/api/v1/fixture/peer-status":
            connected = body["connected"] is True
            peers = (list(st.peers) or ["relay.thedead.dog:8080"]) if connected else []
            st.publish_event("peer_status", {
                "peer_count": len(peers), "peers": peers,
                "relay_addr": st.relay_addr if connected else None,
            })
            self._send_json(200, {"updated": True})
            return

        if path == "/api/v1/fixture/dm-receipt":
            msg_id = str(body["message_id"])
            receipt = str(body.get("state", "DeliveredToRecipient"))
            if msg_id in st.messages_index:
                st.messages_index[msg_id]["receipt_state"] = receipt
            st.publish_event("dm_receipt", {"message_id": msg_id, "state": receipt})
            self._send_json(200, {"updated": True})
            return

        if path == "/api/v1/contacts/verify":
            cid = str(body.get("contact_id", ""))
            code = str(body.get("safety_code", ""))
            if cid not in st.contacts or code != st.contacts[cid]["safety_code"]:
                self._send_json(400, {"error": "safety_code_mismatch"})
                return
            st.contacts[cid]["verified"] = True
            st.publish_event("contact_updated", {"contact": st.contacts[cid]})
            self._send_json(200, {"contact_id": cid, "verified": True})
            return

        if path == "/api/v1/archives/discord":
            if body.get("authorized_to_retain") is not True:
                self._send_json(403, {"error": "explicit_user_consent_required"})
                return
            if "snapshot" in body:
                saved = body["snapshot"]["archive"]
                st.saved_discord_channels[saved["guild_id"] + "/" + saved["channel_id"]] = saved
                self._send_json(200, saved)
                return
            parts = [json.loads(raw) for raw in (body.get("source_parts") or [body["source_json"]])]
            archive = parts[0]
            saved = {
                "guild_id": archive["guild"]["id"],
                "channel_id": archive["channel"]["id"],
                "server": "Fixture server",
                "channel": archive["channel"]["name"],
                "channel_type": archive["channel"]["type"],
                "parent_id": archive["channel"].get("categoryId"),
                "entries": [
                    {"id": message["id"], "text": message["content"], "author": message["author"]["name"],
                     "timestamp": message["timestamp"], "reference": message.get("reference"),
                     "attachments": message.get("attachments", [])}
                    for part in parts
                    for message in part["messages"]
                ],
            }
            key = saved["guild_id"] + "/" + saved["channel_id"]
            prior = {entry["id"] for entry in st.saved_discord_channels.get(key, {}).get("entries", [])}
            submitted = {entry["id"] for entry in saved["entries"]}
            st.saved_discord_channels[key] = saved
            st.discord_change_id += 1
            change = {"change_id": st.discord_change_id}
            st.publish_event("discord_archive_changed", {
                "guild_id": saved["guild_id"], "channel_id": saved["channel_id"], **change,
            })
            self._send_json(200, {**saved, **(change if body.get("include_change_id") else {}), "import_summary": {
                "new_messages": len(submitted - prior), "new_versions": 0,
                "unchanged_messages": len(submitted & prior),
                "resumed_observations": 1,
                "new_removal_reports": 1,
            }})
            return

        erase = re.fullmatch(r"/api/v1/archives/discord/(\d+)/(\d+)/messages/(\d+)/erase", path)
        if erase:
            guild_id, channel_id, message_id = erase.groups()
            if body.get("authorized_to_erase") is not True:
                self._send_json(403, {"error": "explicit_user_consent_required"})
                return
            saved = st.saved_discord_channels.get(f"{guild_id}/{channel_id}")
            if saved is None:
                self._send_json(404, {"error": "not_found"})
                return
            saved["entries"] = [entry for entry in saved["entries"] if entry["id"] != message_id]
            st.publish_event("discord_archive_message_erased", {
                "guild_id": guild_id, "channel_id": channel_id, "message_id": message_id,
            })
            self._send_json(200, {"erased": True})
            return

        if path == "/api/v1/archives/discord/open-message":
            key = body["guild_id"] + "/" + body["channel_id"]
            saved = st.saved_discord_channels.get(key)
            entries = sorted(saved["entries"], key=lambda entry: int(entry["id"])) if saved else []
            match = next((entry for entry in entries if entry["id"] == body["message_id"]), None)
            observation = body.get("observation_id")
            if not match or (observation and (observation != "a" * 64 or not match.get("previous_versions"))):
                self._send_json(404, {"error": "not_found"})
                return
            context = body.get("context") or 0
            selected = entries.index(match)
            nearby = [entry if entry is match else {**entry, "previous_versions": []}
                      for entry in entries[max(0, selected - context):selected + context + 1]]
            focus = {
                "message_id": match["id"], "observation_id": observation, "context_limit": 10,
                "channel_message_count": len(entries), "matched_previous_index": 0 if observation else None,
            }
            if context:
                focus["context"] = context
            self._send_json(200, {**saved, "entries": nearby, "focused_message": focus})
            return

        if path == "/api/v1/archives/discord/search":
            channel_filter = body.get("channel")
            channels = [
                saved for saved in st.saved_discord_channels.values()
                if not channel_filter or all(saved[key] == channel_filter[key] for key in ("guild_id", "channel_id"))
            ]
            hits = []
            terms = body["query"].lower().split()
            phrase = body.get("exact_phrase", "").lower()
            excluded = body.get("exclude_terms", "").lower().split()
            message_ref = body.get("message_ref", "").rsplit("/", 3)
            filename = body.get("attachment_name", "").lower()
            for saved in channels:
                if len(message_ref) == 4 and message_ref[1:3] != [saved["guild_id"], saved["channel_id"]]:
                    continue
                for entry in saved["entries"]:
                    if message_ref[-1] and entry["id"] != message_ref[-1]:
                        continue
                    text = entry["text"].lower()
                    if phrase not in text or any(term in text for term in excluded):
                        continue
                    author = body.get("author", "").lower()
                    source_day = entry["timestamp"][:10]
                    if author and author not in entry["author"].lower():
                        continue
                    if source_day < body.get("sent_from", "") or source_day > body.get("sent_through", "\uffff"):
                        continue
                    matching_file = next((item["fileName"] for item in entry.get("attachments", [])
                                          if filename and filename in item["fileName"].lower()), None)
                    if filename and not matching_file:
                        continue
                    if all(term in (entry["author"] + " " + entry["text"]).lower() for term in terms):
                        hits.append({
                            "guild_id": saved["guild_id"],
                            "channel_id": saved["channel_id"],
                            "channel_label": saved["channel"],
                            "message_id": entry["id"],
                            "author": entry["author"],
                            "timestamp": entry["timestamp"],
                            "excerpt": entry["text"],
                            "attachment_file_name": matching_file,
                        })
            self._send_json(200, {"hits": hits, "total": len(hits), "channels_searched": len(channels)})
            return

        if path.startswith("/api/v1/dms/") and path.endswith(("/send", "/send-once")):
            cid = unquote(path.rsplit("/", 2)[-2])
            msg_id = st.next_id("dm-msg")
            sender_id = st.account["account_id"] if st.account else "WBG0:local"
            msg = {
                "message_id": msg_id,
                "scope_kind": "dm",
                "scope_id": cid,
                "thread_root_id": None,
                "reply_to_id": body.get("reply_to_id"),
                "sender_id": sender_id,
                "body": str(body.get("body", "")),
                "attachments": body.get("attachments", []),
                "embed": body.get("embed"),
                "receipt_state": "QueuedLocal",
                "reactions": {},
                "created_at_ms": int(time.time() * 1000),
            }
            st.dm_messages.setdefault(cid, []).append(msg)
            st.messages_index[msg_id] = msg
            st.publish_event("dm_message", {"contact_id": cid, "message": msg})
            self._send_json(200, {"message": msg})
            return

        if path.startswith("/api/v1/dms/") and path.endswith("/read"):
            msg_id = str(body.get("message_id", ""))
            if msg_id in st.messages_index:
                st.messages_index[msg_id]["receipt_state"] = "ReadByRecipient"
                st.publish_event(
                    "dm_receipt", {"message_id": msg_id, "state": "ReadByRecipient", "local_read": True}
                )
            self._send_json(200, {"updated": True})
            return

        if path == "/api/v1/spaces":
            space_id = st.next_id("space")
            owner_id = st.account["account_id"] if st.account else "WBG0:local"
            space = {
                "space_id": space_id,
                "name": str(body.get("name", "Space")),
                "epoch": 1,
                "owner_id": owner_id,
                "members": [owner_id],
                "legacy_record": body.get("name") == "Reef Lab",
                "channels": [],
            }
            st.spaces[space_id] = space
            self._send_json(200, {"space": space})
            return

        if path == "/api/v1/spaces/join":
            space_id = body.get("accept", {}).get("space_id") or st.next_id("joined-space")
            space = {
                "space_id": space_id,
                "name": "Joined Mesh Guild",
                "epoch": 3,
                "members": ["WBG0:host_01", st.account["account_id"]],
                "channels": [
                    {"channel_id": f"{space_id}-general", "space_id": space_id, "name": "general", "kind": "text"},
                    {"channel_id": f"{space_id}-notes", "space_id": space_id, "name": "notes", "kind": "text"},
                ],
            }
            if space_id != "joined-space-incomplete":
                space["owner_id"] = "WBG0:host_01"
            st.spaces[space_id] = space
            self._send_json(200, {"space": space})
            return

        if path == "/api/v1/spaces/joined-space-local/remove-local":
            space = st.spaces.pop("joined-space-local")
            removal = {"space_id": space["space_id"], "channel_ids": [c["channel_id"] for c in space["channels"]]}
            st.publish_event("space_removed", removal)
            self._send_json(200, {"removed": True, **removal})
            return

        if path.startswith("/api/v1/spaces/") and path.endswith("/channels"):
            space_id = unquote(path[len("/api/v1/spaces/") : -len("/channels")])
            ch_id = st.next_id("chan")
            ch = {
                "channel_id": ch_id,
                "space_id": space_id,
                "name": str(body.get("name", "general")),
                "kind": str(body.get("kind", "text")),
            }
            st.spaces[space_id]["channels"].append(ch)
            self._send_json(200, {"channel": ch})
            return

        if path.startswith("/api/v1/spaces/") and path.endswith(("/invite-review", "/invite-reviewed")):
            space_id = unquote(path.split("/")[-2])
            contact_id = str(body.get("contact_id", ""))
            space = st.spaces[space_id]
            contact = st.contacts[contact_id]
            members = space["members"]
            recipient = {
                "space_id": space_id, "space_name": space["name"], "legacy_record": space["legacy_record"],
                "contact_id": contact_id,
            }
            review = {
                **recipient, "owner_id": space["owner_id"], "epoch": space["epoch"],
                "members": list(reversed(members)), "alias": contact["alias"], "verified": contact["verified"],
            }
            if path.endswith("/invite-review"):
                self._send_json(200, {**recipient, "review": review})
                return
            if body.get("review") != review:
                self._send_json(409, {"error": "conflict"})
                return
            if contact_id and contact_id not in members:
                members.append(contact_id)
            st.publish_event("space_updated", {"space": st.spaces[space_id]})
            epoch = int(st.spaces[space_id]["epoch"])
            self._send_json(
                200,
                {"space_invite_code": f"WBG0:space_inv_{space_id}", "epoch": epoch},
            )
            return

        if path.startswith("/api/v1/spaces/") and path.endswith(("/revoke", "/revoke-review", "/revoke-reviewed")):
            space_id = unquote(path.split("/")[-2])
            member_id = str(body.get("member_id", ""))
            space = st.spaces[space_id]
            contact = st.contacts.get(member_id, {})
            review = {
                "space_id": space_id, "space_name": space["name"], "epoch": space["epoch"],
                "owner_id": space["owner_id"], "members": sorted(space["members"]),
                "member_id": member_id, "alias": contact.get("alias"), "verified": contact.get("verified", False),
                "legacy_record": space["legacy_record"],
            }
            if path.endswith("/revoke-review"):
                self._send_json(200, review)
                return
            if path.endswith("/revoke-reviewed") and (body.get("review") != review or body.get("confirm") is not True):
                self._send_json(409, {"error": "conflict"})
                return
            space["members"] = [m for m in space["members"] if m != member_id]
            space.setdefault("revoked_members", []).append(member_id)
            space["epoch"] = int(space["epoch"]) + 1
            st.publish_event("space_updated", {"space": space})
            self._send_json(
                200, {"space_id": space_id, "new_epoch": space["epoch"]}
            )
            return

        if path.startswith("/api/v1/spaces/") and path.endswith("/lift-revocation"):
            space = st.spaces[unquote(path.split("/")[-2])]
            if body.get("expected_epoch") != space["epoch"] or body.get("member_id") not in space.get("revoked_members", []):
                self._send_json(409, {"error": "conflict"})
                return
            space["revoked_members"].remove(body["member_id"])
            if not space["revoked_members"]:
                del space["revoked_members"]
            st.publish_event("space_updated", {"space": space})
            self._send_json(200, {"space": space})
            return

        if path.startswith(("/api/v1/channels/", "/api/v1/spaces/")) and path.endswith("/search"):
            _, _, _, scope, raw_id, _ = path.split("/")
            scope_id = unquote(raw_id)
            if scope == "spaces":
                space = st.spaces.get(scope_id)
                if space is None:
                    self._send_json(404, {"error": "Space not found"})
                    return
                channel_ids = [channel["channel_id"] for channel in space["channels"]]
            else:
                channel_ids = [scope_id]
            query = str(body.get("query", "")).casefold()
            matches = [
                {
                    "message_id": message["message_id"],
                    "channel_id": channel_id,
                    "thread_root_id": message.get("thread_root_id"),
                    "sender_id": message["sender_id"],
                    "sender_alias": "Fixture member",
                    "excerpt": message["body"],
                    "created_at_ms": message["created_at_ms"],
                }
                for channel_id in channel_ids
                for message in st.channel_messages.get(channel_id, [])
                if query in str(message["body"]).casefold()
            ]
            self._send_json(200, {"matches": matches, "next": None})
            return

        if path.startswith("/api/v1/channels/") and path.endswith("/send"):
            ch_id = unquote(path[len("/api/v1/channels/") : -len("/send")])
            msg_id = st.next_id("ch-msg")
            sender_id = st.account["account_id"] if st.account else "WBG0:local"
            msg = {
                "message_id": msg_id,
                "scope_kind": "channel",
                "scope_id": ch_id,
                "thread_root_id": body.get("thread_root_id"),
                "reply_to_id": body.get("reply_to_id"),
                "sender_id": sender_id,
                "body": str(body.get("body", "")),
                "attachments": body.get("attachments", []),
                "embed": body.get("embed"),
                "receipt_state": "DeliveredToRecipient",
                "reactions": {},
                "created_at_ms": int(time.time() * 1000),
            }
            st.channel_messages.setdefault(ch_id, []).append(msg)
            st.messages_index[msg_id] = msg
            st.publish_event("channel_message", {"channel_id": ch_id, "message": msg})
            self._send_json(200, {"message": msg})
            return

        if path.startswith("/api/v1/messages/") and path.endswith("/react"):
            msg_id = unquote(path[len("/api/v1/messages/") : -len("/react")])
            emoji = str(body.get("emoji", "👍"))
            remove = bool(body.get("remove", False))
            actor = st.account["account_id"] if st.account else "WBG0:local"
            msg = st.messages_index[msg_id]
            reactions: dict[str, list[str]] = msg.setdefault("reactions", {})
            actors = reactions.setdefault(emoji, [])
            if remove:
                if actor in actors:
                    actors.remove(actor)
                if not actors:
                    reactions.pop(emoji, None)
            elif actor not in actors:
                actors.append(actor)
            st.publish_event(
                "reaction_update", {"message_id": msg_id, "reactions": reactions}
            )
            self._send_json(200, {"message_id": msg_id, "reactions": reactions})
            return

        if path.startswith("/api/v1/messages/") and path.endswith("/edit"):
            msg_id = unquote(path[len("/api/v1/messages/") : -len("/edit")])
            if msg_id not in st.messages_index or st.messages_index[msg_id].get("deleted"):
                self._send_json(404, {"error": "message_not_found"})
                return
            new_body = str(body.get("body", "")).strip()
            if not new_body:
                self._send_json(400, {"error": "empty_body"})
                return
            edited_at_ms = int(time.time() * 1000)
            msg = st.messages_index[msg_id]
            msg["body"] = new_body
            msg["edited_at_ms"] = edited_at_ms
            st.publish_event(
                "message_edited",
                {
                    "message_id": msg_id,
                    "body": new_body,
                    "edited_at_ms": edited_at_ms,
                    "scope_id": msg["scope_id"],
                },
            )
            self._send_json(200, {"message": msg})
            return

        if path.startswith("/api/v1/dms/") and path.endswith("/watch-sync"):
            contact_id = unquote(path[len("/api/v1/dms/") : -len("/watch-sync")])
            fixture_activity = body.get("fixture_activity")
            if fixture_activity:
                st.publish_event("watch_sync", fixture_activity)
                self._send_json(200, {"sent": True})
                return
            if body["signal"]["action"] == "request":
                st.watch_requests += 1
                playing = st.watch_requests == 1
                update = {
                    **body,
                    "signal": {
                        "action": "playback",
                        "playing": playing,
                        "position_ms": 4250 if playing else 9500,
                    },
                }
                if playing and "youtube_video_id" not in body:
                    update["signal"]["rate_milli"] = 1500
                st.publish_event(
                    "watch_sync", {"contact_id": "WBG0:other", "sequence": 999, "request": update}
                )
                st.publish_event(
                    "watch_sync", {
                        "contact_id": contact_id, "sequence": st.watch_requests, "request": update,
                        "sent_at_ms": int(time.time() * 1000) - 3000,
                    }
                )
            self._send_json(200, {"sent": True})
            return

        if path == "/api/v1/typing":
            scope_kind = str(body.get("scope_kind", "dm"))
            scope_id = str(body.get("scope_id", ""))
            sender_id = st.account["account_id"] if st.account else "WBG0:local"
            sender_alias = st.account["alias"] if st.account else "local"
            ev_payload = {
                "scope_kind": scope_kind,
                "scope_id": scope_id,
                "sender_id": sender_id,
                "sender_alias": sender_alias,
            }
            st.typing_events.append(ev_payload)
            st.publish_event("typing", ev_payload)
            self._send_json(200, {"sent": True})
            return

        if path.startswith("/api/v1/messages/") and path.endswith("/delete-for-me"):
            msg_id = unquote(path[len("/api/v1/messages/") : -len("/delete-for-me")])
            msg = st.messages_index[msg_id]
            review = {
                "account_id": st.account["account_id"], "contact_id": msg["scope_id"],
                "message_id": msg_id, "created_at_ms": msg["created_at_ms"],
                "edited_at_ms": msg.get("edited_at_ms"),
            }
            if body != {"confirm": True, "review": review} or msg["sender_id"] != msg["scope_id"]:
                self._send_json(409, {"error": "message_changed"})
                return
            msg.update(deleted=True, body="")
            # The initiating browser must also clean up without a live event.
            self._send_json(200, {"deleted": True, "local_only": True, "message_id": msg_id})
            return

        if path.startswith("/api/v1/messages/") and path.endswith("/delete"):
            msg_id = unquote(path[len("/api/v1/messages/") : -len("/delete")])
            if msg_id in st.messages_index:
                st.messages_index[msg_id]["deleted"] = True
                st.messages_index[msg_id]["body"] = ""
            st.publish_event("message_deleted", {"message_id": msg_id})
            self._send_json(200, {"deleted": True, "message_id": msg_id})
            return

        schedule = re.fullmatch(r"/api/v1/messages/([^/]+)/attachments/(\d+)/schedule-relay-repair", path)
        if schedule:
            message_id, index = schedule.groups()
            if body.get("user_consented") is not True:
                self._send_json(403, {"error": "explicit_user_consent_required"})
                return
            job_id = int(st.next_id("repair").split("-")[-1])
            st.relay_repair_jobs[job_id] = {
                "id": job_id, "message_id": unquote(message_id), "attachment_index": int(index),
                "relay_spec": body["relay_spec"], "last_result": "reported_complete",
                "next_check_ms": int(time.time() * 1000) + 600_000,
            }
            self._send_json(200, {"id": job_id})
            return

        if path == "/api/v1/media/cancel-relay-repair":
            job = st.relay_repair_jobs.pop(int(body["id"]), None)
            if job is None:
                self._send_json(404, {"error": "not_found"})
            else:
                self._send_json(200, {"cancelled": True})
            return

        if re.fullmatch(r"/api/v1/messages/[^/]+/attachments/\d+/(restore-relay-copy(-to)?|handoff-relay-copy|repair-relay-copy)", path):
            if body.get("user_consented") is not True:
                self._send_json(403, {"error": "explicit_user_consent_required"})
            else:
                self._send_json(200, {"replicas_stored": 1, "earliest_relay_expiry_ms": 1796083200000})
            return

        remove_local = re.fullmatch(r"/api/v1/messages/([^/]+)/attachments/(\d+)/remove-local", path)
        if remove_local:
            msg_id, index = remove_local.groups()
            message = st.messages_index.get(unquote(msg_id), {})
            attachments = message.get("attachments", [])
            if int(index) >= len(attachments):
                self._send_json(404, {"error": "not_found"})
                return
            cid = attachments[int(index)]["blob_cid"]
            removed = int(cid in st.offline_media)
            st.offline_media.discard(cid)
            self._send_json(200, {"removed_chunks": removed})
            return

        if path == "/api/v1/media/upload":
            cid = "WBG0:cid_" + secrets.token_hex(8)
            media_key = secrets.token_hex(32)
            raw_bytes = base64.b64decode(str(body.get("data_b64", "")).encode("ascii"))
            st.media_blobs[cid] = {
                "filename": str(body.get("filename", "file.bin")),
                "mime": str(body.get("mime", "application/octet-stream")),
                "data_b64": str(body.get("data_b64", "")),
                "media_key": media_key,
            }
            st.offline_media.add(cid)
            chunk_count = max(1, (len(raw_bytes) + 65535) // 65536)
            att = {
                "blob_cid": cid,
                "media_key": media_key,
                "filename": str(body.get("filename", "file.bin")),
                "mime": str(body.get("mime", "application/octet-stream")),
                "total_bytes": len(raw_bytes),
                "chunk_count": chunk_count,
            }
            self._send_json(200, {
                "attachment": att, "replicas_stored": 0,
                "relays_attempted": 1, "relays_without_space": 1,
            })
            return

        if path in {
            "/api/v1/media/commons/search",
            "/api/v1/media/commons/preview",
            "/api/v1/media/commons/acquire",
            "/api/v1/media/commons/video/acquire",
            "/api/v1/media/commons/png/preview",
            "/api/v1/media/commons/png/acquire",
            "/api/v1/media/commons/jpeg/preview",
            "/api/v1/media/commons/jpeg/acquire",
        }:
            if body.get("user_consented") is not True:
                self._send_json(403, {"error": "explicit_user_consent_required"})
                return
            mime, title = {
                "video": ("video/webm", "Fixture.webm"),
                "png": ("image/png", "Fixture.png"),
                "jpeg": ("image/jpeg", "Fixture.jpg"),
            }.get(path.split("/")[-2], ("image/gif", "Nutation.gif"))
            source = {
                "page_id": 41, "revision": "7" * 40,
                "page_url": "https://commons.wikimedia.org/wiki/File:" + title,
                "license": "CC0", "creator": "Fixture author",
            }
            if path.endswith("/search"):
                self._send_json(200, {"choices": [{"title": title, "source": source}]})
                return
            if path.endswith("/preview"):
                self._send_json(200, {"choice": {"title": title, "size": 3, "source": source}})
                return
            cid = "WBG0:commons_fixture" + ("" if mime == "image/gif" else title)
            key = "01" * 32
            st.media_blobs[cid] = {"filename": title, "mime": mime, "data_b64": "AQID", "media_key": key}
            st.offline_media.add(cid)
            self._send_json(200, {"attachment": {
                "blob_cid": cid, "media_key": key, "filename": title, "mime": mime,
                "total_bytes": 3, "chunk_count": 1, "commons_source": source,
            }})
            return

        if path in ("/api/v1/media/download", "/api/v1/media/local-preview"):
            preview = path.endswith("/local-preview")
            att = body.get("attachment")
            if not isinstance(att, dict):
                self._send_json(400, {"error": "missing_attachment"})
                return
            cid = str(att.get("blob_cid", ""))
            entry = st.media_blobs.get(cid)
            local_only = preview or bool(body.get("local_only"))
            if (
                not entry
                or entry["media_key"] != att.get("media_key")
                or (local_only and cid not in st.offline_media)
            ):
                if preview:
                    self._send_json(200, {"available_offline": False})
                else:
                    self._send_json(404, {"error": "blob_or_key_invalid"})
                return
            persist = bool(body.get("cache_on_disk", True)) and not local_only
            if persist:
                st.offline_media.add(cid)
            payload = {
                "filename": entry["filename"],
                "mime": entry["mime"],
                "data_b64": entry["data_b64"],
                "available_offline": cid in st.offline_media,
            }
            if persist:
                payload["cache_saved"] = True
            self._send_json(200, payload)
            return

        if path == "/api/v1/embeds/unfurl":
            if body.get("user_consented") is not True:
                self._send_json(403, {"error": "explicit_user_consent_required"})
                return
            url = str(body.get("url", ""))
            self._send_json(
                200,
                {
                    "embed": {
                        "url": url,
                        "site_name": "Consented Local Unfurl",
                        "title": "Sanitized Preview",
                        "description": "Fetched only after explicit user consent.",
                    }
                },
            )
            return

        if path == "/api/v1/calls/join":
            room_id = str(body.get("room_id", "lobby"))
            actor = st.account["account_id"] if st.account else "WBG0:local"
            roster = st.active_calls.setdefault(room_id, [])
            if actor not in roster:
                roster.append(actor)
            st.publish_event(
                "call_state", {"room_id": room_id, "participants": list(roster)}
            )
            self._send_json(
                200,
                {"room_id": room_id, "joined": True, "participants": list(roster)},
            )
            return

        if path == "/api/v1/calls/leave":
            room_id = str(body.get("room_id", "lobby"))
            actor = st.account["account_id"] if st.account else "WBG0:local"
            if room_id in st.active_calls:
                st.active_calls[room_id] = [
                    m for m in st.active_calls[room_id] if m != actor
                ]
                if not st.active_calls[room_id]:
                    st.active_calls.pop(room_id, None)
            st.publish_event("call_state", {"room_id": room_id, "participants": []})
            self._send_json(200, {"room_id": room_id, "left": True})
            return

        if path == "/api/v1/calls/frame":
            frame_ev = {
                "room_id": str(body.get("room_id", "lobby")),
                "kind": str(body.get("kind", "audio")),
                "data_b64": str(body.get("data_b64", "")),
                "sender_id": st.account["account_id"] if st.account else "WBG0:local",
            }
            st.call_frames.append(frame_ev)
            st.publish_event("call_frame", frame_ev)
            self._send_json(200, {"accepted": True})
            return

        self._send_json(404, {"error": "not_found"})


MockWbgDaemonHandler = MockWbgdHandler


class MockWbgdServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, capability: str) -> None:
        self.state = MockWbgdState(capability)
        super().__init__(("127.0.0.1", 0), MockWbgdHandler)


class WobbegongSecureClientTests(unittest.TestCase):
    """End-to-end verification of launch.py gateway and UI assets."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="wbg-client-test-"))
        self.capability = secrets.token_hex(32)
        self.mock_daemon = MockWbgdServer(self.capability)
        self.daemon_thread = threading.Thread(
            target=self.mock_daemon.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.daemon_thread.start()

        self.ipc_path = self.temp_dir / "daemon-ipc.json"
        self.ipc_path.write_text(
            json.dumps(
                {
                    "api_url": f"http://127.0.0.1:{self.mock_daemon.server_port}",
                    "capability": self.capability,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(self.ipc_path, 0o600)

        ipc_cfg = launch.load_daemon_ipc(self.temp_dir)
        self.gateway = launch.WbgGatewayServer("127.0.0.1", 0, ipc_cfg)
        self.gateway_thread = threading.Thread(
            target=self.gateway.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.gateway_thread.start()

    def tearDown(self) -> None:
        self.mock_daemon.state.close_subscribers()
        self.gateway.shutdown_cleanly()
        self.mock_daemon.shutdown()
        self.mock_daemon.server_close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.gateway.server_port, timeout=5.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, data
        finally:
            conn.close()

    def _obtain_ui_session_cookie(self) -> str:
        status, hdrs, _ = self._raw_request("GET", "/")
        self.assertEqual(status, 200)
        raw_set_cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", raw_set_cookie)
        self.assertIn("SameSite=Strict", raw_set_cookie)
        jar = cookies.SimpleCookie()
        jar.load(raw_set_cookie)
        morsel = jar.get(launch.SESSION_COOKIE_NAME)
        self.assertIsNotNone(morsel)
        assert morsel is not None
        return f"{launch.SESSION_COOKIE_NAME}={morsel.value}"

    def _ui_api(
        self, cookie_header: str, method: str, path: str, payload: dict[str, object] | None = None
    ) -> tuple[int, dict[str, object]]:
        hdrs = {
            "Cookie": cookie_header,
            "X-Wbg-Ui-Request": "1",
            "Accept": "application/json",
        }
        raw_body: bytes | None = None
        if method == "POST":
            hdrs["Content-Type"] = "application/json"
            raw_body = json.dumps(payload if payload is not None else {}).encode("utf-8")
        status, _, resp_bytes = self._raw_request(method, path, body=raw_body, headers=hdrs)
        return status, json.loads(resp_bytes.decode("utf-8"))

    def test_01_non_loopback_bind_and_ipc_refusal(self) -> None:
        for bad_host in ("0.0.0.0", "localhost", "::1", "192.168.1.25", "127.0.0.2"):
            with self.assertRaises(launch.LoopbackSecurityError):
                launch.validate_loopback_host(bad_host)
            with self.assertRaises(launch.LoopbackSecurityError):
                launch.WbgGatewayServer(bad_host, 0, self.gateway.daemon_ipc)

        for bad_listen in ("0.0.0.0:9000", "localhost:9000", "[::1]:9000"):
            with self.assertRaises(launch.LoopbackSecurityError):
                launch.parse_loopback_host_port(bad_listen)

        # CLI main() exits with code 2 on non-loopback host or listen-addr
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(launch.main(["--ui-host", "0.0.0.0", "--no-browser"]), 2)
            self.assertEqual(
                launch.main(["--listen-addr", "0.0.0.0:9000", "--no-browser"]), 2
            )

        # daemon-ipc.json pointing outside 127.0.0.1 or carrying query string is rejected
        bad_dir = self.temp_dir / "bad-ipc"
        bad_dir.mkdir()
        bad_descriptor = bad_dir / "daemon-ipc.json"
        for bad_url in (
            "http://0.0.0.0:9000",
            "http://localhost:9000",
            "https://127.0.0.1:9000",
            "http://127.0.0.1:9000?cap=1",
        ):
            bad_descriptor.write_text(
                json.dumps({"api_url": bad_url, "capability": self.capability}),
                encoding="utf-8",
            )
            bad_descriptor.chmod(0o600)
            with self.assertRaises(launch.LoopbackSecurityError):
                launch.load_daemon_ipc(bad_dir)

        raw = self.ipc_path.read_bytes()
        limit = launch.MAX_DAEMON_IPC_BYTES
        bad_descriptor.write_bytes(raw.ljust(limit, b" "))
        self.assertEqual(launch.load_daemon_ipc(bad_dir).port, self.mock_daemon.server_port)
        bad_descriptor.write_bytes(raw.ljust(limit + 1, b" "))
        with self.assertRaisesRegex(launch.LoopbackSecurityError, "control file"):
            launch.load_daemon_ipc(bad_dir)
        if os.name == "posix":
            bad_descriptor.write_bytes(raw)
            dir_link = self.temp_dir / "linked vault directory"
            dir_link.symlink_to(bad_dir, target_is_directory=True)
            self.assertEqual(launch.load_daemon_ipc(dir_link).port, self.mock_daemon.server_port)
            bad_descriptor.chmod(0o644)
            with self.assertRaisesRegex(launch.LoopbackSecurityError, "control file"):
                launch.load_daemon_ipc(bad_dir)
            bad_descriptor.chmod(0o600)
            alias = self.temp_dir / "another descriptor name"
            os.link(bad_descriptor, alias)
            with self.assertRaisesRegex(launch.LoopbackSecurityError, "control file"):
                launch.load_daemon_ipc(bad_dir)
            alias.unlink()
            bad_descriptor.replace(alias)
            bad_descriptor.symlink_to(alias)
            with self.assertRaisesRegex(launch.LoopbackSecurityError, "control file"):
                launch.load_daemon_ipc(bad_dir)

        # DNS-rebinding / invalid Host header blocked with 403
        status, _, _ = self._raw_request(
            "GET", "/", headers={"Host": "attacker.example:18420"}
        )
        self.assertEqual(status, 403)

    def test_02_csrf_cookie_capability_and_query_string_rejection(self) -> None:
        cookie_hdr = self._obtain_ui_session_cookie()

        # 1. Unauthenticated /api/v1/status -> 401
        status, _, body = self._raw_request("GET", "/api/v1/status")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body), {"error": "unauthorized"})

        # 2. Cookie without X-Wbg-Ui-Request CSRF header -> 401
        status, _, _ = self._raw_request(
            "GET", "/api/v1/status", headers={"Cookie": cookie_hdr}
        )
        self.assertEqual(status, 401)

        # 3. X-Wbg-Ui-Request header without valid session cookie -> 401
        status, _, _ = self._raw_request(
            "GET", "/api/v1/status", headers={"X-Wbg-Ui-Request": "1"}
        )
        self.assertEqual(status, 401)
        status, _, _ = self._raw_request(
            "GET",
            "/api/v1/status",
            headers={"Cookie": "wbg_ui_session=forged", "X-Wbg-Ui-Request": "1"},
        )
        self.assertEqual(status, 401)

        # 4. Direct X-Wbg-Capability header: wrong rejected (401), valid accepted (200)
        status, _, _ = self._raw_request(
            "GET", "/api/v1/status", headers={"X-Wbg-Capability": "0" * 64}
        )
        self.assertEqual(status, 401)

        status, _, body = self._raw_request(
            "GET", "/api/v1/status", headers={"X-Wbg-Capability": self.capability}
        )
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["unlocked"])

        with patch.object(self.gateway, "register_upstream") as forward:
            for method, path in (
                ("GET", "/api/v1/ui/sessions"),
                ("POST", "/api/v1/ui/cancel-code"),
                ("POST", "/api/v1//ui/access-code"),
                ("POST", "/api/v1/%75i/revoke-access"),
                ("GET", "/api/v1/host/relay-uploads"),
                ("POST", "/api/v1//%68ost/relay-uploads"),
            ):
                status, _, body = self._raw_request(
                    method, path, headers={"Cookie": cookie_hdr, "X-Wbg-Ui-Request": "1"},
                )
                self.assertEqual(status, 404)
                self.assertEqual(json.loads(body), {"error": "not_found"})
            forward.assert_not_called()

        # A forwarded browser port is valid when Origin matches Host.
        for origin, expected in (
            ("http://127.0.0.1:28420", 200),
            ("http://127.0.0.1:28421", 401),
            ("null", 401),
        ):
            status, _, _ = self._raw_request(
                "GET",
                "/api/v1/status",
                headers={
                    "Host": "127.0.0.1:28420",
                    "Origin": origin,
                    "Cookie": cookie_hdr,
                    "X-Wbg-Ui-Request": "1",
                },
            )
            self.assertEqual(status, expected, origin)

        forwarded_port = 28421 if self.gateway.server_port == 28420 else 28420
        for origin, site, cookie, expected in (
            ({}, "same-origin", cookie_hdr, 404),
            ({"Origin": f"http://127.0.0.1:{forwarded_port}"}, "same-origin", cookie_hdr, 404),
            ({"Origin": "http://127.0.0.1:28422"}, "same-origin", cookie_hdr, 401),
            ({}, "same-site", cookie_hdr, 401),
            ({}, "same-origin", "", 401),
        ):
            status, headers, body = self._raw_request(
                "GET",
                "/media/video/missing/0",
                headers={
                    "Host": f"127.0.0.1:{forwarded_port}",
                    "Cookie": cookie,
                    "Sec-Fetch-Site": site,
                    "Sec-Fetch-Dest": "video",
                    **origin,
                },
            )
            self.assertEqual(status, expected, body)
            if status == 404:
                self.assertEqual(json.loads(body), {"error": "not_found"})
                self.assertEqual(headers.get("cross-origin-resource-policy"), "same-origin")

        # 5. ANY URL containing '?' is rejected with 401 even when fully authenticated
        for method, query_path in (
            ("GET", "/?capability=" + self.capability),
            ("GET", "/app.js?v=1"),
            ("GET", "/api/v1/status?foo=bar"),
            ("POST", "/api/v1/account/lock?token=1"),
            ("OPTIONS", "/api/v1/status?probe=1"),
        ):
            st_code, _, err_bytes = self._raw_request(
                method,
                query_path,
                body=b"{}" if method == "POST" else None,
                headers={
                    "Cookie": cookie_hdr,
                    "X-Wbg-Ui-Request": "1",
                    "X-Wbg-Capability": self.capability,
                },
            )
            self.assertEqual(st_code, 401, f"Expected 401 on {method} {query_path}")
            self.assertEqual(json.loads(err_bytes), {"error": "unauthorized"})

    def test_03_static_ui_assets_csp_and_source_invariants(self) -> None:
        for route, expected_mime in (
            ("/", "text/html"),
            ("/index.html", "text/html"),
            ("/styles.css", "text/css"),
            ("/theme.js", "application/javascript"),
            ("/app.js", "application/javascript"),
            ("/gif-coffee.gif", "image/gif"),
        ):
            status, hdrs, raw = self._raw_request("GET", route)
            self.assertEqual(status, 200, route)
            self.assertIn(expected_mime, hdrs["content-type"])
            self.assertEqual(hdrs["content-security-policy"], launch.STRICT_CSP)
            self.assertEqual(hdrs["x-content-type-options"], "nosniff")
            self.assertGreater(len(raw), 256)

        # Path traversal attempt must fail with 404
        status, _, _ = self._raw_request("GET", "/../launch.py")
        self.assertEqual(status, 404)

        html_text = (CLIENT_DIR / "ui" / "index.html").read_text(encoding="utf-8")
        css_text = (CLIENT_DIR / "ui" / "styles.css").read_text(encoding="utf-8")
        js_text = (CLIENT_DIR / "ui" / "app.js").read_text(encoding="utf-8")
        launch_text = (CLIENT_DIR / "launch.py").read_text(encoding="utf-8")

        # Allow the two click-only policy links and keep external assets forbidden.
        html_without_policy_links = re.sub(
            r'<a href="https://(?:www\.youtube\.com/t/terms|policies\.google\.com/privacy)" '
            r'target="_blank" rel="noopener noreferrer">[^<]+</a>',
            "",
            html_text,
        )
        self.assertNotIn("https://", html_without_policy_links)
        self.assertNotIn("http://", html_text)
        self.assertNotIn("https://", css_text)
        self.assertNotIn("http://", css_text)

        # Zero inline event handlers in HTML (CSP script-src 'self')
        self.assertIsNone(re.search(r"\bon[a-z]+\s*=", html_text, re.IGNORECASE))

        # Static API paths carry no query component. The gateway and UI also reject queries at runtime.
        self.assertNotIn("?", launch_text)
        self.assertIsNone(re.search(r"""["']/api/v1/[a-z0-9_/.-]+\?""", js_text))
        # Allow punctuation in visible text and accessible names. Parse
        # attribute values so an encoded question mark in a URL is caught too.
        query_attributes = []

        class StaticReferences(HTMLParser):
            def handle_starttag(self, tag, attrs):
                for name, value in attrs:
                    if name not in {"aria-label", "title", "alt", "placeholder"} and "?" in (value or ""):
                        query_attributes.append((tag, name))

        references = StaticReferences()
        references.feed(html_text)
        references.close()
        self.assertEqual(query_attributes, [])
        self.assertNotIn("?", css_text)

        # Zero alice/bob placeholders anywhere in ui/* and zero innerHTML in ui/app.js
        for name, asset_txt in (
            ("ui/index.html", html_text),
            ("ui/styles.css", css_text),
            ("ui/app.js", js_text),
        ):
            self.assertIsNone(
                re.search(r"\b(alice|bob)\b", asset_txt, re.IGNORECASE),
                f"Forbidden placeholder name in {name}",
            )
        self.assertNotIn("innerHTML", js_text)

        # Every static el("...") lookup in app.js matches an id="..." in index.html
        html_ids = set(re.findall(r'id="([^"]+)"', html_text))
        js_ids = set(re.findall(r'el\("([^"]+)"\)', js_text))
        self.assertEqual(js_ids - html_ids, set())
        self.assertIn("There is no passphrase reset", html_text)
        self.assertIn("The separate native recovery tools cannot open a browser vault", html_text)
        self.assertNotIn(".wbgbak", html_text)
        self.assertNotIn("/api/v1/backup/", js_text)
        self.assertNotRegex(html_text, r'id="gate-create-domain"[^>]*value=')

        # Verify all key IPC paths appear in ui/app.js
        for expected_endpoint in (
            "/api/v1/status",
            "/api/v1/account/create",
            "/api/v1/account/unlock",
            "/api/v1/account/lock",
            "/api/v1/server/select",
            "/api/v1/peers/connect",
            "/api/v1/invites/create",
            "/api/v1/invites/accept",
            "/api/v1/contacts",
            "/api/v1/contacts/resolve",
            "/api/v1/contacts/verify",
            "/api/v1/typing",
            "/api/v1/spaces",
            "/api/v1/spaces/join",
            "/api/v1/media/upload",
            "/api/v1/media/download",
            "/api/v1/embeds/unfurl",
            "/api/v1/calls/active",
            "/api/v1/calls/join",
            "/api/v1/calls/leave",
            "/api/v1/calls/frame",
            "/api/v1/events",
            "/edit",
        ):
            self.assertIn(expected_endpoint, js_text)

        # Node.js syntax check if `node` is installed
        node_bin = shutil.which("node")
        if node_bin:
            proc = subprocess.run(
                [node_bin, "--check", str(CLIENT_DIR / "ui" / "app.js")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_04_full_rest_and_streaming_ndjson_workflow(self) -> None:
        cookie_hdr = self._obtain_ui_session_cookie()

        # 1. Create account, lock, unlock
        st, created = self._ui_api(
            cookie_hdr,
            "POST",
            "/api/v1/account/create",
            {"alias": "reef-alice", "passphrase": "correct-horse-battery"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(created["alias"], "reef-alice")

        st, locked = self._ui_api(cookie_hdr, "POST", "/api/v1/account/lock", {})
        self.assertEqual(st, 200)
        self.assertTrue(locked["locked"])

        st, _ = self._ui_api(
            cookie_hdr, "POST", "/api/v1/account/unlock", {"passphrase": "wrong"}
        )
        self.assertEqual(st, 403)

        st, unlocked = self._ui_api(
            cookie_hdr,
            "POST",
            "/api/v1/account/unlock",
            {"passphrase": "correct-horse-battery"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(unlocked["alias"], "reef-alice")

        # 2. Open concurrent streaming POST /api/v1/events connection via gateway
        stream_conn = http.client.HTTPConnection(
            "127.0.0.1", self.gateway.server_port, timeout=5.0
        )
        stream_conn.request(
            "POST",
            "/api/v1/events",
            body=b"{}",
            headers={
                "Cookie": cookie_hdr,
                "X-Wbg-Ui-Request": "1",
                "Content-Type": "application/json",
                "Accept": "application/x-ndjson",
            },
        )
        stream_resp = stream_conn.getresponse()
        self.assertEqual(stream_resp.status, 200)
        self.assertIn("application/x-ndjson", stream_resp.getheader("Content-Type", ""))

        first_line = json.loads(stream_resp.readline().decode("utf-8"))
        self.assertEqual(first_line["event"], "peer_status")

        try:
            # 3. Connect peer / blind relay
            st, peer_res = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/peers/connect",
                {"addr": "127.0.0.1:19400", "relay": True},
            )
            self.assertEqual(st, 200)
            self.assertEqual(peer_res["peers"], ["127.0.0.1:19400"])
            ev_peer = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_peer["event"], "peer_status")

            # 4. Invites, Contacts, and 60-Digit Safety Code Verification
            st, inv = self._ui_api(cookie_hdr, "POST", "/api/v1/invites/create", {})
            self.assertEqual(st, 200)
            self.assertIn("WBG0:", str(inv["invite_code"]))

            st, contact = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/invites/accept",
                {"invite_code": "WBG0:peer_inv", "alias": "bob"},
            )
            self.assertEqual(st, 200)
            contact_id = str(contact["contact_id"])
            self.assertFalse(contact["verified"])
            _ = stream_resp.readline()  # contact_updated

            st, verified = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/contacts/verify",
                {"contact_id": contact_id, "safety_code": SAFETY_CODE_FIXTURE},
            )
            self.assertEqual(st, 200)
            self.assertTrue(verified["verified"])
            ev_ver = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_ver["event"], "contact_updated")
            self.assertTrue(ev_ver["data"]["contact"]["verified"])

            # 5. Media upload & download + Consent-Gated Unfurl + DM send & read receipt
            sample_png = b"\x89PNG\r\n\x1a\nencrypted-chunk-fixture"
            st, uploaded = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/media/upload",
                {
                    "filename": "diagram.png",
                    "mime": "image/png",
                    "data_b64": base64.b64encode(sample_png).decode("ascii"),
                },
            )
            self.assertEqual(st, 200)
            att_ref = uploaded["attachment"]

            st, downloaded = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/media/download",
                {"attachment": att_ref},
            )
            self.assertEqual(st, 200)
            self.assertEqual(
                base64.b64decode(str(downloaded["data_b64"])), sample_png
            )

            # Unfurl MUST fail without explicit consent and succeed with consent
            st, _ = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/embeds/unfurl",
                {"url": "https://example.org/post", "user_consented": False},
            )
            self.assertEqual(st, 403)

            st, unfurled = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/embeds/unfurl",
                {"url": "https://example.org/post", "user_consented": True},
            )
            self.assertEqual(st, 200)

            encoded_cid = contact_id.replace(":", "%3A")
            st, dm_sent = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/dms/{encoded_cid}/send",
                {
                    "body": "Hello over Double Ratchet",
                    "reply_to_id": None,
                    "attachments": [att_ref],
                    "embed": unfurled["embed"],
                },
            )
            self.assertEqual(st, 200)
            dm_msg_id = str(dm_sent["message"]["message_id"])
            self.assertEqual(dm_sent["message"]["receipt_state"], "QueuedLocal")
            _ = stream_resp.readline()  # dm_message

            st, _ = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/dms/{encoded_cid}/read",
                {"message_id": dm_msg_id},
            )
            self.assertEqual(st, 200)
            ev_rcpt = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_rcpt["event"], "dm_receipt")
            self.assertEqual(ev_rcpt["data"]["state"], "ReadByRecipient")

            # 6. Retired legacy backup routes stay absent with an unlocked vault.
            for operation in ("export", "restore"):
                st, refusal = self._ui_api(
                    cookie_hdr, "POST", f"/api/v1/backup/{operation}", {}
                )
                self.assertEqual(st, 404)
                self.assertEqual(refusal, {"error": "not_found"})

            # 7. Spaces, Channels (#text, #media, voice), Threads, Reactions, Tombstones, Epoch Revocation
            st, sp_res = self._ui_api(
                cookie_hdr, "POST", "/api/v1/spaces", {"name": "Coral Lab"}
            )
            self.assertEqual(st, 200)
            space_id = str(sp_res["space"]["space_id"])

            for ch_name, ch_kind in (("general", "text"), ("vault-media", "media"), ("ops-voice", "voice")):
                st, ch_res = self._ui_api(
                    cookie_hdr,
                    "POST",
                    f"/api/v1/spaces/{space_id}/channels",
                    {"name": ch_name, "kind": ch_kind},
                )
                self.assertEqual(st, 200)
                if ch_kind == "text":
                    text_channel_id = str(ch_res["channel"]["channel_id"])

            st, preview = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/spaces/{space_id}/invite-review",
                {"contact_id": contact_id},
            )
            self.assertEqual(st, 200)
            self.assertEqual(preview["review"]["contact_id"], contact_id)
            st, sp_inv = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/spaces/{space_id}/invite-reviewed",
                {"contact_id": contact_id, "review": preview["review"]},
            )
            self.assertEqual(st, 200)
            self.assertEqual(sp_inv["epoch"], 1)
            invited = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(invited["event"], "space_updated")
            self.assertIn(contact_id, invited["data"]["space"]["members"])

            st, joined_sp = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/spaces/join",
                {"space_invite_code": sp_inv["space_invite_code"]},
            )
            self.assertEqual(st, 200)
            self.assertIn("space", joined_sp)

            st, rev_res = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/spaces/{space_id}/revoke",
                {"member_id": contact_id},
            )
            self.assertEqual(st, 200)
            self.assertEqual(rev_res["new_epoch"], 2)
            ev_space = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_space["event"], "space_updated")
            self.assertEqual(ev_space["data"]["space"]["epoch"], 2)

            # Root channel message + thread reply + reaction + delete tombstone
            st, root_msg = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/channels/{text_channel_id}/send",
                {"body": "Thread root topic", "thread_root_id": None, "reply_to_id": None},
            )
            self.assertEqual(st, 200)
            root_id = str(root_msg["message"]["message_id"])
            _ = stream_resp.readline()  # channel_message

            st, thread_msg = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/channels/{text_channel_id}/send",
                {
                    "body": "Nested thread reply",
                    "thread_root_id": root_id,
                    "reply_to_id": root_id,
                },
            )
            self.assertEqual(st, 200)
            self.assertEqual(thread_msg["message"]["thread_root_id"], root_id)
            _ = stream_resp.readline()  # channel_message

            st, react_res = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/messages/{root_id}/react",
                {"emoji": "🔒", "remove": False},
            )
            self.assertEqual(st, 200)
            self.assertIn("🔒", react_res["reactions"])
            _ = stream_resp.readline()  # reaction_update

            st, del_res = self._ui_api(
                cookie_hdr, "POST", f"/api/v1/messages/{root_id}/delete", {}
            )
            self.assertEqual(st, 200)
            self.assertTrue(del_res["deleted"])
            ev_del = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_del["event"], "message_deleted")

            # 8. Encrypted Voice & Screen-Share Calls
            st, _ = self._ui_api(
                cookie_hdr, "POST", "/api/v1/calls/join", {"room_id": "ops-voice"}
            )
            self.assertEqual(st, 200)
            _ = stream_resp.readline()  # call_state

            st, active_calls = self._ui_api(cookie_hdr, "GET", "/api/v1/calls/active")
            self.assertEqual(st, 200)
            self.assertEqual(len(active_calls["calls"]), 1)

            for frame_kind in ("audio", "screen"):
                st, _ = self._ui_api(
                    cookie_hdr,
                    "POST",
                    "/api/v1/calls/frame",
                    {
                        "room_id": "ops-voice",
                        "kind": frame_kind,
                        "data_b64": base64.b64encode(b"encrypted-frame").decode("ascii"),
                    },
                )
                self.assertEqual(st, 200)
                ev_frame = json.loads(stream_resp.readline().decode("utf-8"))
                self.assertEqual(ev_frame["event"], "call_frame")
                self.assertEqual(ev_frame["data"]["kind"], frame_kind)

            st, _ = self._ui_api(
                cookie_hdr, "POST", "/api/v1/calls/leave", {"room_id": "ops-voice"}
            )
            self.assertEqual(st, 200)
            _ = stream_resp.readline()  # call_state

            # 9. Server domain select, user@domain.tld handle resolve, message edit & typing
            st, srv_status = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/server/select",
                {"domain": "thedead.dog"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(srv_status["home_domain"], "thedead.dog")
            self.assertEqual(srv_status["relay_addr"], "thedead.dog:8080")
            ev_srv = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_srv["event"], "peer_status")
            self.assertEqual(ev_srv["data"]["home_domain"], "thedead.dog")

            st, resolved_contact = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/contacts/resolve",
                {"address": "diver@thedead.dog", "alias": "diver"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(resolved_contact["alias"], "diver")
            ev_resolved = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_resolved["event"], "contact_updated")

            st, edited_res = self._ui_api(
                cookie_hdr,
                "POST",
                f"/api/v1/messages/{dm_msg_id}/edit",
                {"body": "Edited over Double Ratchet"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(edited_res["message"]["body"], "Edited over Double Ratchet")
            self.assertIsNotNone(edited_res["message"]["edited_at_ms"])
            ev_edited = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_edited["event"], "message_edited")
            self.assertEqual(ev_edited["data"]["body"], "Edited over Double Ratchet")

            st, typing_res = self._ui_api(
                cookie_hdr,
                "POST",
                "/api/v1/typing",
                {"scope_kind": "dm", "scope_id": contact_id},
            )
            self.assertEqual(st, 200)
            self.assertTrue(typing_res["sent"])
            ev_typing = json.loads(stream_resp.readline().decode("utf-8"))
            self.assertEqual(ev_typing["event"], "typing")
            self.assertEqual(ev_typing["data"]["scope_id"], contact_id)
        finally:
            stream_conn.close()

    def test_05_spawn_and_attach_daemon_lifecycle(self) -> None:
        # 1. Attach to already running mock daemon in self.temp_dir
        ipc, proc = launch.ensure_daemon(self.temp_dir, attach_only=True)
        self.assertIsNone(proc)
        self.assertEqual(ipc.port, self.mock_daemon.server_port)
        self.mock_daemon.state.public_handle_publication_enabled = False
        for attach_only in (True, False):
            with self.assertRaisesRegex(
                launch.DaemonStartupError, "running wbgd has public handle publication off"
            ):
                launch.ensure_daemon(
                    self.temp_dir, attach_only=attach_only, publish_public_handles=True
                )
        self.mock_daemon.state.public_handle_publication_enabled = True
        public_ipc, public_proc = launch.ensure_daemon(
            self.temp_dir, attach_only=True, publish_public_handles=True
        )
        self.assertIsNone(public_proc)
        self.assertEqual(public_ipc.port, self.mock_daemon.server_port)

        # 2. Spawn fresh standalone child mock daemon binary
        spawn_dir = self.temp_dir / "spawned-node"
        fake_bin = self.temp_dir / "fake-wbgd.py"
        fake_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import http.server, json, pathlib, secrets, sys\n"
            "data_dir = pathlib.Path(sys.argv[sys.argv.index('--data-dir') + 1])\n"
            "(data_dir / 'args.json').write_text(json.dumps(sys.argv[1:]))\n"
            "cap = secrets.token_hex(32)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        if self.headers.get('X-Wbg-Capability') != cap:\n"
            "            self.send_response(401); self.end_headers(); return\n"
            "        b = b'{\"unlocked\":false,\"listen_addr\":\"127.0.0.1:0\",\"peer_count\":0,\"account\":null}'\n"
            "        self.send_response(200); self.send_header('Content-Type','application/json')\n"
            "        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "srv = http.server.HTTPServer(('127.0.0.1', 0), H)\n"
            "descriptor = data_dir / 'daemon-ipc.json'\n"
            "descriptor.write_text(json.dumps({'api_url': f'http://127.0.0.1:{srv.server_port}', 'capability': cap}))\n"
            "descriptor.chmod(0o600)\n"
            "srv.serve_forever()\n",
            encoding="utf-8",
        )
        fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

        spawned_ipc, child = launch.ensure_daemon(
            spawn_dir,
            daemon_bin=str(fake_bin),
            publish_public_handles=True,
            startup_timeout=5.0,
        )
        self.assertIsNotNone(child)
        assert child is not None
        try:
            self.assertTrue(launch.probe_daemon_status(spawned_ipc))
            self.assertIn(
                "--publish-public-handles",
                json.loads((spawn_dir / "args.json").read_text(encoding="utf-8")),
            )
        finally:
            child.terminate()
            child.wait(timeout=5.0)

    def test_06_app_js_headless_runtime_against_gateway(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is not installed")

        cookie_hdr = self._obtain_ui_session_cookie()

        # Seed a snake_case receipt_state DM and broadcast snake_case dm_receipt
        # once a DM is sent from the UI to verify wbg_vault::ReceiptState compatibility.
        mock_state = self.mock_daemon.state
        mock_state.media_blobs["WBG0:unavailable_gif"] = {
            "filename": "unavailable.gif", "mime": "image/gif",
            "data_b64": "AQID", "media_key": "00" * 32,
        }
        mock_state.media_blobs["WBG0:preview_gif"] = {
            "filename": "../preview.gif.exe", "mime": "image/gif",
            "data_b64": "AQID", "media_key": "01" * 32,
        }

        def video_ref(name: str, mime: str = "video/webm") -> dict[str, object]:
            cid = f"WBG0:fixture_{name}"
            mock_state.media_blobs[cid] = {
                "filename": name,
                "mime": mime,
                "data_b64": "AQID",
                "media_key": secrets.token_hex(32),
            }
            return {
                "blob_cid": cid,
                "media_key": mock_state.media_blobs[cid]["media_key"],
                "filename": name,
                "mime": mime,
                "total_bytes": 3,
                "chunk_count": 1,
            }

        mock_state.dm_messages["WBG0:peer_bob_99"] = [
            {
                "message_id": "seed-read-msg-1",
                "scope_kind": "dm",
                "scope_id": "WBG0:peer_bob_99",
                "sender_id": "WBG0:peer_bob_99",
                "body": "Already read snake_case fixture",
                "attachments": [
                    {
                        "blob_cid": "WBG0:unavailable_gif",
                        "media_key": "00" * 32,
                        "filename": "unavailable.gif",
                        "mime": "image/gif",
                        "total_bytes": 42,
                        "chunk_count": 1,
                    },
                    video_ref("session.webm"),
                    video_ref("offline.webm"),
                    video_ref("quota.webm"),
                    {
                        "blob_cid": "WBG0:preview_gif",
                        "media_key": "01" * 32,
                        "filename": "../preview.gif.exe",
                        "mime": "image/gif",
                        "total_bytes": 3,
                        "chunk_count": 1,
                    },
                    # A familiar extension must never opt an unknown MIME type into streaming.
                    video_ref("full-only.mp4", "video/x-msvideo"),
                    video_ref("camera.MOV", "video/quicktime"),
                    video_ref("episode.m4v", "video/x-m4v"),
                    video_ref("film.mkv", "video/x-matroska"),
                    video_ref("archive.exe", "video/matroska"),
                ],
                "embed": None,
                "receipt_state": "read_by_recipient",
                "reactions": {},
                "created_at_ms": 1700000000000,
            },
            {
                "message_id": "seed-legacy-unconfirmed",
                "scope_kind": "dm",
                "scope_id": "WBG0:peer_bob_99",
                "sender_id": "WBG0:local_acct_01",
                "body": "Older delivery attempt",
                "receipt_state": "queued_local",
                "retry_pending": False,
                "created_at_ms": 1700000000001,
            },
            {
                "message_id": "seed-pending-dm",
                "scope_kind": "dm",
                "scope_id": "WBG0:peer_bob_99",
                "sender_id": "WBG0:local_acct_01",
                "body": "Waiting for recipient confirmation",
                "receipt_state": "accepted_by_carrier",
                "retry_pending": True,
                "created_at_ms": 1700000000002,
            },
        ]
        mock_state.messages_index["seed-read-msg-1"] = mock_state.dm_messages["WBG0:peer_bob_99"][0]
        mock_state.messages_index["seed-legacy-unconfirmed"] = mock_state.dm_messages["WBG0:peer_bob_99"][1]
        orig_publish = self.mock_daemon.state.publish_event

        def _hooked_publish(event_name: str, data: dict[str, object]) -> None:
            if event_name == "message_edited" and data.get("body") == "Edited while the stream was down":
                return
            if event_name == "message_deleted" and data.get("message_id") == "seed-legacy-unconfirmed":
                return
            orig_publish(event_name, data)
            if event_name == "channel_message":
                message = data.get("message")
                end_access = "End fixture Space access"
                if isinstance(message, dict) and message.get("body") in (
                    end_access, f"{end_access} without an event"
                ):
                    channel_id = data["channel_id"]
                    space_id = next(
                        space_id
                        for space_id, space in mock_state.spaces.items()
                        if any(channel["channel_id"] == channel_id for channel in space["channels"])
                    )
                    mock_state.spaces.pop(space_id)
                    if message["body"] == end_access:
                        orig_publish("space_removed", {"space_id": space_id, "channel_ids": [channel_id]})
                        orig_publish("channel_message", data)
            if event_name == "call_frame" and data.get("kind") == "screen":
                if data.get("data_b64") == base64.b64encode(b"resume-after-reconnect").decode():
                    orig_publish("call_state", {
                        "room_id": data["room_id"], "participants": [data["sender_id"], "WBG0:screen-three"],
                    })
                commands = {
                    "first": [("WBG0:screen-one", 1, True)],
                    "first-update": [("WBG0:screen-one", 2, True)],
                    "second": [("WBG0:screen-two", 2, True)],
                    "second-pending": [("WBG0:screen-two", 3, True)],
                    "stop": [("WBG0:screen-two", 4, False), ("WBG0:screen-two", 1, True)],
                    "stop-first": [("WBG0:screen-one", 3, False)],
                    "resume": [("WBG0:screen-three", 1, True)],
                    "pending": [("WBG0:screen-three", 2, True)],
                    "stale-during-reconnect": [("WBG0:screen-reloading", 1, True)],
                    "resume-after-reconnect": [("WBG0:screen-three", 3, True)],
                    "pending-before-hide": [("WBG0:screen-three", 4, True)],
                    "while-hidden": [("WBG0:screen-background", 1, True)],
                    "visible-again": [("WBG0:screen-background", 2, True)],
                    "still-live": [("WBG0:screen-background", 3, True)],
                    "speaker-screens": [("WBG0:peer_bob_99", 1, True), ("WBG0:audio-two", 1, True)],
                    "speaker-late": [("WBG0:peer_bob_99", 2, True)],
                    "speaker-back": [("WBG0:peer_bob_99", 3, True)],
                }
                for command, frames in commands.items():
                    if data.get("data_b64") == base64.b64encode(command.encode()).decode():
                        png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
                        for sender, seq, picture in frames:
                            orig_publish("call_frame", {
                                **data, "sender_id": sender, "seq": seq, "data_b64": png if picture else "",
                            })
                if data.get("data_b64") == base64.b64encode(b"peers-lost").decode():
                    orig_publish("peer_status", {"peer_count": 1})
                    orig_publish("peer_status", {"peer_count": 0, "peers": []})
                fixture = base64.b64decode(str(data.get("data_b64", "")))
                if fixture in (b"call-roster-peer-joined", b"participant-left"):
                    orig_publish("peer_status", {"peer_count": 1})
                if fixture.startswith(b"participant-audio "):
                    _, sender, packet = fixture.decode().split(" ", 2)
                    orig_publish("call_frame", {
                        **data, "kind": "audio", "sender_id": sender, "data_b64": packet,
                    })
                elif fixture == b"participant-left":
                    orig_publish("call_state", {
                        "room_id": "channel-" + data["room_id"], "participants": [data["sender_id"], "WBG0:audio-two"],
                    })
                elif fixture == b"participant-returned":
                    orig_publish("call_state", {
                        "room_id": data["room_id"],
                        "participants": [data["sender_id"], "WBG0:peer_bob_99", "WBG0:audio-two"],
                    })
                elif fixture == b"second-left":
                    orig_publish("call_state", {
                        "room_id": data["room_id"], "participants": [data["sender_id"], "WBG0:peer_bob_99"],
                    })
                elif fixture == b"camera-peer-joined":
                    orig_publish("call_state", {
                        "room_id": data["room_id"], "participants": [data["sender_id"], "WBG0:peer_bob_99"],
                    })
                elif fixture == b"call-roster-peer-joined":
                    orig_publish("call_state", {
                        "room_id": data["room_id"],
                        "participants": [data["sender_id"], "WBG0:joined-after-refresh", "WBG0:handle_navigator"],
                    })
                elif fixture in (b"camera-picture", b"camera-stop"):
                    frame = {**data, "kind": "camera", "sender_id": "WBG0:peer_bob_99",
                             "seq": 1, "data_b64": "/9j/2Q=="}
                    if fixture == b"camera-stop":
                        orig_publish("call_frame", {**frame, "seq": 2, "data_b64": ""})
                    orig_publish("call_frame", frame)
            if event_name == "typing":
                # Simulate remote peer typing back on the same scope so the UI bar renders
                if str(data.get("sender_id", "")) == "WBG0:local_acct_01":
                    orig_publish(
                        "typing",
                        {
                            "scope_kind": data.get("scope_kind", "dm"),
                            "scope_id": data.get("scope_id", ""),
                            "sender_id": "WBG0:handle_navigator",
                            "sender_alias": "navigator",
                        },
                    )
            if event_name == "dm_message":
                msg = data.get("message")
                if isinstance(msg, dict) and msg.get("message_id"):
                    orig_publish(
                        "dm_receipt",
                        {
                            "message_id": msg["message_id"],
                            "state": "delivered_to_recipient",
                        },
                    )
                    # Also broadcast an out-of-order lower-rank receipt to verify
                    # monotonic anti-regression in the client state reducer.
                    orig_publish(
                        "dm_receipt",
                        {
                            "message_id": msg["message_id"],
                            "state": "queued_local",
                        },
                    )

        self.mock_daemon.state.publish_event = _hooked_publish  # type: ignore[method-assign]

        harness_js = self.temp_dir / "dom_harness.mjs"
        harness_js.write_text(
            r"""
import fs from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { runInNewContext } from "node:vm";

const [htmlPath, appJsPath, baseUrl, cookieHeader, youtubeJsPath, themeJsPath] = process.argv.slice(2);
const html = fs.readFileSync(htmlPath, "utf8");
const appCode = fs.readFileSync(appJsPath, "utf8");

class FakeClassList {
  constructor(owner) { this.owner = owner; this.set = new Set(); }
  syncFromString(str) {
    this.set = new Set(String(str || "").split(/\s+/).filter(Boolean));
  }
  add(...names) { names.forEach((n) => n && this.set.add(n)); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) { this.set.delete(name); return false; }
      this.set.add(name); return true;
    }
    if (force) { this.set.add(name); return true; }
    this.set.delete(name); return false;
  }
  contains(name) { return this.set.has(name); }
}

class FakeElement {
  constructor(tag = "div", id = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this._className = "";
    this.classList = new FakeClassList(this);
    this.textContent = "";
    this.value = "";
    this.checked = true;
    this.disabled = false;
    this.title = "";
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.files = [];
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this.width = 640;
    this.height = 320;
    this.scrollTop = 0;
    this.scrollHeight = 100;
    this.currentTime = 0;
    this.playbackRate = 1;
    this.duration = 60;
    this.paused = true;
    this.readyState = 4;
    this.seeking = false;
  }
  get className() { return Array.from(this.classList.set).join(" "); }
  set className(v) { this._className = String(v || ""); this.classList.syncFromString(this._className); }
  get isConnected() {
    let root = this;
    while (root.parentNode) {
      root = root.parentNode;
    }
    return root === document.body || root === document.documentElement || byId.get(root.id) === root;
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === "data-theme") { this.dataset.theme = String(v); }
  }
  getAttribute(k) { return this.attributes[k] || null; }
  removeAttribute(k) { delete this.attributes[k]; if (["src", "href", "download"].includes(k)) this[k] = ""; }
  canPlayType(mime) { return ["video/quicktime", "video/x-msvideo"].includes(mime) ? "" : "maybe"; }
  play() {
    this.paused = false;
    if (this.srcObject?.frameSize) {
      [this.videoWidth, this.videoHeight] = this.srcObject.frameSize;
    }
    return Promise.resolve();
  }
  pause() { this.paused = true; }
  load() {}
  appendChild(child) {
    if (child && typeof child === "object") { child.parentNode = this; }
    this.children.push(child);
    return child;
  }
  insertBefore(newNode, refNode) {
    if (newNode && typeof newNode === "object") { newNode.parentNode = this; }
    const idx = this.children.indexOf(refNode);
    if (idx >= 0) { this.children.splice(idx, 0, newNode); } else { this.children.push(newNode); }
    return newNode;
  }
  removeChild(child) {
    this.children = this.children.filter((c) => c !== child);
    if (child) { child.parentNode = null; }
  }
  remove() { this.parentNode?.removeChild(this); }
  insertAdjacentElement(position, child) {
    if (position !== "afterend") {
      throw new Error("Unsupported adjacent insertion in the fixture");
    }
    const parent = this.parentNode;
    return parent ? parent.insertBefore(child, parent.children[parent.children.indexOf(this) + 1]) : null;
  }
  replaceChildren(...nodes) {
    for (const child of this.children) {
      if (child && typeof child === "object") { child.parentNode = null; }
    }
    this.children = [];
    nodes.forEach((n) => this.appendChild(n));
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) { this.listeners.set(type, []); }
    this.listeners.get(type).push(fn);
  }
  async dispatch(type, extra = {}) {
    const handlers = this.listeners.get(type) || [];
    const ev = Object.assign({ target: this, preventDefault() {}, stopPropagation() {} }, extra);
    for (const fn of handlers) {
      await fn(ev);
    }
  }
  focus() { document.activeElement = this; }
  select() {
    this.selectionStart = 0;
    this.selectionEnd = this.value.length;
  }
  contains(node) { return this === node || this.children.some((child) => child.contains?.(node)); }
  scrollIntoView(options) { this.scrolledIntoView = options; }
  querySelector(sel) {
    if (sel === ".receipt-badge" || sel === ".msg-actions" || sel === ".msg-footer-bar" || sel === ".msg-local-expiry") {
      return findNodes(this, node => node.classList?.contains(sel.slice(1)))[0] || null;
    }
    const key = sel === "[data-dm-retry]" ? "dmRetry" : sel === "[data-offline-dm]" ? "offlineDm" : null;
    return key ? findNodes(this, node => node.dataset?.[key] !== undefined)[0] || null : null;
  }
  querySelectorAll(sel) {
    if (sel === "button") {
      return findNodes(this, (node) => node.tagName === "BUTTON");
    }
    if (sel === "button:enabled") {
      return findNodes(this, (node) => node.tagName === "BUTTON" && !node.disabled);
    }
    if (sel === "[data-gif-focus]") {
      return findNodes(this, (node) => Boolean(node.dataset?.gifFocus));
    }
    return [];
  }
  click() {
    if (this.tagName === "A" && this.download) savedDownloadNames.push(this.download);
    return this.dispatch("click");
  }
  getContext() {
    return {
      fillStyle: "", strokeStyle: "", lineWidth: 1, font: "",
      fillRect() {}, strokeRect() {}, fillText() {},
      clearRect: () => { this.lastDrawnImage = null; },
      drawImage: (image, ...rect) => {
        this.drawCount = (this.drawCount || 0) + 1;
        this.lastDrawnImage = image;
        this.lastDrawnRect = rect;
      },
    };
  }
  toDataURL(type) {
    if (type === "image/jpeg") return "data:image/jpeg;base64,/9j/2Q==";
    return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
  }
}

const byId = new Map();
const closeModalBtns = [];
const gateTabs = [];
const inspectorTabs = [];

const tagRe = /<([a-zA-Z0-9]+)\b([^>]*)>/g;
let m;
while ((m = tagRe.exec(html)) !== null) {
  const tag = m[1];
  const attrs = m[2];
  const idMatch = /\bid="([^"]+)"/.exec(attrs);
  const clsMatch = /\bclass="([^"]+)"/.exec(attrs);
  const valMatch = /\bvalue="([^"]*)"/.exec(attrs);
  const elem = new FakeElement(tag, idMatch ? idMatch[1] : "");
  if (clsMatch) { elem.className = clsMatch[1]; }
  if (valMatch) { elem.value = valMatch[1]; }
  if (elem.tagName === "DETAILS") elem.open = /\sopen\b/.test(attrs);
  const expanded = /\baria-expanded="(true|false)"/.exec(attrs);
  if (expanded) elem.setAttribute("aria-expanded", expanded[1]);
  if (["call-screen-audio", "dm-report-include-text", "transfer-theme", "transfer-quiet", "transfer-layout",
       "transfer-accent", "apply-accent", "apply-theme", "apply-quiet", "apply-layout"].includes(elem.id)) elem.checked = /\bchecked\b/.test(attrs);
  if (elem.tagName === "TEXTAREA") elem.readOnly = /\breadonly\b/.test(attrs);
  if (idMatch) { byId.set(idMatch[1], elem); }
  if (/\bdata-close-modal\b/.test(attrs)) { closeModalBtns.push(elem); }
  const gateMatch = /\bdata-gate-tab="([^"]+)"/.exec(attrs);
  if (gateMatch) { elem.dataset.gateTab = gateMatch[1]; gateTabs.push(elem); }
  const inspMatch = /\bdata-inspector-tab="([^"]+)"/.exec(attrs);
  if (inspMatch) { elem.dataset.inspectorTab = inspMatch[1]; inspectorTabs.push(elem); }
}

const docListeners = new Map();
const winListeners = new Map();
const fakeDocEl = new FakeElement("html", "html");
const fakeBody = new FakeElement("body", "body");

globalThis.document = {
  title: "",
  hidden: false,
  hasFocus: () => true,
  documentElement: fakeDocEl,
  body: fakeBody,
  getElementById(id) { return byId.get(id) || null; },
  createElement(tag) { return new FakeElement(tag); },
  createTextNode(txt) { return { textContent: String(txt) }; },
  querySelector() { return null; },
  querySelectorAll(sel) {
    if (sel === "[data-close-modal]") return closeModalBtns;
    if (sel === "[data-gate-tab]") return gateTabs;
    if (sel === "[data-inspector-tab]") return inspectorTabs;
    if (sel === "details.relay-copy-picker[open]") {
      return findNodes(byId.get("message-timeline"), node => node.open && node.classList?.contains("relay-copy-picker"));
    }
    if ([".relay-placement-report", ".dm-video-open", ".dm-video-save"].includes(sel)) {
      return findNodes(byId.get("message-timeline"), node => node.classList?.contains(sel.slice(1)));
    }
    if (sel === ".dm-recipient-label") {
      return ["search-dm-contact", "search-results-list", "attachment-share-contact", "pending-dms-list", "message-timeline"]
        .flatMap(id => findNodes(byId.get(id), node => node.classList?.contains("dm-recipient-label")));
    }
    return [];
  },
  addEventListener(type, fn) {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  },
  async dispatch(type, extra = {}) {
    const handlers = docListeners.get(type) || [];
    const ev = Object.assign({ preventDefault() {}, stopPropagation() {} }, extra);
    for (const fn of handlers) {
      await fn(ev);
    }
  },
};

const unfurlCalls = [];
const readCalls = [];
let holdUnread = false;
let releaseUnread;
const typingCalls = [];
const mediaUploads = [];
let finishManualUpload = null;
const lateImageDraft = {
  attachment: { blob_cid: "WBG0:late-image", filename: "late-image.png" },
  draft_release_token: "fixture-late-image-release",
};
const commonsRequests = [];
const savedGifCalls = [];
let finishSavedPage = null;
let festivalGifOnDisk = false;
let holdFestivalGifPreview = false;
let finishFestivalGifPreview = null;
let festivalGifQuotaFull = true;
const savedGifAttachment = {
  filename: "saved-lantern.gif", mime: "image/gif", total_bytes: 24,
  blob_cid: "WBG0:fresh-gif", media_key: "WBG0:fresh-key", chunk_count: 1,
};
const savedCommonsCalls = [];
const savedVideoCalls = [];
const pickerVideoSaveCalls = [];
let pickerVideoStorage = { saved_chunks: 0, available_chunks: 1, total_chunks: 3 };
let pickerStorageReads = 0;
const savedCommonsUrl = "https://commons.wikimedia.org/wiki/File:Cached_clip.webm";
const savedCommonsSource = {
  page_id: 61, revision: "8".repeat(40), page_url: savedCommonsUrl, license: "CC0", creator: "Fixture",
};
const savedCommonsAttachment = {
  filename: "cached-clip.webm", mime: "video/webm", total_bytes: 24,
  blob_cid: "WBG0:fresh-video", media_key: "WBG0:fresh-video-key", chunk_count: 1,
  commons_source: savedCommonsSource,
};
const relayCommonsUrl = "https://commons.wikimedia.org/wiki/File:Relay_clip.webm";
const relayCommonsSource = { ...savedCommonsSource, page_id: 62, page_url: relayCommonsUrl };
const archivedCommonsUrl = "https://commons.wikimedia.org/wiki/File:Archived_clip.webm";
const archivedCommonsEntry = {
  message_id: "archived-commons-message", attachment_index: 2, blob_cid: "WBG0:archived-video",
  filename: "archived-clip.webm", total_bytes: 24, stored_bytes: 0, from_current_dm: true,
  commons_source: { ...savedCommonsSource, page_id: 63, page_url: archivedCommonsUrl },
};
const uploadedVideoEntry = {
  message_id: "uploaded-video-message", attachment_index: 0, blob_cid: "WBG0:uploaded-video",
  filename: "Uploaded clip.mp4", total_bytes: 24, stored_bytes: 40, from_current_dm: false,
  contact_id: "WBG0:handle_navigator", conversation: "navigator",
  uploaded_video: true,
};
const savedVideoStages = [];
const uploadedImageEntry = {
  message_id: "uploaded-image-message", attachment_index: 0, blob_cid: "WBG0:uploaded-image",
  filename: "Local survey.webp", mime: "image/webp", total_bytes: 24, stored_bytes: 40,
  contact_id: "WBG0:handle_navigator", conversation: "navigator",
};
const savedImageCalls = [];
const savedImageStages = [];
const savedImageTransfers = [];
let relayImageOnDisk = false;
const relayImageEntry = {
  ...uploadedImageEntry, message_id: "relay-image-message", blob_cid: "WBG0:relay-image",
  filename: "Harbor.png", mime: "image/png", stored_bytes: 0,
};
const archivedGif = {
  ...archivedCommonsEntry, message_id: "archived-commons-gif", filename: "Archived.gif",
  blob_cid: "WBG0:archived-gif",
  commons_source: {
    ...savedCommonsSource, page_id: 64, page_url: "https://commons.wikimedia.org/wiki/File:Archived.gif",
  },
};
const archivedGifCursor = { row_id: 50, index: 0 };
const sharedCommonsGif = {
  message_id: "shared-commons-gif", attachment_index: 0, blob_cid: "WBG0:shared-commons-gif",
  filename: "Shared.gif", conversation: "navigator", total_bytes: 24,
  commons_source: {
    ...savedCommonsSource, page_id: 65, page_url: "https://commons.wikimedia.org/wiki/File:Shared.gif",
  },
};
let sharedCommonsGifOnDisk = true;
const sharedCommonsTransfers = [];
const mediaDownloads = [];
const savedDownloadNames = [];
const storageInventoryCalls = [];
let releaseInventoryPage = null;
const storageCleanupCalls = [];
let offlineCacheFailure = "quota";
const draftReleaseCalls = [];
const delayedDraftText = "A private draft for Cara https://wobbegong.example/cara";
let finishDraftSend = null;
const scopedDraftSends = [];
const uncertainDmText = "A DM whose first browser response goes missing";
const uncertainDmOperations = [];
let committedDmResponse = null;
let delayedCommonsPath = null;
let finishCommonsDraft = null;
const abandonedCommonsDraft = {
  attachment: { ...savedCommonsAttachment, blob_cid: "WBG0:abandoned-commons" },
  draft_release_token: "fixture-abandoned-commons-release",
};
const sentAttachments = [];
const sentGifReferences = [];
const sentVideoReferences = [];
const sentCommonsReferences = [];
const audioFramesSent = [];
const cameraFramesSent = [];
let holdVoiceFrames = null;
let sentScreenPictures = 0;
let releaseScreenStop = null;
const scheduledAudioSources = [];
const clipboardWrites = [];
const contactVerifyCalls = [];
const desktopAlerts = [];
let requiredContacts = false;
let alertChimes = 0;
const acceptInviteCalls = [];
let finishDelayedInvite = null;
const removeLocalCalls = [];
const relayRestoreCalls = [];
const relayVerifyCalls = [];
let finishRelayVerify = null;
let nextRelayReport = null;
let nextScheduleConflict = null;
const relayScheduleCalls = [];
const standbyCalls = [];
let nextStandbyFailure;
const seedCalls = [];
const spaceMembershipCalls = [];
const inviteReviewCalls = [];
let mockInviteReview = null;
let rejectNextSpaceInvite = false;
const revokeReviewCalls = [];
let rejectNextRevoke = false;
let mismatchRevokeRoster = false;
const spaceEntryCalls = [];
const spaceRemovalCalls = [];
const spaceExportCalls = [];
let finishSpaceExport = null;
let lastJsonDownload = null;
let releaseSpaceRemoval = null;
const localSpaceReview = { account_id: "WBG0:local_acct_01", owner_id: "WBG0:host_01",
  space_id: "joined-space-local", space_name: "Joined Mesh Guild", epoch: 3, channel_count: 2, accepted_at_ms: null };
const entryRules = ["Keep posts private.", "Members see <all> channels."];
const ownerTerms = "Ask before sharing photos.\nKeep <names> private.";
const entryReview = space_id => ({ space_id, owner_id: "WBG0:host_01", account_id: "WBG0:local_acct_01",
  epoch: 3, rules_version: 2, package_id: "fixture-package-" + space_id });
let pendingSpaces = [];
let releaseEntryReview = null;
const seedId = "a".repeat(32);
let seedJobs = null;
let holdRelaySchedules = false;
let releaseRelaySchedules = null;
let repairReport;
const repairSaveCalls = [];
let repairQueueReads = 0;
const videoCopyStatusCalls = [];
let videoCopyStatus = { saved_chunks: 0, available_chunks: 1, total_chunks: 2 };
const videoRetentionCalls = [];
let videoSaveBusy = false;
const videoSaveRetries = [];
let retryVideoSaveFits = false;
const videoRelayChecks = [];
const attachmentRelayChecks = [];
let nextRelayCheck = null;
const relayGoalChanges = [];
const retentionCutoff = 1700000000000;
let retentionSnapshot = { revision: 0, days: {}, as_of_ms: retentionCutoff };
const retentionChanges = [];
const dmEstimateCalls = [];
let dmEstimateOverride = null;
let truncateDmEstimate = false;
let holdDmEstimate = false;
let releaseDmEstimate = null;
const placementChanges = [];
const storageGroupChanges = [];
let routerConnectionAttempts = 0;
const attachmentShareCalls = [];
const watchSyncCalls = [];
const watchRefreshTimers = new Map();
const watchPlaybackTimeouts = new Map();
const watchActivityTimeouts = new Map();
let videoStallTimeouts = null;
let holdSharedVideoHistory = false;
let releaseSharedVideoHistory = null;
let holdNextWatchPlayback = false;
let releaseWatchPlayback = null;
let holdNextWatchReply = false;
let stalledWatchReply = null;
const dmRetryCalls = [];
const pendingDmRequests = [];
const confirmedPendingDms = new Set();
let holdPendingDms = false;
let releasePendingDms = null;
const pendingDmCursor = "1200:seed-pending-dm";
const networkFixture = {
  mode: "saved_only", active_mode: "saved_only", strict: true, active_strict: true,
  single_relay: true, nearby: [], discovery_enabled: false,
};
let dropWatchRequests = 0;
const savedDiscordCalls = [];
let archiveStorageFull = false;
const archiveSearchCalls = [];
const archiveOpenCalls = [];
const focusedArchiveRequests = [];
let replyCheckFixture = null;
const videoPref = "wbg_ui_pref_save_dm_videos";
const videoPrefA = videoPref + "." + "a".repeat(32);
const otherVault = { account_id: "WBG0:another_account", media_preference_scope: "b".repeat(32) };
let useOtherVault = false;
const localStore = new Map([[videoPref, "1"]]);

class FakeAudioContext {
  constructor(opts = {}) {
    this.sampleRate = opts.sampleRate || 12000;
    this.currentTime = 0.25;
    this.state = "running";
    this.destination = {};
  }
  async resume() { this.state = "running"; }
  async close() { this.state = "closed"; }
  createBuffer(_channels, length, sampleRate) {
    const ch0 = new Float32Array(length);
    return {
      length,
      sampleRate,
      duration: length / sampleRate,
      getChannelData() { return ch0; },
      copyToChannel(src) { ch0.set(src.subarray(0, length)); },
    };
  }
  createBufferSource() {
    const node = {
      buffer: null,
      startedAt: null,
      connect(gain) { this.gain = gain; },
      start(when = 0) {
        this.startedAt = when;
        scheduledAudioSources.push({ when, length: this.buffer ? this.buffer.length : 0, gain: this.gain });
      },
    };
    return node;
  }
  createOscillator() {
    return {
      type: "sine",
      frequency: { setValueAtTime() {} },
      connect() {},
      start() { alertChimes += 1; },
      stop() {},
    };
  }
  createGain() {
    return {
      gain: { value: 1, setValueAtTime() {}, exponentialRampToValueAtTime() {} },
      connect(output) { this.output = output; },
      disconnect() { this.output = null; },
    };
  }
}

Object.defineProperty(globalThis, "navigator", {
  value: {
    clipboard: {
      async writeText(txt) { clipboardWrites.push(String(txt)); },
    },
  },
  configurable: true,
});
let deferImageDecoding = false;
let testCallRoom = null;
let callSpaceFixture = null;
let holdCallRoster = false;
let releaseCallRoster = null;
let fixtureEventStream = null;
let holdLockedReconnect = false;
let releaseLockedReconnect = null;
let holdNextSpacesSnapshot = false;
let releaseSpacesSnapshot = null;
let holdNextVaultStatus = false;
let releaseVaultStatus = null;
let holdNextVaultUnlock = false;
let releaseVaultUnlock = null;
let nextVaultFailure = null;
const deferredImages = [];
const revokedObjectUrls = [];
globalThis.Image = class {
  naturalWidth = 640;
  naturalHeight = 320;
  set src(value) {
    this.sourceUrl = value;
    if (deferImageDecoding) {
      deferredImages.push(this);
    } else {
      this.onload?.();
    }
  }
  removeAttribute(name) {
    if (name === "src") this.sourceUrl = "";
  }
};
globalThis.URL.createObjectURL = blob => {
  if (blob?.type === "application/json") lastJsonDownload = blob;
  return "blob:wbg-mock-" + Math.random().toString(16).slice(2);
};
globalThis.URL.revokeObjectURL = (url) => revokedObjectUrls.push(url);

let browserAccessRevoked = false;
const browserDisconnects = [];
let exerciseNavigatorHistory = false;
let holdNavigatorHistory = false;
let releaseNavigatorHistory = null;
const navigatorHistoryRequests = [];
let navigatorReply = null;
const savedDmSearches = [];
const savedAttachmentSearches = [];
let finishAttachmentSearch = null;
let peerChannelMessage = null;
let messageWriteAttempts = 0;
let localDeleteAttempts = 0;
const searchableFile = { filename: "ferry-route.pdf", mime: "application/pdf", total_bytes: 1024 };
const documentShareAttempts = [];
let releaseInitialStatus;
const initialStatusGate = new Promise((resolve) => { releaseInitialStatus = resolve; });
let recheckedVaultStatus = "";
const vaultRecheckRequests = [];
let mediaStorageOverride = null;
const handleActions = [];
let handleStatus = null;
const relaySaveCalls = [];
const relayReconnectCalls = [];
let relayReconnectFails = true;
const relayPreferCalls = [];
let relayPreferStale = true;
const relayForgetCalls = [];
let relayForgetStale = true;
const unavailableRelaySpec = "unavailable.test:8080#" + "u".repeat(43);
const restoreRelaySpec = "relay.thedead.dog:8080#" + "r".repeat(43);
const handoffDestinationSpec = "standby.thedead.dog:8080#" + "s".repeat(43);
let invitationStatus = null;
let holdRecommendationCheck = false;
let releaseRecommendationCheck = null;
let mediaRouterFixture = null;
const mediaRouterActions = [];
let damagedRelayPins = false;
let relayPinWriteFails = false;
let relayPinsFull = false;
const browserNavigations = [];
const phoneMediaQuery = { matches: false, addEventListener() {} };
globalThis.window = {
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  AudioContext: FakeAudioContext,
  matchMedia: query => query.includes("prefers-color-scheme") ? {matches: false} : phoneMediaQuery,
  Notification: class {
    static permission = "granted";
    constructor(title, options) {
      Object.assign(this, { title, ...options });
      desktopAlerts.push(this);
    }
    close() { this.closed = true; this.onclose?.(); }
  },
  location: { replace: (path) => browserNavigations.push(path) },
  localStorage: {
    getItem: (k) => (localStore.has(k) ? localStore.get(k) : null),
    setItem: (k, v) => { localStore.set(k, String(v)); },
    removeItem: (k) => { localStore.delete(k); },
  },
  setTimeout(fn, ms) {
    if (ms === 24000 || (ms === 3000 && videoStallTimeouts)) {
      const id = Symbol("watch playback timeout");
      const timers = ms === 3000 ? videoStallTimeouts :
        fn.name === "expireSharedVideo" ? watchActivityTimeouts : watchPlaybackTimeouts;
      timers.set(id, () => {
        if (timers.delete(id)) return fn();
      });
      return id;
    }
    // Keep the presenter's real idle timeout for both the main picture and the other tiles.
    const screenIdle = fn.name === "clearScreenView" || fn.name === "expireScreenTile";
    return setTimeout(fn, screenIdle ? ms : Math.min(ms, 80));
  },
  clearTimeout(id) {
    if (typeof id === "symbol") {
      watchPlaybackTimeouts.delete(id);
      watchActivityTimeouts.delete(id);
      videoStallTimeouts?.delete(id);
    } else {
      clearTimeout(id);
    }
  },
  setInterval(fn, ms) {
    if (ms === 8000) {
      const id = Symbol("watch refresh");
      watchRefreshTimers.set(id, fn);
      return id;
    }
    return setInterval(fn, Math.min(ms, 60));
  },
  clearInterval(id) {
    if (typeof id === "symbol") {
      watchRefreshTimers.delete(id);
    } else {
      clearInterval(id);
    }
  },
  addEventListener(type, fn) {
    if (!winListeners.has(type)) winListeners.set(type, []);
    winListeners.get(type).push(fn);
  },
  async fetch(path, init = {}) {
    if (path === "/api/v1/events" && holdLockedReconnect) {
      // The owner locks during the gap. Even an aborted request may finish late.
      return new Promise(resolve => {
        releaseLockedReconnect = () => resolve(Response.json({ error: "vault_locked" }, { status: 403 }));
      });
    }
    if (path.endsWith("/delete-for-me") && ++localDeleteAttempts === 1) {
      return Response.json({ error: "message_changed" }, { status: 409 });
    }
    if (init.method === "POST" && /\/(?:send(?:-once)?|edit)$/.test(path)) messageWriteAttempts += 1;
    if (["/api/v1/peers/add-relay", "/api/v1/peers/connect", "/api/v1/peers/reconnect",
         "/api/v1/peers/prefer", "/api/v1/server/select"].includes(path)) routerConnectionAttempts += 1;
    if (mediaRouterFixture && ["/api/v1/status", "/api/v1/peers/deny-media", "/api/v1/peers/allow-media"].includes(path)) {
      if (init.method === "POST") {
        const body = JSON.parse(init.body);
        mediaRouterActions.push({ path, body });
        if (path.endsWith("/deny-media")) mediaRouterFixture.media_denied_specs.push(body.peer_spec);
        else mediaRouterFixture.media_denied_specs = mediaRouterFixture.media_denied_specs.filter(spec => spec !== body.peer_spec);
      }
      return Response.json({ unlocked: true, relay_addr: mediaRouterFixture.restore_targets?.[0]?.split("#")[0],
        relay_connections: mediaRouterFixture });
    }
    if (path === "/api/v1/account/public-handle") {
      if (init.method === "POST") {
        const { action } = JSON.parse(init.body);
        handleActions.push(action);
        if (action === "withdraw") Object.assign(handleStatus, { withdrawn: true, pending_withdrawals: 1 });
        if (action === "retry") Object.assign(handleStatus, { tracked_destinations: 0, pending_withdrawals: 0 });
        if (action === "publish") Object.assign(handleStatus, { withdrawn: false, publishing: true });
      }
      return Response.json(handleStatus);
    }
    if (path === "/api/v1/account/verification-policy" && init.method === "POST") {
      requiredContacts = JSON.parse(init.body).require_verified_contacts;
      return Response.json({ require_verified_contacts: requiredContacts });
    }
    if (holdSharedVideoHistory && path === "/api/v1/dms/WBG0%3Apeer_bob_99/messages" &&
        JSON.parse(init.body || "{}").message_id === "seed-read-msg-1") {
      holdSharedVideoHistory = false;
      await new Promise((resolve) => { releaseSharedVideoHistory = resolve; });
    }
    if (recheckedVaultStatus) {
      vaultRecheckRequests.push({ path, method: init.method, body: init.body });
    }
    if (browserAccessRevoked) {
      return new Response('{"error":"browser_access_required"}', { status: 401 });
    }
    if (path === delayedCommonsPath) {
      delayedCommonsPath = null;
      return new Promise((resolve) => {
        finishCommonsDraft = () => resolve(Response.json(abandonedCommonsDraft));
      });
    }
    if (path === "/api/v1/ui/disconnect-browser") {
      browserDisconnects.push({ method: init.method, hasBody: init.body !== undefined });
      browserAccessRevoked = true;
      return Response.json({ disconnected: true });
    }
    if (path === "/api/v1/network" && init.method === "GET") {
      return Response.json(networkFixture);
    }
    if (path === "/api/v1/status") {
      await initialStatusGate;
      if (holdRecommendationCheck) {
        holdRecommendationCheck = false;
        const snapshot = Response.json(invitationStatus);
        return new Promise(resolve => { releaseRecommendationCheck = () => resolve(snapshot); });
      }
      if (invitationStatus) return Response.json(invitationStatus);
      if (damagedRelayPins) {
        return Response.json({ relay_connections: {
          reconnect_saved_after_unlock: false,
          saved_pins_unavailable: true,
          entries: [{ address: "relay.thedead.dog:8080", role: "primary", saved: false }],
          restore_targets: [restoreRelaySpec, handoffDestinationSpec],
        } });
      }
    }
    if (path === "/api/v1/server/select" && relayPinWriteFails) {
      return Response.json({ error: "relay_pin_save_failed" }, { status: 500 });
    }
    if (path === "/api/v1/server/select" && relayPinsFull) {
      return Response.json({ error: "relay_pins_full" }, { status: 409 });
    }
    if (path === "/api/v1/peers/save") {
      relaySaveCalls.push(JSON.parse(init.body || "{}"));
      return Response.json({ relay_connections: { reconnect_saved_after_unlock: true, entries: [
        { address: "relay.thedead.dog:8080", role: "primary", saved: true },
        { address: "127.0.0.1:45457", role: "standby", saved: true,
          saved_spec: relaySaveCalls.at(-1).peer_spec, prefer_spec: relaySaveCalls.at(-1).peer_spec },
        { address: "unavailable.test:8080", role: "unavailable", saved: true, saved_spec: unavailableRelaySpec },
      ] } });
    }
    if (path === "/api/v1/peers/forget") {
      relayForgetCalls.push(JSON.parse(init.body || "{}"));
      if (relayForgetStale) return Response.json({ error: "relay_key_mismatch" }, { status: 409 });
      return Response.json({ relay_connections: { reconnect_saved_after_unlock: true, entries: [
        { address: "relay.thedead.dog:8080", role: "primary", saved: true },
        { address: "127.0.0.1:45457", role: "standby", saved: true,
          saved_spec: relaySaveCalls.at(-1).peer_spec, prefer_spec: relaySaveCalls.at(-1).peer_spec },
      ] } });
    }
    if (path === "/api/v1/peers/reconnect") {
      relayReconnectCalls.push(JSON.parse(init.body || "{}"));
      if (relayReconnectFails) return Response.json({ error: "internal_error" }, { status: 500 });
      invitationStatus = { unlocked: true, relay_addr: "relay.thedead.dog:8080",
        relay_connections: { reconnect_saved_after_unlock: true, discovery_enabled: false,
          restore_targets: [restoreRelaySpec, unavailableRelaySpec], entries: [
          { address: "relay.thedead.dog:8080", role: "primary", saved: true, saved_spec: restoreRelaySpec },
          { address: "127.0.0.1:45457", role: "standby", saved: true,
            saved_spec: relaySaveCalls[0].peer_spec, prefer_spec: relaySaveCalls[0].peer_spec },
          { address: "unavailable.test:8080", role: "standby", saved: true,
            saved_spec: unavailableRelaySpec, prefer_spec: unavailableRelaySpec },
        ] } };
      return Response.json(invitationStatus);
    }
    if (path === "/api/v1/peers/prefer") {
      relayPreferCalls.push(JSON.parse(init.body || "{}"));
      if (relayPreferStale) return Response.json({ error: "conflict" }, { status: 409 });
      if (invitationStatus?.relay_connections.entries[0].temporary_recommendation) {
        const row = invitationStatus.relay_connections.entries[0];
        row.role = "primary";
        delete row.prefer_spec;
        return Response.json(invitationStatus);
      }
      return Response.json({ unlocked: true, home_domain: "relay.thedead.dog", relay_addr: "127.0.0.1:45457",
        relay_connections: { reconnect_saved_after_unlock: true, discovery_enabled: false, entries: [
          { address: "127.0.0.1:45457", role: "primary", saved: true, saved_spec: relaySaveCalls[0].peer_spec },
          { address: "relay.thedead.dog:8080", role: "standby", saved: true,
            saved_spec: restoreRelaySpec, prefer_spec: restoreRelaySpec },
        ] } });
    }
    if (path === "/api/v1/dms/pending") {
      const { before } = JSON.parse(init.body);
      pendingDmRequests.push({ before, method: init.method });
      const page = before === pendingDmCursor ? {
        messages: [{
          message_id: "pending-navigator-dm", contact_id: "WBG0:handle_navigator",
          receipt_state: "queued_local", created_at_ms: 123, retry: null,
        }],
        next_before: null,
      } : {
        messages: [{
          message_id: "seed-pending-dm", contact_id: "WBG0:peer_bob_99",
          receipt_state: "accepted_by_carrier", created_at_ms: 1200,
          retry: { attempts: 1, next_retry_ms: 1500 },
        }],
        next_before: confirmedPendingDms.has("pending-navigator-dm") ? null : pendingDmCursor,
      };
      page.messages = page.messages.filter(({ message_id }) => !confirmedPendingDms.has(message_id));
      if (holdPendingDms) {
        holdPendingDms = false;
        return new Promise((resolve) => { releasePendingDms = () => resolve(Response.json(page)); });
      }
      return Response.json(page);
    }
    if (path === "/api/v1/dms/search") {
      const request = JSON.parse(init.body || "{}");
      savedDmSearches.push(request);
      const hasMatch = request.query === "old coral phrase";
      const isOlder = request.before === "234:recent-dm-search-result";
      return Response.json({ matches: hasMatch ? [{
        message_id: isOlder ? "older-dm-search-result" : "recent-dm-search-result",
        contact_id: "WBG0:handle_navigator",
        sender_id: "WBG0:handle_navigator",
        sender_alias: "navigator",
        excerpt: isOlder ? "The old coral phrase from saved history." : "The newest saved match.",
        created_at_ms: isOlder ? 123 : 234,
      }] : [], next: hasMatch && !isOlder ? "234:recent-dm-search-result" : null });
    }
    if (path === "/api/v1/dms/WBG0%3Ahandle_navigator/attachments" || path === "/api/v1/dms/attachments") {
      const request = JSON.parse(init.body || "{}");
      const allDms = path === "/api/v1/dms/attachments";
      savedAttachmentSearches.push({ ...request, allDms });
      const older = request.after !== null;
      const page = {
        entries: [{
          ...searchableFile,
          filename: older ? searchableFile.filename : "ferry-photo.png",
          mime: older ? searchableFile.mime : "image/png",
          message_id: older ? "saved-attachment-message" : "newer-attachment-message",
          attachment_index: older ? 1 : 0,
          ...(allDms ? { contact_id: "WBG0:handle_navigator" } : {}),
        }],
        next: older ? null : { row_id: 45, index: 0 },
      };
      if (allDms && !older) {
        page.entries.push({ ...searchableFile, filename: "ferry-map.pdf", contact_id: "WBG0:peer_bob_99",
          message_id: "other-dm-attachment", attachment_index: 0 });
      }
      if (request.filename === "held search") {
        return new Promise((resolve) => {
          finishAttachmentSearch = () => resolve(Response.json(page));
        });
      }
      return Response.json(page);
    }
    if (exerciseNavigatorHistory && path === "/api/v1/dms/WBG0%3Ahandle_navigator/messages") {
      const request = JSON.parse(init.body || "{}");
      navigatorHistoryRequests.push(request);
      if (request.message_id === "pending-navigator-dm") {
        return Response.json({ messages: [{
          message_id: "pending-navigator-dm", sender_id: "WBG0:local_acct_01",
          body: "An outgoing message awaiting delivery.",
          created_at_ms: 123, receipt_state: "queued_local", retry_pending: false,
        }], next_before: null });
      }
      if (request.message_id === uploadedVideoEntry.message_id) {
        return Response.json({ messages: [{
          message_id: request.message_id, sender_id: uploadedVideoEntry.contact_id,
          sender_alias: "navigator", body: "", created_at_ms: 122, receipt_state: "read_by_recipient",
          attachments: [{
            filename: uploadedVideoEntry.filename, total_bytes: uploadedVideoEntry.total_bytes,
            blob_cid: uploadedVideoEntry.blob_cid, mime: "video/mp4", chunk_count: 1,
          }],
        }], next_before: null });
      }
      const olderMessage = {
        message_id: "older-dm-search-result", sender_id: "WBG0:handle_navigator",
        sender_alias: "navigator", body: "The old coral phrase from saved history.",
        created_at_ms: 123, receipt_state: "read_by_recipient",
      };
      const savedAttachment = {
        message_id: "saved-attachment-message", sender_id: "WBG0:handle_navigator",
        sender_alias: "navigator", body: "", created_at_ms: 122, receipt_state: "read_by_recipient",
        attachments: [
          { ...searchableFile, filename: "unrelated.pdf" },
          { ...searchableFile, blob_cid: "WBG0:fixture-document", media_key: "WBG0:fixture-document-key" },
        ],
      };
      if (request.message_id === savedAttachment.message_id) {
        return Response.json({ messages: [savedAttachment], next_before: null });
      }
      if (request.message_id === olderMessage.message_id || request.before === "234:nav-latest") {
        return Response.json({ messages: [savedAttachment, olderMessage], next_before: null });
      }
      const latest = [{
        message_id: "nav-latest", sender_id: "WBG0:handle_navigator",
        sender_alias: "navigator", body: "Recent navigator message",
        created_at_ms: 234, receipt_state: "read_by_recipient", reply_to_id: olderMessage.message_id,
      }];
      if (navigatorReply) latest.push(navigatorReply);
      if (holdNavigatorHistory) {
        holdNavigatorHistory = false;
        latest.push({ message_id: "newer-attachment-message", sender_id: "WBG0:handle_navigator",
          body: "Outdated ferry details", created_at_ms: 236, receipt_state: "read_by_recipient" });
        await new Promise(resolve => { releaseNavigatorHistory = resolve; });
      }
      return Response.json({ messages: latest, next_before: "234:nav-latest" });
    }
    if (exerciseNavigatorHistory && path === "/api/v1/dms/WBG0%3Ahandle_navigator/send-once") {
      const { body } = JSON.parse(init.body);
      navigatorReply = {
        message_id: "nav-reply", body, created_at_ms: 235, receipt_state: "queued_local",
      };
      return Response.json({ message: navigatorReply });
    }
    if (path === "/api/v1/invites/accept") {
      const body = JSON.parse(init.body || "{}");
      acceptInviteCalls.push(body);
      if (body.invite_code === "WBG0:expired_fixture") {
        return new Response('{"error":"invite_expired"}', { status: 410 });
      }
      if (body.invite_code === "WBG0:revoked_fixture") {
        return new Response('{"error":"invite_revoked"}', { status: 410 });
      }
      if (body.invite_code === "WBG0:delayed_fixture") {
        return new Promise((resolve) => {
          finishDelayedInvite = () => resolve(new Response(JSON.stringify({
            contact_id: "WBG0:stale_invite_fixture", alias: "Stale contact", safety_code: "1".repeat(60),
          })));
        });
      }
    }
    if (path === "/api/v1/calls/join") {
      testCallRoom = JSON.parse(init.body || "{}").room_id;
    }
    if (holdCallRoster && path === "/api/v1/calls/active") {
      holdCallRoster = false;
      return new Promise((resolve) => {
        const stale = { calls: [{ room_id: testCallRoom, participants: ["WBG0:local_acct_01"] }] };
        releaseCallRoster = () => resolve(Response.json(stale));
      });
    }
    if (path === "/api/v1/media/list-local") {
      const body = JSON.parse(init.body || "{}");
      if (body.commons_filter) {
        savedCommonsCalls.push({ path, body });
        if (body.commons_filter.current_contact_id) {
          if (body.commons_filter.url === archivedGif.commons_source.page_url &&
              body.commons_filter.current_contact_id === "WBG0:peer_bob_99") {
            return Response.json(body.after ? { entries: [archivedGif], next: null } : {
              entries: [{ ...archivedGif, message_id: "newer-commons-gif", blob_cid: "WBG0:wrong-gif",
                commons_source: { ...archivedGif.commons_source, revision: "9".repeat(40) } }],
              next: archivedGifCursor,
            });
          }
          const entries = body.commons_filter.url === archivedCommonsUrl &&
            body.commons_filter.current_contact_id === "WBG0:peer_bob_99" ? [archivedCommonsEntry] : [];
          return Response.json({ entries, next: null });
        }
        if (body.commons_filter.url === archivedCommonsUrl) {
          const other = { ...archivedCommonsEntry, from_current_dm: false, conversation: "navigator" };
          if (body.after?.row_id === 81) return Response.json({ entries: [
            { ...other, message_id: "older-copy", blob_cid: "WBG0:older-copy", conversation: "Cara" },
          ], next: null });
          return Response.json({ entries: [
            { ...other, stored_bytes: 40, commons_source: { ...other.commons_source, revision: "5".repeat(40) } },
            { ...other, message_id: "other-copy", blob_cid: "WBG0:other-copy" },
          ], next: { row_id: 81, index: 0 } });
        }
        if (body.commons_filter.url === sharedCommonsGif.commons_source.page_url) {
          const entries = sharedCommonsGifOnDisk || body.commons_filter.include_relay_candidates ?
            [{ ...sharedCommonsGif, stored_bytes: sharedCommonsGifOnDisk ? 40 : 0 }] : [];
          return Response.json({ entries, next: null });
        }
        const entries = body.commons_filter.url === savedCommonsUrl ? [{
          message_id: "older-commons-message", attachment_index: 0,
          filename: "cached-clip.webm", conversation: "navigator", stored_bytes: 0,
          commons_source: savedCommonsSource,
        }, {
          message_id: "saved-commons-message", attachment_index: 1,
          filename: "cached-clip.webm", conversation: "navigator", stored_bytes: 40,
          commons_source: savedCommonsSource,
        }] : body.commons_filter.url === relayCommonsUrl ? [{
          message_id: "relay-commons-message", attachment_index: 0,
          filename: "relay-clip.webm", conversation: "navigator", stored_bytes: 0,
          commons_source: relayCommonsSource,
        }] : [];
        return new Response(JSON.stringify({ entries, next: null }));
      }
      if (body.gif_filter) {
        savedGifCalls.push({ path, body });
        if (body.gif_filter.query === "saved first") {
          if (!body.after) return Response.json({ entries: [], next: { row_id: 76, index: 1 } });
          return new Promise((resolve) => {
            finishSavedPage = () => resolve(Response.json({ entries: [], next: null }));
          });
        }
        if (body.gif_filter.query === "saved unavailable") {
          return Response.json({ error: "unavailable" }, { status: 503 });
        }
        let entries = body.gif_filter.query === "lantern" ? [{
          message_id: "saved-gif-message", attachment_index: 0,
          blob_cid: "WBG0:source-gif", filename: "saved-lantern.gif", conversation: "navigator",
          stored_bytes: 40,
        }, {
          message_id: "older-gif-from-this-dm", attachment_index: 2, total_bytes: 19,
          blob_cid: "WBG0:older-gif", filename: "older-lantern.gif", from_current_dm: true,
        }] : [];
        if (body.gif_filter.query === "festival" && (festivalGifOnDisk || body.gif_filter.include_relay_candidates)) {
          if (body.after) {
            return Response.json({ entries: [{
              message_id: "older-festival", attachment_index: 0, stored_bytes: 40,
              blob_cid: "WBG0:older-festival", filename: "older-festival.gif", conversation: "navigator",
            }], next: null });
          }
          return Response.json({ entries: [{
            message_id: "relay-gif-message", attachment_index: 0, stored_bytes: festivalGifOnDisk ? 40 : 0,
            blob_cid: "WBG0:relay-gif", filename: "festival.gif", conversation: "navigator",
          }], next: body.gif_filter.include_relay_candidates ? { row_id: 132, index: 0 } : null });
        }
        return new Response(JSON.stringify({ entries, next: null }));
      }
      if (body.image_filter) {
        const filter = body.image_filter;
        savedImageCalls.push(filter);
        if (filter.query === "harbor") {
          return Response.json({
            entries: relayImageOnDisk || filter.include_relay_candidates
              ? [{ ...relayImageEntry, stored_bytes: relayImageOnDisk ? 40 : 0 }] : [],
            next: null,
          });
        }
        return Response.json({
          entries: filter.query === "local survey" ? [{
            ...uploadedImageEntry,
            from_current_dm: filter.current_contact_id === uploadedImageEntry.contact_id,
          }] : [], next: null,
        });
      }
      if (body.video_filter) {
        savedVideoCalls.push(body);
        if (body.video_filter.query === "uploaded clip") {
          return Response.json({
            entries: [{ ...uploadedVideoEntry,
              from_current_dm: body.video_filter.current_contact_id === uploadedVideoEntry.contact_id,
            }], next: null,
          });
        }
        if (body.video_filter.query === "relay shelf") {
          const availableOffline = pickerVideoStorage.saved_chunks === pickerVideoStorage.total_chunks;
          return Response.json({
            entries: body.video_filter.include_relay_candidates || availableOffline ? [{
              ...archivedCommonsEntry, from_current_dm: false, stored_bytes: availableOffline ? 40 : 0,
              message_id: "relay-commons-message", attachment_index: 0, conversation: "navigator",
              filename: "relay-clip.webm", commons_source: relayCommonsSource,
            }] : [],
            next: null,
          });
        }
        if (body.video_filter.query !== "shelf") {
          return Response.json({ entries: [], next: null });
        }
        return Response.json({ entries: body.after ? [{
          ...archivedCommonsEntry, from_current_dm: false, stored_bytes: 40,
          message_id: "saved-commons-message", attachment_index: 1, conversation: "navigator",
          filename: savedCommonsAttachment.filename, commons_source: savedCommonsSource,
        }] : [{
          ...archivedCommonsEntry, stored_bytes: 40,
        }], next: body.after ? null : { row_id: 120, index: 1 } });
      }
      storageInventoryCalls.push(body);
      if (body.filename === "held inventory") {
        await new Promise(resolve => { releaseInventoryPage = resolve; });
      }
      if (body.filename === "older only" && !body.after) {
        return Response.json({ entries: [], next: { row_id: 99, index: 0 } });
      }
      if (body.filename) {
        const older = Boolean(body.after);
        return Response.json({
          entries: [{
            message_id: older ? "old-attachment" : "first-attachment", attachment_index: 0,
            blob_cid: "WBG0:searched-copy", filename: older ? "older-clip.webm" : "first-clip.webm",
            conversation: "navigator", stored_bytes: 96,
          }],
          next: older ? null : { row_id: 99, index: 0 },
        });
      }
      return Response.json({ entries: [{
        message_id: "damaged-copy-message", attachment_index: 0, blob_cid: "WBG0:damaged-fixture",
        filename: "damaged.webm", conversation: "navigator", stored_bytes: 64, damaged: true,
      }, {
        message_id: "seed-read-msg-1", attachment_index: 2, blob_cid: "WBG0:fixture_offline.webm",
        filename: "offline.webm", conversation: "Bob", stored_bytes: 19, total_bytes: 3, can_verify_relay: true,
      }], next: null });
    }
    if (path === "/api/v1/media/cleanup" || path === "/api/v1/media/cleanup-preview") {
      storageCleanupCalls.push(path);
      return new Response('{"copies":0,"ciphertext_bytes":0}');
    }
    if (path === "/api/v1/messages/saved-commons-message/attachments/1/stage-saved-commons") {
      savedCommonsCalls.push({ path, body: JSON.parse(init.body || "{}") });
      return new Response(JSON.stringify({ attachment: savedCommonsAttachment, relays_attempted: 0 }));
    }
    if (path === "/api/v1/messages/other-copy/attachments/2/stage-saved-commons" ||
        path === "/api/v1/messages/older-copy/attachments/2/stage-saved-commons") {
      savedCommonsCalls.push({ path, body: JSON.parse(init.body) });
      if (path.includes("/other-copy/")) return Response.json({ error: "not_found" }, { status: 404 });
      return Response.json({
        attachment: { ...savedCommonsAttachment, commons_source: archivedCommonsEntry.commons_source },
        draft_release_token: "fixture-alternate-release",
      });
    }
    if (path === "/api/v1/messages/shared-commons-gif/attachments/0/stage-saved-commons") {
      sharedCommonsTransfers.push(JSON.parse(init.body || "{}"));
      return sharedCommonsGifOnDisk ? Response.json({
        attachment: { ...savedGifAttachment, filename: sharedCommonsGif.filename,
          commons_source: sharedCommonsGif.commons_source },
        draft_release_token: "fixture-shared-commons-release",
      }) : Response.json({ error: "not_found" }, { status: 404 });
    }
    if (path === "/api/v1/messages/relay-commons-message/attachments/0/stage-saved-commons") {
      savedCommonsCalls.push({ path, body: JSON.parse(init.body || "{}") });
      return Response.json({ attachment: {
        ...savedCommonsAttachment, filename: "relay-clip.webm", commons_source: relayCommonsSource,
      } });
    }
    if (path.startsWith("/api/v1/messages/relay-commons-message/attachments/0/")) {
      const action = path.split("/").at(-1);
      if (action === "video-copy-status") {
        pickerStorageReads++;
        return Response.json(pickerVideoStorage);
      }
      pickerVideoSaveCalls.push({ action, body: JSON.parse(init.body || "{}"),
        priorSource: byId.get("saved-video-player").children[0]?.src });
      if (action === "keep-offline") {
        return Response.json({ error: "media_storage_full" }, { status: 507 });
      }
      if (action === "video-save-while-playing" || action === "start-video-save-if-idle") {
        pickerVideoStorage = { ...pickerVideoStorage, saving_while_playing:
          action === "start-video-save-if-idle" || pickerVideoSaveCalls.at(-1).body.enabled };
        return Response.json(pickerVideoStorage);
      }
      if (action === "retry-video-save") {
        pickerVideoStorage = { saved_chunks: 3, available_chunks: 3, total_chunks: 3 };
        return Response.json(pickerVideoStorage);
      }
    }
    if (path.startsWith("/api/v1/messages/saved-gif-message/attachments/0/")) {
      savedGifCalls.push({ path, body: JSON.parse(init.body || "{}") });
      return new Response(JSON.stringify(path.endsWith("/preview-saved-gif")
        ? { filename: savedGifAttachment.filename, mime: "image/gif", data_b64: "R0lG", available_offline: true }
        : { attachment: savedGifAttachment, relays_attempted: 0, draft_release_token: "fixture-draft-release" }));
    }
    if (path === "/api/v1/messages/uploaded-video-message/attachments/0/stage-saved-video") {
      savedVideoStages.push(JSON.parse(init.body || "{}"));
      return Response.json({
        attachment: {
          filename: uploadedVideoEntry.filename, total_bytes: uploadedVideoEntry.total_bytes,
          mime: "video/mp4", blob_cid: "WBG0:fresh-uploaded-video-copy",
        },
        draft_release_token: "fixture-video-release",
      });
    }
    if (path === "/api/v1/messages/uploaded-image-message/attachments/0/stage-saved-image") {
      savedImageStages.push(JSON.parse(init.body || "{}"));
      return Response.json({
        attachment: {
          filename: uploadedImageEntry.filename, mime: uploadedImageEntry.mime,
          total_bytes: uploadedImageEntry.total_bytes, blob_cid: "WBG0:fresh-uploaded-image-copy",
        },
        draft_release_token: "fixture-image-release",
      });
    }
    if (path === "/api/v1/messages/uploaded-image-message/attachments/0/preview-image" ||
        path === "/api/v1/messages/relay-image-message/attachments/0/preview-image") {
      const image = path.includes("relay-image-message") ? relayImageEntry : uploadedImageEntry;
      savedImageTransfers.push({ path, body: JSON.parse(init.body || "{}") });
      return Response.json({
        data_b64: "AQID", mime: image.mime,
        available_offline: image === uploadedImageEntry || relayImageOnDisk,
      });
    }
    if (path === "/api/v1/messages/relay-image-message/attachments/0/keep-offline") {
      savedImageTransfers.push({ path, body: JSON.parse(init.body || "{}") });
      relayImageOnDisk = true;
      return Response.json({ available_offline: true });
    }
    if (path === "/api/v1/messages/relay-gif-message/attachments/0/stage-saved-gif") {
      savedGifCalls.push({ path, body: JSON.parse(init.body || "{}") });
      return Response.json({ attachment: {
        ...savedGifAttachment, filename: "festival.gif", blob_cid: "WBG0:fresh-festival",
      }, draft_release_token: "fixture-relay-gif-release" });
    }
    if (path === "/api/v1/messages/relay-gif-message/attachments/0/keep-offline") {
      savedGifCalls.push({ path, body: JSON.parse(init.body || "{}") });
      if (festivalGifQuotaFull) {
        return Response.json({ error: "media_storage_full" }, { status: 507 });
      }
      festivalGifOnDisk = true;
      return Response.json({ available_offline: true });
    }
    if (path === "/api/v1/messages/relay-gif-message/attachments/0/preview-saved-gif") {
      savedGifCalls.push({ path });
      return festivalGifOnDisk ? Response.json({ data_b64: "R0lG", mime: "image/gif", available_offline: true }) :
        Response.json({ error: "not_found" }, { status: 404 });
    }
    if (path === "/api/v1/messages/relay-gif-message/attachments/0/preview-relay-gif") {
      savedGifCalls.push({ path, body: JSON.parse(init.body || "{}") });
      const response = () => Response.json({ data_b64: "R0lG", mime: "image/gif", available_offline: false });
      if (holdFestivalGifPreview) {
        return new Promise((resolve) => { finishFestivalGifPreview = () => resolve(response()); });
      }
      return response();
    }
    if (path === "/api/v1/media/release-draft") {
      draftReleaseCalls.push(JSON.parse(init.body || "{}"));
      return new Response('{"released":true}');
    }
    if (path.startsWith("/api/v1/media/commons/")) {
      commonsRequests.push({ path, body: JSON.parse(init.body || "{}") });
      const { query, offset, provider } = commonsRequests.at(-1).body;
      if (path === "/api/v1/media/commons/search" && provider === "openverse") {
        return offset === 0 ? Response.json({ choices: [], next_offset: 12 }) :
          Response.json({ choices: [{ title: archivedGif.filename, source: archivedGif.commons_source }] });
      }
      if (path === "/api/v1/media/commons/video/search") {
        const choices = [
          { title: "Cached clip", size: 24, duration: 12, source: savedCommonsSource },
          { title: "New clip", size: 3, duration: 1,
            source: { ...savedCommonsSource, page_id: 41, revision: "7".repeat(40),
              page_url: "https://commons.wikimedia.org/wiki/File:Fixture.webm" } },
        ];
        if (query === "paged video") {
          if (offset === 0) {
            return Response.json({ choices: [choices[0]], next_offset: 24 });
          }
          const attempts = commonsRequests.filter(({ body }) => body.query === query && body.offset === 24);
          if (attempts.length === 1) {
            return Response.json({ error: "provider_unavailable" }, { status: 503 });
          }
        }
        return Response.json({ choices });
      }
      if (path === "/api/v1/media/commons/images/search") {
        if (provider === "openverse" && offset === 0) {
          return Response.json({ choices: [], next_offset: 12 });
        }
        return Response.json({ choices: [
          { title: "Survey photo", width: 320, height: 240, size: 42,
            source: { ...savedCommonsSource, page_id: 41, revision: "7".repeat(40),
              page_url: "https://commons.wikimedia.org/wiki/File:Fixture.jpg" } },
        ] });
      }
      if (path === "/api/v1/media/commons/search" && query === "paged GIF") {
        return offset === 0
          ? Response.json({ choices: [], next_offset: 12 })
          : Response.json({ choices: [{ title: archivedGif.filename, source: archivedGif.commons_source }] });
      }
      if (path.endsWith("/search") && commonsRequests.at(-1).body.query === "Archived GIF") {
        return Response.json({ choices: [{ title: archivedGif.filename, source: archivedGif.commons_source }] });
      }
      if (path.endsWith("/search") && commonsRequests.at(-1).body.query === "Shared GIF") {
        return Response.json({ choices: [{ title: sharedCommonsGif.filename, source: sharedCommonsGif.commons_source }] });
      }
    }
    if (path === "/api/v1/archives/discord" && init.method === "POST") {
      if (archiveStorageFull) {
        return Response.json({ error: "archive_storage_full" }, { status: 507 });
      }
      savedDiscordCalls.push(JSON.parse(init.body || "{}"));
    }
    if (path === "/api/v1/archives/discord/search" && init.method === "POST") {
      const request = JSON.parse(init.body || "{}");
      archiveSearchCalls.push(request);
      if (request.query === "historical fixture") {
        return Response.json({ hits: [{
          guild_id: "100", channel_id: "120", message_id: "121", channel_label: "From another vault",
          author: "Harbor", timestamp: "2026-11-26", excerpt: "Earlier forecast",
          previous_version: true, observation_id: "a".repeat(64), source_removed: true,
        }, {
          guild_id: "100", channel_id: "120", message_id: "118", channel_label: "From another vault",
          author: "Harbor", timestamp: "2026-11-25", excerpt: "Different archived note",
          previous_version: false, observation_id: "b".repeat(64),
        }], total: 2, channels_searched: 1 });
      }
      if (request.query === "pagination fixture") {
        const cursor = { message_id: "102", guild_id: "100", channel_id: "101" };
        const hit = { ...cursor, channel_label: "Weather", author: "Harbor", timestamp: "2026-11-26" };
        return Response.json({
          hits: [request.before ? { ...hit, message_id: "99", excerpt: "Older result" } :
            { ...hit, excerpt: "Newest result" }],
          total: 2, channels_searched: 1, next_cursor: request.before ? null : cursor,
        });
      }
    }
    if (path.startsWith("/api/v1/archives/discord/") && init.method === "GET") {
      archiveOpenCalls.push(path);
    }
    if (path === "/api/v1/archives/discord/open-message" && init.method === "POST") {
      focusedArchiveRequests.push(JSON.parse(init.body || "{}"));
      if (replyCheckFixture) return replyCheckFixture();
    }
    if (path.endsWith("/watch-sync")) {
      const request = JSON.parse(init.body || "{}");
      watchSyncCalls.push(request);
      if (request.signal.action === "playback" && holdNextWatchPlayback) {
        holdNextWatchPlayback = false;
        return new Promise((resolve) => {
          releaseWatchPlayback = () => resolve(new Response('{"sent":true}'));
        });
      }
      if (request.signal.action === "request" && dropWatchRequests > 0) {
        dropWatchRequests -= 1;
        return new Response('{"sent":true}');
      }
    }
    if (path.startsWith("/api/v1/spaces/") && path.endsWith("/remove-local")) {
      spaceRemovalCalls.push({ path, body: JSON.parse(init.body) });
      if (spaceRemovalCalls.length === 1) return Response.json({ error: "conflict" }, { status: 409 });
    } else if (path.endsWith("/remove-local")) {
      removeLocalCalls.push(path);
    }
    if (path.endsWith("/verify-relay-copy")) {
      relayVerifyCalls.push({ path, method: init.method, body: JSON.parse(init.body || "{}") });
      return new Promise(resolve => {
        finishRelayVerify = () => resolve(Response.json({
          verified_remote_bytes: 19, recovery_ms: 140, storage_service: "unverified",
        }));
      });
    }
    if (/\/(restore-relay-copy(-to)?|handoff-relay-copy|repair-relay-copy)$/.test(path)) {
      relayRestoreCalls.push({ path, body: JSON.parse(init.body || "{}") });
      if (nextRelayReport) {
        const report = nextRelayReport;
        nextRelayReport = null;
        return Response.json(report);
      }
    }
    if (path.endsWith("/schedule-relay-repair") || path.endsWith("/cancel-relay-repair")) {
      if (nextScheduleConflict && path.endsWith("/schedule-relay-repair")) {
        const error = nextScheduleConflict;
        nextScheduleConflict = null;
        return Response.json({ error }, { status: 409 });
      }
      relayScheduleCalls.push({ path, body: JSON.parse(init.body || "{}") });
    }
    if (path === "/api/v1/media/seeds" && init.method === "GET") {
      return seedJobs === null ? Response.json({ error: "not_found" }, { status: 404 }) :
        Response.json({ enabled: true, jobs: seedJobs });
    }
    if (path.endsWith("/seed") || path === "/api/v1/media/withdraw-seed") {
      const body = JSON.parse(init.body || "{}");
      seedCalls.push({ path, method: init.method, body });
      if (path.endsWith("/withdraw-seed")) {
        seedJobs = seedJobs.filter(job => job.id !== body.id);
        return Response.json({ ok: true });
      }
      seedJobs = [{ id: seedId, message_id: "seed-read-msg-1", attachment_index: 2,
        relay_spec: body.relay_spec, expires_at_ms: Date.now() + body.minutes * 60000,
        attempts: 0, last_result: "scheduled" }];
      return Response.json({ id: seedId });
    }
    if (path === "/api/v1/media/relay-repair-standby") {
      const change = JSON.parse(init.body);
      standbyCalls.push(change);
      if (change.promote_now) {
        if (nextStandbyFailure === "lost") throw new Error("interrupted local response");
        if (nextStandbyFailure) return Response.json({ error: "failed" }, { status: nextStandbyFailure });
        repairReport = { relay_spec: change.standby_relay, last_result: "handoff_confirmed",
          standby_revision: change.standby_revision + 1 };
        return Response.json({ ok: true });
      }
      repairReport = { standby_relay: change.enabled ? change.standby_relay : undefined,
        standby_result: change.enabled ? "waiting" : undefined, standby_revision: change.standby_revision + 1 };
      return Response.json({ ok: true });
    }
    if (path === "/api/v1/media/relay-repairs" && holdRelaySchedules) {
      holdRelaySchedules = false;
      return new Promise((resolve) => {
        releaseRelaySchedules = (jobs) => resolve(Response.json({ jobs }));
      });
    }
    if (path.endsWith("/queue-offline")) {
      repairSaveCalls.push({ path, method: init.method, body: JSON.parse(init.body) });
      return Response.json({ id: 7 });
    }
    if (path === "/api/v1/offline-saves" && init.method === "GET") {
      repairQueueReads++;
      return Response.json({ jobs: [{ id: 7, filename: "session.webm", status: "complete", saved_bytes: 19, total_bytes: 19 }] });
    }
    if (path.endsWith("/video-copy-status")) {
      videoCopyStatusCalls.push(path);
      return new Response(JSON.stringify(videoCopyStatus));
    }
    const automaticSave = path.endsWith("/start-video-save-if-idle");
    if (automaticSave || path.endsWith("/video-save-while-playing")) {
      const body = JSON.parse(init.body || "{}");
      videoRetentionCalls.push({ path, body, priorSource: byId.get("watch-video").src });
      if (automaticSave && videoSaveBusy) {
        return Response.json({ error: "conflict" }, { status: 409 });
      }
      if (automaticSave || body.enabled) {
        videoCopyStatus.saving_while_playing = true;
      } else {
        delete videoCopyStatus.saving_while_playing;
        delete videoCopyStatus.save_failure;
      }
      return Response.json(videoCopyStatus);
    }
    if (path.endsWith("/retry-video-save")) {
      videoSaveRetries.push({ path, method: init.method });
      if (retryVideoSaveFits) {
        videoCopyStatus = { saved_chunks: 2, available_chunks: 2, total_chunks: 2 };
      }
      return Response.json(videoCopyStatus);
    }
    if (path.endsWith("/check-video-relays") || path.endsWith("/check-relays")) {
      const calls = path.endsWith("/check-video-relays") ? videoRelayChecks : attachmentRelayChecks;
      calls.push({ path, method: init.method, body: JSON.parse(init.body || "{}") });
      if (nextRelayCheck) {
        const result = nextRelayCheck;
        nextRelayCheck = null;
        return Response.json(result);
      }
      if (path === "/api/v1/messages/seed-read-msg-1/attachments/2/check-relays" &&
          relayGoalChanges.at(-1)?.copies === 3) {
        return Response.json({ complete: 1, partial: 0, expired: 0, missing: 0, unchecked: 1,
          copy_goal: 3, ciphertext_bytes: 19, relays: [
          { relay_spec: restoreRelaySpec, status: "complete" },
          { relay_spec: handoffDestinationSpec, status: "unchecked" },
        ] });
      }
      return Response.json({ complete: 0, partial: 0, expired: 1, missing: 0, unchecked: 1, relays: [
        { relay_spec: restoreRelaySpec, status: "unchecked" },
        { relay_spec: handoffDestinationSpec, status: "expired" },
      ] });
    }
    if (path === "/api/v1/messages/saved-attachment-message/attachments/1/share-to-dm-once") {
      const request = JSON.parse(init.body || "{}");
      documentShareAttempts.push(request);
      if (documentShareAttempts.length === 1) {
        throw new Error("Attachment share response dropped after commit");
      }
      return Response.json({
        message: {
          message_id: "shared-document-message", scope_kind: "dm", scope_id: request.contact_id,
          sender_id: "WBG0:local_acct_01", receipt_state: "accepted_by_carrier", created_at_ms: 123,
          attachments: [searchableFile],
        },
        replayed: true,
      });
    }
    if (path.endsWith("/share-to-dm-once")) {
      attachmentShareCalls.push({ path, body: JSON.parse(init.body || "{}") });
      return new Response('{"error":"media_storage_full"}', {
        status: 507, headers: { "Content-Type": "application/json" },
      });
    }
    if (path.endsWith("/retry")) {
      dmRetryCalls.push({ path, method: init.method, body: JSON.parse(init.body || "{}") });
      return new Response('{"retry_scheduled":true}');
    }
    if (path === "/api/v1/contacts/dm-retention" && init.method === "POST") {
      const request = JSON.parse(init.body);
      retentionChanges.push(request);
      if (request.revision !== retentionSnapshot.revision) return Response.json({ error: "conflict" }, { status: 409 });
      const days = { ...retentionSnapshot.days };
      if (request.days) days[request.contact_id] = request.days;
      else delete days[request.contact_id];
      retentionSnapshot = { revision: request.revision + 1, days, as_of_ms: retentionCutoff };
      return Response.json(retentionSnapshot);
    }
    if (path === "/api/v1/contacts/relay-copy-goal" && init.method === "POST") {
      relayGoalChanges.push(JSON.parse(init.body));
    }
    if (path.endsWith("/storage-estimate")) {
      const body = JSON.parse(init.body);
      dmEstimateCalls.push({ path, method: init.method, body });
      // Two encrypted objects. One has a saved goal of four, the other uses the fallback.
      const byGoals = body.use_saved_goals === true;
      const replicas = byGoals ? 64 * 4 + 48 * body.copies : body.copies * 112;
      const reserve = Math.ceil(replicas * body.reserve_percent / 100);
      const references = path === "/api/v1/dms/storage-estimate" ? 7 : 4;
      const counts = byGoals ? { fallback_copies: body.copies, saved_goal_references: 5, planned_copies: 4 + body.copies }
        : { copies: body.copies };
      const database = 16384 * (byGoals ? Math.max(4, body.copies) : body.copies);
      const diskReserve = Math.ceil(database * body.reserve_percent / 100);
      const disk = body.include_disk === true ? {
        page_bytes: 4096, chunk_rows: byGoals ? counts.planned_copies : 2 * body.copies,
        database_bytes: database, overhead_bytes: database - replicas, reserve_bytes: diskReserve,
        total_bytes: database + diskReserve,
        local_store: truncateDmEstimate ? null : { database_bytes: 98304, reusable_bytes: 32768, payload_bytes: 40960 },
      } : undefined;
      const estimate = Response.json({ ...counts, reserve_percent: body.reserve_percent,
        references: truncateDmEstimate ? 4096 : references, unique_files: 2,
        plaintext_bytes: 80, encryption_bytes: 32, ciphertext_bytes: 112, replica_bytes: replicas,
        reserve_bytes: reserve, total_bytes: replicas + reserve, truncated: truncateDmEstimate, disk, ...dmEstimateOverride });
      if (holdDmEstimate) return new Promise(resolve => { releaseDmEstimate = () => resolve(estimate); });
      return estimate;
    }
    if (path === "/api/v1/contacts/relay-placement" && init.method === "POST") {
      const change = JSON.parse(init.body);
      (change.mode === "storage_group" ? storageGroupChanges : placementChanges).push(change);
    }
    if (path === "/api/v1/contacts/verify") {
      contactVerifyCalls.push(JSON.parse(init.body || "{}"));
    }
    if (path === "/api/v1/embeds/unfurl") {
      unfurlCalls.push(JSON.parse(init.body || "{}"));
    }
    if (path.endsWith("/read")) {
      readCalls.push(JSON.parse(init.body || "{}"));
    }
    if (path === "/api/v1/typing") {
      typingCalls.push(JSON.parse(init.body || "{}"));
    }
    if (path === "/api/v1/media/upload") {
      const upload = JSON.parse(init.body || "{}");
      mediaUploads.push(upload);
      if (upload.filename === lateImageDraft.attachment.filename) {
        return new Promise((resolve) => {
          finishManualUpload = () => resolve(Response.json(lateImageDraft));
        });
      }
    }
    if (path === "/api/v1/media/download" || path === "/api/v1/media/local-preview") {
      const mediaRequest = JSON.parse(init.body || "{}");
      mediaDownloads.push({ ...mediaRequest, local_only: path.endsWith("/local-preview") || mediaRequest.local_only });
      if (path.endsWith("/download") && !mediaRequest.cache_on_disk &&
          mediaRequest.attachment.filename === "session.webm" && videoCopyStatus.saving_while_playing) {
        videoCopyStatus = { ...videoCopyStatus, available_chunks: 2, save_failure: "quota" };
        return Response.json({
          filename: "session.webm", mime: "video/webm", data_b64: "AQID",
          available_offline: false, cache_saved: false, cache_failure: "quota",
        });
      }
      if (offlineCacheFailure && path.endsWith("/download") && mediaRequest.cache_on_disk &&
          ["unavailable.gif", "quota.webm"].includes(mediaRequest.attachment.filename)) {
        const cacheFailure = offlineCacheFailure;
        offlineCacheFailure = null;
        return new Response(JSON.stringify({
          filename: mediaRequest.attachment.filename, mime: mediaRequest.attachment.mime, data_b64: "AQID",
          available_offline: false, cache_saved: false, cache_failure: cacheFailure,
        }));
      }
    }
    if (path.startsWith("/api/v1/dms/") && /\/send(?:-once)?$/.test(path)) {
      const body = JSON.parse(init.body || "{}");
      sentAttachments.push(...body.attachments);
      sentGifReferences.push(...(body.reused_gifs || []));
      sentVideoReferences.push(...(body.reused_videos || []));
      sentCommonsReferences.push(...(body.reused_commons || []));
      if (body.body === delayedDraftText) {
        scopedDraftSends.push({ path, body });
        if (scopedDraftSends.length === 1) {
          await new Promise((resolve) => { finishDraftSend = resolve; });
        }
      }
      if (body.body === uncertainDmText) {
        uncertainDmOperations.push(body.operation_id);
        if (committedDmResponse) {
          return Response.json(committedDmResponse);
        }
        const headers = Object.assign({}, init.headers || {}, { Cookie: cookieHeader });
        const saved = await globalThis.fetch(baseUrl + path, { ...init, headers });
        if (!saved.ok) {
          throw new Error("The test message did not reach the fixture daemon");
        }
        committedDmResponse = await saved.json();
        throw new Error("The browser lost its send response");
      }
    }
    if (path === "/api/v1/calls/frame") {
      const parsedFrame = JSON.parse(init.body || "{}");
      if (parsedFrame.kind === "audio") {
        audioFramesSent.push(parsedFrame);
        if (holdVoiceFrames) {
          await holdVoiceFrames;
          return Response.json({ accepted: true });
        }
      }
      if (parsedFrame.kind === "screen" && parsedFrame.data_b64) sentScreenPictures += 1;
      if (parsedFrame.kind === "camera") {
        cameraFramesSent.push(parsedFrame);
      }
      if (parsedFrame.kind === "screen" && parsedFrame.data_b64 === "") {
        return new Promise((resolve) => {
          releaseScreenStop = () => resolve(Response.json({
            accepted: true, screen_stop: { recipient_count: 1, submitted_routes: 0 },
          }));
        });
      }
    }
    if (path === "/api/v1/spaces" && init.method === "GET" && (holdNextSpacesSnapshot || callSpaceFixture)) {
      const spaces = callSpaceFixture ? [callSpaceFixture] : [];
      if (!holdNextSpacesSnapshot) return Response.json({ spaces });
      holdNextSpacesSnapshot = false;
      return new Promise((resolve) => {
        releaseSpacesSnapshot = () => resolve(Response.json({ spaces }));
      });
    }
    if (nextVaultFailure && ["/api/v1/account/unlock", "/api/v1/account/check-passphrase"].includes(path)) {
      const { status, error } = nextVaultFailure;
      nextVaultFailure = null;
      return Response.json({ error }, { status });
    }
    if (path === "/api/v1/status" && holdNextVaultStatus) {
      holdNextVaultStatus = false;
      return new Promise((resolve) => {
        releaseVaultStatus = () => resolve(Response.json({
          unlocked: true, vault_lock_generation: 0, account: { alias: "Previous session" },
        }));
      });
    }
    if (path.endsWith("/invite-review")) {
      inviteReviewCalls.push({ path, method: init.method, body: JSON.parse(init.body) });
      if (mockInviteReview) return mockInviteReview();
    }
    if (path.endsWith("/invite-reviewed") && rejectNextSpaceInvite) {
      rejectNextSpaceInvite = false;
      return Response.json({ error: "conflict" }, { status: 409 });
    }
    if (path.endsWith("/revoke-review")) revokeReviewCalls.push({ path, body: JSON.parse(init.body) });
    if (path.endsWith("/revoke-reviewed") && rejectNextRevoke) {
      rejectNextRevoke = false;
      return Response.json({ error: "conflict" }, { status: 409 });
    }
    if (path.startsWith("/api/v1/spaces/") &&
        ["/invite", "/invite-reviewed", "/revoke", "/revoke-reviewed", "/lift-revocation"].some(end => path.endsWith(end))) {
      spaceMembershipCalls.push({ path, body: JSON.parse(init.body) });
    }
    if (["/api/v1/spaces/join-review", "/api/v1/spaces/join", "/api/v1/spaces/dismiss"].includes(path)) {
      const body = JSON.parse(init.body);
      spaceEntryCalls.push({ path, body });
      if (path.endsWith("/join-review")) {
        const response = Response.json({ space_name: "Joined Mesh Guild", member_count: 2, rules: entryRules,
          house_rules_v1: body.space_invite_code === "WBG0:space_inv_test" ? ownerTerms : undefined,
          legacy_record: body.pending_space_id === "dismiss-this" || body.space_invite_code === "WBG0:space_inv_test",
          record_conflict: body.pending_space_id === "dismiss-this",
          review: entryReview(body.pending_space_id ||
            (body.space_invite_code === "WBG0:leave_fixture" ? "joined-space-local" : "joined-space-code")) });
        if (body.space_invite_code === "WBG0:delayed") {
          return new Promise(resolve => { releaseEntryReview = () => resolve(response); });
        }
        return response;
      }
      pendingSpaces = pendingSpaces.filter(offer => offer.space_id !== body.pending_space_id);
      if (path.endsWith("/dismiss")) return Response.json({ dismissed: true });
    }
    if (path.startsWith("/api/v1/spaces/") && path.endsWith("/export-mine")) {
      spaceExportCalls.push({ path, method: init.method, body: JSON.parse(init.body) });
      return new Promise(resolve => { finishSpaceExport = resolve; });
    }
    if (path.startsWith("/api/v1/spaces/") && path.endsWith("/rules")) {
      const accepted_at_ms = path.includes("/joined-space-code/") ? 1730000000000 : null;
      const space_id = path.split("/")[4];
      return Response.json({ rules_version: 2, rules: entryRules, accepted_at_ms,
        legacy_record: space_id === "joined-space-code",
        local_removal: space_id.startsWith("joined-space-") ? { ...localSpaceReview, space_id, accepted_at_ms } : null });
    }
    const headers = Object.assign({}, init.headers || {}, { Cookie: cookieHeader });
    const response = await globalThis.fetch(baseUrl + path, Object.assign({}, init, { headers }));
    if (path === "/api/v1/contacts" && init.method === "GET" && response.ok) {
      return Response.json({ ...await response.json(), dm_retention: retentionSnapshot });
    }
    if (path === "/api/v1/dms/unread" && holdUnread) {
      holdUnread = false;
      await new Promise(resolve => { releaseUnread = resolve; });
    }
    if (path.endsWith("/revoke-review") && mismatchRevokeRoster) {
      const review = await response.json();
      return Response.json({ ...review, members: [...review.members, "WBG0:unseen"] });
    }
    if (path === "/api/v1/spaces/joined-space-local/remove-local" && response.ok) {
      return new Promise(resolve => { releaseSpaceRemoval = () => resolve(response); });
    }
    if (path === "/api/v1/media/relay-repairs" && response.ok && repairReport) {
      const { jobs } = await response.json();
      return Response.json({ jobs: jobs.map(job => ({ ...job, ...repairReport })) });
    }
    if (path === "/api/v1/spaces" && init.method === "GET" && response.ok) {
      const snapshot = await response.json();
      return Response.json({ ...snapshot, invitations: pendingSpaces });
    }
    if (peerChannelMessage && path.startsWith("/api/v1/channels/") && path.endsWith("/messages") && response.ok) {
      const history = await response.json();
      history.messages.push({ message_id: peerChannelMessage, sender_id: "WBG0:other_member",
        body: "A post by another member", created_at_ms: 123, edited_at_ms: 999,
        ...(peerChannelMessage === "owner-moderation-sample" ? { edit_verified: true } : {}) });
      peerChannelMessage = null;
      return Response.json(history);
    }
    if (path.endsWith("/watch-sync") && holdNextWatchReply) {
      holdNextWatchReply = false;
      // Deliver the peer event but stall the local POST even after cancellation.
      return new Promise((resolve) => {
        stalledWatchReply = { signal: init.signal, release: () => resolve(response) };
      });
    }
    if (path === "/api/v1/events" && response.ok) {
      // Interrupt the actual response body. Node can drop a composed fetch
      // signal long after the response headers have already arrived.
      const transport = new TransformStream({
        start(controller) {
          fixtureEventStream = {
            abort: () => controller.error(new Error("Disconnected")),
            retentionChanged: () => controller.enqueue(new TextEncoder().encode(
              JSON.stringify({ event: "dm_retention_updated", data: retentionSnapshot }) + "\n")),
            timedDm: (message_id, local_expires_at_ms, local_expiry_revision) => controller.enqueue(new TextEncoder().encode(
              JSON.stringify({ event: "dm_message", data: { contact_id: bobAlertsContact, message_id,
                sender_id: "WBG0:local_acct_01", body: "Timed note", receipt_state: "ReadByRecipient",
                local_expires_at_ms, local_expiry_revision } }) + "\n")),
            reaction: (message_id, reactions) => controller.enqueue(new TextEncoder().encode(
              JSON.stringify({ event: "reaction_update", data: { message_id, reactions } }) + "\n")),
            channelEdit: (message_id, body, edited_at_ms, edit_verified) => controller.enqueue(new TextEncoder().encode(
              JSON.stringify({ event: "message_edited", data: { message_id, body, edited_at_ms, edit_verified } }) + "\n")),
            channelPost: (channel_id, thread_root_id, fields = {}) => controller.enqueue(new TextEncoder().encode(
              JSON.stringify({ event: "channel_message", data: { channel_id, message: {
                message_id: thread_root_id ? "reaction-reply" : "unread-channel-post", thread_root_id,
                sender_id: "WBG0:host_01", body: "Hidden channel body", ...fields,
              } } }) + "\n")),
            invitationsChanged: () => controller.enqueue(new TextEncoder().encode(
              JSON.stringify({ event: "space_invitations_changed", data: {} }) + "\n")),
          };
        },
      });
      return new Response(response.body.pipeThrough(transport), { headers: response.headers });
    }
    if (path === "/api/v1/account/unlock" && holdNextVaultUnlock && response.ok) {
      holdNextVaultUnlock = false;
      return new Promise((resolve) => { releaseVaultUnlock = () => resolve(response); });
    }
    if (path === "/api/v1/account/unlock" && useOtherVault && response.ok) {
      return Response.json({ ...await response.json(), ...otherVault });
    }
    if (path === "/api/v1/status" && response.ok) {
      const status = await response.json();
      if (useOtherVault && status.account) Object.assign(status.account, otherVault);
      status.require_verified_contacts = requiredContacts;
      if (handleStatus?.withdrawn && status.account) {
        status.account.address = null;
        status.public_handle_publication_enabled = false;
      }
      if (recheckedVaultStatus) {
        status.vault_status = recheckedVaultStatus;
      }
      if (mediaStorageOverride) {
        status.media_storage = mediaStorageOverride;
      }
      return Response.json({ ...status, paired_browser: true, browser_session_id: "1234abcd5678ef90" });
    }
    return response;
  },
};

function collectText(node) {
  let out = String(node.textContent || "");
  for (const ch of (node.children || [])) {
    out += " " + collectText(ch);
  }
  return out;
}

function findNodes(root, pred, acc = []) {
  if (!root || typeof root !== "object") return acc;
  if (pred(root)) acc.push(root);
  for (const ch of (root.children || [])) {
    findNodes(ch, pred, acc);
  }
  return acc;
}

async function waitForUi(check, error, timeoutMs = 600) {
  const deadline = performance.now() + timeoutMs;
  while (!check()) {
    if (performance.now() >= deadline) {
      throw new Error(error);
    }
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
}

async function discardPendingCommonsDraft(path, button, leaveContext) {
  const beforeRelease = draftReleaseCalls.length;
  delayedCommonsPath = path;
  const pending = button.click();
  await waitForUi(() => finishCommonsDraft, "The Commons draft response must stay pending");
  await leaveContext();
  finishCommonsDraft();
  finishCommonsDraft = null;
  await pending;
  const released = draftReleaseCalls.at(-1);
  if (draftReleaseCalls.length !== beforeRelease + 1 ||
      released.blob_cid !== abandonedCommonsDraft.attachment.blob_cid ||
      released.draft_release_token !== abandonedCommonsDraft.draft_release_token ||
      !byId.get("compose-attachments-list").classList.contains("hidden")) {
    throw new Error("An abandoned Commons result must release its draft copy without staging it");
  }
}

function startClient() {
  new Function(fs.readFileSync(themeJsPath, "utf8"))();
  new Function(appCode)();
  for (const fn of (docListeners.get("DOMContentLoaded") || [])) fn();
}

const mailboxId = "vault-mailbox-notifications";
// The native confirmation and the relay trust dialog are separate decisions.
// Run this WebView fixture with local replies only, independently of desktop.
if (process.argv.includes("--android-wifi")) {
  const address = "192.168.1.3:19410";
  const pin = address + "#" + "k".repeat(43);
  const urls = [], posts = [];
  let retryPin;
  let holdHomePreview = false, releaseHomePreview;
  const status = { unlocked: false, vault_exists: false, relay_preview_enabled: true,
    account: null, relay_connections: { entries: [] } };
  const accountActions = [];
  window.navigator = { userAgent: "WobbegongAndroidTest WobbegongTrialUpdates WobbegongMailboxTrial" };
  window.location.assign = path => urls.push(path);
  document.visibilityState = "visible";
  globalThis.getComputedStyle = () => ({ visibility: "visible" });
  const updateReview = byId.get("vault-updates-review");
  byId.get("modal-vault").appendChild(updateReview);
  for (const id of ["gate-updates", "vault-updates", "vault-updates-cancel", "vault-updates-check", "vault-updates-continue", mailboxId]) {
    const button = byId.get(id);
    const parent = id === "gate-updates" ? byId.get("vault-gate-panel") :
      id === "vault-updates" || id === mailboxId ? byId.get("modal-vault") : updateReview;
    parent.appendChild(button);
    button.getClientRects = () => [{}];
    button.closest = () => {
      for (let node = button; node; node = node.parentNode) {
        if (node.classList.contains("hidden") || node.inert) return node;
      }
      return null;
    };
  }
  const updateTap = (id, isTrusted = true) => byId.get(id).dispatch("click", { currentTarget: byId.get(id), isTrusted });
  let expire;
  const timer = window.setTimeout;
  window.setTimeout = (fn, ms) => {
    if (ms !== 30000) return timer(fn, ms);
    expire = fn;
    return 0;
  };
  FakeElement.prototype.append = function(...nodes) { nodes.forEach(n => this.appendChild(n)); };
  FakeElement.prototype.showModal = function() { this.open = true; };
  FakeElement.prototype.close = function(result) {
    this.open = false;
    this.returnValue = result;
    return this.dispatch("close");
  };
  window.fetch = async (path, init) => {
    if (path === "/api/v1/events") return new Response(new ReadableStream());
    if (path === "/api/v1/contacts") return Response.json({
      contacts: ["Ada", "Bea"].map(alias => ({ alias, contact_id: "WBG0:" + alias, verified: true })),
      dm_blocks: { revision: 1, blocked_contacts: [] },
    });
    if (path.startsWith("/api/v1/dms/") && path.endsWith("/messages") && !JSON.parse(init.body).body) {
      return Response.json({ messages: [] });
    }
    if (path.startsWith("/api/v1/account/") && init.method === "POST") {
      const action = path.split("/").at(-1);
      accountActions.push(action);
      if (JSON.parse(init.body).passphrase !== "fixture") {
        return Response.json({ error: "invalid_passphrase" }, { status: 403 });
      }
      if (action === "check-passphrase") return Response.json({ verified: true });
      if (action !== "unlock") throw new Error("Recovery must not change the account or lock the vault");
      status.unlocked = true;
      status.account = { account_id: "WBG0:test", alias: "Tester" };
      return Response.json(status.account);
    }
    if (init.method === "POST") posts.push([path, JSON.parse(init.body)]);
    if (path === "/api/v1/status") return Response.json(status);
    if (path === "/api/v1/network") return Response.json({ ...networkFixture,
      active_mode: "relay_only", mode: "relay_only", android_wifi_scan_allowed: true });
    if (retryPin && path === "/api/v1/server/preview") {
      if (holdHomePreview) await new Promise(resolve => { releaseHomePreview = resolve; });
      return Response.json({ peer_spec: retryPin, needs_approval: false });
    }
    if (retryPin && path === "/api/v1/server/select") {
      return Response.json({ error: "not_found" }, { status: 404 });
    }
    if (path === "/api/v1/server/preview") return Response.json({
      address, peer_spec: pin, needs_approval: true, fingerprint: "SHA256:" + "a".repeat(43) });
    if (path === "/api/v1/server/select") return Response.json({ ...status, relay_addr: address });
    return Response.json({ contacts: [], spaces: [], unread: [] });
  };
  startClient();
  const hidden = id => byId.get(id).classList.contains("hidden");
  const gate = byId.get("gate-vault-discovery");
  const guide = byId.get("recovery-status");
  await waitForUi(() => gate.textContent.includes("No vault found"), "Android missing vault");
  const signupHost = byId.get("gate-create-domain");
  const signupPass = byId.get("gate-create-passphrase");
  signupHost.value = pin;
  await signupHost.dispatch("input");
  if (signupHost.value !== address) throw new Error("Signup should show only the invitation address");
  signupPass.value = "fixture-passphrase";
  retryPin = pin;
  holdHomePreview = true;
  for (const leave of ["switch-tab", "gate-create-alias", "gate-create-passphrase"]) {
    const pending = byId.get("gate-create-form").dispatch("submit");
    await waitForUi(() => releaseHomePreview, "Expected a signup preview");
    if (leave === "switch-tab") {
      for (const tab of ["unlock", "create"]) await gateTabs.find(b => b.dataset.gateTab === tab).click();
    } else {
      byId.get(leave).value += "2";
      await byId.get(leave).dispatch("input");
    }
    releaseHomePreview();
    await pending;
    releaseHomePreview = null;
    if (posts.length !== 1 || posts[0][0] !== "/api/v1/server/preview" || posts[0][1].domain !== pin ||
        accountActions.length || signupHost.readOnly) {
      throw new Error("A delayed trusted router must not create an account after leaving or editing signup");
    }
    posts.length = 0;
  }
  holdHomePreview = false;
  retryPin = undefined;
  signupPass.value = "";
  await byId.get("gate-recover-access").click();
  if (!guide.textContent.includes("Android user profile") || hidden("recovery-android") ||
      !byId.get("gate-recovery-note").textContent.includes("clearing app storage") ||
      !["gate-vault-help", "recovery-host-note", "recovery-browser", "recovery-files",
        "recovery-host-lockdown", "recovery-lost", "recovery-android-check"].every(hidden)) {
    throw new Error("Phone recovery should protect app data and omit desktop instructions");
  }
  await byId.get("recovery-close").click();
  status.vault_exists = true;
  await byId.get("gate-recheck-vault").click();
  await updateTap(mailboxId);
  if (urls.length) throw new Error("A locked phone cannot open mailbox settings");
  await updateTap("gate-updates");
  if (urls.splice(0).join() !== "/android/version-updates") throw new Error("Locked updates must open directly");
  const unlock = byId.get("gate-unlock-passphrase");
  unlock.value = "wrong";
  await byId.get("gate-unlock-form").dispatch("submit");
  await byId.get("gate-recover-access").click();
  if (unlock.value || !guide.textContent.includes("original passphrase") ||
      !hidden("gate-vault-help") || !hidden("recovery-android-check") || !hidden("vault-passphrase-form")) {
    throw new Error("A failed phone unlock must keep retry guidance and clear the passphrase");
  }
  await byId.get("recovery-close").click();
  unlock.value = "fixture";
  await byId.get("gate-unlock-form").dispatch("submit");
  await waitForUi(() => byId.get("vault-status-label").textContent === "SQLCipher Unlocked", "WebView unlock");
  if (!byId.get("save-dm-videos").disabled || byId.get("save-dm-videos").checked) {
    throw new Error("An older vault without a media preference scope must keep automatic saves disabled");
  }
  await byId.get("vault-status-pill").click();
  await updateTap(mailboxId, false);
  if (hidden(mailboxId) || hidden(mailboxId + "-help") || urls.length || posts.length) {
    throw new Error("Opening Account and Vault or simulating a tap must not start mailbox checks");
  }
  await updateTap(mailboxId);
  if (urls.splice(0).join() !== "/android/mailbox-notifications" || posts.length) {
    throw new Error("A trusted mailbox tap should only open the native confirmation");
  }
  await byId.get("vault-recover-access").click();
  await updateTap(mailboxId);
  if (urls.length) throw new Error("Mailbox settings cannot open behind another dialog");
  if (!guide.textContent.includes("Switching apps") || hidden("recovery-android-check") ||
      hidden("recovery-warning") || !hidden("recovery-browser")) throw new Error("Protect the phone's last open session");
  await byId.get("recovery-android-check").click();
  const field = byId.get("modal-unlock-passphrase");
  if (document.activeElement !== field || field.value || hidden("vault-passphrase-form") ||
      accountActions.join() !== "unlock,unlock") throw new Error("The shortcut should only focus the open-vault check");
  await updateTap("vault-updates");
  if (hidden("vault-updates-review") || document.activeElement !== byId.get("vault-updates-cancel") || urls.length) {
    throw new Error("Leaving an unlocked vault for updates must first focus Cancel");
  }
  await updateTap("vault-updates-cancel");
  if (!hidden("vault-updates-review") || document.activeElement !== byId.get("vault-updates") || urls.length) {
    throw new Error("Cancel must return to the open vault without launching updates");
  }
  await updateTap("vault-updates");
  await updateTap("vault-updates-check");
  if (!hidden("vault-updates-review") || document.activeElement !== field || urls.length) {
    throw new Error("Check passphrase must stay in the open vault");
  }
  for (const [guess, expected] of [["wrong", "still open"], ["fixture", "verified"]]) {
    field.value = guess;
    await byId.get("vault-passphrase-form").dispatch("submit");
    if (field.value || !byId.get("vault-passphrase-status").textContent.includes(expected) ||
        document.body.classList.contains("vault-locked")) throw new Error("A phone passphrase check must leave the vault open");
  }
  const limitNote = byId.get("media-storage-configuration");
  for (const [quota, copies, badQuota, badRouter, expected] of [
    [1, 0, true, true, ["1 MiB", "Automatic router copies are off"]],
    [17, 2, true, false, ["17 MiB"]],
    [17, 2, false, true, ["up to 2 routers"]],
    [17, 2, false, false, []],
  ]) {
    status.media_storage = { used_bytes: 0, quota_bytes: quota * 1024 * 1024, relay_copy_limit: copies,
      mobile_transfers: "paused", configured_quota_unavailable: badQuota, configured_relay_copy_limit_unavailable: badRouter };
    await byId.get("mobile-refresh").click();
    const note = limitNote.textContent;
    if (hidden("mobile-media-limits") || hidden("media-storage-configuration") !== !expected.length ||
        note.includes("Save storage limit") !== badQuota || note.includes("Save router limit") !== badRouter ||
        (expected.length && !["Existing files are kept", "Storage and transfers on this device", ...expected]
          .every(text => note.includes(text)))) {
      throw new Error("Phone recovery must explain the active limits and only ask to replace unreadable settings");
    }
  }
  if (urls.length || posts.length || accountActions.join() !== "unlock,unlock,check-passphrase,check-passphrase") {
    throw new Error("Phone recovery must not navigate away, lock, pair or send anything else");
  }
  await updateTap("vault-updates");
  await updateTap("vault-updates-continue", false);
  if (urls.length || hidden("vault-updates-review")) throw new Error("A simulated tap must not leave the vault");
  await updateTap("vault-updates-continue");
  if (urls.splice(0).join() !== "/android/version-updates" || !hidden("vault-updates-review")) {
    throw new Error("Only a new tap on Continue may open updates from the unlocked vault");
  }
  await byId.get("modal-backdrop").click();
  await byId.get("mesh-status-pill").click();
  const section = byId.get("android-wifi-search");
  const hints = byId.get("android-wifi-routers");
  const tap = async () => {
    const count = urls.length;
    await byId.get("android-wifi-scan").click();
    const url = urls.at(-1);
    if (urls.length !== count + 1 || !/^\/android\/nearby-routers\/[0-9a-f]{32}$/.test(url) ||
        new Set(urls).size !== urls.length) {
      throw new Error("Each WebView search must open a fresh, local confirmation");
    }
    return url.split("/").at(-1);
  };
  const check = async request => {
    let allowed = false;
    await document.dispatch("wbg-wifi-scan-check", {
      detail: { request }, cancelable: true, preventDefault() { allowed = true; },
    });
    return allowed;
  };
  const reply = (request, addresses = [address]) =>
    document.dispatch("wbg-wifi-scan-result", { detail: { request, addresses, status: "ok" } });
  if (section.classList.contains("hidden") || urls.length || posts.length) throw new Error("Search must be opt-in");
  const old = await tap();
  await reply(old);
  if (hints.children.length) throw new Error("No hints before native confirmation");
  byId.get("network-mode").value = "offline";
  await byId.get("network-form").dispatch("change");
  if (!section.classList.contains("hidden") || await check(old)) throw new Error("Mode edit must cancel search");
  byId.get("network-mode").value = "relay_only";
  await byId.get("network-form").dispatch("change");
  const current = await tap();
  if (await check(old) || !await check(current) || await check(current)) throw new Error("Confirmation must be single-use");
  await reply(old);
  await reply(current, ["8.8.8.8:19410"]);
  if (hints.children.length) throw new Error("Ignore late results and non-private IPs");
  await reply(current);
  const stale = hints.children[0];
  expire();
  await stale.click();
  if (hints.children.length || posts.length) throw new Error("Expired suggestions must not contact routers");
  const invalidate = (request, status = "changed") =>
    document.dispatch("wbg-wifi-scan-result", { detail: { request, status, addresses: [] } });
  const trust = () => findNodes(fakeBody, node => node.textContent === "Trust and connect")[0];
  const switched = await tap();
  if (!await check(switched)) throw new Error("Expected a new scan after expiry");
  await reply(switched);
  const priorButton = hints.children[0];
  await invalidate(switched);
  await priorButton.click();
  await reply(switched);
  if (hints.children.length || posts.length || !byId.get("android-wifi-status").textContent.includes("network changed")) {
    throw new Error("A stale suggestion cannot preview a router on a different network");
  }
  const reviewing = await tap();
  if (!await check(reviewing)) throw new Error("Expected a new scan after network change");
  await reply(reviewing);
  const abandoned = hints.children[0].click();
  await waitForUi(trust, "Expected fingerprint review before switching Wi-Fi");
  await invalidate(reviewing);
  await waitForUi(() => !trust(), "Changing networks must dismiss the fingerprint review");
  await abandoned;
  if (hints.children.length || posts.length !== 1 || posts[0][0] !== "/api/v1/server/preview") {
    throw new Error("A cancelled fingerprint review must not select the previous router");
  }
  posts.length = 0;
  const fresh = await tap();
  if (!await check(fresh)) throw new Error("New confirmation was refused");
  await reply(fresh);
  await invalidate(reviewing);
  await invalidate(switched, "cancelled");
  if (posts.length || hints.children.length !== 1 || !collectText(hints).includes(address)) {
    throw new Error("Wi-Fi replies may only suggest a router to review");
  }
  const review = hints.children[0].click();
  await waitForUi(trust, "A suggestion must require fingerprint review");
  if (posts.length !== 1 || posts[0][0] !== "/api/v1/server/preview" || posts[0][1].domain !== address) {
    throw new Error("Review may perform only the proof handshake");
  }
  await trust().click();
  await review;
  if (posts.length !== 2 || posts[1][0] !== "/api/v1/server/select" || posts[1][1].domain !== pin ||
      !section.classList.contains("hidden") || hints.children.length) {
    throw new Error("Only the reviewed pin may be selected, and further discovery must stop");
  }

  const input = byId.get("server-domain-input");
  const submit = () => byId.get("server-domain-form").dispatch("submit");
  const reopen = async (home_domain, relay_addr) => {
    Object.assign(status, { home_domain, relay_addr, peers: ["127.0.0.1:12345"] });
    await byId.get("capability-override-form").dispatch("submit");
    await byId.get("mesh-status-pill").click();
    posts.length = 0;
  };
  await reopen(null, null);
  if (input.value) throw new Error("A direct peer must never be suggested as Home");
  await reopen("[2001:db8::5]:20123", address);
  if (input.value !== "[2001:db8::5]:20123") throw new Error("Keep the selected Home port");
  await reopen("[2001:db8::5]", address);
  const oldHome = "[2001:db8::5]:8080";
  if (input.value !== oldHome) throw new Error("Restore the legacy port before previewing Home");
  const expectSelection = async (typed, approved) => {
    retryPin = approved;
    await submit();
    if (posts.length !== 2 || posts[0][0] !== "/api/v1/server/preview" || posts[0][1].domain !== typed ||
        posts[1][0] !== "/api/v1/server/select" || posts[1][1].domain !== approved ||
        byId.get("mesh-modal-domain").textContent !== "[2001:db8::5]") {
      throw new Error("A failed Home selection must retain the reviewed pin and never try another connection");
    }
    posts.length = 0;
  };
  await expectSelection(oldHome, oldHome + "#" + "a".repeat(43));
  await findNodes(byId.get("server-domain-input-actions"), n => n.textContent === "Use an invitation")[0].click();
  for (const invalid of ["host", "WBG0:contact", "host:bad#key", "host#"]) {
    input.value = invalid;
    await submit();
  }
  if (posts.length) throw new Error("Malformed and contact invitations must not contact a router");
  for (const host of ["relay.test", "2001:db8::6"]) {
    const invitation = host + "#" + "k".repeat(43);
    input.value = invitation;
    await input.dispatch("input");
    if (input.value !== host) throw new Error("A pasted Home invitation must show only its address");
    await expectSelection(invitation, (host.includes(":") ? "[" + host + "]" : host) + ":19410#" + "k".repeat(43));
  }
  const homeAction = label => findNodes(byId.get("server-domain-input-actions"), n => n.textContent === label)[0];
  input.setSelectionRange = (start, end) => { input.selectionStart = start; input.selectionEnd = end; };
  await homeAction("Change port").click();
  if (input.value.slice(input.selectionStart, input.selectionEnd) !== "19410") throw new Error("Select just the port");
  input.value = "[2001:db8::6]:20700";
  await input.dispatch("input");
  const changedPort = input.value + "#" + "k".repeat(43);
  await expectSelection(changedPort, changedPort);
  input.value = "other.test";
  await input.dispatch("input");
  await submit();
  if (posts.length || !homeAction("Use a host")) throw new Error("A changed host needs a fresh pin or explicit host mode");
  await homeAction("Use a host").click();
  input.value = pin;
  await input.dispatch("input");
  if (input.value !== address || !homeAction("Use a host")) throw new Error("Direct paste should include the pin");
  retryPin = pin;
  holdHomePreview = true;
  const closing = submit();
  await waitForUi(() => releaseHomePreview, "Expected a Home preview");
  await closeModalBtns[0].click();
  await byId.get("mesh-status-pill").click();
  releaseHomePreview();
  await closing;
  if (posts.length !== 1 || input.readOnly || !homeAction("Use an invitation") || input.value !== oldHome) {
    throw new Error("Reopening Mesh must discard the previous pin and cancel its pending preview");
  }
  await closeModalBtns[0].click();
  const compose = byId.get("compose-input");
  compose.getClientRects = () => [{}];
  const share = async (action, text) => {
    let accepted = false;
    await document.dispatch("wbg-android-share-" + action, {
      cancelable: true, detail: { request: "4".repeat(32), text }, preventDefault() { accepted = true; },
    });
    return accepted;
  };
  const selectChat = alias => findNodes(byId.get("contacts-list"),
    node => node.tagName === "BUTTON" && collectText(node).includes(alias))[0].click();
  const pickerReady = async () => {
    let ready = false;
    await document.dispatch("wbg-android-picker-ready", {
      cancelable: true, preventDefault() { ready = true; },
    });
    return ready;
  };
  await waitForUi(() => byId.get("stream-status-label").textContent === "NDJSON Live",
    "A shared draft requires an up-to-date event stream");
  await selectChat("Ada");
  if (!await pickerReady()) throw new Error("A clean composer should open Android's picker directly");
  if (!await share("check")) throw new Error("An empty open DM should accept a draft check");
  await selectChat("Bea");
  if (await share("text", "For Ada") || compose.value) throw new Error("Never share to a different recipient");
  const shared = "A draft only\nhttps://example.invalid/shared";
  posts.length = 0;
  if (!await share("check") || !await share("text", shared) || await share("check") ||
      await share("text", "Replace me") || compose.value !== shared || posts.length) {
    throw new Error("Add shared text once without sending, typing or replacing the draft");
  }
  if (await pickerReady() || compose.value !== shared) throw new Error("Protect the open draft before leaving");
  await selectChat("Ada");
  if (compose.value || await pickerReady()) throw new Error("The picker must protect drafts in other conversations too");
  await selectChat("Bea");
  if (compose.value !== shared) throw new Error("Declining the picker must leave the offscreen draft intact");
  compose.value = "";
  await compose.dispatch("input");
  if (!await pickerReady()) throw new Error("Clearing the only draft must release the picker guard");
  process.exit(0);
}

startClient();
if (!byId.get("android-wifi-search").classList.contains("hidden")) throw new Error("Desktop must hide Wi-Fi search");
if (![mailboxId, mailboxId + "-help"].every(id => byId.get(id).classList.contains("hidden"))) {
  throw new Error("Desktop must hide native mailbox settings");
}

// 1. Verify live handle preview & create pseudonymous account with home_domain
const vaultDiscovery = byId.get("gate-vault-discovery");
const vaultHelp = byId.get("gate-vault-help");
const checkingVault = "Checking for a vault…";
if (vaultDiscovery.textContent !== checkingVault || !byId.get("gate-unlock-button").disabled ||
    !byId.get("gate-create-button").disabled) {
  throw new Error("Unlock and account creation must stay disabled during vault discovery");
}
releaseInitialStatus();
await waitForUi(() => vaultDiscovery.textContent !== checkingVault, "Vault discovery did not finish", 2000);
if (!vaultDiscovery.classList.contains("problem") || !vaultDiscovery.textContent.includes("No vault found") ||
    !byId.get("gate-unlock-button").disabled || byId.get("gate-create-button").disabled ||
    vaultHelp.classList.contains("hidden")) {
  throw new Error("Missing vault must show red, disable unlock and show vault help");
}
const unlockOption = gateTabs.find((b) => b.dataset.gateTab === "unlock");
const createOption = gateTabs.find((b) => b.dataset.gateTab === "create");
if (!document.body.classList.contains("vault-locked") ||
    unlockOption.getAttribute("aria-pressed") !== "false" ||
    createOption.getAttribute("aria-pressed") !== "true") {
  throw new Error("A fresh vault must show locked onboarding with Create selected");
}
const recheckVault = byId.get("gate-recheck-vault");
recheckedVaultStatus = "invalid";
await recheckVault.click();
if (!vaultDiscovery.classList.contains("problem") || !vaultDiscovery.textContent.includes("Invalid or incomplete") ||
    !byId.get("gate-unlock-button").disabled || !byId.get("gate-create-button").disabled ||
    recheckVault.classList.contains("hidden")) {
  throw new Error("Rechecking an incomplete vault must keep unlock and account creation disabled");
}
await createOption.click();
recheckedVaultStatus = "found";
await recheckVault.click();
if (!document.body.classList.contains("vault-locked") || !vaultDiscovery.classList.contains("found") ||
    byId.get("gate-unlock-button").disabled || !byId.get("gate-create-button").disabled ||
    unlockOption.getAttribute("aria-pressed") !== "true" || !recheckVault.classList.contains("hidden")) {
  throw new Error("Rechecking restored files must offer unlock without opening the account");
}
recheckedVaultStatus = "";
if (vaultRecheckRequests.length < 2 || vaultRecheckRequests.some(({ path, method, body }) =>
    path !== "/api/v1/status" || method !== "GET" || body !== undefined)) {
  throw new Error("Rechecking vault files must only request status without a body");
}
await byId.get("capability-override-form").dispatch("submit");
byId.get("gate-create-alias").value = "headless-operator";
await byId.get("gate-create-alias").dispatch("input");
if (byId.get("gate-handle-preview").textContent !== "Create a local account without a relay") {
  throw new Error("Fresh onboarding must offer an unconfigured local account");
}
byId.get("gate-create-domain").value = "thedead.dog";
await byId.get("gate-create-domain").dispatch("input");
if (byId.get("gate-handle-preview").textContent !== "Handle address: headless-operator@thedead.dog") {
  throw new Error("Unexpected handle preview: " + byId.get("gate-handle-preview").textContent);
}
byId.get("gate-create-passphrase").value = "strong-passphrase-99";
await byId.get("gate-create-form").dispatch("submit");
await new Promise((r) => setTimeout(r, 80));

if (byId.get("vault-status-label").textContent !== "SQLCipher Unlocked" ||
    document.body.classList.contains("vault-locked")) {
  throw new Error("Expected unlocked status label, got: " + byId.get("vault-status-label").textContent);
}
await byId.get("vault-status-pill").click();
const vaultFailures = [
  [507, "disk_full", "Free space outside the vault folder"],
  [503, "local_request_busy", "Wait a moment"],
  [500, "internal_error", "free space and write access"],
];
for (const [status, error, advice] of vaultFailures) {
  nextVaultFailure = { status, error };
  const field = byId.get("modal-unlock-passphrase");
  field.value = "fixture-passphrase";
  await byId.get("vault-passphrase-form").dispatch("submit");
  const feedback = byId.get("vault-passphrase-status").textContent;
  if (field.value || field.disabled || !feedback.includes("Keep this session open") || !feedback.includes(advice) ||
      feedback.includes(error) || document.body.classList.contains("vault-locked")) {
    throw new Error("A storage failure while checking the passphrase must leave the open session usable");
  }
}
const copyBuild = byId.get("vault-build-copy");
if (byId.get("vault-build-info").classList.contains("hidden") ||
    byId.get("vault-build-version").textContent !== "Version 0.1.0" ||
    copyBuild.textContent !== "Build 0123456789ab") {
  throw new Error("Account and Vault must identify the running build");
}
await copyBuild.click();
if (clipboardWrites.at(-1) !== "0123456789abcdef0123456789abcdef01234567") {
  throw new Error("The build button must copy the full source commit");
}
const usageText = byId.get("media-storage-usage").textContent;
const configuredMediaLimit = byId.get("media-storage-configuration");
if (!usageText.startsWith("1.00 MiB of 256.00 MiB used for encrypted blocks · 2.00 MiB reserved for relay uploads" +
    " · 1.00 MiB reserved for attachment copies · 252.00 MiB available") ||
    !usageText.includes("220.00 MiB relay capacity (32.00 MiB local reserve)") ||
    !usageText.includes("new relay uploads paused") ||
    !usageText.includes("30 relay upload slots free") ||
    usageText.includes("no room for new relay copies") ||
    !usageText.includes("new relay copies expire after 24 hours") ||
    !usageText.includes("1 tracked live relay copy (256.0 KiB)") ||
    !usageText.includes("1.0 KiB awaiting expired relay cleanup") || !usageText.includes("next relay expiry") ||
    !usageText.includes("new attachments try up to 2 relays")) {
  throw new Error("The vault must show quota, reservations, relay expiry, and the attachment relay limit");
}
if (configuredMediaLimit.classList.contains("hidden") ||
    !configuredMediaLimit.textContent.includes("configured for 512.00 MiB") ||
    !configuredMediaLimit.textContent.includes("wbg media limit apply on the host") ||
    !configuredMediaLimit.textContent.includes("without a media quota override") ||
    !configuredMediaLimit.textContent.includes("New attachments will stay on this device after restarting")) {
  throw new Error("The vault must distinguish the running media and relay limits from saved settings");
}
const oneMiB = 1024 * 1024;
for (const [storage, label, guidance] of [
  [{ used_bytes: oneMiB + 65_536, over_quota_bytes: 65_536 }, "64.0 KiB over the limit", "Existing copies remain readable."],
  [{ used_bytes: oneMiB }, "storage full", "Free space to upload or keep another copy offline."],
  [{ used_bytes: oneMiB / 2, attachment_reserved_bytes: oneMiB / 2 },
    "remaining space reserved by active transfers", "Check again when the current transfers finish"],
]) {
  await globalThis.document.dispatch("keydown", { key: "Escape" });
  mediaStorageOverride = { ...storage, quota_bytes: oneMiB, available_bytes: 0 };
  await byId.get("vault-status-pill").click();
  if (!byId.get("media-storage-usage").textContent.includes(label) ||
      configuredMediaLimit.classList.contains("hidden") || !configuredMediaLimit.textContent.includes(guidance)) {
    throw new Error("Media status must distinguish excess stored bytes, a full quota, and transfer reservations");
  }
}
for (const [slots, limit, label, disk] of [
  [1, oneMiB / 2, "1 relay upload slot free · up to 512.0 KiB per new relay copy"],
  [0, 0, "all relay upload slots busy"],
  [12, 0, "12 relay upload slots free · no room for new relay copies"],
  [12, 0, "cannot check free disk space", { relay_disk_space_unknown: true }],
  [12, 1024, "storage disk needs 256 MiB free", { relay_disk_space_limited: true }],
]) {
  await globalThis.document.dispatch("keydown", { key: "Escape" });
  mediaStorageOverride = {
    used_bytes: oneMiB, quota_bytes: 4 * oneMiB, available_bytes: 3 * oneMiB,
    relay_free_upload_slots: slots, relay_new_copy_limit_bytes: limit,
    ...disk,
  };
  await byId.get("vault-status-pill").click();
  if (!byId.get("media-storage-usage").textContent.includes(label)) {
    throw new Error("Media status must show the current relay copy ceiling and free staging slots");
  }
}
mediaStorageOverride = null;
await globalThis.document.dispatch("keydown", { key: "Escape" });
const mobileGrid = byId.get("workspace-grid");
{
  const layout = byId.get("browser-layout");
  const toggle = byId.get("btn-toggle-inspector");
  const checkLayout = (mode, expanded) => {
    if (layout.value !== mode ||
        ["local-identity-details", "mesh-connection-details"].some(id => byId.get(id).open !== (mode === "advanced")) ||
        mobileGrid.classList.contains("inspector-collapsed") === expanded ||
        toggle.getAttribute("aria-expanded") !== String(expanded)) {
      throw new Error("The layout, folded details and accessible Inspector state must agree");
    }
  };
  const chooseLayout = async mode => {
    layout.value = mode;
    await layout.dispatch("change", { currentTarget: layout });
    if (localStore.get("wbg_ui_pref_layout") !== mode) throw new Error("The browser must remember its layout");
  };
  checkLayout("advanced", true);
  await chooseLayout("simple");
  checkLayout("simple", false);
  await toggle.click();
  checkLayout("simple", true);
  await chooseLayout("advanced");
  checkLayout("advanced", true);
}
const inspectorWasCollapsed = mobileGrid.classList.contains("inspector-collapsed");
phoneMediaQuery.matches = true;
await byId.get("btn-toggle-inspector").click();
await byId.get("vault-status-pill").click();
async function androidBack() {
  let handled = false;
  await document.dispatch("wbg-android-back", { preventDefault() { handled = true; } });
  return handled;
}
if (!(await androidBack()) || !byId.get("modal-backdrop").classList.contains("hidden") ||
    mobileGrid.dataset.phonePane !== "inspector") {
  throw new Error("Android Back should dismiss the open dialog before changing panels");
}
if (!(await androidBack()) || mobileGrid.dataset.phonePane !== "conversation" ||
    !(await androidBack()) || mobileGrid.dataset.phonePane !== "list" || await androidBack() ||
    document.body.classList.contains("vault-locked")) {
  throw new Error("Android Back should step through the inspector and chat before leaving the app");
}
phoneMediaQuery.matches = false;
if (inspectorWasCollapsed) {
  await byId.get("btn-close-inspector").click();
}
if (byId.get("local-account-address").textContent !== "headless-operator@thedead.dog") {
  throw new Error("Expected local handle address in footer, got: " + byId.get("local-account-address").textContent);
}
await byId.get("local-account-address").click();
if (!clipboardWrites.includes("headless-operator@thedead.dog")) {
  throw new Error("Clicking local handle address did not copy to clipboard");
}

// A fallback domain in general status is not an explicit publication choice.
{
  await byId.get("vault-status-pill").click();
  const panel = byId.get("public-handle");
  const note = byId.get("public-handle-status");
  const confirm = byId.get("public-handle-confirm");
  const publish = byId.get("public-handle-publish");
  const hidden = id => byId.get("public-handle-" + id).classList.contains("hidden");
  const showHandle = async open => { panel.open = open; await panel.dispatch("toggle"); };
  handleStatus = { launch_enabled: true, home_selected: false, withdrawn: false, publishing: false,
    pending_withdrawals: 0, tracked_destinations: 1 };
  await showHandle(true);
  if (!note.textContent.includes("Mesh and routers → Home relay") || !note.textContent.includes("may publish") ||
      hidden("withdraw") || !hidden("consent") || handleActions.length) {
    throw new Error("No selected home must explain the publication risk and still allow withdrawal");
  }
  await byId.get("public-handle-withdraw").click();
  if (!hidden("consent") || hidden("retry") || !note.textContent.includes("Withdrawn")) {
    throw new Error("Without a selected home, a withdrawn handle should offer retry without publishing");
  }
  confirm.checked = true;
  await confirm.dispatch("change");
  await publish.dispatch("click");
  if (!publish.disabled || handleActions.join() !== "withdraw") throw new Error("A fallback router must never enable publish");
  await byId.get("public-handle-retry").click();
  if (!hidden("retry") || handleActions.join() !== "withdraw,retry") throw new Error("Withdrawal retries must work without a home");
  await showHandle(false);
  delete handleStatus.home_selected;
  await showHandle(true);
  if (hidden("consent") || confirm.checked || !publish.disabled) throw new Error("Legacy status must preserve explicit consent");
  await showHandle(false);
  handleStatus.home_selected = true;
  await showHandle(true);
  if (hidden("consent") || !publish.disabled) throw new Error("Choosing a home must preserve a withdrawal");
  confirm.checked = true;
  await confirm.dispatch("change");
  await publish.click();
  if (!note.textContent.includes("renewal is enabled") || handleActions.join() !== "withdraw,retry,publish") {
    throw new Error("Publishing again must require a separate, confirmed action");
  }
  await showHandle(false);
  await waitForUi(() => byId.get("local-account-address").textContent === "headless-operator@thedead.dog",
    "Publishing again must refresh the local handle");
  handleStatus = null;
  await globalThis.document.dispatch("keydown", { key: "Escape" });
}

// 1b. Switch server domain via #server-domain-form (POST /api/v1/server/select)
await byId.get("mesh-status-pill").click();
if (byId.get("mesh-home-publication").classList.contains("hidden")) {
  throw new Error("Selecting a Home relay must explain the risk of publishing when public discovery is enabled");
}
byId.get("server-domain-input").value = "relay.thedead.dog";
await byId.get("server-domain-form").dispatch("submit");
await new Promise((r) => setTimeout(r, 80));
if (byId.get("mesh-modal-domain").textContent !== "relay.thedead.dog") {
  throw new Error("Expected mesh-modal-domain relay.thedead.dog, got: " + byId.get("mesh-modal-domain").textContent);
}
if (!byId.get("mesh-status-label").textContent.startsWith("Blind Relay · ")) {
  throw new Error("Expected Blind Relay ribbon label, got: " + byId.get("mesh-status-label").textContent);
}
const relayRows = byId.get("mesh-peers-list").children.map((item) => item.textContent);
const relayReconnect = byId.get("mesh-relay-reconnect-note");
if (relayRows.length !== 3 || relayRows[0] !== "relay.thedead.dog:8080 · Primary relay · Saved" ||
    relayRows[2] !== "unavailable.test:8080 · Unavailable relay · Saved" ||
    relayReconnect.classList.contains("hidden") ||
    !relayReconnect.textContent.includes("Saved relay reconnection after unlock is on") ||
    !relayReconnect.textContent.includes("Additional relay discovery is off")) {
  throw new Error("Relay diagnostics must show the routing role and keep unavailable saved endpoints visible");
}
const saveRelayRow = byId.get("mesh-peers-list").children[1];
const routerInvite = row => row.children.find(node => node.textContent === "Copy router invitation");
const saveRelay = findNodes(saveRelayRow, (node) => node.textContent === "Save pinned relay")[0];
const copyRelay = findNodes(saveRelayRow, (node) => node.getAttribute?.("aria-label") === "Copy relay key")[0];
const standbyKey = "p".repeat(43);
if (!saveRelay || !copyRelay || routerInvite(saveRelayRow) || relaySaveCalls.length || collectText(saveRelayRow).includes(standbyKey)) {
  throw new Error("A connected standby must offer explicit save and a compact copyable key");
}
await copyRelay.click();
if (clipboardWrites.at(-1) !== standbyKey || relaySaveCalls.length) {
  throw new Error("Reviewing a relay key must not save it");
}
await saveRelay.click();
if (relaySaveCalls.length !== 1 || Object.keys(relaySaveCalls[0]).length !== 1 ||
    relaySaveCalls[0].peer_spec !== "127.0.0.1:45457#" + standbyKey ||
    byId.get("mesh-peers-list").children[1].textContent !== "127.0.0.1:45457 · Standby relay · Saved") {
  throw new Error("Save for reconnect must use the reviewed spec and keep the standby role");
}
const unavailableRelayRow = byId.get("mesh-peers-list").children[2];
const reconnectButton = findNodes(unavailableRelayRow,
  (node) => node.getAttribute?.("aria-label") === "Reconnect saved relay at unavailable.test:8080")[0];
if (!reconnectButton || routerInvite(unavailableRelayRow) || relayReconnectCalls.length) {
  throw new Error("Mesh must wait for an explicit reconnect of an unavailable saved relay");
}
await reconnectButton.click();
if (reconnectButton.disabled || !collectText(byId.get("toast-container")).includes("Could not reconnect") ||
    byId.get("mesh-peers-list").children[2] !== unavailableRelayRow) {
  throw new Error("A failed reconnect must leave the saved relay available for retry");
}
relayReconnectFails = false;
await reconnectButton.click();
const connectedRelayRow = byId.get("mesh-peers-list").children[2];
if (relayReconnectCalls.length !== 2 ||
    relayReconnectCalls.some(({ peer_spec }) => peer_spec !== unavailableRelaySpec) ||
    connectedRelayRow.textContent !== "unavailable.test:8080 · Standby relay · Saved" ||
    byId.get("mesh-peers-list").children[0].textContent !== "relay.thedead.dog:8080 · Primary relay · Saved" ||
    findNodes(connectedRelayRow, (node) => node.textContent === "Reconnect saved relay").length) {
  throw new Error("A successful reconnect must use the exact saved pin and keep the existing primary");
}
const removeRelay = findNodes(connectedRelayRow, (node) => node.textContent === "Remove saved entry")[0];
const copySavedRelay = routerInvite(connectedRelayRow);
const primaryInvite = routerInvite(byId.get("mesh-peers-list").children[0]);
if (!removeRelay || !copySavedRelay || !primaryInvite || relayForgetCalls.length ||
    routerInvite(byId.get("mesh-peers-list").children[1]) ||
    collectText(connectedRelayRow).includes("Media uploads") ||
    collectText(connectedRelayRow).includes(unavailableRelaySpec.split("#")[1])) {
  throw new Error("Only confirmed, saved connections should offer an invitation outside the removal controls");
}
await copySavedRelay.click();
if (clipboardWrites.at(-1) !== unavailableRelaySpec || relayForgetCalls.length ||
    !collectText(byId.get("toast-container")).includes("Copied router invitation")) {
  throw new Error("Copying a router invitation must include the full verified pin without removing it");
}
const invitationWrites = clipboardWrites.length;
const saveClipboard = navigator.clipboard.writeText;
const manualRouter = () => byId.get("mesh-peers-list").children[0].children.find(
  node => node.classList.contains("manual-code-copy"));
navigator.clipboard.writeText = async () => { throw new Error("Clipboard denied"); };
await primaryInvite.click();
const routerField = manualRouter();
if (primaryInvite.getAttribute("aria-disabled") || !routerField || routerField !== document.activeElement ||
    routerField.tagName !== "INPUT" || !routerField.readOnly || routerField.value !== restoreRelaySpec ||
    routerField.selectionStart !== 0 || routerField.selectionEnd !== restoreRelaySpec.length) {
  throw new Error("Clipboard refusal must select exactly the live saved invitation on one line");
}
await routerField.dispatch("blur");
if (routerField.value || routerField.isConnected) throw new Error("Leaving the manual invitation must clear it");
let refuseInvitation;
navigator.clipboard.writeText = () => new Promise((_, reject) => {
  refuseInvitation = () => reject(new Error("Clipboard denied"));
});
const pendingInvitation = primaryInvite.click();
await waitForUi(() => refuseInvitation, "Wait for the router clipboard prompt");
await primaryInvite.dispatch("blur");
copySavedRelay.focus();
refuseInvitation();
await pendingInvitation;
if (manualRouter() || document.activeElement !== copySavedRelay) {
  throw new Error("A delayed refusal must not select an invitation after leaving the button");
}
navigator.clipboard.writeText = async () => {
  invitationStatus.relay_connections.restore_targets[0] = "relay.thedead.dog:8080#" + "x".repeat(43);
  throw new Error("Clipboard denied");
};
await primaryInvite.click();
if (manualRouter() || !collectText(byId.get("toast-container")).includes("Invitation not copied")) {
  throw new Error("A key change during clipboard approval must prevent manual disclosure");
}
navigator.clipboard.writeText = saveClipboard;
await primaryInvite.click();
invitationStatus = null;
if (clipboardWrites.length !== invitationWrites || manualRouter() ||
    !collectText(byId.get("toast-container")).includes("Invitation not copied")) {
  throw new Error("A changed live key must stop a stale invitation from reaching the clipboard");
}
await removeRelay.click();
if (removeRelay.disabled ||
    !collectText(byId.get("toast-container")).includes("The saved relay key changed") ||
    byId.get("mesh-peers-list").children[2] !== connectedRelayRow) {
  throw new Error("A rejected stale removal must leave the current entry visible");
}
relayForgetStale = false;
await removeRelay.click();
if (relayForgetCalls.length !== 2 || relayForgetCalls.some(({ peer_spec }) => peer_spec !== unavailableRelaySpec) ||
    byId.get("mesh-peers-list").children.length !== 2 ||
    byId.get("mesh-peers-list").children[1].textContent !== "127.0.0.1:45457 · Standby relay · Saved") {
  throw new Error("Removing one saved entry must send its exact pinned key and preserve other relays");
}
const preferRelay = findNodes(byId.get("mesh-peers-list").children[1],
  (node) => node.getAttribute?.("aria-label") === "Make primary at 127.0.0.1:45457")[0];
if (!preferRelay || relayPreferCalls.length) {
  throw new Error("A standby must offer an explicit primary switch");
}
await preferRelay.click();
if (preferRelay.disabled || !collectText(byId.get("toast-container")).includes("The relay connection changed") ||
    byId.get("mesh-peers-list").children[0].textContent !== "relay.thedead.dog:8080 · Primary relay · Saved") {
  throw new Error("A stale primary switch must leave the current route in place");
}
relayPreferStale = false;
await preferRelay.click();
if (relayPreferCalls.length !== 2 || relayPreferCalls.some(({ peer_spec }) => peer_spec !== relaySaveCalls[0].peer_spec) ||
    byId.get("mesh-peers-list").children[0].textContent !== "127.0.0.1:45457 · Primary relay · Saved" ||
    byId.get("mesh-modal-domain").textContent !== "relay.thedead.dog") {
  throw new Error("A primary switch must use the authenticated connection and retain the selected home domain");
}
if (byId.get("local-account-address").textContent !== "headless-operator@relay.thedead.dog") {
  throw new Error("Expected updated handle address after server/select, got: " + byId.get("local-account-address").textContent);
}
relayPinWriteFails = true;
byId.get("server-domain-input").value = "candidate.invalid";
await byId.get("server-domain-form").dispatch("submit");
if (!collectText(byId.get("toast-container")).includes("Could not save the relay key") ||
    byId.get("mesh-modal-domain").textContent !== "relay.thedead.dog") {
  throw new Error("A relay pin write failure must explain the problem and keep the selected domain");
}
relayPinWriteFails = false;
relayPinsFull = true;
await byId.get("server-domain-form").dispatch("submit");
if (!collectText(byId.get("toast-container")).includes("The saved relay list is full") ||
    byId.get("mesh-modal-domain").textContent !== "relay.thedead.dog") {
  throw new Error("A full pin list must explain the refusal and preserve the current relay");
}
relayPinsFull = false;
damagedRelayPins = true;
await byId.get("mesh-status-pill").click();
if (byId.get("server-domain-input").value !== "relay.thedead.dog:8080") {
  throw new Error("Mesh must reopen the selected Home endpoint even when the primary is different");
}
await waitForUi(() => relayReconnect.textContent.includes("Restore a valid relays.json"),
  "Opening Mesh should explain why new connections are paused");
if (byId.get("mesh-peers-list").children[0].textContent !== "relay.thedead.dog:8080 · Primary relay") {
  throw new Error("The Mesh warning must preserve the working relay without claiming its pin is saved");
}
damagedRelayPins = false;

// An expiring recommendation and permanent approval have different lifetimes.
{
  const spec = "127.0.0.1:45457#" + standbyKey;
  const entry = { address: "127.0.0.1:45457", role: "standby", saved: false,
    temporary_recommendation: true, save_spec: spec, prefer_spec: spec };
  invitationStatus = { unlocked: true, home_domain: "relay.thedead.dog", relay_addr: entry.address,
    relay_connections: { entries: [entry], restore_targets: [spec] } };
  const mesh = byId.get("mesh-status-pill");
  await mesh.click();
  const row = () => byId.get("mesh-peers-list").children[0];
  const find = predicate => findNodes(row(), predicate)[0];
  const before = relaySaveCalls.length;
  await find(node => node.textContent === "Make primary for now").click();
  if (relayPreferCalls.at(-1).peer_spec !== spec || relaySaveCalls.length !== before ||
      !collectText(row()).includes("Primary relay · Temporary recommendation")) {
    throw new Error("A temporary primary must stay subject to withdrawal");
  }
  const review = async () => {
    const details = find(node => node.tagName === "DETAILS" && collectText(node).includes("Save permanently"));
    details.open = true;
    const save = find(node => node.textContent === "Save pinned relay");
    const consent = find(node => node.type === "checkbox");
    if (!save.disabled || consent.checked || !collectText(details).includes("Other temporary routers can disconnect") ||
        !collectText(details).includes("withdraws") || collectText(details).includes(standbyKey)) {
      throw new Error("Permanent trust must start off and explain expiry, withdrawal and other routes");
    }
    await save.click();
    consent.checked = true;
    await consent.dispatch("change");
    if (save.disabled || relaySaveCalls.length !== before) throw new Error("Review alone cannot save the router");
    return save;
  };
  const stale = await review();
  entry.save_spec = "127.0.0.1:45457#" + "x".repeat(43);
  await stale.click();
  if (!stale.disabled || relaySaveCalls.length !== before) throw new Error("A changed recommendation needs fresh review");
  entry.save_spec = spec;
  const leaving = await review();
  holdRecommendationCheck = true;
  const delayed = leaving.click();
  await waitForUi(() => releaseRecommendationCheck, "Expected a live status check before saving");
  await document.dispatch("keydown", { key: "Escape" });
  releaseRecommendationCheck();
  await delayed;
  if (relaySaveCalls.length !== before) throw new Error("Closing Mesh must cancel an outstanding recommendation check");
  await mesh.click();
  const save = await review();
  await Promise.all([save.click(), save.click()]);
  const saved = relaySaveCalls.at(-1);
  if (relaySaveCalls.length !== before + 1 || saved.peer_spec !== spec || saved.confirm_recommendation !== true ||
      Object.keys(saved).length !== 2) throw new Error("Only save the reviewed recommendation once, with explicit consent");
  invitationStatus = null;
}

// 1c. Connect contact by user@domain.tld handle via #resolve-handle-form (POST /api/v1/contacts/resolve)
await byId.get("btn-add-handle-open").click();
byId.get("resolve-handle-input").value = "navigator@thedead.dog";
byId.get("resolve-handle-alias").value = "navigator";
await byId.get("resolve-handle-form").dispatch("submit");
await new Promise((r) => setTimeout(r, 80));
if (byId.get("conv-title").textContent !== "navigator") {
  throw new Error("Expected resolved handle conversation 'navigator', got: " + byId.get("conv-title").textContent);
}

// 1d. Live Typing Indicator (throttled POST /api/v1/typing + incoming typing NDJSON bar)
byId.get("compose-input").value = "Drafting sealed message...";
await byId.get("compose-input").dispatch("input");
await byId.get("compose-input").dispatch("input");
await new Promise((r) => setTimeout(r, 80));
if (typingCalls.length !== 1) {
  throw new Error("Expected throttled single /api/v1/typing call, got: " + typingCalls.length);
}
if (byId.get("typing-indicator-bar").classList.contains("hidden") || !byId.get("typing-indicator-bar").textContent.includes("navigator is typing...")) {
  throw new Error("Expected live typing indicator bar for navigator, got: " + byId.get("typing-indicator-bar").textContent);
}
byId.get("compose-input").value = "";

// 2. Generate a bounded invite, then accept an invite and verify the safety code.
await byId.get("btn-create-invite-open").click();
if (document.activeElement !== byId.get("btn-generate-invite") ||
    !byId.get("invite-section-accept").classList.contains("hidden")) {
  throw new Error("The create action must focus the invite generator");
}
await byId.get("btn-generate-invite").click();
if (!byId.get("generated-invite-expiry").textContent.includes("Expires ")) {
  throw new Error("Generated invite must display its signed expiration deadline");
}
if (!byId.get("generated-invite-expiry").textContent.includes("No router route")) {
  throw new Error("A direct invite needs its own warning even if the client is connected");
}
const generated = byId.get("generated-invite-code");
const expectedInviteCode = "WBG0:inv_one_shot_token";
if (!generated.textContent.includes("…") || generated.textContent.includes(expectedInviteCode)) {
  throw new Error("The generated invite should display a short preview");
}
const writeToClipboard = navigator.clipboard.writeText;
navigator.clipboard.writeText = async () => { throw new Error("Clipboard access denied"); };
await byId.get("btn-copy-invite-code").click();
const manualInvite = document.activeElement;
if (!manualInvite.classList.contains("manual-code-copy") || manualInvite.value !== expectedInviteCode ||
    manualInvite.selectionStart !== 0 || manualInvite.selectionEnd !== expectedInviteCode.length) {
  throw new Error("Denied clipboard access should select the full invite code for manual copying");
}
navigator.clipboard.writeText = writeToClipboard;
await byId.get("btn-copy-invite-code").click();
if (clipboardWrites.at(-1) !== expectedInviteCode || manualInvite.value) {
  throw new Error("Copy code should copy the complete invite and remove the manual field");
}
const previousCopies = clipboardWrites.length;
const dateNow = Date.now;
Date.now = () => dateNow() + 86_400_001;
try {
  await byId.get("btn-copy-invite-code").click();
} finally {
  Date.now = dateNow;
}
if (clipboardWrites.length !== previousCopies ||
    !byId.get("generated-invite-expiry").textContent.includes("Code expired")) {
  throw new Error("Expired invite failed to show a replacement prompt");
}
const activeInvites = byId.get("active-invites-list");
const revokeInvite = findNodes(activeInvites, (node) => node.tagName === "BUTTON" && node.textContent === "Revoke");
if (revokeInvite.length !== 1 || collectText(activeInvites).includes(expectedInviteCode)) {
  throw new Error("The active invite row should show an ID and action without repeating the code");
}
await revokeInvite[0].click();
if (generated.textContent || activeInvites.children.length ||
    byId.get("active-invites-status").textContent !== "No active invites.") {
  throw new Error("Revoking must clear the generated code and remove the active invite");
}
await byId.get("btn-accept-invite-open").click();
const inviteCode = byId.get("accept-invite-code");
const inviteForm = byId.get("accept-invite-form");
const inviteFeedback = byId.get("accept-invite-status");
if (document.activeElement !== inviteCode ||
    !byId.get("invite-section-create").classList.contains("hidden")) {
  throw new Error("The accept action must focus the invite code");
}
inviteCode.value = "WBG0:expired_fixture";
await inviteForm.dispatch("submit");
if (!inviteFeedback.textContent.includes("expired") || !inviteCode.value ||
    byId.get("btn-submit-invite").disabled) {
  throw new Error("An expired invite should show a retry path inside the dialog");
}
inviteCode.value = "WBG0:revoked_fixture";
await inviteForm.dispatch("submit");
if (!inviteFeedback.textContent.includes("revoked") || byId.get("btn-submit-invite").disabled) {
  throw new Error("A revoked invite should show its own replacement prompt");
}
inviteCode.value = "WBG0:inv_test";
byId.get("accept-invite-alias").value = "cara";
const accepted = inviteForm.dispatch("submit");
await inviteForm.dispatch("submit");
await accepted;
if (acceptInviteCalls.length !== 3 || acceptInviteCalls[2].alias !== "cara" ||
    inviteCode.value || inviteFeedback.textContent ||
    byId.get("modal-verify").classList.contains("hidden") ||
    document.activeElement !== byId.get("verify-safety-input") ||
    byId.get("verify-contact-name").textContent !== "cara") {
  throw new Error("Accepting once should open safety verification for the new contact");
}
const duplicateNameWarning = byId.get("verify-name-warning");
const renameNavigator = async alias => {
  const result = await window.fetch("/api/v1/contacts/resolve", {
    method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
    body: JSON.stringify({ address: "navigator@thedead.dog", alias }),
  });
  if (!result.ok) throw new Error("Could not update the other contact's display name");
};
if (duplicateNameWarning.textContent) throw new Error("A unique name needs no collision warning");
await renameNavigator("  CaRa  ");
await waitForUi(() => duplicateNameWarning.textContent.includes("Separate accounts"),
  "An open verification must flag a matching name with different case and spaces");
if (!duplicateNameWarning.textContent.includes("WBG0:peer_bob_99 · Unverified") ||
    !byId.get("compose-verification").textContent.includes("WBG0:peer_bob_99")) {
  throw new Error("Show the actual selected account before verifying or sending");
}
const peerSafetyCode = byId.get("verify-safety-input");
const localSafetyCode = byId.get("verify-local-code");
const safetyGroups = byId.get("verify-code-groups");
const safetyFeedback = byId.get("verify-code-feedback");
const safetySubmit = byId.get("verify-code-submit");
async function submitSafetyCode(value) {
  peerSafetyCode.value = value;
  await peerSafetyCode.dispatch("input");
  await byId.get("verify-contact-form").dispatch("submit");
}
function expectSafetyDialogCleared() {
  if (!byId.get("modal-verify").classList.contains("hidden") || peerSafetyCode.value || duplicateNameWarning.textContent ||
      localSafetyCode.value || safetyGroups.children.length || safetyFeedback.textContent) {
    throw new Error("Closing verification must clear both codes, the comparison groups and feedback");
  }
}
await submitSafetyCode("12345");
if (!safetyFeedback.textContent.includes("60 digits") || contactVerifyCalls.length) {
  throw new Error("An incomplete code must explain the required length locally");
}
let rejectSafetyCopy;
navigator.clipboard.writeText = () => new Promise((_resolve, reject) => { rejectSafetyCopy = reject; });
const pendingSafetyCopy = byId.get("btn-copy-safety-code").click();
await byId.get("btn-verify-later").click();
byId.get("compose-input").focus();
rejectSafetyCopy(new Error("Clipboard access denied"));
await pendingSafetyCopy;
navigator.clipboard.writeText = writeToClipboard;
expectSafetyDialogCleared();
if (document.activeElement !== byId.get("compose-input")) {
  throw new Error("A delayed clipboard denial should leave the dismissed safety code clear");
}
if (!byId.get("modal-verify").classList.contains("hidden") ||
    !byId.get("btn-verify-contact").textContent.includes("Unverified") ||
    contactVerifyCalls.length) {
  throw new Error("Deferring verification must leave the contact unverified");
}
const requireVerified = byId.get("require-verified-contacts");
const composePolicy = byId.get("compose-verification");
if (!composePolicy.textContent.includes("Unverified contact") || byId.get("btn-send-message").disabled) {
  throw new Error("Optional verification must warn before an unverified send");
}
requireVerified.checked = true;
await requireVerified.dispatch("change");
if (!requiredContacts || !composePolicy.textContent.includes("Verified contacts only") ||
    !byId.get("btn-send-message").disabled) {
  throw new Error("Requiring verification must block the unverified composer");
}
await byId.get("btn-verify-contact").click();
if (peerSafetyCode.value || !/^\d{5}(?:-\d{5}){11}$/.test(localSafetyCode.value)) {
  throw new Error("The peer field must start blank and the local code must be available separately");
}
if (safetyGroups.children.length !== 12 ||
    safetyGroups.children.some((group) => group.tagName !== "SPAN" || !/^\d{5}$/.test(group.textContent)) ||
    safetyGroups.children.map((group) => group.textContent).join("-") !== localSafetyCode.value) {
  throw new Error("The twelve visible groups must match the full safety code in order");
}
await byId.get("verify-contact-form").dispatch("submit");
if (contactVerifyCalls.length !== 0) {
  throw new Error("A blank peer code reached the verification API");
}
await byId.get("btn-copy-safety-code").click();
const exchangedCode = clipboardWrites.at(-1);
if (exchangedCode !== localSafetyCode.value || peerSafetyCode.value) {
  throw new Error("Copying the local safety code must keep the peer field blank");
}
await submitSafetyCode(exchangedCode.replace("-", "x"));
if (contactVerifyCalls.length || !safetyFeedback.textContent.includes("60 digits")) {
  throw new Error("An unexpected character among 60 digits must be rejected locally");
}
await submitSafetyCode("00000-".repeat(11) + "00000");
if (!byId.get("btn-verify-contact").textContent.includes("Unverified") ||
    byId.get("modal-verify").classList.contains("hidden") || safetySubmit.disabled ||
    !safetyFeedback.textContent.includes("don’t match") || !byId.get("btn-send-message").disabled) {
  throw new Error("A wrong peer code must leave the contact unverified and the form open");
}
const beforeCorrectedCode = contactVerifyCalls.length;
await submitSafetyCode(exchangedCode.replaceAll("-", " "));
await new Promise((r) => setTimeout(r, 60));

if (contactVerifyCalls.length !== beforeCorrectedCode + 1 || contactVerifyCalls.at(-1).safety_code !== exchangedCode ||
    contactVerifyCalls.some(call => call.contact_id !== "WBG0:peer_bob_99") ||
    !byId.get("btn-verify-contact").textContent.includes("Verified Shield")) {
  throw new Error("A corrected space-separated code must verify once in the daemon's canonical format");
}
if (!composePolicy.textContent.startsWith("Verified contact ·") || byId.get("btn-send-message").disabled) {
  throw new Error("Verifying a contact must release the composer while preserving the strict policy");
}
requireVerified.checked = false;
await requireVerified.dispatch("change");
expectSafetyDialogCleared();
await byId.get("btn-open-search").click();
const sameNameOption = id => byId.get("search-dm-contact").children.find(node => node.value === id)?.textContent || "";
if (!sameNameOption("WBG0:peer_bob_99").includes("WBG0:peer_bob_99 · Verified") ||
    !sameNameOption("WBG0:handle_navigator").includes("WBG0:handle_n…igator · Unverified")) {
  throw new Error("Two matching display names must retain distinct IDs and independent verification in search");
}
await closeModalBtns[0].click();

// 3. Verify consent-gated link unfurl (MUST NOT auto-fetch on input!)
const linkInput = byId.get("compose-input");
const detectedUrl = byId.get("compose-detected-url");
const trackedUrl = "https://example.org/read?id=A%2fb&utm_source=chat&id=x+y&fbclid=foo#here";
const cleanedUrl = "https://example.org/read?id=A%2fb&id=x+y#here";
linkInput.value = "Read " + trackedUrl + " today";
await linkInput.dispatch("input");
if (detectedUrl.textContent !== cleanedUrl || linkInput.value !== "Read " + trackedUrl + " today") {
  throw new Error("The preview should omit tracking without rewriting the draft or re-encoding other parameters");
}
await byId.get("btn-copy-original-url").click();
if (clipboardWrites.at(-1) !== trackedUrl) throw new Error("Copy original must preserve the exact link");
await byId.get("btn-clean-compose-url").click();
if (linkInput.value !== "Read " + cleanedUrl + " today") {
  throw new Error("Explicit cleanup should change only the detected URL");
}
for (const key of ["X-Amz-Signature", "token"]) {
  const signedUrl = "https://example.org/file?utm_source=chat&" + key + "=a%2fb&fbclid=foo#here";
  linkInput.value = signedUrl;
  await linkInput.dispatch("input");
  if (detectedUrl.textContent !== signedUrl || linkInput.value !== signedUrl) {
    throw new Error("Signed and token-bearing URLs must keep their entire query intact");
  }
}
linkInput.value = "Read " + trackedUrl;
await linkInput.dispatch("input");
if (unfurlCalls.length !== 0) {
  throw new Error("Privacy violation: URL was auto-unfurled without user consent!");
}
if (byId.get("compose-unfurl-bar").classList.contains("hidden")) {
  throw new Error("Consent unfurl prompt did not appear");
}
if (byId.get("btn-consent-compose-unfurl").textContent !== "Preview from website") {
  throw new Error("HTTPS preview should say it contacts the website");
}
await byId.get("btn-consent-compose-unfurl").click();
await new Promise((r) => setTimeout(r, 60));
if (unfurlCalls.length !== 1 || unfurlCalls[0].user_consented !== true || unfurlCalls[0].url !== cleanedUrl ||
    linkInput.value !== "Read " + trackedUrl) {
  throw new Error("Preview must send only the cleaned URL with consent and leave the draft unchanged");
}

// 4. Direct delivery can skip storage. A delayed queue event cannot undo it.
await byId.get("compose-form").dispatch("submit");
const dmTimeline = byId.get("message-timeline");
const hasBadge = (root, label) => findNodes(root, (node) =>
  node.classList?.contains("receipt-badge") && node.textContent === label).length > 0;
await waitForUi(() => hasBadge(dmTimeline, "Delivered") && hasBadge(dmTimeline, "Read"),
  "Direct delivery and read receipts must work without a storage receipt", 1000);
if (hasBadge(dmTimeline, "Queued locally") || hasBadge(dmTimeline, "Stored remotely")) {
  throw new Error("Direct delivery regressed or acquired a storage receipt");
}
if (!hasBadge(dmTimeline, "Delivery unconfirmed")) {
  throw new Error("An older DM missing its retry packet must be shown as unconfirmed");
}
const retryButtons = findNodes(dmTimeline, (node) =>
  node.tagName === "BUTTON" && node.textContent === "Retry delivery");
const pendingCard = () => findNodes(dmTimeline, (node) => node.dataset?.messageId === "seed-pending-dm")[0];
if (retryButtons.length !== 1 || !findNodes(pendingCard(), (node) => node === retryButtons[0]).length ||
    !retryButtons[0].getAttribute("aria-label")?.includes("WBG0:peer_bob_99") || dmRetryCalls.length) {
  throw new Error("Only an outgoing unconfirmed message with a saved packet should offer retry");
}
await retryButtons[0].click();
if (dmRetryCalls.length !== 1 || dmRetryCalls[0].method !== "POST" ||
    dmRetryCalls[0].path !== "/api/v1/messages/seed-pending-dm/retry" || Object.keys(dmRetryCalls[0].body).length ||
    !hasBadge(pendingCard(), "Forwarding attempted") ||
    !collectText(byId.get("toast-container")).includes("Waiting for the recipient to confirm")) {
  throw new Error("Retry must request the saved message without promoting its delivery state");
}
if (readCalls.length !== 0) {
  throw new Error("Expected zero /read calls for message already in 'read_by_recipient' state, got: " + readCalls.length);
}

const openPendingDms = byId.get("btn-open-pending-dms");
const pendingDmsModal = byId.get("modal-pending-dms");
const pendingDmsList = byId.get("pending-dms-list");
const olderPendingDms = byId.get("btn-older-pending-dms");
const pendingDmActions = (label) => findNodes(pendingDmsList, (node) =>
  node.tagName === "BUTTON" && node.textContent === label);
const diagnostics = byId.get("network-diagnostics");
const routerLinks = byId.get("network-router-links");
const diagnosticsAdvice = byId.get("network-diagnostics-advice");
const diagnosticsRefresh = byId.get("network-refresh");
const diagnosticsButton = byId.get("pending-dms-diagnostics");
if (!diagnostics.classList.contains("hidden") || !diagnosticsButton.classList.contains("hidden")) {
  throw new Error("Older hosts without diagnostics must keep the ordinary Mesh and pending controls");
}
networkFixture.diagnostics = {
  links: [
    {address: "first.test:19410#hidden-key", direction: "outgoing", forwarding: "available"},
    {address: "second.test:19410", direction: "incoming", forwarding: "approval_required"},
    {address: "private-token@example.com:19410", direction: "other", forwarding: "not-a-public-error"},
  ],
  pending_dms: 1, waiting_for_receipt: 1, retry_attempts: 3,
  delivered_dms: 8, read_dms: 5,
  last_success_ms: 1000, last_failure: "timeout", last_failure_ms: 2000, last_shared_router_hold_ms: 2500,
  message: "private-message", contact_id: "private-contact",
};
await byId.get("mesh-status-pill").click();
const linkText = collectText(routerLinks);
if (diagnostics.classList.contains("hidden") || !linkText.includes("first.test:19410") ||
    !linkText.includes("second.test:19410") || !linkText.includes("Opened by this host") ||
    !linkText.includes("Opened by the router") || !linkText.includes("Forwarding available") ||
    !linkText.includes("approve") || /hidden-key|private-|not-a-public-error/.test(linkText) ||
    !diagnosticsAdvice.textContent.includes("recipient confirmation") ||
    byId.get("network-pending").textContent !== "1" || byId.get("network-receipts").textContent !== "1" ||
    byId.get("network-confirmed-dms").classList.contains("hidden") ||
    byId.get("network-delivered").textContent !== "8" || byId.get("network-read").textContent !== "5" ||
    byId.get("network-retries").textContent !== "3" || byId.get("network-queued").textContent !== "0" ||
    !byId.get("network-failure").textContent.includes("timed out") ||
    byId.get("network-success").textContent === "None recorded" ||
    !byId.get("compose-connection").classList.contains("hidden") || byId.get("btn-send-message").disabled ||
    /waiting for a second|needs another/i.test(byId.get("mesh-status-label").textContent + byId.get("network-status").textContent)) {
  throw new Error("An approved onward path must work with one local connection and keep diagnostics free of secrets");
}
networkFixture.diagnostics.waiting_for_receipt = 0;
networkFixture.active_strict = false;
await diagnosticsRefresh.click();
if (!diagnosticsAdvice.textContent.includes("timed out")) {
  throw new Error("A saved strict preference must not show a hold while strict mode is inactive");
}
networkFixture.active_strict = true;
await diagnosticsRefresh.click();
const strictAdvice = diagnosticsAdvice.textContent;
if (!["held a DM", "same router", "approve forwarding", "two distinct trusted routers", "One local connection",
    "No settings changed"].every(part => strictAdvice.includes(part)) ||
    byId.get("pending-dms-routing-advice").textContent !== strictAdvice ||
    !byId.get("compose-connection-status").textContent.includes(strictAdvice) ||
    /hidden-key|private-/.test(strictAdvice) || byId.get("btn-send-message").disabled ||
    !byId.get("network-failure").textContent.includes("timed out")) {
  throw new Error("A recent strict hold needs specific advice without changing sends, exposing contacts or rewriting failure history");
}
Object.assign(networkFixture.diagnostics, { last_failure: null, last_failure_ms: null, last_success_ms: null });
await diagnosticsRefresh.click();
if (diagnosticsAdvice.textContent !== strictAdvice) throw new Error("Explain a first strict hold even without other router history");
networkFixture.diagnostics.last_shared_router_hold_ms = null;
await diagnosticsRefresh.click();
if (!diagnosticsAdvice.textContent.includes("still queued")) throw new Error("Do not infer a shared router from a queue alone");
networkFixture.diagnostics.last_shared_router_hold_ms = 2500;
for (const [problem, action] of [
  ["update_local", "your router’s operator"],
  ["update_remote", "other router’s operator"],
  ["timeout", "timed out"],
  ["no_route", "No permitted route"],
  ["approval_required", "approve"],
]) {
  Object.assign(networkFixture.diagnostics, {
    waiting_for_receipt: 0, last_failure: problem, last_failure_ms: 3000,
  });
  await diagnosticsRefresh.click();
  if (!diagnosticsAdvice.textContent.includes(action) || diagnosticsAdvice.textContent === strictAdvice ||
      byId.get("network-queued").textContent !== "1" ||
      !byId.get("pending-dms-routing-advice").textContent.includes(action) ||
      !byId.get("compose-connection-status").textContent.includes(action) || byId.get("btn-send-message").disabled) {
    throw new Error("Queued DMs need actionable network advice while sends remain available for " + problem);
  }
}
await closeModalBtns[0].click();
document.hidden = true;
await document.dispatch("visibilitychange");
networkFixture.diagnostics.last_success_ms = 4000;
networkFixture.diagnostics.last_shared_router_hold_ms = 3500;
delete networkFixture.diagnostics.delivered_dms;
delete networkFixture.diagnostics.read_dms;
document.hidden = false;
await document.dispatch("visibilitychange");
await waitForUi(() => byId.get("compose-connection").classList.contains("hidden"),
  "A queued route must be rechecked on return even with Mesh closed");
if (!byId.get("network-confirmed-dms").classList.contains("hidden") ||
    byId.get("network-delivered").textContent || byId.get("network-read").textContent) {
  throw new Error("Older daemons must clear previously displayed recipient totals");
}
if (!byId.get("compose-connection").classList.contains("hidden") ||
    !byId.get("pending-dms-routing-advice").classList.contains("hidden")) {
  throw new Error("A recovered route must clear stale warnings");
}
await closeModalBtns[0].click();
await openPendingDms.click();
if (openPendingDms.disabled || pendingDmsModal.classList.contains("hidden") ||
    olderPendingDms.classList.contains("hidden") || pendingDmRequests[0]?.method !== "POST" ||
    pendingDmRequests[0]?.before !== null ||
    !hasBadge(pendingDmsList, "Forwarding attempted") ||
    !collectText(pendingDmsList).includes("Storage and delivery are unconfirmed")) {
  throw new Error("A local forwarding attempt cannot promise storage or delivery");
}
if (!collectText(pendingDmsList).includes("WBG0:peer_bob_99 · Verified") ||
    !pendingDmActions("Retry delivery")[0]?.getAttribute("aria-label")?.includes("WBG0:peer_bob_99")) {
  throw new Error("Pending delivery must distinguish the original recipient from the other account");
}
const sendPendingReceipt = async (state, message_id = "seed-pending-dm") => {
  const result = await window.fetch("/api/v1/fixture/dm-receipt", {
    method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
    body: JSON.stringify({ message_id, state }),
  });
  if (!result.ok) throw new Error("Could not send the pending receipt fixture");
};
// The pending endpoint still returns an old forwarding attempt after the live receipt.
const beforeHiddenReceipt = pendingCard();
const mediaCard = () => dmTimeline.children.find(card => card.dataset.messageId === "seed-read-msg-1");
const beforeHiddenMedia = mediaCard();
const reactionChip = (card, emoji) => findNodes(card, node => node.classList?.contains("reaction-chip") &&
  node.dataset.emoji === emoji)[0];
const hiddenChip = reactionChip(beforeHiddenMedia, "👍");
document.hidden = true;
await document.dispatch("visibilitychange");
fixtureEventStream.reaction("seed-read-msg-1", { "👍": ["peer"] });
fixtureEventStream.reaction("seed-read-msg-1", { "👍": ["peer", "another"] });
await sendPendingReceipt("StoredRemotely");
await waitForUi(() => hasBadge(pendingDmsList, "Stored remotely"), "A hidden tab must still process receipts");
if (pendingCard() !== beforeHiddenReceipt || !hasBadge(pendingCard(), "Forwarding attempted") ||
    !beforeHiddenMedia || mediaCard() !== beforeHiddenMedia || hiddenChip.textContent !== "+ 👍") {
  throw new Error("Receipts and reactions must not redraw the hidden conversation");
}
document.hidden = false;
await document.dispatch("visibilitychange");
await waitForUi(() => hasBadge(pendingCard(), "Stored remotely") && hasBadge(pendingDmsList, "Stored remotely"),
  "A storage acknowledgement must survive a stale pending page");
if (pendingCard() !== beforeHiddenReceipt || mediaCard() !== beforeHiddenMedia || readCalls.length ||
    reactionChip(mediaCard(), "👍") !== hiddenChip || hiddenChip.textContent !== "👍 2") {
  throw new Error("Returning must update reactions and receipts without replacing cards or sending reads");
}
if (!collectText(pendingDmsList).includes("expire") || !collectText(pendingDmsList).includes("Delivery is still unconfirmed") ||
    !collectText(pendingCard()).includes("Retry delivery") || pendingDmActions("Retry delivery").length !== 1) {
  throw new Error("Stored copies can expire and still need delivery retries");
}
await sendPendingReceipt("accepted_by_carrier");
await pendingDmActions("Retry delivery")[0].click();
if (dmRetryCalls.length !== 2 || dmRetryCalls[1].path !== dmRetryCalls[0].path ||
    Object.keys(dmRetryCalls[1].body).length || pendingDmRequests.length !== 3 ||
    !hasBadge(pendingDmsList, "Stored remotely") || !hasBadge(pendingCard(), "Stored remotely")) {
  throw new Error("Retrying an existing packet must preserve the storage acknowledgement");
}
await renameNavigator("navigator");
await waitForUi(() => !collectText(pendingDmsList).includes("WBG0:peer_bob_99") &&
  !pendingDmActions("Retry delivery")[0]?.getAttribute("aria-label"),
  "Resolving a name collision should update the open list in place");
await olderPendingDms.click();
if (pendingDmRequests.at(-1)?.before !== pendingDmCursor ||
    !olderPendingDms.classList.contains("hidden") || pendingDmActions("Retry delivery").length ||
    !collectText(pendingDmsList).includes("navigator") ||
    !collectText(pendingDmsList).includes("No saved retry copy")) {
  throw new Error("The next page must show other conversations and omit retries for missing packets");
}
exerciseNavigatorHistory = true;
await pendingDmActions("Open message")[0].click();
exerciseNavigatorHistory = false;
if (!pendingDmsModal.classList.contains("hidden") ||
    navigatorHistoryRequests.at(-1)?.message_id !== "pending-navigator-dm" ||
    !collectText(dmTimeline).includes("An outgoing message awaiting delivery.")) {
  throw new Error("Opening a pending message must use its exact history anchor");
}
await findNodes(byId.get("contacts-list"), (node) =>
  node.tagName === "BUTTON" && collectText(node).toLowerCase().includes("bob"))[0].click();

await waitForUi(() => byId.get("stream-status-label").textContent === "NDJSON Live",
  "Pending delivery needs a connected event stream");
await openPendingDms.click();
await olderPendingDms.click();
const interruptedPendingStream = fixtureEventStream;
const composerConnection = byId.get("compose-connection");
const composerConnectionStatus = byId.get("compose-connection-status");
const composerPendingDms = byId.get("btn-compose-pending-dms");
holdNextSpacesSnapshot = true;
releaseSpacesSnapshot = null;
interruptedPendingStream.abort();
confirmedPendingDms.add("pending-navigator-dm");
await waitForUi(() => releaseSpacesSnapshot && !composerConnection.classList.contains("hidden") &&
  composerConnectionStatus.textContent.includes("Live updates are reconnecting"),
  "A gap in live updates must show the reconnecting state", 2500);
if (!composerPendingDms.classList.contains("hidden")) {
  throw new Error("The reconnect notice must not claim the client knows its peer state");
}
releaseSpacesSnapshot();
releaseSpacesSnapshot = null;
const pendingStatus = byId.get("pending-dms-status");
await waitForUi(() => fixtureEventStream !== interruptedPendingStream &&
  pendingStatus.textContent === "No older messages are awaiting confirmation.",
  "Reconnect must refresh the current older page after a missed receipt", 2500);
if (pendingDmRequests.at(-1)?.before !== pendingDmCursor || pendingDmsList.children.length) {
  throw new Error("The reconnect must preserve the older page and remove the confirmed row");
}
await byId.get("btn-close-pending-dms").click();

const beforeOtherReceipt = mediaCard();
await sendPendingReceipt("accepted_by_carrier", "pending-navigator-dm");
holdPendingDms = true;
releasePendingDms = null;
const originalPendingLoad = openPendingDms.click();
await waitForUi(() => releasePendingDms, "The pending first page must be in flight");
const releaseOldPendingPage = releasePendingDms;
confirmedPendingDms.add("seed-pending-dm");
await sendPendingReceipt("DeliveredToRecipient");
await waitForUi(() => hasBadge(pendingCard(), "Delivered"), "The recipient receipt must reach the browser");
if (!beforeOtherReceipt || mediaCard() !== beforeOtherReceipt || collectText(pendingCard()).includes("Retry delivery")) {
  throw new Error("Other chats and visible receipts must leave media attached and retire the delivered message’s retry");
}
holdPendingDms = true;
releasePendingDms = null;
releaseOldPendingPage();
await originalPendingLoad;
await waitForUi(() => releasePendingDms, "The receipt must trigger another pending-page request");
if (pendingDmsList.children.length || pendingDmRequests.at(-1)?.before !== null) {
  throw new Error("A page read before confirmation must never show the confirmed DM as pending");
}
releasePendingDms();
await waitForUi(() => pendingStatus.textContent === "No messages are awaiting confirmation.",
  "The refreshed first page must show that no messages remain pending");
await sendPendingReceipt("ReadByRecipient");
await waitForUi(() => hasBadge(pendingCard(), "Read"), "Read must follow a verified delivery receipt");
await sendPendingReceipt("stored_remotely");
confirmedPendingDms.delete("seed-pending-dm");
await byId.get("btn-refresh-pending-dms").click();
confirmedPendingDms.add("seed-pending-dm");
if (pendingDmsList.children.length || !hasBadge(pendingCard(), "Read") ||
    collectText(pendingCard()).includes("Retry delivery")) {
  throw new Error("Late storage or a stale pending page must never undo a read receipt or restore retry");
}
await diagnosticsButton.click();
if (!diagnostics.open || !pendingDmsModal.classList.contains("hidden") ||
    byId.get("modal-mesh").classList.contains("hidden") || document.activeElement !== byId.get("network-diagnostics-title")) {
  throw new Error("Pending delivery must open network diagnostics with keyboard focus");
}
await closeModalBtns[0].click();

// 4b. Safe Rich Markdown & Fenced Code Block pure-DOM rendering + Message Editing
async function checkCompositionKey(field, key) {
  const text = field.value;
  const writes = messageWriteAttempts;
  for (const flags of [{ isComposing: true }, { keyCode: 229 }]) {
    let prevented = false;
    await field.dispatch("keydown", { key, ...flags, preventDefault() { prevented = true; } });
    if (prevented || messageWriteAttempts !== writes || !field.isConnected || field.value !== text) {
      throw new Error("The input method must handle " + key + " without sending, saving or discarding the draft");
    }
  }
}
byId.get("compose-input").value = "```rust\nlet sealed = true;\n```\n> cipher quote\nUse `blake3` **bold** *italic*";
await checkCompositionKey(byId.get("compose-input"), "Enter");
await byId.get("compose-form").dispatch("submit");
await new Promise((r) => setTimeout(r, 80));

const codeLangs = findNodes(byId.get("message-timeline"), (n) => n.classList && n.classList.contains("md-code-lang"));
const inlineCodes = findNodes(byId.get("message-timeline"), (n) => n.classList && n.classList.contains("md-inline-code"));
const boldNodes = findNodes(byId.get("message-timeline"), (n) => n.classList && n.classList.contains("md-bold"));
const quoteNodes = findNodes(byId.get("message-timeline"), (n) => n.classList && n.classList.contains("md-blockquote"));
if (codeLangs.length === 0 || codeLangs[0].textContent !== "rust" || inlineCodes.length === 0 || boldNodes.length === 0 || quoteNodes.length === 0) {
  throw new Error("Rich Markdown / fenced code block DOM nodes were not rendered cleanly");
}

const editBtns = findNodes(byId.get("message-timeline"), (n) => n.tagName === "BUTTON" && n.textContent === "Edit");
if (editBtns.length === 0) {
  throw new Error("Expected Edit button on own message");
}
await editBtns[editBtns.length - 1].click();
const editAreas = findNodes(byId.get("message-timeline"), (n) => n.classList && n.classList.contains("msg-edit-textarea"));
if (editAreas.length !== 1 || editAreas[0].getAttribute("aria-label") !== "Edit message") {
  throw new Error("Expected one inline editor named Edit message");
}
const longCode = "WBG0:" + "Abc-_013".repeat(20);
const inlineCode = "WBG0:" + "Inline-123".repeat(8);
const fencedCode = "WBG0:" + "Fenced-234".repeat(8);
editAreas[0].value = "Updated **sealed** markdown payload " + longCode +
  " `" + inlineCode + "`\n```\n" + fencedCode + "\n```";
await editAreas[0].dispatch("input");
await checkCompositionKey(editAreas[0], "Enter");
await checkCompositionKey(editAreas[0], "Escape");
const saveBtns = findNodes(byId.get("message-timeline"), (n) => n.tagName === "BUTTON" && n.textContent === "Save");
await saveBtns[0].click();
await new Promise((r) => setTimeout(r, 80));

const editedTimeline = collectText(byId.get("message-timeline")).replace(/\s+/g, " ");
if (!editedTimeline.includes("Updated sealed markdown payload") || !editedTimeline.includes("(edited)")) {
  throw new Error("Expected edited message body and (edited) badge, got: " + editedTimeline);
}
const compactCodes = findNodes(byId.get("message-timeline"),
  (node) => node.classList && node.classList.contains("compact-code"));
if (compactCodes.length !== 3) {
  throw new Error("Expected compact buttons for plain, inline, and fenced WBG0 codes");
}
for (const [index, source] of [longCode, inlineCode, fencedCode].entries()) {
  const button = compactCodes[index];
  if (button.tagName !== "BUTTON" || button.textContent !== source.slice(0, 13) + "…" + source.slice(-6)) {
    throw new Error("Long WBG0 codes must display only a short preview");
  }
  await button.click();
  if (clipboardWrites.at(-1) !== source) {
    throw new Error("Copy must preserve the complete WBG0 code");
  }
}

// 4c. Quick Switcher (Ctrl+K) & Theme Switcher
const contactButton = (alias) => findNodes(byId.get("contacts-list"), (node) =>
  node.tagName === "BUTTON" && collectText(node).includes(alias))[0];

const globalAlerts = byId.get("btn-toggle-notify");
const dmAlerts = byId.get("btn-toggle-dm-alerts");
await waitForUi(() => byId.get("stream-status-label").textContent === "NDJSON Live",
  "The DM alert test needs a connected event stream");
await globalAlerts.click();
await dmAlerts.click();
if (dmAlerts.textContent !== "Unmute alerts") {
  throw new Error("Muting a DM must save the choice and update the control");
}

await contactButton("navigator").click();
const bobAlertsContact = "WBG0:peer_bob_99";
const alertsFixturePost = (path, body) => window.fetch(path, {
  method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: JSON.stringify(body),
});
await alertsFixturePost("/api/v1/fixture/peer-status", { connected: false });
await waitForUi(() => !composerConnection.classList.contains("hidden") &&
  composerConnectionStatus.textContent.includes("Encrypted DMs queue here"),
  "A disconnected mesh must explain encrypted DM queuing");
if (composerPendingDms.classList.contains("hidden") || byId.get("btn-send-message").disabled) {
  throw new Error("With no peers, sending and opening the pending queue must still be available");
}
const requestsBeforeComposerPending = pendingDmRequests.length;
await composerPendingDms.click();
if (pendingDmsModal.classList.contains("hidden") ||
    pendingDmRequests.length !== requestsBeforeComposerPending + 1 ||
    pendingDmRequests.at(-1)?.before !== null) {
  throw new Error("The composer action must open the newest saved delivery page");
}
await byId.get("btn-close-pending-dms").click();
if (document.activeElement !== composerPendingDms) {
  throw new Error("Closing the pending queue must return focus to its composer action");
}
await alertsFixturePost("/api/v1/fixture/peer-status", { connected: true });
await waitForUi(() => composerConnection.classList.contains("hidden") && !composerConnectionStatus.textContent,
  "A restored peer connection must clear the offline notice");
const chimesBeforeDm = alertChimes;
const displayedNotifications = desktopAlerts.length;
const mutedDm = await (await alertsFixturePost("/api/v1/fixture/incoming-dm", { contact_id: bobAlertsContact })).json();
await waitForUi(() => byId.get("btn-phone-chats").textContent === "Chats (1)",
  "A muted DM must still have an unread badge");
if (desktopAlerts.length !== displayedNotifications || alertChimes !== chimesBeforeDm) {
  throw new Error("A muted DM must play no chime and display no notification");
}

await document.dispatch("keydown", { key: "k", ctrlKey: true });
const cachedQuery = byId.get("search-query-input");
cachedQuery.value = "Older delivery attempt";
await cachedQuery.dispatch("input");
const cachedResults = byId.get("search-results-list");
if (!collectText(cachedResults).includes(cachedQuery.value)) {
  throw new Error("Expected a cached result for the inactive conversation before disconnection");
}
const interruptedUnreadStream = fixtureEventStream;
interruptedUnreadStream.abort();
await alertsFixturePost("/api/v1/messages/seed-legacy-unconfirmed/delete", {});
const missedDm = await (await alertsFixturePost("/api/v1/fixture/incoming-dm", {
  contact_id: bobAlertsContact, silent: true,
})).json();
await waitForUi(() => fixtureEventStream !== interruptedUnreadStream &&
  byId.get("stream-status-label").textContent === "NDJSON Live" &&
  byId.get("btn-phone-chats").textContent === "Chats (2)",
  "A missed DM must be counted after reconnect without a live message event");
if (cachedQuery.value !== "Older delivery attempt" || collectText(cachedResults).includes(cachedQuery.value)) {
  throw new Error("A missed deletion must clear the inactive DM excerpt while preserving the search query");
}
await cachedQuery.dispatch("input");
if (collectText(cachedResults).includes(cachedQuery.value)) {
  throw new Error("Repeating a search must not revive an inactive DM from before the gap");
}
await document.dispatch("keydown", { key: "Escape" });
await alertsFixturePost("/api/v1/dms/" + encodeURIComponent(bobAlertsContact) + "/read",
  { message_id: missedDm.message_id });
await waitForUi(() => byId.get("btn-phone-chats").textContent === "Chats (1)",
  "A read on another browser must refresh the saved count without opening the DM");

await alertsFixturePost("/api/v1/contacts/dm-alerts", { contact_id: bobAlertsContact, muted: false });
{
  const form = byId.get("quiet-hours-form");
  const enabled = byId.get("quiet-hours-enabled");
  const start = byId.get("quiet-hours-start");
  const end = byId.get("quiet-hours-end");
  const preference = "wbg_ui_pref_quiet_hours";
  const submitHours = async (from, to) => {
    start.value = from;
    end.value = to;
    await form.dispatch("submit");
  };
  // Both choices leave a wide margin around local midnight and noon.
  const morning = new Date().getHours() < 12;
  enabled.checked = true;
  await enabled.dispatch("change");
  await submitHours(...(morning ? ["17:00", "20:00"] : ["05:00", "08:00"]));
  if (globalAlerts.textContent !== "Alerts: On") {
    throw new Error("Enabling quiet hours outside the selected window must leave alerts on");
  }
  const [from, to] = morning ? ["22:00", "14:00"] : ["10:00", "02:00"];
  await submitHours(from, to);
  const saved = localStore.get(preference);
  const hours = JSON.parse(saved || "{}");
  if (globalAlerts.textContent !== "Alerts: Quiet" || hours.enabled !== true || hours.start !== from || hours.end !== to) {
    throw new Error("The local overnight schedule must persist and silence alerts immediately");
  }
  await submitHours("08:00", "08:00");
  if (localStore.get(preference) !== saved || globalAlerts.textContent !== "Alerts: Quiet") {
    throw new Error("Equal start and end times must not replace the working schedule");
  }
  const quietDm = await (await alertsFixturePost("/api/v1/fixture/incoming-dm", { contact_id: bobAlertsContact })).json();
  await waitForUi(() => byId.get("btn-phone-chats").textContent === "Chats (2)",
    "Quiet hours must still count an incoming DM from an unmuted contact");
  if (desktopAlerts.length !== displayedNotifications || alertChimes !== chimesBeforeDm) {
    throw new Error("Quiet hours must suppress both desktop banners and chimes");
  }
  await alertsFixturePost("/api/v1/dms/" + encodeURIComponent(bobAlertsContact) + "/read",
    { message_id: quietDm.message_id });
  await waitForUi(() => byId.get("btn-phone-chats").textContent === "Chats (1)",
    "Reading the quiet DM must preserve the previous unread count");
  const transfer = byId.get("settings-transfer");
  transfer.open = true;
  await transfer.dispatch("toggle", { currentTarget: transfer });
  const code = byId.get("transfer-code");
  const quiet = byId.get("transfer-quiet");
  const layout = byId.get("browser-layout");
  const shareLayout = byId.get("transfer-layout");
  const accent = byId.get("browser-accent");
  const shareAccent = byId.get("transfer-accent");
  const applyAccent = byId.get("apply-accent");
  const applyLayout = byId.get("apply-layout");
  const layoutRow = byId.get("transfer-layout-row");
  const base = { format: "wobbegong.settings", version: 1, theme: "system" };
  const copySettings = async (expected) => {
    const before = clipboardWrites.length;
    await byId.get("transfer-copy").click();
    if (clipboardWrites.length !== before + 1 || clipboardWrites.at(-1) !== code.value ||
        !isDeepStrictEqual(JSON.parse(code.value), expected)) {
      throw new Error("Settings must copy exactly the selected preferences, with no account or permission data");
    }
  };
  if (!byId.get("transfer-theme").checked || quiet.checked || shareLayout.checked || layout.value !== "advanced" ||
      shareAccent.checked || accent.value !== "default") {
    throw new Error("Only the theme should be selected for sharing at first");
  }
  const saveVideos = byId.get("save-dm-videos");
  if (saveVideos.checked || saveVideos.disabled || localStore.has(videoPref)) {
    throw new Error("Do not inherit browser-wide automatic video saving in a vault");
  }
  saveVideos.checked = true;
  await saveVideos.dispatch("change");
  if (localStore.get(videoPrefA) !== "1") throw new Error("Expected scoped video saving before settings transfer");
  await copySettings(base);
  saveVideos.checked = false;
  await saveVideos.dispatch("change");
  quiet.checked = true;
  await quiet.dispatch("change");
  await copySettings({ ...base, quiet_hours: { enabled: true, start: from, end: to } });
  enabled.checked = false;
  await enabled.dispatch("change");
  await submitHours(from, to);
  if (globalAlerts.textContent !== "Alerts: On" || JSON.parse(localStore.get(preference) || "{}").enabled !== false ||
      desktopAlerts.length !== displayedNotifications || alertChimes !== chimesBeforeDm) {
    throw new Error("Disabling quiet hours must resume alerts without replaying suppressed ones");
  }
  await copySettings({ ...base, quiet_hours: { enabled: false } });
  const layoutOnly = { format: base.format, version: 1, layout: "advanced" };
  byId.get("transfer-theme").checked = quiet.checked = false;
  shareLayout.checked = true;
  await shareLayout.dispatch("change");
  await copySettings(layoutOnly);
  const changes = byId.get("transfer-changes");
  const apply = byId.get("transfer-apply");
  const preview = async (text) => {
    code.value = text;
    await code.dispatch("input");
    await byId.get("transfer-preview").click();
  };
  const original = new Map(localStore);
  const incoming = { ...base, theme: "daylight", quiet_hours: { enabled: true, start: "22:00", end: "07:00" } };
  for (const invalid of ["{", JSON.stringify({ ...incoming, relay_pins: [] }), JSON.stringify({ ...incoming, notify: true }),
      JSON.stringify({ ...incoming, layout: "compact" }), JSON.stringify({ ...incoming, layout: ["simple"] }),
      JSON.stringify({ ...incoming, accent: "url(https://example.invalid/)" }), JSON.stringify({ ...incoming, accent: ["sky"] }),
      '{"format":"wobbegong.settings","version":1,"layout":"simple","layout":"advanced"}']) {
    await preview(invalid);
    if (!changes.classList.contains("hidden")) throw new Error("Invalid settings must never be offered for import");
    await apply.click();
    if (!changes.classList.contains("hidden") || !isDeepStrictEqual(localStore, original)) {
      throw new Error("An invalid settings code or additional privileges must reject the entire transfer");
    }
  }
  await preview(JSON.stringify(incoming));
  code.value = JSON.stringify({ ...incoming, theme: "midnight-oled" });
  await code.dispatch("input");
  await apply.click();
  if (!changes.classList.contains("hidden") || !isDeepStrictEqual(localStore, original)) {
    throw new Error("Editing a settings code must invalidate the preview");
  }
  const combined = JSON.stringify({ ...incoming, layout: "simple", accent: "iris" });
  const otherTab = (key, value) => {
    if (value === undefined) localStore.delete(key);
    else localStore.set(key, value);
    for (const notify of winListeners.get("storage") || []) notify({ key });
  };
  for (const [setting, key, value, label] of [
    ["theme", "wbg_ui_pref_theme", "midnight-oled", "Midnight OLED saved"],
    ["accent", "wbg_ui_pref_accent", "teal", "Teal saved"],
    ["layout", "wbg_ui_pref_layout", "simple", "Simple saved"],
    ["quiet", preference, JSON.stringify({ enabled: true, start: "21:00", end: "06:00" }), "21:00"],
  ]) {
    await preview(combined);
    otherTab(key, value);
    await apply.click();
    if (!changes.classList.contains("hidden") || code.value !== combined ||
        !byId.get("transfer-status").textContent.includes("Preview changes again") ||
        document.activeElement !== byId.get("transfer-preview") ||
        !isDeepStrictEqual(localStore, new Map(original).set(key, value))) {
      throw new Error("Stale " + setting + " must prevent every write and preserve the pasted code");
    }
    await byId.get("transfer-preview").click();
    if (!byId.get("transfer-" + setting + "-label").textContent.includes(label)) {
      throw new Error("A new preview must show the updated destination " + setting);
    }
    otherTab(key, original.get(key));
  }
  await preview(combined);
  const applyQuiet = byId.get("apply-quiet");
  if (changes.classList.contains("hidden") || !byId.get("apply-theme").checked || !applyQuiet.checked ||
      !applyAccent.checked || !byId.get("transfer-accent-label").textContent.includes("Theme default → Iris") ||
      !applyLayout.checked || layoutRow.classList.contains("hidden") ||
      !/simple/i.test(byId.get("transfer-layout-label").textContent) || layout.value !== "advanced" ||
      !isDeepStrictEqual(localStore, original)) throw new Error("Preview must show every choice without applying it");
  applyLayout.checked = false;
  applyAccent.checked = false;
  await applyLayout.dispatch("change");
  applyQuiet.checked = false;
  await applyQuiet.dispatch("change");
  otherTab("wbg_ui_pref_accent", "sky");
  await apply.click();
  const expected = new Map(original).set("wbg_ui_pref_theme", "daylight").set("wbg_ui_pref_accent", "sky");
  if (code.value || shareLayout.checked || layout.value !== "advanced" || accent.value !== "default" ||
      fakeDocEl.dataset.theme !== "daylight" || !isDeepStrictEqual(localStore, expected)) {
    throw new Error("A change to an unchecked accent must neither block nor be overwritten by the theme transfer");
  }
  await preview(JSON.stringify({ ...layoutOnly, layout: "simple" }));
  if (!applyLayout.checked || byId.get("apply-theme").checked || applyQuiet.checked) {
    throw new Error("A layout-only code must offer only the layout change");
  }
  await apply.click();
  expected.set("wbg_ui_pref_layout", "simple");
  if (layout.value !== "simple" || byId.get("local-identity-details").open ||
      !isDeepStrictEqual(localStore, expected)) {
    throw new Error("Applying a layout must update this browser and persist only that choice");
  }
  const accentOnly = { format: base.format, version: 1, accent: "iris" };
  await preview(JSON.stringify(accentOnly));
  await apply.click();
  expected.set("wbg_ui_pref_accent", "iris");
  if (accent.value !== "iris" || fakeDocEl.dataset.accent !== "iris" || !isDeepStrictEqual(localStore, expected)) {
    throw new Error("An accent code must only set the selected palette");
  }
  shareAccent.checked = true;
  byId.get("transfer-theme").checked = false;
  await copySettings(accentOnly);
  await preview(JSON.stringify(base));
  if (!layoutRow.classList.contains("hidden") || applyLayout.checked) throw new Error("An older code has no layout");
  await apply.click();
  if (window.wbgTheme.current.id !== "system" || layout.value !== "simple" ||
      fakeDocEl.dataset.accent !== "iris" || shareAccent.checked || applyAccent.checked) {
    throw new Error("An older theme code must preserve the destination layout and accent");
  }
  accent.value = "default";
  await accent.dispatch("change");
  if ("accent" in fakeDocEl.dataset) throw new Error("Theme default must remove the palette override");
  await preview(JSON.stringify(layoutOnly));
  await apply.click();
  if (layout.value !== "advanced" || localStore.get("wbg_ui_pref_layout") !== "advanced") {
    throw new Error("The exported layout must restore Advanced");
  }
  await preview(JSON.stringify(incoming));
  await byId.get("transfer-clear").click();
  if (code.value || !changes.classList.contains("hidden")) throw new Error("Clear must discard the code and preview");
  transfer.open = false;
  await transfer.dispatch("toggle", { currentTarget: transfer });
}
const quoteSource = await (await alertsFixturePost("/api/v1/fixture/incoming-dm", { contact_id: bobAlertsContact })).json();
await waitForUi(() => desktopAlerts.length === displayedNotifications + 1,
  "Unmuting a DM in another browser session must resume alerts");
if (desktopAlerts.at(-1).title !== "Wobbegong Secure" || desktopAlerts.at(-1).body !== "New message" ||
    alertChimes !== chimesBeforeDm + 1) {
  throw new Error("Desktop notifications must use generic text and preserve the chime");
}
const privateNote = desktopAlerts.at(-1);
await privateNote.onclick();
if (!privateNote.closed || byId.get("conv-contact-id").textContent !== bobAlertsContact) {
  throw new Error("Opening a private notification must dismiss it and select its chat");
}
if (dmAlerts.textContent !== "Mute alerts") {
  throw new Error("The DM header must reflect a change from another browser session");
}
await waitForUi(() => byId.get("btn-phone-chats").textContent === "Chats",
  "Reading the visible history must clear its messages from the saved unread count");
{
  const alerts = desktopAlerts.length;
  const chimes = alertChimes;
  await byId.get("vault-status-pill").click();
  // Queue the pre-message count until the newer alert is already visible.
  holdUnread = true;
  await document.dispatch("visibilitychange");
  await waitForUi(() => releaseUnread, "Expected an in-flight unread count");
  const covered = await (await alertsFixturePost("/api/v1/fixture/incoming-dm", {
    contact_id: bobAlertsContact,
  })).json();
  const reads = () => readCalls.filter(call => call.message_id === covered.message_id).length;
  await waitForUi(() => desktopAlerts.length === alerts + 1, "The new DM must alert before the old count arrives");
  releaseUnread();
  await waitForUi(() => byId.get("btn-phone-chats").textContent === "Chats (1)" &&
    desktopAlerts.length === alerts + 1, "An incoming DM behind a dialog must remain unread and notify");
  await byId.get("btn-unread-dms").click();
  const inbox = byId.get("unread-conversations");
  if (inbox.children.length !== 1 || !collectText(inbox).includes("Direct message") ||
      collectText(inbox).includes("Private message body") || reads()) {
    throw new Error("Opening Unread must show the conversation without reading or previewing the DM");
  }
  await byId.get("btn-open-search").click();
  if (inbox.children.length) throw new Error("Switching dialogs must discard unread conversation labels");
  document.hidden = true;
  await document.dispatch("visibilitychange");
  document.hidden = false;
  await document.dispatch("visibilitychange");
  if (byId.get("modal-search").classList.contains("hidden") || reads() ||
      alertChimes !== chimes + 1 || desktopAlerts.at(-1).closed) {
    throw new Error("Switching dialogs or returning to a covered tab must not acknowledge the DM");
  }
  await closeModalBtns[0].click();
  await waitForUi(() => reads() === 1 && byId.get("btn-phone-chats").textContent === "Chats" &&
    desktopAlerts.at(-1).closed, "Uncovering the same DM must read it once and clear the notification");
}
await globalAlerts.click();

const messageCardById = id => dmTimeline.children.find(card => card.dataset.messageId === id);
const messageAction = (card, label) => findNodes(card, node => node.tagName === "BUTTON" && node.textContent === label)[0];
{
  const message = () => messageCardById(quoteSource.message_id);
  const path = "/api/v1/messages/" + encodeURIComponent(quoteSource.message_id);
  const original = "Excerpt before correction";
  const revised = "Excerpt after correction";
  const draft = byId.get("compose-input");
  const quote = byId.get("compose-reply-text");
  const query = byId.get("search-query-input");
  const results = byId.get("search-results-list");
  const invalidated = () => byId.get("timeline-search-status").textContent.includes("Search again");
  if (messageAction(message(), "Delete") || !messageAction(pendingCard(), "Delete") ||
      messageAction(pendingCard(), "Delete for me")) {
    throw new Error("Only the author may delete a DM");
  }
  const modal = byId.get("modal-delete-for-me");
  const cancel = byId.get("delete-for-me-cancel");
  const confirm = byId.get("delete-for-me-confirm");
  await messageAction(message(), "Delete for me").click();
  if (modal.classList.contains("hidden") || document.activeElement !== cancel) {
    throw new Error("Local deletion must open a review focused on Cancel");
  }
  await cancel.click();
  if (!modal.classList.contains("hidden") || localDeleteAttempts) throw new Error("Cancel must preserve the DM");
  await messageAction(message(), "Delete for me").click();
  // The mock emits the sender's update while the recipient is drafting a reply.
  await alertsFixturePost(path + "/edit", { body: original });
  await waitForUi(() => collectText(message()).includes(original), "Missing original reply source");
  await confirm.click();
  if (!modal.classList.contains("hidden") || localDeleteAttempts) throw new Error("An edit must invalidate deletion consent");
  await messageAction(message(), "Reply").click();
  draft.value = "Keep this unsent draft";
  await draft.dispatch("input");
  await byId.get("btn-open-search").click();
  query.value = original;
  await query.dispatch("input");
  if (!quote.textContent.includes(original) || !collectText(results).includes(original)) {
    throw new Error("Search and the draft must both show the original message before the edit");
  }
  await alertsFixturePost(path + "/edit", { body: revised });
  await waitForUi(() => invalidated() && quote.textContent.includes(revised), "An edit must update quotes and retire old excerpts");
  if (query.value !== original || collectText(results).includes(original) || draft.value !== "Keep this unsent draft") {
    throw new Error("Updating a source must preserve the query and unsent reply text");
  }
  query.value = revised;
  await query.dispatch("input");
  if (!collectText(results).includes(revised)) throw new Error("The edited message must be searchable");
  const staleReply = messageAction(message(), "Reply");
  await alertsFixturePost(path + "/delete", {});
  await waitForUi(() => invalidated() && collectText(message()).includes("Message deleted"),
    "Deletion must invalidate search and leave an honest tombstone");
  if (query.value !== revised || collectText(results).includes(revised) || quote.textContent ||
      !byId.get("compose-reply-banner").classList.contains("hidden") || draft.value !== "Keep this unsent draft") {
    throw new Error("Deletion must remove the quote and search excerpt without erasing unsent text or the query");
  }
  await document.dispatch("keydown", { key: "Escape" });
  await staleReply.click();
  if (quote.textContent || !byId.get("compose-reply-banner").classList.contains("hidden")) {
    throw new Error("A detached Reply button must not restore a deleted quote");
  }
  draft.value = "";
  await draft.dispatch("input");

  const received = () => messageCardById(mutedDm.message_id);
  await messageAction(received(), "Delete for me").click();
  await confirm.click();
  if (localDeleteAttempts !== 1 || !collectText(received()).includes("Private message body") ||
      !collectText(byId.get("toast-container")).includes("message changed")) {
    throw new Error("A stale server review must keep the message and require a fresh confirmation");
  }
  await messageAction(received(), "Reply").click();
  await messageAction(received(), "Delete for me").click();
  await confirm.click();
  if (localDeleteAttempts !== 2 || !collectText(received()).includes("Message deleted") ||
      messageAction(received(), "Delete for me") || quote.textContent || !modal.classList.contains("hidden")) {
    throw new Error("Confirmed local deletion must clear the message, review and reply excerpt");
  }
}

const reportCard = byId.get("message-timeline").children.find((card) => card.dataset.messageId === missedDm.message_id);
const reportAction = findNodes(reportCard, (node) => node.tagName === "BUTTON" && node.textContent === "Report")[0];
if (!reportAction) throw new Error("A received DM must offer a report preview");
const reportCopies = clipboardWrites.length;
await reportAction.click();
const reportModal = byId.get("modal-dm-report");
const reportPreview = byId.get("dm-report-preview");
const reportText = byId.get("dm-report-include-text");
const reportMetadata = JSON.parse(reportPreview.value);
if (reportModal.classList.contains("hidden") || reportPreview.tagName !== "TEXTAREA" || !reportPreview.readOnly ||
    reportText.checked || reportMetadata.sender_id !== bobAlertsContact || reportMetadata.message_id !== missedDm.message_id ||
    "body" in reportMetadata || reportPreview.value.includes("Private message body") || clipboardWrites.length !== reportCopies) {
  throw new Error("Opening a report must preview only the selected DM metadata without copying");
}
reportText.checked = true;
await reportText.dispatch("change");
const approvedReport = reportPreview.value;
if (JSON.parse(approvedReport).body !== "Private message body" || clipboardWrites.length !== reportCopies) {
  throw new Error("Opting into message text must update only the local preview");
}
await byId.get("dm-report-copy").click();
if (clipboardWrites.length !== reportCopies + 1 || clipboardWrites.at(-1) !== approvedReport ||
    !byId.get("dm-report-status").textContent) {
  throw new Error("Copy must write exactly the approved report once and give feedback");
}
await closeModalBtns[0].click();
if (!reportModal.classList.contains("hidden") || reportPreview.value || reportText.checked) {
  throw new Error("Closing a report must clear its preview and text consent");
}
await reportAction.click();
reportText.checked = true;
await reportText.dispatch("change");
await alertsFixturePost("/api/v1/messages/" + encodeURIComponent(missedDm.message_id) + "/delete", {});
await waitForUi(() => reportModal.classList.contains("hidden") && !reportPreview.value && !reportText.checked,
  "A deletion from another session must close and clear the pending disclosure");
await byId.get("dm-report-copy").click();
if (clipboardWrites.length !== reportCopies + 1) throw new Error("A stale report cannot be copied");

{
  const panel = byId.get("dm-retention");
  const days = byId.get("dm-retention-days");
  const badge = byId.get("conv-dm-retention");
  const warning = byId.get("dm-retention-warning");
  const confirm = byId.get("dm-retention-confirm");
  const review = async value => {
    days.value = String(value);
    await days.dispatch("change");
    await byId.get("dm-retention-review").click();
    if (confirm.disabled || document.activeElement !== byId.get("dm-retention-cancel") ||
        !warning.textContent.includes("cara")) throw new Error("Review must identify the DM and focus Cancel");
  };
  if (panel.classList.contains("hidden") || days.value !== "0" || !badge.classList.contains("hidden")) {
    throw new Error("Local expiry must start off without adding a conversation banner");
  }
  panel.open = true;
  await review(7);
  if (!warning.textContent.includes("unsent") || !warning.textContent.includes("7 days") || retentionChanges.length) {
    throw new Error("Review must explain irreversible local expiry before any write");
  }
  retentionSnapshot = { revision: 1, days: { [bobAlertsContact]: 30 }, as_of_ms: retentionCutoff };
  fixtureEventStream.retentionChanged();
  await waitForUi(() => days.value === "30" && confirm.disabled, "A live policy change must invalidate the review");
  await confirm.click();
  if (retentionChanges.length || warning.textContent || !badge.textContent.includes("30 days")) {
    throw new Error("An outdated confirmation must never replace another browser's settings");
  }
  await review(7);
  retentionSnapshot = { revision: 2, days: { [bobAlertsContact]: 1 }, as_of_ms: retentionCutoff };
  await confirm.click();
  if (retentionChanges.length !== 1 || days.value !== "1" || !confirm.disabled ||
      !byId.get("dm-retention-status").textContent.includes("changed")) {
    throw new Error("A stale revision must refresh the saved duration without automatic retries");
  }
  const deadline = id => messageCardById(id)?.querySelector(".msg-local-expiry");
  const later = retentionCutoff + 60000;
  fixtureEventStream.timedDm("original-timer", later, 2);
  await waitForUi(() => deadline("original-timer")?.textContent.includes("this vault only"),
    "An individual DM must identify its local expiry");
  await review(7);
  await confirm.click();
  if (deadline("original-timer")?.dateTime !== new Date(later).toISOString()) {
    throw new Error("Changing the default duration must not recalculate a saved deadline");
  }
  if (!isDeepStrictEqual(retentionChanges[1], { account_id: "WBG0:local_acct_01", contact_id: bobAlertsContact,
      revision: 2, days: 7, confirm: true }) || badge.classList.contains("hidden") || !badge.textContent.includes("7 days")) {
    throw new Error("Only the reviewed account, DM and duration should be saved");
  }
  panel.open = false;
  await badge.click();
  if (!panel.open || document.activeElement !== days) throw new Error("The duration should open its settings");
  await review(0);
  if (!warning.textContent.includes("cancel all remaining timers")) throw new Error("Explain what turning off cancels");
  await contactButton("navigator").click();
  await confirm.click();
  if (retentionChanges.length !== 2 || warning.textContent || panel.open || !badge.classList.contains("hidden")) {
    throw new Error("Changing contacts must clear the previous review and duration");
  }
  await contactButton("cara").click();
  await badge.click();
  fixtureEventStream.timedDm("due-timer", retentionCutoff, 3);
  fixtureEventStream.timedDm("future-timer", later, 3);
  await waitForUi(() => deadline("future-timer") && deadline("due-timer"), "Missing saved deadlines");
  await review(0);
  await confirm.click();
  if (retentionChanges.length !== 3 || retentionChanges[2].days !== 0 || !badge.classList.contains("hidden")) {
    throw new Error("Turning off local expiry must require fresh confirmation");
  }
  if (deadline("future-timer") || !deadline("due-timer")) {
    throw new Error("Off must cancel only deadlines after the vault host's cutoff");
  }
  fixtureEventStream.timedDm("late-timer", later, 3);
  await waitForUi(() => messageCardById("late-timer"), "Missing delayed DM after Off");
  if (deadline("late-timer") || deadline("future-timer")) {
    throw new Error("A delayed response must not restore canceled timers");
  }
}

const blockDms = byId.get("btn-toggle-dm-block");
const blockPrompt = byId.get("dm-block-confirmation");
const blockConfirm = byId.get("dm-block-confirm");
await blockDms.click();
if (blockPrompt.classList.contains("hidden") || blockDms.textContent !== "Block DMs") {
  throw new Error("Blocking a DM needs a separate confirmation");
}
await byId.get("dm-block-cancel").click();
if (!blockPrompt.classList.contains("hidden") || byId.get("btn-send-message").disabled) {
  throw new Error("Cancelling a DM block must leave the chat usable");
}
await blockDms.click();
await blockConfirm.click();
await waitForUi(() => blockDms.textContent === "Unblock DMs" && byId.get("btn-send-message").disabled,
  "Blocked DMs must disable the composer");
const removeContact = byId.get("btn-remove-contact");
if (removeContact.classList.contains("hidden")) throw new Error("A blocked contact should offer removal");
await removeContact.click();
if (byId.get("dm-remove-confirmation").classList.contains("hidden") || !contactButton("cara")) {
  throw new Error("Contact removal needs separate confirmation");
}
await byId.get("dm-remove-confirm").click();
await waitForUi(() => !contactButton("cara") && byId.get("conv-contact-id").textContent !== bobAlertsContact,
  "A removed contact must leave the active list and conversation");
await byId.get("btn-rail-vault").click();
const removedPanel = byId.get("removed-contacts");
removedPanel.open = true;
await removedPanel.dispatch("toggle");
const restoreButton = findNodes(byId.get("removed-contacts-list"),
  node => node.tagName === "BUTTON" && node.textContent === "Restore")[0];
if (!restoreButton || removedPanel.classList.contains("hidden")) throw new Error("Removed contacts must be restorable");
await restoreButton.click();
await waitForUi(() => contactButton("cara"), "Restoring a contact must return it to the active list");
await closeModalBtns[0].click();
await contactButton("cara").click();
if (blockDms.textContent !== "Unblock DMs" || !byId.get("btn-send-message").disabled) {
  throw new Error("Restoration must never grant permission to send or receive DMs");
}
{
  const guide = byId.get("recovery-warning");
  const list = byId.get("recovery-warning-contacts");
  const input = byId.get("compose-input");
  const text = html.match(/<p id="recovery-warning-text">([^<]+)<\/p>/)[1];
  byId.get("recovery-warning-text").textContent = text;
  const writes = messageWriteAttempts;
  const copies = clipboardWrites.length;
  const openGuide = async () => {
    await byId.get("vault-status-pill").click();
    await byId.get("vault-recover-access").click();
    guide.open = true;
    await guide.dispatch("toggle", { currentTarget: guide });
  };
  await openGuide();
  if (list.children.length) throw new Error("Only verified, unblocked contacts can receive a warning draft");
  await alertsFixturePost("/api/v1/contacts/dm-blocks", {contact_id: bobAlertsContact, blocked: false});
  await waitForUi(() => blockDms.textContent === "Block DMs" && !byId.get("btn-send-message").disabled,
    "An unblock from another browser must restore the composer");
  const [draftButton] = list.querySelectorAll("button");
  if (list.children.length !== 1 || !draftButton?.getAttribute("aria-label").includes(bobAlertsContact)) {
    throw new Error("Name the verified recipient on the warning action");
  }
  input.value = "Unsent message for Cara";
  await draftButton.click();
  if (input.value !== "Unsent message for Cara" || !byId.get("recovery-warning-status").textContent.includes("draft")) {
    throw new Error("A warning cannot replace an existing draft");
  }
  await closeModalBtns[0].click();
  input.value = "";
  await contactButton("navigator").click();
  input.value = "Unsent message for Navigator";
  await openGuide();
  await draftButton.click();
  if (input.value !== "Unsent message for Navigator" || !list.children.length) throw new Error("Ignore a stale selection");
  await list.querySelectorAll("button")[0].click();
  if (byId.get("conv-contact-id").textContent !== bobAlertsContact || document.activeElement !== input ||
      input.value !== text || !text.includes("safety code") || /WBG0:|https?:|cara|navigator/i.test(text) ||
      messageWriteAttempts !== writes || clipboardWrites.length !== copies || list.children.length) {
    throw new Error("Only open the selected DM with a neutral, unsent, editable security warning");
  }
  input.value = "";
  await contactButton("navigator").click();
  if (input.value !== "Unsent message for Navigator") throw new Error("Opening a warning must preserve the other DM draft");
  input.value = "";
  await contactButton("cara").click();
}

await globalThis.document.dispatch("keydown", { key: "k", ctrlKey: true });
if (byId.get("modal-search").classList.contains("hidden")) {
  throw new Error("Ctrl+K did not open #modal-search");
}
byId.get("search-query-input").value = "Updated";
await byId.get("search-query-input").dispatch("input");
if (!collectText(byId.get("search-results-list")).includes("Updated")) {
  throw new Error("Search modal did not match decrypted edited message");
}
const timelineSearch = byId.get("search-query-input");
const originalContact = byId.get("conv-title").textContent;
timelineSearch.value = "old coral phrase";
await timelineSearch.dispatch("input");
if (collectText(byId.get("search-results-list")).includes("from saved history")) {
  throw new Error("The fixture hit should be outside the browser's loaded timelines");
}
const dmFilter = byId.get("search-dm-contact");
const olderDmMatches = byId.get("btn-search-dms-older");
const newestDmMatches = byId.get("btn-search-dms-newest");
if (!dmFilter.children.some((option) => option.value === "WBG0:handle_navigator")) {
  throw new Error("The saved DM filter should list known conversations");
}
dmFilter.value = "WBG0:handle_navigator";
await dmFilter.dispatch("change");
await byId.get("btn-search-saved-dms").click();
if (savedDmSearches.at(-1)?.contact_id !== "WBG0:handle_navigator" ||
    savedDmSearches.at(-1)?.before !== null ||
    olderDmMatches.classList.contains("hidden") || !newestDmMatches.classList.contains("hidden")) {
  throw new Error("The search must send the filter and offer a page of older matches");
}
await olderDmMatches.click();
if (savedDmSearches.at(-1)?.before !== "234:recent-dm-search-result" ||
    savedDmSearches.at(-1)?.contact_id !== "WBG0:handle_navigator" ||
    !olderDmMatches.classList.contains("hidden") || newestDmMatches.classList.contains("hidden")) {
  throw new Error("Older pages must keep the filter and expose a return to newest matches");
}
await newestDmMatches.click();
if (savedDmSearches.at(-1)?.before !== null || !newestDmMatches.classList.contains("hidden")) {
  throw new Error("Returning to the newest results must clear the page boundary");
}
await olderDmMatches.click();
const savedDmHit = findNodes(byId.get("search-results-list"),
  (node) => node.tagName === "BUTTON" && collectText(node).includes("from saved history"))[0];
if (!savedDmHit) {
  throw new Error("The search modal must render a hit returned by the saved vault search");
}
exerciseNavigatorHistory = true;
await savedDmHit.click();
const highlightedSearchHit = findNodes(byId.get("message-timeline"), (node) =>
  node.dataset?.messageId === "older-dm-search-result" && node.classList.contains("msg-highlight-flash"));
if (byId.get("conv-title").textContent !== "navigator" || timelineSearch.value || !highlightedSearchHit.length ||
    navigatorHistoryRequests.at(-1)?.message_id !== "older-dm-search-result" ||
    dmFilter.value || dmFilter.children.length !== 1 || !olderDmMatches.classList.contains("hidden")) {
  throw new Error("Opening the saved DM hit must highlight the message and clear the query");
}
const latestHistory = byId.get("btn-dm-history-latest");
const olderHistory = byId.get("btn-dm-history-older");
if (latestHistory.classList.contains("hidden")) {
  throw new Error("A saved history jump must offer a return to the latest messages");
}
await latestHistory.click();
if (!collectText(dmTimeline).includes("Recent navigator message") ||
    collectText(dmTimeline).includes("from saved history") || olderHistory.classList.contains("hidden")) {
  throw new Error("The latest page must open on its own and offer older saved messages");
}
await olderHistory.click();
if (navigatorHistoryRequests.at(-1)?.before !== "234:nav-latest" ||
    !collectText(dmTimeline).includes("from saved history") ||
    !collectText(dmTimeline).includes("Recent navigator message") || !olderHistory.classList.contains("hidden")) {
  throw new Error("Loading an older page must prepend its messages and advance the cursor");
}
const replyTarget = findNodes(dmTimeline, (node) => node.textContent === "Open reply target")[0];
await replyTarget.click();
if (navigatorHistoryRequests.at(-1)?.message_id !== "older-dm-search-result" ||
    collectText(dmTimeline).includes("Recent navigator message")) {
  throw new Error("A reply reference must open a page at its target without jumping across a history gap");
}
byId.get("compose-input").value = "Reply from earlier history";
await byId.get("compose-input").dispatch("input");
await byId.get("compose-form").dispatch("submit");
await waitForUi(() => collectText(dmTimeline).includes("Reply from earlier history"),
  "Sending from a historical page must return to the latest messages");
exerciseNavigatorHistory = false;
await contactButton(originalContact).click();
await globalThis.document.dispatch("keydown", { key: "k", ctrlKey: true });
const findSavedAttachments = byId.get("btn-search-dm-attachments");
if (findSavedAttachments.disabled || dmFilter.value) {
  throw new Error("Attachment search must be available across all DMs");
}
dmFilter.value = "WBG0:handle_navigator";
await dmFilter.dispatch("change");
const searchDownloadCount = mediaDownloads.length;
await findSavedAttachments.click();
if (savedAttachmentSearches.at(-1)?.filename !== null ||
    savedAttachmentSearches.at(-1)?.after !== null ||
    olderDmMatches.classList.contains("hidden")) {
  throw new Error("An empty filename must list attachments and offer the next page");
}
timelineSearch.value = "  FERRY  ";
await timelineSearch.dispatch("input");
if (!olderDmMatches.classList.contains("hidden")) {
  throw new Error("Changing the filename must reset pagination");
}
await findSavedAttachments.click();
await olderDmMatches.click();
const fileRequest = savedAttachmentSearches.at(-1);
const fileList = byId.get("search-results-list");
if (fileRequest?.allDms || fileRequest?.filename !== "FERRY" || fileRequest.after?.row_id !== 45 ||
    fileRequest.after?.index !== 0 || !collectText(fileList).includes("ferry-route.pdf") ||
    !collectText(fileList).includes("application/pdf · 1.0 KiB") ||
    newestDmMatches.classList.contains("hidden") || mediaDownloads.length !== searchDownloadCount) {
  throw new Error("Attachment results must page locally using the same filename");
}
await newestDmMatches.click();
if (savedAttachmentSearches.at(-1)?.after !== null || !collectText(fileList).includes("ferry-photo.png")) {
  throw new Error("Returning to the newest attachment results must clear the cursor");
}
dmFilter.value = "";
await dmFilter.dispatch("change");
await findSavedAttachments.click();
if (!savedAttachmentSearches.at(-1)?.allDms || savedAttachmentSearches.at(-1)?.after !== null ||
    fileList.children.length !== 2 || !collectText(fileList.children[0]).includes("navigator") ||
    !collectText(fileList.children[1]).includes("ferry-map.pdf")) {
  throw new Error("All-DM attachment search must show hits from multiple DMs and label their conversations");
}
await olderDmMatches.click();
if (!savedAttachmentSearches.at(-1)?.allDms || savedAttachmentSearches.at(-1)?.after?.row_id !== 45) {
  throw new Error("Paging all-DM attachments must keep the global scope");
}
exerciseNavigatorHistory = true;
await fileList.children[0].click();
exerciseNavigatorHistory = false;
const focusedAttachment = document.activeElement;
if (byId.get("conv-title").textContent !== "navigator" ||
    !focusedAttachment?.classList.contains("attachment-card") ||
    !collectText(focusedAttachment).includes("ferry-route.pdf") ||
    focusedAttachment.scrolledIntoView?.block !== "center" ||
    mediaDownloads.length !== searchDownloadCount) {
  throw new Error("Opening a saved file hit must focus its exact attachment without fetching bytes");
}
const shareDocument = findNodes(focusedAttachment, (node) =>
  node.tagName === "BUTTON" && node.textContent === "Share to another DM")[0];
await shareDocument?.click();
if (byId.get("attachment-share-filename").textContent !== "ferry-route.pdf" ||
    !byId.get("btn-attachment-share").disabled ||
    byId.get("attachment-share-contact").children.some((choice) => choice.value === "WBG0:handle_navigator")) {
  throw new Error("Sharing a document must identify the file and require consent for another DM");
}
const documentRecipient = byId.get("attachment-share-contact");
documentRecipient.value = documentRecipient.children.find((choice) => choice.value)?.value;
await documentRecipient.dispatch("change");
await byId.get("attachment-share-form").dispatch("submit");
if (documentShareAttempts.length || !byId.get("btn-attachment-share").disabled) {
  throw new Error("Sharing a found document must wait for authorization");
}
byId.get("attachment-share-consent").checked = true;
await byId.get("attachment-share-consent").dispatch("change");
const expectedDocumentRecipient = documentRecipient.value;
await byId.get("attachment-share-form").dispatch("submit");
if (byId.get("modal-attachment-share").classList.contains("hidden") ||
    byId.get("btn-attachment-share").disabled || documentShareAttempts.length !== 1) {
  throw new Error("A lost share response must leave the same share available for retry");
}
await byId.get("attachment-share-form").dispatch("submit");
const [firstShareAttempt, retriedShareAttempt] = documentShareAttempts;
if (documentShareAttempts.length !== 2 || firstShareAttempt.contact_id !== expectedDocumentRecipient ||
    !firstShareAttempt.user_consented || !/^[0-9a-f]{32}$/.test(firstShareAttempt.operation_id) ||
    JSON.stringify(firstShareAttempt) !== JSON.stringify(retriedShareAttempt) ||
    !collectText(byId.get("toast-container")).includes("Encrypted copy queued") ||
    mediaDownloads.length !== searchDownloadCount) {
  throw new Error("Retrying a found attachment must reuse its operation ID and show its receipt state");
}

exerciseNavigatorHistory = holdNavigatorHistory = true;
const lateHistoryPage = latestHistory.click();
await waitForUi(() => releaseNavigatorHistory, "The latest DM history should be awaiting a response");
await globalThis.document.dispatch("keydown", { key: "k", ctrlKey: true });
dmFilter.value = "WBG0:handle_navigator";
await dmFilter.dispatch("change");
timelineSearch.value = "held search";
await timelineSearch.dispatch("input");
const obsoleteAttachmentSearch = findSavedAttachments.click();
await waitForUi(() => finishAttachmentSearch, "The older attachment response should be pending");
// This synthetic hit has no message object in any loaded history page.
await alertsFixturePost("/api/v1/messages/newer-attachment-message/delete", {});
await waitForUi(() => byId.get("timeline-search-status").textContent.includes("Search again"),
  "Deleting an unloaded message must invalidate an outstanding attachment search");
releaseNavigatorHistory();
await lateHistoryPage;
exerciseNavigatorHistory = false;
if (!collectText(dmTimeline).includes("Recent navigator message") || collectText(dmTimeline).includes("Outdated ferry details") ||
    !collectText(messageCardById("newer-attachment-message")).includes("Message deleted")) {
  throw new Error("A delayed DM page must retain its other messages without reviving a deleted body");
}
finishAttachmentSearch();
await obsoleteAttachmentSearch;
finishAttachmentSearch = null;
if (timelineSearch.value !== "held search" || dmFilter.value !== "WBG0:handle_navigator" ||
    collectText(fileList).includes("ferry-photo.png") || findSavedAttachments.disabled || !olderDmMatches.classList.contains("hidden")) {
  throw new Error("A late result for a deleted file must not restore its name or paging cursor");
}
const pendingAttachmentSearch = findSavedAttachments.click();
await waitForUi(() => finishAttachmentSearch, "Attachment search did not start");
await globalThis.document.dispatch("keydown", { key: "Escape" });
finishAttachmentSearch();
await pendingAttachmentSearch;
if (byId.get("search-results-list").children.length || !olderDmMatches.classList.contains("hidden")) {
  throw new Error("A late attachment page must not repopulate a closed search");
}
await contactButton(originalContact).click();
await globalThis.document.dispatch("keydown", { key: "k", ctrlKey: true });
await byId.get("btn-open-discord-archive").click();
const archivePicker = byId.get("discord-archive-file");
const archive = {
  guild: { id: "100" },
  channel: { id: "101", name: "General Archive", type: "GuildTextChat" },
  messages: [
    { id: "102", timestamp: "2026-11-26T15:00:00+00:00", content: "Coral forecast", author: { name: "Harbor" },
      reference: { messageId: "103", channelId: "101" },
      attachments: [{ fileName: "reef-map.png", url: "https://example.test/reef-map.png" }] },
    { id: "103", timestamp: "2026-11-26T15:01:00+00:00", content: "Unrelated text", author: { name: "Pilot" },
      reference: { messageId: "102", channelId: "101", guildId: "999" } },
  ],
};
const chooseArchive = async (...parts) => {
  archivePicker.files = parts.map((part) => new Blob([JSON.stringify(part)]));
  await archivePicker.dispatch("change");
};
await chooseArchive({ ...archive, channel: { ...archive.channel, type: "DirectTextChat" } });
if (!byId.get("discord-archive-status").textContent.includes("server text-channel")) {
  throw new Error("A DM archive with a positive pseudo-guild ID was not refused");
}
await chooseArchive({ ...archive, messages: [{ ...archive.messages[0], channel_id: "999" }] });
if (!byId.get("discord-archive-status").textContent.includes("selected Discord server channel") ||
    !byId.get("discord-archive-save").classList.contains("hidden") || savedDiscordCalls.length) {
  throw new Error("A foreign message in a single export must be refused before saving");
}
const firstArchivePart = { ...archive, messages: [archive.messages[0]] };
const secondArchivePart = { ...archive, messages: [archive.messages[1]] };
const otherArchiveChannel = {
  ...secondArchivePart, channel: { ...archive.channel, id: "999", name: "Other Channel" },
  messages: [{ ...archive.messages[1], content: "Other channel only" }],
};
const privateArchiveFile = {
  ...archive, channel: { id: "555", name: "Private Chat", type: "DirectTextChat" },
  messages: [{ ...archive.messages[0], content: "Private file only" }],
};
await chooseArchive(firstArchivePart, otherArchiveChannel, secondArchivePart, privateArchiveFile);
const bundleChannel = byId.get("discord-package-channel");
if (!bundleChannel.children.some((option) => option.value === "100/101" && option.textContent.includes("2 parts")) ||
    !bundleChannel.children.some((option) => option.value === "100/999") ||
    bundleChannel.children.some((option) => option.value === "100/555") ||
    !byId.get("discord-package-help").textContent.includes("1 unsupported file was skipped") ||
    !byId.get("discord-archive-save").classList.contains("hidden") || savedDiscordCalls.length) {
  throw new Error("The bundle must group split files, list server channels, and exclude private chats");
}
bundleChannel.value = "100/999";
await bundleChannel.dispatch("change");
const otherPreview = collectText(byId.get("discord-archive-results"));
if (!otherPreview.includes("Other channel only") || otherPreview.includes("Private file only") ||
    otherPreview.includes("Coral forecast")) {
  throw new Error("The preview must read only the chosen server channel into the viewer");
}
const overlap = {
  ...archive,
  messages: [
    { ...archive.messages[0], content: "Updated coral forecast", timestampEdited: "2026-11-27T12:00:00Z",
      attachments: [{ fileName: "updated-map.png", url: "https://example.test/updated.png" }] },
    ...secondArchivePart.messages,
  ],
};
const removalReport = { ...archive, messages: [{ ...archive.messages[0], wobbegongSourceRemoved: true }] };
const archiveOpens = [];
window.open = (...args) => archiveOpens.push(args);
const editRow = overlap.messages[0];
await chooseArchive({ ...archive, messages: [
  editRow, { ...editRow, timestampEdited: "2026-11-27T07:00:00.000-05:00", content: "Different text" },
  { ...archive.messages[1], id: "105" },
] });
const historyStatus = () => byId.get("discord-archive-status").textContent;
if (!historyStatus().includes("1 with conflicting text") || !historyStatus().includes("1 reply target missing here") ||
    !collectText(byId.get("discord-archive-results")).includes("Conflicting text") ||
    collectText(byId.get("discord-archive-results")).includes("Reply in Discord")) {
  throw new Error("A preview must flag disagreement at one instant and count only distinct local reply gaps");
}
await chooseArchive({ ...archive, messages: [
  editRow, { ...editRow, author: { name: "Later nickname" } },
  { ...editRow, timestampEdited: "2026-11-27T12:00:00.000001Z", content: "Another edit" },
] });
if (!historyStatus().includes("1 with reported edits") || historyStatus().includes("conflicting text")) {
  throw new Error("Neither metadata changes nor distinct sub-millisecond edit times establish a text conflict");
}
await chooseArchive({ ...archive, messages: [
  editRow, { ...editRow, timestampEdited: "2026-02-30T00:00:00Z", content: "Unknown edit" },
] });
if (!historyStatus().includes("1 with conflicting text") ||
    !collectText(byId.get("discord-archive-results")).includes("Unclear edit time")) {
  throw new Error("Invalid edit dates cannot explain differing text");
}
await chooseArchive(removalReport, overlap, firstArchivePart);
const overlapPreview = collectText(byId.get("discord-archive-results"));
const previewStatus = byId.get("discord-archive-status");
if (!overlapPreview.includes("Updated coral forecast") || !overlapPreview.includes("Coral forecast") ||
    !previewStatus.textContent.includes("1 with reported edits") || previewStatus.textContent.includes("conflicting text") ||
    !overlapPreview.includes("Earlier observed versions") || !overlapPreview.includes("updated-map.png") ||
    !previewStatus.textContent.includes("2 of 2 messages · 4 input rows · 1 additional version · 1 repeated row") ||
    !previewStatus.textContent.includes("Private chats and media files are excluded") ||
    !previewStatus.textContent.includes("Missing messages may be outside this export") ||
    !byId.get("discord-discrub-help").textContent.includes("replaces the unsaved preview") ||
    (overlapPreview.match(/Source removal reported/g) || []).length !== 1 ||
    (overlapPreview.match(/Coral forecast/g) || []).length !== 1 || savedDiscordCalls.length) {
  throw new Error("Overlapping parts should preview both distinct versions and deduplicate repeated observations before saving");
}
const discrubPages = byId.get("discord-discrub-files");
const repeatedPage = new Blob([JSON.stringify([{
  id: "104", channel_id: "101", guild_id: "100", timestamp: "2026-11-27T14:00:00Z", content: "Repeated Discrub row",
  wobbegongSourceRemoved: true,
}])]);
const editedPage = new Blob([JSON.stringify([{
  id: "104", channel_id: "101", guild_id: "100", timestamp: "2026-11-27T14:00:00Z", content: "Revised page",
}])]);
discrubPages.files = [repeatedPage, repeatedPage, editedPage];
await discrubPages.dispatch("change");
if (!previewStatus.textContent.includes("3 input rows · 1 additional version · 1 repeated row") ||
    !previewStatus.textContent.includes("1 with conflicting text") ||
    !collectText(byId.get("discord-archive-results")).includes("Revised page") ||
    (collectText(byId.get("discord-archive-results")).match(/Repeated Discrub row/g) || []).length !== 1 ||
    collectText(byId.get("discord-archive-results")).includes("Source removal reported") ||
    byId.get("discord-archive-consent").checked || savedDiscordCalls.length) {
  throw new Error("The Discrub preview should count repeated input before deduplication and wait for fresh consent");
}
await chooseArchive(firstArchivePart, otherArchiveChannel, secondArchivePart, privateArchiveFile);
bundleChannel.value = "100/999";
await bundleChannel.dispatch("change");
byId.get("discord-archive-consent").checked = true;
await byId.get("discord-archive-consent").dispatch("change");
bundleChannel.value = "100/101";
await bundleChannel.dispatch("change");
if (!byId.get("discord-archive-status").textContent.includes("2 JSON parts") ||
    !collectText(byId.get("discord-archive-results")).includes("Unrelated text") ||
    byId.get("discord-archive-consent").checked || !byId.get("btn-save-discord-archive").disabled) {
  throw new Error("Selecting a channel must merge its parts and require fresh retention consent");
}
byId.get("discord-archive-query").value = "Harbor coral";
await byId.get("discord-archive-query").dispatch("input");
const archiveText = collectText(byId.get("discord-archive-results"));
if (!archiveText.includes("Coral forecast") || archiveText.includes("Unrelated text") ||
    previewStatus.textContent.includes("missing here") ||
    !previewStatus.textContent.includes("2 input rows · 0 additional versions · 0 repeated rows") ||
    !previewStatus.textContent.includes("Saving includes messages hidden by this filter")) {
  throw new Error("Discord archive search must filter the view and keep the scope of saving clear");
}
await byId.get("btn-save-discord-archive").click();
if (savedDiscordCalls.length) {
  throw new Error("Preview must not save any source data before retention consent");
}
const archiveConsent = byId.get("discord-archive-consent");
archiveConsent.checked = true;
await archiveConsent.dispatch("change");
archiveStorageFull = true;
await byId.get("btn-save-discord-archive").click();
if (!collectText(byId.get("toast-container")).includes("Archive storage is full. Remove a saved channel and retry.") ||
    !archiveConsent.checked || byId.get("btn-save-discord-archive").disabled) {
  throw new Error("A full archive must explain how to free space and keep the save available for retry");
}
archiveStorageFull = false;
await byId.get("btn-save-discord-archive").click();
if (savedDiscordCalls.length !== 1 || savedDiscordCalls[0].authorized_to_retain !== true ||
    savedDiscordCalls[0].include_change_id !== true ||
    savedDiscordCalls[0].source_json !== undefined ||
    JSON.stringify(savedDiscordCalls[0].source_parts) !==
      JSON.stringify([firstArchivePart, secondArchivePart].map((part) => JSON.stringify(part)))) {
  throw new Error("Saving must send only the two selected-channel parts with explicit consent");
}
if (!previewStatus.textContent.includes("2 new messages, 0 additional versions, 0 already saved") ||
    !previewStatus.textContent.includes("1 new removal report") ||
    !previewStatus.textContent.includes("Resumed 1 observation") || previewStatus.textContent.includes("input rows")) {
  throw new Error("The archive should display the server's import summary after a successful save");
}
const archiveUsage = byId.get("discord-archive-usage");
if (archiveUsage.classList.contains("hidden") || !archiveUsage.textContent.includes("of 64.00 MiB used") ||
    !archiveUsage.textContent.includes("1 of 32 saved channels")) {
  throw new Error("The saved channel list must show the current byte and channel usage");
}
await byId.get("btn-clear-discord-archive").click();
const savedChannelPicker = byId.get("discord-saved-channel");
savedChannelPicker.value = "100/101";
await savedChannelPicker.dispatch("change");
const reopeningArchive = byId.get("btn-open-saved-discord").click();
byId.get("discord-archive-query").value = "Harbor coral";
await byId.get("discord-archive-query").dispatch("input");
await reopeningArchive;
const savedArchiveText = collectText(byId.get("discord-archive-results"));
if (!savedArchiveText.includes("Coral forecast") || savedArchiveText.includes("Unrelated text")) {
  throw new Error("Saved server text must remain searchable after clearing and reopening the view");
}
const replyDetails = findNodes(byId.get("discord-archive-results"), (node) =>
  node.tagName === "SUMMARY" && node.textContent === "Reply in Discord")[0].parentNode;
const replyActions = () => findNodes(replyDetails, (node) => node.tagName === "BUTTON");
const toggleReply = (open) => { replyDetails.open = open; return replyDetails.dispatch("toggle"); };
const replyCheck = (source_removed) => Response.json({
  guild_id: "100", channel_id: "101", focused_message: { message_id: "102" },
  entries: [{ id: "102", text: "Coral forecast", source_removed }],
});
if (archiveOpens.length || replyActions().length || focusedArchiveRequests.length) {
  throw new Error("Opening a saved channel must not check messages or offer an unchecked link");
}
replyCheckFixture = () => replyCheck(true);
await toggleReply(true);
if (replyActions().length || archiveOpens.length) throw new Error("A reported removal must block both link actions");
await toggleReply(false);
replyCheckFixture = null;
const writesBeforeReply = clipboardWrites.length;
await toggleReply(true);
const [savedDiscordReply, copyDiscordReply] = replyActions();
if (savedDiscordReply?.textContent !== "Open in Discord to reply" || copyDiscordReply?.textContent !== "Copy Discord link" ||
    archiveOpens.length || clipboardWrites.length !== writesBeforeReply ||
    JSON.stringify(focusedArchiveRequests.at(-1)) !== JSON.stringify({
      guild_id: "100", channel_id: "101", message_id: "102", context: 0,
    })) throw new Error("Only the current saved row may enable explicit Open and Copy actions");
await savedDiscordReply.click();
if (JSON.stringify(archiveOpens) !== JSON.stringify([["https://discord.com/channels/100/101/102", "_blank", "noopener,noreferrer"]])) {
  throw new Error("Only validated IDs may enter a Discord link, without attachment URLs, text, opener or referrer");
}
navigator.clipboard.writeText = async () => { throw new Error("Clipboard denied"); };
await copyDiscordReply.click();
navigator.clipboard.writeText = writeToClipboard;
const manualDiscordLink = findNodes(replyDetails, (node) => node.tagName === "INPUT")[0];
if (manualDiscordLink?.value !== archiveOpens[0][0]) throw new Error("Clipboard refusal must offer only the checked link");
await toggleReply(false);
if (manualDiscordLink.value) throw new Error("Collapsing the reply must clear the manual link");
let releaseReplyCheck;
replyCheckFixture = () => new Promise((resolve) => { releaseReplyCheck = () => resolve(replyCheck(false)); });
const pendingReply = toggleReply(true);
await waitForUi(() => releaseReplyCheck, "The saved message check should be pending");
await alertsFixturePost("/api/v1/archives/discord", savedDiscordCalls[0]);
await waitForUi(() => !replyDetails.isConnected, "Another import must retire pending reply controls");
releaseReplyCheck();
await pendingReply;
replyCheckFixture = null;
await copyDiscordReply.click();
if (clipboardWrites.length !== writesBeforeReply || replyActions().length ||
    byId.get("discord-archive-query").value !== "Harbor coral") {
  throw new Error("A stale check or button must not expose a link after import, and the search must survive");
}
await byId.get("btn-search-saved-discord").click();
await savedDiscordReply.click();
if (archiveOpens.length !== 1) throw new Error("A stale archive row must not open Discord");
delete window.open;
if (!byId.get("discord-archive-status").textContent.includes("1 match across 1 saved channel") ||
    !collectText(byId.get("discord-archive-results")).includes("Coral forecast")) {
  throw new Error("Search across saved archives must show the matching channel and message");
}
const openFoundMessage = findNodes(byId.get("discord-archive-results"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Open message")[0];
const channelRequestsBeforeHit = archiveOpenCalls.length;
await openFoundMessage.click();
if (!byId.get("discord-archive-status").textContent.includes("#General Archive") ||
    !collectText(byId.get("discord-archive-results")).includes("Coral forecast") ||
    archiveOpenCalls.length !== channelRequestsBeforeHit || focusedArchiveRequests.at(-1)?.message_id !== "102") {
  throw new Error("A search hit must request only its original saved message");
}
const archiveResults = byId.get("discord-archive-results");
const referenceButtons = (root) => findNodes(root, (node) =>
  node.tagName === "BUTTON" && node.textContent === "Open referenced message");
const callsBeforeJump = archiveOpenCalls.length;
await referenceButtons(archiveResults)[0].click();
if (!collectText(archiveResults).includes("Unrelated text") || collectText(archiveResults).includes("Coral forecast") ||
    document.activeElement !== archiveResults.children[0] || archiveOpenCalls.length !== callsBeforeJump ||
    focusedArchiveRequests.at(-1)?.message_id !== "103") {
  throw new Error("A same-channel reference from a focused message must request only its target");
}
if (!collectText(archiveResults).includes("unavailable in saved archives") || referenceButtons(archiveResults).length) {
  throw new Error("An explicit unsaved server must not be resolved to the currently open channel");
}
await byId.get("btn-show-discord-channel").click();
if (!collectText(archiveResults).includes("Coral forecast") || !collectText(archiveResults).includes("Unrelated text") ||
    archiveOpenCalls.length !== callsBeforeJump + 1) {
  throw new Error("Show full channel must leave focused-message mode and clear the filter");
}
byId.get("discord-archive-query").value = "";
const archiveFilters = {
  "discord-search-phrase": "Coral forecast",
  "discord-search-exclude": "cancelled draft",
  "discord-search-channel": "100/101",
  "discord-search-author": "Harbor",
  "discord-search-from": "2026-11-26",
  "discord-search-through": "2026-11-25",
};
for (const [id, value] of Object.entries(archiveFilters)) {
  byId.get(id).value = value;
  await byId.get(id).dispatch("input");
}
byId.get("discord-search-latest").checked = true;
await byId.get("discord-search-latest").dispatch("input");
await byId.get("btn-search-saved-discord").click();
if (archiveSearchCalls.length !== 1 ||
    !byId.get("discord-archive-status").textContent.includes("starting date")) {
  throw new Error("An inverted date range should stay in the client with clear feedback");
}
byId.get("discord-search-through").value = "2026-11-26";
await byId.get("discord-search-through").dispatch("input");
await byId.get("btn-search-saved-discord").click();
const archiveSearch = archiveSearchCalls.at(-1);
if (archiveSearchCalls.length !== 2 || archiveSearch.query || archiveSearch.author !== "Harbor" ||
    archiveSearch.exact_phrase !== "Coral forecast" || archiveSearch.exclude_terms !== "cancelled draft" ||
    archiveSearch.channel?.guild_id !== "100" || archiveSearch.channel?.channel_id !== "101" ||
    archiveSearch.sent_from !== "2026-11-26" || archiveSearch.sent_through !== "2026-11-26" ||
    !archiveSearch.latest_only || !collectText(byId.get("discord-archive-results")).includes("Coral forecast") ||
    collectText(byId.get("discord-archive-results")).includes("Unrelated text")) {
  throw new Error("The filter controls should narrow the saved archive search without requiring text");
}
for (const id of Object.keys(archiveFilters)) {
  byId.get(id).value = "";
  await byId.get(id).dispatch("input");
}
const attachmentFilter = byId.get("discord-search-attachment");
attachmentFilter.value = "MAP";
await attachmentFilter.dispatch("input");
await attachmentFilter.dispatch("keydown", { key: "Enter" });
if (archiveSearchCalls.at(-1).attachment_name !== "MAP" || !collectText(archiveResults).includes("reef-map.png") ||
    collectText(archiveResults).includes("https://example.test")) {
  throw new Error("Filename search must show the matching attachment name as text");
}
attachmentFilter.value = "";
await attachmentFilter.dispatch("input");
const messageLinkFilter = byId.get("discord-search-message");
messageLinkFilter.value = "https://discord.com/channels/100/101/103";
await messageLinkFilter.dispatch("input");
await messageLinkFilter.dispatch("keydown", { key: "Enter" });
if (archiveSearchCalls.at(-1).message_ref !== messageLinkFilter.value ||
    !collectText(archiveResults).includes("Unrelated text") || collectText(archiveResults).includes("Coral forecast")) {
  throw new Error("A message link should find the exact saved result");
}
messageLinkFilter.value = "";
await messageLinkFilter.dispatch("input");
byId.get("discord-archive-query").value = "pagination fixture";
await byId.get("discord-archive-query").dispatch("input");
byId.get("discord-search-author").value = "Harbor";
await byId.get("discord-search-author").dispatch("input");
await byId.get("btn-search-saved-discord").click();
const newestMatches = byId.get("btn-discord-newest-matches");
const olderMatches = byId.get("btn-discord-older-matches");
if (!newestMatches.disabled || olderMatches.disabled || !collectText(archiveResults).includes("Newest result")) {
  throw new Error("The newest page must offer older matches when they exist");
}
await olderMatches.click();
const olderRequest = archiveSearchCalls.at(-1);
if (olderRequest.query !== "pagination fixture" || olderRequest.author !== "Harbor" ||
    olderRequest.before?.message_id !== "102" || olderRequest.before?.channel_id !== "101" ||
    !olderMatches.disabled || newestMatches.disabled || !collectText(archiveResults).includes("Older result") ||
    document.activeElement !== byId.get("discord-archive-status")) {
  throw new Error("Older matches must carry the search criteria and cursor through the final page");
}
await newestMatches.click();
if (archiveSearchCalls.at(-1).before || !collectText(archiveResults).includes("Newest result")) {
  throw new Error("Newest matches must restart the current search");
}
byId.get("discord-archive-query").value = "";
await byId.get("discord-archive-query").dispatch("input");
if (!byId.get("discord-search-pages").classList.contains("hidden")) {
  throw new Error("Editing a search filter must clear the old page controls");
}
byId.get("discord-search-author").value = "";
await byId.get("discord-search-author").dispatch("input");
const thread = {
  ...archive, channel: { id: "105", name: "Weather Thread", type: "GuildPublicThread",
    categoryId: "101", category: "General Archive" },
  messages: [
    { ...archive.messages[0], id: "106", content: "Thread reply", reference: { messageId: "102", channelId: "101" } },
    { ...archive.messages[0], id: "107", content: "Uncaptured parent message",
      reference: { messageId: "999", channelId: "101" } },
  ],
};
await chooseArchive(thread);
archiveConsent.checked = true;
await archiveConsent.dispatch("change");
await byId.get("btn-save-discord-archive").click();
const parentChannel = byId.get("btn-open-discord-parent");
if (parentChannel.classList.contains("hidden")) {
  throw new Error("A saved thread must expose its saved parent channel");
}
const threadRow = (text) => findNodes(archiveResults, (node) =>
  node.tagName === "ARTICLE" && collectText(node).includes(text))[0];
await referenceButtons(threadRow("Uncaptured parent message"))[0].click();
if (!collectText(byId.get("toast-container")).includes("referenced message is unavailable") ||
    !collectText(archiveResults).includes("Thread reply")) {
  throw new Error("A missing target in a saved channel must keep the source view and explain the gap");
}
await referenceButtons(threadRow("Thread reply"))[0].click();
if (focusedArchiveRequests.at(-1)?.channel_id !== "101" || focusedArchiveRequests.at(-1)?.message_id !== "102" ||
    !collectText(archiveResults).includes("Coral forecast") || collectText(archiveResults).includes("Thread reply")) {
  throw new Error("A cross-channel reference must open the matching saved message");
}
savedChannelPicker.value = "100/105";
await savedChannelPicker.dispatch("change");
await byId.get("btn-open-saved-discord").click();
await parentChannel.click();
if (!byId.get("discord-archive-status").textContent.includes("#General Archive") ||
    !collectText(archiveResults).includes("Unrelated text") || !parentChannel.classList.contains("hidden")) {
  throw new Error("Opening a saved thread parent must show the full channel");
}
const snapshotContents = {
  author: "Harbor", timestamp: "2026-11-26T00:00:00Z", text: "Current forecast",
  edited_at: null, reference: null, attachments: [],
};
const channelSnapshot = {
  format: "wobbegong.discord-channel", version: 1,
  archive: {
    guild_id: "100", channel_id: "120", channel_type: "GuildTextChat",
    server: "Fixture server", channel: "From another vault", parent_id: null, parent: null,
    entries: [
      { id: "121", ...snapshotContents, source_removed: true,
        previous_versions: [{ ...snapshotContents, text: "Earlier forecast" }] },
      { id: "118", ...snapshotContents, text: "Older nearby note",
        previous_versions: [{ ...snapshotContents, text: "Earlier revision of nearby note" }] },
      { id: "122", ...snapshotContents, text: "Newer nearby note", previous_versions: [] },
    ],
  },
};
const savedCount = savedDiscordCalls.length;
await chooseArchive(channelSnapshot, firstArchivePart);
if (!byId.get("discord-archive-status").textContent.includes("on its own")) {
  throw new Error("A Wobbegong channel export should be selected on its own");
}
await chooseArchive(channelSnapshot);
await byId.get("btn-save-discord-archive").click();
if (savedDiscordCalls.length !== savedCount || !collectText(archiveResults).includes("Earlier forecast") ||
    !collectText(archiveResults).includes("Source removal reported") || previewStatus.textContent.includes("input rows") ||
    collectText(archiveResults).includes("Erase saved message")) {
  throw new Error("The local snapshot preview must show earlier history and require fresh consent");
}
archiveConsent.checked = true;
await archiveConsent.dispatch("change");
await byId.get("btn-save-discord-archive").click();
const savedSnapshot = savedDiscordCalls.at(-1);
if (savedDiscordCalls.length !== savedCount + 1 || savedSnapshot.authorized_to_retain !== true ||
    savedSnapshot.snapshot?.archive.entries.find(({ id }) => id === "121").previous_versions[0].text !== "Earlier forecast" ||
    savedSnapshot.snapshot.archive.entries.find(({ id }) => id === "121").source_removed !== true ||
    (collectText(archiveResults).match(/Source removal reported/g) || []).length !== 1 ||
    !collectText(archiveResults).includes("Current forecast")) {
  throw new Error("The archive picker must send the selected snapshot and show the saved channel");
}
byId.get("discord-archive-query").value = "historical fixture";
await byId.get("discord-archive-query").dispatch("input");
await byId.get("btn-search-saved-discord").click();
const excerptSelectors = findNodes(archiveResults, (node) => node.tagName === "INPUT" && node.type === "checkbox");
const excerptActions = byId.get("discord-excerpt-actions");
const copyExcerpts = findNodes(excerptActions, (node) =>
  node.tagName === "BUTTON" && node.textContent === "Copy selected excerpts as JSON")[0];
if (excerptSelectors.length !== 2 || !copyExcerpts?.disabled ||
    (collectText(archiveResults).match(/Source removal reported/g) || []).length !== 1) {
  throw new Error("Copying excerpts must require a selection from the displayed results");
}
const clipboardBeforeExcerpts = clipboardWrites.length;
const callsBeforeExcerpts = archiveSearchCalls.length;
const readsBeforeExcerpts = focusedArchiveRequests.length;
excerptSelectors[0].checked = true;
await excerptSelectors[0].dispatch("change");
if (copyExcerpts.disabled || clipboardWrites.length !== clipboardBeforeExcerpts) {
  throw new Error("Selecting an excerpt must only enable explicit copying");
}
await copyExcerpts.click();
const excerpts = JSON.parse(clipboardWrites.at(-1));
const selectedExcerpt = excerpts.excerpts[0];
if (clipboardWrites.length !== clipboardBeforeExcerpts + 1 ||
    excerpts.format !== "wobbegong.discord-search-excerpts" || excerpts.version !== 1 ||
    excerpts.excerpts.length !== 1 || selectedExcerpt.excerpt !== "Earlier forecast" ||
    selectedExcerpt.guild_id !== "100" || selectedExcerpt.channel_id !== "120" ||
    selectedExcerpt.message_id !== "121" || selectedExcerpt.observation_id !== "a".repeat(64) ||
    selectedExcerpt.previous_version !== true || selectedExcerpt.source_removed !== true ||
    clipboardWrites.at(-1).includes("historical fixture") ||
    archiveSearchCalls.length !== callsBeforeExcerpts || focusedArchiveRequests.length !== readsBeforeExcerpts) {
  throw new Error("Copy must use only the selected excerpt and its saved version without opening the message");
}
navigator.clipboard.writeText = async () => { throw new Error("Clipboard access denied"); };
await copyExcerpts.click();
const manualExcerpt = findNodes(excerptActions, (node) =>
  node.getAttribute("aria-label") === "Copy archive excerpts manually")[0];
if (manualExcerpt?.value !== clipboardWrites.at(-1) || document.activeElement !== manualExcerpt) {
  throw new Error("A denied copy must offer the selected JSON for manual copying");
}
let rejectExcerptCopy;
navigator.clipboard.writeText = () => new Promise((_resolve, reject) => { rejectExcerptCopy = reject; });
const pendingExcerptCopy = copyExcerpts.click();
const earlierHit = findNodes(archiveResults, (node) => node.tagName === "BUTTON" && node.textContent === "Open message")[0];
await earlierHit.click();
rejectExcerptCopy(new Error("Clipboard access denied"));
await pendingExcerptCopy;
navigator.clipboard.writeText = writeToClipboard;
if (manualExcerpt.value || findNodes(excerptActions, (node) =>
  node.getAttribute("aria-label") === "Copy archive excerpts manually").length) {
  throw new Error("Leaving the search results must clear manual copies and suppress late clipboard fallbacks");
}
const earlierRow = archiveResults.children[0];
if (!collectText(earlierRow).includes("Matched earlier observed version") ||
    !collectText(earlierRow).includes("Source removal reported") ||
    !collectText(earlierRow).includes("Earlier forecast") || collectText(earlierRow).includes("Current forecast") ||
    !collectText(archiveResults.children[1]).includes("Current forecast") ||
    focusedArchiveRequests.at(-1)?.observation_id !== "a".repeat(64) || document.activeElement !== earlierRow) {
  throw new Error("Opening a historical result must put the matching version first and focus it");
}
const showArchiveContext = byId.get("btn-show-discord-context");
const beforeContext = archiveOpenCalls.length;
if (showArchiveContext.classList.contains("hidden") || showArchiveContext.textContent !== "Show nearby messages") {
  throw new Error("A focused match must offer nearby messages");
}
await showArchiveContext.click();
const withContext = collectText(archiveResults);
if (focusedArchiveRequests.at(-1)?.context !== 5 || focusedArchiveRequests.at(-1)?.observation_id !== "a".repeat(64) ||
    archiveOpenCalls.length !== beforeContext || !withContext.includes("Older nearby note") ||
    !withContext.includes("Newer nearby note") || withContext.includes("Earlier revision of nearby note") ||
    !collectText(document.activeElement).includes("Matched earlier observed version")) {
  throw new Error("The context read must retain the matched version, show nearby latest versions, and focus the match");
}
const eraseNeighbor = findNodes(archiveResults.children[0], (node) =>
  node.tagName === "BUTTON" && node.textContent === "Erase all saved versions")[0];
await eraseNeighbor.click();
if (collectText(archiveResults).includes("Newer nearby note") ||
    !collectText(archiveResults).includes("Earlier forecast") ||
    !collectText(archiveResults).includes("Older nearby note")) {
  throw new Error("Erasing a neighbor must clear it and keep the focused archive context");
}
await showArchiveContext.click();
if (focusedArchiveRequests.at(-1)?.context !== 0 || focusedArchiveRequests.at(-1)?.observation_id !== "a".repeat(64) ||
    collectText(archiveResults).includes("Older nearby note") ||
    !collectText(document.activeElement).includes("Matched earlier observed version")) {
  throw new Error("Returning to one message must keep the exact saved observation and restore focus");
}
const eraseMessage = findNodes(archiveResults.children[1], (node) =>
  node.tagName === "BUTTON" && node.textContent === "Erase all saved versions")[0];
if (!eraseMessage) {
  throw new Error("A saved message must offer explicit erasure of all versions");
}
await eraseMessage.click();
if (collectText(archiveResults).includes("Current forecast") || collectText(archiveResults).includes("Earlier forecast") ||
    !collectText(byId.get("toast-container")).includes("Message erased from this vault.")) {
  throw new Error("Erasure must clear the saved message and its previous version from the open view");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });

await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "coffee";
await byId.get("gif-query").dispatch("input");
const coffeePicks = findNodes(byId.get("gif-results"), (node) => node.tagName === "BUTTON");
if (coffeePicks.length !== 1 || !collectText(coffeePicks[0]).includes("Coffee hug")) {
  throw new Error("Expected a single bundled coffee GIF");
}
await byId.get("gif-query").dispatch("keydown", { key: "ArrowDown" });
if (document.activeElement !== coffeePicks[0]) {
  throw new Error("Arrow Down must move focus to the matching GIF");
}
await waitForUi(() => !byId.get("gif-status").textContent.includes("Searching saved GIFs"),
  "The saved GIF search must finish");
const updatedCoffeePick = byId.get("gif-results").children[0];
if (updatedCoffeePick === coffeePicks[0] || document.activeElement !== updatedCoffeePick) {
  throw new Error("Focus must stay on the bundled GIF as saved results finish loading");
}
await document.activeElement.click();
if (!collectText(byId.get("compose-attachments-list")).includes("gif-coffee.gif") ||
    !collectText(byId.get("compose-attachments-list")).includes("Relay storage limit reached")) {
  throw new Error("The bundled GIF was not staged through the attachment flow");
}
await byId.get("compose-form").dispatch("submit");
await byId.get("btn-open-gifs").click();
const gifResults = byId.get("gif-results");
byId.get("gif-query").value = "unavailable";
await byId.get("gif-query").dispatch("input");
const offlinePreview = findNodes(gifResults, (node) => node.tagName === "BUTTON" && node.textContent === "Preview");
await offlinePreview[0].click();
if (mediaDownloads.at(-1).local_only !== true || mediaDownloads.at(-1).cache_on_disk !== false ||
    !collectText(gifResults).includes("No offline copy")) {
  throw new Error("A shared GIF preview must ask for a local copy only and report a cache miss");
}
byId.get("gif-query").value = "gif-coffee.gif";
await byId.get("gif-query").dispatch("input");
const sharedCoffee = findNodes(gifResults, (node) =>
  node.tagName === "BUTTON" && node.textContent === "gif-coffee.gif");
if (sharedCoffee.length !== 1) {
  throw new Error("Expected the shared GIF in the current DM");
}
await sharedCoffee[0].click();
if (!collectText(byId.get("compose-attachments-list")).includes("gif-coffee.gif")) {
  throw new Error("The existing GIF reference was not staged");
}
await contactButton("navigator").click();
if (!byId.get("compose-attachments-list").classList.contains("hidden")) {
  throw new Error("A GIF reference can only be staged in its original DM");
}
await byId.get("btn-open-gifs").click();
if (collectText(gifResults).includes("gif-coffee.gif")) {
  throw new Error("GIFs from Cara's DM must not appear in another picker");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
await contactButton("cara").click();
await byId.get("compose-form").dispatch("submit");
if (sentAttachments.length !== 2 || sentAttachments[0].blob_cid !== sentAttachments[1].blob_cid ||
    mediaUploads.length !== 1) {
  throw new Error("Sending the shared GIF again must reuse its encrypted reference without uploading");
}
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "Nutation";
await byId.get("gif-query").dispatch("input");
if (commonsRequests.length) {
  throw new Error("Typing in the GIF picker must not contact Commons");
}
await byId.get("btn-search-commons-gifs").click();
const commonsButton = (prefix) => findNodes(gifResults, (node) =>
  node.tagName === "BUTTON" && node.getAttribute("aria-label") === prefix + " Nutation.gif")[0];
if (!commonsButton("Add") || commonsRequests.length !== 1 || !commonsRequests[0].body.user_consented) {
  throw new Error("An explicit Commons search must fetch metadata before any acquisition");
}
await discardPendingCommonsDraft("/api/v1/media/commons/acquire", commonsButton("Add"), async () => {
  byId.get("gif-query").value = "different search";
  await byId.get("gif-query").dispatch("input");
  byId.get("gif-query").value = "Nutation";
  await byId.get("gif-query").dispatch("input");
});
await byId.get("btn-search-commons-gifs").click();
await commonsButton("Add").click();
await byId.get("compose-form").dispatch("submit");
if (commonsRequests.length !== 3 || commonsRequests.at(-1).body.revision !== "7".repeat(40) ||
    sentAttachments.at(-1).commons_source?.license !== "CC0") {
  throw new Error("The selected revision and its provenance must travel with the encrypted attachment");
}
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "Nutation";
await byId.get("gif-query").dispatch("input");
await byId.get("btn-search-commons-gifs").click();
await commonsButton("Reuse").click();
await byId.get("compose-form").dispatch("submit");
if (commonsRequests.filter(({ path }) => path.endsWith("/acquire")).length !== 1 ||
    sentAttachments.at(-1).blob_cid !== sentAttachments.at(-2).blob_cid) {
  throw new Error("Reusing an earlier Commons choice in its DM must not reacquire the file");
}

const gifFileLink = "https://commons.wikimedia.org/wiki/File:Nutation.gif";
const commonsAttach = byId.get("btn-attach-commons-file");
const commonsCheck = byId.get("btn-check-commons-file");
const previousCommonsRequests = commonsRequests.length;
const originalCommonsAttachment = sentAttachments.at(-1);
byId.get("compose-input").value = gifFileLink;
await byId.get("compose-input").dispatch("input");
if (commonsAttach.classList.contains("hidden") || commonsAttach.textContent !== "Reuse from this DM") {
  throw new Error("An earlier attachment from the pasted Commons page must be directly reusable");
}
await commonsAttach.click();
await byId.get("compose-form").dispatch("submit");
if (commonsRequests.length !== previousCommonsRequests ||
    sentAttachments.at(-1).blob_cid !== originalCommonsAttachment.blob_cid) {
  throw new Error("Pasted-link reuse must stage the exact prior ciphertext reference without any Commons request");
}
await contactButton("navigator").click();
byId.get("compose-input").value = gifFileLink;
await byId.get("compose-input").dispatch("input");
if (commonsRequests.length !== previousCommonsRequests || !commonsAttach.classList.contains("hidden") ||
    commonsCheck.textContent !== "Check Commons GIF") {
  throw new Error("Pasting a Commons URL in a different DM must neither fetch nor reuse the old attachment");
}
await commonsCheck.click();
if (commonsRequests.length !== previousCommonsRequests + 1 ||
    commonsRequests.at(-1).path !== "/api/v1/media/commons/preview" ||
    commonsRequests.at(-1).body.url !== gifFileLink || !commonsRequests.at(-1).body.user_consented ||
    commonsAttach.textContent !== "Attach selected version") {
  throw new Error("Checking a pasted Commons GIF URL must request metadata with explicit consent");
}
await discardPendingCommonsDraft("/api/v1/media/commons/acquire", commonsAttach, async () => {
  await contactButton("cara").click();
});
await contactButton("navigator").click();
byId.get("compose-input").value = gifFileLink;
await byId.get("compose-input").dispatch("input");
await commonsCheck.click();
await commonsAttach.click();
if (commonsRequests.length !== previousCommonsRequests + 3 || !commonsRequests.at(-1).path.endsWith("/acquire") ||
    commonsRequests.at(-1).body.revision !== "7".repeat(40)) {
  throw new Error("Only choosing to attach should request the selected revision");
}
await byId.get("compose-form").dispatch("submit");
await contactButton("cara").click();

// Search for a Commons video, reuse a saved revision, and acquire a new one.
const videoPickerProviderCalls = commonsRequests.length;
const mediaQuery = byId.get("gif-query");
const mediaResults = byId.get("gif-results");
const searchCommons = byId.get("btn-search-commons-gifs");
const openverseSearch = byId.get("btn-search-openverse");
const pickVideo = (label) => findNodes(mediaResults,
  (item) => item.tagName === "BUTTON" && item.textContent === label)[0];
const removeVideoDraft = (label) => findNodes(byId.get("compose-attachments-list"),
  (item) => item.tagName === "BUTTON" && item.getAttribute("aria-label") === "Remove " + label + " from draft")[0].click();
await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "small clips";
await mediaQuery.dispatch("input");
if (commonsRequests.length !== videoPickerProviderCalls ||
    byId.get("gif-picker-title").textContent !== "Find a video" ||
    !byId.get("openverse-media-search").classList.contains("hidden") || !openverseSearch.disabled) {
  throw new Error("Opening and typing in the video picker must keep the search local");
}
await searchCommons.click();
if (commonsRequests.at(-1).path !== "/api/v1/media/commons/video/search" ||
    commonsRequests.at(-1).body.user_consented !== true ||
    !collectText(mediaResults).includes("12 s")) {
  throw new Error("The explicit video search must send consent and display useful metadata");
}
await pickVideo("Cached clip").click();
if (commonsRequests.length !== videoPickerProviderCalls + 1) {
  throw new Error("Selecting a saved video revision must look for local copies first");
}
await pickVideo("I have permission. Add copy").click();
if (commonsRequests.length !== videoPickerProviderCalls + 1 ||
    savedCommonsCalls.at(-1).body.expected_revision.revision !== savedCommonsSource.revision ||
    !collectText(byId.get("compose-attachments-list")).includes(savedCommonsAttachment.filename)) {
  throw new Error("The video picker must stage the exact reused revision without reacquiring from Commons");
}
await removeVideoDraft(savedCommonsAttachment.filename);

await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "small clips";
await mediaQuery.dispatch("input");
await searchCommons.click();
await pickVideo("New clip").click();
if (commonsRequests.at(-1).path !== "/api/v1/media/commons/video/acquire" ||
    commonsRequests.at(-1).body.page_id !== 41 || commonsRequests.at(-1).body.revision !== "7".repeat(40) ||
    !collectText(byId.get("compose-attachments-list")).includes("Fixture.webm")) {
  throw new Error("A new video must be acquired from its explicit selected revision");
}
await removeVideoDraft("Fixture.webm");

// Each extra provider page requires an explicit action, including after an empty page.
const moreWikimedia = () => pickVideo("More Wikimedia results");
const beforePagedVideo = commonsRequests.length;
await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "paged video";
await mediaQuery.dispatch("input");
await searchCommons.click();
if (commonsRequests.length !== beforePagedVideo + 1 || commonsRequests.at(-1).body.offset !== 0 ||
    !pickVideo("Cached clip") || pickVideo("New clip") || !moreWikimedia()) {
  throw new Error("A Wikimedia search must show the first page without automatically requesting more");
}
await moreWikimedia().click();
if (commonsRequests.length !== beforePagedVideo + 2 || !pickVideo("Cached clip") || !moreWikimedia() ||
    !byId.get("gif-status").textContent.includes("Try again")) {
  throw new Error("A failed continuation must preserve the displayed page and allow a retry");
}
await moreWikimedia().click();
const retryPage = commonsRequests.at(-1).body;
if (commonsRequests.length !== beforePagedVideo + 3 || retryPage.offset !== 24 ||
    retryPage.query !== "paged video" || retryPage.user_consented !== true ||
    moreWikimedia() || !pickVideo("New clip") ||
    findNodes(mediaResults, (item) => item.tagName === "BUTTON" && item.textContent === "Cached clip").length !== 1) {
  throw new Error("An explicit retry must append new matches without duplicating prior results");
}

const beforePagedGif = commonsRequests.length;
await byId.get("btn-open-gifs").click();
mediaQuery.value = "paged GIF";
await mediaQuery.dispatch("input");
await searchCommons.click();
if (commonsRequests.length !== beforePagedGif + 1 ||
    !byId.get("gif-status").textContent.includes("No new eligible") || !moreWikimedia()) {
  throw new Error("An empty eligible page must still allow the user to get more GIF results");
}
await moreWikimedia().click();
if (commonsRequests.length !== beforePagedGif + 2 || commonsRequests.at(-1).body.offset !== 12 ||
    commonsRequests.at(-1).body.user_consented !== true ||
    !pickVideo(archivedGif.filename) || moreWikimedia()) {
  throw new Error("The continued GIF search must show eligible results from the next page");
}

// A quick provider click must wait for local pagination, even after an empty page.
for (const changeFilter of [true, false]) {
  await byId.get("btn-open-gifs").click();
  mediaQuery.value = "saved first";
  await mediaQuery.dispatch("input");
  const localBefore = savedGifCalls.length;
  const externalBefore = commonsRequests.length;
  finishSavedPage = null;
  const pending = openverseSearch.click();
  await Promise.resolve();
  if (savedGifCalls.length === localBefore) throw new Error("Provider click must flush the pending saved search");
  await waitForUi(() => finishSavedPage, "An empty local page must follow its continuation before provider contact");
  const cursor = savedGifCalls.at(-1).body.after;
  if (cursor?.row_id !== 76 || cursor.index !== 1 || commonsRequests.length !== externalBefore) {
    throw new Error("The provider must wait for the next saved page");
  }
  if (changeFilter) {
    const filter = byId.get("gif-include-relays");
    filter.checked = true;
    await filter.dispatch("change");
  }
  finishSavedPage();
  await pending;
  if (commonsRequests.length !== externalBefore + (changeFilter ? 0 : 1)) {
    throw new Error("Only a still-current provider click may continue after the saved search finishes");
  }
}
const beforeSavedFailure = commonsRequests.length;
mediaQuery.value = "saved unavailable";
await mediaQuery.dispatch("input");
await searchCommons.click();
if (commonsRequests.length !== beforeSavedFailure || !pickVideo("Retry saved search")) {
  throw new Error("A failed local search must offer a retry without sending the query to Wikimedia");
}

const providerBeforeOfflineSearch = commonsRequests.length;
await byId.get("btn-open-commons-videos").click();
const videoOfflineOnly = byId.get("gif-offline-only");
videoOfflineOnly.checked = true;
await videoOfflineOnly.dispatch("change");
mediaQuery.value = "uploaded clip";
await mediaQuery.dispatch("input");
await waitForUi(() => pickVideo("Play saved video"),
  "An uploaded video without Commons provenance must appear in offline search");
await pickVideo("Play saved video").click();
const uploadedPlayer = byId.get("saved-video-player").children[0];
if (uploadedPlayer.src !== "/media/video/" + uploadedVideoEntry.message_id + "/0/local" ||
    commonsRequests.length !== providerBeforeOfflineSearch) {
  throw new Error("An uploaded video should use its original local-only stream");
}
await byId.get("btn-close-saved-video").click();
const sendsBeforeVideoStage = sentAttachments.length;
await pickVideo("Add to draft").click();
if (savedVideoStages.length || !pickVideo("I have permission. Add copy")) {
  throw new Error("Adding a video from another DM must show confirmation before requesting bytes");
}
await pickVideo("I have permission. Add copy").click();
if (savedVideoStages.length !== 1 || savedVideoStages[0].blob_cid !== uploadedVideoEntry.blob_cid ||
    savedVideoStages[0].contact_id !== "WBG0:peer_bob_99" ||
    savedVideoStages[0].user_consented !== true || savedVideoStages[0].allow_relay !== false ||
    !collectText(byId.get("compose-attachments-list")).includes(uploadedVideoEntry.filename) ||
    sentAttachments.length !== sendsBeforeVideoStage || commonsRequests.length !== providerBeforeOfflineSearch) {
  throw new Error("A confirmed cross-DM video must add a local copy without sending or contacting a provider");
}
await removeVideoDraft(uploadedVideoEntry.filename);
await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "uploaded clip";
await mediaQuery.dispatch("input");
await waitForUi(() => pickVideo("Open original message"), "An upload should still link to the original message");
exerciseNavigatorHistory = true;
await pickVideo("Open original message").click();
exerciseNavigatorHistory = false;
if (byId.get("conv-title").textContent !== "navigator" ||
    !document.activeElement?.classList.contains("attachment-card") ||
    !collectText(document.activeElement).includes(uploadedVideoEntry.filename)) {
  throw new Error("Opening an uploaded search result should focus the original attachment");
}
await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "uploaded clip";
await mediaQuery.dispatch("input");
await waitForUi(() => pickVideo("Add to draft"), "The saved video should be reusable in its original DM");
await pickVideo("Add to draft").click();
if (!collectText(byId.get("compose-attachments-list")).includes(uploadedVideoEntry.filename) ||
    savedVideoStages.length !== 1 || sentVideoReferences.length) {
  throw new Error("Staging a video from this DM must avoid copying bytes or sending");
}
await byId.get("compose-form").dispatch("submit");
if (sentVideoReferences.length !== 1 || sentVideoReferences[0].message_id !== uploadedVideoEntry.message_id ||
    sentVideoReferences[0].attachment_index !== 0 || sentVideoReferences[0].blob_cid !== uploadedVideoEntry.blob_cid ||
    sentAttachments.length !== sendsBeforeVideoStage || commonsRequests.length !== providerBeforeOfflineSearch) {
  throw new Error("Sending a video from this DM must submit its saved reference without transferring the video");
}
await contactButton("cara").click();

await byId.get("btn-open-commons-videos").click();
videoOfflineOnly.checked = true;
await videoOfflineOnly.dispatch("change");
mediaQuery.value = "shelf";
await mediaQuery.dispatch("input");
await waitForUi(() => pickVideo(archivedCommonsEntry.filename),
  "The video picker must search older saved revisions without contacting Wikimedia");
if (!byId.get("commons-gif-search").classList.contains("hidden") ||
    savedVideoCalls.at(-1).video_filter.offline_only !== true ||
    commonsRequests.length !== providerBeforeOfflineSearch) {
  throw new Error("Offline video search should only use the vault");
}
const savedVideoPlayer = byId.get("saved-video-player");
const localVideoButton = pickVideo("Play saved video");
await localVideoButton.click();
const localVideo = savedVideoPlayer.children[0];
if (localVideo.src !== "/media/video/" + archivedCommonsEntry.message_id + "/2/local" ||
    localVideo.paused || !byId.get("compose-attachments-list").classList.contains("hidden")) {
  throw new Error("Saved playback should read from the local-only stream and leave the draft alone");
}
const localRetry = byId.get("btn-saved-video-retry");
const localRoute = localVideo.src;
const downloadsBeforeRetry = mediaDownloads.length;
for (const code of [2, 4]) {
  const pausedAt = code === 2 ? 29.5 : 5.75;
  localVideo.currentTime = pausedAt;
  localVideo.playbackRate = 0.75;
  localVideo.pause();
  await localVideo.dispatch("seeked");
  await localVideo.dispatch("pause");
  // A failed source can empty the player before it reports the error.
  localVideo.readyState = 0;
  localVideo.currentTime = 0;
  localVideo.playbackRate = 1;
  await localVideo.dispatch("timeupdate");
  localVideo.src = "";
  localVideo.error = { code };
  await localVideo.dispatch("error");
  if (localVideo.src || localRetry.classList.contains("hidden")) {
    throw new Error("A failed saved stream must wait for an explicit retry");
  }
  await localRetry.click();
  localVideo.error = null;
  localVideo.readyState = 4;
  await localVideo.dispatch("loadedmetadata");
  if (savedVideoPlayer.children[0].src !== localRoute || localVideo.currentTime !== pausedAt ||
      !localVideo.paused || localVideo.playbackRate !== 0.75 || mediaDownloads.length !== downloadsBeforeRetry ||
      commonsRequests.length !== providerBeforeOfflineSearch) {
    throw new Error("A saved retry must keep the paused position and speed without leaving this device");
  }
}
await byId.get("btn-close-saved-video").click();
if (localVideo.src || !localVideo.paused || savedVideoPlayer.children.length ||
    document.activeElement !== localVideoButton) {
  throw new Error("Closing the player should clear the video and return focus");
}
await pickVideo(archivedCommonsEntry.filename).click();
if (!collectText(byId.get("compose-attachments-list")).includes(archivedCommonsEntry.filename)) {
  throw new Error("A saved current-DM video should stage its existing reference");
}
await removeVideoDraft(archivedCommonsEntry.filename);

await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "shelf";
await mediaQuery.dispatch("input");
await waitForUi(() => pickVideo("More videos"), "Saved video search should offer later result pages");
await pickVideo("More videos").click();
await pickVideo(savedCommonsAttachment.filename).click();
await pickVideo("I have permission. Add copy").click();
if (commonsRequests.length !== providerBeforeOfflineSearch ||
    savedCommonsCalls.at(-1).body.allow_relay !== false ||
    !collectText(byId.get("compose-attachments-list")).includes(savedCommonsAttachment.filename)) {
  throw new Error("An authorized cross-DM video copy should stage without a provider or relay request");
}
await removeVideoDraft(savedCommonsAttachment.filename);

await byId.get("btn-open-commons-videos").click();
mediaQuery.value = "relay shelf";
await mediaQuery.dispatch("input");
await waitForUi(() => savedVideoCalls.at(-1).video_filter.query === "relay shelf",
  "The picker should search saved references first");
if (pickVideo("Play from relay")) {
  throw new Error("Relay playback must require the relay candidate filter");
}
const includeVideoRelays = byId.get("gif-include-relays");
includeVideoRelays.checked = true;
await includeVideoRelays.dispatch("change");
await waitForUi(() => pickVideo("Play from relay"), "The opted-in relay result should offer playback");
const saveDmVideos = byId.get("save-dm-videos");
if (saveDmVideos.checked || pickerVideoSaveCalls.length) {
  throw new Error("Offline saving must start disabled and leave saved local playback alone");
}
saveDmVideos.checked = true;
await saveDmVideos.dispatch("change");
await pickVideo("Play from relay").click();
const relayVideo = savedVideoPlayer.children[0];
if (relayVideo.src !== "/media/video/relay-commons-message/0" ||
    commonsRequests.length !== providerBeforeOfflineSearch ||
    pickerVideoSaveCalls.at(-1)?.action !== "start-video-save-if-idle" ||
    pickerVideoSaveCalls.at(-1)?.priorSource ||
    localStore.get(videoPrefA) !== "1") {
  throw new Error("The picker must persist consent and start saving before opening relay playback");
}
const keepPickerVideo = byId.get("btn-saved-video-keep");
const savePickerProgress = byId.get("btn-saved-video-retain");
const pickerStorageNote = byId.get("saved-video-storage-status");
await savePickerProgress.click();
await keepPickerVideo.click();
if (pickerVideoSaveCalls.at(-1).action !== "keep-offline" ||
    pickerVideoSaveCalls.at(-1).body.user_consented !== true ||
    !pickerStorageNote.textContent.includes("media limit")) {
  throw new Error("Keeping a picker clip must request verified storage with consent and display a quota failure");
}
await savePickerProgress.click();
if (pickerVideoSaveCalls.at(-1).action !== "video-save-while-playing" ||
    pickerVideoSaveCalls.at(-1).body.enabled !== true ||
    !pickerStorageNote.textContent.includes("1 of 3") ||
    savePickerProgress.textContent !== "Cancel save as you watch") {
  throw new Error("Save as you watch must show the progress of the current clip");
}
document.hidden = true;
await document.dispatch("visibilitychange");
const readsBeforeHide = pickerStorageReads;
await new Promise(resolve => setTimeout(resolve, 140));
if (pickerStorageReads !== readsBeforeHide || relayVideo.src !== "/media/video/relay-commons-message/0") {
  throw new Error("Hiding the picker must suspend status polling without changing video playback");
}
document.hidden = false;
await document.dispatch("visibilitychange");
await waitForUi(() => pickerStorageReads > readsBeforeHide, "Resume the current save status on return");
await savePickerProgress.click();
if (pickerVideoSaveCalls.at(-1).body.enabled !== false) {
  throw new Error("Cancelling retention must stop saving the current clip");
}
await savePickerProgress.click();
pickerVideoStorage = { ...pickerVideoStorage, available_chunks: 3, save_failure: "quota" };
await waitForUi(() => keepPickerVideo.textContent === "Retry saving offline",
  "Completed stages held by the quota should offer a retry");
await keepPickerVideo.click();
if (pickerVideoSaveCalls.at(-1).action !== "retry-video-save" ||
    !pickerStorageNote.textContent.includes("Available offline") ||
    relayVideo.src !== "/media/video/relay-commons-message/0" ||
    commonsRequests.length !== providerBeforeOfflineSearch ||
    !byId.get("compose-attachments-list").classList.contains("hidden")) {
  throw new Error("Retry should save the staged file without restarting playback or changing the message draft");
}
const pickerSavesBeforeReplay = pickerVideoSaveCalls.length;
await pickVideo("Play saved video").click();
const replayedVideo = savedVideoPlayer.children[0];
if (replayedVideo.src !== "/media/video/relay-commons-message/0/local" || !relayVideo.paused ||
    pickerVideoSaveCalls.length !== pickerSavesBeforeReplay) {
  throw new Error("Once saved, the picker should replay using the local-only stream");
}
saveDmVideos.checked = false;
await saveDmVideos.dispatch("change");
videoOfflineOnly.checked = true;
await videoOfflineOnly.dispatch("change");
if (replayedVideo.src || !replayedVideo.paused || savedVideoPlayer.children.length) {
  throw new Error("Turning on offline mode should clear the video player");
}
await waitForUi(() => pickVideo("Play saved video"), "The stored video should appear in offline-only results");
await byId.get("btn-quota-dismiss").click();
await byId.get("modal-backdrop").click();

const beforeImageSearch = commonsRequests.length;
await byId.get("btn-open-images").click();
mediaQuery.value = "local survey";
videoOfflineOnly.checked = true;
await videoOfflineOnly.dispatch("change");
await waitForUi(() => pickVideo("Add to draft"), "An offline WebP should be available in Images");
if (!savedImageCalls.at(-1)?.offline_only || !searchCommons.disabled || !openverseSearch.disabled ||
    commonsRequests.length !== beforeImageSearch || pickVideo("Play saved video")) {
  throw new Error("Offline Images must search saved stills without contacting a provider");
}
const stillPreview = () => findNodes(gifResults, (node) =>
  node.tagName === "IMG" && node.src?.startsWith("blob:"))[0];
await pickVideo("Preview").click();
if (!stillPreview() || savedImageTransfers.at(-1).body.blob_cid !== uploadedImageEntry.blob_cid ||
    savedImageTransfers.at(-1).body.allow_relay) {
  throw new Error("Previewing an offline image must use the saved reference and a local read");
}
await pickVideo("Add to draft").click();
if (savedImageStages.length || !pickVideo("I have permission. Add copy")) {
  throw new Error("Copying a still image from another DM must require confirmation");
}
await pickVideo("I have permission. Add copy").click();
if (savedImageStages.length !== 1 || savedImageStages[0].blob_cid !== uploadedImageEntry.blob_cid ||
    savedImageStages[0].allow_relay || !savedImageStages[0].user_consented ||
    !collectText(byId.get("compose-attachments-list")).includes(uploadedImageEntry.filename) ||
    commonsRequests.length !== beforeImageSearch) {
  throw new Error("Image reuse must stage the existing local bytes after consent");
}
await findNodes(byId.get("compose-attachments-list"), (node) =>
  node.tagName === "BUTTON" && node.getAttribute("aria-label") === "Remove Local survey.webp from draft")[0].click();
await byId.get("btn-open-images").click();
const transfersBeforeRelayImage = savedImageTransfers.length;
mediaQuery.value = "harbor";
await mediaQuery.dispatch("input");
await waitForUi(() => savedImageCalls.at(-1)?.query === "harbor", "Image search should look in the saved vault");
if (pickVideo("Preview from relay")) {
  throw new Error("A missing image copy must require relay opt-in");
}
const imageRelayFilter = byId.get("gif-include-relays");
imageRelayFilter.checked = true;
await imageRelayFilter.dispatch("change");
await waitForUi(() => pickVideo("Preview from relay"), "The relay image should offer a session preview");
if (savedImageTransfers.length !== transfersBeforeRelayImage) {
  throw new Error("Finding a relay result must leave the file unopened");
}
await pickVideo("Preview from relay").click();
const openedStill = stillPreview();
const relayImageRequest = savedImageTransfers.at(-1).body;
if (!openedStill || !relayImageRequest.allow_relay || !relayImageRequest.user_consented ||
    relayImageRequest.blob_cid !== relayImageEntry.blob_cid ||
    !collectText(gifResults).includes("Open for this session") || relayImageOnDisk) {
  throw new Error("The relay image must preview after consent without saving to disk");
}
const keepStill = pickVideo("Keep offline");
keepStill.focus();
await keepStill.click();
if (stillPreview() !== openedStill || !relayImageOnDisk ||
    savedImageTransfers.length !== transfersBeforeRelayImage + 2 ||
    !savedImageTransfers.at(-1).path.endsWith("/keep-offline") ||
    document.activeElement !== pickVideo("Hide preview") ||
    commonsRequests.length !== beforeImageSearch) {
  throw new Error("Keeping an image offline must preserve the preview and use the saved attachment route");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
if (!revokedObjectUrls.includes(openedStill.src) || stillPreview()) {
  throw new Error("Closing the Images picker must release its preview URL");
}
await byId.get("btn-open-images").click();
mediaQuery.value = "survey photo";
await mediaQuery.dispatch("input");
if (commonsRequests.length !== beforeImageSearch || openverseSearch.disabled ||
    byId.get("openverse-media-search").classList.contains("hidden")) {
  throw new Error("Typing an image search must stay on the device");
}
await searchCommons.click();
if (commonsRequests.at(-1).path !== "/api/v1/media/commons/images/search" ||
    commonsRequests.at(-1).body.provider !== "wikimedia" ||
    !commonsRequests.at(-1).body.user_consented || !pickVideo("Survey photo")) {
  throw new Error("Image search must request Commons with explicit consent and display an eligible result");
}
await openverseSearch.click();
if (commonsRequests.length !== beforeImageSearch + 2 ||
    commonsRequests.at(-1).path !== "/api/v1/media/commons/images/search" ||
    commonsRequests.at(-1).body.provider !== "openverse" ||
    !commonsRequests.at(-1).body.user_consented || commonsRequests.at(-1).body.offset !== 0 ||
    pickVideo("Survey photo") || !pickVideo("More Openverse results")) {
  throw new Error("Openverse images must use their own consented search and pagination");
}
await pickVideo("More Openverse results").click();
if (commonsRequests.length !== beforeImageSearch + 3 ||
    commonsRequests.at(-1).path !== "/api/v1/media/commons/images/search" ||
    commonsRequests.at(-1).body.provider !== "openverse" || commonsRequests.at(-1).body.offset !== 12 ||
    !pickVideo("Survey photo") || !byId.get("gif-status").textContent.includes("verified by Wikimedia Commons")) {
  throw new Error("Openverse image results must use the selected provider's next page");
}
await pickVideo("Survey photo").click();
if (commonsRequests.length !== beforeImageSearch + 4 ||
    commonsRequests.at(-1).path !== "/api/v1/media/commons/jpeg/acquire" ||
    commonsRequests.at(-1).body.revision !== "7".repeat(40) ||
    !collectText(byId.get("compose-attachments-list")).includes("Fixture.jpg")) {
  throw new Error("Selecting the still image must acquire its exact revision through the JPEG route");
}
await findNodes(byId.get("compose-attachments-list"), (node) =>
  node.tagName === "BUTTON" && node.getAttribute("aria-label") === "Remove Fixture.jpg from draft")[0].click();

const beforeArchivedReuse = commonsRequests.length;
const beforeArchivedUploads = mediaUploads.length;
const beforeArchivedLookup = savedCommonsCalls.length;
byId.get("compose-input").value = archivedCommonsUrl;
await byId.get("compose-input").dispatch("input");
await waitForUi(() => !commonsAttach.classList.contains("hidden") &&
  commonsAttach.textContent === "Reuse from this DM", "A Commons link must find older saved messages in the same DM");
if (savedCommonsCalls.length !== beforeArchivedLookup + 1 ||
    savedCommonsCalls.at(-1).body.commons_filter.current_contact_id !== "WBG0:peer_bob_99" ||
    commonsCheck.textContent !== "Check current Commons revision") {
  throw new Error("An older current DM reference must be preferred before searching other conversations");
}
const findAlternate = findNodes(byId.get("commons-file-alternate"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Find another copy")[0];
const alternateReads = () => savedCommonsCalls.slice(beforeArchivedLookup).filter(call =>
  call.path.endsWith("/stage-saved-commons"));
await findAlternate.click();
if (findAlternate.textContent !== "I have permission. Try relay" ||
    alternateReads().length ||
    savedCommonsCalls.at(-1).body.commons_filter.exclude_contact_id !== "WBG0:peer_bob_99" ||
    commonsRequests.length !== beforeArchivedReuse) {
  throw new Error("Find another copy must ignore a different revision and wait for consent before a relay read");
}
await findAlternate.click();
if (findAlternate.textContent !== "Find another copy" || alternateReads().length !== 1 ||
    !alternateReads()[0].path.includes("/other-copy/") || !byId.get("compose-attachments-list").classList.contains("hidden")) {
  throw new Error("A missing alternate must let the user search again without trying the next copy automatically");
}
await findAlternate.click();
if (findAlternate.textContent !== "I have permission. Try relay" || alternateReads().length !== 1 ||
    !savedCommonsCalls.slice(beforeArchivedLookup).some(({ body }) => body.after?.row_id === 81) ||
    commonsRequests.length !== beforeArchivedReuse) {
  throw new Error("A later saved match must wait for fresh permission without contacting Commons");
}
await findAlternate.click();
if (alternateReads().length !== 2 || !alternateReads()[1].path.includes("/older-copy/") ||
    alternateReads().some(({ body }) => body.user_consented !== true || body.allow_relay !== true ||
      body.contact_id !== "WBG0:peer_bob_99" || body.expected_revision?.page_id !== archivedCommonsEntry.commons_source.page_id ||
      body.expected_revision?.revision !== archivedCommonsEntry.commons_source.revision) ||
    !collectText(byId.get("compose-attachments-list")).includes(savedCommonsAttachment.filename) ||
    sentCommonsReferences.length || commonsRequests.length !== beforeArchivedReuse) {
  throw new Error("Consent must stage only the later matching copy without a provider call or send");
}
await removeVideoDraft(savedCommonsAttachment.filename);
if (draftReleaseCalls.at(-1)?.draft_release_token !== "fixture-alternate-release") {
  throw new Error("Removing the alternate must release its fresh draft");
}
await commonsAttach.click();
if (!collectText(byId.get("compose-attachments-list")).includes(archivedCommonsEntry.filename) ||
    sentCommonsReferences.length || !byId.get("compose-commons-file").classList.contains("hidden")) {
  throw new Error("Reusing an archived Commons attachment must stage one reference without sending immediately");
}
await byId.get("compose-form").dispatch("submit");
const [archivedReuse] = sentCommonsReferences;
if (sentCommonsReferences.length !== 1 || archivedReuse.message_id !== archivedCommonsEntry.message_id ||
    archivedReuse.attachment_index !== archivedCommonsEntry.attachment_index ||
    archivedReuse.blob_cid !== archivedCommonsEntry.blob_cid || archivedReuse.url !== archivedCommonsUrl ||
    commonsRequests.length !== beforeArchivedReuse || mediaUploads.length !== beforeArchivedUploads) {
  throw new Error("Sending an archived Commons attachment must reuse its exact reference without an upload or provider request");
}

const beforeArchivedGifSearch = commonsRequests.length;
const beforeArchivedGifLookup = savedCommonsCalls.length;
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "Archived GIF";
await byId.get("gif-query").dispatch("input");
await byId.get("btn-search-commons-gifs").click();
const archivedGifChoice = findNodes(gifResults, (node) =>
  node.tagName === "BUTTON" && node.getAttribute("aria-label") === "Add Archived.gif")[0];
await archivedGifChoice.click();
const archivedGifLookups = savedCommonsCalls.slice(beforeArchivedGifLookup);
if (archivedGifLookups.length !== 2 || archivedGifLookups.some(({ body }) =>
    body.commons_filter.current_contact_id !== "WBG0:peer_bob_99") ||
    archivedGifLookups[1].body.after?.row_id !== archivedGifCursor.row_id ||
    commonsRequests.length !== beforeArchivedGifSearch + 1 ||
    !collectText(byId.get("compose-attachments-list")).includes(archivedGif.filename) ||
    sentCommonsReferences.length !== 1) {
  throw new Error("Choosing a Commons GIF must page through its DM history before reacquiring or sending it");
}
await byId.get("compose-form").dispatch("submit");
const reusedGif = sentCommonsReferences.at(-1);
if (sentCommonsReferences.length !== 2 || reusedGif.message_id !== archivedGif.message_id ||
    reusedGif.attachment_index !== archivedGif.attachment_index || reusedGif.blob_cid !== archivedGif.blob_cid ||
    reusedGif.url !== archivedGif.commons_source.page_url || mediaUploads.length !== beforeArchivedUploads) {
  throw new Error("Choosing a Commons GIF must stage the exact saved revision and reuse its encrypted reference");
}

const beforeOpenverse = commonsRequests.length;
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "categorized GIFs";
await byId.get("gif-query").dispatch("input");
byId.get("gif-offline-only").checked = true;
await byId.get("gif-offline-only").dispatch("change");
await openverseSearch.click();
if (!openverseSearch.disabled || commonsRequests.length !== beforeOpenverse) {
  throw new Error("Offline-only GIF search must never contact Openverse");
}
byId.get("gif-offline-only").checked = false;
await byId.get("gif-offline-only").dispatch("change");
if (openverseSearch.disabled || commonsRequests.length !== beforeOpenverse) {
  throw new Error("Typing and changing the filter must keep the search local");
}
await openverseSearch.click();
if (commonsRequests.length !== beforeOpenverse + 1 ||
    commonsRequests.at(-1).body.provider !== "openverse" || commonsRequests.at(-1).body.offset !== 0 ||
    commonsRequests.at(-1).body.user_consented !== true || !pickVideo("More Openverse results")) {
  throw new Error("The explicit Openverse search must keep its own continuation");
}
await pickVideo("More Openverse results").click();
if (commonsRequests.length !== beforeOpenverse + 2 || commonsRequests.at(-1).body.provider !== "openverse" ||
    commonsRequests.at(-1).body.offset !== 12 || !pickVideo(archivedGif.filename) ||
    !byId.get("gif-status").textContent.includes("verified by Wikimedia Commons")) {
  throw new Error("The next Openverse page must show only verified Wikimedia choices");
}
const openverseUploads = mediaUploads.length;
await pickVideo(archivedGif.filename).click();
if (commonsRequests.length !== beforeOpenverse + 2 || mediaUploads.length !== openverseUploads ||
    !collectText(byId.get("compose-attachments-list")).includes(archivedGif.filename)) {
  throw new Error("An Openverse match should reuse the exact saved Wikimedia revision without reacquiring");
}
await removeVideoDraft(archivedGif.filename);

for (const useRelay of [false, true]) {
  sharedCommonsGifOnDisk = !useRelay;
  const beforeProvider = commonsRequests.length;
  const beforeTransfers = sharedCommonsTransfers.length;
  await byId.get("btn-open-gifs").click();
  byId.get("gif-query").value = "Shared GIF";
  await byId.get("gif-query").dispatch("input");
  byId.get("gif-include-relays").checked = useRelay;
  await byId.get("gif-include-relays").dispatch("change");
  await byId.get("btn-search-commons-gifs").click();
  const choice = findNodes(gifResults, (node) =>
    node.tagName === "BUTTON" && node.getAttribute("aria-label") === "Add Shared.gif")[0];
  await choice.click();
  const reviewAction = useRelay ? "I have permission. Try relay" : "I have permission. Add copy";
  const findAction = (label) => findNodes(gifResults, (node) =>
    node.tagName === "BUTTON" && node.textContent === label)[0];
  if (!findAction(reviewAction) || sharedCommonsTransfers.length !== beforeTransfers ||
      commonsRequests.length !== beforeProvider + 1 ||
      savedCommonsCalls.at(-1).body.commons_filter.include_relay_candidates !== useRelay) {
    throw new Error("Choosing a Commons GIF must offer the exact saved copy and wait for permission");
  }
  await findAction(reviewAction).click();
  const request = sharedCommonsTransfers.at(-1);
  if (sharedCommonsTransfers.length !== beforeTransfers + 1 || request.allow_relay !== useRelay ||
      request.user_consented !== true || request.contact_id !== "WBG0:peer_bob_99" ||
      request.expected_revision.page_id !== sharedCommonsGif.commons_source.page_id ||
      request.expected_revision.revision !== sharedCommonsGif.commons_source.revision ||
      commonsRequests.length !== beforeProvider + 1) {
    throw new Error("The confirmed share must pin the revision and avoid a follow-up provider request");
  }
  if (useRelay) {
    if (!findAction("Find another copy") || !findAction("Check Wikimedia and add") ||
        !byId.get("gif-status").textContent.includes("This copy is unavailable")) {
      throw new Error("An unavailable relay copy must keep the download as a separate choice");
    }
    await findAction("Find another copy").click();
    if (!collectText(gifResults).includes("No other copy found") ||
        sharedCommonsTransfers.length !== beforeTransfers + 1 || commonsRequests.length !== beforeProvider + 1) {
      throw new Error("Exhausting the saved copies must not retry the same relay or contact Wikimedia");
    }
    await globalThis.document.dispatch("keydown", { key: "Escape" });
  } else {
    const draft = byId.get("compose-attachments-list");
    if (!collectText(draft).includes(sharedCommonsGif.filename)) {
      throw new Error("The newly encrypted local copy must appear in the current draft");
    }
    await findNodes(draft, (node) =>
      node.tagName === "BUTTON" && node.getAttribute("aria-label") === "Remove Shared.gif from draft")[0].click();
  }
}

for (const [format, filename] of [["png", "Fixture.png"], ["jpeg", "Fixture.jpg"]]) {
  const before = commonsRequests.length;
  const url = "https://commons.wikimedia.org/wiki/File:" + filename;
  const endpoint = "/api/v1/media/commons/" + format;
  byId.get("compose-input").value = url;
  await byId.get("compose-input").dispatch("input");
  if (commonsRequests.length !== before || commonsCheck.textContent !== "Check Commons image") {
    throw new Error("Pasting a Commons image must offer a consented metadata check without contacting Commons");
  }
  await commonsCheck.click();
  if (commonsRequests.at(-1).path !== endpoint + "/preview" ||
      !commonsRequests.at(-1).body.user_consented || commonsAttach.textContent !== "Attach selected version") {
    throw new Error("Checking a Commons image must preview the matching format with consent");
  }
  await commonsAttach.click();
  if (commonsRequests.length !== before + 2 || commonsRequests.at(-1).path !== endpoint + "/acquire" ||
      !commonsRequests.at(-1).body.user_consented || commonsRequests.at(-1).body.revision !== "7".repeat(40) ||
      !collectText(byId.get("compose-attachments-list")).includes(filename)) {
    throw new Error("Attaching a Commons image must stage the selected revision after separate consent");
  }
  await byId.get("compose-form").dispatch("submit");
  if (sentAttachments.at(-1).mime !== "image/" + format || sentAttachments.at(-1).commons_source.page_url !== url) {
    throw new Error("The Commons image's type and attribution must travel with the DM attachment");
  }
}

const commonsBeforePastedCache = commonsRequests.length;
const sentBeforePastedCache = sentAttachments.length;
byId.get("compose-input").value = savedCommonsUrl;
await byId.get("compose-input").dispatch("input");
for (let attempt = 0; attempt < 10 && commonsAttach.textContent !== "Add saved copy"; attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 30));
}
if (commonsAttach.textContent !== "Add saved copy" || commonsAttach.classList.contains("hidden") ||
    commonsRequests.length !== commonsBeforePastedCache ||
    savedCommonsCalls.at(-1).body.commons_filter.url !== savedCommonsUrl ||
    !savedCommonsCalls.at(-1).body.commons_filter.include_relay_candidates) {
  throw new Error("Pasted Commons video should discover another DM's saved copy locally");
}
await commonsAttach.click();
if (commonsAttach.textContent !== "I have permission. Add copy" ||
    savedCommonsCalls.at(-1).path.endsWith("/stage-saved-commons")) {
  throw new Error("Pasted Commons reuse needs permission before staging");
}
await discardPendingCommonsDraft("/api/v1/messages/saved-commons-message/attachments/1/stage-saved-commons",
  commonsAttach, async () => {
    byId.get("compose-input").value = "";
    await byId.get("compose-input").dispatch("input");
  });
byId.get("compose-input").value = savedCommonsUrl;
await byId.get("compose-input").dispatch("input");
await waitForUi(() => commonsAttach.textContent === "Add saved copy", "The saved Commons link should be reusable again");
await commonsAttach.click();
await commonsAttach.click();
if (!savedCommonsCalls.at(-1).body.user_consented ||
    savedCommonsCalls.at(-1).body.allow_relay !== false ||
    !collectText(byId.get("compose-attachments-list")).includes("cached-clip.webm") ||
    commonsRequests.length !== commonsBeforePastedCache || sentAttachments.length !== sentBeforePastedCache) {
  throw new Error("The saved video should stage a new copy without provider contact or an automatic send");
}
await findNodes(byId.get("compose-attachments-list"), (node) =>
  node.tagName === "BUTTON" && node.classList.contains("banner-close"))[0].click();
byId.get("compose-input").value = relayCommonsUrl;
await byId.get("compose-input").dispatch("input");
for (let attempt = 0; attempt < 10 && commonsAttach.textContent !== "Try relay copy"; attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 30));
}
if (commonsAttach.textContent !== "Try relay copy" ||
    commonsRequests.length !== commonsBeforePastedCache ||
    savedCommonsCalls.at(-1).body.commons_filter.url !== relayCommonsUrl) {
  throw new Error("A saved reference with no local copy should offer relay reuse without provider contact");
}
await commonsAttach.click();
if (commonsAttach.textContent !== "I have permission. Try relay" ||
    savedCommonsCalls.at(-1).path.endsWith("/stage-saved-commons")) {
  throw new Error("A candidate must not fetch bytes until relay reuse is confirmed");
}
await commonsAttach.click();
if (!savedCommonsCalls.at(-1).body.allow_relay || !savedCommonsCalls.at(-1).body.user_consented ||
    !collectText(byId.get("compose-attachments-list")).includes("relay-clip.webm") ||
    commonsRequests.length !== commonsBeforePastedCache || sentAttachments.length !== sentBeforePastedCache) {
  throw new Error("Relay reuse should stage a fresh copy without provider contact or an automatic send");
}
await findNodes(byId.get("compose-attachments-list"), (node) =>
  node.tagName === "BUTTON" && node.classList.contains("banner-close"))[0].click();
byId.get("compose-input").value = "";
await byId.get("compose-input").dispatch("input");

const commonsBeforeSaved = commonsRequests.length;
const beforeSavedSend = sentAttachments.length;
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "lantern";
await byId.get("gif-query").dispatch("input");
const savedControl = (label) => findNodes(gifResults, (node) => node.tagName === "BUTTON" &&
  (node.getAttribute("aria-label") === label || node.textContent === label))[0];
for (let attempt = 0; attempt < 10 && !savedControl("Preview saved saved-lantern.gif"); attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 30));
}
if (!savedControl("Preview saved saved-lantern.gif") ||
    savedGifCalls.at(-1).body.gif_filter.query !== "lantern" ||
    savedGifCalls.at(-1).body.gif_filter.current_contact_id !== "WBG0:peer_bob_99" ||
    commonsRequests.length !== commonsBeforeSaved) {
  throw new Error("Searching the picker must show saved matches without contacting Commons");
}
await savedControl("Preview saved saved-lantern.gif").click();
if (!savedGifCalls.at(-1).path.endsWith("/preview-saved-gif") ||
    !savedControl("Hide preview of saved-lantern.gif")) {
  throw new Error("Saved GIF preview must use the message-scoped local route");
}
await savedControl("Add saved saved-lantern.gif from navigator").click();
const permit = savedControl("I have permission. Add copy");
if (permit.disabled || savedGifCalls.at(-1).path.endsWith("/stage-saved-gif")) {
  throw new Error("A saved GIF must wait for the permission confirmation");
}
await permit.click();
if (!savedGifCalls.at(-1).body.user_consented ||
    savedGifCalls.at(-1).body.allow_relay ||
    !collectText(byId.get("compose-attachments-list")).includes("saved-lantern.gif") ||
    sentAttachments.length !== beforeSavedSend) {
  throw new Error("Confirming a saved GIF must stage its new copy in the draft without sending");
}
const beforeDraftRemoval = draftReleaseCalls.length;
await findNodes(byId.get("compose-attachments-list"), (node) =>
  node.tagName === "BUTTON" && node.classList.contains("banner-close"))[0].click();
if (draftReleaseCalls.length !== beforeDraftRemoval + 1 ||
    draftReleaseCalls.at(-1).blob_cid !== savedGifAttachment.blob_cid ||
    draftReleaseCalls.at(-1).draft_release_token !== "fixture-draft-release" ||
    !byId.get("compose-attachments-list").classList.contains("hidden")) {
  throw new Error("Removing a new draft copy must release its local cleanup protection");
}
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "lantern";
await byId.get("gif-query").dispatch("input");
const offlineGifFilter = byId.get("gif-offline-only");
const includeRelayGifs = byId.get("gif-include-relays");
includeRelayGifs.checked = true;
offlineGifFilter.checked = true;
await offlineGifFilter.dispatch("change");
await waitForUi(() => savedControl("Preview saved saved-lantern.gif"),
  "Offline-only search must show verified local copies");
await byId.get("btn-search-commons-gifs").click();
const offlineQuery = savedGifCalls.at(-1).body.gif_filter;
if (!offlineQuery.offline_only || offlineQuery.include_relay_candidates ||
    savedControl("Add older-lantern.gif from this DM") ||
    !byId.get("gif-relay-filter").classList.contains("hidden") ||
    !byId.get("commons-gif-search").classList.contains("hidden") ||
    commonsRequests.length !== commonsBeforeSaved) {
  throw new Error("Offline-only search must exclude missing copies and provider and relay controls");
}
offlineGifFilter.checked = false;
includeRelayGifs.checked = false;
await offlineGifFilter.dispatch("change");
for (let attempt = 0; attempt < 12 && !savedControl("Add older-lantern.gif from this DM"); attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 30));
}
const transfersBeforeOlderGif = mediaUploads.length;
const olderGif = savedControl("Add older-lantern.gif from this DM");
if (!olderGif) {
  throw new Error("The picker must show matching GIFs outside the loaded timeline");
}
await olderGif.click();
if (!collectText(byId.get("compose-attachments-list")).includes("older-lantern.gif") ||
    sentGifReferences.length || commonsRequests.length !== commonsBeforeSaved) {
  throw new Error("Selecting an older GIF must stage it without contacting a provider or sending");
}
await byId.get("compose-form").dispatch("submit");
if (sentGifReferences.length !== 1 || sentGifReferences[0].message_id !== "older-gif-from-this-dm" ||
    sentGifReferences[0].attachment_index !== 2 || sentGifReferences[0].blob_cid !== "WBG0:older-gif" ||
    mediaUploads.length !== transfersBeforeOlderGif || sentAttachments.length !== beforeSavedSend) {
  throw new Error("Sending an older GIF must send only its scope-checked reference");
}

await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "festival";
await byId.get("gif-query").dispatch("input");
const relayGifFilter = byId.get("gif-include-relays");
const relayGifLabel = "Try relay copy of festival.gif from navigator";
await waitForUi(() => savedGifCalls.at(-1).body.gif_filter?.query === "festival",
  "The initial GIF search must complete");
if (relayGifFilter.checked || savedGifCalls.at(-1).body.gif_filter.include_relay_candidates ||
    savedControl(relayGifLabel) || commonsRequests.length !== commonsBeforeSaved) {
  throw new Error("The GIF picker must start with a local-only search");
}
relayGifFilter.checked = true;
await relayGifFilter.dispatch("change");
await waitForUi(() => savedControl(relayGifLabel), "An opted-in search must display the saved relay candidate");
await savedControl(relayGifLabel).click();
const fetchGif = savedControl("I have permission. Try relay");
if (!fetchGif || fetchGif.disabled || savedGifCalls.at(-1).path.endsWith("/stage-saved-gif") ||
    savedControl("Preview saved festival.gif")) {
  throw new Error("Selecting a candidate must ask before fetching a relay copy");
}
await fetchGif.click();
if (!savedGifCalls.at(-1).body.user_consented || !savedGifCalls.at(-1).body.allow_relay ||
    !collectText(byId.get("compose-attachments-list")).includes("festival.gif") ||
    commonsRequests.length !== commonsBeforeSaved || sentAttachments.length !== beforeSavedSend ||
    relayGifFilter.checked) {
  throw new Error("Relay reuse must stage an attachment, preserve the draft, and reset the picker");
}
await findNodes(byId.get("compose-attachments-list"), (node) =>
  node.tagName === "BUTTON" && node.classList.contains("banner-close"))[0].click();

await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "festival";
await byId.get("gif-query").dispatch("input");
const keepFestival = () => savedControl("Keep festival.gif offline");
const beforeOfflineGif = savedGifCalls.length;
relayGifFilter.checked = true;
await relayGifFilter.dispatch("change");
await waitForUi(keepFestival, "Opting into relay candidates must offer an offline save");
if (savedGifCalls.slice(beforeOfflineGif).some(({ path }) => path !== "/api/v1/media/list-local")) {
  throw new Error("Listing potential GIF copies must not fetch the attachment");
}
const relayFestivalPreview = savedControl("Preview festival.gif from relay");
holdFestivalGifPreview = true;
const startedRelayPreview = savedGifCalls.length;
const pendingRelayPreview = relayFestivalPreview.click();
await waitForUi(() => finishFestivalGifPreview, "The relay preview must start after an explicit click");
await savedControl("More GIFs").click();
if (savedControl("Preview festival.gif from relay")?.getAttribute("aria-disabled") !== "true" ||
    !savedControl("Preview saved older-festival.gif")) {
  throw new Error("Loading an older page must keep the exact pending preview and append new results");
}
// A focusable busy button must still ignore a second request.
await savedControl("Preview festival.gif from relay").click();
holdFestivalGifPreview = false;
finishFestivalGifPreview();
await pendingRelayPreview;
const gifImage = () => findNodes(gifResults, (node) => node.tagName === "IMG" && node.src?.startsWith("blob:"))[0];
const relayGifImage = gifImage();
const relayRequests = savedGifCalls.slice(startedRelayPreview).filter(({ path }) => path.endsWith("/preview-relay-gif"));
if (relayRequests.length !== 1 || relayRequests[0].body.user_consented !== true || !relayGifImage ||
    !savedControl("Hide preview of festival.gif") || !collectText(gifResults).includes("Open for this session") ||
    festivalGifOnDisk || !byId.get("compose-attachments-list").classList.contains("hidden") ||
    commonsRequests.length !== commonsBeforeSaved) {
  throw new Error("A relay GIF preview must be explicit, session-only and independent of draft staging");
}
await keepFestival().click();
const saveFestivalPath = "/api/v1/messages/relay-gif-message/attachments/0/keep-offline";
if (savedGifCalls.at(-1).path !== saveFestivalPath || !savedGifCalls.at(-1).body.user_consented ||
    keepFestival().disabled || !collectText(gifResults).includes("media limit") || festivalGifOnDisk) {
  throw new Error("Quota failure must keep the GIF eligible for an explicit retry");
}
await byId.get("btn-quota-dismiss").click();
festivalGifQuotaFull = false;
keepFestival().focus();
const callsBeforeKeeping = savedGifCalls.length;
await keepFestival().click();
const offlineFestivalHide = savedControl("Hide preview of festival.gif");
if (!offlineFestivalHide || !keepFestival().disabled ||
    document.activeElement !== offlineFestivalHide || gifImage() !== relayGifImage ||
    revokedObjectUrls.includes(relayGifImage.src) || savedGifCalls.length !== callsBeforeKeeping + 1 ||
    !collectText(gifResults).includes("Available offline") ||
    !byId.get("compose-attachments-list").classList.contains("hidden") ||
    commonsRequests.length !== commonsBeforeSaved) {
  throw new Error("Keeping a GIF offline must preserve its preview, focus and status without a second preview request");
}
await offlineFestivalHide.click();
if (!revokedObjectUrls.includes(relayGifImage.src) || gifImage()) {
  throw new Error("Hiding the preview must release its browser copy");
}
await savedControl("Preview saved festival.gif").click();
if (!savedGifCalls.at(-1).path.endsWith("/preview-saved-gif") || !savedControl("Hide preview of festival.gif")) {
  throw new Error("The saved relay GIF must preview from its message-scoped local copy");
}
const previousGifUrl = gifImage().src;
offlineGifFilter.checked = true;
await offlineGifFilter.dispatch("change");
await waitForUi(() => savedControl("Preview saved festival.gif"),
  "The newly saved GIF must appear in the offline-only results");
if (savedControl("Preview festival.gif from relay") || gifImage() || !revokedObjectUrls.includes(previousGifUrl)) {
  throw new Error("Changing the offline filter must clear the prior preview and exclude relay actions");
}
festivalGifOnDisk = false;
await savedControl("Preview saved festival.gif").click();
if (!keepFestival().classList.contains("hidden") || !keepFestival().disabled ||
    !collectText(gifResults).includes("No offline copy on this device.")) {
  throw new Error("Losing a local GIF must never expose relay retrieval in offline-only mode");
}
festivalGifOnDisk = true;
await savedControl("Preview saved festival.gif").click();
const deletedGifUrl = gifImage().src;
const deleteGifSource = await globalThis.fetch(baseUrl + "/api/v1/messages/relay-gif-message/delete", {
  method: "POST", headers: { Cookie: cookieHeader, "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: "{}",
});
if (!deleteGifSource.ok) {
  throw new Error("Could not emit fixture source deletion");
}
await waitForUi(() => revokedObjectUrls.includes(deletedGifUrl) && !gifImage(),
  "Deletion of the source message must revoke its open GIF preview");
await globalThis.document.dispatch("keydown", { key: "Escape" });
if (offlineGifFilter.checked) throw new Error("Closing the GIF picker must reset its offline-only filter");

const mediaInput = byId.get("media-file-input");
const mediaButton = byId.get("btn-attach-media");
const attachmentList = byId.get("compose-attachments-list");
const uploadCount = mediaUploads.length;
const pickerFile = new File(["picker"], "picker-file.txt", { type: "text/plain" });
await mediaButton.click();
await contactButton("navigator").click();
mediaInput.files = [pickerFile];
await mediaInput.dispatch("change");
if (mediaUploads.length !== uploadCount || !attachmentList.classList.contains("hidden")) {
  throw new Error("A file chooser result must stay in its opening conversation");
}
await contactButton("cara").click();
await mediaButton.click();
mediaInput.files = [pickerFile];
await mediaInput.dispatch("change");
const droppedFile = new File(["drop"], "dropped-file.txt", { type: "text/plain" });
await byId.get("compose-dock").dispatch("drop", { dataTransfer: { files: [droppedFile] } });
if (!collectText(attachmentList).includes(pickerFile.name) || !collectText(attachmentList).includes(droppedFile.name) ||
    mediaUploads.slice(uploadCount).some(upload => upload.contact_id !== bobAlertsContact || "channel_id" in upload)) {
  throw new Error("Picked and dropped files must stage in the originating DM");
}
const clipboardFile = new File(["image"], lateImageDraft.attachment.filename, { type: "image/png" });
const pendingPaste = byId.get("compose-input").dispatch("paste", { clipboardData: { files: [clipboardFile] } });
await waitForUi(() => finishManualUpload, "The pasted image upload should be pending");
await contactButton("navigator").click();
const beforeLateRelease = draftReleaseCalls.length;
finishManualUpload();
await pendingPaste;
const releasedUpload = draftReleaseCalls.at(-1);
if (!attachmentList.classList.contains("hidden") || draftReleaseCalls.length !== beforeLateRelease + 1 ||
    releasedUpload.blob_cid !== lateImageDraft.attachment.blob_cid ||
    releasedUpload.draft_release_token !== lateImageDraft.draft_release_token) {
  throw new Error("A late upload must release its draft copy when the user switches DMs");
}
await contactButton("cara").click();
if (collectText(attachmentList).includes(clipboardFile.name) || !collectText(attachmentList).includes(pickerFile.name) ||
    !collectText(attachmentList).includes(droppedFile.name)) {
  throw new Error("Returning to the DM must show its existing attachments and omit the abandoned upload");
}
for (const remove of findNodes(attachmentList, (node) => node.classList?.contains("banner-close"))) {
  await remove.click();
}

const mainComposer = byId.get("compose-input");
const mainForm = byId.get("compose-form");
const replyBanner = byId.get("compose-reply-banner");
const embedPreview = byId.get("compose-embed-preview");
const targetMessage = findNodes(byId.get("message-timeline"), (node) =>
  node.dataset?.messageId === "seed-read-msg-1")[0];
await findNodes(targetMessage, (node) => node.tagName === "BUTTON" && node.textContent === "Reply")[0].click();
mainComposer.value = delayedDraftText;
await mainComposer.dispatch("input");
await byId.get("btn-consent-compose-unfurl").click();
await waitForUi(() => !embedPreview.classList.contains("hidden"), "Cara's preview should stage with explicit consent");
await contactButton("navigator").click();
if (mainComposer.value || !replyBanner.classList.contains("hidden") || !embedPreview.classList.contains("hidden")) {
  throw new Error("A conversation switch must hide the other DM's text, reply, and preview");
}
mainComposer.value = "Unsent text for Navigator";
await mainComposer.dispatch("input");
await contactButton("cara").click();
if (mainComposer.value !== delayedDraftText || replyBanner.classList.contains("hidden") ||
    embedPreview.classList.contains("hidden")) {
  throw new Error("Returning to a conversation must restore the same draft and its context");
}
const pendingDraft = mainForm.dispatch("submit");
await waitForUi(() => finishDraftSend, "Cara's send should remain in flight");
await mainForm.dispatch("submit");
if (!byId.get("btn-send-message").disabled || scopedDraftSends.length !== 1 ||
    scopedDraftSends[0].body.reply_to_id !== "seed-read-msg-1" ||
    !scopedDraftSends[0].body.embed || scopedDraftSends[0].path !== "/api/v1/dms/WBG0%3Apeer_bob_99/send-once") {
  throw new Error("One pending request must carry the original draft and only its recipient, reply and preview");
}
mainComposer.value = "New text for Cara";
await mainComposer.dispatch("input");
await contactButton("navigator").click();
if (byId.get("btn-send-message").disabled) {
  throw new Error("Another conversation must remain available while Cara's send is pending");
}
finishDraftSend();
await pendingDraft;
if (mainComposer.value !== "Unsent text for Navigator") {
  throw new Error("A late send response must not erase another conversation's draft");
}
mainComposer.value = "";
await mainComposer.dispatch("input");
await contactButton("cara").click();
if (mainComposer.value !== "New text for Cara" || !replyBanner.classList.contains("hidden") ||
    !embedPreview.classList.contains("hidden")) {
  throw new Error("A successful send must consume its reply and preview and preserve newer text");
}
mainComposer.value = "";
await mainComposer.dispatch("input");

mainComposer.value = uncertainDmText;
await mainComposer.dispatch("input");
await mainForm.dispatch("submit");
if (!committedDmResponse?.message?.message_id || mainComposer.value !== uncertainDmText ||
    !collectText(byId.get("toast-container")).includes("Send this draft unchanged to retry the same DM")) {
  throw new Error("A lost send response must preserve the draft and explain how to retry");
}
await mainForm.dispatch("submit");
if (mainComposer.value || uncertainDmOperations.length !== 2 || !/^[0-9a-f]{32}$/.test(uncertainDmOperations[0]) ||
    uncertainDmOperations[0] !== uncertainDmOperations[1]) {
  throw new Error("Retrying the unchanged draft must reuse the original local send operation");
}

const videoRequests = () => mediaDownloads.filter(({ attachment }) => attachment.mime === "video/webm");
const attachmentCard = (name) => findNodes(byId.get("message-timeline"), (node) =>
  node.classList?.contains("attachment-card") && collectText(node).includes(name))[0];
const gifRequests = (name = "unavailable.gif") =>
  mediaDownloads.filter(({ attachment }) => attachment.filename === name);
const gifButton = (label, name = "unavailable.gif") => findNodes(attachmentCard(name), (node) =>
  node.tagName === "BUTTON" && node.textContent === label)[0];
if (!gifRequests().length || gifRequests().some((request) => !request.local_only)) {
  throw new Error("Browsing and previewing the received GIF must only check the local copy");
}
if (attachmentRelayChecks.length) {
  throw new Error("Browsing the conversation must not probe attachment replicas");
}
const downloadsBeforeRelayCheck = mediaDownloads.length;
await gifButton("Check relay copies").click();
const gifRelayNote = collectText(byId.get("toast-container"));
const gifRelayDetails = findNodes(attachmentCard("unavailable.gif"), (node) =>
  node.getAttribute?.("aria-label") === "Last relay check")[0];
if (attachmentRelayChecks.length !== 1 || attachmentRelayChecks[0].method !== "POST" ||
    attachmentRelayChecks[0].path !== "/api/v1/messages/seed-read-msg-1/attachments/0/check-relays" ||
    !attachmentRelayChecks[0].body.include_details || !gifRelayDetails ||
    !collectText(gifRelayDetails.children[0]).includes(restoreRelaySpec.split("#")[0]) ||
    !collectText(gifRelayDetails.children[0]).includes("Unchecked") ||
    !collectText(gifRelayDetails.children[1]).includes("standby.thedead.dog:8080") ||
    !collectText(gifRelayDetails.children[1]).includes("Reported expired") ||
    !gifRelayNote.includes("expired copy") || !gifRelayNote.includes("could not be checked") ||
    mediaDownloads.length !== downloadsBeforeRelayCheck) {
  throw new Error("Checking a received GIF must report relay availability without downloading it");
}
const quotaNotice = byId.get("media-quota-notice");
await gifButton("Open and keep offline").click();
const firstGifTransfer = gifRequests().filter((request) => !request.local_only);
if (firstGifTransfer.length !== 1 || firstGifTransfer[0].cache_on_disk !== true ||
    quotaNotice.classList.contains("hidden") ||
    !byId.get("media-quota-message").textContent.includes("Opened for this session") ||
    !collectText(attachmentCard("unavailable.gif")).includes("Open for this session")) {
  throw new Error("The first open must request offline storage once and keep playback on a quota failure");
}
await byId.get("btn-quota-dismiss").click();
offlineCacheFailure = "disk_full";
await gifButton("Keep offline").click();
if (quotaNotice.classList.contains("hidden") ||
    !byId.get("media-quota-message").textContent.includes("out of disk space")) {
  throw new Error("A full device must not suggest raising the media limit");
}
await byId.get("btn-quota-dismiss").click();
offlineCacheFailure = "storage";
await gifButton("Keep offline").click();
if (!quotaNotice.classList.contains("hidden") ||
    !collectText(byId.get("toast-container")).includes("offline copy could not be saved")) {
  throw new Error("A storage error with another cause must not claim a quota failure");
}
await gifButton("Keep offline").click();
if (gifRequests().at(-1).cache_on_disk !== true ||
    !collectText(attachmentCard("unavailable.gif")).includes("Available offline on this device")) {
  throw new Error("Keeping the received GIF must explicitly request an offline copy");
}
const preferOffline = byId.get("cache-downloaded-media");
preferOffline.checked = true;
await preferOffline.dispatch("change");
const misleadingGifName = "../preview.gif.exe";
if (!gifButton("Open and keep offline", misleadingGifName).className.includes("btn-primary")) {
  throw new Error("The offline preference must highlight the offline action");
}
await gifButton("Open for this session", misleadingGifName).click();
const sessionGifTransfers = gifRequests(misleadingGifName).filter((request) => !request.local_only);
if (sessionGifTransfers.length !== 1 || sessionGifTransfers[0].cache_on_disk !== false ||
    !collectText(attachmentCard(misleadingGifName)).includes("Open for this session")) {
  throw new Error("Choosing a session-only GIF must skip disk storage even when the offline action is highlighted");
}
const imageSaveLink = byId.get("lightbox-download");
for (const [original, safe] of [["unavailable.gif", "unavailable.gif"], [misleadingGifName, "image.gif"]]) {
  const card = attachmentCard(original);
  const cardLink = findNodes(card, node => node.tagName === "A" && node.download)[0];
  await findNodes(card, node => node.classList?.contains("attachment-zoom"))[0].click();
  if (imageSaveLink.classList.contains("hidden") || imageSaveLink.download !== safe ||
      cardLink?.download !== safe || cardLink.href !== imageSaveLink.href ||
      !imageSaveLink.href?.startsWith("blob:") || imageSaveLink.href !== byId.get("lightbox-img").src) {
    throw new Error("Card and preview must suggest a safe name for the same original image");
  }
  await byId.get("btn-close-lightbox").click();
}
preferOffline.checked = false;
await preferOffline.dispatch("change");
if (videoRequests().length || videoCopyStatusCalls.length) {
  throw new Error("Browsing the DM must not open attached video or check its local copy");
}
{
  const card = attachmentCard("full-only.mp4");
  const requests = () => mediaDownloads.filter(({ attachment }) => attachment.mime === "video/x-msvideo");
  const button = label => findNodes(card, node => node.tagName === "BUTTON" && node.textContent === label)[0];
  const open = button("Open full video for this session (3 B)");
  if (!/may not play/i.test(collectText(card)) || !open || !button("Open full video and keep offline (3 B)") ||
      requests().length || /may not play/i.test(collectText(attachmentCard("session.webm")))) {
    throw new Error("Warn about an unsupported video and disclose full transfer sizes before fetching it");
  }
  await open.click();
  if (requests().length !== 1 || requests()[0].cache_on_disk !== false ||
      !collectText(attachmentCard("full-only.mp4")).includes("Open for this session")) {
    throw new Error("Opening a full video for this session should fetch it once without saving it");
  }
}
const openSession = findNodes(attachmentCard("session.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Open video for this session")[0];
await openSession.click();
const sessionPlayer = byId.get("watch-video");
if (videoRequests().length || sessionPlayer.src !== "/media/video/seed-read-msg-1/1") {
  throw new Error("Session playback must use the message-scoped range route without a full preview request");
}
await sessionPlayer.dispatch("loadedmetadata");
const videoCopyNote = byId.get("watch-copy-status");
const keepOffline = byId.get("btn-watch-save-offline");
const checkVideoRelays = byId.get("btn-watch-check-relays");
if (videoCopyStatusCalls[0] !== "/api/v1/messages/seed-read-msg-1/attachments/1/video-copy-status" ||
    !videoCopyNote.textContent.includes("1 of 2 parts") || keepOffline.classList.contains("hidden")) {
  throw new Error("The player should show a partial local copy without downloading the video");
}
if (videoRelayChecks.length || checkVideoRelays.classList.contains("hidden")) {
  throw new Error("Reporting a partial local copy should offer a relay check without starting one");
}
{
  const details = byId.get("watch-playback-details");
  const stats = byId.get("watch-playback-stats");
  let samples = 0;
  sessionPlayer.videoWidth = 1280;
  sessionPlayer.videoHeight = 720;
  sessionPlayer.getVideoPlaybackQuality = () => {
    samples++;
    return { totalVideoFrames: 312, droppedVideoFrames: 4 };
  };
  await sessionPlayer.dispatch("resize");
  if (samples || stats.textContent) throw new Error("Collapsed playback details must stay idle");
  details.open = true;
  await details.dispatch("toggle");
  document.hidden = true;
  await sessionPlayer.dispatch("resize");
  document.hidden = false;
  if (samples !== 1 || !["1280 × 720", "Total frames 312", "Dropped frames 4"].every(s => stats.textContent.includes(s))) {
    throw new Error("Read the player's actual dimensions and frame counts only while visible");
  }
  delete sessionPlayer.getVideoPlaybackQuality;
  await sessionPlayer.dispatch("resize");
  if (!stats.textContent.includes("Frame counts unavailable") || !stats.textContent.includes("1280 × 720") ||
      videoRelayChecks.length || videoRequests().length) {
    throw new Error("Missing browser counters must leave resolution visible without fetching anything");
  }
  delete sessionPlayer.videoWidth;
  delete sessionPlayer.videoHeight;
}
{
  const streamNote = byId.get("watch-stream-status");
  const retry = byId.get("btn-watch-retry-stream");
  const full = byId.get("btn-watch-open-full");
  const route = sessionPlayer.src;
  videoStallTimeouts = new Map();
  sessionPlayer.currentTime = 17.25;
  sessionPlayer.playbackRate = 1.5;
  await sessionPlayer.play();
  sessionPlayer.readyState = 2;
  await sessionPlayer.dispatch("waiting");
  if (videoStallTimeouts.size !== 1 || !retry.classList.contains("hidden")) {
    throw new Error("Brief buffering must wait before offering a stream retry");
  }
  sessionPlayer.readyState = 4;
  await sessionPlayer.dispatch("playing");
  if (videoStallTimeouts.size || !retry.classList.contains("hidden")) {
    throw new Error("Resumed playback must cancel the stall notice");
  }
  sessionPlayer.readyState = 2;
  await sessionPlayer.dispatch("stalled");
  const [showStall] = videoStallTimeouts.values();
  if (!showStall) throw new Error("A stalled stream should start the grace period");
  showStall();
  videoStallTimeouts = null;
  if (!streamNote.textContent || retry.classList.contains("hidden") || full.classList.contains("hidden") ||
      videoRequests().length) {
    throw new Error("A sustained stall should offer retry and a separate full-file choice without fetching it");
  }
  await retry.click();
  if (byId.get("watch-playback-details").open || byId.get("watch-playback-stats").textContent) {
    throw new Error("Reloading a source must clear its playback details");
  }
  // Simulate a browser resetting playback as it reloads the range source.
  sessionPlayer.currentTime = 0;
  sessionPlayer.playbackRate = 1;
  sessionPlayer.pause();
  sessionPlayer.readyState = 4;
  await sessionPlayer.dispatch("loadedmetadata");
  if (sessionPlayer.src !== route || sessionPlayer.currentTime !== 17.25 || sessionPlayer.playbackRate !== 1.5 ||
      sessionPlayer.paused || videoRequests().length || !retry.classList.contains("hidden")) {
    throw new Error("Stream retry must resume the same range, position and speed without a full download");
  }
  sessionPlayer.currentTime = 22.75;
  await sessionPlayer.dispatch("timeupdate");
  sessionPlayer.readyState = 0;
  sessionPlayer.currentTime = 0;
  sessionPlayer.playbackRate = 1;
  sessionPlayer.pause();
  await sessionPlayer.dispatch("pause");
  sessionPlayer.error = { code: 3 };
  await sessionPlayer.dispatch("error");
  if (!/decode/i.test(streamNote.textContent) || !retry.classList.contains("hidden") || videoRequests().length) {
    throw new Error("A decode error must explain the problem without retrying the stream or downloading the file");
  }
  sessionPlayer.src = "";
  sessionPlayer.error = { code: 4 };
  await sessionPlayer.dispatch("error");
  if (!/format|codec/i.test(streamNote.textContent) || !streamNote.textContent.includes("0:22") ||
      retry.classList.contains("hidden") || sessionPlayer.src ||
      full.classList.contains("hidden") || full.textContent !== "Fetch full file (3 B)" || videoRequests().length) {
    throw new Error("An ambiguous source error must offer a retry and a separate sized download without starting either");
  }
  await retry.click();
  sessionPlayer.error = null;
  sessionPlayer.readyState = 4;
  await sessionPlayer.dispatch("loadedmetadata");
  if (sessionPlayer.src !== route || sessionPlayer.currentTime !== 22.75 || sessionPlayer.paused ||
      sessionPlayer.playbackRate !== 1.5 || !retry.classList.contains("hidden") ||
      !full.classList.contains("hidden") || videoRequests().length) {
    throw new Error("Retry after a source reset must resume the original range, time and speed");
  }
  sessionPlayer.pause();
  sessionPlayer.currentTime = 0;
  sessionPlayer.playbackRate = 1;
}
await checkVideoRelays.click();
const relayCopyNote = byId.get("watch-relay-status");
const watchRelayDetails = byId.get("watch-relay-details");
if (videoRelayChecks[0]?.path !== "/api/v1/messages/seed-read-msg-1/attachments/1/check-video-relays" ||
    videoRelayChecks[0].method !== "POST" || !videoRelayChecks[0].body.include_details ||
    !collectText(watchRelayDetails).includes("standby.thedead.dog:8080") ||
    !relayCopyNote.textContent.includes("expired copy") ||
    !relayCopyNote.textContent.includes("could not be checked") || videoRequests().length) {
  throw new Error("An explicit relay check should report expiry and unanswered peers without a download");
}
const relayDeadline = Date.now() + 86400000;
const statedDate = new Date(relayDeadline).toLocaleString();
const sharedHostText = "Copies there can fail together";
const reportedCopy = (address, key) => ({ relay_spec: address + "#" + key.repeat(43), status: "complete" });
for (const [first, second, key, shared] of [
  ["ROUTER.test.:8080", "router.test:19410", "b", true],
  ["[2001:0db8:0:0:0:0:0:1]:8080", "[2001:db8::1]:19410", "b", true],
  ["192.0.2.4:8080", "[::ffff:c000:204]:19410", "b", true],
  ["router.test:8080", "router.test:19410", "a", false],
  ["router.test:8080", "other.router.test:8080", "b", false],
  ["192.0.2.4:8080", "[::ffff:192.0.2.5]:19410", "b", false],
]) {
  nextRelayCheck = { complete: 2, unchecked: 1, relays: [
    reportedCopy(first, "a"), reportedCopy(second, key), { ...reportedCopy(first, "c"), status: "unchecked" },
  ] };
  await checkVideoRelays.click();
  if (relayCopyNote.textContent.includes(sharedHostText) !== shared ||
      !relayCopyNote.textContent.includes("2 relays report complete copies") ||
      !relayCopyNote.textContent.includes("Expiry unknown") || relayCopyNote.textContent.includes(first) ||
      relayCopyNote.textContent.includes("a".repeat(43)) || videoRequests().length || relayRestoreCalls.length) {
    throw new Error("Shared-host advice must require complete reports from distinct keys and preserve counts and privacy");
  }
}
nextRelayCheck = { complete: 1, unchecked: 1, earliest_relay_expiry_ms: relayDeadline, relays: [
  { relay_spec: restoreRelaySpec, status: "complete", expires_at_ms: relayDeadline, draining: true },
  { relay_spec: handoffDestinationSpec, status: "unchecked", expires_at_ms: relayDeadline - 3600000 },
] };
await checkVideoRelays.click();
if (!relayCopyNote.textContent.includes("Earliest reported expiry " + statedDate) ||
    !relayCopyNote.textContent.includes("winding down") || !relayCopyNote.textContent.includes("disappear sooner") ||
    !relayCopyNote.textContent.includes("Keep offline or copy to another relay") ||
    !collectText(watchRelayDetails.children[0]).includes("Router winding down") ||
    collectText(watchRelayDetails.children[1]).includes("winding down") ||
    !collectText(watchRelayDetails.children[0]).includes("Reported expiry " + statedDate) ||
    collectText(watchRelayDetails.children[1]).includes("expiry") || videoRequests().length) {
  throw new Error("Watch must identify a withdrawing router while retaining the reported expiry");
}
nextRelayCheck = { complete: 1, earliest_relay_expiry_ms: -1, relays: [
  { relay_spec: restoreRelaySpec, status: "complete", expires_at_ms: Number.MAX_SAFE_INTEGER, draining: false },
] };
await checkVideoRelays.click();
if (!relayCopyNote.textContent.includes("Expiry unknown") || relayCopyNote.textContent.includes(statedDate) ||
    relayCopyNote.textContent.includes("winding down") || collectText(watchRelayDetails).includes("winding down") ||
    !collectText(watchRelayDetails).includes("Expiry unknown") || videoRequests().length ||
    relayRestoreCalls.length || relayScheduleCalls.length) {
  throw new Error("An invalid date must clear the earlier deadline without starting a transfer or repair");
}
await checkVideoRelays.click();
if (!relayCopyNote.textContent.includes("expired copy") || relayCopyNote.textContent.includes("Expiry unknown")) {
  throw new Error("A later check with no complete copies must replace the earlier expiry advice");
}
const saveWatchVideo = byId.get("btn-watch-save-progress");
if (videoRetentionCalls.length || saveWatchVideo.classList.contains("hidden")) {
  throw new Error("Saving while watching must be offered without starting implicitly");
}
await saveWatchVideo.click();
if (videoRetentionCalls[0]?.path !== "/api/v1/messages/seed-read-msg-1/attachments/1/video-save-while-playing" ||
    !videoRetentionCalls[0]?.body.enabled || !videoCopyNote.textContent.includes("Saving as you watch") ||
    videoRequests().length || sessionPlayer.src !== "/media/video/seed-read-msg-1/1") {
  throw new Error("Save as you watch must opt into caching without opening a second stream");
}
videoCopyStatus = { saved_chunks: 0, available_chunks: 2, total_chunks: 2, saving_while_playing: true, save_failure: "quota" };
await sessionPlayer.dispatch("progress");
if (!videoCopyNote.textContent.includes("media limit") ||
    keepOffline.textContent !== "Retry saving offline") {
  throw new Error("Playback must explain that the completed session copy could not fit");
}
await keepOffline.click();
if (videoSaveRetries[0]?.path !== "/api/v1/messages/seed-read-msg-1/attachments/1/retry-video-save" ||
    videoSaveRetries[0].method !== "POST" || keepOffline.textContent !== "Retry saving offline" ||
    videoRequests().length) {
  throw new Error("Retrying a full quota must keep the staged copy and avoid downloading it again");
}
await saveWatchVideo.click();
if (videoRetentionCalls[1]?.body.enabled !== false || saveWatchVideo.textContent !== "Save as you watch") {
  throw new Error("The user must be able to cancel staging");
}
videoCopyStatus = { saved_chunks: 0, available_chunks: 2, total_chunks: 2 };
await sessionPlayer.dispatch("seeked");
if (!videoCopyNote.textContent.includes("available for this session") || keepOffline.classList.contains("hidden")) {
  throw new Error("A complete session copy still needs a choice to save it offline");
}
if (!checkVideoRelays.classList.contains("hidden") || !relayCopyNote.classList.contains("hidden")) {
  throw new Error("A complete session copy should hide the relay check and its earlier status");
}
videoCopyStatus = { saved_chunks: 0, available_chunks: 2, total_chunks: 2, saving_while_playing: true, save_failure: "quota" };
await sessionPlayer.dispatch("seeked");
retryVideoSaveFits = true;
const sourceBeforeRetry = sessionPlayer.src;
sessionPlayer.currentTime = 12;
await keepOffline.click();
if (!videoCopyNote.textContent.includes("Available offline on this device") ||
    !keepOffline.classList.contains("hidden") || videoSaveRetries.length !== 2 ||
    videoRequests().length || sessionPlayer.src !== sourceBeforeRetry || sessionPlayer.currentTime !== 12) {
  throw new Error("Saving the staged video must preserve playback and avoid a second download");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
videoCopyStatus = { saved_chunks: 0, available_chunks: 1, total_chunks: 2 };
for (const [index, name, mime, safeName] of [
  [6, "camera.MOV", "video/quicktime", "camera.MOV"],
  [7, "episode.m4v", "video/x-m4v", "episode.m4v"],
  [8, "film.mkv", "video/x-matroska", "film.mkv"],
  [9, "archive.exe", "video/matroska", "video.mkv"],
]) {
  const card = attachmentCard(name);
  const action = label => findNodes(card, n => n.tagName === "BUTTON" && n.textContent === label)[0];
  const requests = () => mediaDownloads.filter(({ attachment }) => attachment.filename === name);
  const before = [videoRetentionCalls.length, videoRelayChecks.length, savedDownloadNames.length];
  if (!action("Open video for this session") || requests().length || /fetches the whole video/i.test(collectText(card)) ||
      (mime === "video/quicktime" && !/may not play/i.test(collectText(card)))) {
    throw new Error("Declared range formats need a playback choice and the browser's compatibility warning");
  }
  await action("Open video for this session").click();
  if (sessionPlayer.src !== "/media/video/seed-read-msg-1/" + index || requests().length ||
      !isDeepStrictEqual(before, [videoRetentionCalls.length, videoRelayChecks.length, savedDownloadNames.length])) {
    throw new Error("Range playback must not download a full video, request retention or probe relays");
  }
  await document.dispatch("keydown", { key: "Escape" });
  await action("Download original").click();
  if (requests().length !== 1 || requests()[0].cache_on_disk !== false || requests()[0].attachment.mime !== mime ||
      savedDownloadNames.length !== before[2] + 1 || savedDownloadNames.at(-1) !== safeName) {
    throw new Error("Explicit export must preserve " + mime + " and suggest a safe filename");
  }
}
const saveFromAttachment = findNodes(attachmentCard("session.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Save as you watch")[0];
await saveFromAttachment.click();
if (videoRetentionCalls.at(-1)?.body.enabled !== true ||
    videoRetentionCalls.at(-1)?.priorSource === "/media/video/seed-read-msg-1/1" ||
    sessionPlayer.src !== "/media/video/seed-read-msg-1/1" ||
    !videoCopyNote.textContent.includes("Saving as you watch") || videoRequests().length) {
  throw new Error("Starting from the attachment card must enable saving before requesting ranges");
}
sessionPlayer.error = { code: 2 };
await sessionPlayer.dispatch("error");
if (byId.get("btn-watch-retry-stream").classList.contains("hidden") ||
    byId.get("btn-watch-open-full").classList.contains("hidden") || videoRequests().length) {
  throw new Error("Network errors must offer a retry without opening the complete file automatically");
}
sessionPlayer.error = null;
await byId.get("btn-watch-open-full").click();
if (!sessionPlayer.src.startsWith("blob:") || videoRequests().at(-1).cache_on_disk !== false ||
    !byId.get("btn-watch-open-full").classList.contains("hidden") ||
    !videoCopyNote.textContent.includes("media limit") || keepOffline.textContent !== "Retry saving offline") {
  throw new Error("The full-file fallback must refresh the active offline save and show a quota retry");
}
const fullFileSource = sessionPlayer.src;
retryVideoSaveFits = false;
await keepOffline.click();
if (videoRequests().length !== 1 || videoSaveRetries.length !== 3 || sessionPlayer.src !== fullFileSource ||
    keepOffline.textContent !== "Retry saving offline") {
  throw new Error("Retrying the full-file save must reuse the staged bytes and leave playback open");
}
sessionPlayer.error = { code: 4 };
await sessionPlayer.dispatch("error");
if (!byId.get("btn-watch-retry-stream").classList.contains("hidden") ||
    !byId.get("btn-watch-open-full").classList.contains("hidden") || sessionPlayer.src !== fullFileSource) {
  throw new Error("An unsupported complete file must not offer a stream retry or another full download");
}
sessionPlayer.error = null;
await globalThis.document.dispatch("keydown", { key: "Escape" });
saveDmVideos.checked = true;
await saveDmVideos.dispatch("change");
const playAndSave = () => findNodes(attachmentCard("quota.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Play and save as you watch")[0];
const quotaVideoPath = "/media/video/seed-read-msg-1/3";
videoCopyStatus = { saved_chunks: 0, available_chunks: 1, total_chunks: 2 };
await playAndSave().click();
if (!videoRetentionCalls.at(-1)?.path.endsWith("/3/start-video-save-if-idle") ||
    videoRetentionCalls.at(-1)?.priorSource ||
    sessionPlayer.src !== quotaVideoPath ||
    !videoCopyNote.textContent.includes("Saving as you watch")) {
  throw new Error("A DM video must arm the opted-in save before opening the stream");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
videoSaveBusy = true;
videoCopyStatus = { saved_chunks: 0, available_chunks: 1, total_chunks: 2 };
await playAndSave().click();
if (sessionPlayer.src !== quotaVideoPath ||
    !collectText(byId.get("toast-container")).includes("Another video is already saving")) {
  throw new Error("An occupied save slot must leave the new video playable");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
videoSaveBusy = false;
const oldPlayAndSave = playAndSave();
const savesBeforeOptOut = videoRetentionCalls.length;
saveDmVideos.checked = false;
await saveDmVideos.dispatch("change");
await oldPlayAndSave.click();
if (oldPlayAndSave.textContent !== "Open video for this session" ||
    videoRetentionCalls.length !== savesBeforeOptOut || sessionPlayer.src !== quotaVideoPath) {
  throw new Error("An existing play button must honor opting out without reloading the conversation");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
const openOffline = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Open and keep offline")[0];
await openOffline.click();
const offlinePlayback = findNodes(attachmentCard("offline.webm"), (node) => node.tagName === "VIDEO")[0];
if (!offlinePlayback?.controls || !offlinePlayback.playsInline || !offlinePlayback.src.startsWith("blob:") ||
    videoRequests().at(-1).cache_on_disk !== true ||
    !collectText(attachmentCard("offline.webm")).includes("Available offline on this device")) {
  throw new Error("The verified video must use the selected offline policy and open inline");
}
if (videoRequests().length !== 2) {
  throw new Error("Each video open must request the attachment once");
}
const goalInput = byId.get("dm-relay-copy-goal");
const goalForm = byId.get("dm-relay-copy-form");
const downloadsBeforeGoal = mediaDownloads.length;
nextRelayCheck = { complete: 1, earliest_relay_expiry_ms: relayDeadline };
await findNodes(attachmentCard("offline.webm"), node =>
  node.tagName === "BUTTON" && node.textContent === "Check relay copies")[0].click();
if (!collectText(attachmentCard("offline.webm")).includes("Earliest reported expiry " + statedDate) ||
    mediaDownloads.length !== downloadsBeforeGoal || relayRestoreCalls.length || relayScheduleCalls.length) {
  throw new Error("A summary-only expiry must be visible on the attachment without fetching or renewing it");
}
const checksBeforeGoal = attachmentRelayChecks.length + videoRelayChecks.length;
const previewDmStorage = () => byId.get("dm-storage-estimate-form").dispatch("submit");
const dmReserve = byId.get("dm-storage-reserve");
const dmStorageScope = byId.get("dm-storage-scope");
const dmEstimate = () => collectText(byId.get("dm-storage-result")).trim();
const uploadsBeforeEstimate = mediaUploads.length;
if (dmStorageScope.value !== "current" || !byId.get("dm-storage-all-help").classList.contains("hidden")) {
  throw new Error("Storage estimates should start with only this DM selected");
}
goalInput.value = "0";
await previewDmStorage();
if (!dmEstimate().includes("1 to 32") || dmEstimateCalls.length) {
  throw new Error("An unset goal cannot silently pick a number of copies");
}
goalInput.value = "3";
await goalInput.dispatch("input");
if (dmEstimate() || dmReserve.value !== "10") throw new Error("Enter a new goal to clear the old preview");
await previewDmStorage();
if (!isDeepStrictEqual(dmEstimateCalls, [{ path: "/api/v1/dms/" + encodeURIComponent(bobAlertsContact) + "/storage-estimate",
    method: "POST", body: { copies: 3, reserve_percent: 10, include_disk: true } }]) ||
    !["370 B total for 3 copies", "2 distinct files across 4 attachments", "32 B of encryption tags",
      "52.8 KiB estimated on disk", "Encrypted copies 336 B", "Database overhead 47.7 KiB",
      "Reserve (10%) 4.8 KiB", "Local media database · whole profile", "96.0 KiB currently allocated",
      "40.0 KiB of media", "32.0 KiB reusable inside the database"].every(part => dmEstimate().includes(part)) ||
    dmEstimate().includes("Partial estimate") || relayGoalChanges.length || mediaUploads.length !== uploadsBeforeEstimate ||
    relayVerifyCalls.length || seedCalls.length || mediaDownloads.length !== downloadsBeforeGoal ||
    attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal) {
  throw new Error("Estimate repeated DM files once without saving the goal, checking routers or moving files");
}
dmReserve.value = "2.5";
await dmReserve.dispatch("input");
if (dmEstimate()) throw new Error("Changing reserve must clear the previous result");
await previewDmStorage();
if (dmEstimateCalls.length !== 1 || !dmEstimate().includes("0 to 100")) throw new Error("Require a whole reserve percent");
dmReserve.value = "0";
await dmReserve.dispatch("input");
truncateDmEstimate = true;
await previewDmStorage();
truncateDmEstimate = false;
if (!dmEstimate().startsWith("Partial estimate") || !dmEstimate().includes("4,096") ||
    !dmEstimate().includes("336 B total") || dmEstimateCalls.at(-1).body.reserve_percent !== 0 ||
    !dmEstimate().includes("48.0 KiB estimated on disk") || !dmEstimate().includes("Reserve (0%) 0 B") ||
    !dmEstimate().includes("Local measurements unavailable") || dmEstimate().includes("96.0 KiB")) {
  throw new Error("A capped estimate with no spare capacity must visibly warn about the excluded history");
}
dmStorageScope.value = "all";
await dmStorageScope.dispatch("change");
if (dmEstimate() || dmEstimateCalls.length !== 2 || byId.get("dm-storage-all-help").classList.contains("hidden") ||
    byId.get("dm-storage-estimate").textContent !== "Estimate all DMs") {
  throw new Error("Selecting all saved DMs must explain the scope and wait for a fresh request");
}
await previewDmStorage();
if (!isDeepStrictEqual(dmEstimateCalls.at(-1), { path: "/api/v1/dms/storage-estimate",
    method: "POST", body: { copies: 3, reserve_percent: 0, include_disk: true } }) ||
    !["All saved DMs", "336 B total for 3 copies", "2 distinct files across 7 attachments"].every(s => dmEstimate().includes(s)) ||
    relayGoalChanges.length || placementChanges.length || mediaUploads.length !== uploadsBeforeEstimate ||
    mediaDownloads.length !== downloadsBeforeGoal || seedCalls.length || relayVerifyCalls.length ||
    attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal) {
  throw new Error("Estimate all saved DMs with one count, no settings changes and no relay traffic");
}
const fallbackCopies = byId.get("dm-storage-fallback");
dmStorageScope.value = "goals";
await dmStorageScope.dispatch("change");
if (dmEstimate() || fallbackCopies.disabled || fallbackCopies.value !== "1" ||
    byId.get("dm-storage-fallback-row").classList.contains("hidden") || dmEstimateCalls.length !== 3) {
  throw new Error("Saved goals need a separate fallback of one and an explicit request");
}
fallbackCopies.value = "0";
await fallbackCopies.dispatch("input");
await previewDmStorage();
if (!dmEstimate().includes("1 to 32") || dmEstimateCalls.length !== 3) throw new Error("Refuse invalid fallback counts");
fallbackCopies.value = "2";
await fallbackCopies.dispatch("input");
if (dmEstimate()) throw new Error("Changing the fallback must clear old results");
dmReserve.value = "10";
await dmReserve.dispatch("input");
await previewDmStorage();
if (!isDeepStrictEqual(dmEstimateCalls.at(-1), { path: "/api/v1/dms/storage-estimate", method: "POST",
    body: { use_saved_goals: true, copies: 2, reserve_percent: 10, include_disk: true } }) ||
    !["388 B total for 6 planned copies", "5 of 7 attachments", "Encrypted copies 352 B",
      "70.4 KiB estimated on disk", "Database overhead 63.7 KiB", "Reserve (10%) 6.4 KiB"]
      .every(s => dmEstimate().includes(s)) || goalInput.value !== "3" || relayGoalChanges.length ||
    placementChanges.length || mediaUploads.length !== uploadsBeforeEstimate || mediaDownloads.length !== downloadsBeforeGoal ||
    attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal || seedCalls.length || relayVerifyCalls.length) {
  throw new Error("Preview saved goals and the separate fallback without changing settings or moving files");
}
const invalidDisk = { page_bytes: 4096, chunk_rows: 6, database_bytes: 65536,
  overhead_bytes: 65536 - 352, reserve_bytes: 36, total_bytes: 65536 + 36, local_store: null };
for (dmEstimateOverride of [{ copies: 2 }, { saved_goal_references: 8 }, { planned_copies: 65 }, { total_bytes: 387 },
    { disk: invalidDisk }, { disk: { ...invalidDisk, reserve_bytes: 6554, total_bytes: 72090,
      local_store: { database_bytes: 4096, reusable_bytes: 4096, payload_bytes: 200 } } }]) {
  await previewDmStorage();
  if (!dmEstimate().includes("Incomplete estimate")) throw new Error("Reject inconsistent saved-goal reports");
}
dmEstimateOverride = null;
holdDmEstimate = true;
const delayedGoals = previewDmStorage();
await waitForUi(() => releaseDmEstimate, "Expected a pending saved-goal estimate");
holdDmEstimate = false;
const otherGoal = await globalThis.fetch(baseUrl + "/api/v1/contacts/relay-copy-goal", {
  method: "POST", headers: { Cookie: cookieHeader, "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: JSON.stringify({ contact_id: "WBG0:handle_navigator", copies: 5 }),
});
if (!otherGoal.ok) throw new Error("A paired browser could not change another DM's goal");
await waitForUi(() => !dmEstimate(), "Changing another DM's saved goal must invalidate the aggregate preview");
releaseDmEstimate();
releaseDmEstimate = null;
await delayedGoals;
if (dmEstimate() || goalInput.value !== "3") throw new Error("Ignore superseded results and keep this DM's unsaved goal");
dmStorageScope.value = "all";
await dmStorageScope.dispatch("change");
if (!fallbackCopies.disabled) throw new Error("A uniform estimate must not use the saved-goal fallback");
holdDmEstimate = true;
const delayedAggregate = previewDmStorage();
await waitForUi(() => releaseDmEstimate, "Expected an outstanding all-DM estimate");
holdDmEstimate = false;
dmStorageScope.value = "current";
await dmStorageScope.dispatch("change");
await previewDmStorage();
releaseDmEstimate();
releaseDmEstimate = null;
await delayedAggregate;
if (!dmEstimate().includes("This DM") || !dmEstimate().includes("across 4 attachments") || dmEstimate().includes("All saved DMs")) {
  throw new Error("A late all-DM estimate must not replace a newer single-DM estimate");
}
await goalForm.dispatch("submit");
if (dmEstimate() || relayGoalChanges.length !== 1 || relayGoalChanges[0].contact_id !== bobAlertsContact ||
    relayGoalChanges[0].copies !== 3 || attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal ||
    mediaDownloads.length !== downloadsBeforeGoal || relayRestoreCalls.length || relayScheduleCalls.length) {
  throw new Error("Saving a DM copy goal must not check, fetch, copy or schedule the attachment");
}
const checkOfflineRelays = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Check relay copies")[0];
const placementReport = () => findNodes(attachmentCard("offline.webm"), node =>
  node.classList?.contains("relay-placement-report") && !node.classList.contains("hidden"))
  .map(collectText).join(" ").trim();
const openMesh = () => byId.get("mesh-status-pill").click();
nextRelayCheck = { complete: 2, relays: [
  { relay_spec: restoreRelaySpec, status: "complete" },
  { relay_spec: "relay.thedead.dog:19410#" + handoffDestinationSpec.split("#")[1], status: "complete", draining: true },
] };
await checkOfflineRelays.click();
const sharedGoalReport = collectText(attachmentCard("offline.webm"));
if (!["2 of 3", "Independent storage is unverified", sharedHostText, "separate hosts and operators", "winding down"]
    .every(note => sharedGoalReport.includes(note))) {
  throw new Error("A shared host must prompt a warning without reducing the reported copy count");
}
{
  const specs = [restoreRelaySpec, handoffDestinationSpec];
  const [first, second] = specs.map(spec => spec.split("#")[1]);
  mediaRouterFixture = { restore_targets: specs, media_denied_specs: [],
    entries: specs.map((spec, i) => ({ address: spec.split("#")[0], role: i ? "standby" : "primary",
      saved: true, saved_spec: spec })) };
  await openMesh();
  const panel = byId.get("router-groups");
  if (panel.classList.contains("hidden")) throw new Error("Storage groups must be available in Mesh");
  panel.open = true;
  const router = byId.get("router-group-key"), number = byId.get("router-group-number");
  const setGroup = async (key, group, previous) => {
    if (!router.children.some(option => option.value === key)) throw new Error("Missing connected router key");
    router.value = key;
    await router.dispatch("change");
    if (String(number.value) !== String(previous)) throw new Error("Show the saved group for the selected router");
    number.value = String(group);
    await number.dispatch("input");
    if (byId.get("router-group-save").disabled) throw new Error("Cannot save a changed storage group");
    await byId.get("router-group-form").dispatch("submit");
    if (!isDeepStrictEqual(storageGroupChanges.at(-1), { mode: "storage_group", key, group })) {
      throw new Error("A storage group change must contain only its mode, router key and group number");
    }
  };
  const before = placementReport(), connections = routerConnectionAttempts;
  await setGroup(first, 1, 0);
  if (placementReport() !== before) throw new Error("One grouped router alone must not trigger a shared group warning");
  await setGroup(second, 1, 0);
  if (!placementReport().includes("same storage group") || !collectText(attachmentCard("offline.webm")).includes("2 of 3")) {
    throw new Error("Warn about complete copies in the same storage group without changing the count");
  }
  await setGroup(second, 0, 1);
  if (placementReport() !== before || storageGroupChanges.length !== 3 || placementChanges.length ||
      routerConnectionAttempts !== connections || mediaUploads.length !== uploadsBeforeEstimate ||
      attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal + 1 ||
      mediaDownloads.length !== downloadsBeforeGoal) {
    throw new Error("Clearing a group must restore the previous report without connecting, transferring or checking");
  }
  panel.open = false;
  await closeModalBtns[0].click();
  mediaRouterFixture = null;
}
await checkOfflineRelays.click();
const goalReport = collectText(attachmentCard("offline.webm"));
if (!goalReport.includes("1 of 3") || !goalReport.includes("1 unchecked") || goalReport.includes(sharedHostText) ||
    !goalReport.includes("Expiry unknown. Copies can disappear.") || goalReport.includes("winding down") ||
    attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal + 2 ||
    !attachmentRelayChecks.at(-1).body.include_details || mediaDownloads.length !== downloadsBeforeGoal) {
  throw new Error("Only complete relay copies count toward the goal, even when a copy is available offline");
}
{
  const estimate = findNodes(attachmentCard("offline.webm"), node =>
    node.tagName === "SUMMARY" && node.textContent === "Estimate relay storage")[0]?.parentNode;
  if (estimate?.tagName !== "DETAILS") throw new Error("The checked DM file needs a storage estimate");
  const uploads = mediaUploads.length;
  estimate.open = true;
  await estimate.dispatch("toggle");
  const reserve = findNodes(estimate, node =>
    node.tagName === "INPUT" && node.getAttribute("aria-label") === "Reserve percent")[0];
  if (String(reserve?.value) !== "10" ||
      !["57 B for 3 copies", "38 B", "6 B reserve", "63 B total"].every(part => collectText(estimate).includes(part))) {
    throw new Error("Count encrypted bytes for three copies, two beyond reports, and round the 10% reserve up once");
  }
  for (const [percent, expected] of [["0", "57 B total"], ["101", "0 to 100"], ["25", "72 B total"]]) {
    reserve.value = percent;
    await reserve.dispatch("input");
    if (!collectText(estimate).includes(expected)) throw new Error("Wrong relay estimate at " + percent + "%");
  }
  if (mediaUploads.length !== uploads || relayVerifyCalls.length || seedCalls.length || relayGoalChanges.length !== 1) {
    throw new Error("Estimating storage must stay local and leave the saved goal unchanged");
  }
}
goalInput.value = "0";
await goalForm.dispatch("submit");
if (relayGoalChanges.length !== 2 || relayGoalChanges[1].contact_id !== bobAlertsContact ||
    relayGoalChanges[1].copies !== 0 || attachmentRelayChecks.length + videoRelayChecks.length !== checksBeforeGoal + 2 ||
    collectText(attachmentCard("offline.webm")).includes("57 B for 3 copies") ||
    mediaDownloads.length !== downloadsBeforeGoal || relayRestoreCalls.length || relayScheduleCalls.length) {
  throw new Error("Clearing the DM copy goal must drop its estimate without another check or transfer");
}
const restoreRelay = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Restore relay copy")[0];
const restoreDetails = restoreRelay?.parentNode;
const relayDestination = findNodes(restoreDetails, (node) => node.getAttribute("aria-label") === "Relay destination")[0];
if (relayRestoreCalls.length || !relayDestination || !restoreRelay.disabled) {
  throw new Error("An offline attachment must ask the owner to select a restore destination");
}
restoreDetails.open = true;
await restoreDetails.dispatch("toggle");
const chosenSpec = restoreRelaySpec;
if (!relayDestination.children.some((option) => option.value === chosenSpec)) {
  throw new Error("The relay restore picker must list the available pinned destination");
}
{
  const alias = "other-address.test:19410#" + chosenSpec.split("#")[1];
  const primary = { address: chosenSpec.split("#")[0], role: "primary", saved: true, saved_spec: chosenSpec };
  const backup = { address: handoffDestinationSpec.split("#")[0], role: "standby", saved: false };
  const sameHostBackup = "RELAY.THEDEAD.DOG.:19410#" + handoffDestinationSpec.split("#")[1];
  mediaRouterFixture = { entries: [primary, backup], media_denied_specs: [],
    restore_targets: [chosenSpec, alias, sameHostBackup] };
  const mesh = byId.get("mesh-peers-list");
  const mediaButton = label => findNodes(mesh, node => node.tagName === "BUTTON" && node.textContent === label)[0];
  const containsOption = (picker, value) => picker.children.some(option => option.value === value);
  const readSource = findNodes(restoreDetails, node => node.getAttribute?.("aria-label") === "Copy source")[0];
  const routeBefore = relayPreferCalls.length;
  await openMesh();
  await closeModalBtns[0].click();
  const placement = byId.get("dm-placement");
  const placementMode = byId.get("dm-placement-mode");
  const placementForm = byId.get("dm-placement-form");
  const routers = byId.get("dm-placement-routers");
  const primaryKey = chosenSpec.split("#")[1], backupKey = handoffDestinationSpec.split("#")[1];
  const choice = key => findNodes(routers, node => node.tagName === "INPUT" && node.value === key)[0];
  const selectPlacement = async value => {
    placementMode.value = value;
    await placementMode.dispatch("change");
  };
  const toggleRouter = async key => {
    const box = choice(key);
    box.checked = !box.checked;
    await box.dispatch("change");
  };
  const placementUploads = mediaUploads.length;
  const placementChecks = attachmentRelayChecks.length + videoRelayChecks.length;
  if (placement.classList.contains("hidden") || placementMode.value !== "default" || placementReport()) {
    throw new Error("A DM without a saved router selection must use device defaults");
  }
  // The daemon omits restore_targets when the last router disconnects.
  const connectedRouters = mediaRouterFixture;
  mediaRouterFixture = { entries: [] };
  await openMesh();
  await closeModalBtns[0].click();
  if (!placementReport().includes("None of the routers")) {
    throw new Error("Warn when all previously reported copies lose their router connections");
  }
  mediaRouterFixture = { entries: [primary], restore_targets: [alias] };
  await openMesh();
  await closeModalBtns[0].click();
  if (placementReport() || attachmentRelayChecks.length + videoRelayChecks.length !== placementChecks ||
      mediaDownloads.length !== downloadsBeforeGoal) {
    throw new Error("Recognize the reconnected key at a new address without a probe or download");
  }
  mediaRouterFixture = connectedRouters;
  await openMesh();
  await closeModalBtns[0].click();
  placement.open = true;
  await selectPlacement("selected");
  await placementForm.dispatch("submit");
  if (placementChanges.length || !byId.get("dm-placement-save").disabled ||
      findNodes(routers, n => n.tagName === "INPUT").length !== 2 || collectText(routers).includes(primaryKey)) {
    throw new Error("Empty selection must not mean local only. Show one compact choice per router key");
  }
  await toggleRouter(backupKey);
  if (collectText(routers).includes(sharedHostText)) throw new Error("No warning for a single selected key");
  await toggleRouter(primaryKey);
  if (placementReport() || !collectText(routers).includes(sharedHostText) || byId.get("dm-placement-save").disabled) {
    throw new Error("Warn in the placement draft without disabling Save or changing the last relay report");
  }
  await placementForm.dispatch("submit");
  const selection = placementChanges.at(-1);
  if (selection?.contact_id !== bobAlertsContact || selection.mode !== "selected" ||
      selection.keys.join() !== [backupKey, primaryKey].join() || !choice(primaryKey)?.checked ||
      !byId.get("dm-placement-save").disabled) {
    throw new Error("Per-DM router order must follow the user's selections, not connection order");
  }
  if (!placementReport().includes("1 of 2") || !placementReport().includes("No report from 1") ||
      placementReport().includes("other router")) {
    throw new Error("Only the primary reported a complete copy across the two selected router keys");
  }
  mediaRouterFixture.restore_targets[2] = handoffDestinationSpec;
  await openMesh();
  if (collectText(routers).includes(sharedHostText)) throw new Error("Refresh the warning when a selected host changes");
  relayDestination.value = chosenSpec;
  await relayDestination.dispatch("change");
  await mediaButton("Stop media uploads").click();
  if (mediaRouterActions[0]?.path !== "/api/v1/peers/deny-media" ||
      mediaRouterActions[0].body.peer_spec !== chosenSpec || !routerInvite(mesh.children[0]) ||
      !containsOption(readSource, chosenSpec) || !containsOption(readSource, alias) ||
      relayDestination.value || !restoreRelay.disabled || containsOption(relayDestination, chosenSpec) ||
      containsOption(relayDestination, alias) || !containsOption(relayDestination, handoffDestinationSpec) ||
      !containsOption(relayDestination, "all")) {
    throw new Error("Denying uploads must remove every alias as a destination while retaining reads, routing and invitations");
  }
  await closeModalBtns[0].click();
  if (!choice(primaryKey)?.checked || !collectText(routers).includes("Unavailable")) {
    throw new Error("A saved upload destination must stay selected if it becomes unavailable");
  }
  await toggleRouter(backupKey);
  await placementForm.dispatch("submit");
  if (placementChanges.at(-1).keys.join() !== primaryKey || choice(backupKey).checked ||
      !placementReport().includes("1 of 1")) {
    throw new Error("Keeping only an unavailable key must not substitute a connected router");
  }
  await selectPlacement("local");
  await placementForm.dispatch("submit");
  if (placementChanges.at(-1).mode !== "selected" || placementChanges.at(-1).keys.length ||
      byId.get("dm-placement-local").classList.contains("hidden") || choice(primaryKey) ||
      !placementReport().includes("Automatic router uploads are off")) {
    throw new Error("Local only must save an explicit empty list and exclude denied keys from new choices");
  }
  const otherPlacement = await globalThis.fetch(baseUrl + "/api/v1/contacts/relay-placement", {
    method: "POST", headers: { Cookie: cookieHeader, "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
    body: JSON.stringify({ contact_id: bobAlertsContact, mode: "selected", keys: [backupKey] }),
  });
  if (!otherPlacement.ok) throw new Error("Paired browser could not update its selection");
  await waitForUi(() => placementMode.value === "selected" && choice(backupKey)?.checked,
    "A change from another browser must update the active DM's selected routers");
  if (!placementReport().includes("0 of 1") || !placementReport().includes("1 other router") ||
      placementReport().includes("Automatic router uploads are off")) {
    throw new Error("A paired change to the unchecked backup must keep the primary's reported copy separate");
  }
  await selectPlacement("default");
  await placementForm.dispatch("submit");
  if (placementReport() || placementChanges.length !== 4 || placementChanges.at(-1).mode !== "default" ||
      "keys" in placementChanges.at(-1) || placementChanges.some(change => change.contact_id !== bobAlertsContact) ||
      mediaUploads.length !== placementUploads || attachmentRelayChecks.length + videoRelayChecks.length !== placementChecks ||
      mediaDownloads.length !== downloadsBeforeGoal || relayGoalChanges.length !== 2) {
    throw new Error("Placement updates must not copy, download, probe, or change copy goals");
  }
  const separate = byId.get("dm-separation-toggle");
  const reportText = () => collectText(attachmentCard("offline.webm"));
  if (separate.disabled || separate.getAttribute("aria-pressed") !== "false") {
    throw new Error("Existing DMs should keep their usual placement policy by default");
  }
  await separate.click();
  const change = placementChanges.at(-1);
  if (change.mode !== "separate" || change.contact_id !== bobAlertsContact || change.enabled !== true ||
      separate.getAttribute("aria-pressed") !== "true" || placementMode.value !== "default" ||
      !reportText().includes("Check again to apply the current storage settings") ||
      attachmentRelayChecks.length + videoRelayChecks.length !== placementChecks) {
    throw new Error("Enabling separation must invalidate the old tally without sending or probing");
  }
  nextRelayCheck = { complete: 2, separated_complete: 1, placement_revision: change.revision + 1,
    relays: [chosenSpec, handoffDestinationSpec].map(relay_spec => ({ relay_spec, status: "complete" })) };
  await findNodes(attachmentCard("offline.webm"), node => node.textContent === "Check relay copies")[0].click();
  if (!attachmentRelayChecks.at(-1).body.include_separation ||
      !reportText().includes("1 meeting the separation rule") || !reportText().includes("2 reported complete")) {
    throw new Error("Keep the raw tally distinct from reported copies meeting the current rule");
  }
  await separate.click();
  if (separate.getAttribute("aria-pressed") !== "false" || !reportText().includes("Check again to apply") ||
      mediaUploads.length !== placementUploads || mediaDownloads.length !== downloadsBeforeGoal) {
    throw new Error("Changing the rule must retire stale coverage without moving files");
  }
  await findNodes(restoreDetails, node => node.textContent === "Schedule repair…")[0].click();
  for (const id of ["relay-repair-destination", "relay-seed-destination"]) {
    const picker = byId.get(id);
    if (containsOption(picker, chosenSpec) || containsOption(picker, alias) || !containsOption(picker, handoffDestinationSpec)) {
      throw new Error("Repairs and temporary sharing must respect the same upload permission");
    }
  }
  await byId.get("btn-close-relay-repairs").click();
  // The denied router was forgotten and disconnected. Its original key must still be reversible.
  mediaRouterFixture.entries = [backup];
  mediaRouterFixture.restore_targets = [handoffDestinationSpec];
  await openMesh();
  await mediaButton("Stop media uploads").click();
  if (containsOption(relayDestination, "all") || !restoreRelay.disabled || !containsOption(readSource, handoffDestinationSpec)) {
    throw new Error("All-relay restore must be unavailable when every active router denies uploads");
  }
  readSource.value = handoffDestinationSpec;
  await readSource.dispatch("change");
  const verifyOnly = findNodes(restoreDetails, node => node.textContent === "Verify full copy")[0];
  if (!verifyOnly || verifyOnly.disabled || verifyOnly.classList.contains("hidden") ||
      !restoreRelay.disabled || relayVerifyCalls.length) {
    throw new Error("A read must remain available without upload permission and wait for a separate click");
  }
  readSource.value = "device";
  await readSource.dispatch("change");
  if (!verifyOnly.classList.contains("hidden")) throw new Error("A local copy cannot verify a router");
  await mediaButton("Allow media uploads").click();
  await mediaButton("Allow media uploads").click();
  if (mediaRouterActions.length !== 4 || mediaRouterActions[2].body.peer_spec !== handoffDestinationSpec ||
      mediaRouterActions[3].path !== "/api/v1/peers/allow-media" || mediaRouterActions[3].body.peer_spec !== chosenSpec ||
      relayPreferCalls.length !== routeBefore || relayRestoreCalls.length || relayScheduleCalls.length || seedCalls.length) {
    throw new Error("Allowing an offline key must use its original spec without routing changes or copy requests");
  }
  mediaRouterFixture.entries = [primary, backup];
  mediaRouterFixture.restore_targets = [chosenSpec, handoffDestinationSpec];
  await openMesh();
  await closeModalBtns[0].click();
  mediaRouterFixture = null;
}
relayDestination.value = chosenSpec;
await relayDestination.dispatch("change");
await restoreRelay.click();
if (relayRestoreCalls.length !== 1 ||
    relayRestoreCalls[0].path !== "/api/v1/messages/seed-read-msg-1/attachments/2/restore-relay-copy-to" ||
    relayRestoreCalls[0].body.include_details !== true ||
    !relayRestoreCalls[0].body.user_consented || relayRestoreCalls[0].body.relay_spec !== chosenSpec ||
    videoRequests().length !== 2) {
  throw new Error("Restoring to one relay must use the selected key and the stored attachment");
}
if (!collectText(byId.get("toast-container")).includes("Earliest stated relay expiry")) {
  throw new Error("Restoring an expiring relay copy must show its stated deadline");
}
relayDestination.value = "all";
await relayDestination.dispatch("change");
nextRelayReport = { replicas_stored: 1, relays_attempted: 2, relays_paused: 1, relays_without_space: 0 };
await restoreRelay.click();
if (relayRestoreCalls.length !== 2 ||
    relayRestoreCalls[1].path !== "/api/v1/messages/seed-read-msg-1/attachments/2/restore-relay-copy" ||
    relayRestoreCalls[1].body.include_details !== true ||
    relayRestoreCalls[1].body.relay_spec !== undefined || videoRequests().length !== 2) {
  throw new Error("The all-relay restore must require choosing that destination");
}
const partialCopyText = collectText(byId.get("toast-container"));
if (!partialCopyText.includes("Relay copy confirmed by 1 relay. 1 relay paused uploads.")) {
  throw new Error("A paused relay must be reported alongside the confirmed copy");
}
const copyBetweenRelays = findNodes(attachmentCard("session.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Copy between relays")[0];
const handoffDetails = copyBetweenRelays?.parentNode;
const source = findNodes(handoffDetails, (node) => node.getAttribute("aria-label") === "Copy source")[0];
const destination = findNodes(handoffDetails, (node) => node.getAttribute("aria-label") === "Relay destination")[0];
const verifyFull = findNodes(handoffDetails, node => node.textContent === "Verify full copy")[0];
handoffDetails.open = true;
await handoffDetails.dispatch("toggle");
if (!copyBetweenRelays.disabled || !verifyFull?.classList.contains("hidden") ||
    source.children.some((option) => option.value === "device")) {
  throw new Error("A session-only attachment must wait for a source relay");
}
if (!source.children.find((option) => option.value === chosenSpec)?.textContent.includes("Unchecked") ||
    !source.children.find((option) => option.value === handoffDestinationSpec)?.textContent.includes("Reported expired")) {
  throw new Error("Handoff choices must match the last availability report by exact relay pin");
}
source.value = chosenSpec;
await source.dispatch("change");
if (!copyBetweenRelays.disabled ||
    destination.children.some((option) => option.value === chosenSpec || option.value === "all")) {
  throw new Error("A handoff must require a distinct destination");
}
{
  const notice = verifyFull.getAttribute("aria-description") || "";
  if (verifyFull.disabled || verifyFull.classList.contains("hidden") || relayVerifyCalls.length ||
      !notice.includes("whole file (3 B") || !notice.includes("router sees the request")) {
    throw new Error("Selecting a source must explain the full read and wait for consent");
  }
  const downloads = mediaDownloads.length;
  const verifying = verifyFull.click();
  if (!source.disabled || !destination.disabled || !verifyFull.disabled || !finishRelayVerify) {
    throw new Error("Verification must hold the selected source until it finishes");
  }
  await verifyFull.click();
  finishRelayVerify();
  await verifying;
  const read = relayVerifyCalls[0];
  const result = collectText(attachmentCard("session.webm"));
  if (relayVerifyCalls.length !== 1 || read.method !== "POST" ||
      read.path !== "/api/v1/messages/seed-read-msg-1/attachments/1/verify-relay-copy" ||
      Object.keys(read.body).length !== 2 || read.body.source_relay !== chosenSpec || read.body.user_consented !== true ||
      !result.includes("Verified 19 B of encrypted data") || !result.includes("140 ms") ||
      !result.includes("does not guarantee retention or earn credit") || verifyFull.disabled ||
      relayRestoreCalls.length !== 2 || relayScheduleCalls.length || mediaDownloads.length !== downloads ||
      videoRequests().length !== 2) {
    throw new Error("Verify only the chosen relay with no repair, browser download or credit claim");
  }
}
destination.value = handoffDestinationSpec;
await destination.dispatch("change");
if (collectText(attachmentCard("session.webm")).includes("Verified 19 B")) {
  throw new Error("Changing the handoff must clear the previous retrieval result");
}
nextRelayReport = {
  replicas_stored: 1, relays_attempted: 1,
  recovery: { verified_local_bytes: 0, verified_remote_bytes: 2048, recovery_ms: 230,
    replication_ms: 1500, acknowledged_copy_bytes: 2048, storage_service: "unverified" },
};
await copyBetweenRelays.click();
const handoff = relayRestoreCalls.at(-1);
if (relayRestoreCalls.length !== 3 ||
    handoff.path !== "/api/v1/messages/seed-read-msg-1/attachments/1/handoff-relay-copy" ||
    handoff.body.include_details !== true ||
    handoff.body.source_relay !== chosenSpec || handoff.body.destination_relay !== handoffDestinationSpec ||
    !handoff.body.user_consented || videoRequests().length !== 2) {
  throw new Error("A handoff must use both selected relay pins without fetching video into the browser");
}
const recoveryText = collectText(attachmentCard("session.webm"));
if (!recoveryText.includes("Verified 0 B on this device and 2.0 KiB from relays in 230 ms") ||
    !recoveryText.includes("Copy took 1.5 s with 2.0 KiB of payload acknowledged") ||
    !recoveryText.includes("does not prove new storage or earn credit")) {
  throw new Error("The attachment must distinguish verified source bytes from relay acknowledgments");
}
nextRelayReport = { replicas_stored: 0, relays_attempted: 1, relays_paused: 1, relays_without_space: 0 };
await copyBetweenRelays.click();
if (collectText(attachmentCard("session.webm")).includes("payload acknowledged")) {
  throw new Error("A retry without recovery details must clear the previous copy report");
}
if (!collectText(byId.get("toast-container")).includes("No relay confirmed this copy. 1 relay paused uploads")) {
  throw new Error("A paused destination must be reported as the cause of the failed copy");
}
source.value = "auto";
await source.dispatch("change");
if (copyBetweenRelays.textContent !== "Repair relay copy" ||
    destination.children.some((option) => option.value === "all")) {
  throw new Error("Automatic source selection must still require a single destination");
}
nextRelayReport = { replicas_stored: 1, relays_attempted: 1, relays_without_space: 0 };
await copyBetweenRelays.click();
const repair = relayRestoreCalls.at(-1);
if (repair.path !== "/api/v1/messages/seed-read-msg-1/attachments/1/repair-relay-copy" ||
    repair.body.include_details !== true ||
    repair.body.relay_spec !== handoffDestinationSpec || !repair.body.user_consented ||
    repair.body.source_relay !== undefined || videoRequests().length !== 2) {
  throw new Error("Repair must send only the selected destination without fetching video into the browser");
}
const scheduleRepair = findNodes(handoffDetails, (node) => node.tagName === "BUTTON" &&
  node.textContent === "Schedule repair…")[0];
await scheduleRepair.click();
if (!byId.get("relay-seed-controls").disabled) {
  throw new Error("A missing temporary sharing endpoint must disable sharing and leave scheduled repair available");
}
const scheduleForm = byId.get("relay-repair-form");
const scheduleDestination = byId.get("relay-repair-destination");
const scheduleButton = byId.get("btn-schedule-relay-repair");
await scheduleForm.dispatch("submit");
if (relayScheduleCalls.length || !scheduleButton.disabled || scheduleDestination.value ||
    scheduleDestination.children.some((option) => option.value === "all")) {
  throw new Error("Opening background repair must require choosing one destination before submitting");
}
scheduleDestination.value = handoffDestinationSpec;
await scheduleDestination.dispatch("change");
if (scheduleButton.disabled) {
  throw new Error("A connected destination must enable scheduling");
}
for (const [error, hint] of [["relay_repair_already_scheduled", "Manage relay repairs"], ["conflict", "16 repair schedules"]]) {
  nextScheduleConflict = error;
  await scheduleForm.dispatch("submit");
  if (nextScheduleConflict || !byId.get("relay-repair-status").textContent.includes(hint) || scheduleButton.disabled) {
    throw new Error("Duplicate repair consent and a full schedule need distinct recovery instructions");
  }
}
await scheduleForm.dispatch("submit");
const relaySchedules = byId.get("relay-repair-list");
if (relayScheduleCalls.length !== 1 ||
    relayScheduleCalls[0].path !== "/api/v1/messages/seed-read-msg-1/attachments/1/schedule-relay-repair" ||
    relayScheduleCalls[0].body.relay_spec !== handoffDestinationSpec ||
    relayScheduleCalls[0].body.user_consented !== true ||
    !collectText(relaySchedules).includes("Reported complete") ||
    collectText(relaySchedules).includes("winding down") ||
    !collectText(relaySchedules).includes("Expiry unknown") ||
    collectText(relaySchedules).includes(handoffDestinationSpec.split("#")[1]) || videoRequests().length !== 2) {
  throw new Error("Scheduling must preserve the exact selected relay and display a compact, honest report");
}
{
  const choose = findNodes(relaySchedules, n => n.tagName === "SELECT")[0];
  const grant = findNodes(relaySchedules, n => n.type === "checkbox")[0];
  const allow = findNodes(relaySchedules, n => n.textContent === "Allow handoff")[0];
  if (!choose || choose.value || choose.children.length !== 2 ||
      choose.children[1].value !== restoreRelaySpec || !allow.disabled || !grant.disabled || standbyCalls.length) {
    throw new Error("The standby must start empty and exclude the current router");
  }
  choose.value = restoreRelaySpec;
  await choose.dispatch("change");
  grant.checked = true;
  await grant.dispatch("change");
  if (allow.disabled || standbyCalls.length) throw new Error("Consent alone must not submit a standby");
  choose.value = "";
  await choose.dispatch("change");
  choose.value = restoreRelaySpec;
  await choose.dispatch("change");
  if (grant.checked || !allow.disabled) throw new Error("A changed destination cannot inherit consent");
  grant.checked = true;
  await grant.dispatch("change");
  await allow.click();
  const remove = findNodes(relaySchedules, n => n.textContent === "Remove standby")[0];
  const expected = { id: standbyCalls[0]?.id, message_id: "seed-read-msg-1", attachment_index: 1,
    source_relay: handoffDestinationSpec, standby_relay: restoreRelaySpec,
    standby_revision: 0, enabled: true, user_consented: true };
  if (!Number.isInteger(expected.id) || !isDeepStrictEqual(standbyCalls, [expected]) || !remove ||
      !collectText(relaySchedules).includes("Standby · relay.thedead.dog") ||
      collectText(relaySchedules).includes(restoreRelaySpec.split("#")[1])) {
    throw new Error("A standby must name only the approved file and router, with a compact status");
  }
  await remove.click();
  await remove.click();
  if (!isDeepStrictEqual(standbyCalls, [expected, { ...expected, enabled: false, standby_revision: 1 }]) ||
      collectText(relaySchedules).includes("Remove standby")) {
    throw new Error("Removal must use the current grant exactly once and retire its control");
  }
  const reviewMove = async () => {
    await byId.get("btn-refresh-relay-repairs").click();
    const panel = findNodes(relaySchedules, n => n.classList?.contains("repair-standby"))[0];
    panel.open = true;
    await panel.dispatch("toggle");
    const consent = findNodes(panel, n => n.type === "checkbox")[0];
    const move = findNodes(panel, n => n.textContent === "Move to standby now")[0];
    if (consent.checked || !move.disabled) throw new Error("A saved standby cannot consent to an immediate move");
    await move.click();
    return { panel, consent, move };
  };
  repairReport = { standby_relay: unavailableRelaySpec, standby_revision: 3 };
  if (!(await reviewMove()).consent.disabled || standbyCalls.length !== 2) {
    throw new Error("An offline standby cannot receive an immediate repair");
  }
  repairReport = { relay_spec: unavailableRelaySpec, standby_relay: restoreRelaySpec,
    last_result: "destination_unavailable", standby_revision: 4, standby_result: "waiting" };
  const promote = { ...expected, source_relay: unavailableRelaySpec, standby_revision: 4, promote_now: true };
  const transfers = mediaDownloads.length;
  for (const [failure, note] of [[409, "Refresh schedules"], [503, "free space"],
      ["lost", "may have completed"], [0, "Future repairs moved"]]) {
    const before = standbyCalls.length;
    const { panel, consent, move } = await reviewMove();
    if (consent.disabled || !["unavailable.test", "relay.thedead.dog", "whole file"].every(s => collectText(panel).includes(s))) {
      throw new Error("Review the original and standby even when only the standby is connected");
    }
    consent.checked = true;
    await consent.dispatch("change");
    if (move.disabled || standbyCalls.length !== before) throw new Error("Move only after a separate button press");
    nextStandbyFailure = failure;
    await move.click();
    await move.click();
    if (standbyCalls.length !== before + 1 || !isDeepStrictEqual(standbyCalls.at(-1), promote) ||
        consent.checked || !byId.get("relay-repair-status").textContent.includes(note)) {
      throw new Error("Use the exact reviewed grant once and distinguish an unconfirmed move from a verified handoff");
    }
  }
  if (!collectText(relaySchedules).includes("Standby verified") || collectText(relaySchedules).includes("Remove standby") ||
      mediaDownloads.length !== transfers) throw new Error("Refresh the schedule after verification without a browser download");
}
await document.dispatch("keydown", { key: "Escape" });
await byId.get("vault-status-pill").click();
repairReport = { last_result: "reported_complete_draining", expires_at_ms: relayDeadline };
const scheduleDownloads = mediaDownloads.length;
const scheduleReads = relayVerifyCalls.length;
await byId.get("btn-manage-relay-repairs").click();
const repairAction = text => findNodes(relaySchedules, n => n.tagName === "BUTTON" && n.textContent === text)[0];
const saveFromRepair = repairAction("Queue offline save");
if (!saveFromRepair || saveFromRepair.disabled || !collectText(relaySchedules).includes("Last reported expiry " + statedDate) ||
    !collectText(relaySchedules).includes("Reported complete · Router winding down") ||
    !collectText(relaySchedules).includes("another router") || relayVerifyCalls.length !== scheduleReads || videoRequests().length !== 2 ||
    !collectText(relaySchedules).includes("Copies can disappear sooner") || repairSaveCalls.length || repairQueueReads ||
    mediaDownloads.length !== scheduleDownloads || relayScheduleCalls.length !== 1) {
  throw new Error("A winding-down router must show its deadline and optional save without starting a transfer");
}
await saveFromRepair.click();
if (!isDeepStrictEqual(repairSaveCalls, [{ path: "/api/v1/messages/seed-read-msg-1/attachments/1/queue-offline",
    method: "POST", body: { user_consented: true } }]) || repairQueueReads ||
    repairAction("View queue").classList.contains("hidden")) {
  throw new Error("Only the requested attachment can be queued, leaving the repair in place");
}
await repairAction("View queue").click();
await waitForUi(() => collectText(byId.get("offline-save-jobs")).includes("session.webm"),
  "A scheduled file should open in the general offline save queue");
await saveFromRepair.click();
if (!byId.get("modal-relay-repairs").classList.contains("hidden") || relaySchedules.children.length ||
    byId.get("modal-vault").classList.contains("hidden") || byId.get("offline-save-queue").classList.contains("hidden") ||
    document.activeElement !== byId.get("btn-offline-saves") || repairSaveCalls.length !== 1 || repairQueueReads !== 1) {
  throw new Error("View queue must replace the repair dialog and retire its old controls");
}
repairReport = { expires_at_ms: Date.now() - 86400000 };
await byId.get("btn-manage-relay-repairs").click();
if (!collectText(relaySchedules).includes("Last reported expiry " + new Date(repairReport.expires_at_ms).toLocaleString()) ||
    collectText(relaySchedules).includes("winding down") ||
    !collectText(relaySchedules).includes("That date has passed") || repairSaveCalls.length !== 1 ||
    !byId.get("modal-vault").classList.contains("hidden") || !byId.get("offline-save-queue").classList.contains("hidden")) {
  throw new Error("Past dates must not imply a guaranteed copy or leave the previous queue open");
}
const cancelSchedule = findNodes(relaySchedules, (node) => node.tagName === "BUTTON" &&
  node.textContent === "Cancel repair")[0];
if (!scheduleForm.classList.contains("hidden") || !cancelSchedule) {
  throw new Error("Account and Vault must list existing jobs without an attachment selected");
}
await cancelSchedule.click();
if (relayScheduleCalls.length !== 2 || relayScheduleCalls[1].path !== "/api/v1/media/cancel-relay-repair" ||
    !Number.isInteger(relayScheduleCalls[1].body.id) || relaySchedules.children.length) {
  throw new Error("Cancelling must use the job's durable ID and remove the row");
}
holdRelaySchedules = true;
const lateScheduleList = byId.get("btn-refresh-relay-repairs").click();
await waitForUi(() => releaseRelaySchedules, "The schedule list response must be in flight");
await document.dispatch("keydown", { key: "Escape" });
releaseRelaySchedules([{ id: 99, message_id: "closed-fixture-message", attachment_index: 0,
  relay_spec: handoffDestinationSpec, last_result: "confirmed" }]);
await lateScheduleList;
if (relaySchedules.children.length || !byId.get("modal-relay-repairs").classList.contains("hidden")) {
  throw new Error("Closing the panel must keep a late response from restoring its contents");
}
// Exercise temporary sharing from a complete local copy, independent of scheduled repairs.
seedJobs = [];
const seedPanel = findNodes(attachmentCard("offline.webm"), node =>
  node.tagName === "BUTTON" && node.textContent === "Schedule repair…")[0];
await seedPanel.click();
const seedForm = byId.get("relay-seed-form");
const seedDestination = byId.get("relay-seed-destination");
const seedMinutes = byId.get("relay-seed-minutes");
const seedConsent = byId.get("relay-seed-consent");
const startSeed = byId.get("btn-start-relay-seed");
if (seedForm.classList.contains("hidden") || byId.get("relay-seed-controls").disabled ||
    seedConsent.checked || seedDestination.value || seedMinutes.value !== "15" || !startSeed.disabled) {
  throw new Error("A verified DM must start with no temporary sharing consent or router selected");
}
seedDestination.value = chosenSpec;
await seedDestination.dispatch("change");
for (const [control, replacement] of [[seedDestination, handoffDestinationSpec], [seedMinutes, "60"]]) {
  seedConsent.checked = true;
  await seedConsent.dispatch("change");
  if (startSeed.disabled) throw new Error("A connected destination and fresh consent must enable sharing");
  control.value = replacement;
  await control.dispatch("change");
  await seedForm.dispatch("submit");
  if (seedConsent.checked || !startSeed.disabled || seedCalls.length || relayScheduleCalls.length !== 2) {
    throw new Error("Changing the router or duration must invalidate consent without creating a repair or a share");
  }
}
seedConsent.checked = true;
await seedConsent.dispatch("change");
await seedForm.dispatch("submit");
const startedSeed = seedCalls[0];
if (seedCalls.length !== 1 || startedSeed.method !== "POST" ||
    startedSeed.path !== "/api/v1/messages/seed-read-msg-1/attachments/2/seed" ||
    Object.keys(startedSeed.body).length !== 3 || startedSeed.body.relay_spec !== handoffDestinationSpec ||
    startedSeed.body.minutes !== 60 || startedSeed.body.user_consented !== true ||
    seedConsent.checked || !startSeed.disabled || relayScheduleCalls.length !== 2) {
  throw new Error("Temporary sharing must use the selected file, pinned router, duration and fresh consent exactly once");
}
await document.dispatch("keydown", { key: "Escape" });
await byId.get("vault-status-pill").click();
await byId.get("btn-manage-relay-repairs").click();
const seedList = byId.get("relay-seed-list");
const stopSeed = findNodes(seedList, node => node.tagName === "BUTTON" && node.textContent === "Stop sharing")[0];
if (!seedForm.classList.contains("hidden") || !stopSeed || !collectText(seedList).includes("offline.webm") ||
    collectText(seedList).includes(handoffDestinationSpec.split("#")[1])) {
  throw new Error("Manage relay repairs must list temporary shares separately with a compact router label");
}
await stopSeed.click();
if (seedCalls.length !== 2 || seedCalls[1].method !== "POST" ||
    seedCalls[1].path !== "/api/v1/media/withdraw-seed" || seedCalls[1].body.id !== seedId ||
    Object.keys(seedCalls[1].body).length !== 1 || seedList.children.length || relayScheduleCalls.length !== 2) {
  throw new Error("Stopping a share must withdraw its ID without creating or changing a repair schedule");
}
await document.dispatch("keydown", { key: "Escape" });
const shareToDm = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Share to another DM")[0];
await shareToDm.click();
const shareContact = byId.get("attachment-share-contact");
const shareConsent = byId.get("attachment-share-consent");
const recipient = shareContact.children.find((option) => option.value)?.value;
if (!recipient || shareContact.children.some((option) => option.value === "WBG0:peer_bob_99")) {
  throw new Error("The reshare dialog must exclude the source DM");
}
shareContact.value = recipient;
await shareContact.dispatch("change");
await byId.get("attachment-share-form").dispatch("submit");
if (attachmentShareCalls.length || !byId.get("btn-attachment-share").disabled) {
  throw new Error("Choosing a recipient must wait for permission and explicit send");
}
shareConsent.checked = true;
await shareConsent.dispatch("change");
await byId.get("attachment-share-form").dispatch("submit");
if (attachmentShareCalls.length !== 1 ||
    attachmentShareCalls[0].path !== "/api/v1/messages/seed-read-msg-1/attachments/2/share-to-dm-once" ||
    attachmentShareCalls[0].body.contact_id !== recipient || !attachmentShareCalls[0].body.user_consented ||
    !byId.get("attachment-share-status").textContent.includes("media limit") ||
    videoRequests().length !== 2) {
  throw new Error("Resharing must send the approved destination and surface quota errors");
}
const inventoryReadsBefore = relayVerifyCalls.length;
await byId.get("btn-quota-manage").click();
if (!quotaNotice.classList.contains("hidden") || byId.get("modal-vault").classList.contains("hidden") ||
    byId.get("local-media-inventory").classList.contains("hidden") ||
    document.activeElement !== byId.get("btn-review-unused-media") || storageInventoryCalls.length !== 1 ||
    !collectText(byId.get("local-media-inventory-results")).includes("Damaged copy") ||
    storageCleanupCalls.length || removeLocalCalls.length) {
  throw new Error("The quota notice must open the inventory without reviewing or removing any files");
}
const copySearch = byId.get("local-media-search-form");
const copyFilename = byId.get("local-media-filename");
const localCopies = byId.get("local-media-inventory-results");
const inventoryCheck = findNodes(localCopies, node =>
  node.tagName === "SUMMARY" && node.textContent === "Check before removal");
if (inventoryCheck.length !== 1 || !localCopies.children.find(card =>
    collectText(card).includes("offline.webm") && card.contains(inventoryCheck[0]))) {
  throw new Error("Only eligible DM files may offer a router check before removal");
}
const inventoryDetails = inventoryCheck[0].parentNode;
inventoryDetails.open = true;
await inventoryDetails.dispatch("toggle");
const inventorySource = findNodes(inventoryDetails, node =>
  node.tagName === "SELECT" && node.getAttribute("aria-label") === "Router to verify")[0];
const inventoryVerify = findNodes(inventoryDetails, node =>
  node.tagName === "BUTTON" && node.textContent === "Verify full copy")[0];
if (inventorySource?.value !== "" || inventorySource.children[0]?.value !== "" ||
    !inventorySource.children.some(option => option.value === chosenSpec) || !inventoryVerify?.disabled) {
  throw new Error("Checking a local copy must start with no source selected");
}
inventorySource.value = chosenSpec;
await inventorySource.dispatch("change");
if (inventoryVerify.disabled || relayVerifyCalls.length !== inventoryReadsBefore) {
  throw new Error("Browsing files and selecting a router must not start a read");
}
{
  const transfers = () => [relayRestoreCalls, relayScheduleCalls, seedCalls, mediaUploads, mediaDownloads]
    .map(calls => calls.length).join();
  const before = transfers();
  finishRelayVerify = null;
  const read = inventoryVerify.click();
  if (!finishRelayVerify) throw new Error("The explicit inventory check must request a full read");
  finishRelayVerify();
  await read;
  const request = relayVerifyCalls.at(-1);
  if (relayVerifyCalls.length !== inventoryReadsBefore + 1 || request.method !== "POST" ||
      request.path !== "/api/v1/messages/seed-read-msg-1/attachments/2/verify-relay-copy" ||
      Object.keys(request.body).length !== 2 || request.body.source_relay !== chosenSpec ||
      request.body.user_consented !== true || !collectText(localCopies).includes("Verified 19 B") ||
      transfers() !== before || removeLocalCalls.length || storageCleanupCalls.length) {
    throw new Error("Inventory verification must read only the chosen source and keep the local copy");
  }
}
copyFilename.value = " clip ";
await copySearch.dispatch("submit");
finishRelayVerify = null;
const detachedCheck = inventoryVerify.click();
if (inventoryVerify.isConnected || relayVerifyCalls.length !== inventoryReadsBefore + 1) {
  throw new Error("A discarded inventory row must not start another read");
}
await detachedCheck;
if (storageInventoryCalls.at(-1).filename !== "clip" || storageInventoryCalls.at(-1).after !== null ||
    !collectText(localCopies).includes("first-clip.webm") || collectText(localCopies).includes("Damaged copy")) {
  throw new Error("Searching local copies must apply the filename from the start of inventory");
}
copyFilename.value = "unsent filter";
await byId.get("btn-local-media-older").click();
if (storageInventoryCalls.at(-1).filename !== "clip" || storageInventoryCalls.at(-1).after?.row_id !== 99 ||
    !collectText(localCopies).includes("older-clip.webm") || videoRequests().length !== 2) {
  throw new Error("Older local copies must keep the submitted filter without opening media");
}
copyFilename.value = "older only";
await copySearch.dispatch("submit");
const olderCopies = byId.get("btn-local-media-older");
if (olderCopies.disabled || !byId.get("local-media-inventory-status").textContent.includes("Older messages")) {
  throw new Error("An empty scan window must offer its older continuation");
}
await olderCopies.click();
if (storageInventoryCalls.at(-1).filename !== "older only" ||
    storageInventoryCalls.at(-1).after?.row_id !== 99 || !collectText(localCopies).includes("older-clip.webm")) {
  throw new Error("Paging from an empty scan window must reach the older matching copy");
}
copyFilename.value = "";
await copySearch.dispatch("submit");
if (storageInventoryCalls.at(-1).filename !== null || storageInventoryCalls.at(-1).after !== null ||
    !collectText(localCopies).includes("Damaged copy")) {
  throw new Error("Clearing the filename must restore the unfiltered local inventory");
}
copyFilename.value = "held inventory";
const staleInventory = copySearch.dispatch("submit");
await waitForUi(() => releaseInventoryPage, "Expected an outstanding inventory search");
await alertsFixturePost("/api/v1/messages/first-attachment/delete", {});
await waitForUi(() => byId.get("local-media-inventory").classList.contains("hidden"),
  "Deleting a file reference must invalidate the outstanding inventory page");
releaseInventoryPage();
await staleInventory;
if (localCopies.children.length || copyFilename.value) {
  throw new Error("A delayed inventory response must not restore a deleted filename or its actions");
}
await byId.get("btn-manage-local-media").click();
copyFilename.value = "temporary filter";
await globalThis.document.dispatch("keydown", { key: "Escape" });
if (copyFilename.value) throw new Error("Closing inventory must clear the filename filter");
const removeLocal = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Remove from this device")[0];
if (removeLocalCalls.length || !removeLocal || !collectText(attachmentCard("offline.webm")).includes("only copy")) {
  throw new Error("Removing a local copy must be an explicit action with a warning");
}
await removeLocal.click();
if (removeLocalCalls.length !== 1 ||
    removeLocalCalls[0] !== "/api/v1/messages/seed-read-msg-1/attachments/2/remove-local" ||
    !collectText(attachmentCard("offline.webm")).includes("Open for this session") ||
    videoRequests().length !== 2) {
  throw new Error("Removing a local copy must preserve open playback without another download");
}
const keepInlineVideo = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Keep offline")[0];
if (!keepInlineVideo) {
  throw new Error("An open video without a disk copy must still offer Keep offline");
}
const together = findNodes(attachmentCard("offline.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Watch together")[0];
await together.click();
const watchPlayer = byId.get("watch-video");
if (watchSyncCalls.length || watchRefreshTimers.size || !watchPlayer.paused ||
    !watchPlayer.src.startsWith("blob:") || keepOffline.classList.contains("hidden")) {
  throw new Error("Opening the watch player must use the existing video and await consent");
}
dropWatchRequests = 1;
holdNextWatchReply = true;
await byId.get("btn-watch-follow").click();
await waitForUi(() => !watchPlayer.paused && stalledWatchReply,
  "Follow must recover after the first sync request is lost");
if (watchPlayer.currentTime !== 8.75 || watchPlayer.playbackRate !== 1.5 || watchSyncCalls.length !== 2 ||
    !watchSyncCalls.every((request) => request.attachment_index === 2)) {
  throw new Error("Follow must reject other contacts, catch up at the shared speed, and retry lost requests");
}
const sourceBeforeWatchReconnect = watchPlayer.src;
const requestsBeforeWatchReconnect = watchSyncCalls.length;
const watchStream = fixtureEventStream;
holdNextSpacesSnapshot = true;
watchStream.abort();
await waitForUi(() => watchPlayer.paused && byId.get("watch-status").textContent.includes("Connection lost"),
  "An interrupted event stream must pause the active follower");
if (!stalledWatchReply.signal?.aborted) {
  throw new Error("Disconnect must cancel the stalled sync request");
}
await waitForUi(() => fixtureEventStream !== watchStream && releaseSpacesSnapshot,
  "The watcher should wait while reconnect loads its conversation state", 2000);
await byId.get("btn-watch-resync").click();
if (watchSyncCalls.length !== requestsBeforeWatchReconnect || watchPlayer.src !== sourceBeforeWatchReconnect) {
  throw new Error("The watcher must keep the same video and wait for a connected event stream before requesting an update");
}
releaseSpacesSnapshot();
releaseSpacesSnapshot = null;
await waitForUi(() => watchSyncCalls.length === requestsBeforeWatchReconnect + 1 && watchPlayer.paused &&
    watchPlayer.currentTime === 9.5 && byId.get("watch-status").textContent.includes("Following"),
  "The follower must stay paused at the host's fresh position after reconnecting");
stalledWatchReply.release();

await byId.get("btn-watch-resync").click();
await waitForUi(() => watchPlayer.paused && watchPlayer.currentTime === 9.5 && watchPlayer.playbackRate === 1,
  "Sync now must apply the paused position and use normal speed for an older snapshot");
const [previousPlaybackTimeout] = watchPlaybackTimeouts.keys();
const beforeRelayChange = watchSyncCalls.length;
await window.fetch("/api/v1/server/select", {
  method: "POST",
  headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: JSON.stringify({ domain: "127.0.0.1:45456" }),
});
await waitForUi(() => watchSyncCalls.length === beforeRelayChange + 1 &&
    byId.get("watch-status").textContent.includes("Following"),
  "A changed relay must refresh the active follower without reloading the video");

if (watchPlaybackTimeouts.size !== 1 || watchPlaybackTimeouts.has(previousPlaybackTimeout)) {
  throw new Error("A fresh update must replace the previous playback timeout");
}
const [expirePlaybackUpdates] = watchPlaybackTimeouts.values();
const watchSource = watchPlayer.src;
const beforeNoResponse = watchSyncCalls.length;
dropWatchRequests = 3;
await watchPlayer.play();
await expirePlaybackUpdates();
if (!watchPlayer.paused || !byId.get("watch-status").textContent.includes("Playback updates stopped")) {
  throw new Error("Missing periodic updates must pause the video and prompt the follower to resync");
}
await waitForUi(() => byId.get("watch-status").textContent.includes("No playback update"),
  "A follower must show a result after its bounded retries");
if (watchSyncCalls.length !== beforeNoResponse + 3 || watchPlaybackTimeouts.size ||
    watchPlayer.src !== watchSource || videoRequests().length !== 2) {
  throw new Error("Silence must trigger one bounded resync round without reopening the file");
}

await byId.get("btn-watch-resync").click();
await waitForUi(() => watchPlaybackTimeouts.size === 1 && byId.get("watch-status").textContent.includes("Following"),
  "A fresh reply must restore following and watch for further updates");
const [cancelledPlaybackTimeout] = watchPlaybackTimeouts.values();
const beforeTimeoutCancellation = watchSyncCalls.length;
await byId.get("btn-watch-stop").click();
await cancelledPlaybackTimeout();
if (watchPlaybackTimeouts.size || watchSyncCalls.length !== beforeTimeoutCancellation) {
  throw new Error("Stop syncing must cancel the timeout before it sends another request");
}
const beforeStop = watchSyncCalls.length;
dropWatchRequests = 1;
await byId.get("btn-watch-follow").click();
await byId.get("btn-watch-stop").click();
await new Promise((r) => setTimeout(r, 110));
if (watchSyncCalls.length !== beforeStop + 1 ||
    byId.get("watch-status").textContent !== "Playback controls are local.") {
  throw new Error("Stop syncing must cancel retries and keep playback local");
}
await byId.get("btn-watch-share").click();
watchPlayer.currentTime = 12;
await watchPlayer.play();
await watchPlayer.dispatch("play");
await new Promise((r) => setTimeout(r, 115));
if (!watchSyncCalls.at(-1).signal.playing || watchSyncCalls.at(-1).signal.position_ms !== 12000) {
  throw new Error("Sharing must send the player's current position and play state");
}
watchPlayer.playbackRate = 1.5;
await watchPlayer.dispatch("ratechange");
await waitForUi(() => watchSyncCalls.at(-1).signal.rate_milli === 1500,
  "A local speed change must send a playback snapshot");
watchPlayer.readyState = 2;
await watchPlayer.dispatch("waiting");
await waitForUi(() => watchSyncCalls.at(-1).signal.playing === false,
  "Buffering must pause followers even while the host is unpaused");
watchPlayer.readyState = 4;
await watchPlayer.dispatch("playing");
await waitForUi(() => watchSyncCalls.at(-1).signal.playing === true,
  "Playback resuming must advance followers again");
watchPlayer.currentTime = 13;
watchPlayer.seeking = true;
await watchPlayer.dispatch("seeking");
await waitForUi(() => watchSyncCalls.at(-1).signal.position_ms === 13000 &&
  watchSyncCalls.at(-1).signal.playing === false, "Seeking must share the target without advancing");
watchPlayer.seeking = false;
await watchPlayer.dispatch("seeked");
await waitForUi(() => watchSyncCalls.at(-1).signal.position_ms === 13000 &&
  watchSyncCalls.at(-1).signal.playing === true, "A completed seek must resume the shared timeline");
const [refreshPlayback] = watchRefreshTimers.values();
if (watchRefreshTimers.size !== 1) {
  throw new Error("Opt-in sharing must start one periodic playback refresh");
}
holdNextWatchPlayback = true;
watchPlayer.currentTime = 15;
const heldPlayback = refreshPlayback();
await waitForUi(() => Boolean(releaseWatchPlayback), "The periodic playback update did not reach the transport");
const requestsWhileHeld = watchSyncCalls.length;
watchPlayer.currentTime = 16;
const pendingPlayback = refreshPlayback();
watchPlayer.currentTime = 18;
refreshPlayback();
watchPlayer.currentTime = 20;
if (watchSyncCalls.at(-1).signal.position_ms !== 15000) {
  throw new Error("The periodic refresh must sample the current position without a seek event");
}
releaseWatchPlayback();
await heldPlayback;
await pendingPlayback;
if (watchSyncCalls.length !== requestsWhileHeld + 1 ||
    watchSyncCalls.at(-1).signal.position_ms !== 20000) {
  throw new Error("Recovery from a slow playback send must transmit only the latest queued state");
}
watchPlayer.pause();
await refreshPlayback();
if (watchSyncCalls.at(-1).signal.playing !== false) {
  throw new Error("The periodic refresh must also recover a missed pause");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
await new Promise((r) => setTimeout(r, 70));
const requestsAfterClose = watchSyncCalls.length;
await refreshPlayback();
if (watchPlayer.src || !watchPlayer.paused || watchSyncCalls.at(-1).signal.action !== "stop" ||
    watchRefreshTimers.size || requestsAfterClose !== watchSyncCalls.length || videoRequests().length !== 2) {
  throw new Error("Closing the watch player must end sync and release its media element");
}

videoCopyStatus = { saved_chunks: 0, available_chunks: 1, total_chunks: 2 };
await findNodes(attachmentCard("quota.webm"), (node) =>
  node.tagName === "BUTTON" && node.textContent === "Open video for this session")[0].click();
await watchPlayer.dispatch("loadedmetadata");
if (watchPlayer.playbackRate !== 1) {
  throw new Error("Opening a different attachment must start at its local speed");
}
watchPlayer.currentTime = 18;
watchPlayer.playbackRate = 2;
await watchPlayer.play();
await byId.get("btn-watch-share").click();
const [refreshQuotaPlayback] = watchRefreshTimers.values();
const syncBeforeSwitch = watchSyncCalls.length;
const copyChecksBeforeSwitch = videoCopyStatusCalls.length;
await watchPlayer.dispatch("timeupdate");
watchPlayer.readyState = 0;
watchPlayer.currentTime = 0;
watchPlayer.playbackRate = 1;
watchPlayer.pause();
watchPlayer.error = { code: 2 };
await watchPlayer.dispatch("error");
await refreshQuotaPlayback();
if (watchSyncCalls.length !== syncBeforeSwitch || !byId.get("watch-stream-status").textContent.includes("0:18")) {
  throw new Error("A failed source must not rewind a follower before the host chooses recovery");
}
watchPlayer.error = null;
offlineCacheFailure = "quota";
await keepOffline.click();
if (!watchPlayer.src.startsWith("blob:") || quotaNotice.classList.contains("hidden") ||
    !videoCopyNote.textContent.includes("Complete copy available for this session") ||
    keepOffline.classList.contains("hidden") || videoRequests().length !== 3 ||
    videoRequests().at(-1).cache_on_disk !== true) {
  throw new Error("A quota failure must switch to the verified file and keep the offline option available");
}
watchPlayer.currentTime = 0;
watchPlayer.playbackRate = 1;
watchPlayer.pause();
await refreshQuotaPlayback();
if (watchSyncCalls.length !== syncBeforeSwitch) {
  throw new Error("Changing video sources must not send a false pause or rewind to followers");
}
watchPlayer.readyState = 4;
await watchPlayer.dispatch("loadedmetadata");
await refreshQuotaPlayback();
if (watchPlayer.currentTime !== 18 || watchPlayer.playbackRate !== 2 || watchPlayer.paused ||
    watchSyncCalls.at(-1).signal.position_ms !== 18000 || !watchSyncCalls.at(-1).signal.playing ||
    watchSyncCalls.at(-1).signal.rate_milli !== 2000 ||
    videoRequests().length !== 3 || videoCopyStatusCalls.length !== copyChecksBeforeSwitch) {
  throw new Error("Local replay must restore playback and share its true position without another request");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
await byId.get("btn-quota-dismiss").click();

const findSharedVideo = byId.get("btn-find-shared-video");
const followSharedVideo = byId.get("btn-follow-shared-video");
async function emitSharedVideo(sequence, action, index = 1, contactId = "WBG0:peer_bob_99", videoId = null) {
  const parse = JSON.parse;
  let observed = false;
  JSON.parse = (text, ...args) => {
    const result = parse(text, ...args);
    if (result?.event === "watch_sync" && result.data?.sequence === sequence) observed = true;
    return result;
  };
  try {
    const response = await globalThis.fetch(baseUrl + "/api/v1/dms/WBG0%3Apeer_bob_99/watch-sync", {
      method: "POST",
      headers: { Cookie: cookieHeader, "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ fixture_activity: {
        contact_id: contactId, sequence, sent_at_ms: Date.now(), request: {
          message_id: "seed-read-msg-1", attachment_index: index,
          ...(videoId ? { youtube_video_id: videoId } : {}),
          signal: { action, playing: true, position_ms: 8000 },
        },
      } }),
    });
    if (!response.ok) throw new Error("Could not send watch activity fixture");
    await waitForUi(() => observed, "The watch activity fixture must reach the browser");
  } finally {
    JSON.parse = parse;
  }
}
await emitSharedVideo(1000, "stop", 2);
await emitSharedVideo(1001, "playback", 1, "WBG0:other");
if (![findSharedVideo, followSharedVideo].every((button) => button.classList.contains("hidden"))) {
  throw new Error("Watch activity from another DM must stay out of the current header");
}
const beforeFindingVideo = [videoRequests().length, videoCopyStatusCalls.length, watchSyncCalls.length];
await emitSharedVideo(1002, "playback");
await emitSharedVideo(1003, "stop", 2);
if ([findSharedVideo, followSharedVideo].some((button) => button.classList.contains("hidden"))) {
  throw new Error("A valid shared video must stay available when a different video stops");
}
await findSharedVideo.click();
if (document.activeElement !== attachmentCard("session.webm") || watchPlayer.src ||
    !byId.get("modal-watch").classList.contains("hidden") ||
    beforeFindingVideo.join() !== [videoRequests().length, videoCopyStatusCalls.length, watchSyncCalls.length].join()) {
  throw new Error("Finding a shared video must focus its saved attachment without opening or fetching the video");
}
await followSharedVideo.click();
const joinSignal = watchSyncCalls.at(-1);
if (byId.get("modal-watch").classList.contains("hidden") ||
    watchSyncCalls.length !== beforeFindingVideo[2] + 1 ||
    joinSignal?.message_id !== "seed-read-msg-1" ||
    joinSignal.attachment_index !== 1 || joinSignal.signal.action !== "request" ||
    !watchPlayer.src.startsWith("blob:") ||
    videoRequests().length !== beforeFindingVideo[0]) {
  throw new Error("Following a shared attachment must request its playback state and reuse the open copy");
}
await globalThis.document.dispatch("keydown", { key: "Escape" });
holdSharedVideoHistory = true;
const pendingJoin = followSharedVideo.click();
await waitForUi(() => releaseSharedVideoHistory, "Following should read the original saved message");
await emitSharedVideo(1005, "stop");
releaseSharedVideoHistory();
await pendingJoin;
if (watchPlayer.src || !byId.get("modal-watch").classList.contains("hidden") ||
    watchSyncCalls.length !== beforeFindingVideo[2] + 1) {
  throw new Error("Stopping a share must cancel a join while the saved message is loading");
}
await emitSharedVideo(1004, "playback");
if (![findSharedVideo, followSharedVideo].every((button) => button.classList.contains("hidden")) ||
    watchActivityTimeouts.size) {
  throw new Error("An older playback update must not bring back a stopped share");
}
await emitSharedVideo(1006, "playback");
const [expireSharedActivity] = watchActivityTimeouts.values();
expireSharedActivity();
if (![findSharedVideo, followSharedVideo].every((button) => button.classList.contains("hidden"))) {
  throw new Error("A share must disappear after its playback activity expires");
}
await emitSharedVideo(1007, "playback", 0, "WBG0:peer_bob_99", "dQw4w9WgXcQ");
if (findSharedVideo.classList.contains("hidden") || !followSharedVideo.classList.contains("hidden")) {
  throw new Error("A hosted link must open through its own consent flow");
}
await emitSharedVideo(1008, "playback");
goalInput.value = "2";
await goalInput.dispatch("input");
dmStorageScope.value = "all";
await dmStorageScope.dispatch("change");
holdDmEstimate = true;
const previousDmEstimate = previewDmStorage();
await waitForUi(() => releaseDmEstimate, "Expected a local storage request before switching DMs");
await contactButton("navigator").click();
holdDmEstimate = false;
releaseDmEstimate();
await previousDmEstimate;
if (dmEstimate() || dmReserve.value !== "10" || dmStorageScope.value !== "current" || fallbackCopies.value !== "1") {
  throw new Error("A late estimate and all-DM scope cannot follow a user across DMs");
}
if (![findSharedVideo, followSharedVideo].every((button) => button.classList.contains("hidden")) ||
    watchActivityTimeouts.size) {
  throw new Error("Leaving the DM must clear its live video activity");
}
await contactButton("cara").click();

{
  const clips = [new File(["large recording"], "desk-original.mp4", { type: "video/mp4" }),
    new File(["clip"], "phone-version.webm", { type: "video/webm" })];
  const pick = () => findNodes(attachmentList, n => n.tagName === "SELECT")[0];
  const loadFiles = async files => {
    await mediaButton.click();
    mediaInput.files = files;
    await mediaInput.dispatch("change");
  };
  await loadFiles(clips);
  const select = pick();
  if (!select || select.value || select.children.length !== 2 ||
      !select.children[1].textContent.includes("desk-original.mp4")) {
    throw new Error("Separate uploads must stay independent until explicitly paired within a DM");
  }
  select.value = select.children[1].value;
  await select.dispatch("change");
  await findNodes(attachmentList, n => n.classList?.contains("banner-close"))[0].click();
  if (pick()) throw new Error("Removing the original must retire its pairing");
  await loadFiles([clips[0]]);
  if (pick().value) throw new Error("A replacement file must require a new pairing choice");
  const replacement = pick();
  replacement.value = replacement.children[1].value;
  await replacement.dispatch("change");
  const external = commonsRequests.length;
  const downloads = mediaDownloads.length;
  await mainForm.dispatch("submit");
  const smaller = () => findNodes(byId.get("message-timeline"), n =>
    n.tagName === "BUTTON" && n.textContent.startsWith("Play smaller version"))[0];
  await waitForUi(smaller, "The offered smaller version must be playable from the original");
  if (!smaller().textContent.includes("4 B")) throw new Error("Show the cost before starting playback");
  await smaller().click();
  if (!watchPlayer.src.startsWith("/media/video/") || !watchPlayer.src.endsWith("/0") ||
      watchPlayer.getAttribute("aria-label") !== "phone-version.webm" ||
      commonsRequests.length !== external || mediaDownloads.length !== downloads) {
    throw new Error("Play smaller must request only the selected stream and never fetch the original or contact a provider");
  }
  const switchVersion = byId.get("btn-watch-switch-version");
  const smallUrl = watchPlayer.src;
  const fallback = byId.get("watch-fallback");
  if (!fallback.disabled || fallback.checked) throw new Error("Never upgrade a smaller file automatically");
  videoCopyStatus = { saved_chunks: 0, available_chunks: 0, total_chunks: 1 };
  const saves = videoRetentionCalls.length;
  if (byId.get("watch-version-choice").classList.contains("hidden") ||
      !switchVersion.textContent.includes("original (15 B)")) {
    throw new Error("Show the original file size before a switch");
  }
  watchPlayer.currentTime = 11;
  watchPlayer.playbackRate = 1.5;
  await watchPlayer.play();
  await byId.get("btn-watch-share").click();
  const sharing = watchSyncCalls.length;
  await switchVersion.click();
  await watchPlayer.dispatch("loadedmetadata");
  await waitForUi(() => watchSyncCalls.at(-1).signal.action === "stop", "Switching stops the previous watch session");
  if (watchPlayer.src !== smallUrl.replace(/\/0$/, "/1") || watchPlayer.currentTime !== 11 ||
      watchPlayer.playbackRate !== 1.5 || watchPlayer.paused || watchRefreshTimers.size ||
      watchSyncCalls.at(-1).attachment_index !== 0 || !switchVersion.textContent.includes("smaller version (4 B)")) {
    throw new Error("Switching must resume the exact paired original locally at the same time and speed");
  }
  await waitForUi(() => !fallback.disabled, "Wait for the original's storage status before offering fallback");
  if (fallback.checked) throw new Error("Automatic switching needs fresh consent");
  fallback.checked = true;
  await fallback.dispatch("change", { currentTarget: fallback });
  videoStallTimeouts = new Map();
  watchPlayer.readyState = 2;
  await watchPlayer.dispatch("waiting");
  const [brief] = videoStallTimeouts.values();
  watchPlayer.currentTime = 12;
  brief();
  if (watchPlayer.src === smallUrl) throw new Error("Slow progress is not a stall");
  await watchPlayer.dispatch("stalled");
  const [beforeHide] = videoStallTimeouts.values();
  document.hidden = true;
  await document.dispatch("visibilitychange");
  await watchPlayer.dispatch("waiting");
  if (videoStallTimeouts.size) throw new Error("Background time cannot count toward a video switch");
  document.hidden = false;
  await document.dispatch("visibilitychange");
  beforeHide();
  if (watchPlayer.src === smallUrl || videoStallTimeouts.size !== 1) {
    throw new Error("Returning to the player must grant a fresh three seconds to recover");
  }
  const [switchAfterStall] = videoStallTimeouts.values();
  switchAfterStall();
  videoStallTimeouts = null;
  await watchPlayer.dispatch("loadedmetadata");
  if (watchPlayer.src !== smallUrl || watchPlayer.paused || watchPlayer.currentTime !== 12 ||
      watchPlayer.playbackRate !== 1.5 || fallback.checked || !fallback.disabled) {
    throw new Error("An opted-in stalled stream must switch once and resume the smaller file");
  }
  await switchVersion.click();
  await watchPlayer.dispatch("loadedmetadata");
  await waitForUi(() => !fallback.disabled, "Manual original must offer a fresh choice");
  if (fallback.checked) throw new Error("A manual switch must not carry the last opt-in forward");
  watchPlayer.pause();
  watchPlayer.currentTime = 14;
  await switchVersion.click();
  await watchPlayer.dispatch("loadedmetadata");
  if (watchPlayer.src !== smallUrl || !watchPlayer.paused || watchPlayer.currentTime !== 14 ||
      watchPlayer.playbackRate !== 1.5 || watchSyncCalls.length !== sharing + 1 ||
      videoRetentionCalls.length !== saves || commonsRequests.length !== external || mediaDownloads.length !== downloads) {
    throw new Error("Switching back preserves pause without syncing, saving or fetching a full file");
  }
  await watchPlayer.play();
  await switchVersion.click();
  await alertsFixturePost("/api/v1/messages/" + encodeURIComponent(watchSyncCalls.at(-1).message_id) + "/delete", {});
  await waitForUi(() => !watchPlayer.src, "Deleting the DM must stop a pending switch");
  await watchPlayer.dispatch("loadedmetadata");
  await switchVersion.click();
  if (watchPlayer.src || !watchPlayer.paused || !byId.get("watch-version-choice").classList.contains("hidden")) {
    throw new Error("Late metadata or a stale click must not reopen either video");
  }
}

if (fakeDocEl.dataset.theme !== "abyssal-slate") {
  throw new Error("Expected default theme abyssal-slate, got: " + fakeDocEl.dataset.theme);
}
await byId.get("btn-cycle-theme").click();
if (fakeDocEl.dataset.theme !== "midnight-oled" || localStore.get("wbg_ui_pref_theme") !== "midnight-oled") {
  throw new Error("Expected second theme midnight-oled, got: " + fakeDocEl.dataset.theme);
}
await byId.get("btn-cycle-theme").click();
if (fakeDocEl.dataset.theme !== "bioluminescent-reef") {
  throw new Error("Expected third theme bioluminescent-reef, got: " + fakeDocEl.dataset.theme);
}

// 4d. Real Audible WBGPCM1 Voice Codec + Gapless AudioBufferSourceNode Playback + Deafen
await byId.get("btn-toggle-call-deck").click();
byId.get("call-custom-room-input").value = "channel-chan-audio-fixture";
await byId.get("btn-call-join").click();
if (testCallRoom !== "chan-audio-fixture") throw new Error("A channel call must join the canonical room");
callSpaceFixture = { space_id: "space-call-fixture", name: "Voice test",
  owner_id: "WBG0:peer_cara_99", members: ["WBG0:peer_cara_99", "WBG0:local_acct_01"],
  channels: [{ channel_id: testCallRoom, name: "Audio", kind: "voice" }] };
const callAudienceSummary = byId.get("call-audience");
const callPeople = byId.get("call-participants");
const rosterHeading = byId.get("call-participant-heading");
holdCallRoster = true;
const pendingCallRoster = byId.get("btn-call-refresh").click();
await waitForUi(() => releaseCallRoster, "The call roster fixture must hold an older response");
const rosterUpdate = await window.fetch("/api/v1/calls/frame", {
  method: "POST",
  headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: JSON.stringify({
    room_id: testCallRoom, kind: "screen",
    data_b64: Buffer.from("call-roster-peer-joined").toString("base64"),
  }),
});
const hasNewCallPeer = () => byId.get("call-audio-participant").children.some(
  (option) => option.value === "WBG0:joined-after-refresh");
if (!rosterUpdate.ok) throw new Error("Could not send the live roster fixture");
await waitForUi(hasNewCallPeer, "The call roster must show the newly joined peer");
releaseCallRoster();
await pendingCallRoster;
if (!hasNewCallPeer() || !collectText(callPeople).includes("navigator · Unverified contact")) {
  throw new Error("A late call roster response removed a newer participant");
}
await byId.get("btn-call-send-test-frame").click();

const shareCanvas = byId.get("screen-share-canvas");
const otherShares = byId.get("screen-share-others");
const shareLightbox = byId.get("modal-lightbox");
const shareZoom = byId.get("lightbox-screen");
const callDeckToggle = byId.get("btn-toggle-call-deck");
deferImageDecoding = true;
async function queueScreenEvent(command, ready) {
  const response = await window.fetch("/api/v1/calls/frame", {
    method: "POST",
    headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
    body: JSON.stringify({ room_id: testCallRoom, kind: "screen", data_b64: Buffer.from(command).toString("base64") }),
  });
  if (response.ok) {
    for (let attempt = 0; attempt < 40; attempt += 1) {
      if (ready()) return;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  }
  throw new Error("Screen event was not handled: " + command);
}
async function observeScreenEvent(command, sender) {
  const parseEvent = JSON.parse;
  let observed = false;
  JSON.parse = (text, ...args) => {
    const value = parseEvent(text, ...args);
    if (value?.event === "call_frame" && value.data?.sender_id === sender) {
      observed = true;
    }
    return value;
  };
  try {
    await queueScreenEvent(command, () => observed);
  } finally {
    JSON.parse = parseEvent;
  }
}
await queueScreenEvent("first", () => deferredImages.length === 1);
deferredImages[0].naturalWidth = 1080;
deferredImages[0].naturalHeight = 1920;
deferredImages[0].onload();
await shareCanvas.click();
if (shareCanvas.lastDrawnImage !== deferredImages[0] || shareLightbox.classList.contains("hidden")) {
  throw new Error("Opening the first decoded share should show its image and lightbox");
}
if (shareCanvas.lastDrawnRect.join(",") !== "230,0,180,320") {
  throw new Error("An incoming portrait picture should retain its shape inside the preview");
}
if (shareZoom.classList.contains("hidden") || shareZoom.lastDrawnImage !== shareCanvas ||
    byId.get("lightbox-title").textContent.includes(testCallRoom) || byId.get("lightbox-img").src ||
    !imageSaveLink.classList.contains("hidden") || imageSaveLink.href || imageSaveLink.download) {
  throw new Error("Live enlargement must have no downloadable snapshot or room ID");
}
const firstZoomDraw = shareZoom.drawCount;
await queueScreenEvent("first-update", () => deferredImages.length === 2);
deferredImages[0] = deferredImages.pop();
deferredImages[0].onload();
if (shareZoom.drawCount !== firstZoomDraw + 1 || shareZoom.lastDrawnImage !== shareCanvas ||
    shareCanvas.lastDrawnImage !== deferredImages[0]) throw new Error("Zoom must follow the presenter's next picture");
await queueScreenEvent("second", () => deferredImages.length === 2);
const secondPicture = deferredImages.pop();
secondPicture.onload();
const secondTile = otherShares.children[0];
const secondCanvas = secondTile?.children[0];
if (otherShares.classList.contains("hidden") || otherShares.children.length !== 1 ||
    shareZoom.drawCount !== firstZoomDraw + 1 || shareZoom.lastDrawnImage !== shareCanvas ||
    secondTile?.tagName !== "BUTTON" || !secondTile.children[1]?.textContent ||
    secondCanvas?.lastDrawnImage !== secondPicture || shareCanvas.lastDrawnImage !== deferredImages[0] ||
    shareLightbox.classList.contains("hidden")) {
  throw new Error("A second presenter must have a labeled tile and leave the first picture enlarged");
}
await queueScreenEvent("second-pending", () => deferredImages.length === 2);
const stoppedImage = deferredImages[1];
const stoppedUrl = stoppedImage.sourceUrl;
const lateStopDecode = stoppedImage.onload;
await queueScreenEvent("stop", () => otherShares.children.length === 0);
lateStopDecode();
await new Promise((resolve) => setTimeout(resolve, 30));
if (!otherShares.classList.contains("hidden") || otherShares.children.length || secondCanvas.lastDrawnImage ||
    shareCanvas.classList.contains("hidden") || shareCanvas.lastDrawnImage !== deferredImages[0] ||
    shareLightbox.classList.contains("hidden") || deferredImages.length !== 2 ||
    stoppedImage.sourceUrl || !revokedObjectUrls.includes(stoppedUrl)) {
  throw new Error("Stopping a tile must discard late pictures and keep the other presenter enlarged");
}
await queueScreenEvent("stop-first", () => shareCanvas.classList.contains("hidden"));
if (shareCanvas.lastDrawnImage || shareZoom.lastDrawnImage || !shareZoom.classList.contains("hidden") ||
    !shareLightbox.classList.contains("hidden") ||
    !byId.get("screen-share-panel").classList.contains("hidden")) {
  throw new Error("Stopping the last presenter must clear the picture, panel, and lightbox");
}

await queueScreenEvent("resume", () => deferredImages.length === 3);
deferredImages[2].onload();
await shareCanvas.click();
await queueScreenEvent("pending", () => deferredImages.length === 4);
const pendingImage = deferredImages[3];
const pendingUrl = pendingImage.sourceUrl;
const lateDisconnectDecode = pendingImage.onload;
const interrupted = fixtureEventStream;
holdNextSpacesSnapshot = true;
interrupted.abort();
await waitForUi(() => shareCanvas.classList.contains("hidden"), "The event stream disconnect must clear the share");
lateDisconnectDecode();
if (!rosterHeading.textContent.includes("Last known") ||
    shareCanvas.lastDrawnImage || shareZoom.lastDrawnImage || pendingImage.sourceUrl || !revokedObjectUrls.includes(pendingUrl) ||
    !shareLightbox.classList.contains("hidden")) {
  throw new Error("A disconnected viewer must discard its pixels, image URL, and enlarged preview");
}
await waitForUi(() => fixtureEventStream !== interrupted && releaseSpacesSnapshot,
  "The call must reconnect while the Spaces snapshot is loading", 2000);
try {
  await observeScreenEvent("stale-during-reconnect", "WBG0:screen-reloading");
} finally {
  releaseSpacesSnapshot();
  releaseSpacesSnapshot = null;
}
await waitForUi(() => fixtureEventStream !== interrupted && byId.get("stream-status-label").textContent === "NDJSON Live",
  "The event stream must reconnect after a share is cleared", 2000);
if (rosterHeading.textContent.includes("Last known") || !shareCanvas.classList.contains("hidden") || deferredImages.length !== 4) {
  throw new Error("A screen frame received during reconnect must not restore the share after loading history");
}
await queueScreenEvent("resume-after-reconnect", () => deferredImages.length === 5);
deferredImages[4].onload();
await shareCanvas.click();
await queueScreenEvent("pending-before-hide", () => deferredImages.length === 6);
const hiddenImage = deferredImages[5];
const hiddenUrl = hiddenImage.sourceUrl;
const lateHiddenDecode = hiddenImage.onload;
document.hidden = true;
await document.dispatch("visibilitychange");
lateHiddenDecode();
await observeScreenEvent("while-hidden", "WBG0:screen-background");
if (!shareCanvas.classList.contains("hidden") || shareCanvas.lastDrawnImage ||
    !shareLightbox.classList.contains("hidden") || deferredImages.length !== 6 ||
    hiddenImage.sourceUrl || !revokedObjectUrls.includes(hiddenUrl)) {
  throw new Error("A hidden viewer must clear its picture, release pending decodes, and skip new pictures");
}
document.hidden = false;
await document.dispatch("visibilitychange");
if (!shareCanvas.classList.contains("hidden")) {
  throw new Error("Returning to the tab must not restore the previous picture");
}
await callDeckToggle.click();
await queueScreenEvent("visible-again", () => deferredImages.length === 7);
deferredImages[6].onload();
if (shareCanvas.lastDrawnImage !== deferredImages[6]) {
  throw new Error("Returning viewers must be able to see a new live picture");
}
await queueScreenEvent("still-live", () => deferredImages.length === 8);
deferredImages[7].onload();
if (!byId.get("call-deck").classList.contains("hidden") || callDeckToggle.getAttribute("aria-expanded") !== "false" ||
    !callDeckToggle.textContent.includes("1 live screen")) {
  throw new Error("New pictures must indicate a live screen without reopening a closed deck");
}
await queueScreenEvent("peers-lost", () => shareCanvas.classList.contains("hidden"));
if (shareCanvas.lastDrawnImage || callDeckToggle.textContent.includes("live screen")) {
  throw new Error("Losing the final peer must clear the remote image while local events stay connected");
}
await callDeckToggle.click();
deferImageDecoding = false;

let stoppedTracks = 0;
let loseCapturePermission;
const screenTrack = {
  addEventListener(type, callback) { if (type === "mute") loseCapturePermission = callback; },
  getSettings() { return { displaySurface: "window" }; },
  stop() { stoppedTracks += 1; },
};
const shareStream = {
  frameSize: [1920, 1080], getVideoTracks: () => [screenTrack], getAudioTracks: () => [], getTracks: () => [screenTrack],
};
navigator.mediaDevices = {};
let finishScreenPicker;
navigator.mediaDevices.getDisplayMedia = () => new Promise((resolve) => { finishScreenPicker = resolve; });
const stopSharingControl = byId.get("screen-sharing-control");
const stopScreenButton = byId.get("btn-stop-screen-sharing");
const screenStatus = byId.get("screen-sharing-status");
const screenQuality = byId.get("call-screen-quality");
const screenAudio = byId.get("call-screen-audio");
if (screenAudio.checked) throw new Error("Sharing tab sound must require a fresh opt-in");
await globalAlerts.click();
const alertsBeforeShare = desktopAlerts.length;
const chimesBeforeShare = alertChimes;
// Keep the incoming DM out of the open conversation, which acknowledges it immediately.
const presentationContact = byId.get("conv-contact-id").textContent === bobAlertsContact
  ? "WBG0:handle_navigator" : bobAlertsContact;
async function expectQuietScreenRequest() {
  const chats = byId.get("btn-phone-chats");
  const before = chats.textContent;
  await alertsFixturePost("/api/v1/fixture/incoming-dm", { contact_id: presentationContact });
  await waitForUi(() => chats.textContent !== before, "Incoming DMs should still update unread counts");
  if (!globalAlerts.disabled || desktopAlerts.length !== alertsBeforeShare || alertChimes !== chimesBeforeShare) {
    throw new Error("Choosing or sharing a screen must pause desktop alerts and chimes");
  }
}
const requestScreen = byId.get("btn-call-screen-toggle").click();
await waitForUi(() => finishScreenPicker, "The screen request should await permission");
await expectQuietScreenRequest();
await byId.get("btn-toggle-call-deck").click();
if (stopSharingControl.classList.contains("hidden") || stopScreenButton.textContent !== "Cancel screen request" ||
    !byId.get("call-deck").classList.contains("hidden")) {
  throw new Error("A pending screen request must be cancellable outside the closed call deck");
}
await stopScreenButton.click();
finishScreenPicker(shareStream);
await requestScreen;
if (stoppedTracks !== 1 || !stopSharingControl.classList.contains("hidden") ||
    !shareCanvas.classList.contains("hidden") || releaseScreenStop || globalAlerts.disabled || screenQuality.disabled) {
  throw new Error("Cancelling before permission must discard the late screen stream");
}
await byId.get("btn-toggle-call-deck").click();
let screenCaptureOptions;
navigator.mediaDevices = {
  async getDisplayMedia(options) {
    screenCaptureOptions = options;
    return shareStream;
  },
};
await byId.get("btn-call-screen-toggle").click();
if (stopSharingControl.classList.contains("hidden") || shareCanvas.classList.contains("hidden") ||
    byId.get("screen-share-panel").classList.contains("hidden") ||
    stopScreenButton.textContent !== "Stop screen sharing") {
  throw new Error("A local capture should expose its preview and Stop control");
}
await waitForUi(() => shareCanvas.lastDrawnImage?.srcObject === shareStream,
  "An active capture should draw a picture");
if (screenCaptureOptions?.audio !== false || !screenQuality.disabled ||
    shareCanvas.width !== 640 || shareCanvas.height !== 320 || shareCanvas.lastDrawnRect.join(",") !== "35,0,569,320" ||
    screenStatus.textContent !== "Sharing a window · Screen audio off · 569 × 320 · Up to 3 fps") {
  throw new Error("The share should preserve 16:9 video and report the source, size, and audio state");
}
await expectQuietScreenRequest();
await byId.get("btn-rail-vault").click();
if (stopSharingControl.parentNode !== byId.get("modal-vault") || !byId.get("workspace-grid").inert) {
  throw new Error("The stop control must be reachable inside the active dialog");
}
await closeModalBtns[0].click();
if (stopSharingControl.parentNode !== byId.get("screen-sharing-dock") || byId.get("workspace-grid").inert) {
  throw new Error("Closing the dialog must restore the workspace and the stop control");
}
const stopSharing = byId.get("btn-stop-screen-sharing").click();
await waitForUi(() => releaseScreenStop, "The stop signal should be awaiting its route result");
if (stoppedTracks !== 2 || !stopSharingControl.classList.contains("hidden") ||
    !byId.get("screen-share-panel").classList.contains("hidden") ||
    !shareCanvas.classList.contains("hidden") || screenStatus.textContent || shareCanvas.lastDrawnImage) {
  throw new Error("Capture and its preview must stop while the route result is still pending");
}
releaseScreenStop();
await stopSharing;
if (!collectText(byId.get("toast-container")).includes("Some viewers may briefly see the last picture")) {
  throw new Error("An incomplete stop notification must explain the idle preview");
}
await alertsFixturePost("/api/v1/fixture/incoming-dm", { contact_id: presentationContact });
await waitForUi(() => desktopAlerts.length === alertsBeforeShare + 1 && alertChimes === chimesBeforeShare + 1,
  "Stopping a share must restore desktop alerts and chimes");
await globalAlerts.click();

const screenToggle = byId.get("btn-call-screen-toggle");
releaseScreenStop = null;
await screenToggle.click();
await waitForUi(() => shareCanvas.lastDrawnImage?.srcObject === shareStream,
  "The sender must have a live local picture before disconnecting");
await shareCanvas.click();
const senderStream = fixtureEventStream;
senderStream.abort();
await waitForUi(() => stoppedTracks === 3 && releaseScreenStop,
  "Losing the event stream must stop the local capture and notify viewers");
if (!stopSharingControl.classList.contains("hidden") || !shareCanvas.classList.contains("hidden") ||
    !shareLightbox.classList.contains("hidden") || shareCanvas.lastDrawnImage || shareZoom.lastDrawnImage || !screenToggle.disabled) {
  throw new Error("Local capture and both previews must clear while the stop response is pending");
}
releaseScreenStop();
await waitForUi(() => fixtureEventStream !== senderStream && !screenToggle.disabled,
  "Reconnecting must let the sender choose a new share");
if (stoppedTracks !== 3 || !stopSharingControl.classList.contains("hidden") ||
    !shareCanvas.classList.contains("hidden")) {
  throw new Error("Reconnecting must leave screen sharing off");
}

releaseScreenStop = null;
finishScreenPicker = null;
navigator.mediaDevices.getDisplayMedia = () => new Promise((resolve) => { finishScreenPicker = resolve; });
const requestBeforePeerLoss = screenToggle.click();
await waitForUi(() => finishScreenPicker, "A new screen request must be awaiting permission");
await queueScreenEvent("peers-lost", () => stopSharingControl.classList.contains("hidden"));
finishScreenPicker(shareStream);
await requestBeforePeerLoss;
if (stoppedTracks !== 4 || !shareCanvas.classList.contains("hidden") || releaseScreenStop) {
  throw new Error("Losing the last peer must discard the pending selection and release a late grant");
}
navigator.mediaDevices.getDisplayMedia = async () => shareStream;
if (screenQuality.disabled) throw new Error("Screen quality must be available between captures");
screenQuality.value = "economy";
await screenQuality.dispatch("change");
await screenToggle.click();
await waitForUi(() => shareCanvas.lastDrawnImage?.srcObject === shareStream,
  "Economy capture must draw a live picture", 2000);
if (!screenQuality.disabled || shareCanvas.width !== 384 || shareCanvas.height !== 192 ||
    shareCanvas.lastDrawnRect.join(",") !== "21,0,341,192" ||
    screenStatus.textContent !== "Sharing a window · Screen audio off · 341 × 192 · Up to 1 fps") {
  throw new Error("Economy capture must keep the window's proportions and report the lower frame rate");
}
loseCapturePermission();
await waitForUi(() => releaseScreenStop, "A muted source must notify viewers promptly");
if (stoppedTracks !== 5 || !shareCanvas.classList.contains("hidden") ||
    !byId.get("screen-share-panel").classList.contains("hidden")) {
  throw new Error("Revoking screen capture permission must remove the whole preview immediately");
}
releaseScreenStop();

const audioToggle = byId.get("btn-call-audio-toggle");
const microphoneRequests = [];
navigator.mediaDevices = {
  getUserMedia() {
    return new Promise((resolve, reject) => { microphoneRequests.push({ resolve, reject }); });
  },
};
function fixtureMicrophone() {
  const track = { readyState: "live", addEventListener() {}, stop() { this.readyState = "ended"; } };
  const stream = { getTracks: () => [track], getAudioTracks: () => [track] };
  return { track, stream };
}

const firstCapture = audioToggle.click();
const pendingMicLabel = audioToggle.textContent;
await audioToggle.click();
const nextCapture = audioToggle.click();
const staleMicrophone = fixtureMicrophone();
microphoneRequests[0].resolve(staleMicrophone.stream);
await firstCapture;
if (staleMicrophone.track.readyState !== "ended") {
  throw new Error("A microphone grant that arrives after cancellation must stop its track immediately");
}
if (pendingMicLabel !== "Cancel microphone request" || audioToggle.textContent !== pendingMicLabel) {
  throw new Error("The microphone button must keep a newer permission request cancellable");
}

let resumeMicrophone;
let attachedMicrophone = false;
let startingContext;
window.AudioContext = class extends FakeAudioContext {
  constructor(options) {
    super(options);
    startingContext = this;
    this.state = "suspended";
  }
  resume() { return new Promise((resolve) => { resumeMicrophone = resolve; }); }
  createMediaStreamSource() { attachedMicrophone = true; }
};
const startingMicrophone = fixtureMicrophone();
microphoneRequests[1].resolve(startingMicrophone.stream);
await waitForUi(() => resumeMicrophone, "The audio context must be starting before leaving");
await byId.get("btn-call-leave").click();
resumeMicrophone();
await nextCapture;
if (startingMicrophone.track.readyState !== "ended" || startingContext.state !== "closed" ||
    attachedMicrophone || audioToggle.textContent !== "Unmute microphone") {
  throw new Error("Leaving must stop microphone startup even if the audio context finishes resuming");
}
window.AudioContext = FakeAudioContext;
await byId.get("btn-call-join").click();
const deniedCapture = audioToggle.click();
microphoneRequests[2].reject(new Error("Microphone permission denied"));
await deniedCapture;
if (audioToggle.textContent !== "Unmute microphone" ||
    !collectText(byId.get("toast-container")).includes("Microphone unavailable. Audio is off.")) {
  throw new Error("Denying microphone permission must leave the call audio off");
}
const pendingMicrophoneMediaDevices = navigator.mediaDevices;
delete navigator.mediaDevices;

await audioToggle.click();
await new Promise((r) => setTimeout(r, 160));

if (audioFramesSent.length === 0) {
  throw new Error("Expected WBGPCM1 audio frames to be transmitted");
}
const rawPkt = Buffer.from(audioFramesSent[0].data_b64, "base64");
if (rawPkt.subarray(0, 7).toString("ascii") !== "WBGPCM1") {
  throw new Error("Expected WBGPCM1 header magic on audio frame");
}
const pktRate = rawPkt.readUInt16LE(7);
if (pktRate !== 8000 && pktRate !== 12000) {
  throw new Error("Unexpected WBGPCM1 sampleRate: " + pktRate);
}
if (scheduledAudioSources.length === 0 || scheduledAudioSources[0].length < 512) {
  throw new Error("Expected gapless AudioBufferSourceNode playback to be scheduled for incoming WBGPCM1 frame");
}

await byId.get("btn-call-deafen-toggle").click();
if (byId.get("btn-call-deafen-toggle").textContent !== "Deafened") {
  throw new Error("Expected Deafen button to toggle to Deafened");
}
const countAfterDeafen = scheduledAudioSources.length;
await new Promise((r) => setTimeout(r, 110));
if (scheduledAudioSources.length !== countAfterDeafen) {
  throw new Error("Expected zero speaker playback scheduling while Deafened");
}
await byId.get("btn-call-audio-toggle").click();
await byId.get("btn-call-deafen-toggle").click();

const participantAudio = byId.get("call-participant-audio");
const participantSelect = byId.get("call-audio-participant");
const participantVolume = byId.get("call-participant-volume");
const muteParticipant = byId.get("btn-mute-call-participant");
const speakerOne = bobAlertsContact;
const speakerTwo = "WBG0:audio-two";
async function participantFrame(sender) {
  const telemetry = byId.get("call-telemetry");
  const before = telemetry.textContent;
  await queueScreenEvent(`participant-audio ${sender} ${rawPkt.toString("base64")}`,
    () => telemetry.textContent !== before);
}
await participantFrame(speakerOne);
const firstSpeaker = scheduledAudioSources.at(-1);
await participantFrame(speakerTwo);
const secondSpeaker = scheduledAudioSources.at(-1);
if (callPeople.children.length !== 3 || !collectText(callPeople).includes("You") ||
    !collectText(callPeople).includes("cara · Verified contact") || !collectText(callPeople).includes("Not in contacts") ||
    collectText(callPeople).includes(testCallRoom)) {
  throw new Error("The call roster must distinguish self, a verified contact and a noncontact from room names");
}
await queueScreenEvent("speaker-screens", () => otherShares.children.length === 1 && !shareCanvas.classList.contains("hidden"));
await shareCanvas.click();
if (participantAudio.classList.contains("hidden") ||
    participantSelect.children.map((option) => option.value).join() !== `${speakerOne},${speakerTwo}` ||
    firstSpeaker.when !== secondSpeaker.when || firstSpeaker.gain === secondSpeaker.gain ||
    firstSpeaker.gain.output !== secondSpeaker.gain.output) {
  throw new Error("Participants must mix independently through the same speaker output");
}
participantVolume.value = "35";
await participantVolume.dispatch("input");
if (firstSpeaker.gain.gain.value !== 0.35 || secondSpeaker.gain.gain.value !== 1 ||
    participantVolume.getAttribute("aria-valuetext") !== "35%") {
  throw new Error("Changing one participant's volume must only change their queued audio");
}
await muteParticipant.click();
await queueScreenEvent("participant-left", () => participantSelect.children.length === 1);
if (byId.get("call-audience-details").classList.contains("hidden") ||
    !byId.get("call-destination").textContent.includes("can join without approval") ||
    !callAudienceSummary.textContent.includes("1 other listed")) {
  throw new Error("A Space call must distinguish the remaining participant from everyone who may join");
}
const beforeMuted = scheduledAudioSources.length;
await observeScreenEvent(`participant-audio ${speakerOne} ${rawPkt.toString("base64")}`, speakerOne);
await observeScreenEvent("speaker-late", speakerOne);
if (callPeople.children.length !== 2 || collectText(callPeople).includes("cara") ||
    !shareCanvas.classList.contains("hidden") || !shareLightbox.classList.contains("hidden") || shareZoom.lastDrawnImage ||
    otherShares.children.length !== 1 || scheduledAudioSources.length !== beforeMuted) {
  throw new Error("Late media must not restore a departed caller, their screen or its enlarged view. " +
    JSON.stringify({ roster: collectText(callPeople), canvas: shareCanvas.className, lightbox: shareLightbox.className,
      tiles: otherShares.children.length, extraAudio: scheduledAudioSources.length - beforeMuted }));
}
await queueScreenEvent("participant-returned", () => participantSelect.children.length === 2);
await queueScreenEvent("speaker-back", () => !shareCanvas.classList.contains("hidden"));
await participantFrame(speakerOne);
if (firstSpeaker.gain.output !== null || !secondSpeaker.gain.output ||
    scheduledAudioSources.length !== beforeMuted) {
  throw new Error("Mute must stop queued audio and survive that participant leaving and rejoining");
}
await participantFrame(speakerTwo);
if (scheduledAudioSources.length !== beforeMuted + 1) {
  throw new Error("Muting one participant must leave other participants audible");
}
participantSelect.value = speakerOne;
await participantSelect.dispatch("change");
if (muteParticipant.getAttribute("aria-pressed") !== "true" || participantVolume.value !== "35") {
  throw new Error("Returning to a participant must show their current mute and chosen volume");
}
await muteParticipant.click();
await participantFrame(speakerOne);
const unmutedSpeaker = scheduledAudioSources.at(-1).gain;
if (unmutedSpeaker === firstSpeaker.gain || unmutedSpeaker.gain.value !== 0.35) {
  throw new Error("Unmuting must restore the chosen volume for new audio only");
}
await queueScreenEvent("second-left", () => participantSelect.children.length === 1);
if (secondSpeaker.gain.output !== null || !unmutedSpeaker.output || otherShares.children.length ||
    shareCanvas.classList.contains("hidden")) {
  throw new Error("An unmuted caller leaving must clear only their queued audio and screen tile");
}

const talkButton = byId.get("btn-call-push-to-talk");
if (!talkButton.disabled) {
  throw new Error("Hold to talk must be unavailable when there is no microphone API");
}
let talkProcessor;
let talkSource;
class TalkAudioContext extends FakeAudioContext {
  createMediaStreamSource(stream) { talkSource = stream; return { connect() {}, disconnect() {} }; }
  createScriptProcessor() {
    talkProcessor = { connect() {}, disconnect() {} };
    return talkProcessor;
  }
}
window.AudioContext = TalkAudioContext;
const microphoneSamples = { inputBuffer: { getChannelData: () => new Float32Array(2048).fill(0.25) } };
let unexpectedMicRequests = 0;
for (const [surface, grant] of [
  ["browser", "live"], ["browser", "no consent"], ["window", "live"], ["monitor", "live"],
  ["browser", "none"], ["browser", "muted"], ["browser", "multiple"],
]) {
  const video = { ...fixtureMicrophone().track, kind: "video", getSettings: () => ({ displaySurface: surface }) };
  const sound = { ...fixtureMicrophone().track, kind: "audio", muted: grant === "muted" };
  const tracks = grant === "none" ? [] : grant === "multiple" ? [sound, { ...sound }] : [sound];
  const display = {
    frameSize: [1920, 1080], getVideoTracks: () => [video], getAudioTracks: () => tracks,
    getTracks: () => [video, ...tracks],
  };
  navigator.mediaDevices = {
    async getUserMedia() { unexpectedMicRequests += 1; throw new Error("Unexpected microphone request"); },
    async getDisplayMedia(options) { screenCaptureOptions = options; return display; },
  };
  const consent = grant !== "no consent";
  if (consent) screenAudio.checked = true;
  const beforeTab = audioFramesSent.length;
  talkSource = talkProcessor = null;
  await screenToggle.click();
  if (screenAudio.checked || Boolean(screenCaptureOptions.audio) !== consent ||
      (consent && screenCaptureOptions.systemAudio !== "exclude") || video.readyState !== "live" ||
      shareCanvas.classList.contains("hidden")) {
    throw new Error("Tab sound consent must apply to one picker request and exclude system audio");
  }
  const audible = surface === "browser" && grant === "live";
  const processTab = talkProcessor?.onaudioprocess;
  if (audible) {
    if (!screenStatus.textContent.includes("Tab audio on") || !audioToggle.disabled || !talkButton.disabled ||
        talkSource !== display || !processTab || sound.readyState !== "live") {
      throw new Error("Tab sound must use the selected display stream and exclude microphone capture");
    }
    processTab(microphoneSamples);
    if (audioFramesSent.length !== beforeTab + 1 ||
        Buffer.from(audioFramesSent.at(-1).data_b64, "base64").subarray(0, 7).toString("ascii") !== "WBGPCM1") {
      throw new Error("Opted-in tab sound must use the voice packet format");
    }
  } else if (!screenStatus.textContent.includes("Screen audio off") || talkSource ||
             tracks.some((track) => track.readyState !== "ended")) {
    throw new Error("Window, monitor, missing, ambiguous or unapproved sound must fall back to video only");
  }
  releaseScreenStop = null;
  const stoppingTab = stopScreenButton.click();
  await waitForUi(() => releaseScreenStop, "The tab share must send a stop signal");
  processTab?.(microphoneSamples);
  if (unexpectedMicRequests || display.getTracks().some((track) => track.readyState !== "ended") ||
      audioFramesSent.length !== beforeTab + Number(audible) || screenAudio.checked || talkProcessor?.onaudioprocess) {
    throw new Error("Stop must release both tracks and discard late sound before the route responds");
  }
  releaseScreenStop();
  await stoppingTab;
  if (audioToggle.disabled || talkButton.disabled || screenAudio.disabled) {
    throw new Error("Stopping the share must restore microphone and tab sound choices");
  }
}
const talkMic = fixtureMicrophone();
navigator.mediaDevices = { async getUserMedia() { return talkMic.stream; } };
talkButton.focus();
await talkButton.dispatch("keydown", { key: " " });
const processHeldAudio = talkProcessor.onaudioprocess;
const beforeTalk = audioFramesSent.length;
processHeldAudio(microphoneSamples);
if (audioFramesSent.length !== beforeTalk + 1 || !talkButton.classList.contains("btn-emerald")) {
  throw new Error("Holding Space on the talk button must send microphone audio and indicate capture");
}
await talkButton.dispatch("keyup", { key: " " });
processHeldAudio(microphoneSamples);
if (talkMic.track.readyState !== "ended" || talkProcessor.onaudioprocess !== null ||
    audioFramesSent.length !== beforeTalk + 1 || talkButton.classList.contains("btn-emerald")) {
  throw new Error("Releasing the talk button must stop microphone capture and discard later samples");
}

let grantTalkPermission;
const lateTalkMic = fixtureMicrophone();
navigator.mediaDevices = {
  getUserMedia() { return new Promise((resolve) => { grantTalkPermission = resolve; }); },
};
const pendingTalk = talkButton.dispatch("pointerdown", { button: 0, pointerId: 7, isPrimary: true });
await talkButton.dispatch("pointerup", { pointerId: 7 });
grantTalkPermission(lateTalkMic.stream);
await pendingTalk;
if (lateTalkMic.track.readyState !== "ended" || audioToggle.textContent !== "Unmute microphone" ||
    audioFramesSent.length !== beforeTalk + 1) {
  throw new Error("Granting microphone permission after a pointer release must leave the microphone off");
}

{
  const choose = async (name, value) => {
    const field = byId.get("call-" + name);
    field.value = value;
    await field.dispatch("change");
  };
  const key = (type, letter, extra = {}) => document.dispatch(type, {
    key: letter, code: "Key" + letter.toUpperCase(), target: document.activeElement, ...extra,
  });
  const bindings = ["talk-key", "mute-key", "deafen-key"];
  if (byId.get("call-transmit-mode").value !== "standard" || bindings.some(name => byId.get("call-" + name).value)) {
    throw new Error("A fresh call must leave the optional shortcuts off");
  }
  const microphones = [];
  navigator.mediaDevices = {
    async getUserMedia() {
      const mic = fixtureMicrophone();
      microphones.push(mic);
      return mic.stream;
    },
    async getDisplayMedia() { return shareStream; },
  };
  talkButton.focus();
  await talkButton.dispatch("keydown", { key: " ", ctrlKey: true });
  await talkButton.dispatch("keydown", { key: "Enter", altKey: true });
  document.body.focus();
  await choose("talk-key", "V");
  await choose("deafen-key", "V");
  await key("keydown", "v");
  await key("keyup", "v");
  if (!/conflict/i.test(byId.get("call-key-status").textContent) || microphones.length ||
      byId.get("btn-call-deafen-toggle").getAttribute("aria-pressed") !== "false") {
    throw new Error("Conflicting call shortcuts must disclose the conflict and perform neither action");
  }
  await choose("deafen-key", "D");
  await choose("mute-key", "M");
  for (const flag of ["ctrlKey", "altKey", "shiftKey", "metaKey", "isComposing", "repeat"]) {
    await key("keydown", "v", { [flag]: true });
  }
  byId.get("compose-input").focus();
  await key("keydown", "v");
  document.body.focus();
  document.hasFocus = () => false;
  await key("keydown", "v");
  document.hasFocus = () => true;
  await key("keydown", "m");
  if (microphones.length) throw new Error("Typing, modified keys, lost focus and mute must never open the microphone");

  await choose("transmit-mode", "hold");
  if (!audioToggle.disabled || !screenAudio.disabled || talkButton.disabled || screenToggle.disabled) {
    throw new Error("Hold mode must allow held speech and pictures without continuous or tab audio");
  }
  const requestMic = navigator.mediaDevices.getUserMedia;
  let grant;
  navigator.mediaDevices.getUserMedia = () => new Promise((resolve) => { grant = resolve; });
  const pending = key("keydown", "v");
  await waitForUi(() => grant, "The focused talk shortcut must request a microphone");
  await choose("transmit-mode", "listen");
  const late = fixtureMicrophone();
  grant(late.stream);
  await pending;
  await waitForUi(() => late.track.readyState === "ended", "Listen mode must discard a late microphone grant");
  await key("keyup", "v");
  if (!audioToggle.disabled || !talkButton.disabled || !screenToggle.disabled || !screenAudio.disabled) {
    throw new Error("Listen mode must disable outgoing microphone and screen controls");
  }

  await choose("transmit-mode", "hold");
  navigator.mediaDevices.getUserMedia = requestMic;
  await key("keydown", "v");
  await waitForUi(() => talkProcessor?.onaudioprocess, "A consented shortcut should start speech");
  await key("keyup", "v", { shiftKey: true });
  if (microphones.at(-1).track.readyState !== "ended" || talkProcessor.onaudioprocess) {
    throw new Error("Releasing a shortcut must stop capture even if a modifier changed");
  }
  const originalInterval = window.setInterval;
  let pictureTick;
  screenQuality.value = "economy";
  window.setInterval = (fn, ms) => {
    if (ms !== 1000) return originalInterval(fn, ms);
    pictureTick = fn;
    return Symbol("manual screen interval");
  };
  await screenToggle.click();
  window.setInterval = originalInterval;
  await key("keydown", "v");
  await waitForUi(() => talkProcessor?.onaudioprocess, "Hold mode must permit a new deliberate microphone request");
  let releaseVoice;
  holdVoiceFrames = new Promise((resolve) => { releaseVoice = resolve; });
  const beforeVoice = audioFramesSent.length;
  const beforePictures = sentScreenPictures;
  const priority = byId.get("call-voice-priority");
  talkProcessor.onaudioprocess(microphoneSamples);
  talkProcessor.onaudioprocess(microphoneSamples);
  pictureTick();
  if (audioFramesSent.length !== beforeVoice + 2 || sentScreenPictures !== beforePictures ||
      priority.classList.contains("hidden")) {
    throw new Error("A backed-up microphone must skip pictures and explain the reduced video rate");
  }
  holdVoiceFrames = null;
  releaseVoice();
  await waitForUi(() => priority.classList.contains("hidden"), "Voice priority must clear when audio catches up");
  pictureTick();
  if (sentScreenPictures !== beforePictures + 1) throw new Error("Screen pictures must resume after voice catches up");
  releaseScreenStop = null;
  const listening = choose("transmit-mode", "listen");
  await waitForUi(() => releaseScreenStop, "Listen mode must still signal the end of screen sharing");
  if (microphones.at(-1).track.readyState !== "ended" || talkProcessor.onaudioprocess) {
    throw new Error("Changing modes must stop a held microphone before the screen stop finishes");
  }
  releaseScreenStop();
  await listening;
  await key("keyup", "v");
  await choose("transmit-mode", "standard");
  for (const field of bindings) await choose(field, "");
}

const blurTalkMic = fixtureMicrophone();
navigator.mediaDevices = { async getUserMedia() { return blurTalkMic.stream; } };
await talkButton.dispatch("pointerdown", { button: 0, pointerId: 8, isPrimary: true });
for (const handleBlur of winListeners.get("blur") || []) handleBlur();
if (blurTalkMic.track.readyState !== "ended" || talkButton.classList.contains("btn-emerald")) {
  throw new Error("Losing window focus must stop an active held microphone");
}
await byId.get("btn-call-leave").click();
if (unmutedSpeaker.output !== null) {
  throw new Error("Leaving a call must disconnect queued participant audio");
}
let speakerChange;
let speakerGain;
window.AudioContext = class extends TalkAudioContext {
  createGain() {
    const node = super.createGain();
    speakerGain ||= node;
    return node;
  }
  setSinkId(deviceId) {
    return new Promise((resolve, reject) => { speakerChange = { deviceId, resolve, reject }; });
  }
};
const deviceChoices = [
  { kind: "audioinput", deviceId: "input-headset", label: "Headset microphone" },
  { kind: "audioinput", deviceId: "input-desk", label: "Desk microphone" },
  { kind: "audioinput", deviceId: "input-failed", label: "Unavailable microphone" },
  { kind: "audiooutput", deviceId: "output-headset", label: "Headset speakers" },
  { kind: "audiooutput", deviceId: "output-desk", label: "Desk speakers" },
  { kind: "videoinput", deviceId: "camera-device", label: "Unrelated camera" },
];
let deviceQueries = 0;
const selectedInputs = [];
navigator.mediaDevices = {
  async enumerateDevices() { deviceQueries += 1; return deviceChoices; },
  async getUserMedia({ audio }) {
    const microphone = fixtureMicrophone();
    selectedInputs.push({ id: audio.deviceId?.exact, ...microphone });
    if (audio.deviceId?.exact === "input-failed") throw new Error("device unavailable");
    return microphone.stream;
  },
};
await byId.get("btn-call-join").click();
const callDevices = byId.get("call-devices");
const micDevice = byId.get("call-audio-input");
const speakerDevice = byId.get("call-audio-output");
if (deviceQueries || callDevices.classList.contains("hidden") || speakerDevice.disabled) {
  throw new Error("Device enumeration must wait for the joined caller to open Call devices");
}
callDevices.open = true;
await callDevices.dispatch("toggle");
if (!collectText(micDevice).includes("Headset microphone") || !collectText(speakerDevice).includes("Desk speakers") ||
    collectText(micDevice).includes("Unrelated camera")) {
  throw new Error("The audio device choices must show only their respective audio inputs and outputs");
}
micDevice.value = "input-headset";
await micDevice.dispatch("change");
if (selectedInputs.length) throw new Error("Selecting an idle microphone must not start capture");
await audioToggle.click();
micDevice.value = "input-desk";
await micDevice.dispatch("change");
if (selectedInputs.map(({ id }) => id).join() !== "input-headset,input-desk" ||
    selectedInputs[0].track.readyState !== "ended" || audioToggle.textContent !== "Mute microphone") {
  throw new Error("Switching live microphones must stop the old stream and request only the chosen device");
}
micDevice.value = "input-failed";
await micDevice.dispatch("change");
if (selectedInputs.length !== 3 || selectedInputs.at(-1).id !== "input-failed" ||
    selectedInputs[1].track.readyState !== "ended" || audioToggle.textContent !== "Unmute microphone") {
  throw new Error("A failed microphone switch must leave capture off");
}

speakerDevice.value = "output-headset";
const switchingSpeaker = speakerDevice.dispatch("change");
if (speakerChange.deviceId !== "output-headset" || speakerGain.gain.value !== 0 || !speakerDevice.disabled) {
  throw new Error("Playback must be muted while the chosen output is being applied");
}
speakerChange.resolve();
await switchingSpeaker;
speakerDevice.value = "output-desk";
const failingSpeaker = speakerDevice.dispatch("change");
speakerChange.reject(new Error("permission denied"));
await failingSpeaker;
if (speakerDevice.value !== "output-headset" || speakerGain.gain.value !== 1) {
  throw new Error("A rejected speaker selection must retain the previous output");
}
deviceChoices.splice(deviceChoices.findIndex(({ deviceId }) => deviceId === "output-headset"), 1);
await callDevices.dispatch("toggle");
if (speakerGain.gain.value !== 0 || speakerDevice.selectedIndex !== -1 ||
    !byId.get("call-audio-device-status").textContent.includes("Speaker unavailable")) {
  throw new Error("An unplugged selected speaker must pause playback until the caller chooses an output");
}
speakerDevice.value = "";
const restoreSpeaker = speakerDevice.dispatch("change");
speakerChange.resolve();
await restoreSpeaker;
if (speakerGain.gain.value !== 1) throw new Error("Explicitly choosing the default speaker must resume playback");
micDevice.value = "input-headset";
await micDevice.dispatch("change");
await audioToggle.click();
const liveBeforeGap = selectedInputs.at(-1).track;
if (liveBeforeGap.readyState !== "live" || audioToggle.textContent !== "Mute microphone") {
  throw new Error("The selected microphone must be live before the event gap");
}
await byId.get("btn-call-deafen-toggle").click();
const micStream = fixtureEventStream;
const inputCount = selectedInputs.length;
holdNextSpacesSnapshot = true;
micStream.abort();
await waitForUi(() => releaseSpacesSnapshot && liveBeforeGap.readyState === "ended",
  "The microphone must stop before the reconnect snapshot finishes", 2500);
if (!callAudienceSummary.textContent.includes("Last known")) {
  throw new Error("A disconnected Space call must not claim its audience is current");
}
if (!audioToggle.disabled || !talkButton.disabled) throw new Error("Capture must wait for reconnect");
await audioToggle.click();
micDevice.value = "input-desk";
await micDevice.dispatch("change");
releaseSpacesSnapshot();
releaseSpacesSnapshot = null;
await waitForUi(() => !audioToggle.disabled && fixtureEventStream !== micStream,
  "Explicit unmute must be available after the call reconnects", 2500);
if (callAudienceSummary.textContent.includes("Last known") || !callAudienceSummary.textContent.includes("No one else listed")) {
  throw new Error("Only the refreshed audience should remain after the event gap");
}
if (selectedInputs.length !== inputCount || audioToggle.textContent !== "Unmute microphone" ||
    speakerGain.gain.value !== 0 || byId.get("btn-call-deafen-toggle").getAttribute("aria-pressed") !== "true") {
  throw new Error("A device change and reconnect must keep capture off and speakers deafened");
}
await audioToggle.click();
if (selectedInputs.length !== inputCount + 1 || selectedInputs.at(-1).id !== "input-desk") {
  throw new Error("Only an explicit unmute may resume with the chosen device");
}
await audioToggle.click();
micDevice.value = "input-headset";
await micDevice.dispatch("change");
if (selectedInputs.at(-1).track.readyState !== "ended" || selectedInputs.length !== inputCount + 1) {
  throw new Error("Switching a muted input must never reopen the microphone");
}
await byId.get("btn-call-leave").click();
if (callDevices.open || micDevice.children.length !== 1 || speakerDevice.children.length !== 1) {
  throw new Error("Leaving a call must clear the old device names and choices");
}
window.AudioContext = FakeAudioContext;
delete navigator.mediaDevices;
await byId.get("btn-call-join").click();
if (!participantAudio.classList.contains("hidden") || participantSelect.children.length) {
  throw new Error("Leaving a call must clear its participant controls");
}
await participantFrame(speakerOne);
if (participantVolume.value !== "100" || muteParticipant.getAttribute("aria-pressed") !== "false") {
  throw new Error("Participant audio preferences must reset for a newly joined call");
}

await byId.get("btn-call-leave").click();
{
  const format = byId.get("call-format");
  const join = byId.get("btn-call-join");
  const mode = byId.get("call-transmit-mode");
  if (byId.get("call-format-field").classList.contains("hidden") || format.value !== "discussion") {
    throw new Error("A Space channel must open in normal group call mode");
  }
  const captures = [];
  navigator.mediaDevices = {
    async getUserMedia() { captures.push("input"); throw new Error("Unexpected capture"); },
    async getDisplayMedia() { captures.push("screen"); throw new Error("Unexpected capture"); },
  };
  format.value = "broadcast";
  await format.dispatch("change");
  if (join.textContent !== "Join as listener" || !byId.get("call-destination").textContent.includes("Listen only")) {
    throw new Error("Listeners must see their role before joining");
  }
  await join.click();
  if (testCallRoom !== "broadcast-chan-audio-fixture" || !format.disabled || !mode.disabled ||
      mode.value !== "listen" || !collectText(callPeople).includes("You · Listener")) {
    throw new Error("Broadcast membership must be isolated from the ordinary channel");
  }
  mode.value = "standard";
  await mode.dispatch("change");
  for (const id of ["audio-toggle", "push-to-talk", "camera-toggle", "screen-toggle", "send-test-frame"]) {
    const button = byId.get("btn-call-" + id);
    if (!button.disabled) throw new Error("Listener control enabled: " + id);
    await button.dispatch("click");
  }
  if (captures.length || mode.value !== "listen" || byId.get("btn-call-deafen-toggle").disabled) {
    throw new Error("A listener must retain playback controls without opening any capture device");
  }
  await byId.get("btn-call-leave").click();
  format.value = "discussion";
  await format.dispatch("change");
  if (byId.get("call-custom-room-input").value !== "chan-audio-fixture" || mode.disabled) {
    throw new Error("Leaving a broadcast must restore access to its separate discussion");
  }
  delete navigator.mediaDevices;
}
await contactButton("cara").click();
byId.get("call-custom-room-input").value = "";
let permitCamera;
const cameraRequests = [];
const cameraChoices = [
  { kind: "videoinput", deviceId: "camera-front", label: "Front camera" },
  { kind: "videoinput", deviceId: "camera-back", label: "Rear camera" },
];
navigator.mediaDevices = {
  async enumerateDevices() { return cameraChoices; },
  getUserMedia(options) {
    if (options.audio !== false || !options.video) throw new Error("Camera consent must exclude microphone capture");
    cameraRequests.push(options.video.deviceId?.exact);
    return new Promise((resolve) => { permitCamera = resolve; });
  },
};
await byId.get("btn-call-join").click();
const startCamera = byId.get("btn-call-camera-toggle");
if (!byId.get("call-audience-details").classList.contains("hidden") || callAudienceSummary.textContent) {
  throw new Error("A direct call must not display the previous Space audience");
}
const cameraSelect = byId.get("call-camera-input");
const cameraControl = byId.get("call-camera-device");
if (!startCamera.disabled || cameraRequests.length || !cameraControl.classList.contains("hidden")) {
  throw new Error("Joining alone must leave camera sharing and its selector unavailable");
}
await queueScreenEvent("camera-peer-joined", () => !startCamera.disabled);
callDevices.open = true;
await callDevices.dispatch("toggle");
if (cameraControl.classList.contains("hidden") || !collectText(cameraSelect).includes("Front camera") ||
    !collectText(cameraSelect).includes("Rear camera")) {
  throw new Error("Call devices must list available cameras in a verified DM call");
}
cameraSelect.value = "camera-front";
await cameraSelect.dispatch("change");
if (cameraRequests.length) throw new Error("Choosing a camera must wait for Start camera before capture");
const firstCamera = startCamera.click();
await waitForUi(() => permitCamera, "Camera permission was not requested");
await byId.get("btn-stop-camera-sharing").click();
let cameraTracksStopped = 0;
const cameraTrack = { addEventListener() {}, stop() { cameraTracksStopped += 1; } };
const cameraStream = { getVideoTracks: () => [cameraTrack], getTracks: () => [cameraTrack] };
permitCamera(cameraStream);
await firstCamera;
if (cameraTracksStopped !== 1 || cameraFramesSent.length || !byId.get("camera-sharing-actions").classList.contains("hidden")) {
  throw new Error("Canceling camera permission must discard a late stream without a frame");
}
permitCamera = null;
const cameraStart = startCamera.click();
await waitForUi(() => permitCamera, "The second camera request did not start");
const cameraPreview = byId.get("call-local-camera");
cameraPreview.videoWidth = 320;
cameraPreview.videoHeight = 240;
permitCamera(cameraStream);
await cameraStart;
await waitForUi(() => cameraFramesSent.some((frame) => frame.data_b64), "A camera picture was not sent");
if (cameraPreview.srcObject !== cameraStream || startCamera.getAttribute("aria-pressed") !== "true" ||
    cameraRequests.join() !== "camera-front,camera-front") {
  throw new Error("The camera preview must show only after consent");
}
const remoteCamera = byId.get("call-remote-camera");
await queueScreenEvent("camera-picture", () => Boolean(remoteCamera.src));
const cameraUrl = remoteCamera.src;
await queueScreenEvent("camera-stop", () => !remoteCamera.src);
await new Promise((resolve) => setTimeout(resolve, 40));
if (remoteCamera.src || !revokedObjectUrls.includes(cameraUrl) || cameraPreview.srcObject !== cameraStream) {
  throw new Error("A remote camera stop must reject stale pictures and preserve local capture");
}
cameraSelect.value = "camera-back";
await cameraSelect.dispatch("change");
if (cameraTracksStopped !== 2 || cameraRequests.length !== 2 || cameraPreview.srcObject ||
    cameraFramesSent.at(-1)?.data_b64 !== "") {
  throw new Error("Changing cameras must stop the previous stream without starting the new one");
}
permitCamera = null;
const startRearCamera = startCamera.click();
await waitForUi(() => permitCamera, "The selected rear camera was not requested");
permitCamera(cameraStream);
await startRearCamera;
if (cameraRequests.at(-1) !== "camera-back" || cameraPreview.srcObject !== cameraStream) {
  throw new Error("Restart must request the selected camera exactly");
}
const beforeHiddenStop = cameraFramesSent.length;
document.hidden = true;
await document.dispatch("visibilitychange");
await waitForUi(() => cameraFramesSent.length > beforeHiddenStop && cameraFramesSent.at(-1)?.data_b64 === "",
  "Hiding a camera sender must send a new stop");
if (cameraTracksStopped !== 3 || cameraPreview.srcObject ||
    !byId.get("call-camera-panel").classList.contains("hidden")) {
  throw new Error("Hiding the call must release the camera and clear its preview");
}
document.hidden = false;
await document.dispatch("visibilitychange");
await waitForUi(() => !startCamera.disabled, "The previous camera stop must finish before another capture");
permitCamera = null;
const restartCamera = startCamera.click();
await waitForUi(() => permitCamera, "The camera did not start again after becoming visible");
permitCamera(cameraStream);
await restartCamera;
const removedCamera = cameraChoices.pop();
await callDevices.dispatch("toggle");
if (cameraTracksStopped !== 4 || cameraPreview.srcObject || !startCamera.disabled ||
    !collectText(cameraSelect).includes("Selected camera unavailable") || cameraRequests.length !== 4) {
  throw new Error("Losing the selected camera must stop capture and preserve the unavailable selection");
}
cameraChoices.push(removedCamera);
await callDevices.dispatch("toggle");
await waitForUi(() => !startCamera.disabled, "A returned camera should be available to start again");
if (cameraRequests.length !== 4 || cameraPreview.srcObject) {
  throw new Error("A returned camera must wait for explicit consent to share again");
}
await byId.get("btn-call-leave").click();
if (cameraSelect.value || cameraSelect.children.length !== 1) {
  throw new Error("Leaving a call must clear the selected camera and its choices");
}
delete navigator.mediaDevices;
// The later vault-lock check needs a local room that survives removal of the test Space.
byId.get("call-custom-room-input").value = "fixture-local-room";
await byId.get("btn-call-join").click();

// 5. Create Space, create channel, and join Space (regression guard for normalizeSpace)
callSpaceFixture = null;
const sameNameContacts = [];
for (const handle of ["casey_101001", "casey_101002"]) {
  const result = await alertsFixturePost("/api/v1/contacts/resolve", { address: handle + "@example.org", alias: "Casey" });
  sameNameContacts.push((await result.json()).contact_id);
}
byId.get("create-space-name").value = "Reef Lab";
await byId.get("create-space-form").dispatch("submit");
await new Promise((r) => setTimeout(r, 60));
if (byId.get("space-header-title").textContent !== "Reef Lab") {
  throw new Error("Expected Space header 'Reef Lab', got: " + byId.get("space-header-title").textContent);
}
byId.get("create-channel-name").value = "general";
byId.get("create-channel-kind").value = "text";
peerChannelMessage = "owner-moderation-sample";
await byId.get("create-channel-form").dispatch("submit");
await new Promise((r) => setTimeout(r, 60));
if (byId.get("conv-title").textContent !== "general") {
  throw new Error("Expected channel title 'general', got: " + byId.get("conv-title").textContent);
}
if (!messageAction(messageCardById("owner-moderation-sample"), "Delete") ||
    messageAction(messageCardById("owner-moderation-sample"), "Delete for me")) {
  throw new Error("A Space owner can delete another member's channel post");
}
const threadInput = byId.get("thread-compose-input");
const openFixtureThread = id => messageAction(messageCardById(id), "Thread").click();
await openFixtureThread("owner-moderation-sample");
if (!collectText(messageCardById("owner-moderation-sample")).includes("Signed edit") ||
    !collectText(byId.get("thread-root-container")).includes("only the edited text")) {
  throw new Error("Signed history needs a text-only explanation in chat and the thread");
}
threadInput.value = "An offscreen thread draft before lock";
await threadInput.dispatch("input");
await byId.get("compose-dock").dispatch("drop", { dataTransfer: { files: [pickerFile] } });
if (!byId.get("dm-placement").classList.contains("hidden") || byId.get("dm-placement-routers").children.length ||
    !mediaUploads.at(-1).channel_id?.startsWith("chan-") || "contact_id" in mediaUploads.at(-1)) {
  throw new Error("Channel uploads must carry only their own scope and clear DM router controls");
}
if (!byId.get("modal-backdrop").classList.contains("hidden")) {
  await byId.get("modal-backdrop").click();
}
const spaceAudience = byId.get("space-audience");
const spaceRoster = byId.get("space-members-list");
const spaceRole = byId.get("inspector-epoch-summary");
const spaceOwnerControls = ["btn-open-space-invite", "btn-open-space-revoke", "space-invite-form", "space-revoke-form",
  "btn-open-create-channel", "modal-create-channel-section"];
const spaceControlHidden = id => byId.get(id).classList.contains("hidden");
await spaceAudience.click();
if (spaceControlHidden("inspector-members-pane") || spaceOwnerControls.some(spaceControlHidden) ||
    !spaceRole.textContent.includes("You are the owner") || !spaceAudience.textContent.includes("Only you") ||
    spaceMembershipCalls.length) {
  throw new Error("Opening the owner's roster must show the audience without issuing an invite");
}
const excludedList = byId.get("space-excluded-list");
const excludedAction = text => findNodes(excludedList, n => n.tagName === "BUTTON" && n.textContent === text)[0];
const invitePicker = byId.get("space-invite-contact-select");
const offersContact = () => invitePicker.children.some(option => option.value === bobAlertsContact);
const inviteManual = byId.get("space-invite-contact-manual");
const inviteCancel = byId.get("space-invite-cancel");
const inviteConfirm = byId.get("space-invite-confirm");
const reviewSpaceInvite = () => byId.get("space-invite-form").dispatch("submit");
const reviewedAccount = byId.get("space-invite-account");
const reviewedRecipient = byId.get("space-invite-recipient");
const reviewedAudience = byId.get("space-invite-audience");
const inviteShortId = id => id.slice(0, 13) + "…" + id.slice(-6);
for (const id of sameNameContacts) {
  const label = invitePicker.children.find(option => option.value === id)?.textContent;
  if (!label?.includes("Casey") || !label.includes(inviteShortId(id))) {
    throw new Error("The Space picker must distinguish contacts with identical names by account ID");
  }
}
invitePicker.value = sameNameContacts[0];
await invitePicker.dispatch("change");
await reviewSpaceInvite();
const spaceOwnerId = "WBG0:local_acct_01";
const spaceBase = inviteReviewCalls[0]?.path.split("/invite-review")[0];
if (!spaceBase || !isDeepStrictEqual(inviteReviewCalls, [{
  path: spaceBase + "/invite-review", method: "POST", body: { contact_id: sameNameContacts[0] },
}])) throw new Error("The host must independently review the selected recipient");
if (spaceControlHidden("space-invite-review") || document.activeElement !== inviteCancel ||
    !spaceAudience.textContent.includes("May miss member removals") ||
    !byId.get("space-invite-record-warning").textContent.includes("Create a replacement Space") ||
    !reviewedRecipient.textContent.includes("Casey") || !reviewedRecipient.textContent.includes("Unverified") ||
    !reviewedRecipient.textContent.includes(inviteShortId(sameNameContacts[0])) ||
    reviewedAccount.textContent !== sameNameContacts[0] || byId.get("space-invite-details").open ||
    !reviewedAudience.textContent.includes("Reef Lab") || !reviewedAudience.textContent.includes("earlier messages") ||
    reviewedAudience.textContent.includes("already") || spaceMembershipCalls.length) {
  throw new Error("Review must identify the recipient and earlier history risk before granting access");
}
byId.get("space-invite-details").open = true;
await inviteCancel.click();
await inviteConfirm.click();
if (!spaceControlHidden("space-invite-review") || reviewedAccount.textContent ||
    byId.get("space-invite-details").open || spaceMembershipCalls.length) {
  throw new Error("Cancel must clear the recipient and invalidate confirmation");
}
await reviewSpaceInvite();
inviteManual.value = sameNameContacts[1];
await inviteManual.dispatch("input");
await inviteConfirm.click();
if (!spaceControlHidden("space-invite-review") || spaceMembershipCalls.length) {
  throw new Error("Editing the reviewed target must require a fresh review even for the same display name");
}
const previewTarget = { space_id: spaceBase.split("/").at(-1), space_name: "Reef Lab",
  legacy_record: true, contact_id: sameNameContacts[1] };
const currentCasey = { ...previewTarget, owner_id: spaceOwnerId, epoch: 1, members: [spaceOwnerId], alias: "Casey", verified: false };
for (const preview of [
  { ...previewTarget, review: { ...currentCasey, contact_id: sameNameContacts[0] } },
  { ...previewTarget, space_id: "another-space", review: currentCasey },
  { ...previewTarget, review: { ...currentCasey, members: [...currentCasey.members, bobAlertsContact] } },
  { ...previewTarget, review: { ...currentCasey, legacy_record: false } },
  null,
]) {
  mockInviteReview = () => preview ? Response.json(preview) : Response.json({ error: "not_found" }, { status: 404 });
  await reviewSpaceInvite();
  await inviteConfirm.click();
  if (!spaceControlHidden("space-invite-review") || reviewedAccount.textContent || spaceMembershipCalls.length) {
    throw new Error("Unavailable or mismatched invitation review must never fall back to an immediate grant");
  }
}
let releaseInvitePreview;
mockInviteReview = () => new Promise(resolve => { releaseInvitePreview = resolve; });
const lateInvitePreview = reviewSpaceInvite();
await waitForUi(() => releaseInvitePreview, "Expected a delayed invitation preview");
inviteManual.value = sameNameContacts[0];
await inviteManual.dispatch("input");
inviteManual.value = sameNameContacts[1];
await inviteManual.dispatch("input");
releaseInvitePreview(Response.json({ ...previewTarget, review: currentCasey }));
await lateInvitePreview;
mockInviteReview = null;
await inviteConfirm.click();
if (!spaceControlHidden("space-invite-review") || spaceMembershipCalls.length) {
  throw new Error("An edited recipient must invalidate the pending preview even if the original ID is entered again");
}
invitePicker.value = bobAlertsContact;
await invitePicker.dispatch("change");
await reviewSpaceInvite();
if (!reviewedRecipient.textContent.includes("Verified") || reviewedAccount.textContent !== bobAlertsContact ||
    spaceMembershipCalls.length) throw new Error("Check the verified account before confirming the invitation");
rejectNextSpaceInvite = true;
await inviteConfirm.click();
await inviteConfirm.click();
if (rejectNextSpaceInvite || spaceMembershipCalls.length || !spaceControlHidden("space-invite-review") ||
    !spaceControlHidden("space-invite-output-wrap")) throw new Error("A stale grant must require a new review without retrying");
await reviewSpaceInvite();
await inviteConfirm.click();
const expectedReview = { ...currentCasey, contact_id: bobAlertsContact, alias: "cara", verified: true };
if (spaceMembershipCalls[0]?.path !== spaceBase + "/invite-reviewed" ||
    !isDeepStrictEqual(spaceMembershipCalls[0]?.body, { contact_id: bobAlertsContact, review: expectedReview })) {
  throw new Error("Confirm must send the reviewed identity and exact Space membership snapshot");
}
await waitForUi(() => spaceAudience.textContent.includes("All 2 Space members"), "Missing test Space member");
const rosterReview = () => findNodes(spaceRoster, n => n.tagName === "BUTTON")[0].click();
const revokeCancel = byId.get("space-revoke-cancel");
const revokeConfirm = byId.get("space-revoke-confirm");
const revokeInput = byId.get("space-revoke-member-input");
const expectedRemoval = { owner_id: spaceOwnerId, epoch: 1, alias: "cara", verified: true,
  space_id: previewTarget.space_id, space_name: "Reef Lab",
  members: [spaceOwnerId, bobAlertsContact].sort(), member_id: bobAlertsContact, legacy_record: true };
await rosterReview();
if (!isDeepStrictEqual(revokeReviewCalls, [{ path: spaceBase + "/revoke-review", body: { member_id: bobAlertsContact } }]) ||
    spaceControlHidden("space-revoke-review") || document.activeElement !== revokeCancel ||
    !byId.get("space-revoke-recipient").textContent.includes("cara · Verified") ||
    byId.get("space-revoke-account").textContent !== bobAlertsContact ||
    !byId.get("space-revoke-space").textContent.includes("Reef Lab") ||
    !byId.get("space-revoke-record-warning").textContent.includes("including removals") || spaceMembershipCalls.length !== 1) {
  throw new Error("Review the Space, alias, verification and full account before removing a member");
}
await revokeCancel.click();
await revokeConfirm.click();
if (spaceMembershipCalls.length !== 1 || !spaceControlHidden("space-revoke-review") ||
    byId.get("space-revoke-account").textContent || revokeInput.value) throw new Error("Cancel must discard removal authority");
mismatchRevokeRoster = true;
await rosterReview();
mismatchRevokeRoster = false;
await revokeConfirm.click();
if (!spaceControlHidden("space-revoke-review") || spaceMembershipCalls.length !== 1) {
  throw new Error("An unseen member invalidates removal even at the same epoch");
}
const manualReview = async () => {
  revokeInput.value = bobAlertsContact;
  await revokeInput.dispatch("input");
  await byId.get("space-revoke-form").dispatch("submit");
};
await manualReview();
revokeInput.value = spaceOwnerId;
await revokeInput.dispatch("input");
await revokeConfirm.click();
if (!spaceControlHidden("space-revoke-review") || spaceMembershipCalls.length !== 1) throw new Error("Edited removal must be reviewed again");
await manualReview();
rejectNextRevoke = true;
await revokeConfirm.click();
await revokeConfirm.click();
if (rejectNextRevoke || spaceMembershipCalls.length !== 1 || !spaceControlHidden("space-revoke-review") ||
    !byId.get("space-revoke-status").textContent.includes("Review removal again")) {
  throw new Error("Stale approval cannot trigger a retry or an unreviewed removal");
}
await manualReview();
await revokeConfirm.click();
if (!isDeepStrictEqual(spaceMembershipCalls[1], { path: spaceBase + "/revoke-reviewed",
    body: { member_id: bobAlertsContact, review: expectedRemoval, confirm: true } })) {
  throw new Error("Remove only the explicitly confirmed member using the entire review");
}
await waitForUi(() => excludedAction("Allow invitations again"), "Owner must see the excluded member");
byId.get("space-invite-contact-manual").value = bobAlertsContact;
await byId.get("space-invite-form").dispatch("submit");
if (offersContact() || spaceMembershipCalls.length !== 2 || !byId.get("space-lift-status").textContent.includes("excluded")) {
  throw new Error("The invite picker and pasted account ID must both respect a Space exclusion");
}
await excludedAction("Allow invitations again").click();
const staleAllow = excludedAction("Confirm");
if (!staleAllow || document.activeElement !== excludedAction("Cancel") ||
    !collectText(excludedList).includes("grants no access") || !collectText(excludedList).includes("earlier messages")) {
  throw new Error("Review must make later history disclosure clear and focus Cancel first");
}
await excludedAction("Cancel").click();
await staleAllow.click();
await excludedAction("Allow invitations again").click();
if (spaceMembershipCalls.length !== 2) throw new Error("Review and cancellation must not change access");
await excludedAction("Confirm").click();
await waitForUi(() => offersContact() && !excludedList.children.length, "Lifting must restore the invitation option");
const lift = spaceMembershipCalls.at(-1);
if (spaceMembershipCalls.length !== 3 || !lift.path.endsWith("/lift-revocation") ||
    lift.body.member_id !== bobAlertsContact || lift.body.expected_epoch !== 2 ||
    !spaceAudience.textContent.includes("Only you") || byId.get("space-invite-code-out").textContent) {
  throw new Error("Explicitly allowing invitations must not issue an invite or restore membership");
}
inviteManual.value = bobAlertsContact;
await inviteManual.dispatch("input");
await reviewSpaceInvite();
if (reviewedAccount.textContent !== bobAlertsContact || reviewedAudience.textContent.includes("already") ||
    spaceMembershipCalls.length !== 3) throw new Error("A lifted exclusion still requires a new membership review");
await inviteConfirm.click();
await waitForUi(() => spaceAudience.textContent.includes("All 2 Space members, including you"),
  "Inviting a contact must update the channel audience before copying a code");
const staleRevoke = findNodes(spaceRoster, node => node.tagName === "BUTTON")[0];
if (!staleRevoke || !byId.get("thread-audience").textContent.includes(spaceAudience.textContent) ||
    spaceMembershipCalls.length !== 4 || spaceMembershipCalls.at(-1).body.contact_id !== bobAlertsContact) {
  throw new Error("The owner can remove the new member and threads share the channel's updated audience");
}
await reviewSpaceInvite();
if (!reviewedAudience.textContent.includes("already") || spaceMembershipCalls.length !== 4) {
  throw new Error("Reissuing an invitation must explain existing access and wait for confirmation");
}
await inviteConfirm.click();
if (spaceMembershipCalls.length !== 5 || !isDeepStrictEqual(spaceMembershipCalls.at(-1).body, {
    contact_id: bobAlertsContact, review: { ...expectedReview, epoch: 2, members: [bobAlertsContact, spaceOwnerId] },
})) throw new Error("Reissue must return the host's original roster order and updated epoch");
const spaceInvite = byId.get("space-invite-code-out");
navigator.clipboard.writeText = async () => { throw new Error("Clipboard access denied"); };
await byId.get("btn-copy-space-invite").click();
navigator.clipboard.writeText = writeToClipboard;
const manualSpaceInvite = document.activeElement;
const fullSpaceInvite = manualSpaceInvite.value;
if (!manualSpaceInvite.classList.contains("manual-code-copy") || !fullSpaceInvite.startsWith("WBG0:space_inv_") ||
    spaceInvite.textContent !== fullSpaceInvite.slice(0, 13) + "…" + fullSpaceInvite.slice(-6) ||
    manualSpaceInvite.selectionStart !== 0 || manualSpaceInvite.selectionEnd !== fullSpaceInvite.length) {
  throw new Error("Clipboard denial should select the full Space invite");
}
const acknowledgeRemoval = byId.get("space-remove-understood");
const removeSpace = byId.get("space-remove-confirm");
const exportPlain = byId.get("space-export-plain");
const exportMine = byId.get("space-export-mine");
const postExportStatus = byId.get("space-export-status");
const myPosts = { format: "wobbegong-space-posts", version: 1, omitted_unconfirmed: 2,
  posts: [{ created_at_ms: 123, edited_at_ms: null, text: "Original post" },
    { created_at_ms: 456, edited_at_ms: 457, text: "Edited ✨" }] };
const startPostExport = () => {
  finishSpaceExport = null;
  const pending = exportMine.click();
  if (!finishSpaceExport || !exportMine.disabled) throw new Error("Expected one pending post export");
  return pending;
};
const allowPostExport = async () => {
  if (spaceControlHidden("space-post-export") || exportPlain.checked || !exportMine.disabled) {
    throw new Error("An export needs fresh consent from either the owner or member");
  }
  const before = spaceExportCalls.length;
  await exportMine.click();
  exportPlain.checked = true;
  await exportPlain.dispatch("change");
  if (spaceExportCalls.length !== before || exportMine.disabled) throw new Error("Consent alone cannot start a download");
};
const checkSpaceRules = async accepted => {
  await byId.get("btn-space-rules").click();
  const status = byId.get("space-rules-status").textContent;
  if (accepted && !byId.get("space-rules-record-warning").textContent.includes("including removals")) {
    throw new Error("The rules response must surface an older record even when the list omitted that flag");
  }
  if (!status.includes("version 2") || !status.includes(accepted ? "Accepted on" : "No acceptance recorded") ||
      !isDeepStrictEqual(byId.get("space-rules-list").children.map(n => n.textContent), entryRules)) {
    throw new Error("Membership alone must never imply acceptance of displayed rules");
  }
  if (spaceControlHidden("space-local-removal") === accepted || !removeSpace.disabled || acknowledgeRemoval.checked) {
    throw new Error("Only the member should see removal and it must start unconfirmed");
  }
  await removeSpace.click();
  if (spaceRemovalCalls.length) throw new Error("Opening rules must never consent to removal");
  await allowPostExport();
  const downloads = savedDownloadNames.length;
  const pending = startPostExport();
  const path = accepted ? "/api/v1/spaces/joined-space-code/export-mine" :
    spaceBase + "/export-mine";
  if (!isDeepStrictEqual(spaceExportCalls.at(-1), { path, method: "POST", body: { user_consented: true } })) {
    throw new Error("Export only the current Space with explicit consent");
  }
  if (accepted) await byId.get("modal-backdrop").click();
  finishSpaceExport(Response.json({ ...myPosts, space_id: "private-space",
    posts: myPosts.posts.map(post => ({ ...post, sender_id: spaceOwnerId, media_key: "omit" })) }));
  await pending;
  if (exportPlain.checked || !exportMine.disabled || acknowledgeRemoval.checked || !removeSpace.disabled ||
      savedDownloadNames.length !== downloads + (accepted ? 0 : 1)) {
    throw new Error("A closed dialog must discard late exports and export consent cannot authorize removal");
  }
  if (accepted) return;
  if (savedDownloadNames.at(-1) !== "wobbegong-space-posts.json" ||
      !isDeepStrictEqual(JSON.parse(await lastJsonDownload.text()), myPosts) ||
      !postExportStatus.textContent.includes("2 posts") || !postExportStatus.textContent.includes("2 unconfirmed")) {
    throw new Error("Export must save only text, dates and counts under a fixed filename");
  }
  await allowPostExport();
  const malformed = startPostExport();
  finishSpaceExport(Response.json({ ...myPosts, posts: [{ ...myPosts.posts[0], text: { key: "omit" } }] }));
  await malformed;
  if (savedDownloadNames.length !== downloads + 1) throw new Error("Malformed text must fail without a download");
  await byId.get("modal-backdrop").click();
};
await checkSpaceRules(false);
pendingSpaces = ["dismiss-this", "joined-space-incomplete"].map(space_id => ({
  space_id, space_name: "Joined Mesh Guild", owner_id: "WBG0:host_01",
}));
fixtureEventStream.invitationsChanged();
await waitForUi(() => byId.get("space-invitation-count").textContent === "2",
  "Incoming Space offers should be discoverable without joining");
const pendingReview = () => byId.get("space-invitations-list").querySelectorAll("button")[0];
const enterCode = byId.get("join-space-code");
const reviewEntry = () => byId.get("join-space-form").dispatch("submit");
const agreeRules = byId.get("join-space-agree");
const agreeHouse = byId.get("join-space-house-agree");
const acceptSpace = byId.get("join-space-accept");
const agreeAndJoin = async () => {
  agreeRules.checked = true;
  await agreeRules.dispatch("change");
  if (acceptSpace.disabled) throw new Error("A reviewed invitation should allow explicit acceptance");
  await acceptSpace.click();
};
await byId.get("btn-space-invitations").click();
await pendingReview().click();
if (!isDeepStrictEqual(spaceEntryCalls, [{ path: "/api/v1/spaces/join-review", body: { pending_space_id: "dismiss-this" } }]) ||
    spaceControlHidden("join-space-review") || spaceControlHidden("join-space-dismiss") ||
    byId.get("join-space-name").textContent !== "Joined Mesh Guild" ||
    byId.get("join-space-owner").textContent !== "WBG0:host_01" ||
    !byId.get("join-space-summary").textContent.includes("2 members · Rules version 2") ||
    !isDeepStrictEqual(byId.get("join-space-rules").children.map(n => n.textContent), entryRules) ||
    !acceptSpace.disabled || agreeRules.checked) throw new Error("Review all rules and the owner before opting in");
const joinWarning = byId.get("join-space-record-warning");
if (!agreeRules.disabled || !joinWarning.textContent.includes("blocked, even offline") ||
    !joinWarning.textContent.includes("replacement Space") || byId.get("join-space-dismiss").disabled) {
  throw new Error("An active record conflict must explain why only dismissal is available");
}
agreeRules.checked = true;
await agreeRules.dispatch("change");
await acceptSpace.click();
if (!acceptSpace.disabled || spaceEntryCalls.length !== 1) throw new Error("A stale checkbox cannot bypass a record conflict");
await byId.get("join-space-dismiss").click();
if (spaceEntryCalls.length !== 2 || !isDeepStrictEqual(spaceEntryCalls.at(-1), {
  path: "/api/v1/spaces/dismiss", body: { pending_space_id: "dismiss-this", review: entryReview("dismiss-this") },
}) || byId.get("space-invitation-count").textContent !== "1" || !spaceControlHidden("join-space-review")) {
  throw new Error("Dismiss must target only the reviewed pending package without accepting its rules");
}
enterCode.value = "WBG0:delayed";
const delayedReview = reviewEntry();
await waitForUi(() => !!releaseEntryReview, "Expected the pending code review");
await byId.get("modal-backdrop").click();
await byId.get("btn-open-space-modal").click();
releaseEntryReview();
await delayedReview;
if (enterCode.value || !spaceControlHidden("join-space-review") || byId.get("join-space-rules").children.length) {
  throw new Error("A closed dialog cannot restore an old review or code");
}
enterCode.value = "WBG0:space_inv_test";
await reviewEntry();
if (agreeRules.disabled || !joinWarning.textContent.includes("including removals") ||
    joinWarning.textContent.includes("blocked")) throw new Error("An older record alone must allow agreement");
agreeRules.checked = true;
await agreeRules.dispatch("change");
if (!acceptSpace.disabled || agreeHouse.checked || agreeHouse.disabled ||
    byId.get("join-space-house-text").textContent !== ownerTerms ||
    byId.get("join-space-house-text").children.length) {
  throw new Error("House rules must be shown as plain text and require separate agreement");
}
agreeHouse.checked = true;
await agreeHouse.dispatch("change");
if (acceptSpace.disabled) throw new Error("Agreeing to both sets of rules should permit this join");
enterCode.value = "WBG0:changed";
await enterCode.dispatch("input");
await acceptSpace.click();
if (!spaceControlHidden("join-space-review") || agreeRules.checked || agreeHouse.checked ||
    byId.get("join-space-house-text").textContent || spaceEntryCalls.length !== 4) {
  throw new Error("Editing an invitation must invalidate the review and its consent");
}
enterCode.value = "WBG0:space_inv_test";
await reviewEntry();
peerChannelMessage = "member-moderation-sample";
agreeHouse.checked = true;
await agreeHouse.dispatch("change");
await agreeAndJoin();
if (!isDeepStrictEqual(spaceEntryCalls.at(-1), { path: "/api/v1/spaces/join",
    body: { space_invite_code: "WBG0:space_inv_test", accept: entryReview("joined-space-code"), accept_house_rules_v1: true } }) ||
    enterCode.value || agreeRules.checked) throw new Error("Joining must bind the exact code and rules review");
await new Promise((r) => setTimeout(r, 60));
if (spaceInvite.textContent || manualSpaceInvite.value) {
  throw new Error("Changing Spaces must clear the invite display and manual copy field");
}
if (byId.get("space-header-title").textContent !== "Joined Mesh Guild") {
  throw new Error("Expected joined Space title 'Joined Mesh Guild', got: " + byId.get("space-header-title").textContent);
}
await checkSpaceRules(true);
if (!messageCardById("member-moderation-sample") || messageAction(messageCardById("member-moderation-sample"), "Delete")) {
  throw new Error("Ordinary Space members cannot delete other members' posts");
}
await spaceAudience.click();
if (!spaceRole.textContent.includes("You are a member") || !collectText(spaceRoster).includes("Owner · Not in your contacts") ||
    !spaceOwnerControls.every(spaceControlHidden) || findNodes(spaceRoster, node => node.tagName === "BUTTON").length) {
  throw new Error("Members need a read-only roster without owner-only channel creation");
}
await staleRevoke.click();
await staleAllow.click();
inviteManual.value = bobAlertsContact;
byId.get("space-revoke-member-input").value = "WBG0:host_01";
await reviewSpaceInvite();
await inviteConfirm.click();
await byId.get("space-revoke-form").dispatch("submit");
if (spaceMembershipCalls.length !== 5 || !spaceControlHidden("space-exclusions") || excludedList.children.length ||
    byId.get("space-lift-status").textContent) {
  throw new Error("Stale and hidden owner controls must not change membership");
}

mainComposer.value = "Previously saved fixture channel history";
await mainComposer.dispatch("input");
await mainForm.dispatch("submit");
const channelTimeline = byId.get("message-timeline");
await waitForUi(() => collectText(channelTimeline).includes("Previously saved fixture channel history"),
  "The joined Space must show locally available history");
const otherRoot = channelTimeline.children.find(card => collectText(card).includes("Previously saved fixture channel history"));
await openFixtureThread("member-moderation-sample");
if (threadInput.value) throw new Error("Thread drafts must stay in their original Space");
{
  const id = "member-moderation-sample";
  const bothShow = (body, label) => [messageCardById(id), byId.get("thread-root-container").children[0]]
    .every(card => card && collectText(card).includes(body) &&
      findNodes(card, node => node.tagName === "SUMMARY" && node.textContent === label).length === 1);
  if (!bothShow("A post by another member", "Unconfirmed edit")) {
    throw new Error("History without a signature must label the edit as unconfirmed");
  }
  fixtureEventStream.channelEdit(id, "New member text", 125, true);
  await waitForUi(() => bothShow("New member text", "Signed edit"), "An untrusted future date cannot block a signed edit");
  fixtureEventStream.channelEdit(id, "Unconfirmed replacement", 1000, false);
}
threadInput.value = "Reply only to the other member";
await threadInput.dispatch("input");
await openFixtureThread(otherRoot.dataset.messageId);
if (threadInput.value) throw new Error("A second thread in the same channel must open with a blank draft");
{
  const rootId = otherRoot.dataset.messageId;
  const postReply = fields => fixtureEventStream.channelPost("joined-space-code-general", rootId,
    { created_at_ms: 124, ...fields });
  postReply({ post_verified: false });
  const replies = byId.get("thread-replies-list");
  await waitForUi(() => replies.children[0]?.dataset.messageId === "reaction-reply", "Missing reaction test reply");
  const proof = card => findNodes(card, node => node.classList?.contains("msg-edit-info"))[0]?.children[0]?.textContent;
  if (![messageCardById(rootId), byId.get("thread-root-container").children[0], replies.children[0]]
      .every(card => proof(card) === "Unconfirmed post")) {
    throw new Error("Older and explicitly unconfirmed Space posts need the same label in both views");
  }
  postReply({ post_verified: true });
  await waitForUi(() => proof(replies.children[0]) === "Signed post" && collectText(replies).includes("attachment details"),
    "A later confirmation should identify the signed original and explain its scope");
  const timelineRoot = messageCardById(rootId);
  const drawerRoot = byId.get("thread-root-container").children[0];
  const reply = replies.children[0];
  const chip = reactionChip(drawerRoot, "👍");
  chip.focus();
  await chip.click();
  await waitForUi(() => reactionChip(timelineRoot, "👍").textContent === "👍 1" &&
    chip.getAttribute("aria-pressed") === "true", "A local reaction must update the root in both views");
  fixtureEventStream.reaction("seed-read-msg-1", { "⚡": ["peer"] });
  fixtureEventStream.reaction("reaction-reply", { "🎉": ["peer"] });
  await waitForUi(() => reactionChip(reply, "🎉").textContent === "🎉 1", "Missing thread reaction");
  if (messageCardById(rootId) !== timelineRoot || replies.children[0] !== reply ||
      byId.get("thread-root-container").children[0] !== drawerRoot || document.activeElement !== chip ||
      reactionChip(drawerRoot, "👍") !== chip || !chip.isConnected) {
    throw new Error("A reaction in this thread or another chat must preserve cards and keyboard focus");
  }
  const picker = findNodes(drawerRoot, node => node.classList?.contains("reaction-picker-btn"))[0];
  await picker.click();
  const option = findNodes(drawerRoot, node => node.classList?.contains("emoji-option-btn"))[0];
  option.focus();
  await document.dispatch("keydown", { key: "Escape" });
  if (option.isConnected || document.activeElement !== picker || !picker.isConnected || messageCardById(rootId) !== timelineRoot) {
    throw new Error("Closing a reaction picker should restore its button without rebuilding either view");
  }
  fixtureEventStream.channelEdit("reaction-reply", "Edited reply", 125, false);
  await waitForUi(() => proof(replies.children[0]) === "Unconfirmed edit", "An edit must lose the original proof");
  postReply({ post_verified: true, deleted: true });
  await waitForUi(() => collectText(replies).includes("Message deleted") && !proof(replies.children[0]),
    "Deleted posts must show no proof even with a stale positive flag");
}
await openFixtureThread("member-moderation-sample");
if (!collectText(byId.get("thread-root-container")).includes("Signed edit") ||
    !collectText(byId.get("thread-root-container")).includes("New member text")) {
  throw new Error("An unconfirmed event must not replace signed text or inherit its signature");
}
if (threadInput.value !== "Reply only to the other member") {
  throw new Error("Returning to a thread must restore its unsent reply");
}
await byId.get("btn-open-search").click();
timelineSearch.value = "fixture channel";
await timelineSearch.dispatch("input");
const searchChannel = byId.get("btn-search-saved-channel");
if (searchChannel.classList.contains("hidden") || searchChannel.disabled) {
  throw new Error("An open Space channel must offer saved message search");
}
await searchChannel.click();
const savedChannelHit = findNodes(byId.get("search-results-list"), (node) => node.tagName === "BUTTON" &&
  collectText(node).includes("Previously saved fixture channel history"))[0];
if (!savedChannelHit || byId.get("timeline-search-status").textContent !== "1 saved channel match.") {
  throw new Error("Saved channel search must display the daemon's matching excerpt");
}
await savedChannelHit.click();
if (!findNodes(channelTimeline, (node) => node.classList?.contains("msg-highlight-flash")).length) {
  throw new Error("A saved channel result must reopen and highlight the matching message");
}
const joinedChannel = (name) => findNodes(byId.get("channels-list"), (node) =>
  node.tagName === "BUTTON" && collectText(node).includes(name))[0];
await joinedChannel("notes").click();
mainComposer.value = "Notes from fixture channel";
await mainComposer.dispatch("input");
await mainForm.dispatch("submit");
peerChannelMessage = "member-moderation-sample";
await joinedChannel("general").click();
await waitForUi(() => !peerChannelMessage && messageCardById("member-moderation-sample") &&
  collectText(messageCardById("member-moderation-sample")).includes("New member text"),
  "Unconfirmed history must not replace the current signed text");
await byId.get("btn-open-search").click();
timelineSearch.value = "fixture channel";
await timelineSearch.dispatch("input");
const searchSpace = byId.get("btn-search-saved-space");
await searchSpace.click();
const savedSpaceHits = findNodes(byId.get("search-results-list"), (node) => node.tagName === "BUTTON");
const notesHit = savedSpaceHits.find((node) => collectText(node).includes("Notes from fixture channel"));
if (savedSpaceHits.length !== 2 || !notesHit || !collectText(notesHit).includes("notes") ||
    byId.get("timeline-search-status").textContent !== "2 saved Space matches.") {
  throw new Error("Search this Space must show matching messages with their channels");
}
await notesHit.click();
if (!findNodes(channelTimeline, (node) => node.classList?.contains("msg-highlight-flash") &&
    collectText(node).includes("Notes from fixture channel")).length) {
  throw new Error("A saved Space result must open and highlight its message in the other channel");
}
const notesRoot = channelTimeline.children.find(card => collectText(card).includes("Notes from fixture channel"));
fixtureEventStream.channelPost("joined-space-code-general");
const inboxDm = await (await alertsFixturePost("/api/v1/fixture/incoming-dm", {
  contact_id: bobAlertsContact,
})).json();
await byId.get("btn-unread-space").click();
const combinedInbox = byId.get("unread-conversations");
const generalRow = () => Array.from(combinedInbox.children).find(row => collectText(row).includes("#general") &&
  collectText(row).includes("Joined Mesh Guild"));
await waitForUi(() => generalRow() && collectText(combinedInbox).includes("Direct message"),
  "Unread must include both a Space channel and a DM");
if (collectText(combinedInbox).includes("Hidden channel body") || collectText(combinedInbox).includes("Private message body") ||
    readCalls.some(call => call.message_id === inboxDm.message_id)) {
  throw new Error("The combined list must not reveal bodies or acknowledge hidden conversations");
}
const staleGeneralRow = generalRow();
await closeModalBtns[0].click();
await openFixtureThread(notesRoot.dataset.messageId);
threadInput.value = "Private draft in the Space about to be removed";
await threadInput.dispatch("input");
await byId.get("btn-open-search").click();
timelineSearch.value = "fixture channel";
await timelineSearch.dispatch("input");
await searchSpace.click();
mainComposer.value = "End fixture Space access";
await mainComposer.dispatch("input");
await mainForm.dispatch("submit");
const visibleSpace = (name) => findNodes(byId.get("rail-spaces-list"),
  (node) => node.title?.startsWith(name + " (")).length > 0;
await waitForUi(() => !visibleSpace("Joined Mesh Guild"),
  "A removal event must leave the affected Space");
await byId.get("btn-unread-dms").click();
await staleGeneralRow.click();
if (generalRow() || spaceControlHidden("modal-unread")) {
  throw new Error("An unread row cannot re-enter a removed Space");
}
await closeModalBtns[0].click();
if (collectText(channelTimeline).includes("Previously saved fixture channel history") ||
    !spaceControlHidden("space-audience") || spaceAudience.textContent || spaceRoster.children.length ||
    collectText(channelTimeline).includes("End fixture Space access") ||
    collectText(byId.get("search-results-list")).includes("Previously saved fixture channel history") ||
    collectText(byId.get("search-results-list")).includes("Notes from fixture channel") ||
    !byId.get("modal-search").classList.contains("hidden") ||
    mainComposer.value === "End fixture Space access" || threadInput.value ||
    !visibleSpace("Reef Lab")) {
  throw new Error("Removal must clear history, search results, and drafts while preserving other Spaces");
}

await byId.get("btn-open-space-modal").click();
await pendingReview().click();
await agreeAndJoin();
if (!isDeepStrictEqual(spaceEntryCalls.at(-1), { path: "/api/v1/spaces/join", body: {
    pending_space_id: "joined-space-incomplete", accept: entryReview("joined-space-incomplete"),
} }) || !spaceControlHidden("space-invitation-count")) throw new Error("Joining a pending invitation must use its own review");
if (!spaceRole.textContent.includes("role is unknown") || !spaceOwnerControls.every(spaceControlHidden)) {
  throw new Error("An incomplete Space snapshot must not infer ownership");
}
mainComposer.value = "Saved before the event gap";
await mainComposer.dispatch("input");
await mainForm.dispatch("submit");
const gapMessage = findNodes(channelTimeline, (node) => node.dataset?.messageId &&
  collectText(node).includes("Saved before the event gap"))[0];
if (!gapMessage) {
  throw new Error("The second joined Space must show the original message before reconnecting");
}
const offlineEdit = await window.fetch("/api/v1/messages/" + encodeURIComponent(gapMessage.dataset.messageId) + "/edit", {
  method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: JSON.stringify({ body: "Edited while the stream was down" }),
});
if (!offlineEdit.ok || !collectText(channelTimeline).includes("Saved before the event gap")) {
  throw new Error("The fixture must save the edit without sending it to the browser");
}
const firstGap = fixtureEventStream;
firstGap.abort();
await waitForUi(() => spaceAudience.textContent.startsWith("Last known"),
  "A disconnected browser must flag a potentially stale roster");
await waitForUi(() => fixtureEventStream !== firstGap &&
  byId.get("stream-status-label").textContent === "NDJSON Live" &&
  !spaceAudience.textContent.startsWith("Last known") &&
  collectText(channelTimeline).includes("Edited while the stream was down"),
  "Reconnect must refresh the active channel's edited history", 2500);

await byId.get("btn-open-search").click();
timelineSearch.value = "Edited while the stream was down";
await timelineSearch.dispatch("input");
await searchChannel.click();
if (!collectText(byId.get("search-results-list")).includes("Edited while the stream was down")) {
  throw new Error("The fixture must display a channel search result before it loses access");
}
mainComposer.value = "End fixture Space access without an event";
await mainComposer.dispatch("input");
await mainForm.dispatch("submit");
if (!visibleSpace("Joined Mesh Guild")) {
  throw new Error("The fixture must miss the Space removal on the event stream");
}
const missedRemoval = fixtureEventStream;
missedRemoval.abort();
await waitForUi(() => fixtureEventStream !== missedRemoval &&
  byId.get("stream-status-label").textContent === "NDJSON Live" && !visibleSpace("Joined Mesh Guild"),
  "Reconnect must discover the missed removal from the current Space list", 2500);
if (collectText(channelTimeline).includes("Edited while the stream was down") ||
    collectText(byId.get("search-results-list")).includes("Edited while the stream was down") ||
    !byId.get("modal-search").classList.contains("hidden") || !visibleSpace("Reef Lab")) {
  throw new Error("Reconnect must clear revoked history and search results while preserving other Spaces");
}

await byId.get("btn-open-space-modal").click();
enterCode.value = "WBG0:leave_fixture";
await reviewEntry();
if (joinWarning.textContent) throw new Error("A new Space cannot inherit a previous invitation warning");
await agreeAndJoin();
localSpaceReview.epoch++;
await byId.get("btn-space-rules").click();
if (byId.get("space-rules-record-warning").textContent || !spaceControlHidden("space-local-removal")) {
  throw new Error("A mismatched epoch cannot authorize removal or label a new Space as old");
}
await byId.get("modal-backdrop").click();
localSpaceReview.epoch--;
const confirmSpaceLoss = async () => {
  await byId.get("btn-space-rules").click();
  if (spaceControlHidden("space-local-removal") || !removeSpace.disabled || acknowledgeRemoval.checked ||
      !byId.get("space-remove-target").textContent.includes("Joined Mesh Guild · 2 channels")) {
    throw new Error("A fresh removal review must identify the member Space even without recorded rule acceptance");
  }
  acknowledgeRemoval.checked = true;
  await acknowledgeRemoval.dispatch("change");
  if (removeSpace.disabled) throw new Error("A member must be able to confirm removal after reviewing the loss");
};
await confirmSpaceLoss();
await byId.get("modal-backdrop").click();
await removeSpace.click();
if (spaceRemovalCalls.length || acknowledgeRemoval.checked) throw new Error("Closing rules must discard removal consent");
await confirmSpaceLoss();
await removeSpace.click();
await removeSpace.click();
if (spaceRemovalCalls.length !== 1 || !spaceControlHidden("space-local-removal") ||
    !byId.get("space-remove-status").textContent.includes("Reopen") || !visibleSpace("Joined Mesh Guild")) {
  throw new Error("A stale review must require reopening Space rules without removing the Space");
}
await byId.get("modal-backdrop").click();
await confirmSpaceLoss();
const downloadsBeforeRemoval = savedDownloadNames.length;
await allowPostExport();
const staleExport = startPostExport();
const removalReply = removeSpace.click();
await waitForUi(() => releaseSpaceRemoval && !visibleSpace("Joined Mesh Guild"),
  "The removal event must clear the active Space before the request returns");
finishSpaceExport(Response.json(myPosts));
await staleExport;
if (savedDownloadNames.length !== downloadsBeforeRemoval) throw new Error("A removed Space cannot finish an export");
releaseSpaceRemoval();
await removalReply;
if (spaceRemovalCalls.length !== 2 || !spaceRemovalCalls.every(call => isDeepStrictEqual(call, {
  path: "/api/v1/spaces/joined-space-local/remove-local", body: { confirm: true, review: localSpaceReview },
})) || !spaceControlHidden("modal-space-rules") || acknowledgeRemoval.checked || !visibleSpace("Reef Lab")) {
  throw new Error("Only the exact reviewed Space may be removed and a late response must preserve its neighbors");
}

await contactButton("navigator").click();
mainComposer.value = "An offscreen draft before lock";
await mainComposer.dispatch("input");
await contactButton("cara").click();
byId.get("compose-input").value = gifFileLink;
await byId.get("compose-input").dispatch("input");
const commonsSource = byId.get("commons-file-source");
if (!collectText(commonsSource).includes("Fixture author")) {
  throw new Error("The source row should show the earlier attachment's attribution before lock");
}
await byId.get("btn-accept-invite-open").click();
inviteCode.value = "WBG0:delayed_fixture";
byId.get("accept-invite-alias").value = "Volatile nickname";
const delayedInvite = inviteForm.dispatch("submit");
if (!finishDelayedInvite || !byId.get("btn-submit-invite").disabled) {
  throw new Error("Pending invite acceptance must hold the submit button");
}
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "sprinting";
await byId.get("gif-query").dispatch("input");
byId.get("thread-compose-input").value = "A private reply draft";
navigator.mediaDevices = pendingMicrophoneMediaDevices;
const captureAcrossLock = audioToggle.click();
holdNextSpacesSnapshot = true;
fixtureEventStream.abort();
await waitForUi(() => releaseSpacesSnapshot, "The reconnect snapshot must remain in flight", 2500);
holdNextVaultStatus = true;
const staleStatus = byId.get("capability-override-form").dispatch("submit");
await waitForUi(() => releaseVaultStatus, "The old unlocked status must remain in flight");
await byId.get("btn-open-gifs").click();
byId.get("gif-query").value = "sprinting";
await byId.get("gif-query").dispatch("input");
await openPendingDms.click();
holdPendingDms = true;
const pendingDmsAcrossLock = byId.get("btn-refresh-pending-dms").click();
await waitForUi(() => releasePendingDms, "The pending delivery request must be in flight");
const ownerLock = await window.fetch("/api/v1/account/lock", {
  method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" }, body: "{}",
});
if (!ownerLock.ok) {
  throw new Error("The independent owner lock request must succeed");
}
await waitForUi(() => document.body.classList.contains("vault-locked"),
  "The other browser must lock while its reconnect snapshot is still in flight");
releasePendingDms();
await pendingDmsAcrossLock;
if (!openPendingDms.disabled || !pendingDmsModal.classList.contains("hidden") ||
    pendingDmsList.children.length || byId.get("pending-dms-status").textContent) {
  throw new Error("Lock must clear pending delivery and ignore the old vault response");
}
const lockedMicrophone = fixtureMicrophone();
microphoneRequests.at(-1).resolve(lockedMicrophone.stream);
await captureAcrossLock;
if (lockedMicrophone.track.readyState !== "ended") {
  throw new Error("A microphone grant that arrives after a vault lock must stop its track immediately");
}
delete navigator.mediaDevices;
releaseSpacesSnapshot();
releaseVaultStatus();
finishDelayedInvite();
await delayedInvite;
await staleStatus;
if (byId.get("compose-input").value || byId.get("thread-compose-input").value) {
  throw new Error("A vault lock must clear private drafts from both composers");
}
if (!composerConnection.classList.contains("hidden") || composerConnectionStatus.textContent) {
  throw new Error("A vault lock must clear DM composer connection feedback");
}
if (!diagnostics.classList.contains("hidden") || !diagnosticsButton.classList.contains("hidden") ||
    routerLinks.children.length || diagnosticsAdvice.textContent || byId.get("network-failure").textContent ||
    byId.get("router-group-key").children.some(option => option.value)) {
  throw new Error("Router metadata and retry status must clear when the vault locks");
}
if (generated.value || byId.get("generated-invite-expiry").textContent) {
  throw new Error("Invite code and deadline must clear on lock");
}
if (inviteCode.value || byId.get("accept-invite-alias").value || inviteFeedback.textContent ||
    !byId.get("modal-verify").classList.contains("hidden") ||
    collectText(byId.get("contacts-list")).includes("Stale contact") ||
    byId.get("btn-submit-invite").disabled) {
  throw new Error("Lock must clear the invite form and ignore a late acceptance response");
}

if (byId.get("vault-status-label").textContent !== "Vault Locked" ||
    !document.body.classList.contains("vault-locked") ||
    unlockOption.getAttribute("aria-pressed") !== "true" ||
    createOption.getAttribute("aria-pressed") !== "false") {
  throw new Error("Vault did not lock cleanly");
}
if (gifResults.children.length || byId.get("gif-query").value) {
  throw new Error("GIF results and search text must clear on lock");
}
if (commonsSource.children.length || byId.get("commons-file-details").textContent) {
  throw new Error("Commons attachment attribution and preview details must clear on lock");
}
if (!vaultDiscovery.classList.contains("found") || !vaultDiscovery.textContent.includes("Vault files found") ||
    byId.get("gate-unlock-button").disabled || !byId.get("gate-create-button").disabled ||
    !vaultHelp.classList.contains("hidden")) {
  throw new Error("A found vault must show green, enable unlock and hide the recovery help");
}
byId.get("gate-unlock-passphrase").value = "wrong-fixture-passphrase";
await byId.get("gate-unlock-form").dispatch("submit");
if (!vaultDiscovery.classList.contains("problem") || !vaultDiscovery.textContent.includes("could not be unlocked") ||
    !vaultDiscovery.textContent.includes("Check the passphrase") || byId.get("gate-unlock-passphrase").value ||
    collectText(byId.get("toast-container")).includes("invalid_passphrase")) {
  throw new Error("Unlock failure must show permanent red feedback and clear the passphrase input");
}
for (const [status, error, advice] of vaultFailures) {
  nextVaultFailure = { status, error };
  byId.get("gate-unlock-passphrase").value = "fixture-passphrase";
  await byId.get("gate-unlock-form").dispatch("submit");
  const message = vaultDiscovery.textContent;
  const toasts = collectText(byId.get("toast-container"));
  if (!message.includes(advice) || !message.includes("try again") || (status !== 503 && !message.includes("Keep all vault files")) ||
      message.includes("passphrase") || message.includes(error) || toasts.includes(error) || toasts.includes(advice) ||
      byId.get("gate-unlock-passphrase").value || byId.get("gate-unlock-button").disabled) {
    throw new Error("Unlock must distinguish storage errors from a wrong passphrase and offer one safe retry hint");
  }
}
byId.get("gate-unlock-passphrase").value = "invalid-vault-fixture";
await byId.get("gate-unlock-form").dispatch("submit");
if (!vaultDiscovery.classList.contains("problem") || vaultDiscovery.classList.contains("found") ||
    !vaultDiscovery.textContent.includes("Invalid Wobbegong vault") || vaultHelp.classList.contains("hidden")) {
  throw new Error("An authenticated database with the wrong schema must show an invalid vault message and help");
}
if (byId.get("sec-blob-count").textContent !== "0") {
  throw new Error("Decrypted blob URLs were not zeroed on lock");
}
if (collectText(byId.get("discord-archive-results")).trim() || byId.get("discord-archive-query").value) {
  throw new Error("Discord archive text and search must clear on lock");
}
if (Object.keys(archiveFilters).some((id) => byId.get(id).value) ||
    byId.get("discord-search-latest").checked) {
  throw new Error("Discord archive filters must clear on lock");
}
if (byId.get("btn-gate-disconnect-browser").classList.contains("hidden")) {
  throw new Error("A paired browser must be able to disconnect from the locked screen");
}
const lockedBrowserSession = byId.get("gate-browser-session");
if (lockedBrowserSession.classList.contains("hidden") ||
    lockedBrowserSession.textContent !== "Browser session 1234abcd5678ef90") {
  throw new Error("The locked screen must identify its own paired browser session");
}
const ownerUnlock = await window.fetch("/api/v1/account/unlock", {
  method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" },
  body: JSON.stringify({ passphrase: "strong-passphrase-99" }),
});
if (!ownerUnlock.ok) {
  throw new Error("The independent owner must be able to reopen the same vault");
}
await byId.get("capability-override-form").dispatch("submit");
if (!document.body.classList.contains("vault-locked") ||
    byId.get("vault-status-label").textContent !== "Vault Locked") {
  throw new Error("Refreshing status after an owner unlock must keep this browser locked");
}

holdNextVaultUnlock = true;
byId.get("gate-unlock-passphrase").value = "strong-passphrase-99";
const delayedUnlock = byId.get("gate-unlock-form").dispatch("submit");
await waitForUi(() => releaseVaultUnlock, "The previous unlock response must remain in flight");
const lockAgain = await window.fetch("/api/v1/account/lock", {
  method: "POST", headers: { "X-Wbg-Ui-Request": "1", "Content-Type": "application/json" }, body: "{}",
});
if (!lockAgain.ok) {
  throw new Error("The independent owner must be able to lock the vault again");
}
await byId.get("capability-override-form").dispatch("submit");
releaseVaultUnlock();
await delayedUnlock;
if (!document.body.classList.contains("vault-locked") ||
    !collectText(byId.get("toast-container")).includes("Vault was locked while this request was in progress")) {
  throw new Error("A delayed unlock response must be rejected after a newer lock");
}

byId.get("gate-unlock-passphrase").value = "strong-passphrase-99";
await byId.get("gate-unlock-form").dispatch("submit");
if (document.body.classList.contains("vault-locked")) {
  throw new Error("The disconnect fixture requires a previously unlocked browser");
}
await contactButton("navigator").click();
if (mainComposer.value) {
  throw new Error("A vault lock must discard drafts from conversations out of view");
}
peerChannelMessage = "owner-moderation-sample";
await findNodes(byId.get("rail-spaces-list"), node => node.title?.startsWith("Reef Lab ("))[0].click();
await waitForUi(() => messageCardById("owner-moderation-sample"), "Reopen the original thread after unlock");
await openFixtureThread("owner-moderation-sample");
if (threadInput.value) throw new Error("Unlock must not restore an offscreen thread draft");
await byId.get("rail-dm-home").click();
saveDmVideos.checked = true;
await saveDmVideos.dispatch("change");
for (const stale of [false, true]) {
  await contactButton("navigator").click();
  mainComposer.value = "Private draft during reconnect";
  await mainComposer.dispatch("input");
  holdLockedReconnect = true;
  releaseLockedReconnect = null;
  fixtureEventStream.abort();
  await waitForUi(() => releaseLockedReconnect, "The browser must attempt to reconnect", 2500);
  if (stale) {
    await byId.get("btn-quick-lock").click();
  } else {
    const missed = await alertsFixturePost("/api/v1/account/lock", {});
    if (!missed.ok) throw new Error("The owner must lock during the event stream gap");
    releaseLockedReconnect();
  }
  await waitForUi(() => document.body.classList.contains("vault-locked"),
    "A locked reconnect must clear the vault even when the live lock event was missed");
  if (mainComposer.value || collectText(byId.get("contacts-list")).includes("cara") ||
      !byId.get("dm-retention").classList.contains("hidden") || byId.get("dm-retention-warning").textContent ||
      saveDmVideos.checked || !saveDmVideos.disabled ||
      browserNavigations.length || lockedBrowserSession.textContent !== "Browser session 1234abcd5678ef90") {
    throw new Error("A lock must clear private content and keep this browser paired");
  }
  holdLockedReconnect = false;
  useOtherVault = !stale; // Same browser and origin, first open B, then return to A.
  byId.get("gate-unlock-passphrase").value = "strong-passphrase-99";
  await byId.get("gate-unlock-form").dispatch("submit");
  await waitForUi(() => byId.get("stream-status-label").textContent === "NDJSON Live",
    "A fresh unlock must reconnect the paired browser", 2500);
  if (saveDmVideos.disabled || saveDmVideos.checked === useOtherVault || localStore.get(videoPrefA) !== "1" ||
      [...localStore.keys()].some(key => key.startsWith(videoPref) && key !== videoPrefA)) {
    throw new Error("Only the originally opted-in vault should save videos automatically on this browser");
  }
  if (stale) {
    releaseLockedReconnect();
    await new Promise(resolve => setTimeout(resolve, 0));
    if (document.body.classList.contains("vault-locked") || byId.get("stream-status-label").textContent !== "NDJSON Live") {
      throw new Error("A stale locked response must not clear a newer unlocked view");
    }
  }
}
await byId.get("vault-status-pill").click();
const disconnectBrowser = byId.get("btn-vault-disconnect-browser");
if (disconnectBrowser.classList.contains("hidden") || browserDisconnects.length) {
  throw new Error("A paired browser should offer an explicit disconnect action in Account and Vault");
}
const vaultBrowserSession = byId.get("vault-browser-session");
if (vaultBrowserSession.classList.contains("hidden") || vaultBrowserSession.textContent !== lockedBrowserSession.textContent) {
  throw new Error("Account and Vault must display the same browser session ID");
}
await disconnectBrowser.click();
if (browserDisconnects.length !== 1 || browserDisconnects[0].method !== "DELETE" || browserDisconnects[0].hasBody) {
  throw new Error("Disconnect must explicitly end only the current browser session");
}
if (browserNavigations.join() !== "/" || !document.body.classList.contains("vault-locked") ||
    collectText(byId.get("contacts-list")).includes("cara")) {
  throw new Error("A disconnected browser must clear vault data and return to pairing");
}
if (lockedBrowserSession.textContent || vaultBrowserSession.textContent) {
  throw new Error("Disconnecting must clear the previous browser session ID");
}

const youtubeWindow = {};
youtubeWindow.parent = youtubeWindow;
const makeYouTubeControls = runInNewContext(fs.readFileSync(youtubeJsPath, "utf8") + "\nyoutubeWatchControls;", {
  window: youtubeWindow, document: { documentElement: { dataset: {} } },
  URL, clearInterval, setInterval, performance: { now: () => 1000 },
});
const selectedYouTubeVideo = "9bZkp7q19f0";
let youtubeVideo = selectedYouTubeVideo;
let youtubeState = -1;
const youtubeActions = [];
const youtubeController = makeYouTubeControls({
  getVideoUrl: () => "https://www.youtube.com/watch?v=" + youtubeVideo,
  getPlayerState: () => youtubeState,
  getCurrentTime: () => 0,
  getDuration: () => 60,
  pauseVideo() { youtubeActions.push("pause"); youtubeState = 2; },
  seekTo(position) { youtubeActions.push(position); },
  playVideo() { youtubeActions.push("play"); },
}, selectedYouTubeVideo, () => {});
const youtubeHold = { type: "wbg-youtube-watch-hold" };
const youtubeSnapshot = { type: "wbg-youtube-watch-apply", positionMs: 12000, playing: true };
youtubeController.command({ type: "wbg-youtube-watch-mode", mode: "follow" });
youtubeController.command(youtubeSnapshot);
youtubeController.command(youtubeHold);
youtubeState = 1;
youtubeController.stateChanged(youtubeState);
if (youtubeActions.length) {
  throw new Error("Holding an unstarted YouTube player must discard the queued host state without touching playback");
}
youtubeState = 3;
youtubeController.command(youtubeHold);
youtubeController.command(youtubeSnapshot);
if (youtubeActions.join() !== "pause,12,play") {
  throw new Error("A buffering YouTube follower must pause and accept the next fresh playback snapshot");
}
youtubeVideo = "xvFZjo5PgG0";
youtubeController.command(youtubeHold);
if (youtubeActions.length !== 3) throw new Error("A hold must leave an unrelated YouTube video alone");
process.exit(0);
""",
            encoding="utf-8",
        )

        harness_args = [
            node_bin,
            str(harness_js),
            str(CLIENT_DIR / "ui" / "index.html"),
            str(CLIENT_DIR / "ui" / "app.js"),
            f"http://127.0.0.1:{self.gateway.server_port}",
            cookie_hdr,
            str(CLIENT_DIR / "ui" / "youtube-player.js"),
            str(CLIENT_DIR / "ui" / "theme.js"),
        ]
        for extra in (["--android-wifi"], []):
            proc = subprocess.run(
                [*harness_args, *extra], capture_output=True, text=True, timeout=20.0, check=False,
            )
            self.assertEqual(proc.returncode, 0, f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")


    def test_gif_previews_respect_reduced_motion_and_alt_text(self) -> None:
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError:
            self.skipTest("Python Playwright is unavailable")
        from test_real_browser_e2e import generate_multi_chunk_banner_png, locate_chromium_executable

        daemon = self.mock_daemon.state
        daemon.account = {"account_id": "WBG0:motion_test", "alias": "Motion test"}
        daemon.passphrase = "gif-motion-test-passphrase"
        contact_id = "WBG0:motion_peer"
        daemon.contacts[contact_id] = {"contact_id": contact_id, "alias": "Motion peer"}
        gif = (CLIENT_DIR / "ui" / "gif-coffee.gif").read_bytes()
        attachment = {
            "blob_cid": "WBG0:motion_gif", "media_key": "WBG0:motion_key",
            "filename": "shared-coffee.gif", "mime": "image/gif",
            "total_bytes": len(gif), "chunk_count": 1,
            "alt_text": "A smiling cup of coffee.",
        }
        gif_data = base64.b64encode(gif).decode("ascii")
        daemon.media_blobs[attachment["blob_cid"]] = {
            "media_key": attachment["media_key"], "filename": attachment["filename"],
            "mime": attachment["mime"], "data_b64": gif_data,
        }
        daemon.offline_media.add(attachment["blob_cid"])
        # Exercise the browser's local attachment path with the mock daemon.
        # Real chunk authentication belongs to the paired-daemon fixture.
        png = generate_multi_chunk_banner_png(self.temp_dir / "motion.png")
        image = {
            "blob_cid": "WBG0:motion_png", "media_key": "WBG0:motion_image_key",
            "filename": "motion.png", "mime": "image/png",
            "total_bytes": len(png), "chunk_count": (len(png) + 65535) // 65536,
            "alt_text": "An illustrated shield.",
        }
        daemon.media_blobs[image["blob_cid"]] = {
            "media_key": image["media_key"], "filename": image["filename"],
            "mime": image["mime"], "data_b64": base64.b64encode(png).decode("ascii"),
        }
        daemon.offline_media.add(image["blob_cid"])
        long_code = "WBG0:" + "local-fixture_1234567890" * 20
        message = {
            "message_id": "motion-message", "sender_id": contact_id, "body": "Shared GIF\n\n" + long_code,
            "scope_id": contact_id, "scope_kind": "dm", "receipt_state": "ReadByRecipient",
            "created_at_ms": 100, "attachments": [attachment, image],
        }
        missed = dict(message, message_id="missed-delete", body="Another reference",
                      created_at_ms=101, attachments=[image])
        last = dict(missed, message_id="last-reference", body="Last reference", created_at_ms=102)
        daemon.dm_messages[contact_id] = [message, missed, last]
        for item in daemon.dm_messages[contact_id]:
            daemon.messages_index[item["message_id"]] = item

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=locate_chromium_executable(),
                args=["--no-sandbox", "--use-fake-device-for-media-stream",
                      "--use-fake-ui-for-media-stream", "--mute-audio"],
            )
            page = browser.new_page(reduced_motion="reduce", has_touch=True)
            page.set_default_timeout(4000)
            # Keep copied values inside this temporary page. Wait for actual
            # encoded bytes from Chromium's simulated microphone before Stop.
            page.add_init_script("""
                window.fixtureCopies = [];
                window.fixtureRevoked = [];
                const revoke = URL.revokeObjectURL.bind(URL);
                URL.revokeObjectURL = url => { window.fixtureRevoked.push(url); revoke(url); };
                Object.defineProperty(navigator, "clipboard", {
                  value: { writeText: async text => window.fixtureCopies.push(text) }
                });
                const start = MediaRecorder.prototype.start;
                MediaRecorder.prototype.start = function (...args) {
                  delete document.documentElement.dataset.fixtureVoiceReady;
                  this.addEventListener("dataavailable", event => {
                    if (event.data.size) document.documentElement.dataset.fixtureVoiceReady = "true";
                  });
                  return start.apply(this, args);
                };
            """)
            unexpected = []

            def local_only(route):
                url = route.request.url
                if not url.startswith((self.gateway.ui_url, "blob:", "data:")) or "/media/commons/" in url:
                    unexpected.append(route.request.resource_type)
                    route.abort()
                else:
                    route.continue_()

            page.route("**/*", local_only)
            bundled_requests = []
            page.on("request", lambda request: bundled_requests.append(request.url)
                    if request.url.endswith("/gif-coffee.gif") else None)
            saved_requests = []
            page.on("request", lambda request: saved_requests.append(request.url)
                    if request.url.endswith("/preview-saved-gif") else None)
            page.route("**/api/v1/media/list-local", lambda route: route.fulfill(json={
                "entries": [{
                    "message_id": "saved-motion-message", "attachment_index": 0, "stored_bytes": len(gif),
                    "filename": "saved-coffee.gif", "blob_cid": "WBG0:saved_motion_gif",
                    "conversation": "Other conversation", "alt_text": "An illustrated coffee cup.",
                }],
                "next": None,
            }))
            page.route("**/saved-motion-message/attachments/0/preview-saved-gif", lambda route: route.fulfill(json={
                "mime": "image/gif", "data_b64": gif_data, "available_offline": True,
            }))

            def check_animation_controls(container, name, description):
                frame = container.get_by_role("img", name=description)
                animated = container.locator(".gif-motion-preview img")
                expect(frame).to_be_visible()
                self.assertIsNone(animated.get_attribute("src"))
                container.get_by_role("button", name=f"Play animation for {name}").press("Enter")
                expect(animated).to_be_visible()
                expect(animated).to_have_attribute("src", re.compile(r"^blob:"))
                expect(animated).to_have_attribute("alt", description)
                expect(animated).to_have_js_property("naturalWidth", int.from_bytes(gif[6:8], "little"))
                container.get_by_role("button", name=f"Stop animation for {name}").tap()
                expect(frame).to_be_visible()
                self.assertIsNone(animated.get_attribute("src"))

            page.goto(self.gateway.ui_url)
            page.locator("#gate-unlock-passphrase").fill(daemon.passphrase)
            page.get_by_role("button", name="Unlock vault", exact=True).click()
            page.locator("#contacts-list").get_by_text("Motion peer", exact=True).click()
            shared = page.locator('[data-message-id="motion-message"]')
            image_open = shared.get_by_role("button", name="Open image motion.png", exact=True)
            expect(image_open).to_be_visible()
            image_open.press("Enter")
            lightbox = page.locator("#lightbox-img")
            expect(lightbox).to_have_attribute("alt", image["alt_text"])
            expect(lightbox).to_have_attribute("src", re.compile(r"^blob:"))
            expect(lightbox).to_have_js_property("naturalWidth", 420)
            close_image = page.get_by_role("button", name="Close image", exact=True)
            expect(close_image).to_be_focused()
            page.keyboard.press("Enter")
            expect(image_open).to_be_focused()
            self.assertIsNone(lightbox.get_attribute("src"))
            image_open.tap()
            expect(lightbox).to_be_visible()
            close_image.tap()

            copy_code = shared.get_by_role("button", name="Copy WBG0 code")
            expect(copy_code).to_have_css("white-space", "nowrap")
            self.assertLess(len(copy_code.inner_text()), 64)
            self.assertNotIn(long_code, shared.inner_text())
            self.assertTrue(copy_code.evaluate("""button => {
                const text = document.createRange();
                text.selectNodeContents(button);
                return text.getClientRects().length === 1;
            }"""))
            copy_code.press("Space")
            copy_code.tap()
            self.assertEqual(page.evaluate("window.fixtureCopies"), [long_code, long_code])
            check_animation_controls(shared, "shared-coffee.gif", attachment["alt_text"])
            shared.get_by_role("button", name="Play animation for shared-coffee.gif").click()
            shared.get_by_role("img", name=attachment["alt_text"]).click()
            expect(page.locator("#lightbox-img")).to_have_attribute("alt", attachment["alt_text"])
            page.locator("#modal-lightbox [data-close-modal]").click()
            expect(page.locator("#lightbox-img")).to_have_attribute("alt", "Decrypted full-size preview")

            open_picker = page.get_by_role("button", name="Find a GIF")
            open_picker.tap()
            picker = page.get_by_role("dialog", name="Find a GIF")
            bundled = picker.get_by_role("button", name=re.compile("Coffee hug"))
            expect(bundled.locator("canvas")).to_be_visible()
            self.assertIsNone(bundled.locator("img").get_attribute("src"))
            query = picker.get_by_role("searchbox", name="Search GIFs")
            expect(query).to_be_focused()
            with page.expect_request(lambda req: req.url.endswith("/api/v1/media/list-local")
                                     and req.post_data_json["gif_filter"]["query"] == "saved-coffee") as search:
                query.fill("saved-coffee")
            self.assertFalse(search.value.post_data_json["gif_filter"]["include_relay_candidates"])
            preview = picker.get_by_role("button", name="Preview saved saved-coffee.gif")
            expect(preview).to_be_visible()
            page.keyboard.press("ArrowDown")
            expect(picker.get_by_role("button", name=re.compile("Add saved saved-coffee.gif"))).to_be_focused()
            page.keyboard.press("ArrowDown")
            expect(preview).to_be_focused()
            page.keyboard.press("Enter")
            saved = picker.locator(".gif-result").filter(has_text="saved-coffee.gif")
            expect(saved.get_by_role("button", name="Hide preview of saved-coffee.gif")).to_be_focused()
            check_animation_controls(saved, "saved-coffee.gif", "An illustrated coffee cup.")
            self.assertEqual(len(bundled_requests), 1)
            picker.get_by_role("button", name="Close media picker", exact=True).click()
            expect(picker.locator(".gif-motion-preview")).to_have_count(0)

            page.emulate_media(reduced_motion="no-preference")
            open_picker.press("Enter")
            expect(bundled.locator("img")).to_have_attribute("src", "/gif-coffee.gif")
            expect(bundled.locator("canvas")).to_have_count(0)
            query.fill("saved-coffee")
            preview.press("Enter")
            expect(saved.locator("img")).to_have_attribute("src", re.compile(r"^blob:"))
            before_pause = len(saved_requests)
            page.emulate_media(reduced_motion="reduce")
            expect(saved.locator("canvas")).to_be_visible()
            expect(query).to_have_value("saved-coffee")
            expect(saved.get_by_role("button", name="Hide preview of saved-coffee.gif")).to_be_focused()
            check_animation_controls(saved, "saved-coffee.gif", "An illustrated coffee cup.")
            self.assertEqual(len(saved_requests), before_pause)
            picker.get_by_role("button", name="Close media picker", exact=True).click()

            page.emulate_media(reduced_motion="no-preference")
            shared.get_by_role("button", name="Play animation for shared-coffee.gif").click()
            shared.get_by_role("button", name="Open image shared-coffee.gif").press("Enter")
            expect(lightbox).to_be_visible()
            page.emulate_media(reduced_motion="reduce")
            expect(lightbox).to_be_hidden()
            self.assertIsNone(lightbox.get_attribute("src"))
            expect(shared.get_by_role("button", name="Play animation for shared-coffee.gif")).to_be_focused()
            open_picker.press("Enter")
            expect(bundled.locator("canvas")).to_be_visible()
            bundled.click()
            draft_description = "A cup of coffee hugs a person."
            page.get_by_role("textbox", name="Alt text for gif-coffee.gif").fill(draft_description)
            with page.expect_request(lambda request: "/api/v1/dms/" in request.url
                                     and request.url.endswith(("/send", "/send-once"))) as queued:
                page.get_by_role("button", name="Send Sealed", exact=True).click()
            self.assertEqual(queued.value.post_data_json["attachments"][0]["alt_text"], draft_description)
            expect(page.get_by_role("img", name=draft_description)).to_be_visible()

            record = page.get_by_role("button", name="Record a voice note")
            stop = page.get_by_role("button", name="Stop recording", exact=True)
            before = len(daemon.media_blobs)
            record.press("Enter")
            expect(stop).to_be_focused()
            expect(page.locator("html")).to_have_attribute("data-fixture-voice-ready", "true")
            stop.tap()
            audio = page.get_by_label("Voice note preview")
            expect(audio).to_have_attribute("src", re.compile(r"^blob:"))
            expect(audio).to_be_focused()
            self.assertEqual(len(daemon.media_blobs), before)
            with page.expect_request("**/api/v1/media/upload") as upload:
                page.get_by_role("button", name="Attach voice note").press("Enter")
            note = upload.value.post_data_json
            self.assertTrue(note["mime"].startswith("audio/"))
            self.assertGreater(len(base64.b64decode(note["data_b64"])), 0)
            remove = page.get_by_role("button", name=f"Remove {note['filename']} from draft")
            expect(remove).to_be_visible()
            self.assertIsNone(audio.get_attribute("src"))
            remove.tap()
            expect(remove).to_have_count(0)
            record.tap()
            expect(stop).to_be_visible()
            page.get_by_role("button", name="Discard voice note").press("Enter")
            expect(record).to_be_focused()
            self.assertEqual(len(daemon.media_blobs), before + 1)
            image_open.click()
            expect(lightbox).to_be_visible()
            message.update(deleted=True, body="", attachments=[])
            daemon.publish_event("message_deleted", {"message_id": message["message_id"]})
            expect(shared).to_contain_text("Message deleted")

            def check_closed():
                expect(lightbox).to_be_hidden()
                self.assertIsNone(lightbox.get_attribute("src"))
                self.assertIsNone(page.locator("#lightbox-download").get_attribute("href"))
                self.assertIsNone(page.locator("#lightbox-download").get_attribute("download"))
                expect(page.locator("#lightbox-title")).to_be_empty()

            check_closed()
            # Only the refreshed history carries these deletions. A second message
            # with the same media key can still open its own independent preview.
            for item in (missed, last):
                card = page.locator(f'[data-message-id="{item["message_id"]}"]')
                card.get_by_role("button", name="Open image motion.png", exact=True).click()
                expect(lightbox).to_be_visible()
                expect(lightbox).to_have_js_property("naturalWidth", 420)
                url = lightbox.get_attribute("src")
                expect(page.locator("#lightbox-download")).to_have_attribute("href", url)
                item.update(deleted=True, body="", attachments=[])
                with page.expect_response(lambda response: response.url.endswith("/messages")):
                    daemon.close_subscribers()
                expect(card).to_contain_text("Message deleted")
                check_closed()
            self.assertIn(url, page.evaluate("window.fixtureRevoked"))
            expect(page.get_by_role("img", name=draft_description)).to_be_visible()
            self.assertEqual(unexpected, [])
            page.close()
            browser.close()

    def test_phone_chat_navigation_and_visibility_receipts(self) -> None:
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError:
            self.skipTest("Python Playwright is unavailable")
        from test_real_browser_e2e import locate_chromium_executable

        daemon = self.mock_daemon.state
        daemon.account = {"account_id": "WBG0:phone_test", "alias": "Phone test"}
        daemon.passphrase = "phone-layout-test-passphrase"
        contact_id = "WBG0:" + "Ph0ne-peer_" * 8
        daemon.contacts[contact_id] = {
            "contact_id": contact_id, "alias": "Phone peer",
            "verified": True, "safety_code": SAFETY_CODE_FIXTURE,
        }
        saved = {
            "message_id": "phone-saved", "sender_id": contact_id, "body": "Saved message",
            "scope_id": contact_id, "receipt_state": "DeliveredToRecipient", "created_at_ms": 100,
        }
        incoming = dict(saved, message_id="phone-delivered",
                        body="Arrived while the list was open", created_at_ms=102)
        replayed = dict(saved, message_id="phone-replayed",
                        body="Replayed before the event stream", created_at_ms=101)
        old_unread = dict(saved, message_id="phone-first-unread",
                          body="Unread on an older page", created_at_ms=1)
        context = [
            dict(saved, message_id=f"phone-context-{i}", body=f"Older context {i}",
                 receipt_state="ReadByRecipient", created_at_ms=i + 2)
            for i in range(32)
        ]
        daemon.dm_messages[contact_id] = [old_unread, *context, saved]
        daemon.messages_index[old_unread["message_id"]] = old_unread
        daemon.messages_index[saved["message_id"]] = saved

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=locate_chromium_executable(), args=["--no-sandbox"],
            )
            page = browser.new_page(viewport={"width": 360, "height": 640}, has_touch=True)
            page.set_default_timeout(4000)

            def replay_before_subscribe(route):
                daemon.dm_messages[contact_id].append(replayed)
                daemon.messages_index[replayed["message_id"]] = replayed
                route.continue_()

            page.route("**/api/v1/events", replay_before_subscribe, times=1)
            page.goto(self.gateway.ui_url)
            page.locator("#gate-unlock-passphrase").fill(daemon.passphrase)
            with page.expect_response(lambda response: response.url.endswith("/messages")):
                page.get_by_role("button", name="Unlock vault", exact=True).tap()

            chats = page.locator("#btn-phone-chats")
            sidebar = page.get_by_role("complementary", name="Conversations")
            expect(chats).to_have_attribute("aria-expanded", "true")
            expect(sidebar).to_be_visible()
            expect(page.get_by_role("log")).to_be_hidden()
            page.wait_for_function(
                "() => document.querySelector('#stream-status-label').textContent === 'NDJSON Live'"
            )

            daemon.dm_messages[contact_id].append(incoming)
            daemon.messages_index[incoming["message_id"]] = incoming
            daemon.publish_event("dm_message", {"contact_id": contact_id, "message": incoming})
            expect(chats).to_have_text("Chats (4)")
            self.assertEqual(saved["receipt_state"], "DeliveredToRecipient")
            self.assertEqual(replayed["receipt_state"], "DeliveredToRecipient")
            self.assertEqual(incoming["receipt_state"], "DeliveredToRecipient")

            def read_for(message_id: str):
                return lambda response: (
                    response.ok and response.url.endswith("/read")
                    and response.request.post_data_json["message_id"] == message_id
                )

            with page.expect_response(read_for(saved["message_id"])), \
                 page.expect_response(read_for(replayed["message_id"])), \
                 page.expect_response(read_for(incoming["message_id"])):
                chats.tap()
            expect(chats).to_have_text("Chats (1)")
            expect(sidebar).to_be_hidden()
            expect(page.get_by_role("heading", name="Phone peer")).to_be_focused()
            expect(page.get_by_text(replayed["body"], exact=True)).to_be_visible()
            expect(page.get_by_text(incoming["body"], exact=True)).to_be_visible()
            chats.tap()
            sidebar.get_by_role("button", name="Unread (1)", exact=True).tap()
            inbox = page.get_by_role("dialog", name="Unread conversations")
            expect(inbox).to_be_visible()
            expect(inbox).not_to_contain_text(old_unread["body"])
            row = inbox.get_by_role("button", name=re.compile("Phone peer"))
            self.assertLessEqual(row.bounding_box()["x"] + row.bounding_box()["width"], 360)
            row.tap()
            expect(inbox).to_be_hidden()
            expect(page.get_by_role("heading", name="Phone peer")).to_be_focused()
            expect(chats).to_have_text("Chats (1)")
            self.assertEqual(old_unread["receipt_state"], "DeliveredToRecipient")
            self.assertTrue(page.locator("#compose-form").evaluate("(form) => form.scrollWidth <= form.clientWidth"))
            page.get_by_role("button", name="Find an image").tap()
            image_picker = page.get_by_role("dialog", name="Find an image")
            expect(image_picker.get_by_role("searchbox", name="Search images")).to_be_focused()
            image_picker.get_by_role("button", name="Close media picker", exact=True).tap()
            with page.expect_response(read_for(old_unread["message_id"])):
                page.get_by_role("button", name="First unread", exact=True).tap()
            oldest_card = page.locator('[data-message-id="phone-first-unread"]')
            expect(oldest_card).to_be_focused()
            expect(oldest_card).to_contain_text(old_unread["body"])
            expect(page.get_by_text("Older context 0", exact=True)).to_be_visible()
            expect(chats).to_have_text("Chats")
            page.get_by_role("button", name="Go to latest", exact=True).tap()
            expect(page.get_by_text(incoming["body"], exact=True)).to_be_visible()
            compose = page.get_by_role("textbox", name="Message", exact=True)
            assert compose.bounding_box()["width"] >= 200
            compose.fill("Reply from the phone layout")
            page.get_by_role("button", name="Send Sealed", exact=True).tap()
            expect(page.get_by_text("Reply from the phone layout", exact=True)).to_be_visible()

            page.get_by_role("button", name="Inspector", exact=True).tap()
            expect(page.get_by_role("button", name="Close inspector")).to_be_focused()
            expect(page.get_by_role("log")).to_be_hidden()
            code = page.get_by_role("button", name="Copy conversation ID")
            expect(code).to_have_text(f"{contact_id[:13]}…{contact_id[-6:]}")
            self.assertLess(code.bounding_box()["width"], 200)
            page.evaluate("""() => {
                window.denyCopy = [];
                Object.defineProperty(navigator, 'clipboard', {
                    value: { writeText: () => new Promise((_, reject) => window.denyCopy.push(reject)) },
                    configurable: true,
                });
            }""")
            code.tap()
            code.tap()
            page.evaluate("() => window.denyCopy.reverse().forEach(deny => deny(new Error('denied')))")
            manual_code = page.get_by_role("textbox", name="Copy contact ID manually")
            expect(manual_code).to_have_count(1)
            expect(manual_code).to_be_focused()
            expect(manual_code).to_have_value(contact_id)
            page.get_by_role("button", name="Close inspector").tap()
            expect(manual_code).to_have_count(0)
            expect(page.get_by_role("log")).to_be_visible()
            chats.tap()
            expect(sidebar).to_be_visible()
            page.locator("#btn-create-invite-open").tap()
            page.locator("#btn-generate-invite").tap()
            invite_code = page.locator("#generated-invite-code")
            expect(invite_code).to_be_visible()
            invite_field = invite_code.bounding_box()
            invite_copy = page.locator("#btn-copy-invite-code").bounding_box()
            self.assertLess(abs(invite_field["y"] + invite_field["height"] / 2
                                - invite_copy["y"] - invite_copy["height"] / 2), 2)
            self.assertLessEqual(invite_copy["x"] + invite_copy["width"], 360)
            page.get_by_role("button", name="Close contact dialog").tap()
            sidebar.get_by_role("button", name=re.compile("Phone peer")).tap()
            expect(page.get_by_role("log")).to_be_visible()

            page.set_viewport_size({"width": 1280, "height": 800})
            expect(chats).to_be_hidden()
            expect(sidebar).to_be_visible()
            expect(page.get_by_role("log")).to_be_visible()
            browser.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
