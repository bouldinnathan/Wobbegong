"""Deterministic local demo state used by the UI and tests."""

from __future__ import annotations

from typing import Any

from .models import STATE_FORMAT, STATE_VERSION


def demo_state() -> dict[str, Any]:
    """Return a fresh deterministic, JSON-serializable demo state."""

    members = [
        {
            "id": "member-you",
            "display_name": "Avery Morgan",
            "handle": "@avery",
            "presence": "online",
            "role": "Owner",
            "status": "Building the local-first client",
            "community_ids": [
                "community-wobbegong",
                "community-night-shift",
                "community-direct",
            ],
        },
        {
            "id": "member-riley",
            "display_name": "Riley Park",
            "handle": "@riley",
            "presence": "online",
            "role": "Maintainer",
            "status": "Reviewing the client shell",
            "community_ids": ["community-wobbegong", "community-direct"],
        },
        {
            "id": "member-sam",
            "display_name": "Sam Rivera",
            "handle": "@sam",
            "presence": "idle",
            "role": "Moderator",
            "status": "Back after lunch",
            "community_ids": [
                "community-wobbegong",
                "community-night-shift",
                "community-direct",
            ],
        },
        {
            "id": "member-jules",
            "display_name": "Jules Okafor",
            "handle": "@jules",
            "presence": "dnd",
            "role": "Member",
            "status": "In a focus session",
            "community_ids": ["community-wobbegong", "community-night-shift"],
        },
        {
            "id": "member-noor",
            "display_name": "Noor Haddad",
            "handle": "@noor",
            "presence": "online",
            "role": "Member",
            "status": "Testing keyboard navigation",
            "community_ids": ["community-wobbegong", "community-direct"],
        },
        {
            "id": "member-taylor",
            "display_name": "Taylor Brooks",
            "handle": "@taylor",
            "presence": "offline",
            "role": "Guest",
            "status": "",
            "community_ids": ["community-wobbegong"],
        },
    ]

    communities = [
        {
            "id": "community-wobbegong",
            "name": "Wobbegong",
            "kind": "community",
            "description": "Private-by-design community client workshop.",
            "member_ids": [member["id"] for member in members],
        },
        {
            "id": "community-night-shift",
            "name": "Night Shift",
            "kind": "community",
            "description": "Friends, games, and late-night plans.",
            "member_ids": ["member-you", "member-sam", "member-jules"],
        },
        {
            "id": "community-direct",
            "name": "Direct Messages",
            "kind": "direct",
            "description": "Local views of direct and small-group conversations.",
            "member_ids": ["member-you", "member-riley", "member-sam", "member-noor"],
        },
    ]

    categories = [
        {"id": "category-welcome", "community_id": "community-wobbegong", "name": "WELCOME", "position": 0},
        {"id": "category-text", "community_id": "community-wobbegong", "name": "TEXT CHANNELS", "position": 1},
        {"id": "category-forums", "community_id": "community-wobbegong", "name": "FORUMS", "position": 2},
        {"id": "category-voice", "community_id": "community-wobbegong", "name": "VOICE CHANNELS", "position": 3},
        {"id": "category-night-text", "community_id": "community-night-shift", "name": "TEXT CHANNELS", "position": 0},
        {"id": "category-night-voice", "community_id": "community-night-shift", "name": "VOICE CHANNELS", "position": 1},
        {"id": "category-direct", "community_id": "community-direct", "name": "CONVERSATIONS", "position": 0},
    ]

    def channel(
        channel_id: str,
        community_id: str,
        name: str,
        kind: str,
        category_id: str,
        topic: str,
        position: int,
        participants: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "id": channel_id,
            "community_id": community_id,
            "name": name,
            "kind": kind,
            "category_id": category_id,
            "topic": topic,
            "confidentiality": "Local plaintext prototype",
            "route": "This device only",
            "position": position,
            "participant_ids": participants or [],
        }

    channels = [
        channel("channel-rules", "community-wobbegong", "rules", "text", "category-welcome", "Start here: community expectations and privacy labels.", 0),
        channel("channel-announcements", "community-wobbegong", "announcements", "text", "category-welcome", "Project news and scheduled maintenance.", 1),
        channel("channel-general", "community-wobbegong", "general", "text", "category-text", "Everyday project conversation.", 0),
        channel("channel-engineering", "community-wobbegong", "engineering", "text", "category-text", "Protocol, client, and testing work.", 1),
        channel("channel-memes", "community-wobbegong", "memes", "text", "category-text", "Locally shared jokes and image descriptions.", 2),
        channel("channel-help", "community-wobbegong", "help-and-answers", "forum", "category-forums", "Questions, answers, and durable solutions.", 0),
        channel("channel-lounge", "community-wobbegong", "Lounge", "voice", "category-voice", "Drop-in voice room.", 0),
        channel("channel-night-general", "community-night-shift", "general", "text", "category-night-text", "Plans and conversation.", 0),
        channel("channel-raids", "community-night-shift", "raid-planning", "text", "category-night-text", "Schedules and party roles.", 1),
        channel("channel-night-lobby", "community-night-shift", "Lobby", "voice", "category-night-voice", "Pre-game voice lobby.", 0),
        channel("dm-riley", "community-direct", "Riley Park", "dm", "category-direct", "Direct conversation with Riley.", 0, ["member-you", "member-riley"]),
        channel("group-client-launch", "community-direct", "Client launch crew", "group_dm", "category-direct", "Small-group launch planning.", 1, ["member-you", "member-sam", "member-noor"]),
    ]

    def reaction(emoji: str, *member_ids: str) -> dict[str, Any]:
        return {"emoji": emoji, "member_ids": list(member_ids)}

    def message(
        number: int,
        channel_id: str,
        author_id: str,
        body: str,
        minute: int,
        *,
        delivery: str = "device_acknowledged",
        reply_to: str | None = None,
        thread_id: str | None = None,
        reactions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        hour, minute_in_hour = divmod(minute, 60)
        return {
            "id": f"message-{number:04d}",
            "channel_id": channel_id,
            "author_id": author_id,
            "body": body,
            "created_at": f"2026-08-13T{14 + hour:02d}:{minute_in_hour:02d}:00Z",
            "delivery": delivery,
            "reply_to": reply_to,
            "thread_id": thread_id,
            "edited": False,
            "reactions": reactions or [],
        }

    messages = [
        message(1, "channel-rules", "member-riley", "Welcome. Read the confidentiality and route labels before posting.", 0, reactions=[reaction("👍", "member-you", "member-noor")]),
        message(2, "channel-announcements", "member-riley", "The local-first client preview is ready for keyboard testing.", 3, reactions=[reaction("🎉", "member-sam")]),
        message(3, "channel-announcements", "member-sam", "Quiet hours now default to 10 PM–8 AM in the demo profile.", 5),
        message(4, "channel-general", "member-riley", "Good afternoon! The new layout finally feels calm at narrow widths.", 8, reactions=[reaction("❤️", "member-you")]),
        message(5, "channel-general", "member-you", "The security state stays visible even when the member panel collapses.", 10),
        message(6, "channel-general", "member-sam", "Could the route label stay next to the confidentiality label?", 12, thread_id="thread-0001"),
        message(7, "channel-general", "member-riley", "Yes. Hiding it in a tooltip would make degradation too easy to miss.", 14, reply_to="message-0006", thread_id="thread-0001", reactions=[reaction("👍", "member-sam", "member-you")]),
        message(8, "channel-general", "member-you", "I’ll keep both as text in the conversation header.", 16, delivery="local", reply_to="message-0007", thread_id="thread-0001"),
        message(9, "channel-engineering", "member-riley", "The store API now returns stable IDs instead of list positions.", 20),
        message(10, "channel-engineering", "member-noor", "I added a malformed-state recovery case to the test notes.", 23, reactions=[reaction("👀", "member-sam")]),
        message(11, "channel-engineering", "member-sam", "Next pass: verify reply and reaction bounds under concurrent actions.", 25),
        message(12, "channel-memes", "member-jules", "Meme description: a shark calmly reviewing a very large threat model.", 28, reactions=[reaction("😂", "member-you", "member-riley", "member-noor")]),
        message(13, "channel-help", "member-taylor", "How do I tell whether selecting a channel marks it read?", 31, thread_id="thread-0002"),
        message(14, "channel-help", "member-riley", "Selection marks through the newest visible message; explicit partial markers are also supported.", 34, reply_to="message-0013", thread_id="thread-0002"),
        message(15, "channel-night-general", "member-sam", "Anyone around for a short co-op run tonight?", 38),
        message(16, "channel-raids", "member-jules", "I can cover support after 9.", 41),
        message(17, "channel-raids", "member-you", "Perfect—I’ll post the final party list here.", 43, reply_to="message-0016"),
        message(18, "dm-riley", "member-riley", "The prototype server should never need message internals.", 47),
        message(19, "dm-riley", "member-you", "Agreed. It can mutate through the store and return snapshots.", 49),
        message(20, "dm-riley", "member-riley", "Nice. I’ll wire the select and react endpoints to that surface.", 51, reactions=[reaction("🚀", "member-you")]),
        message(21, "group-client-launch", "member-sam", "I’m checking compact density and long channel names.", 55),
        message(22, "group-client-launch", "member-noor", "I’ll cover focus rings, reduced motion, and the live status region.", 58),
    ]

    threads = [
        {
            "id": "thread-0001",
            "channel_id": "channel-general",
            "parent_message_id": "message-0006",
            "title": "Security label placement",
            "created_by": "member-sam",
            "created_at": "2026-08-13T14:13:00Z",
        },
        {
            "id": "thread-0002",
            "channel_id": "channel-help",
            "parent_message_id": "message-0013",
            "title": "Read-marker behavior",
            "created_by": "member-taylor",
            "created_at": "2026-08-13T14:32:00Z",
        },
    ]

    last_read = {
        "channel-rules": "message-0001",
        "channel-announcements": None,
        "channel-general": "message-0008",
        "channel-engineering": None,
        "channel-memes": None,
        "channel-help": "message-0014",
        "channel-lounge": None,
        "channel-night-general": None,
        "channel-raids": "message-0017",
        "channel-night-lobby": None,
        "dm-riley": "message-0019",
        "group-client-launch": None,
    }
    read_markers = [
        {
            "channel_id": item["id"],
            "member_id": "member-you",
            "last_read_message_id": last_read[item["id"]],
        }
        for item in channels
    ]

    return {
        "format": STATE_FORMAT,
        "version": STATE_VERSION,
        "profile": {
            "id": "member-you",
            "display_name": "Avery Morgan",
            "handle": "@avery",
        },
        "communities": communities,
        "categories": categories,
        "channels": channels,
        "messages": messages,
        "threads": threads,
        "members": members,
        "read_markers": read_markers,
        "active_community_id": "community-wobbegong",
        "active_channel_id": "channel-general",
        "meta": {
            "generation": 0,
            "next_category": 20,
            "next_channel": 20,
            "next_message": 30,
            "next_thread": 10,
            "next_tick": 60,
        },
    }
