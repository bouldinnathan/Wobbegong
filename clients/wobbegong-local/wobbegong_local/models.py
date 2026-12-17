"""Domain vocabulary and validation helpers for the local-first client model.

The package deliberately models only local application state.  Labels such as
Room privacy labels describe intended product vocabulary; this package itself
does not implement or claim cryptography, delivery, networking, or remote identity.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import Enum


STATE_FORMAT = "org.wobbegong.local-client/v1"
STATE_VERSION = 1

MAX_BODY_CHARS = 4_000
MAX_BODY_LINES = 100
MAX_NAME_CHARS = 80
MAX_TOPIC_CHARS = 1_024
MAX_STATUS_CHARS = 128
MAX_SEARCH_CHARS = 128
MAX_THREAD_TITLE_CHARS = 120

_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


class LocalClientError(Exception):
    """Base class for bounded, user-safe local model failures."""


class ValidationError(LocalClientError):
    """Raised when an input or persisted record is malformed."""


class NotFoundError(LocalClientError):
    """Raised when a stable local identifier is unknown."""


class ConflictError(LocalClientError):
    """Raised when a requested local transition conflicts with current state."""


class LimitError(ValidationError):
    """Raised before a configured in-memory or persistent bound is exceeded."""


class StateError(LocalClientError):
    """Raised when local state cannot safely be read or written."""


class CommunityKind(str, Enum):
    """Closed kinds of top-level navigation destination."""

    COMMUNITY = "community"
    DIRECT = "direct"


class ChannelKind(str, Enum):
    """Closed channel kinds understood by the local client."""

    TEXT = "text"
    FORUM = "forum"
    VOICE = "voice"
    DM = "dm"
    GROUP_DM = "group_dm"

    @property
    def accepts_messages(self) -> bool:
        """Return whether the local composer may create text events here."""

        return self is not ChannelKind.VOICE


class Presence(str, Enum):
    """Locally displayed member availability."""

    ONLINE = "online"
    IDLE = "idle"
    DND = "dnd"
    OFFLINE = "offline"


class DeliveryState(str, Enum):
    """Logical delivery vocabulary for seeded UI examples.

    The local model creates only ``local`` messages. Other values appear only
    in deterministic seed data and do not claim a live transport transition.
    """

    LOCAL = "local"
    QUEUED = "queued"
    CARRIER_ACCEPTED = "carrier_accepted"
    MAILBOX_PERSISTED = "mailbox_persisted"
    DEVICE_ACKNOWLEDGED = "device_acknowledged"
    FAILED = "failed"
    EXPIRED = "expired"

def validate_id(value: object, field: str = "id") -> str:
    """Validate and return one stable bounded ASCII identifier."""

    if not isinstance(value, str) or _ID_PATTERN.fullmatch(value) is None:
        raise ValidationError(f"{field} is not a valid stable identifier")
    return value


def _has_forbidden_control(text: str, *, allow_newlines: bool) -> bool:
    allowed = {"\t"}
    if allow_newlines:
        allowed.add("\n")
    return any(unicodedata.category(char) == "Cc" and char not in allowed for char in text)


def _has_surrogate(text: str) -> bool:
    """Reject code points that cannot represent Unicode scalar values."""

    return any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def normalize_body(value: object) -> str:
    """Normalize and validate a bounded composer body.

    Leading/trailing spaces are preserved, but a body containing only
    whitespace is rejected.  CRLF/CR are canonicalized to LF so persistence
    and search operate over one representation.
    """

    if not isinstance(value, str):
        raise ValidationError("message body must be text")
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.strip():
        raise ValidationError("message body cannot be empty")
    if len(normalized) > MAX_BODY_CHARS:
        raise LimitError(f"message body exceeds {MAX_BODY_CHARS} characters")
    if normalized.count("\n") + 1 > MAX_BODY_LINES:
        raise LimitError(f"message body exceeds {MAX_BODY_LINES} lines")
    if _has_forbidden_control(normalized, allow_newlines=True):
        raise ValidationError("message body contains a forbidden control character")
    if _has_surrogate(normalized):
        raise ValidationError("message body contains an invalid Unicode scalar")
    return normalized


def validate_label(
    value: object,
    field: str,
    maximum: int = MAX_NAME_CHARS,
    *,
    allow_empty: bool = False,
) -> str:
    """Validate a bounded one-line user-visible label."""

    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text")
    normalized = unicodedata.normalize("NFC", value.strip())
    if not normalized and not allow_empty:
        raise ValidationError(f"{field} cannot be empty")
    if len(normalized) > maximum:
        raise LimitError(f"{field} exceeds {maximum} characters")
    if "\n" in normalized or "\r" in normalized:
        raise ValidationError(f"{field} must be one line")
    if _has_forbidden_control(normalized, allow_newlines=False):
        raise ValidationError(f"{field} contains a forbidden control character")
    if _has_surrogate(normalized):
        raise ValidationError(f"{field} contains an invalid Unicode scalar")
    return normalized


def validate_search_query(value: object) -> str:
    """Validate and normalize a literal local search query."""

    return validate_label(value, "search query", MAX_SEARCH_CHARS)


@dataclass(frozen=True, slots=True)
class ComposerDraft:
    """A validated local text-event draft containing no attachment bytes."""

    channel_id: str
    author_id: str
    body: str
    reply_to: str | None = None
    thread_id: str | None = None

    @classmethod
    def create(
        cls,
        channel_id: object,
        author_id: object,
        body: object,
        *,
        reply_to: object | None = None,
        thread_id: object | None = None,
    ) -> "ComposerDraft":
        """Create a syntactically validated draft for store-level checks."""

        return cls(
            channel_id=validate_id(channel_id, "channel_id"),
            author_id=validate_id(author_id, "author_id"),
            body=normalize_body(body),
            reply_to=(None if reply_to is None else validate_id(reply_to, "reply_to")),
            thread_id=(None if thread_id is None else validate_id(thread_id, "thread_id")),
        )
