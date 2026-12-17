"""Crash-aware bounded JSON store for the local client vertical slice."""

from __future__ import annotations

import copy
import errno
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, TypeVar

from .demo import demo_state
from .models import (
    MAX_STATUS_CHARS,
    MAX_THREAD_TITLE_CHARS,
    ChannelKind,
    CommunityKind,
    ComposerDraft,
    ConflictError,
    DeliveryState,
    LimitError,
    NotFoundError,
    Presence,
    STATE_FORMAT,
    STATE_VERSION,
    StateError,
    ValidationError,
    normalize_body,
    validate_id,
    validate_label,
    validate_search_query,
)


MAX_COMMUNITIES = 64
MAX_CATEGORIES = 256
MAX_CHANNELS = 1_024
MAX_MESSAGES = 50_000
MAX_MEMBERS = 4_096
MAX_THREADS = 8_192
MAX_REACTIONS_PER_MESSAGE = 32
MAX_REACTORS_PER_REACTION = 4_096
MAX_STATE_BYTES = 64 * 1024 * 1024
MAX_COUNTER = 2**63 - 1
BASE_TIMESTAMP = datetime(2026, 8, 13, 14, tzinfo=timezone.utc)
MAX_TICK = int(
    (
        datetime(9999, 12, 31, 23, 59, tzinfo=timezone.utc) - BASE_TIMESTAMP
    ).total_seconds()
    // 60
)
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_GENERATED_ID = re.compile(r"^(category|channel|message|thread)-(\d+)$")
ALLOWED_CONFIDENTIALITY = {
    "Restricted E2EE",
    "Open-membership encrypted",
    "Local plaintext prototype",
}
ALLOWED_ROUTES = {
    "Private relay",
    "Direct P2P",
    "Anonymity network",
    "Resilient multipath",
    "This device only",
}

T = TypeVar("T")


class _PlatformFileSystem:
    """Small stdlib-only portability boundary for private durable files.

    POSIX exposes permission bits, advisory whole-file locks, ``O_NOFOLLOW``,
    and directory fsync directly.  Windows exposes byte-range locks and has no
    stdlib ACL or directory-flush API, so it relies on a private parent
    directory, rejects reparse points around every open, and flushes the file
    before an atomic install.
    """

    def __init__(
        self,
        *,
        windows: bool | None = None,
        lock_backend: Any | None = None,
    ) -> None:
        self.is_windows = os.name == "nt" if windows is None else windows
        self._lock_backend_override = lock_backend

    @property
    def _lock_backend(self) -> Any:
        if self._lock_backend_override is not None:
            return self._lock_backend_override
        try:
            if self.is_windows:
                import msvcrt

                return msvcrt
            import fcntl

            return fcntl
        except ImportError as error:  # pragma: no cover - broken interpreter
            raise StateError("local state locking is unavailable") from error

    @staticmethod
    def normalize_path(path: str | os.PathLike[str]) -> Path:
        """Return an absolute path without dereferencing its final component."""

        try:
            supplied = Path(path).expanduser()
        except (TypeError, ValueError, RuntimeError, OSError) as error:
            raise StateError("local state path is invalid") from error
        if supplied.name in {"", ".", ".."}:
            raise StateError("local state path must name a file")
        try:
            parent = supplied.parent.resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as error:
            raise StateError("local state parent could not be resolved") from error
        return parent / supplied.name

    @staticmethod
    def _is_link(metadata: os.stat_result) -> bool:
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        attributes = getattr(metadata, "st_file_attributes", 0)
        return stat.S_ISLNK(metadata.st_mode) or bool(attributes & reparse_flag)

    @staticmethod
    def _same_file(left: os.stat_result, right: os.stat_result) -> bool:
        try:
            return os.path.samestat(left, right)
        except (AttributeError, OSError):  # pragma: no cover - unusual stdlib port
            return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)

    def _check_directory(self, metadata: os.stat_result) -> None:
        if self._is_link(metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise StateError("local state directory must be a real directory")
        if not self.is_windows and stat.S_IMODE(metadata.st_mode) & 0o077:
            raise StateError(
                "local state directory must not be accessible to group or others"
            )

    def _check_regular_file(
        self,
        metadata: os.stat_result,
        *,
        check_permissions: bool,
    ) -> None:
        if self._is_link(metadata) or not stat.S_ISREG(metadata.st_mode):
            raise StateError("local state must be a regular non-symlink file")
        if (
            check_permissions
            and not self.is_windows
            and stat.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise StateError(
                "local state file must not be accessible to group or others"
            )

    def ensure_private_directory(self, path: Path) -> None:
        """Create and validate the private state directory without following it."""

        try:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            metadata = os.lstat(path)
        except OSError as error:
            raise StateError("local state directory could not be created") from error
        self._check_directory(metadata)

    @staticmethod
    def _open_flags(*names: str) -> int:
        flags = 0
        for name in names:
            flags |= getattr(os, name, 0)
        return flags

    def _open_verified(
        self,
        path: Path,
        flags: int,
        *,
        mode: int | None = None,
        check_permissions: bool,
        prior: os.stat_result | None,
    ) -> tuple[int, os.stat_result]:
        descriptor = -1
        open_flags = flags | self._open_flags(
            "O_CLOEXEC",
            "O_NOINHERIT",
            "O_BINARY",
        )
        if not self.is_windows:
            open_flags |= self._open_flags("O_NOFOLLOW")
        try:
            if mode is None:
                descriptor = os.open(path, open_flags)
            else:
                descriptor = os.open(path, open_flags, mode)
            os.set_inheritable(descriptor, False)
            opened = os.fstat(descriptor)
            current = os.lstat(path)
            self._check_regular_file(
                opened,
                check_permissions=check_permissions,
            )
            self._check_regular_file(
                current,
                check_permissions=check_permissions,
            )
            if not self._same_file(opened, current):
                raise StateError("local state path changed while it was opened")
            if prior is not None and not self._same_file(prior, opened):
                raise StateError("local state path changed while it was opened")
            return descriptor, opened
        except BaseException:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            raise

    @contextmanager
    def locked_file(self, path: Path, *, exclusive: bool) -> Iterator[None]:
        """Hold a shared/exclusive cross-process lock for the context lifetime."""

        self.ensure_private_directory(path.parent)
        try:
            try:
                prior = os.lstat(path)
            except FileNotFoundError:
                prior = None
            if prior is not None:
                self._check_regular_file(prior, check_permissions=True)
            descriptor, metadata = self._open_verified(
                path,
                os.O_RDWR | os.O_CREAT,
                mode=0o600,
                check_permissions=True,
                prior=prior,
            )
        except StateError:
            raise
        except OSError as error:
            raise StateError("local state lock is unavailable") from error

        acquired = False
        try:
            backend = self._lock_backend
            try:
                if self.is_windows:
                    # ``msvcrt.locking`` locks bytes, and a zero-length file has no
                    # byte to lock.  The stable sentinel is never interpreted.
                    if metadata.st_size == 0:
                        os.lseek(descriptor, 0, os.SEEK_SET)
                        os.write(descriptor, b"\0")
                        os.fsync(descriptor)
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    operation = backend.LK_LOCK if exclusive else backend.LK_RLCK
                    backend.locking(descriptor, operation, 1)
                else:
                    operation = backend.LOCK_EX if exclusive else backend.LOCK_SH
                    backend.flock(descriptor, operation)
                acquired = True
            except OSError as error:
                raise StateError("local state lock is unavailable") from error

            yield
        finally:
            if acquired:
                try:
                    if self.is_windows:
                        os.lseek(descriptor, 0, os.SEEK_SET)
                        backend.locking(descriptor, backend.LK_UNLCK, 1)
                    else:
                        backend.flock(descriptor, backend.LOCK_UN)
                except OSError:
                    # Closing the descriptor releases either platform's lock.
                    pass
            try:
                os.close(descriptor)
            except OSError:
                pass

    def read_regular_file(self, path: Path, max_bytes: int) -> bytes:
        """Read one bounded regular file through an identity-checked handle."""

        try:
            prior = os.lstat(path)
            self._check_regular_file(prior, check_permissions=True)
            if prior.st_size <= 0 or prior.st_size > max_bytes:
                raise StateError("local state size is outside the accepted bound")
            descriptor, opened = self._open_verified(
                path,
                os.O_RDONLY | self._open_flags("O_NONBLOCK"),
                check_permissions=True,
                prior=prior,
            )
            try:
                if opened.st_size <= 0 or opened.st_size > max_bytes:
                    raise StateError("local state size is outside the accepted bound")
                chunks: list[bytes] = []
                remaining = max_bytes + 1
                while remaining:
                    chunk = os.read(descriptor, min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                raw = b"".join(chunks)
            finally:
                os.close(descriptor)
        except StateError:
            raise
        except FileNotFoundError:
            raise
        except OSError as error:
            raise StateError("local state is malformed or unreadable") from error
        if not raw or len(raw) > max_bytes:
            raise StateError("local state size is outside the accepted bound")
        return raw

    def make_private(self, descriptor: int, path: Path) -> None:
        """Restrict a new file where the platform exposes useful stdlib modes."""

        if self.is_windows:
            # Windows ACL inheritance from the private directory is the only
            # stdlib mechanism; chmod's mode only controls the read-only bit.
            return
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        else:  # pragma: no cover - non-POSIX stdlib port
            os.chmod(path, 0o600)

    def install_complete_file(
        self,
        temporary: Path,
        destination: Path,
        *,
        exclusive: bool,
    ) -> None:
        """Atomically install a fully flushed file, optionally without replace."""

        if not exclusive:
            os.replace(temporary, destination)
            return
        try:
            # Linking a completed inode gives create-if-absent semantics on
            # POSIX and normal Windows filesystems without exposing partial data.
            os.link(temporary, destination)
            os.unlink(temporary)
            return
        except FileExistsError:
            raise
        except NotImplementedError:
            if not self.is_windows:
                raise
        except OSError as error:
            unsupported = {
                errno.EINVAL,
                errno.ENOSYS,
                errno.ENOTSUP,
                getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
            }
            unsupported_on_windows = error.errno in unsupported or getattr(
                error, "winerror", None
            ) in {1, 50}
            if not self.is_windows or not unsupported_on_windows:
                raise
        # Windows rename is create-if-absent and atomic when source and target
        # share a volume (they do: the temporary is in destination.parent).
        os.rename(temporary, destination)

    def sync_directory(self, path: Path) -> None:
        """Flush a directory entry where the stdlib/OS supports doing so."""

        if self.is_windows:
            # Python exposes no directory FlushFileBuffers wrapper on Windows.
            return
        descriptor = os.open(
            path,
            os.O_RDONLY
            | self._open_flags("O_CLOEXEC", "O_DIRECTORY", "O_NOFOLLOW"),
        )
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISDIR(metadata.st_mode):
                raise StateError("local state parent is not a directory")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


_FILESYSTEM = _PlatformFileSystem()


class LocalClientStore:
    """Own one bounded local state file and expose atomic user operations.

    Room privacy/route labels are data for the future product surface. This
    class provides neither cryptography nor networking. New messages enter the
    truthful ``local`` delivery state and never advance automatically.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = self._normalize_path(path)
        self._fenced = False
        self._state = self._load()

    @staticmethod
    def _normalize_path(path: str | os.PathLike[str]) -> Path:
        """Return an absolute path without dereferencing the final component."""

        return _FILESYSTEM.normalize_path(path)

    @contextmanager
    def _file_lock(self, *, exclusive: bool) -> Iterator[None]:
        """Serialize processes that use the same local state path."""

        lock_path = self.path.parent / f".{self.path.name}.lock"
        with _FILESYSTEM.locked_file(lock_path, exclusive=exclusive):
            yield

    def _ensure_usable(self) -> None:
        if self._fenced:
            raise StateError("local state is fenced after an ambiguous durable write")

    @staticmethod
    def _conversation_participants(
        state: dict[str, Any], channel: dict[str, Any]
    ) -> list[str]:
        participants = channel.get("participant_ids")
        if channel.get("kind") in {ChannelKind.DM.value, ChannelKind.GROUP_DM.value}:
            return list(participants or [])
        if participants:
            return list(participants)
        community = LocalClientStore._find(
            state["communities"], channel["community_id"], "community"
        )
        return list(community["member_ids"])

    @classmethod
    def create_demo(cls, path: str | os.PathLike[str]) -> "LocalClientStore":
        """Create a fresh deterministic demo store without overwriting a file."""

        resolved = cls._normalize_path(path)
        store = cls.__new__(cls)
        store.path = resolved
        store._fenced = False
        store._state = demo_state()
        store._validate_state(store._state)
        _FILESYSTEM.ensure_private_directory(store.path.parent)
        with store._file_lock(exclusive=True):
            try:
                store._write_atomic(store._state, exclusive=True)
            except StateError:
                # A directory fsync can report an ambiguous failure after the
                # complete inode was linked. Accept the creation only if the
                # exact validated seed is now durable and readable.
                try:
                    disk = store._load()
                except StateError:
                    raise
                if disk != store._state:
                    raise
        return store

    def snapshot(self) -> dict[str, Any]:
        """Return an owned JSON-safe view with derived unread counts."""

        self._ensure_usable()
        snapshot = copy.deepcopy(self._state)
        profile_id = snapshot["profile"]["id"]
        messages_by_channel: dict[str, list[dict[str, Any]]] = {
            channel["id"]: [] for channel in snapshot["channels"]
        }
        for message in snapshot["messages"]:
            messages_by_channel[message["channel_id"]].append(message)
        markers = {
            (marker["member_id"], marker["channel_id"]): marker["last_read_message_id"]
            for marker in snapshot["read_markers"]
        }
        categories = {category["id"]: category for category in snapshot["categories"]}
        communities = {
            community["id"]: community for community in snapshot["communities"]
        }
        unread_total = 0
        community_unread: dict[str, int] = {
            community["id"]: 0 for community in snapshot["communities"]
        }
        for channel in snapshot["channels"]:
            unread = self._unread_count(
                messages_by_channel[channel["id"]],
                markers.get((profile_id, channel["id"])),
                profile_id,
            )
            channel["unread_count"] = unread
            unread_total += unread
            community_unread[channel["community_id"]] += unread
            category = categories[channel["category_id"]]
            channel["category"] = category["name"]
            participants = channel["participant_ids"]
            if channel["kind"] in {ChannelKind.DM.value, ChannelKind.GROUP_DM.value}:
                channel["member_ids"] = list(participants)
            elif participants:
                channel["member_ids"] = list(participants)
            else:
                channel["member_ids"] = list(
                    communities[channel["community_id"]]["member_ids"]
                )
        for community in snapshot["communities"]:
            community["unread_count"] = community_unread[community["id"]]
        snapshot["unread_total"] = unread_total
        snapshot["profile"]["member_id"] = profile_id
        return snapshot

    def select_channel(self, channel_id: str) -> dict[str, Any]:
        """Select an existing channel without implicitly changing read state."""

        valid_id = validate_id(channel_id, "channel_id")

        def mutate(staged: dict[str, Any]) -> None:
            channel = self._find(staged["channels"], valid_id, "channel")
            staged["active_channel_id"] = valid_id
            staged["active_community_id"] = channel["community_id"]

        self._commit(mutate)
        return self.snapshot()

    def mark_read(
        self,
        channel_id: str,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        """Move this profile's read marker to a message, or the current end."""

        valid_channel = validate_id(channel_id, "channel_id")
        valid_message = None if message_id is None else validate_id(message_id, "message_id")

        def mutate(staged: dict[str, Any]) -> None:
            self._find(staged["channels"], valid_channel, "channel")
            channel_messages = [
                message
                for message in staged["messages"]
                if message["channel_id"] == valid_channel
            ]
            target = valid_message
            if target is None:
                target = channel_messages[-1]["id"] if channel_messages else None
            elif not any(message["id"] == target for message in channel_messages):
                raise NotFoundError("message does not belong to the selected channel")
            profile_id = staged["profile"]["id"]
            marker = next(
                (
                    entry
                    for entry in staged["read_markers"]
                    if entry["channel_id"] == valid_channel
                    and entry["member_id"] == profile_id
                ),
                None,
            )
            if marker is None:
                staged["read_markers"].append(
                    {
                        "channel_id": valid_channel,
                        "member_id": profile_id,
                        "last_read_message_id": target,
                    }
                )
            else:
                marker["last_read_message_id"] = target

        self._commit(mutate)
        return self.snapshot()

    def send_message(
        self,
        channel_id: str,
        author_id: str,
        body: str,
        reply_to: str | None = None,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        """Append one validated local text message and persist it atomically."""

        draft = ComposerDraft.create(
            channel_id,
            author_id,
            body,
            reply_to=reply_to,
            thread_id=thread_id,
        )
        created: dict[str, Any] = {}

        def mutate(staged: dict[str, Any]) -> None:
            if len(staged["messages"]) >= MAX_MESSAGES:
                raise LimitError("local message limit reached")
            channel = self._find(staged["channels"], draft.channel_id, "channel")
            if not ChannelKind(channel["kind"]).accepts_messages:
                raise ConflictError("voice rooms do not accept local text messages")
            author = self._find(staged["members"], draft.author_id, "member")
            community = self._find(
                staged["communities"], channel["community_id"], "community"
            )
            participants = set(self._conversation_participants(staged, channel))
            if author["id"] not in participants:
                raise ConflictError("author is not a member of this conversation")
            if draft.reply_to is not None:
                parent = self._find(staged["messages"], draft.reply_to, "reply target")
                if parent["channel_id"] != draft.channel_id:
                    raise ConflictError("reply target belongs to another channel")
            if draft.thread_id is not None:
                thread = self._find(staged["threads"], draft.thread_id, "thread")
                if thread["channel_id"] != draft.channel_id:
                    raise ConflictError("thread belongs to another channel")
            number = self._take_counter(staged, "next_message")
            tick = self._take_counter(staged, "next_tick")
            try:
                created_at = (BASE_TIMESTAMP + timedelta(minutes=tick)).strftime(
                    _TIMESTAMP_FORMAT
                )
            except (OverflowError, ValueError) as error:
                raise LimitError("local timestamp counter is exhausted") from error
            message = {
                "id": f"message-{number:04d}",
                "channel_id": draft.channel_id,
                "author_id": draft.author_id,
                "body": draft.body,
                "created_at": created_at,
                "delivery": "local",
                "reply_to": draft.reply_to,
                "thread_id": draft.thread_id,
                "edited": False,
                "reactions": [],
            }
            staged["messages"].append(message)
            created.update(copy.deepcopy(message))

        self._commit(mutate)
        return created

    def reply(
        self,
        message_id: str,
        author_id: str,
        body: str,
    ) -> dict[str, Any]:
        """Convenience wrapper that replies within a parent's channel/thread."""

        parent = self._find(self._state["messages"], validate_id(message_id), "message")
        return self.send_message(
            parent["channel_id"],
            author_id,
            body,
            reply_to=parent["id"],
            thread_id=parent.get("thread_id"),
        )

    def react(self, message_id: str, member_id: str, emoji: str) -> dict[str, Any]:
        """Toggle one bounded reaction by one conversation member."""

        valid_message = validate_id(message_id, "message_id")
        valid_member = validate_id(member_id, "member_id")
        valid_emoji = validate_label(emoji, "emoji", 16)

        def mutate(staged: dict[str, Any]) -> None:
            message = self._find(staged["messages"], valid_message, "message")
            member = self._find(staged["members"], valid_member, "member")
            channel = self._find(staged["channels"], message["channel_id"], "channel")
            community = self._find(
                staged["communities"], channel["community_id"], "community"
            )
            participants = set(self._conversation_participants(staged, channel))
            if member["id"] not in participants:
                raise ConflictError("member is not in this conversation")
            reactions = message["reactions"]
            reaction = next(
                (entry for entry in reactions if entry["emoji"] == valid_emoji), None
            )
            if reaction is None:
                if len(reactions) >= MAX_REACTIONS_PER_MESSAGE:
                    raise LimitError("reaction-kind limit reached")
                reactions.append({"emoji": valid_emoji, "member_ids": [valid_member]})
                return
            reactors = reaction["member_ids"]
            if valid_member in reactors:
                reactors.remove(valid_member)
                if not reactors:
                    reactions.remove(reaction)
            elif len(reactors) >= MAX_REACTORS_PER_REACTION:
                raise LimitError("reactor limit reached")
            else:
                reactors.append(valid_member)
                reactors.sort()

        self._commit(mutate)
        return self._find(self.snapshot()["messages"], valid_message, "message")

    def add_reaction(self, message_id: str, member_id: str, emoji: str) -> dict[str, Any]:
        """Compatibility alias for :meth:`react`."""

        return self.react(message_id, member_id, emoji)

    def create_thread(self, message_id: str, title: str) -> dict[str, Any]:
        """Create one thread rooted at a message, idempotently by parent."""

        valid_message = validate_id(message_id, "message_id")
        valid_title = validate_label(title, "thread title", MAX_THREAD_TITLE_CHARS)
        created: dict[str, Any] = {}

        def mutate(staged: dict[str, Any]) -> None:
            parent = self._find(staged["messages"], valid_message, "message")
            existing = next(
                (
                    thread
                    for thread in staged["threads"]
                    if thread["parent_message_id"] == valid_message
                ),
                None,
            )
            if existing is not None:
                if existing["title"] != valid_title:
                    raise ConflictError("message already has a differently titled thread")
                created.update(copy.deepcopy(existing))
                return
            if len(staged["threads"]) >= MAX_THREADS:
                raise LimitError("local thread limit reached")
            number = self._take_counter(staged, "next_thread")
            thread = {
                "id": f"thread-{number:04d}",
                "channel_id": parent["channel_id"],
                "parent_message_id": parent["id"],
                "title": valid_title,
                "created_by": staged["profile"]["id"],
                "created_at": parent["created_at"],
            }
            staged["threads"].append(thread)
            parent["thread_id"] = thread["id"]
            created.update(copy.deepcopy(thread))

        self._commit(mutate)
        return created

    def create_channel(
        self,
        community_id: str,
        name: str,
        *,
        kind: str = "text",
        category: str = "TEXT CHANNELS",
        topic: str = "",
        confidentiality: str = "Local plaintext prototype",
        route: str = "This device only",
    ) -> dict[str, Any]:
        """Create one bounded room with explicit privacy and route labels."""

        valid_community = validate_id(community_id, "community_id")
        valid_name = validate_label(name, "channel name")
        valid_category = validate_label(category, "category")
        valid_topic = validate_label(topic, "topic", 1_024, allow_empty=True)
        try:
            valid_kind = ChannelKind(kind)
        except (TypeError, ValueError) as error:
            raise ValidationError("unknown channel kind") from error
        if valid_kind in {ChannelKind.DM, ChannelKind.GROUP_DM}:
            raise ValidationError(
                "direct conversations require an explicit participant-aware API"
            )
        if confidentiality not in ALLOWED_CONFIDENTIALITY:
            raise ValidationError("unknown confidentiality label")
        if route not in ALLOWED_ROUTES:
            raise ValidationError("unknown carrier route")
        created: dict[str, Any] = {}

        def mutate(staged: dict[str, Any]) -> None:
            self._find(staged["communities"], valid_community, "community")
            if len(staged["channels"]) >= MAX_CHANNELS:
                raise LimitError("local channel limit reached")
            if any(
                channel["community_id"] == valid_community
                and channel["name"].casefold() == valid_name.casefold()
                for channel in staged["channels"]
            ):
                raise ConflictError("a channel with that name already exists")
            category_record = next(
                (
                    entry
                    for entry in staged["categories"]
                    if entry["community_id"] == valid_community
                    and entry["name"].casefold() == valid_category.casefold()
                ),
                None,
            )
            if category_record is None:
                if len(staged["categories"]) >= MAX_CATEGORIES:
                    raise LimitError("local category limit reached")
                category_number = self._take_counter(staged, "next_category")
                category_record = {
                    "id": f"category-{category_number:04d}",
                    "community_id": valid_community,
                    "name": valid_category,
                    "position": len(staged["categories"]),
                }
                staged["categories"].append(category_record)
            number = self._take_counter(staged, "next_channel")
            channel = {
                "id": f"channel-{number:04d}",
                "community_id": valid_community,
                "name": valid_name,
                "kind": valid_kind.value,
                "category_id": category_record["id"],
                "topic": valid_topic,
                "confidentiality": confidentiality,
                "route": route,
                "position": sum(
                    entry["category_id"] == category_record["id"]
                    for entry in staged["channels"]
                ),
                "participant_ids": [],
            }
            staged["channels"].append(channel)
            staged["read_markers"].append(
                {
                    "channel_id": channel["id"],
                    "member_id": staged["profile"]["id"],
                    "last_read_message_id": None,
                }
            )
            created.update(copy.deepcopy(channel))

        self._commit(mutate)
        return created

    def set_presence(
        self,
        member_id: str,
        presence: str,
        status: str = "",
    ) -> dict[str, Any]:
        """Update one local member's closed presence value and bounded status."""

        valid_member = validate_id(member_id, "member_id")
        try:
            valid_presence = Presence(presence)
        except (TypeError, ValueError) as error:
            raise ValidationError("unknown presence") from error
        valid_status = validate_label(
            status, "status", MAX_STATUS_CHARS, allow_empty=True
        )

        def mutate(staged: dict[str, Any]) -> None:
            member = self._find(staged["members"], valid_member, "member")
            member["presence"] = valid_presence.value
            member["status"] = valid_status

        self._commit(mutate)
        return self._find(self.snapshot()["members"], valid_member, "member")

    def search(
        self,
        query: str,
        channel_id: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return literal case-insensitive local message matches, newest first."""

        self._ensure_usable()
        valid_query = validate_search_query(query).casefold()
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValidationError("search limit must be between 1 and 100")
        valid_channel = None
        if channel_id is not None:
            valid_channel = validate_id(channel_id, "channel_id")
            self._find(self._state["channels"], valid_channel, "channel")
        matches = [
            copy.deepcopy(message)
            for message in reversed(self._state["messages"])
            if (valid_channel is None or message["channel_id"] == valid_channel)
            and valid_query in message["body"].casefold()
        ]
        return matches[:limit]

    def _load(self) -> dict[str, Any]:
        try:
            raw = _FILESYSTEM.read_regular_file(self.path, MAX_STATE_BYTES)
            state = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=self._reject_duplicate_pairs,
            )
        except FileNotFoundError as error:
            raise StateError("local state does not exist; create it explicitly") from error
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            RecursionError,
            ValueError,
        ) as error:
            raise StateError("local state is malformed or unreadable") from error
        self._validate_state(state)
        return state

    @staticmethod
    def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise StateError("local state contains a duplicate object key")
            value[key] = item
        return value

    def _commit(self, mutation: Callable[[dict[str, Any]], T]) -> T:
        self._ensure_usable()
        with self._file_lock(exclusive=True):
            current = self._load()
            if current != self._state:
                raise ConflictError("local state changed in another process; reopen it")
            staged = copy.deepcopy(self._state)
            result = mutation(staged)
            generation = staged["meta"]["generation"]
            if generation >= MAX_COUNTER:
                raise LimitError("local state generation is exhausted")
            staged["meta"]["generation"] = generation + 1
            self._validate_state(staged)
            try:
                self._write_atomic(staged, exclusive=False)
            except StateError:
                try:
                    disk = self._load()
                except StateError:
                    self._fenced = True
                    raise
                if disk == staged:
                    self._state = staged
                    self._fenced = True
                elif disk != self._state:
                    self._fenced = True
                raise
            self._state = staged
            return result

    def _write_atomic(self, state: dict[str, Any], *, exclusive: bool) -> None:
        payload = json.dumps(
            state,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        if len(payload) > MAX_STATE_BYTES:
            raise LimitError("serialized local state exceeds its byte limit")
        try:
            _FILESYSTEM.ensure_private_directory(self.path.parent)
            descriptor, temporary = tempfile.mkstemp(
                prefix=f".{self.path.name}.",
                dir=self.path.parent,
            )
            temporary_path = Path(temporary)
            try:
                _FILESYSTEM.make_private(descriptor, temporary_path)
                stream = os.fdopen(descriptor, "wb")
                descriptor = -1
                with stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                _FILESYSTEM.install_complete_file(
                    temporary_path,
                    self.path,
                    exclusive=exclusive,
                )
                self._sync_parent()
            except BaseException:
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass
                raise
        except FileExistsError as error:
            raise ConflictError("local state already exists") from error
        except OSError as error:
            raise StateError("local state could not be committed") from error

    def _sync_parent(self) -> None:
        _FILESYSTEM.sync_directory(self.path.parent)

    @classmethod
    def _validate_state(cls, state: object) -> None:
        """Validate the complete persisted graph and normalize every failure."""

        try:
            cls._validate_state_unchecked(state)
        except StateError:
            raise
        except (KeyError, TypeError, ValueError, ValidationError) as error:
            raise StateError("local state contains an invalid record") from error

    @classmethod
    def _validate_state_unchecked(cls, state: object) -> None:
        if not isinstance(state, dict):
            raise StateError("local state root must be an object")
        cls._exact_keys(
            state,
            {
                "format",
                "version",
                "profile",
                "communities",
                "categories",
                "channels",
                "messages",
                "threads",
                "members",
                "read_markers",
                "active_community_id",
                "active_channel_id",
                "meta",
            },
            "state",
        )
        version = state["version"]
        if (
            state["format"] != STATE_FORMAT
            or isinstance(version, bool)
            or not isinstance(version, int)
            or version != STATE_VERSION
        ):
            raise StateError("local state format is unsupported")
        limits = {
            "communities": MAX_COMMUNITIES,
            "categories": MAX_CATEGORIES,
            "channels": MAX_CHANNELS,
            "messages": MAX_MESSAGES,
            "threads": MAX_THREADS,
            "members": MAX_MEMBERS,
            "read_markers": MAX_CHANNELS * 4,
        }
        for key, maximum in limits.items():
            records = state[key]
            if not isinstance(records, list) or len(records) > maximum:
                raise StateError(f"local state {key} collection is invalid")
            if any(not isinstance(record, dict) for record in records):
                raise StateError(f"local state {key} contains a non-object")

        profile = state["profile"]
        cls._exact_keys(profile, {"id", "display_name", "handle"}, "profile")
        profile_id = validate_id(profile["id"], "profile.id")
        cls._canonical_label(profile["display_name"], "profile.display_name")
        cls._canonical_label(profile["handle"], "profile.handle")

        record_keys = {
            "communities": {"id", "name", "kind", "description", "member_ids"},
            "categories": {"id", "community_id", "name", "position"},
            "channels": {
                "id", "community_id", "name", "kind", "category_id", "topic",
                "confidentiality", "route", "position", "participant_ids",
            },
            "messages": {
                "id", "channel_id", "author_id", "body", "created_at", "delivery",
                "reply_to", "thread_id", "edited", "reactions",
            },
            "threads": {
                "id", "channel_id", "parent_message_id", "title", "created_by",
                "created_at",
            },
            "members": {
                "id", "display_name", "handle", "presence", "role", "status",
                "community_ids",
            },
            "read_markers": {"channel_id", "member_id", "last_read_message_id"},
        }
        ids_by_collection: dict[str, set[str]] = {}
        for key, expected_keys in record_keys.items():
            ids: set[str] = set()
            for record in state[key]:
                cls._exact_keys(record, expected_keys, key)
                if "id" in expected_keys:
                    record_id = validate_id(record["id"], f"{key}.id")
                    if record_id in ids:
                        raise StateError(f"local state {key} contains duplicate IDs")
                    ids.add(record_id)
            ids_by_collection[key] = ids

        member_ids = ids_by_collection["members"]
        community_ids = ids_by_collection["communities"]
        category_ids = ids_by_collection["categories"]
        channel_ids = ids_by_collection["channels"]
        message_ids = ids_by_collection["messages"]
        thread_ids = ids_by_collection["threads"]
        if profile_id not in member_ids:
            raise StateError("profile does not reference a retained member")

        for member in state["members"]:
            cls._canonical_label(member["display_name"], "member.display_name")
            cls._canonical_label(member["handle"], "member.handle")
            Presence(member["presence"])
            cls._canonical_label(member["role"], "member.role")
            cls._canonical_label(
                member["status"], "member.status", MAX_STATUS_CHARS, allow_empty=True
            )
            cls._id_list(member["community_ids"], community_ids, "member communities")

        for community in state["communities"]:
            cls._canonical_label(community["name"], "community.name")
            CommunityKind(community["kind"])
            cls._canonical_label(
                community["description"],
                "community.description",
                1_024,
                allow_empty=True,
            )
            cls._id_list(community["member_ids"], member_ids, "community members")
            for member_id in community["member_ids"]:
                member = cls._find(state["members"], member_id)
                if community["id"] not in member["community_ids"]:
                    raise StateError("community/member membership is not reciprocal")
        for member in state["members"]:
            for community_id in member["community_ids"]:
                community = cls._find(state["communities"], community_id)
                if member["id"] not in community["member_ids"]:
                    raise StateError("member/community membership is not reciprocal")

        category_by_id = {record["id"]: record for record in state["categories"]}
        for category in state["categories"]:
            if category["community_id"] not in community_ids:
                raise StateError("category references an unknown community")
            cls._canonical_label(category["name"], "category.name")
            cls._nonnegative_integer(category["position"], "category.position")

        channel_by_id = {record["id"]: record for record in state["channels"]}
        channel_names: set[tuple[str, str]] = set()
        for channel in state["channels"]:
            if channel["community_id"] not in community_ids:
                raise StateError("channel references an unknown community")
            category = category_by_id.get(channel["category_id"])
            if category is None or category["community_id"] != channel["community_id"]:
                raise StateError("channel category belongs to another community")
            kind = ChannelKind(channel["kind"])
            cls._canonical_label(channel["name"], "channel.name")
            channel_name = (channel["community_id"], channel["name"].casefold())
            if channel_name in channel_names:
                raise StateError("community contains a duplicate channel name")
            channel_names.add(channel_name)
            cls._canonical_label(
                channel["topic"], "channel.topic", 1_024, allow_empty=True
            )
            if channel["confidentiality"] not in ALLOWED_CONFIDENTIALITY:
                raise StateError("channel confidentiality label is unknown")
            if channel["route"] not in ALLOWED_ROUTES:
                raise StateError("channel route is unknown")
            cls._nonnegative_integer(channel["position"], "channel.position")
            community = cls._find(state["communities"], channel["community_id"])
            cls._id_list(
                channel["participant_ids"], set(community["member_ids"]), "channel participants"
            )
            if kind in {ChannelKind.DM, ChannelKind.GROUP_DM} and not channel["participant_ids"]:
                raise StateError("direct conversation must name its participants")

        thread_by_id = {record["id"]: record for record in state["threads"]}
        message_by_id = {record["id"]: record for record in state["messages"]}
        thread_parents: set[str] = set()
        for thread in state["threads"]:
            channel = channel_by_id.get(thread["channel_id"])
            parent = message_by_id.get(thread["parent_message_id"])
            if channel is None or parent is None or parent["channel_id"] != channel["id"]:
                raise StateError("thread parent and channel do not match")
            if thread["parent_message_id"] in thread_parents:
                raise StateError("multiple threads share one parent message")
            thread_parents.add(thread["parent_message_id"])
            if parent.get("thread_id") != thread["id"]:
                raise StateError("thread parent backlink does not match")
            if not ChannelKind(channel["kind"]).accepts_messages:
                raise StateError("voice room cannot contain a text thread")
            participants = set(cls._conversation_participants(state, channel))
            if thread["created_by"] not in participants:
                raise StateError("thread creator is not a conversation member")
            cls._canonical_label(
                thread["title"], "thread.title", MAX_THREAD_TITLE_CHARS
            )
            cls._timestamp(thread["created_at"])

        for message in state["messages"]:
            channel = channel_by_id.get(message["channel_id"])
            if channel is None or not ChannelKind(channel["kind"]).accepts_messages:
                raise StateError("message references an invalid text channel")
            participants = set(cls._conversation_participants(state, channel))
            if message["author_id"] not in participants:
                raise StateError("message author is not a conversation member")
            if normalize_body(message["body"]) != message["body"]:
                raise StateError("message body is not canonically normalized")
            cls._timestamp(message["created_at"])
            DeliveryState(message["delivery"])
            if not isinstance(message["edited"], bool):
                raise StateError("message edited flag is invalid")
            parent = None
            if message["reply_to"] is not None:
                validate_id(message["reply_to"], "message.reply_to")
                parent = message_by_id.get(message["reply_to"])
                if parent is None or parent["channel_id"] != channel["id"]:
                    raise StateError("reply target belongs to another channel")
            if message["thread_id"] is not None:
                validate_id(message["thread_id"], "message.thread_id")
                thread = thread_by_id.get(message["thread_id"])
                if thread is None or thread["channel_id"] != channel["id"]:
                    raise StateError("message thread belongs to another channel")
                if parent is not None and parent.get("thread_id") != thread["id"]:
                    raise StateError("reply and thread lineage do not match")
            reactions = message["reactions"]
            if not isinstance(reactions, list) or len(reactions) > MAX_REACTIONS_PER_MESSAGE:
                raise StateError("message reactions are invalid")
            seen_emoji: set[str] = set()
            for reaction in reactions:
                cls._exact_keys(reaction, {"emoji", "member_ids"}, "reaction")
                emoji = cls._canonical_label(
                    reaction["emoji"], "reaction.emoji", 16
                )
                if emoji in seen_emoji:
                    raise StateError("message contains a duplicate reaction kind")
                seen_emoji.add(emoji)
                reactors = cls._id_list(reaction["member_ids"], participants, "reaction members")
                if not reactors or len(reactors) > MAX_REACTORS_PER_REACTION:
                    raise StateError("message reaction members are invalid")

        # Every reply edge must move to a different, acyclic ancestor.  An
        # iterative walk keeps validation bounded by the retained message cap.
        reply_graph = {
            message["id"]: message["reply_to"] for message in state["messages"]
        }
        reply_state: dict[str, int] = {}
        for message_id in reply_graph:
            trail: list[str] = []
            current: str | None = message_id
            while current is not None and reply_state.get(current, 0) == 0:
                reply_state[current] = 1
                trail.append(current)
                current = reply_graph[current]
            if current is not None and reply_state.get(current) == 1:
                raise StateError("message reply graph contains a cycle")
            for visited in trail:
                reply_state[visited] = 2

        seen_markers: set[tuple[str, str]] = set()
        for marker in state["read_markers"]:
            channel_id = validate_id(marker["channel_id"], "read_marker.channel_id")
            member_id = validate_id(marker["member_id"], "read_marker.member_id")
            channel = channel_by_id.get(channel_id)
            if channel is None or member_id not in cls._conversation_participants(state, channel):
                raise StateError("read marker references an invalid conversation member")
            key = (channel_id, member_id)
            if key in seen_markers:
                raise StateError("duplicate read marker")
            seen_markers.add(key)
            last_id = marker["last_read_message_id"]
            if last_id is not None:
                validate_id(last_id, "read_marker.last_read_message_id")
                message = message_by_id.get(last_id)
                if message is None or message["channel_id"] != channel_id:
                    raise StateError("read marker message belongs to another channel")

        active_community = validate_id(state["active_community_id"], "active_community_id")
        active_channel = validate_id(state["active_channel_id"], "active_channel_id")
        selected = channel_by_id.get(active_channel)
        if active_community not in community_ids or selected is None or selected["community_id"] != active_community:
            raise StateError("active community and channel do not match")

        meta = state["meta"]
        cls._exact_keys(
            meta,
            {
                "generation",
                "next_category",
                "next_channel",
                "next_message",
                "next_thread",
                "next_tick",
            },
            "meta",
        )
        generation = cls._nonnegative_integer(meta["generation"], "generation")
        if generation > MAX_COUNTER:
            raise StateError("local state generation is exhausted")
        counter_sources = {
            "next_category": state["categories"],
            "next_channel": state["channels"],
            "next_message": state["messages"],
            "next_thread": state["threads"],
        }
        for key, records in counter_sources.items():
            value = cls._nonnegative_integer(meta[key], key)
            if value >= MAX_COUNTER:
                raise StateError("local state counter is exhausted")
            retained = [
                int(match.group(2))
                for record in records
                if (match := _GENERATED_ID.fullmatch(record["id"])) is not None
            ]
            if retained and value <= max(retained):
                raise StateError("local state counter would reuse an identifier")
        tick = cls._nonnegative_integer(meta["next_tick"], "next_tick")
        if tick > MAX_TICK:
            raise StateError("local timestamp counter is exhausted")

    @staticmethod
    def _exact_keys(value: object, expected: set[str], label: str) -> None:
        if not isinstance(value, dict) or set(value) != expected:
            raise StateError(f"{label} has unknown or missing fields")

    @staticmethod
    def _nonnegative_integer(value: object, label: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise StateError(f"{label} must be a nonnegative integer")
        return value

    @staticmethod
    def _canonical_label(
        value: object,
        label: str,
        maximum: int = 80,
        *,
        allow_empty: bool = False,
    ) -> str:
        normalized = validate_label(
            value, label, maximum, allow_empty=allow_empty
        )
        if normalized != value:
            raise StateError(f"{label} is not canonically normalized")
        return normalized

    @staticmethod
    def _id_list(value: object, allowed: set[str], label: str) -> list[str]:
        if not isinstance(value, list) or len(value) != len(set(value)):
            raise StateError(f"{label} must be a unique list")
        for item in value:
            validate_id(item, label)
            if item not in allowed:
                raise StateError(f"{label} contains an unknown identifier")
        return value

    @staticmethod
    def _timestamp(value: object) -> None:
        if not isinstance(value, str):
            raise StateError("timestamp must be text")
        datetime.strptime(value, _TIMESTAMP_FORMAT)

    @staticmethod
    def _find(
        records: list[dict[str, Any]],
        record_id: str,
        label: str = "record",
    ) -> dict[str, Any]:
        record = next((entry for entry in records if entry.get("id") == record_id), None)
        if record is None:
            raise NotFoundError(f"{label} was not found")
        return record

    @staticmethod
    def _take_counter(state: dict[str, Any], key: str) -> int:
        value = state["meta"][key]
        if value >= 2**63 - 1:
            raise LimitError("local identifier counter is exhausted")
        state["meta"][key] = value + 1
        return value

    @staticmethod
    def _unread_count(
        messages: list[dict[str, Any]],
        last_read_message_id: str | None,
        member_id: str,
    ) -> int:
        if last_read_message_id is None:
            return sum(message["author_id"] != member_id for message in messages)
        last_index = next(
            (
                index
                for index, message in enumerate(messages)
                if message["id"] == last_read_message_id
            ),
            -1,
        )
        return sum(
            message["author_id"] != member_id for message in messages[last_index + 1 :]
        )
