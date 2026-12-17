#!/usr/bin/env python3
"""Validate bounded experimental secure-client response/control wire evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import NoReturn

MAX_RECORD_BYTES = 65_536
MAX_CONTROL_BYTES = 1_024
MAX_TEXT_BYTES = 8_192
MAX_PAGE_ITEMS = 64
MAX_HEADS = 1_024
MAX_DEPTH = 5
MAX_VECTOR_BYTES = 2 * 1_024 * 1_024
MAX_VECTOR_LINE_BYTES = 131_150
MAX_VECTOR_ROWS = 256
MAX_VECTOR_LINES = 512
ERROR = "secure-client-response-wire-invalid"
DOMAINS = {
    b"org.wobbegong.secure-client.response": "response",
    b"org.wobbegong.secure-client.control": "control",
    b"org.wobbegong.secure-client.protocol": "hello",
}
REGISTRY_CANONICAL_SHA256 = "73287732e23000171c383157cb07e5a96f4cb3fe9555ac26cea89051686d7ff2"
CDDL_SHA256 = "04d9aad60cbd65a070fd32da71c434037b3838d87cda1fdb1912bb0bdd0ff9c1"
COMMAND_VIEWS = (1, 2, 3, 3, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 13, 16, 17, 18, 19, 20, 21, 22, 23, 26, 27, 27, 27, 28, 29, 30, 31, 32, 32, 32)
PERSISTENT = frozenset((3, 4, 10, 15, 18, 20, 22, 24, 33))
ENUMS = {
    "lifecycle": 5, "refusal": 13, "effect": 4, "application": 2,
    "propagation": 5, "cleanup": 2, "completion": 2, "control_disposition": 3,
    "delivery": 12, "initialization": 3, "author": 2, "cancellation": 4,
    "navigation": 4, "end_reason": 7, "contact_operation_phase": 4,
}


class WireError(ValueError):
    def __init__(self) -> None:
        super().__init__(ERROR)


def _invalid() -> NoReturn:
    raise WireError() from None


class _Reader:
    def __init__(self, data: bytes, text_limit: int = MAX_TEXT_BYTES) -> None:
        self.data = memoryview(data).cast("B")
        self.position = 0
        self.heads = 0
        self.text_limit = text_limit

    def take(self, count: int) -> memoryview:
        if count < 0 or count > len(self.data) - self.position:
            _invalid()
        value = self.data[self.position:self.position + count]
        self.position += count
        return value

    def head(self, major: int) -> int:
        self.heads += 1
        if self.heads > MAX_HEADS:
            _invalid()
        first = self.take(1)[0]
        if first >> 5 != major:
            _invalid()
        extra = first & 31
        if extra < 24:
            return extra
        widths = {24: (1, 24), 25: (2, 256), 26: (4, 65_536), 27: (8, 4_294_967_296)}
        selected = widths.get(extra)
        if selected is None:
            _invalid()
        width, minimum = selected
        value = int.from_bytes(self.take(width), "big")
        if value < minimum:
            _invalid()
        return value

    def container(self, major: int, depth: int, maximum: int) -> int:
        if depth > MAX_DEPTH:
            _invalid()
        count = self.head(major)
        if count > maximum:
            _invalid()
        return count

    def key(self, expected: int) -> None:
        if self.head(0) != expected:
            _invalid()

    def uint(self, minimum: int = 0, maximum: int = (1 << 64) - 1) -> int:
        value = self.head(0)
        if not minimum <= value <= maximum:
            _invalid()
        return value

    def selector(self, maximum: int) -> int:
        return self.uint(1, maximum)

    def bstr(self, minimum: int, maximum: int) -> memoryview:
        count = self.head(2)
        if not minimum <= count <= maximum:
            _invalid()
        return self.take(count)

    def token(self) -> bytes:
        value = bytes(self.bstr(16, 16))
        if not any(value):
            _invalid()
        return value

    def reference(self, kind: int | None = None) -> tuple[int, bytes]:
        raw = self.bstr(17, 17)
        actual = int(raw[0])
        opaque = bytes(raw[1:])
        if not 1 <= actual <= 15 or (kind is not None and actual != kind) or not any(opaque):
            _invalid()
        return actual, opaque

    def fixed32(self) -> bytes:
        return bytes(self.bstr(32, 32))

    def text(self, minimum: int, maximum: int) -> str:
        raw = self.bstr_like_text(minimum, maximum)
        try:
            return bytes(raw).decode("utf-8", "strict")
        except UnicodeDecodeError:
            _invalid()

    def bstr_like_text(self, minimum: int, maximum: int) -> memoryview:
        count = self.head(3)
        if not minimum <= count <= maximum:
            _invalid()
        return self.take(count)

    def boolean(self) -> bool:
        return {20: False, 21: True}.get(self.head(7), _BOOL_INVALID)

    def finish(self) -> None:
        if self.position != len(self.data):
            _invalid()


class _InvalidBool:
    pass


_BOOL_INVALID = _InvalidBool()


def _bool(reader: _Reader) -> bool:
    value = reader.boolean()
    if type(value) is not bool:
        _invalid()
    return value


def _map(reader: _Reader, count: int, depth: int) -> None:
    if reader.container(5, depth, count) != count:
        _invalid()


def _array(reader: _Reader, maximum: int, depth: int) -> int:
    return reader.container(4, depth, maximum)


def _messages(reader: _Reader, depth: int, maximum: int) -> None:
    count = _array(reader, maximum, depth)
    previous = 0
    for _ in range(count):
        entries = reader.container(5, depth + 1, 4)
        if entries not in (3, 4):
            _invalid()
        reader.key(0); ordinal = reader.uint(1, 64)
        if ordinal <= previous:
            _invalid()
        previous = ordinal
        reader.key(1); author = reader.selector(2)
        reader.key(2); reader.text(1, reader.text_limit)
        if entries == 4:
            reader.key(3); reader.reference(13)
            if author != 1:
                _invalid()


def _profiles(reader: _Reader, depth: int) -> None:
    count = _array(reader, 4, depth)
    previous = 0
    opaque: set[bytes] = set()
    for _ in range(count):
        _map(reader, 2, depth + 1)
        reader.key(0); _, value = reader.reference(1)
        reader.key(1); ordinal = reader.uint(1, 4)
        if ordinal <= previous or value in opaque:
            _invalid()
        previous = ordinal; opaque.add(value)


def _recovery(reader: _Reader, depth: int) -> None:
    count = _array(reader, 32, depth)
    if count == 0:
        _invalid()
    previous: bytes | None = None
    for _ in range(count):
        _, opaque = reader.reference(3)
        if previous is not None and opaque <= previous:
            _invalid()
        previous = opaque


def _enum(reader: _Reader, name: str) -> int:
    return reader.selector(ENUMS[name])


def _view(reader: _Reader, kind: int, depth: int, page: int) -> None:
    size = reader.container(5, depth, 10)
    def exact(*counts: int) -> None:
        if size not in counts: _invalid()
    if kind == 1:
        exact(1); reader.key(0); _profiles(reader, depth + 1)
    elif kind == 2:
        exact(1); reader.key(0); _enum(reader, "lifecycle")
    elif kind == 3:
        exact(2); reader.key(0); _enum(reader, "lifecycle"); reader.key(1); _enum(reader, "initialization")
    elif kind == 4:
        exact(2); reader.key(0); _enum(reader, "lifecycle"); reader.key(1); _enum(reader, "cleanup")
    elif kind == 5:
        exact(3); reader.key(0); reader.token(); reader.key(1); reader.uint(1, 1); reader.key(2); _enum(reader, "lifecycle")
    elif kind == 6:
        exact(1); reader.key(0); _enum(reader, "cleanup")
    elif kind == 7:
        exact(3); reader.key(0); reader.reference(8); reader.key(1); reader.fixed32(); reader.key(2); reader.uint(0, 0)
    elif kind == 8:
        exact(2); reader.key(0); reader.reference(2); reader.key(1); _enum(reader, "application")
    elif kind == 9:
        exact(2); reader.key(0); reader.reference(3); reader.key(1); reader.reference(2)
    elif kind == 10:
        exact(2, 3); reader.key(0); reader.reference(3); reader.key(1); _messages(reader, depth + 1, page)
        if size == 3: reader.key(2); reader.reference(4)
    elif kind == 11:
        exact(3, 4); reader.key(0); reader.reference(3); reader.key(1); reader.text(1, 256); reader.key(2); _messages(reader, depth + 1, page)
        if size == 4: reader.key(3); reader.reference(4)
    elif kind == 12:
        exact(3); reader.key(0); reader.reference(5); reader.key(1); reader.reference(3); reader.key(2); reader.text(1, reader.text_limit)
    elif kind == 13:
        exact(3); reader.key(0); reader.reference(6); reader.key(1); _enum(reader, "application"); reader.key(2); _enum(reader, "delivery")
    elif kind == 14:
        exact(4); reader.key(0); reader.token(); reader.key(1); reader.uint(1, 1); reader.key(2); reader.reference(6); reader.key(3); _enum(reader, "delivery")
    elif kind == 15:
        exact(3); reader.key(0); reader.reference(7); reader.key(1); disposition = _enum(reader, "cancellation"); reader.key(2); effect = _enum(reader, "effect")
        if (disposition == 1 and effect not in (1, 2)) or (disposition == 2 and effect == 2) or (disposition == 4 and effect != 4): _invalid()
    elif kind == 16:
        exact(10); reader.key(0); reader.reference(8); reader.key(1); reader.fixed32(); reader.key(2); reader.fixed32(); reader.key(3); reader.fixed32(); reader.key(4); reader.uint(); reader.key(5); _recovery(reader, depth + 1); reader.key(6); start = reader.uint(); reader.key(7); end = reader.uint(); reader.key(8); reader.uint(0, (1 << 32) - 1); reader.key(9); reader.uint(0, (1 << 32) - 1)
        if start > end: _invalid()
    elif kind in (17, 19, 21):
        exact(3 if kind != 21 else 4); reader.key(0); reader.reference(6); reader.key(1); _enum(reader, "application"); reader.key(2); _enum(reader, "propagation")
        if kind == 21: reader.key(3); reader.uint(0, 0)
    elif kind == 18:
        exact(4); reader.key(0); reader.reference(8); reader.key(1); reader.reference(12); reader.key(2); reader.fixed32(); reader.key(3); _bool(reader)
    elif kind == 20:
        exact(5); reader.key(0); reader.reference(8); reader.key(1); reader.reference(13); reader.key(2); reader.reference(3); reader.key(3); reader.text(0, 256); reader.key(4); reader.uint(0, 0)
    elif kind == 22:
        exact(7); reader.key(0); reader.uint(0, 4); reader.key(1); pending = reader.uint(0, 8); reader.key(2); retained = reader.uint(0, 64); reader.key(3); reader.uint(0, 8); reader.key(4); reader.uint(0, 2); reader.key(5); reader.uint(0, 256); reader.key(6); _enum(reader, "lifecycle")
        if pending > retained: _invalid()
    elif kind == 23:
        exact(1, 2); reader.key(0); action = _enum(reader, "navigation")
        if action == 1:
            if size != 2: _invalid()
            reader.key(1); reader.reference(1)
        elif action == 2:
            if size != 2: _invalid()
            reader.key(2); reader.reference(3)
        elif size != 1: _invalid()
    elif kind == 24:
        exact(2); reader.key(0); state = _enum(reader, "lifecycle"); reader.key(1); terminal = _bool(reader)
        if terminal and state not in (4, 5): _invalid()
    elif kind == 25:
        exact(2); reader.key(0); reader.reference(6); reader.key(1); _enum(reader, "delivery")
    elif kind == 26:
        exact(1, 2)
        reader.key(0)
        count = _array(reader, min(32, page), depth + 1)
        previous = 0
        references: set[bytes] = set()
        peers: set[bytes] = set()
        for _ in range(count):
            _map(reader, 3, depth + 2)
            reader.key(0); _, opaque = reader.reference(3)
            reader.key(1); ordinal = reader.uint(1, 32)
            reader.key(2); peer = bytes(reader.bstr(32, 32))
            if ordinal <= previous or opaque in references or peer in peers:
                _invalid()
            previous = ordinal
            references.add(opaque); peers.add(peer)
        if size == 2:
            reader.key(1); _, cursor = reader.reference(4)
            if cursor in references:
                _invalid()
    elif kind == 28:
        exact(1, 2)
        reader.key(0)
        count = _array(reader, min(32, page), depth + 1)
        previous = 0
        references: set[bytes] = set()
        for _ in range(count):
            _map(reader, 4, depth + 2)
            reader.key(0); _, opaque = reader.reference(14)
            reader.key(1); ordinal = reader.uint(1, 32)
            reader.key(2); reader.bstr(32, 32)
            reader.key(3); _enum(reader, "contact_operation_phase")
            if ordinal <= previous or opaque in references:
                _invalid()
            previous = ordinal
            references.add(opaque)
        if size == 2:
            reader.key(1); _, cursor = reader.reference(4)
            if count != 32 or cursor in references:
                _invalid()
    elif kind == 29:
        exact(3)
        reader.key(0); reader.reference(8)
        reader.key(1); reader.reference(14)
        reader.key(2); reader.bstr(32, 32)
    elif kind == 30:
        exact(1)
        reader.key(0); reader.reference(14)
    elif kind == 27:
        exact(4)
        reader.key(0); reader.reference(9)
        reader.key(1); received = reader.uint(0, 147_456)
        reader.key(2); total = reader.uint(1, 147_456)
        reader.key(3); complete = _bool(reader)
        if received > total or (complete and received != total):
            _invalid()
    elif kind == 31:
        exact(3)
        reader.key(0); reader.reference(10)
        reader.key(1); reader.fixed32()
        reader.key(2); reader.uint()
    elif kind == 32:
        exact(5)
        reader.key(0); reader.reference(15)
        reader.key(1); offset = reader.uint(0, 147_988)
        reader.key(2); total = reader.uint(1, 147_988)
        reader.key(3); chunk = reader.bstr(1, 32_768)
        reader.key(4); complete = _bool(reader)
        end = offset + len(chunk)
        if end > total or complete != (end == total):
            _invalid()
    else: _invalid()


def _response(reader: _Reader, data_len: int, depth: int, page: int) -> int:
    reader.key(3); kind = reader.selector(10); reader.key(4)
    if kind in (6, 8, 9, 10) and data_len > MAX_CONTROL_BYTES: _invalid()
    if kind == 1:
        _map(reader, 3, depth); reader.key(0); reader.uint(1); reader.key(1); reader.selector(37); reader.key(2); _enum(reader, "refusal")
    elif kind == 2:
        _map(reader, 3, depth); reader.key(0); reader.uint(1); reader.key(1); reader.selector(37); reader.key(2); reader.reference(7)
    elif kind == 3:
        count = reader.container(5, depth, 8)
        if count not in (6, 7, 8): _invalid()
        reader.key(0); reader.uint(1); reader.key(1); command = reader.selector(37); reader.key(2); reader.reference(7); reader.key(3); reader.token(); reader.key(4); completion = _enum(reader, "completion"); reader.key(5); effect = _enum(reader, "effect")
        refusal = False
        if count > 6:
            probe = _Reader(bytes(reader.data[reader.position:])); next_key = probe.head(0)
            if next_key == 6: reader.key(6); _enum(reader, "refusal"); refusal = True
        if count > 6 + int(refusal): reader.key(7); reader.token()
        if count != 6 + int(refusal) + int(count > 6 + int(refusal)): _invalid()
        persistent = command in PERSISTENT
        if (persistent and effect == 1) or (not persistent and effect != 1): _invalid()
        if completion == 1 and (refusal or effect != (3 if persistent else 1)): _invalid()
        if completion == 2 and not refusal: _invalid()
    elif kind == 4:
        _map(reader, 5, depth); reader.key(0); reader.uint(1); reader.key(1); command = reader.selector(37); reader.key(2); reader.token(); reader.key(3); view = reader.selector(32); reader.key(4); reader.uint(1)
        if view != COMMAND_VIEWS[command - 1]: _invalid()
    elif kind == 5:
        _map(reader, 6, depth); reader.key(0); reader.uint(1); reader.key(1); reader.token(); reader.key(2); reader.uint(1); reader.key(3); reader.uint(1, 5000); reader.key(4); view = reader.selector(32); reader.key(5); _view(reader, view, depth + 1, page)
    elif kind == 6:
        _map(reader, 2, depth); reader.key(0); reader.uint(1); reader.key(1); _enum(reader, "refusal")
    elif kind == 7:
        _map(reader, 5, depth); reader.key(0); reader.token(); reader.key(1); reader.uint(2); reader.key(2); reader.token(); reader.key(3); view = reader.selector(32); reader.key(4); reader.uint(1)
        if view not in (24, 25): _invalid()
    elif kind == 8:
        _map(reader, 3, depth); reader.key(0); reader.token(); reader.key(1); reader.uint(2); reader.key(2); _enum(reader, "end_reason")
    elif kind == 9:
        _map(reader, 3, depth); reader.key(0); reader.uint(1); reader.key(1); state = _enum(reader, "lifecycle"); reader.key(2); terminal = _bool(reader)
        if terminal and state not in (4, 5): _invalid()
    elif kind == 10:
        _map(reader, 3, depth); reader.key(0); reader.uint(1); reader.key(1); control = reader.selector(5); reader.key(2); disposition = _enum(reader, "control_disposition")
        if control == 1 or (control == 4 and disposition == 1): _invalid()
    return kind


def decode(data: bytes, max_record_bytes: int = MAX_RECORD_BYTES, max_text_bytes: int = MAX_TEXT_BYTES, max_page_items: int = MAX_PAGE_ITEMS) -> tuple[str, int]:
    if type(data) is not bytes or type(max_record_bytes) is not int or not 1 <= max_record_bytes <= MAX_RECORD_BYTES or type(max_text_bytes) is not int or not 1 <= max_text_bytes <= MAX_TEXT_BYTES or type(max_page_items) is not int or not 1 <= max_page_items <= MAX_PAGE_ITEMS or len(data) > max_record_bytes:
        _invalid()
    reader = _Reader(data, max_text_bytes)
    entries = reader.container(5, 1, 6)
    if entries not in (5, 6): _invalid()
    reader.key(0); raw_domain = bytes(reader.bstr(1, 64)); family = DOMAINS.get(raw_domain)
    if family is None: _invalid()
    reader.key(1); reader.uint(1, 1)
    reader.key(2); reader.token()
    if family == "response":
        if entries != 5: _invalid()
        kind = _response(reader, len(data), 2, max_page_items)
    elif family == "control":
        if entries != 6 or len(data) > MAX_CONTROL_BYTES: _invalid()
        reader.key(3); reader.uint(1); reader.key(4); kind = reader.selector(5); reader.key(5)
        if kind in (1, 2, 4): _map(reader, 1, 2); reader.key(0); reader.token()
        elif kind == 3: _map(reader, 2, 2); reader.key(0); reader.reference(7); reader.key(1); reader.token()
        else:
            _map(reader, 1, 2); reader.key(0); reference, _ = reader.reference()
            if reference == 7: _invalid()
    else:
        if entries != 6 or len(data) > MAX_CONTROL_BYTES: _invalid()
        reader.key(3); role = reader.selector(2); reader.key(4); lane = reader.selector(2); reader.key(5); reader.uint(1, 1)
        kind = (role - 1) * 2 + lane
    reader.finish()
    return family, kind


def _duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result: _invalid()
        result[key] = value
    return result


def _read_regular(path: Path, maximum: int) -> bytes:
    descriptor: int | None = None
    try:
        if type(maximum) is not int or not 1 <= maximum <= MAX_VECTOR_BYTES: _invalid()
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum: _invalid()
        if not all(hasattr(os, name) for name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK")): _invalid()
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > maximum or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino): _invalid()
        chunks: list[bytes] = []; total = 0
        while total <= maximum:
            part = os.read(descriptor, min(8192, maximum + 1 - total))
            if not part: break
            chunks.append(part); total += len(part)
        after = os.fstat(descriptor)
        if total > maximum or total != after.st_size or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns, opened.st_mode) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_mode): _invalid()
        return b"".join(chunks)
    except WireError: raise
    except (OSError, TypeError, ValueError): _invalid()
    finally:
        if descriptor is not None:
            try: os.close(descriptor)
            except OSError: _invalid()


def _registry(data: bytes) -> None:
    if type(data) is not bytes or len(data) > 65_536: _invalid()
    depth = 0; quoted = escaped = False
    for byte in data:
        if quoted:
            if escaped: escaped = False
            elif byte == 0x5c: escaped = True
            elif byte == 0x22: quoted = False
        elif byte == 0x22: quoted = True
        elif byte in (0x5b, 0x7b):
            depth += 1
            if depth > 8: _invalid()
        elif byte in (0x5d, 0x7d):
            depth -= 1
            if depth < 0: _invalid()
    try:
        value = json.loads(data.decode("utf-8", "strict"), object_pairs_hook=_duplicates, parse_constant=lambda _: _invalid())
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    except WireError: raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError, ValueError): _invalid()
    if hashlib.sha256(canonical).hexdigest() != REGISTRY_CANONICAL_SHA256: _invalid()


def _cddl(data: bytes) -> None:
    if type(data) is not bytes or len(data) > 65_536 or hashlib.sha256(data).hexdigest() != CDDL_SHA256:
        _invalid()


def _vector_lines(data: bytes):
    offset = count = 0
    while offset < len(data):
        count += 1
        if count > MAX_VECTOR_LINES: _invalid()
        end = data.find(b"\n", offset)
        if end < 0: end = len(data)
        if end - offset > MAX_VECTOR_LINE_BYTES: _invalid()
        try: line = data[offset:end].decode("ascii", "strict")
        except UnicodeError: _invalid()
        if any(c in line for c in ("\r", "\v", "\f")): _invalid()
        yield line; offset = end + 1


def _vectors(data: bytes) -> None:
    if type(data) is not bytes or len(data) > MAX_VECTOR_BYTES: _invalid()
    lines = _vector_lines(data)
    if next(lines, None) != "# Experimental response/control/hello structural vectors; synthetic data only.": _invalid()
    if next(lines, None) != "# ok|label|hex or bad|label|hex; not authorization, execution or cryptographic review.": _invalid()
    seen: set[str] = set(); rows = good = bad = 0; families: set[str] = set()
    positive_lengths: set[int] = set(); oversize_bad = 0
    pattern = re.compile(r"(ok|bad)\|([a-z0-9_-]{1,64})\|([0-9a-f]*)")
    for line in lines:
        if not line or line.startswith("#"): continue
        match = pattern.fullmatch(line)
        if match is None: _invalid()
        disposition, label, encoded = match.groups(); rows += 1
        if rows > MAX_VECTOR_ROWS or label in seen or len(encoded) % 2 or len(encoded) > 2 * (MAX_RECORD_BYTES + 1): _invalid()
        seen.add(label)
        try: record = bytes.fromhex(encoded)
        except ValueError: _invalid()
        if len(record) > MAX_RECORD_BYTES + 1: _invalid()
        if len(record) == MAX_RECORD_BYTES + 1:
            oversize_bad += 1
            if disposition != "bad": _invalid()
        try: family, _ = decode(record)
        except WireError:
            if disposition != "bad": _invalid()
            bad += 1
        else:
            if disposition != "ok": _invalid()
            families.add(family); good += 1; positive_lengths.add(len(record))
    if rows != 209 or good != 107 or bad != 102 or families != set(DOMAINS.values()) or MAX_RECORD_BYTES not in positive_lengths or oversize_bad != 1: _invalid()


def validate(root: Path) -> None:
    schema = root / "docs/schemas/secure-client-response-v1"
    _registry(_read_regular(schema / "registry.v1.json", 65_536))
    _cddl(_read_regular(schema / "response-v1.cddl", 65_536))
    _vectors(_read_regular(schema / "vectors.v1.txt", MAX_VECTOR_BYTES))


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> NoReturn: _invalid()


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="validate_secure_client_response_wire.py", allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path(__file__).parent.parent)
    try:
        arguments = parser.parse_args(argv); validate(arguments.root.resolve())
    except (WireError, OSError, RuntimeError, TypeError, ValueError):
        print("secure-client-response-wire: invalid", file=sys.stderr); return 1
    print("secure-client-response-wire: valid syntax evidence; runtime unavailable"); return 0


if __name__ == "__main__":
    raise SystemExit(main())
