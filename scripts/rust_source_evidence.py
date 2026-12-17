#!/usr/bin/env python3
"""Conservative Rust-source evidence discovery for the schema catalog."""

from __future__ import annotations

import re
from pathlib import Path


PUBLIC_TYPE_RE = re.compile(
    r"\bpub\s+(?:struct|enum|type|union)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
PUBLIC_USE_RE = re.compile(r"\bpub\s+use\s+([^;]+);", re.DOTALL)
RAW_STRING_START_RE = re.compile(r"(?:[bc]?r)(?P<hashes>#{0,255})\"")
CHAR_LITERAL_RE = re.compile(
    r"'(?:\\(?:.|x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\})|[^\\'\n])'"
)


def _mask(output: list[str], start: int, end: int) -> None:
    for index in range(start, end):
        if output[index] not in "\r\n":
            output[index] = " "


def visible_rust_source(source: str) -> str:
    """Mask comments and literals while preserving token positions/newlines."""

    output = list(source)
    index = 0
    length = len(source)
    while index < length:
        if source.startswith("//", index):
            end = source.find("\n", index + 2)
            if end < 0:
                end = length
            _mask(output, index, end)
            index = end
            continue

        if source.startswith("/*", index):
            depth = 1
            end = index + 2
            while end < length and depth:
                if source.startswith("/*", end):
                    depth += 1
                    end += 2
                elif source.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            _mask(output, index, end)
            index = end
            continue

        raw_match = RAW_STRING_START_RE.match(source, index)
        if raw_match and (
            index == 0
            or not (source[index - 1].isalnum() or source[index - 1] == "_")
        ):
            terminator = '"' + raw_match.group("hashes")
            end = source.find(terminator, raw_match.end())
            end = length if end < 0 else end + len(terminator)
            _mask(output, index, end)
            index = end
            continue

        if source[index] == '"':
            end = index + 1
            while end < length:
                if source[end] == "\\":
                    end = min(end + 2, length)
                elif source[end] == '"':
                    end += 1
                    break
                else:
                    end += 1
            _mask(output, index, end)
            index = end
            continue

        char_match = CHAR_LITERAL_RE.match(source, index)
        if char_match:
            end = char_match.end()
            _mask(output, index, end)
            index = end
            continue

        index += 1

    return "".join(output)


def discover_public_type_candidates(
    crates_root: Path, required_names: set[str]
) -> dict[str, set[str]]:
    """Return lexical definition/re-export candidates for required type names.

    This is review assistance, not compiler-grade public-API discovery. Macros,
    conditional compilation, and module visibility require separate review.
    """

    evidence: dict[str, set[str]] = {}
    for path in sorted(crates_root.rglob("*.rs")):
        visible = visible_rust_source(path.read_text(encoding="utf-8"))
        relative = str(path.relative_to(crates_root.parent))
        for match in PUBLIC_TYPE_RE.finditer(visible):
            name = match.group(1)
            if name in required_names:
                evidence.setdefault(name, set()).add(relative)
        for match in PUBLIC_USE_RE.finditer(visible):
            use_statement = match.group(1)
            for name in required_names:
                if re.search(rf"\b{re.escape(name)}\b", use_statement):
                    evidence.setdefault(name, set()).add(relative)
    return evidence
