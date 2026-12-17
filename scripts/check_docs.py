#!/usr/bin/env python3
"""Offline documentation inventory and local-link integrity check."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
import subprocess
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from urllib.parse import unquote

from experimental_projection_validation import (
    validate_experimental_projection_bundle,
)
from integration_inventory_validation import validate_integration_capabilities
from rust_source_evidence import (
    discover_public_type_candidates,
    visible_rust_source,
)
from vector_validation import validate_repository_vectors
from validate_master_requirement_traceability import (
    DEFAULT_LEDGER as MASTER_TRACE_LEDGER,
    DEFAULT_SCHEMA as MASTER_TRACE_SCHEMA,
    validate_ledger as validate_master_trace_ledger,
    validate_schema_projection as validate_master_trace_schema,
)
from validate_phase0_gate_matrix import ValidationFailure, load_json


ROOT = Path(__file__).resolve().parents[1]
# third_party holds unmodified upstream READMEs whose relative links point
# into upstream repositories that are not vendored here.
SKIPPED_TOP_LEVEL = {".agents", ".codex", ".git", "target", "third_party"}
MAX_INTEGRATION_INVENTORY_BYTES = 512 * 1024
MAX_SCHEMA_REGISTRY_BYTES = 512 * 1024
DEFERRED_RECURRING_CI_MARKERS = (
    "aarch64-linux-android",
    "aarch64-apple-ios",
    "mobile-core",
)

# Each category needs at least one maintained file. Some implementation plans
# deliberately retain a root-level source document instead of duplicating it
# under docs/. Add a candidate here before renaming or moving a required file.
REQUIRED_DOCUMENTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("project overview", ("README.md",)),
    ("master build plan", ("MASTER_BUILD_PROMPT.md",)),
    ("documentation index", ("docs/README.md",)),
    ("documentation status", ("docs/DOCUMENTATION_STATUS.md",)),
    ("security policy", ("SECURITY.md",)),
    ("contribution policy", ("CONTRIBUTING.md",)),
    ("governance policy", ("GOVERNANCE.md",)),
    ("license policy", ("LICENSE_POLICY.md",)),
    (
        "linux desktop license inventory",
        ("licensing/linux-desktop/inventory.v1.json",),
    ),
    ("code of conduct", ("CODE_OF_CONDUCT.md",)),
    ("vision", ("docs/VISION.md",)),
    ("architecture", ("docs/ARCHITECTURE.md",)),
    ("threat model", ("docs/THREAT_MODEL.md",)),
    ("authorization", ("docs/AUTHORIZATION.md",)),
    ("protocol", ("docs/PROTOCOL.md",)),
    ("cryptography", ("docs/CRYPTOGRAPHY.md",)),
    ("transports", ("docs/TRANSPORTS.md",)),
    ("imports", ("docs/IMPORTS.md",)),
    ("media", ("docs/MEDIA.md",)),
    ("extensions", ("docs/EXTENSIONS.md",)),
    ("compute", ("docs/COMPUTE.md",)),
    ("federation clearing", ("docs/FEDERATION_CLEARING.md",)),
    ("platform matrix", ("docs/PLATFORM_MATRIX.md",)),
    ("platform support", ("docs/PLATFORM_SUPPORT.md",)),
    ("roadmap", ("docs/ROADMAP.md",)),
    ("phase 0 gate matrix", ("docs/PHASE0_GATE_MATRIX.md",)),
    ("phase 0 machine ledger", ("docs/phase0-gate-matrix.v1.json",)),
    (
        "master requirement traceability",
        ("docs/MASTER_REQUIREMENT_TRACEABILITY.md",),
    ),
    (
        "master requirement machine ledger",
        ("docs/master-requirement-traceability.v1.json",),
    ),
    (
        "master requirement ledger schema",
        ("docs/master-requirement-traceability.schema.v1.json",),
    ),
    (
        "linux desktop readiness preflight",
        ("docs/LINUX_DESKTOP_READINESS_PREFLIGHT.md",),
    ),
    (
        "linux desktop candidate contract",
        ("clients/linux-desktop-candidate-contract/contract.v1.json",),
    ),
    ("operations", ("docs/OPERATIONS.md",)),
    ("user journeys", ("docs/USER_JOURNEYS.md",)),
    ("performance budgets", ("docs/PERFORMANCE_BUDGETS.md",)),
    ("testing and evidence", ("docs/TESTING.md",)),
    ("public limitations", ("docs/LIMITATIONS.md",)),
    ("deterministic simulation evidence", ("simulations/README.md",)),
    ("privacy", ("docs/PRIVACY.md",)),
    ("moderation", ("docs/MODERATION.md",)),
    ("legal operations", ("docs/LEGAL_OPERATIONS.md",)),
    ("research", ("docs/RESEARCH.md",)),
    ("cooperative capacity", ("docs/COOPERATIVE_CAPACITY.md",)),
    (
        "key/data separation",
        ("docs/KEY_DATA_SEPARATION_AND_RECIPROCITY.md",),
    ),
    ("integration matrix", ("docs/INTEGRATION_MATRIX.md",)),
    ("integration capability schema", ("schemas/integration-capabilities.v1.yaml",)),
    ("schema status registry", ("schemas/registry.v1.json",)),
    ("schema catalog", ("docs/SCHEMA_CATALOG.md", "schemas/README.md")),
    ("ADR index", ("docs/adrs/README.md",)),
    (
        "storage-reciprocity ADR",
        ("docs/adrs/0005-storage-reciprocity-and-slash-state-machine.md",),
    ),
    (
        "provider-maturity ADR",
        ("docs/adrs/0006-provider-maturity-holdback-and-repair-flapping.md",),
    ),
    (
        "storage-challenge ADR",
        (
            "docs/adrs/0007-storage-challenge-randomness-monotonic-time-and-auditor-conflicts.md",
        ),
    ),
    (
        "bounded-control-plane ADR",
        ("docs/adrs/0008-bounded-control-plane-and-compaction.md",),
    ),
    (
        "installation-accounting ADR",
        ("docs/adrs/0009-installation-resource-accounting-and-reconciliation.md",),
    ),
    (
        "I2P-pattern relay ADR",
        ("docs/adrs/0010-i2p-pattern-relay-selection.md",),
    ),
    (
        "native-protocol ADR",
        ("docs/adrs/0011-native-protocol-event-and-federation-model.md",),
    ),
    (
        "authorization ADR",
        ("docs/adrs/0012-default-deny-authorization-and-recovery.md",),
    ),
    (
        "Linux desktop client ADR",
        ("docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md",),
    ),
    (
        "cryptographic-suite ADR",
        ("docs/adrs/0014-cryptographic-suite-and-key-lifecycle.md",),
    ),
    (
        "storage-topology ADR",
        ("docs/adrs/0015-storage-engine-blob-and-deployment-topology.md",),
    ),
    (
        "schema-language ADR",
        ("docs/adrs/0016-schema-language-and-canonical-encoding.md",),
    ),
    ("platform-order ADR", ("docs/adrs/0004-platform-delivery-order.md",)),
    (
        "privacy-market ADR",
        ("docs/adrs/0003-privacy-first-cryptographic-capacity-market.md",),
    ),
)

EXPECTED_INTERFACE_SCHEMA_ARTIFACTS = {
    "Integration capability records",
    "OpenAPI",
    "Event contract",
    "WIT interfaces",
    "Extension manifest",
    "Protocol schema",
}

REGISTRY_STATUSES = {
    "Published schema": "published_schema",
    "Rust-only unstable": "rust_only_unstable",
    "Absent": "absent",
}

REGISTRY_GROUPS = {
    "interface",
    "physical_capacity_storage_mailbox_swarm_relay",
    "recovery_custody",
    "accounting_evidence_matching",
    "compute",
    "shielded_capacity_federation",
    "legacy_m0_oracle",
}

CATALOG_GROUP_BY_HEADING = {
    "Protocol, API, and extension artifacts": "interface",
    (
        "Physical capacity, storage, mailbox, swarm, and relay"
    ): "physical_capacity_storage_mailbox_swarm_relay",
    "Recovery and custody": "recovery_custody",
    (
        "Accounting, evidence, matching, and domain-local tickets"
    ): "accounting_evidence_matching",
    "Compute": "compute",
    (
        "Target mandatory-shielded capacity federation"
    ): "shielded_capacity_federation",
    "Retained legacy M0 model-oracle names": "legacy_m0_oracle",
}

EXPECTED_RUST_EVIDENCE_SYMBOLS = {
    "Protocol schema": ("CiphertextFrame", "OpaqueEnvelope"),
    "InstallationResourceLedger": ("InstallationResourceLedger",),
    "RelayOffer": ("RelayOffer",),
    "RelayReservation": ("RelayReservation",),
    "StorageEvidence": ("StorageEvidence",),
    "StorageMatchAccount": ("StorageMatchAccount",),
    "StorageMatchReservation": ("StorageMatchReservation",),
    "StorageSlashRecord": ("StorageSlashRecord",),
    "WorkUnitManifest": ("WorkUnitManifest",),
}

EXPECTED_RUST_EVIDENCE_PATHS = {
    "Protocol schema": "crates/protocol/src/lib.rs",
    "InstallationResourceLedger": "crates/resource-ledger/src/ledger.rs",
    "RelayOffer": "crates/relay-pool/src/lib.rs",
    "RelayReservation": "crates/relay-pool/src/lib.rs",
    "StorageEvidence": "crates/storage-match/src/lib.rs",
    "StorageMatchAccount": "crates/storage-match/src/lib.rs",
    "StorageMatchReservation": "crates/storage-match/src/lib.rs",
    "StorageSlashRecord": "crates/storage-match/src/lib.rs",
    "WorkUnitManifest": "crates/work-verification/src/lib.rs",
}

EXPECTED_RUST_COMPILE_EVIDENCE_PATHS = {
    "Protocol schema": "crates/protocol/tests/schema_catalog_public_api.rs",
    "InstallationResourceLedger": (
        "crates/resource-ledger/tests/schema_catalog_public_api.rs"
    ),
    "RelayOffer": "crates/relay-pool/tests/schema_catalog_public_api.rs",
    "RelayReservation": "crates/relay-pool/tests/schema_catalog_public_api.rs",
    "StorageEvidence": "crates/storage-match/tests/schema_catalog_public_api.rs",
    "StorageMatchAccount": (
        "crates/storage-match/tests/schema_catalog_public_api.rs"
    ),
    "StorageMatchReservation": (
        "crates/storage-match/tests/schema_catalog_public_api.rs"
    ),
    "StorageSlashRecord": (
        "crates/storage-match/tests/schema_catalog_public_api.rs"
    ),
    "WorkUnitManifest": (
        "crates/work-verification/tests/schema_catalog_public_api.rs"
    ),
}

EXPECTED_RUST_COMPILE_CRATES = {
    "Protocol schema": "wobbegong_protocol",
    "InstallationResourceLedger": "wobbegong_resource_ledger",
    "RelayOffer": "wobbegong_relay_pool",
    "RelayReservation": "wobbegong_relay_pool",
    "StorageEvidence": "wobbegong_storage_match",
    "StorageMatchAccount": "wobbegong_storage_match",
    "StorageMatchReservation": "wobbegong_storage_match",
    "StorageSlashRecord": "wobbegong_storage_match",
    "WorkUnitManifest": "wobbegong_work_verification",
}

EXPECTED_REGISTRY_KEYS = {
    "registry_format",
    "purpose",
    "version",
    "reviewed_at",
    "normative_protocol",
    "source_requirement",
    "human_projection",
    "entry_count",
    "counts",
    "entries",
}

PLATFORM_ORDER_DOCUMENTS = (
    "README.md",
    "MASTER_BUILD_PROMPT.md",
    "CONTRIBUTING.md",
    "docs/README.md",
    "docs/VISION.md",
    "docs/ARCHITECTURE.md",
    "docs/ROADMAP.md",
    "docs/PLATFORM_MATRIX.md",
    "docs/PLATFORM_SUPPORT.md",
    "docs/OPERATIONS.md",
    "docs/USER_JOURNEYS.md",
    "docs/PERFORMANCE_BUDGETS.md",
    "docs/adrs/0004-platform-delivery-order.md",
    "docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md",
    "docs/adrs/0014-cryptographic-suite-and-key-lifecycle.md",
    "docs/adrs/0015-storage-engine-blob-and-deployment-topology.md",
    "docs/adrs/0016-schema-language-and-canonical-encoding.md",
)

MORATORIUM_DOCUMENTS = (
    "README.md",
    "MASTER_BUILD_PROMPT.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/README.md",
    "docs/DOCUMENTATION_STATUS.md",
    "docs/VISION.md",
    "docs/ARCHITECTURE.md",
    "docs/THREAT_MODEL.md",
    "docs/AUTHORIZATION.md",
    "docs/COMPUTE.md",
    "docs/FEDERATION_CLEARING.md",
    "docs/ROADMAP.md",
    "docs/PLATFORM_SUPPORT.md",
    "docs/OPERATIONS.md",
    "docs/USER_JOURNEYS.md",
    "docs/PERFORMANCE_BUDGETS.md",
    "docs/adrs/0003-privacy-first-cryptographic-capacity-market.md",
    "docs/adrs/0004-platform-delivery-order.md",
    "docs/adrs/0005-storage-reciprocity-and-slash-state-machine.md",
    "docs/adrs/0006-provider-maturity-holdback-and-repair-flapping.md",
    "docs/adrs/0007-storage-challenge-randomness-monotonic-time-and-auditor-conflicts.md",
    "docs/adrs/0008-bounded-control-plane-and-compaction.md",
    "docs/adrs/0009-installation-resource-accounting-and-reconciliation.md",
    "docs/adrs/0010-i2p-pattern-relay-selection.md",
    "docs/adrs/0011-native-protocol-event-and-federation-model.md",
    "docs/adrs/0012-default-deny-authorization-and-recovery.md",
    "docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md",
    "docs/adrs/0014-cryptographic-suite-and-key-lifecycle.md",
    "docs/adrs/0015-storage-engine-blob-and-deployment-topology.md",
    "docs/adrs/0016-schema-language-and-canonical-encoding.md",
)

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
INLINE_LINK_RE = re.compile(
    r"!?\[[^]]*\]\(\s*(?P<target><[^>]+>|(?:[^\s()]|\([^\s()]*\))+)(?=\s|\))"
)
REFERENCE_LINK_RE = re.compile(
    r"^\s*\[[^]]+\]:\s*(?P<target><[^>]+>|\S+)", re.MULTILINE
)
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
RUSTDOC_PATH_RE = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)+[A-Za-z_][A-Za-z0-9_]*(?:\(\))?"
)
PLATFORM_ORDER_RE = re.compile(
    r"Linux(?: desktop)?.{0,220}?GrapheneOS.{0,220}?"
    r"(?:broader )?Android.{0,220}?Apple",
    re.IGNORECASE | re.DOTALL,
)
NO_GOOGLE_PHRASE = (
    r"(?:no[-\s]+Google|without(?:\s+\S+){0,3}\s+Google|"
    r"no(?:\s+\S+){0,3}\s+Google)"
)
GRAPHENE_NO_GOOGLE_RE = re.compile(
    rf"(?:GrapheneOS.{{0,700}}?{NO_GOOGLE_PHRASE}|"
    rf"{NO_GOOGLE_PHRASE}.{{0,180}}?GrapheneOS)",
    re.IGNORECASE | re.DOTALL,
)
ECONOMIC_GATE_RE = re.compile(
    r"crypto-economic\s+(?:moratorium|gate)", re.IGNORECASE
)
WORKLOAD_GATE_RE = re.compile(
    r"workload-safety\s+(?:moratorium|gate)", re.IGNORECASE
)
ADR_STATUS_RE = re.compile(
    r"^- Status: (accepted|proposed|superseded|rejected)$", re.MULTILINE
)


def _registered_nested_worktrees() -> set[Path]:
    """Exclude only registered checkouts with matching local Git metadata."""
    root = ROOT.resolve()
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("GIT_")}

    def git_output(directory: Path, *arguments: str) -> bytes:
        return subprocess.run(
            ["git", "-C", str(directory), *arguments], env=environment,
            stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10,
        ).stdout

    def git_path(directory: Path, *arguments: str) -> Path:
        value = Path(os.fsdecode(git_output(directory, "rev-parse", *arguments)
                                 .removesuffix(b"\n")))
        if not value.is_absolute():
            raise ValueError("Git metadata did not identify an absolute path")
        return value.resolve()

    failures = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)
    try:
        records = git_output(root, "worktree", "list", "--porcelain", "-z").split(b"\0")
        registered = {Path(os.fsdecode(record.removeprefix(b"worktree "))).resolve()
                      for record in records if record.startswith(b"worktree ")}
        if root not in registered:
            return set()
        common = git_path(root, "--path-format=absolute", "--git-common-dir")
    except failures:
        # Uncertain registration never suppresses documentation checks.
        return set()

    nested: set[Path] = set()
    for directory in registered:
        if directory == root or not directory.is_relative_to(root):
            continue
        try:
            marker = directory / ".git"
            if marker.is_symlink() or not marker.is_file():
                continue
            if git_path(directory, "--show-toplevel") != directory:
                continue
            if git_path(directory, "--path-format=absolute", "--git-common-dir") != common:
                continue
            administrative = git_path(directory, "--path-format=absolute", "--git-dir")
            if administrative.parent != common / "worktrees":
                continue
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(administrative / "gitdir", flags), "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    continue
                backlink = stream.read(16 * 1024 + 1)
            if len(backlink) > 16 * 1024:
                continue
            backlink_path = Path(os.fsdecode(backlink.removesuffix(b"\n")))
            if backlink_path.is_absolute() and backlink_path.resolve() == marker.resolve():
                nested.add(directory)
        except failures:
            continue
    return nested


def markdown_files() -> list[Path]:
    files: list[Path] = []
    nested_worktrees = _registered_nested_worktrees()
    # Prune at the root, before walking build outputs and agent state. Keep
    # nested directories with these names and never descend directory symlinks,
    # matching Path.rglob's existing behavior.
    for directory, subdirectories, filenames in os.walk(ROOT, followlinks=False):
        parent = Path(directory)
        if parent == ROOT:
            subdirectories[:] = [name for name in subdirectories
                                 if name not in SKIPPED_TOP_LEVEL]
        # Resolve the parent only: a primary symlink to a worktree is still a
        # primary inventory entry, even though os.walk never descends into it.
        canonical_parent = parent.resolve()
        subdirectories[:] = [name for name in subdirectories
                             if canonical_parent / name not in nested_worktrees]
        files.extend(parent / name for name in filenames if fnmatch.fnmatch(name, "*.md"))
        # rglob also reports directories (including symlinks) named *.md.
        files.extend(parent / name for name in subdirectories if fnmatch.fnmatch(name, "*.md"))
    return sorted(files)


def without_fenced_code(text: str) -> str:
    visible: list[str] = []
    active_fence: str | None = None
    for line in text.splitlines(keepends=True):
        match = FENCE_RE.match(line)
        if match:
            marker = match.group(1)[0]
            if active_fence is None:
                active_fence = marker
            elif active_fence == marker:
                active_fence = None
            visible.append("\n")
        elif active_fence is None:
            visible.append(line)
        else:
            visible.append("\n")
    return "".join(visible)


def strict_json_loads(text: str) -> object:
    """Load standards-compliant JSON while rejecting duplicate object keys."""

    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > 64:
                raise ValueError("JSON nesting exceeds the 64-level limit")
        elif character in "]}":
            depth -= 1

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise ValueError(f"non-standard JSON numeric constant {value!r}")

    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )


def read_bounded_utf8(path: Path, maximum_bytes: int) -> str:
    """Read one local validation input after enforcing its encoded size."""

    size = path.stat().st_size
    if size > maximum_bytes:
        raise ValueError(f"file has {size} bytes; limit is {maximum_bytes}")
    return path.read_text(encoding="utf-8")


def has_canonical_integration_artifact(entry: object) -> bool:
    """Return whether the registry entry names the canonical inventory."""

    return isinstance(entry, dict) and (
        entry.get("artifact") == "schemas/integration-capabilities.v1.yaml"
    )


def recurring_later_platform_markers(workflow_text: str) -> list[str]:
    """Return later-platform jobs forbidden in the current desktop-first CI."""

    return [
        marker
        for marker in DEFERRED_RECURRING_CI_MARKERS
        if marker in workflow_text
    ]


def local_target(source: Path, raw_target: str) -> Path | None:
    target = raw_target.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    if not target or target.startswith("#") or SCHEME_RE.match(target):
        return None
    # Qualified Rust symbols are resolved by rustdoc, not the filesystem.
    # Slashes, extensions, percent escapes and malformed paths remain subject
    # to the ordinary local-link checks below.
    if RUSTDOC_PATH_RE.fullmatch(target):
        return None

    target = target.split("#", 1)[0].split("?", 1)[0]
    if not target:
        return None
    decoded = unquote(target)
    if Path(decoded).is_absolute():
        raise ValueError(f"repository-local link uses an absolute path: {raw_target}")

    resolved = (source.parent / decoded).resolve()
    try:
        resolved.relative_to(ROOT)
    except ValueError as error:
        raise ValueError(f"repository-local link escapes the workspace: {raw_target}") from error
    return resolved


def main() -> int:
    errors: list[str] = []
    for label, candidates in REQUIRED_DOCUMENTS:
        existing = [ROOT / candidate for candidate in candidates if (ROOT / candidate).is_file()]
        if not existing:
            errors.append(
                f"missing required {label} document; expected one of: "
                + ", ".join(candidates)
            )
        elif any(path.stat().st_size == 0 for path in existing):
            errors.append(f"required {label} document is empty")

    try:
        master_trace_ledger, _ = load_json(MASTER_TRACE_LEDGER)
        master_trace_schema, _ = load_json(MASTER_TRACE_SCHEMA)
    except ValidationFailure as error:
        errors.append(f"master requirement traceability: {error}")
    else:
        errors.extend(
            f"master requirement traceability: {error}"
            for error in validate_master_trace_ledger(master_trace_ledger)
        )
        errors.extend(
            f"master requirement traceability schema: {error}"
            for error in validate_master_trace_schema(master_trace_schema)
        )

    for relative in PLATFORM_ORDER_DOCUMENTS:
        path = ROOT / relative
        if not path.is_file():
            continue
        platform_text = path.read_text(encoding="utf-8")
        if not PLATFORM_ORDER_RE.search(platform_text):
            errors.append(
                f"{relative}: missing canonical Linux -> GrapheneOS -> "
                "broader Android -> Apple delivery order"
            )
        if not GRAPHENE_NO_GOOGLE_RE.search(platform_text):
            errors.append(
                f"{relative}: GrapheneOS stage must preserve an explicit "
                "no-Google normal-operation requirement"
            )

    recurring_ci = ROOT / ".github/workflows/ci.yml"
    if recurring_ci.is_file():
        recurring_ci_text = recurring_ci.read_text(encoding="utf-8")
        for deferred_marker in recurring_later_platform_markers(recurring_ci_text):
            errors.append(
                ".github/workflows/ci.yml: recurring later-platform marker "
                f"{deferred_marker!r} violates the current desktop-first gate"
            )

    for relative in MORATORIUM_DOCUMENTS:
        path = ROOT / relative
        if not path.is_file():
            continue
        policy_text = path.read_text(encoding="utf-8")
        if not ECONOMIC_GATE_RE.search(policy_text):
            errors.append(f"{relative}: crypto-economic gate is not explicit")
        if not WORKLOAD_GATE_RE.search(policy_text):
            errors.append(f"{relative}: workload-safety gate is not explicit")

    adr_index = ROOT / "docs/adrs/README.md"
    adr_index_text = (
        adr_index.read_text(encoding="utf-8") if adr_index.is_file() else ""
    )
    for adr in sorted((ROOT / "docs/adrs").glob("[0-9][0-9][0-9][0-9]-*.md")):
        adr_text = adr.read_text(encoding="utf-8")
        if ADR_STATUS_RE.search(adr_text) is None:
            errors.append(
                f"{adr.relative_to(ROOT)}: status must be exactly accepted, "
                "proposed, superseded, or rejected"
            )
        if f"({adr.name})" not in adr_index_text:
            errors.append(
                f"docs/adrs/README.md: missing index link to {adr.name}"
            )

    files = markdown_files()
    checked_local_links = 0
    for source in files:
        text = without_fenced_code(source.read_text(encoding="utf-8"))
        targets = [match.group("target") for match in INLINE_LINK_RE.finditer(text)]
        targets.extend(
            match.group("target") for match in REFERENCE_LINK_RE.finditer(text)
        )
        for raw_target in targets:
            try:
                target = local_target(source, raw_target)
            except ValueError as error:
                errors.append(f"{source.relative_to(ROOT)}: {error}")
                continue
            if target is None:
                continue
            checked_local_links += 1
            if not target.exists() and target.is_relative_to(ROOT / "target"):
                # Retained local evidence under the untracked build directory
                # is absent from a clean checkout; it cannot be required.
                continue
            if not target.exists():
                errors.append(
                    f"{source.relative_to(ROOT)}: missing local link target "
                    f"{raw_target}"
                )

    integration_schema = ROOT / "schemas/integration-capabilities.v1.yaml"
    if integration_schema.is_file():
        try:
            schema_text = read_bounded_utf8(
                integration_schema, MAX_INTEGRATION_INVENTORY_BYTES
            )
        except (OSError, UnicodeError, ValueError) as error:
            errors.append(
                "schemas/integration-capabilities.v1.yaml: cannot parse "
                f"inventory: {error}"
            )
        else:
            for error in validate_integration_capabilities(schema_text):
                errors.append(f"schemas/integration-capabilities.v1.yaml: {error}")

    vector_errors, _ = validate_repository_vectors(ROOT)
    errors.extend(vector_errors)
    errors.extend(validate_experimental_projection_bundle(ROOT))

    master_plan = ROOT / "MASTER_BUILD_PROMPT.md"
    schema_catalog = ROOT / "docs/SCHEMA_CATALOG.md"
    if master_plan.is_file() and schema_catalog.is_file():
        master_text = master_plan.read_text(encoding="utf-8")
        catalog_text = schema_catalog.read_text(encoding="utf-8")
        try:
            schema_requirement = master_text.split(
                "- machine-readable OpenAPI", 1
            )[1].split("\n- test vectors", 1)[0]
        except IndexError:
            errors.append(
                "MASTER_BUILD_PROMPT.md: cannot locate the machine-readable "
                "schema requirement block"
            )
        else:
            required_type_names = set(re.findall(r"`([^`]+)`", schema_requirement))
            catalog_rows = re.findall(
                r"^\|\s*(?P<name>[^|]+?)\s*\|.*\|\s*"
                r"\*\*(?P<status>Published schema|Rust-only unstable|Absent)"
                r"\*\*\s*\|$",
                catalog_text,
                re.MULTILINE,
            )
            catalog_evidence_rows = re.findall(
                r"^\|\s*(?P<name>[^|]+?)\s*\|\s*"
                r"(?P<evidence>[^|]*?)\s*\|\s*"
                r"\*\*(?P<status>Published schema|Rust-only unstable|Absent)"
                r"\*\*\s*\|$",
                catalog_text,
                re.MULTILINE,
            )
            catalog_names = [name.strip().strip("`") for name, _ in catalog_rows]
            if len(catalog_evidence_rows) != len(catalog_rows):
                errors.append(
                    "docs/SCHEMA_CATALOG.md: catalog evidence columns are not "
                    "machine-checkable"
                )
            for raw_name, evidence_text, status in catalog_evidence_rows:
                evidence_name = raw_name.strip().strip("`")
                if status == "Published schema":
                    expected_artifact = (
                        "schemas/integration-capabilities.v1.yaml"
                        if evidence_name == "Integration capability records"
                        else None
                    )
                    if not expected_artifact or expected_artifact not in evidence_text:
                        errors.append(
                            "docs/SCHEMA_CATALOG.md: published evidence for "
                            f"{evidence_name!r} must name {expected_artifact!r}"
                        )
                elif status == "Rust-only unstable":
                    expected_path = EXPECTED_RUST_EVIDENCE_PATHS.get(evidence_name)
                    if not expected_path or expected_path not in evidence_text:
                        errors.append(
                            "docs/SCHEMA_CATALOG.md: Rust evidence for "
                            f"{evidence_name!r} must name {expected_path!r}"
                        )
                elif "Exact public Rust type in" in evidence_text:
                    errors.append(
                        "docs/SCHEMA_CATALOG.md: absent entry "
                        f"{evidence_name!r} claims an exact public Rust type"
                    )
            catalog_groups: dict[str, str] = {}
            current_catalog_group: str | None = None
            for line in catalog_text.splitlines():
                heading_match = re.match(r"^## (.+)$", line)
                if heading_match:
                    current_catalog_group = CATALOG_GROUP_BY_HEADING.get(
                        heading_match.group(1)
                    )
                    continue
                row_match = re.match(
                    r"^\|\s*(?P<name>[^|]+?)\s*\|.*\|\s*"
                    r"\*\*(?:Published schema|Rust-only unstable|Absent)"
                    r"\*\*\s*\|$",
                    line,
                )
                if row_match and current_catalog_group:
                    catalog_groups[
                        row_match.group("name").strip().strip("`")
                    ] = current_catalog_group
            if len(catalog_names) != len(set(catalog_names)):
                errors.append("docs/SCHEMA_CATALOG.md: duplicate catalog artifact name")
            if set(catalog_groups) != set(catalog_names):
                errors.append(
                    "docs/SCHEMA_CATALOG.md: every catalog row must be under a "
                    "recognized schema group heading"
                )
            catalog_type_names = {
                name for name in catalog_names if name in required_type_names
            }
            if catalog_type_names != required_type_names:
                missing = sorted(required_type_names - catalog_type_names)
                extra = sorted(catalog_type_names - required_type_names)
                errors.append(
                    "docs/SCHEMA_CATALOG.md: named Section-19 schema inventory "
                    f"does not match the master plan (missing={missing}, extra={extra})"
                )
            interface_names = set(catalog_names) - catalog_type_names
            if interface_names != EXPECTED_INTERFACE_SCHEMA_ARTIFACTS:
                errors.append(
                    "docs/SCHEMA_CATALOG.md: interface schema inventory does not "
                    "match the canonical six"
                )

            status_counts = Counter(status for _, status in catalog_rows)
            summary_match = re.search(
                r"^\| \*\*Total\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* "
                r"\| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \|$",
                catalog_text,
                re.MULTILINE,
            )
            if summary_match is None:
                errors.append("docs/SCHEMA_CATALOG.md: missing status-total row")
            else:
                declared = tuple(int(value) for value in summary_match.groups())
                actual = (
                    status_counts["Published schema"],
                    status_counts["Rust-only unstable"],
                    status_counts["Absent"],
                    len(catalog_rows),
                )
                if declared != actual:
                    errors.append(
                        "docs/SCHEMA_CATALOG.md: declared status totals "
                        f"{declared} do not match catalog rows {actual}"
                    )

            registry_path = ROOT / "schemas/registry.v1.json"
            try:
                registry = strict_json_loads(
                    read_bounded_utf8(registry_path, MAX_SCHEMA_REGISTRY_BYTES)
                )
            except (OSError, UnicodeError, ValueError, RecursionError) as error:
                errors.append(f"schemas/registry.v1.json: cannot parse registry: {error}")
            else:
                if not isinstance(registry, dict):
                    errors.append("schemas/registry.v1.json: root must be an object")
                else:
                    unexpected_registry_keys = set(registry) - EXPECTED_REGISTRY_KEYS
                    missing_registry_keys = EXPECTED_REGISTRY_KEYS - set(registry)
                    if unexpected_registry_keys or missing_registry_keys:
                        errors.append(
                            "schemas/registry.v1.json: top-level keys differ from "
                            "the registry contract "
                            f"(missing={sorted(missing_registry_keys)}, "
                            f"extra={sorted(unexpected_registry_keys)})"
                        )
                    expected_metadata = {
                        "registry_format": "org.wobbegong.schema-registry/v1",
                        "purpose": (
                            "Machine-readable documentation and evidence inventory; "
                            "not a Wobbegong wire schema or protocol."
                        ),
                        "version": 1,
                        "normative_protocol": False,
                        "source_requirement": (
                            "MASTER_BUILD_PROMPT.md#19-required-repository-artifacts"
                        ),
                        "human_projection": "docs/SCHEMA_CATALOG.md",
                    }
                    for key, value in expected_metadata.items():
                        actual_value = registry.get(key)
                        if type(actual_value) is not type(value) or actual_value != value:
                            errors.append(
                                "schemas/registry.v1.json: "
                                f"{key} must be {value!r}"
                            )
                    reviewed_at = registry.get("reviewed_at")
                    try:
                        parsed_reviewed_at = date.fromisoformat(reviewed_at)
                    except (TypeError, ValueError):
                        errors.append(
                            "schemas/registry.v1.json: reviewed_at must be an "
                            "ISO YYYY-MM-DD date"
                        )
                    else:
                        if parsed_reviewed_at.isoformat() != reviewed_at:
                            errors.append(
                                "schemas/registry.v1.json: reviewed_at must use "
                                "canonical ISO YYYY-MM-DD form"
                            )
                        if parsed_reviewed_at > date.today():
                            errors.append(
                                "schemas/registry.v1.json: reviewed_at cannot "
                                "be in the future"
                            )

                    entries = registry.get("entries")
                    if not isinstance(entries, list):
                        errors.append(
                            "schemas/registry.v1.json: entries must be an array"
                        )
                    else:
                        registry_statuses: dict[str, str] = {}
                        registry_names: list[str] = []
                        actual_registry_counts: Counter[str] = Counter()
                        for index, entry in enumerate(entries):
                            label = f"schemas/registry.v1.json: entries[{index}]"
                            if not isinstance(entry, dict):
                                errors.append(f"{label} must be an object")
                                continue

                            unexpected_keys = set(entry) - {
                                "name",
                                "group",
                                "status",
                                "artifact",
                                "evidence",
                                "compile_evidence",
                                "evidence_symbols",
                            }
                            if unexpected_keys:
                                errors.append(
                                    f"{label} has unexpected keys "
                                    f"{sorted(unexpected_keys)}"
                                )

                            name = entry.get("name")
                            status = entry.get("status")
                            group = entry.get("group")
                            if not isinstance(name, str) or not name:
                                errors.append(f"{label}.name must be a nonempty string")
                                continue
                            if name in registry_statuses:
                                errors.append(
                                    "schemas/registry.v1.json: duplicate entry "
                                    f"name {name!r}"
                                )
                            registry_names.append(name)
                            if status not in REGISTRY_STATUSES.values():
                                errors.append(f"{label}.status is invalid: {status!r}")
                                continue
                            expected_entry_keys = {"name", "group", "status"}
                            if status == "published_schema":
                                expected_entry_keys.add("artifact")
                            elif status == "rust_only_unstable":
                                expected_entry_keys.update(
                                    {
                                        "evidence",
                                        "compile_evidence",
                                        "evidence_symbols",
                                    }
                                )
                            if set(entry) != expected_entry_keys:
                                errors.append(
                                    f"{label} keys differ from the {status} contract "
                                    f"(missing={sorted(expected_entry_keys - set(entry))}, "
                                    f"extra={sorted(set(entry) - expected_entry_keys)})"
                                )
                            if not isinstance(group, str):
                                errors.append(f"{label}.group must be a string")
                            elif group not in REGISTRY_GROUPS:
                                errors.append(f"{label}.group is invalid: {group!r}")
                            elif name in catalog_groups and group != catalog_groups[name]:
                                errors.append(
                                    f"{label}.group {group!r} does not match catalog "
                                    f"group {catalog_groups[name]!r}"
                                )

                            registry_statuses[name] = status
                            actual_registry_counts[status] += 1

                            if status == "published_schema" and "artifact" not in entry:
                                errors.append(
                                    f"{label}: published schema requires an artifact path"
                                )
                            if (
                                status == "rust_only_unstable"
                                and "evidence" not in entry
                            ):
                                errors.append(
                                    f"{label}: Rust-only status requires an evidence path"
                                )
                            evidence_symbols = entry.get("evidence_symbols")
                            expected_symbols = EXPECTED_RUST_EVIDENCE_SYMBOLS.get(name)
                            if status == "rust_only_unstable":
                                expected_evidence = EXPECTED_RUST_EVIDENCE_PATHS.get(name)
                                if entry.get("evidence") != expected_evidence:
                                    errors.append(
                                        f"{label}.evidence must be "
                                        f"{expected_evidence!r}"
                                    )
                                expected_compile_evidence = (
                                    EXPECTED_RUST_COMPILE_EVIDENCE_PATHS.get(name)
                                )
                                if (
                                    entry.get("compile_evidence")
                                    != expected_compile_evidence
                                ):
                                    errors.append(
                                        f"{label}.compile_evidence must be "
                                        f"{expected_compile_evidence!r}"
                                    )
                                if (
                                    not isinstance(evidence_symbols, list)
                                    or not evidence_symbols
                                    or not all(
                                        isinstance(symbol, str) and symbol
                                        for symbol in evidence_symbols
                                    )
                                ):
                                    errors.append(
                                        f"{label}: Rust-only status requires a "
                                        "nonempty evidence_symbols array"
                                    )
                                elif tuple(evidence_symbols) != expected_symbols:
                                    errors.append(
                                        f"{label}.evidence_symbols must be "
                                        f"{expected_symbols!r}"
                                    )
                            elif evidence_symbols is not None:
                                errors.append(
                                    f"{label}: only Rust-only entries may name "
                                    "evidence_symbols"
                                )
                            if status == "absent" and "artifact" in entry:
                                errors.append(
                                    f"{label}: absent entry cannot name a schema artifact"
                                )

                            for path_key in (
                                "artifact",
                                "evidence",
                                "compile_evidence",
                            ):
                                raw_path = entry.get(path_key)
                                if raw_path is None:
                                    continue
                                if not isinstance(raw_path, str) or not raw_path:
                                    errors.append(
                                        f"{label}.{path_key} must be a nonempty string"
                                    )
                                    continue
                                candidate = (ROOT / raw_path).resolve()
                                try:
                                    candidate.relative_to(ROOT)
                                except ValueError:
                                    errors.append(
                                        f"{label}.{path_key} escapes the workspace"
                                    )
                                    continue
                                if not candidate.is_file():
                                    errors.append(
                                        f"{label}.{path_key} does not exist: {raw_path}"
                                    )

                            raw_evidence = entry.get("evidence")
                            if (
                                status == "rust_only_unstable"
                                and isinstance(raw_evidence, str)
                                and isinstance(evidence_symbols, list)
                            ):
                                evidence_path = (ROOT / raw_evidence).resolve()
                                try:
                                    evidence_path.relative_to(ROOT)
                                    evidence_text = visible_rust_source(
                                        evidence_path.read_text(encoding="utf-8")
                                    )
                                except (OSError, UnicodeError, ValueError) as error:
                                    errors.append(
                                        f"{label}: cannot read Rust evidence "
                                        f"{raw_evidence}: {error}"
                                    )
                                else:
                                    for symbol in evidence_symbols:
                                        if isinstance(symbol, str) and re.search(
                                            rf"\bpub\s+(?:struct|enum|type|union)\s+"
                                            rf"{re.escape(symbol)}\b",
                                            evidence_text,
                                        ) is None:
                                            errors.append(
                                                f"{label}: public Rust symbol "
                                                f"{symbol!r} is missing from "
                                                f"{raw_evidence}"
                                            )

                            raw_compile_evidence = entry.get("compile_evidence")
                            if (
                                status == "rust_only_unstable"
                                and isinstance(raw_compile_evidence, str)
                                and isinstance(evidence_symbols, list)
                            ):
                                compile_path = (ROOT / raw_compile_evidence).resolve()
                                try:
                                    compile_path.relative_to(ROOT)
                                    compile_text = visible_rust_source(
                                        compile_path.read_text(encoding="utf-8")
                                    )
                                except (OSError, UnicodeError, ValueError) as error:
                                    errors.append(
                                        f"{label}: cannot read compile evidence "
                                        f"{raw_compile_evidence}: {error}"
                                    )
                                else:
                                    expected_crate = EXPECTED_RUST_COMPILE_CRATES.get(
                                        name
                                    )
                                    import_statements = re.findall(
                                        rf"\buse\s+{re.escape(expected_crate or '')}"
                                        r"(?P<body>[^;]*);",
                                        compile_text,
                                        re.DOTALL,
                                    )
                                    for symbol in evidence_symbols:
                                        if not any(
                                            re.search(
                                                rf"\b{re.escape(symbol)}\b", body
                                            )
                                            for body in import_statements
                                        ):
                                            errors.append(
                                                f"{label}: compile evidence does not "
                                                f"import {symbol!r} from "
                                                f"{expected_crate!r}"
                                            )
                                        if re.search(
                                            r"\brequire_public_type\s*::\s*<\s*"
                                            rf"{re.escape(symbol)}\s*>\s*\(\s*\)",
                                            compile_text,
                                        ) is None:
                                            errors.append(
                                                f"{label}: compile evidence does not "
                                                f"instantiate {symbol!r}"
                                            )

                        expected_registry_statuses = {
                            name.strip().strip("`"): REGISTRY_STATUSES[status]
                            for name, status in catalog_rows
                        }
                        if registry_statuses != expected_registry_statuses:
                            missing = sorted(
                                set(expected_registry_statuses) - set(registry_statuses)
                            )
                            extra = sorted(
                                set(registry_statuses) - set(expected_registry_statuses)
                            )
                            mismatched = sorted(
                                name
                                for name in (
                                    set(registry_statuses)
                                    & set(expected_registry_statuses)
                                )
                                if registry_statuses[name]
                                != expected_registry_statuses[name]
                            )
                            errors.append(
                                "schemas/registry.v1.json: inventory differs from "
                                "docs/SCHEMA_CATALOG.md "
                                f"(missing={missing}, extra={extra}, "
                                f"status_mismatch={mismatched})"
                            )
                        if registry_names != catalog_names:
                            errors.append(
                                "schemas/registry.v1.json: entry order must match "
                                "docs/SCHEMA_CATALOG.md"
                            )

                        try:
                            lexical_type_candidates = discover_public_type_candidates(
                                ROOT / "crates", required_type_names
                            )
                        except (OSError, UnicodeError) as error:
                            errors.append(
                                "cannot inspect Rust schema evidence: "
                                f"{error}"
                            )
                        else:
                            rust_only_names = {
                                name
                                for name in required_type_names
                                if registry_statuses.get(name)
                                == "rust_only_unstable"
                            }
                            absent_names_with_lexical_candidates = sorted(
                                name
                                for name in lexical_type_candidates
                                if registry_statuses.get(name) == "absent"
                            )
                            missing_rust_only_lexical_candidates = sorted(
                                rust_only_names - set(lexical_type_candidates)
                            )
                            if absent_names_with_lexical_candidates:
                                errors.append(
                                    "schema inventory has lexical required-name "
                                    "candidates on absent rows; review and register "
                                    "real public API evidence if applicable: "
                                    f"{absent_names_with_lexical_candidates}"
                                )
                            if missing_rust_only_lexical_candidates:
                                errors.append(
                                    "schema inventory claims Rust-only types without "
                                    "lexical source candidates: "
                                    f"{missing_rust_only_lexical_candidates}"
                                )

                        declared_count = registry.get("entry_count")
                        if (
                            type(declared_count) is not int
                            or declared_count != len(entries)
                        ):
                            errors.append(
                                "schemas/registry.v1.json: entry_count "
                                f"{declared_count!r} does not match {len(entries)}"
                            )
                        expected_counts = {
                            status: actual_registry_counts[status]
                            for status in REGISTRY_STATUSES.values()
                        }
                        declared_counts = registry.get("counts")
                        counts_have_exact_types = (
                            isinstance(declared_counts, dict)
                            and set(declared_counts) == set(expected_counts)
                            and all(
                                type(declared_counts[key]) is int
                                for key in expected_counts
                            )
                        )
                        if (
                            not counts_have_exact_types
                            or declared_counts != expected_counts
                        ):
                            errors.append(
                                "schemas/registry.v1.json: counts do not match "
                                f"entries (expected {expected_counts})"
                            )

                        integration_entry = next(
                            (
                                entry
                                for entry in entries
                                if isinstance(entry, dict)
                                and entry.get("name")
                                == "Integration capability records"
                            ),
                            None,
                        )
                        if not has_canonical_integration_artifact(integration_entry):
                            errors.append(
                                "schemas/registry.v1.json: integration capability "
                                "artifact path is not canonical"
                            )

                        registered_schema_files = {
                            entry["artifact"]
                            for entry in entries
                            if isinstance(entry, dict)
                            and isinstance(entry.get("artifact"), str)
                            and entry["artifact"].startswith("schemas/")
                        }
                        schema_support_files = {
                            "schemas/README.md",
                            "schemas/registry.v1.json",
                        }
                        actual_schema_files = {
                            str(path.relative_to(ROOT))
                            for path in (ROOT / "schemas").rglob("*")
                            if path.is_file()
                        }
                        unregistered_schema_files = sorted(
                            actual_schema_files
                            - registered_schema_files
                            - schema_support_files
                        )
                        if unregistered_schema_files:
                            errors.append(
                                "schemas/ contains unregistered contract/support "
                                f"files: {unregistered_schema_files}"
                            )

    if errors:
        print("Documentation integrity check failed:", file=sys.stderr)
        for error in sorted(set(errors)):
            print(f"- {error}", file=sys.stderr)
        return 1

    print(
        "Documentation integrity check passed: "
        f"{len(files)} Markdown files, {checked_local_links} local links, "
        f"{len(REQUIRED_DOCUMENTS)} required categories."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
