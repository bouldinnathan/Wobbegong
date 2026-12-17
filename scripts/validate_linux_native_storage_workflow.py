#!/usr/bin/env python3
"""Validate the fail-closed Linux native-storage and issue-reporting boundary."""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path


WORKFLOW = Path(".github/workflows/linux-native-storage.yml")
ISSUE_SCRIPT = Path(".github/scripts/linux-native-storage-issue.js")
ISSUE_TEST = Path(".github/scripts/linux-native-storage-issue.test.js")
BACKEND = Path("crates/secure-repository-linux/src/platform.rs")
OWNER_SERVICE = Path("crates/secure-repository-linux/src/platform/owner_service.rs")
PUBLIC_API = Path("crates/secure-repository-linux/src/lib.rs")
ENDPOINT_MANIFEST = Path("crates/secure-endpoint/Cargo.toml")
ENDPOINT_EVIDENCE = Path("crates/secure-endpoint/src/integration_evidence.rs")
RECOVERY_DELETE_EVIDENCE = Path(
    "crates/secure-endpoint/src/integration_evidence/recovery_delete.rs"
)
EXPECTED_MATRIX = (
    ("ubuntu-22.04", "ubuntu:22.04", "debian"),
    ("ubuntu-24.04", "ubuntu:24.04", "debian"),
    ("debian-12", "debian:12", "debian"),
    ("fedora-44", "fedora:44", "fedora"),
)
REQUIRED_WIRE_TRIGGER_PATHS = (
    "scripts/run_native_custody_tests.py",
    "scripts/test_native_custody_harness.py",
    "scripts/native_secret_service_fixture.py",
    "scripts/test_native_secret_service_fixture.py",
    "crates/secure-identity-wire/**",
    "crates/secure-recovery-wire/**",
    "docs/schemas/secure-v1/**",
    "scripts/validate_secure_identity_wire.py",
    "scripts/test_secure_identity_wire.py",
    "scripts/validate_secure_recovery_wire.py",
    "scripts/test_secure_recovery_wire.py",
)
FALSE_GATES = (
    "PRODUCTION_UNLOCK_ENABLED",
    "LOCAL_DURABILITY_REPORTING_ENABLED",
    "PRODUCTION_REMOTE_SEND_ENABLED",
)
ENDPOINT_FALSE_GATES = (
    "PRODUCTION_ATOMIC_DM_PREPARE_ENABLED",
    "LOCAL_DURABILITY_REPORTING_ENABLED",
    "PRODUCTION_REMOTE_SEND_ENABLED",
)
RECOVERY_DELETE_FALSE_GATES = (
    "PRODUCTION_RECOVERY_ENABLED",
    "PRODUCTION_OWNED_DELETE_ENABLED",
    "RECOVERY_SESSION_STATE_IMPORT_ENABLED",
)
EXPECTED_NATIVE_FEATURE = [
    "integration-evidence",
    "dep:wobbegong-secure-repository-linux",
    "dep:tokio",
    "dep:zbus",
    "dep:futures-util",
]
EXPECTED_NATIVE_DEPENDENCIES = {
    "tokio": {
        "version": "=1.54.1", "default-features": False,
        "features": ["macros", "rt", "sync", "time"], "optional": True,
    },
    "zbus": {
        "version": "=6.2.1", "default-features": False,
        "features": ["tokio", "proxy", "service", "object-manager", "tracing"], "optional": True,
    },
    "futures-util": {
        "version": "=0.3.34", "default-features": False,
        "features": ["std"], "optional": True,
    },
}
EXPECTED_NATIVE_REPOSITORY_DEPENDENCY = {
    "path": "../secure-repository-linux", "optional": True,
}
NATIVE_DEPENDENCY_NAMES = set(EXPECTED_NATIVE_DEPENDENCIES) | {
    "wobbegong-secure-repository-linux",
}


def _read(root: Path, relative: Path, errors: list[str]) -> str:
    try:
        return (root / relative).read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{relative}: cannot read: {error}")
        return ""


def _without_comments(source: str) -> str:
    lines: list[str] = []
    for raw in source.splitlines():
        if raw.lstrip().startswith("#"):
            lines.append("")
        else:
            lines.append(re.sub(r"\s+#.*$", "", raw).rstrip())
    return "\n".join(lines) + "\n"


def _indented_block(source: str, header: str, child_indent: int) -> str | None:
    lines = source.splitlines()
    try:
        start = lines.index(header) + 1
    except ValueError:
        return None
    body: list[str] = []
    for line in lines[start:]:
        if not line.strip():
            body.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent < child_indent:
            break
        body.append(line)
    return "\n".join(body) + "\n"


def _permission_map(block: str | None, indent: int) -> dict[str, str] | None:
    if block is None:
        return None
    result: dict[str, str] = {}
    pattern = re.compile(rf"^ {{{indent}}}([a-zA-Z0-9_-]+):\s*([^\s]+)\s*$")
    for line in block.splitlines():
        if not line.strip():
            continue
        match = pattern.fullmatch(line)
        if match is None:
            return None
        result[match.group(1)] = match.group(2)
    return result


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    workflow = _read(root, WORKFLOW, errors)
    active_workflow = _without_comments(workflow)
    issue_script = _read(root, ISSUE_SCRIPT, errors)
    issue_test = _read(root, ISSUE_TEST, errors)
    backend = _read(root, BACKEND, errors)
    owner_service = _read(root, OWNER_SERVICE, errors)
    public_api = _read(root, PUBLIC_API, errors)
    endpoint_manifest = _read(root, ENDPOINT_MANIFEST, errors)
    endpoint_evidence = _read(root, ENDPOINT_EVIDENCE, errors)
    recovery_delete_evidence = _read(root, RECOVERY_DELETE_EVIDENCE, errors)

    for event in ("push", "pull_request"):
        trigger = _indented_block(active_workflow, f"  {event}:", 4)
        if trigger is None:
            errors.append(f"{WORKFLOW}: {event} trigger is missing")
            continue
        configured_paths = set(
            re.findall(r'(?m)^ {6}- "([^"]+)"\s*$', trigger)
        )
        for required_path in REQUIRED_WIRE_TRIGGER_PATHS:
            if required_path not in configured_paths:
                errors.append(
                    f"{WORKFLOW}: {event}.paths must include {required_path!r}"
                )

    native_job = _indented_block(active_workflow, "  native-storage:", 4)
    reporter_job = _indented_block(active_workflow, "  report-compatibility:", 4)
    if native_job is None:
        errors.append(f"{WORKFLOW}: native-storage job is missing")
        native_job = ""
    matrix_entry_count = len(re.findall(r"(?m)^ {10}-\s+\S", native_job))
    matrix = re.findall(
        r"(?m)^ {10}- id:\s*([^\s]+)\s*$\n"
        r"^ {12}image:\s*([^\s]+)\s*$\n"
        r"^ {12}family:\s*([^\s]+)\s*$",
        native_job,
    )
    if matrix_entry_count != len(EXPECTED_MATRIX) or sorted(matrix) != sorted(
        EXPECTED_MATRIX
    ):
        errors.append(
            f"{WORKFLOW}: native-storage matrix entries must be exactly {EXPECTED_MATRIX!r}"
        )
    required_native = (
        "libglib2.0-bin",
        "fail-fast: false",
        "options: --cap-add=IPC_LOCK",
        "- uses: dtolnay/rust-toolchain@1.91.0",
        "make perl pkg-config python3",
        "make perl pkgconf-pkg-config python3",
        "dbus-run-session -- bash -euo pipefail",
        "gnome-keyring-daemon --unlock --components=secrets",
        "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST=1",
        "cargo test --locked -p wobbegong-secure-repository-linux",
        "WOBBEGONG_RUN_LINUX_STRUCTURED_ENDPOINT_TEST=1",
        "WOBBEGONG_RUN_LINUX_RECOVERY_DELETE_TEST=1",
        "WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST=1",
        "--features native-linux-integration-evidence",
        "native_structured_dm_survives_restart_and_exact_duplicate_recovery",
        "native_recovery_and_owned_delete_survive_restart",
        "native_registered_recovery_schemas_19_to_22_survive_restart_and_owned_delete",
    )
    for marker in required_native:
        if marker not in native_job:
            errors.append(f"{WORKFLOW}: native-storage job missing {marker!r}")
    custody_step = re.search(
        r"(?ms)^      - name: Custodied first-device lifecycle in isolated native keyring\n"
        r"(?P<body>.*?)(?=^      - |\Z)", native_job,
    )
    if custody_step is None or custody_step.group("body").strip() != "run: python3 scripts/run_native_custody_tests.py":
        errors.append(f"{WORKFLOW}: custody step must run exact native harness unconditionally without fixture fallback")
    if "continue-on-error:" in native_job:
        errors.append(f"{WORKFLOW}: native-storage job must fail on every step error")
    for unsafe_shell in ("if false", "false &&", "|| true", "set +e"):
        if unsafe_shell in native_job:
            errors.append(
                f"{WORKFLOW}: native-storage job contains fail-open shell marker {unsafe_shell!r}"
            )
    identity_wire_step = re.search(
        r"(?ms)^      - name: Identity and recovery wire with independent structural decoders\n"
        r"(?P<body>.*?)(?=^      - |\Z)",
        native_job,
    )
    if identity_wire_step is None:
        errors.append(f"{WORKFLOW}: identity/recovery wire step is missing")
    else:
        identity_wire_body = identity_wire_step.group("body")
        for marker in (
            "cargo test --locked -p wobbegong-secure-identity-wire",
            "cargo test --locked -p wobbegong-secure-recovery-wire",
            "python3 -m unittest scripts/test_secure_identity_wire.py",
            "python3 -m unittest scripts/test_secure_recovery_wire.py",
            "python3 scripts/validate_secure_identity_wire.py",
            "python3 scripts/validate_secure_recovery_wire.py",
        ):
            if marker not in identity_wire_body:
                errors.append(f"{WORKFLOW}: identity/recovery wire step missing {marker!r}")
        if "continue-on-error:" in identity_wire_body or "        if:" in identity_wire_body:
            errors.append(f"{WORKFLOW}: identity/recovery wire step must fail each matrix leg")
    atomic_step = re.search(
        r"(?ms)^      - name: Atomic DM endpoint/repository evidence\n"
        r"(?P<body>.*?)(?=^      - |\Z)",
        native_job,
    )
    if atomic_step is None:
        errors.append(f"{WORKFLOW}: atomic DM evidence step is missing from native-storage")
    else:
        atomic_body = atomic_step.group("body")
        for marker in (
            "cargo test --locked -p wobbegong-secure-endpoint",
            "--features integration-evidence",
        ):
            if marker not in atomic_body:
                errors.append(f"{WORKFLOW}: atomic DM evidence step missing {marker!r}")
        if "continue-on-error:" in atomic_body:
            errors.append(f"{WORKFLOW}: atomic DM evidence step must fail the matrix leg")
        if "        if:" in atomic_body or re.search(
            r"(?m)^ {10}cargo test --locked -p wobbegong-secure-endpoint$",
            atomic_body,
        ) is None:
            errors.append(f"{WORKFLOW}: atomic DM evidence command must run unconditionally")
    structured_step = re.search(
        r"(?ms)^      - name: SQLCipher 4, encrypted Secret Service, recovery, deletion, and restart integration\n"
        r"(?P<body>.*?)(?=^      - |\Z)",
        native_job,
    )
    if structured_step is None:
        errors.append(f"{WORKFLOW}: native structured endpoint step is missing")
    else:
        structured_body = structured_step.group("body")
        for marker in (
            "dbus-run-session -- bash -euo pipefail",
            "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST=1",
            "WOBBEGONG_RUN_LINUX_STRUCTURED_ENDPOINT_TEST=1",
            "WOBBEGONG_RUN_LINUX_RECOVERY_DELETE_TEST=1",
            "WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST=1",
            "cargo test --locked -p wobbegong-secure-repository-linux",
            "cargo test --locked -p wobbegong-secure-endpoint",
            "--features native-linux-integration-evidence",
            "integration_evidence::tests::native_structured_dm_survives_restart_and_exact_duplicate_recovery",
            "integration_evidence::recovery_delete::tests::native_recovery_and_owned_delete_survive_restart",
            "integration_evidence::recovery_delete::tests::native_registered_recovery_schemas_19_to_22_survive_restart_and_owned_delete",
            "-- --exact",
        ):
            if marker not in structured_body:
                errors.append(f"{WORKFLOW}: native structured endpoint step missing {marker!r}")
        if "continue-on-error:" in structured_body:
            errors.append(f"{WORKFLOW}: native structured endpoint step must fail the matrix leg")
        if (
            "        if:" in structured_body
            or structured_body.count(
                "          cargo test --locked -p wobbegong-secure-endpoint \\\n"
            )
            != 3
        ):
            errors.append(
                f"{WORKFLOW}: native structured endpoint command must run unconditionally"
            )

    required_workflow = (
        "group: linux-secure-dm-storage-${{ github.repository }}-${{ "
        "github.ref == 'refs/heads/main' && 'trusted-main' || "
        "format('{0}-{1}', github.event_name, "
        "github.event.pull_request.number || github.run_id) }}",
        "cancel-in-progress: false",
    )
    for marker in required_workflow:
        if marker not in active_workflow:
            errors.append(f"{WORKFLOW}: missing required marker {marker!r}")
    global_permissions = _permission_map(
        _indented_block(active_workflow, "permissions:", 2), 2
    )
    if global_permissions != {"contents": "read"}:
        errors.append(f"{WORKFLOW}: global permissions must be contents: read only")
    if "    permissions:" in native_job:
        errors.append(f"{WORKFLOW}: native-storage job must inherit read-only permissions")
    if reporter_job is None:
        errors.append(f"{WORKFLOW}: report-compatibility job is missing")
    else:
        required_reporter_condition = (
            "    if: >-\n"
            "      ${{ always() && github.event_name != 'pull_request' &&\n"
            "          github.ref == 'refs/heads/main' }}\n"
        )
        if required_reporter_condition not in reporter_job:
            errors.append(
                f"{WORKFLOW}: reporter job must use always() outside pull requests and "
                "must restrict every issue-writing run to refs/heads/main"
            )
        reporter_permissions = _permission_map(
            _indented_block(reporter_job, "    permissions:", 6), 6
        )
        if reporter_permissions != {"contents": "read", "issues": "write"}:
            errors.append(
                f"{WORKFLOW}: reporter permissions must be contents: read and issues: write only"
            )
        for marker in (
            "needs: [native-storage]",
            "LINUX_COMPAT_RESULT: ${{ needs.native-storage.result }}",
            "id: reporter-tests",
            "id: compatibility-report",
            "if: ${{ always() }}",
            "node .github/scripts/linux-native-storage-issue.test.js",
            "actions/github-script@v9",
            "result: process.env.LINUX_COMPAT_RESULT",
            "if: ${{ failure() }}",
            "<!-- wobbegong:linux-compatibility-reporter-health:v1 -->",
            "The bounded Linux compatibility issue reporter failed.",
            "This health issue intentionally contains no logs",
            "Array.isArray(response?.data)",
            "matches.slice(1)",
        ):
            if marker not in reporter_job:
                errors.append(f"{WORKFLOW}: reporter job missing {marker!r}")
        if "continue-on-error:" in reporter_job:
            errors.append(f"{WORKFLOW}: reporter failures must remain visible")
    write_permissions = re.findall(
        r"(?m)^\s+([a-zA-Z0-9_-]+):\s*write\s*$", active_workflow
    )
    if write_permissions != ["issues"]:
        errors.append(f"{WORKFLOW}: issues is the only permitted write scope")
    for forbidden in ("pull_request_target:", "contents: write", "actions: write"):
        if forbidden in active_workflow:
            errors.append(f"{WORKFLOW}: forbidden permission/trigger {forbidden!r}")

    # Follow the current caller/helper boundary. These source guards supplement
    # native owner-rotation tests; they do not establish runtime authority.
    encrypted_markers = (
        (backend, "mod owner_service;"),
        (backend, "let session = owner_service::encrypted().await?;"),
        (backend, "let service = session.service();"),
        (backend, "session.validate().await?;"),
        (owner_service, "let service = Service::encrypted_for_owner(&connection, owner.clone())"),
        (owner_service, "let current = broker"),
        (owner_service, ".get_name_owner(name.into())"),
        (owner_service, "if current != owner || connection.is_closed() {\n"
                        "        return Err(unavailable());\n    }"),
        (owner_service, "if self.connection.is_closed() || owner != self.owner {\n"
                        "            return Err(unavailable());\n        }"),
    )
    missing_encryption = any(
        re.search(r"(?m)^\s*" + re.escape(marker) + r"\s*$", source) is None
        for source, marker in encrypted_markers
    )
    fallback = re.search(
        r"Service\s*::\s*(?:new|plain|unencrypted|encrypted)\s*\(",
        backend + "\n" + owner_service,
    )
    if missing_encryption or fallback:
        errors.append(
            f"{BACKEND}, {OWNER_SERVICE}: must require an encrypted Secret Service "
            "session bound to its validated owner without fallback"
        )
    for gate in FALSE_GATES:
        if f"pub const {gate}: bool = false;" not in public_api:
            errors.append(f"{PUBLIC_API}: closed gate missing: {gate}")
    try:
        endpoint_document = tomllib.loads(endpoint_manifest)
    except tomllib.TOMLDecodeError as error:
        errors.append(f"{ENDPOINT_MANIFEST}: invalid TOML: {error}")
        endpoint_document = {}
    endpoint_features = endpoint_document.get("features", {})
    if endpoint_features.get("default") != []:
        errors.append(
            f"{ENDPOINT_MANIFEST}: integration evidence must be absent from default features"
        )
    if endpoint_features.get("native-linux-integration-evidence") != EXPECTED_NATIVE_FEATURE:
        errors.append(
            f"{ENDPOINT_MANIFEST}: native Linux evidence feature must stay explicit and nondefault"
        )
    linux_target = endpoint_document.get("target", {}).get('cfg(target_os = "linux")', {})
    linux_dependencies = linux_target.get("dependencies", {})
    root_dependencies = endpoint_document.get("dependencies", {})
    repository_dependency = root_dependencies.get("wobbegong-secure-repository-linux")
    aliases = []
    duplicate_targets = []
    for table_name, dependencies in (("root", root_dependencies), *[
        (target, spec.get("dependencies", {}))
        for target, spec in endpoint_document.get("target", {}).items()
        if isinstance(spec, dict)
    ]):
        for name, spec in dependencies.items():
            if isinstance(spec, dict) and spec.get("package") in NATIVE_DEPENDENCY_NAMES:
                aliases.append(f"{table_name}:{name}")
            if name in NATIVE_DEPENDENCY_NAMES:
                expected_table = (
                    "root" if name == "wobbegong-secure-repository-linux"
                    else 'cfg(target_os = "linux")'
                )
                if table_name != expected_table:
                    duplicate_targets.append(f"{table_name}:{name}")
    if (
        repository_dependency != EXPECTED_NATIVE_REPOSITORY_DEPENDENCY
        or any(root_dependencies.get(name) is not None for name in EXPECTED_NATIVE_DEPENDENCIES)
        or duplicate_targets
        or aliases
        or any(linux_dependencies.get(name) != expected
               for name, expected in EXPECTED_NATIVE_DEPENDENCIES.items())
    ):
        errors.append(
            f"{ENDPOINT_MANIFEST}: native Linux dependencies must be exact, Linux-only and optional"
        )
    for gate in ENDPOINT_FALSE_GATES:
        if f"pub const {gate}: bool = false;" not in endpoint_evidence:
            errors.append(f"{ENDPOINT_EVIDENCE}: closed gate missing: {gate}")
    for gate in RECOVERY_DELETE_FALSE_GATES:
        if f"pub const {gate}: bool = false;" not in recovery_delete_evidence:
            errors.append(f"{RECOVERY_DELETE_EVIDENCE}: closed gate missing: {gate}")
    for marker in (
        "pub async fn register_recovery_offer_v1_native",
        "pub async fn prepare_registered_recovery_export_v1_native",
        "pub async fn import_registered_recovery_transfer_v1_native",
        "async fn native_registered_recovery_schemas_19_to_22_survive_restart_and_owned_delete",
        'std::env::var_os("WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST")',
    ):
        if marker not in recovery_delete_evidence:
            errors.append(
                f"{RECOVERY_DELETE_EVIDENCE}: registered native recovery evidence missing {marker!r}"
            )

    required_issue_markers = (
        "<!-- wobbegong:linux-secure-dm-storage-ci:v1 -->",
        "<!-- wobbegong:linux-native-storage-ci:v1 -->",
        '["failure", "cancelled", "skipped", "success"].includes(result)',
        'AUTOMATION_LABEL = "wobbegong-ci:linux-compatibility"',
        'WRITE_EVENTS = new Set(["push", "schedule", "workflow_dispatch"])',
        'context?.ref === "refs/heads/main"',
        "isAuthorizedWriteContext(context)",
        "MAX_MATCHING_ISSUES = 100",
        "MAX_ISSUE_BODY_CHARS = 2048",
        "linux_reporter.issue_body_bound",
        "linux_reporter.invalid_issue_list",
        "issues.getLabel(",
        "issues.createLabel(",
        "labels: [AUTOMATION_LABEL]",
        "issues.listForRepo(",
        "state: \"open\"",
        "labels: AUTOMATION_LABEL",
        "per_page: MAX_MATCHING_ISSUES",
        "page: 1",
        "issue.pull_request",
        "issues.create(",
        "issues.update(",
        "issues.createComment(",
        "The issue intentionally omits logs",
        "WB-END-*",
        "canonical identity/recovery wire + independent structural decoders",
        "registered schema-19–22 selected-history recovery/restart",
        "cooperative owned deletion",
        "native structured repository restart",
        "REPORTER_HEALTH_MARKER",
        "resolveReporterHealthIssues",
    )
    for marker in required_issue_markers:
        if marker not in issue_script:
            errors.append(f"{ISSUE_SCRIPT}: missing required marker {marker!r}")
    forbidden_issue_sources = (
        "actions.downloadArtifact",
        "actions.listJobsForWorkflowRun",
        "actions.downloadJobLogsForWorkflowRun",
        "fs.readFile",
        "process.env.GITHUB_TOKEN",
        "github.paginate",
    )
    for marker in forbidden_issue_sources:
        if marker in issue_script:
            errors.append(f"{ISSUE_SCRIPT}: must not ingest raw CI data via {marker!r}")
    for scenario in (
        'action: "created"',
        'action: "updated"',
        'action: "closed"',
        "const cancelled =",
        "const skipped =",
        "const forged =",
        "const hostileBody =",
        "const labelRace =",
        "const invalidList =",
        "const reporterRecovery =",
        "const unauthorizedContext of",
    ):
        if scenario not in issue_test:
            errors.append(f"{ISSUE_TEST}: missing {scenario!r} regression scenario")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    arguments = parser.parse_args(argv)
    errors = validate(arguments.root.resolve())
    if errors:
        for error in errors:
            print(f"linux-native-storage error: {error}", file=sys.stderr)
        return 1
    print("Linux native-storage workflow boundary: valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
