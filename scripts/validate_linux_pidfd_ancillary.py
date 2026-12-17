#!/usr/bin/env python3
"""Deterministically validate the isolated Linux pidfd ancillary boundary."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "third_party/wobbegong-linux-pidfd-ancillary-0.1.0"
HARNESS = ROOT / "testing/pidfd_ancillary"
DESIGN = ROOT / "target/step06-graphical-launch-safe-pidfd-ancillary-design-daybreak-20261112/safe-pidfd-ancillary-design-v1.json"
EXPECTED_DESIGN_SHA = "70bfd73a1d68c14e6a432508bcac0cfa3f3c69c7ac932dfb3df60bf250c0f5be"
EXPECTED_AUTHORITY_SHA = "8546ae27c27275780dfbb7bb23a002a7a79452ac233d495a7b29c40ee9624ac3"
EXPECTED_ADMISSION_SHA = "e60bdc61f5206ab38d86cdcf691b181f3f74eb563f051c9d98711403a2a8d820"
EXPECTED_LICENSE_RECONCILIATION_SHA = "3fd87c5dc7d78a8f36367e090da2d40c00bee7e4fd2aae7d0d0dae3b4c50e16f"
EXPECTED_BASE_COMMIT = "a6bab27756818ae65b068ce06aaaaecd9973d614"
EXPECTED_BASE_CARGO_SHA = "efaaeb6b83496038ffa4a33fde31b6049c45e3fc4624ed9d08dd1c66a192c14e"
EXPECTED_DENY_SHA = "1a1ddeb80e02532977c0146f739765f3b6f8d1218ab62dee61d9876a45139b19"

NEW_SOURCE_FILES = [
    "scripts/test_linux_pidfd_ancillary.py",
    "scripts/validate_linux_pidfd_ancillary.py",
    "testing/pidfd_ancillary/Cargo.lock",
    "testing/pidfd_ancillary/Cargo.toml",
    "testing/pidfd_ancillary/README.md",
    "testing/pidfd_ancillary/src/main.rs",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/Cargo.lock",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/Cargo.toml",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/PROVENANCE.json",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/README.md",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/lib.rs",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/sys.rs",
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    return digest(path.read_bytes())


def git_bytes(spec: str) -> bytes:
    return subprocess.check_output(["git", "show", spec], cwd=ROOT, stderr=subprocess.DEVNULL)


def packages(lock_path: Path) -> dict[str, list[dict[str, object]]]:
    parsed = tomllib.loads(lock_path.read_text())
    result: dict[str, list[dict[str, object]]] = {}
    for package in parsed.get("package", []):
        result.setdefault(package["name"], []).append(package)
    return result


def main() -> int:
    errors: list[str] = []
    checks = 0

    def check(condition: bool, label: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            errors.append(label)

    check(DESIGN.is_file(), "frozen design missing")
    if DESIGN.is_file():
        check(file_digest(DESIGN) == EXPECTED_DESIGN_SHA, "frozen design hash changed")
        design = json.loads(DESIGN.read_bytes())
        check(
            design.get("standard_qualification_handoff", {}).get("task_id")
            == "STEP-06.dependency-remediation.graphical-safe-pidfd-ancillary-qualification",
            "frozen handoff task mismatch",
        )
    else:
        design = {}

    fixed = {
        "target/step06-graphical-launch-authority-design-daybreak-20261112/graphical-launch-authority-contract-v1.json": EXPECTED_AUTHORITY_SHA,
        "target/step06-graphical-launch-source-admission-20261112/source-ownership-admission-v1.json": EXPECTED_ADMISSION_SHA,
        "target/step06-graphical-launch-safe-pidfd-license-policy-reconciliation-daybreak-20261112/license-policy-reconciliation-v1.json": EXPECTED_LICENSE_RECONCILIATION_SHA,
    }
    for relative, expected in fixed.items():
        path = ROOT / relative
        check(path.is_file(), f"fixed input missing: {relative}")
        if path.is_file():
            check(file_digest(path) == expected, f"fixed input changed: {relative}")
    check(
        digest(git_bytes(f"{EXPECTED_BASE_COMMIT}:Cargo.toml")) == EXPECTED_BASE_CARGO_SHA,
        "Git-pinned base Cargo.toml changed",
    )
    base_is_ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", EXPECTED_BASE_COMMIT, "HEAD"],
        cwd=ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0
    check(base_is_ancestor, "Git-pinned base commit is not an ancestor of HEAD")
    check(file_digest(ROOT / "deny.toml") == EXPECTED_DENY_SHA, "deny policy changed")

    required_package_files = [
        "Cargo.lock",
        "Cargo.toml",
        "PROVENANCE.json",
        "README.md",
        "src/lib.rs",
        "src/sys.rs",
    ]
    for relative in required_package_files:
        check((PACKAGE / relative).is_file(), f"package file missing: {relative}")
    for relative in ("Cargo.lock", "Cargo.toml", "README.md", "src/main.rs"):
        check((HARNESS / relative).is_file(), f"harness file missing: {relative}")

    package_manifest = tomllib.loads((PACKAGE / "Cargo.toml").read_text())
    package = package_manifest.get("package", {})
    check(package.get("name") == "wobbegong-linux-pidfd-ancillary", "package name mismatch")
    check(package.get("version") == "0.1.0", "package version mismatch")
    check(package.get("rust-version") == "1.91", "package Rust floor mismatch")
    check("license" not in package, "repository-original package asserts an outbound license")
    check(package.get("publish") is False, "package is publishable")
    libc_dependency = package_manifest.get("dependencies", {}).get("libc", {})
    check(libc_dependency.get("version") == "=0.2.183", "libc is not exact-pinned")
    check(libc_dependency.get("default-features") is False, "libc default features enabled")
    rust_lints = package_manifest.get("lints", {}).get("rust", {})
    check(rust_lints.get("unsafe_code") == "deny", "crate-wide unsafe denial missing")
    check(rust_lints.get("unsafe_op_in_unsafe_fn") == "deny", "unsafe-op denial missing")

    root_manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    excludes = root_manifest.get("workspace", {}).get("exclude", [])
    check("third_party/wobbegong-linux-pidfd-ancillary-0.1.0" in excludes, "boundary not excluded")
    check("testing/pidfd_ancillary" in excludes, "harness not excluded")
    check(
        root_manifest.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code")
        == "forbid",
        "workspace unsafe forbid changed",
    )

    endpoint_manifest = tomllib.loads((ROOT / "crates/secure-endpoint/Cargo.toml").read_text())
    endpoint_features = endpoint_manifest.get("features", {})
    feature = "native-linux-graphical-launch-authority-evidence"
    check(endpoint_features.get("default") == [], "secure-endpoint default features changed")
    check(endpoint_features.get(feature) == ["dep:wobbegong-linux-pidfd-ancillary"], "optional feature mismatch")
    check(
        all(feature not in values for name, values in endpoint_features.items() if name != feature),
        "graphical ancillary feature enabled transitively",
    )
    linux_dependencies = endpoint_manifest.get("target", {}).get('cfg(target_os = "linux")', {}).get("dependencies", {})
    endpoint_dependency = linux_dependencies.get("wobbegong-linux-pidfd-ancillary", {})
    check(endpoint_dependency.get("optional") is True, "endpoint dependency is not optional")
    check(endpoint_dependency.get("default-features") is False, "endpoint dependency default features enabled")
    check(endpoint_dependency.get("version") == "=0.1.0", "endpoint dependency version mismatch")
    check(
        endpoint_dependency.get("path") == "../../third_party/wobbegong-linux-pidfd-ancillary-0.1.0",
        "endpoint dependency path mismatch",
    )
    root_packages = packages(ROOT / "Cargo.lock")
    local_rows = root_packages.get("wobbegong-linux-pidfd-ancillary", [])
    check(len(local_rows) == 1 and local_rows[0].get("version") == "0.1.0", "root lock local package mismatch")
    check(local_rows and local_rows[0].get("dependencies") == ["libc"], "root lock local dependency mismatch")
    check(any(row.get("version") == "0.2.183" for row in root_packages.get("libc", [])), "root lock libc pin missing")
    for lock in (PACKAGE / "Cargo.lock", HARNESS / "Cargo.lock"):
        local = packages(lock)
        check(any(row.get("version") == "0.2.183" for row in local.get("libc", [])), f"standalone lock libc mismatch: {lock}")

    public_source = (PACKAGE / "src/lib.rs").read_text()
    sys_source = (PACKAGE / "src/sys.rs").read_text()
    harness_source = (HARNESS / "src/main.rs").read_text()
    runner_source = (ROOT / "scripts/test_linux_pidfd_ancillary.py").read_text()
    for token in ("RawFd", "IntoRawFd", "FromRawFd", "as_raw_fd", "pub unsafe", "sendmsg", "pidfd_open"):
        check(token not in public_source, f"public source exposes forbidden token: {token}")
    check("#![deny(unsafe_code)]" in public_source, "public crate unsafe denial missing")
    check("mod sys;" in public_source and "pub mod sys" not in public_source, "sys module is not private")
    check("#![forbid(unsafe_code)]" in harness_source, "harness unsafe forbid missing")

    rust_sources = list(PACKAGE.rglob("*.rs")) + list(HARNESS.rglob("*.rs"))
    unsafe_blocks: dict[str, int] = {}
    local_allows: list[str] = []
    for source in rust_sources:
        text = source.read_text()
        count = len(re.findall(r"\bunsafe\s*\{", text))
        if count:
            unsafe_blocks[str(source.relative_to(ROOT))] = count
        if "#![allow(unsafe_code)]" in text:
            local_allows.append(str(source.relative_to(ROOT)))
    check(list(unsafe_blocks) == ["third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/sys.rs"], "unsafe block escaped sys module")
    check(local_allows == ["third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/sys.rs"], "unsafe allow inventory mismatch")
    check(sys_source.count("// SAFETY:") >= sum(unsafe_blocks.values()), "unsafe block lacks SAFETY invariant")

    for required in (
        "libc::SO_PASSPIDFD",
        "libc::SO_PEERPIDFD",
        "const SCM_PIDFD: libc::c_int = 4",
        "const SCM_MAX_FD: usize = 253",
        "libc::MSG_CMSG_CLOEXEC",
        "raw >= 0",
        "raw_credentials.pid <= 0",
        "OwnedFd::from_raw_fd",
        "SCM_RIGHTS",
        "MSG_CTRUNC",
        "MSG_TRUNC",
        "FD_CLOEXEC",
    ):
        check(required in sys_source, f"required ABI/control invariant missing: {required}")
    check("SO_PASSPIDFD: libc::c_int = 76" not in sys_source, "socket option hard-coded")
    check("Vec<OwnedGuard" not in sys_source, "post-recv owned guards allocate")
    check("object_bytes" not in sys_source, "generic object-representation test helper remains")
    check("read_unaligned<T" not in sys_source, "safe generic unaligned reader remains")
    check("std::ptr::read_unaligned" not in sys_source, "typed unaligned read remains")

    for test_name in (
        "valid_messages_are_accepted_in_both_orders",
        "negative_pidfd_is_never_adopted",
        "descriptor_zero_reaches_the_adopter",
        "native_kernel_pidfd_at_descriptor_zero_is_owned",
        "maximum_rights_are_drained_exactly_once",
        "truncation_flags_are_checked_after_descriptor_drain",
        "arbitrary_parser_fuzz_balances_every_adopted_guard",
        "structured_mixed_control_fuzz_has_exact_ownership_oracle",
        "successful_model_transfer_is_recorded_once",
        "structured_control_fuzz_restores_fd_census",
        "native_unknown_cmsg_is_refused_by_kernel_or_receiver",
        "native_small_control_ctrunc_closes_installed_descriptors",
        "native_eintr_is_observed_and_retried",
        "every_control_refusal_restores_the_exact_fd_census",
        "misaligned_start_storage_is_parsed_without_typed_dereference",
        "checked_arithmetic_overflow_refuses_after_descriptor_drain",
    ):
        check(test_name in sys_source, f"model test missing: {test_name}")
    for native_control in (
        "happy_path_and_peer_pidfd",
        "invalid_socket_refusal_restores_fd_count",
        "would_block_is_non_authoritative",
        "payload_truncation_restores_fd_count",
        "rights_refusal_restores_fd_count(253, true)",
        "forwarded_sender_and_exit_are_bound_to_actual_process",
        "concurrent_exec_rights_census",
        "targeted_short_payload_is_not_preconsumed",
        "forwarding_before_consume_distinguishes_peer_and_sender",
        "fd_inventory_child",
        "cross_pid_namespace_invisible_sender_is_refused",
        "pid_reuse_orchestrator",
        "native-pid-reuse",
        "negative_pidfd_child",
    ):
        check(native_control in harness_source, f"native control missing: {native_control}")

    for runner_control in (
        "start_new_session=True",
        "PR_SET_CHILD_SUBREAPER",
        "os.killpg",
        "os.waitpid(-group",
        "group_empty_verified",
        "timeout_group_identity_verified",
        "redact_output_line",
        "redaction_probe",
        "compiler_identity",
        "kernel_release",
        "command_timeouts_seconds",
        "timeout_cleanup_probe",
    ):
        check(runner_control in runner_source, f"runner control missing: {runner_control}")
    for forbidden_retained in (
        "native-pidns-credential: pid=",
        "native-pid-reuse: stale_pid=",
        "native-ctrunc: observed flags=",
        "post-exec descriptor inheritance detected:",
    ):
        check(forbidden_retained not in harness_source + sys_source, f"unredacted marker remains: {forbidden_retained}")

    source_list_path = ROOT / "docs/security-review/source-files.v1.json"
    source_list = json.loads(source_list_path.read_bytes()).get("files", [])
    check(source_list == sorted(source_list), "security source list is not sorted")
    check(len(source_list) == len(set(source_list)), "security source list has duplicates")
    for relative in NEW_SOURCE_FILES:
        check(relative in source_list, f"new source absent from baseline: {relative}")
        check((ROOT / relative).is_file(), f"new source file absent: {relative}")
    for removed in (
        "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/LICENSE-APACHE",
        "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/LICENSE-MIT",
    ):
        check(not (ROOT / removed).exists(), f"deferred-policy license file remains: {removed}")
        check(removed not in source_list, f"removed license remains in source baseline: {removed}")
    provenance = json.loads((PACKAGE / "PROVENANCE.json").read_bytes())
    check(provenance.get("design", {}).get("sha256") == EXPECTED_DESIGN_SHA, "provenance design hash mismatch")
    check(provenance.get("dependency", {}).get("version") == "0.2.183", "provenance libc version mismatch")
    check(
        provenance.get("dependency", {}).get("upstream_license") == "MIT OR Apache-2.0",
        "libc upstream license provenance missing",
    )
    policy = provenance.get("repository_original_license_policy", {})
    check(policy.get("status") == "deferred-private", "deferred private license status missing")
    check(policy.get("public_license_selected") is False, "repository-original public license selected")
    check(policy.get("distribution_right_granted") is False, "repository-original distribution right claimed")
    check("licenses" not in provenance, "legacy repository-original license claim remains")
    package_readme = (PACKAGE / "README.md").read_text()
    check("No public license" in package_readme, "README deferred-license limitation missing")
    check("distribution right is granted" in package_readme, "README distribution limitation missing")
    check(provenance.get("authority") == "none; safe ownership and parsing boundary only", "provenance grants authority")

    owned_hashes = {}
    for relative in NEW_SOURCE_FILES:
        path = ROOT / relative
        if path.is_file():
            owned_hashes[relative] = file_digest(path)
    result = {
        "schema": "wobbegong.linux-pidfd-ancillary-validation.v1",
        "passed": not errors,
        "check_count": checks,
        "errors": errors,
        "design_sha256": file_digest(DESIGN) if DESIGN.is_file() else None,
        "unsafe_blocks": unsafe_blocks,
        "owned_source_sha256": owned_hashes,
        "unrelated_dirty_hunks_are_exact_commit_prerequisites": False,
        "workspace_supply_chain_acceptance": False,
        "runtime_security_alpha_production_release_admission": False,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
