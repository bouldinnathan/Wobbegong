from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.validate_linux_native_storage_workflow import (
    BACKEND,
    ENDPOINT_EVIDENCE,
    ENDPOINT_MANIFEST,
    ISSUE_SCRIPT,
    ISSUE_TEST,
    OWNER_SERVICE,
    PUBLIC_API,
    RECOVERY_DELETE_EVIDENCE,
    WORKFLOW,
    validate,
)


class LinuxNativeStorageWorkflowValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        repository_root = Path(__file__).resolve().parents[1]
        for relative in (
            WORKFLOW,
            ISSUE_SCRIPT,
            ISSUE_TEST,
            BACKEND,
            OWNER_SERVICE,
            PUBLIC_API,
            ENDPOINT_MANIFEST,
            ENDPOINT_EVIDENCE,
            RECOVERY_DELETE_EVIDENCE,
        ):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                (repository_root / relative).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

    def replace(self, relative: Path, old: str, new: str) -> None:
        path = self.root / relative
        source = path.read_text(encoding="utf-8")
        self.assertIn(old, source)
        path.write_text(source.replace(old, new, 1), encoding="utf-8")

    def replace_last(self, relative: Path, old: str, new: str) -> None:
        path = self.root / relative
        source = path.read_text(encoding="utf-8")
        self.assertIn(old, source)
        prefix, suffix = source.rsplit(old, 1)
        path.write_text(prefix + new + suffix, encoding="utf-8")

    def test_repository_boundary_passes(self) -> None:
        self.assertEqual(validate(self.root), [])

    def test_custody_cannot_use_fixture_or_be_conditional(self) -> None:
        self.replace(WORKFLOW, "run: python3 scripts/run_native_custody_tests.py", "run: python3 scripts/run_native_custody_tests.py --fixture")
        self.assertTrue(any("custody step" in value for value in validate(self.root)))

    def test_custody_step_cannot_be_skipped(self) -> None:
        self.replace(WORKFLOW, "      - name: Custodied first-device lifecycle in isolated native keyring\n", "      - name: Custodied first-device lifecycle in isolated native keyring\n        if: false\n")
        self.assertTrue(any("custody step" in value for value in validate(self.root)))

    def test_custody_harness_changes_trigger_both_events(self) -> None:
        self.replace_last(WORKFLOW, '      - "scripts/run_native_custody_tests.py"\n', "")
        self.assertTrue(any("pull_request.paths" in value for value in validate(self.root)))

    def test_push_must_trigger_for_identity_wire_changes(self) -> None:
        self.replace(WORKFLOW, '      - "crates/secure-identity-wire/**"\n', "")
        self.assertTrue(any("push.paths" in item for item in validate(self.root)))

    def test_pull_request_must_trigger_for_identity_wire_validation_changes(self) -> None:
        self.replace_last(
            WORKFLOW,
            '      - "scripts/validate_secure_identity_wire.py"\n',
            "",
        )
        self.assertTrue(any("pull_request.paths" in item for item in validate(self.root)))

    def test_push_must_trigger_for_recovery_wire_changes(self) -> None:
        self.replace(WORKFLOW, '      - "crates/secure-recovery-wire/**"\n', "")
        self.assertTrue(any("push.paths" in item for item in validate(self.root)))

    def test_pull_request_must_trigger_for_recovery_wire_validation_changes(self) -> None:
        self.replace_last(
            WORKFLOW,
            '      - "scripts/validate_secure_recovery_wire.py"\n',
            "",
        )
        self.assertTrue(any("pull_request.paths" in item for item in validate(self.root)))

    def test_identity_wire_step_runs_on_every_linux_matrix_leg(self) -> None:
        self.replace(
            WORKFLOW,
            "          cargo test --locked -p wobbegong-secure-identity-wire\n",
            "",
        )
        self.assertTrue(any("identity/recovery wire step" in item for item in validate(self.root)))

    def test_recovery_wire_step_runs_on_every_linux_matrix_leg(self) -> None:
        self.replace(
            WORKFLOW,
            "          cargo test --locked -p wobbegong-secure-recovery-wire\n",
            "",
        )
        self.assertTrue(any("identity/recovery wire step" in item for item in validate(self.root)))

    def test_identity_wire_step_cannot_be_conditional(self) -> None:
        self.replace(
            WORKFLOW,
            "      - name: Identity and recovery wire with independent structural decoders\n",
            "      - name: Identity and recovery wire with independent structural decoders\n"
            "        if: matrix.id == 'ubuntu-24.04'\n",
        )
        self.assertTrue(any("each matrix leg" in item for item in validate(self.root)))

    def test_recovery_wire_structural_validator_is_required(self) -> None:
        self.replace(
            WORKFLOW,
            "          python3 scripts/validate_secure_recovery_wire.py\n",
            "",
        )
        self.assertTrue(any("identity/recovery wire step" in item for item in validate(self.root)))

    def test_identity_wire_validator_runtime_is_installed(self) -> None:
        self.replace(WORKFLOW, "make perl pkgconf-pkg-config python3", "make perl pkgconf-pkg-config")
        self.assertTrue(any("pkgconf-pkg-config python3" in item for item in validate(self.root)))

    def test_plain_secret_service_fallback_is_rejected(self) -> None:
        self.replace(BACKEND, "owner_service::encrypted()", "Service::new()")
        self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_owner_helper_cannot_use_unbound_or_plain_constructor(self) -> None:
        path = self.root / OWNER_SERVICE
        original = path.read_text(encoding="utf-8")
        for constructor in ("Service::new()", "Service::plain()", "Service::encrypted()"):
            with self.subTest(constructor=constructor):
                path.write_text(original.replace(
                    "Service::encrypted_for_owner(&connection, owner.clone())",
                    constructor, 1), encoding="utf-8")
                self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_owner_helper_is_required(self) -> None:
        (self.root / OWNER_SERVICE).unlink()
        self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_owner_recheck_cannot_be_removed_or_commented(self) -> None:
        path = self.root / OWNER_SERVICE
        original = path.read_text(encoding="utf-8")
        guard = "if current != owner || connection.is_closed() {"
        for replacement in ("if false {", "// " + guard + "\n    if false {"):
            with self.subTest(replacement=replacement):
                path.write_text(original.replace(guard, replacement, 1), encoding="utf-8")
                self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_collection_owner_validation_is_required(self) -> None:
        self.replace(BACKEND, "session.validate().await?;", "// session.validate().await?;")
        self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_changed_owner_must_return_failure(self) -> None:
        self.replace(OWNER_SERVICE, "return Err(unavailable());", "let _ = unavailable();")
        self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_retained_session_validation_must_check_owner(self) -> None:
        self.replace(OWNER_SERVICE,
                     "if self.connection.is_closed() || owner != self.owner {", "if false {")
        self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_additional_fallback_is_rejected_even_with_encrypted_constructor(self) -> None:
        path = self.root / OWNER_SERVICE
        path.write_text(path.read_text(encoding="utf-8") +
                        "\nfn bad_fallback() { Service :: new (); }\n", encoding="utf-8")
        self.assertTrue(any("encrypted Secret Service" in item for item in validate(self.root)))

    def test_production_gate_opening_is_rejected(self) -> None:
        self.replace(
            PUBLIC_API,
            "pub const PRODUCTION_UNLOCK_ENABLED: bool = false;",
            "pub const PRODUCTION_UNLOCK_ENABLED: bool = true;",
        )
        self.assertTrue(any("PRODUCTION_UNLOCK_ENABLED" in item for item in validate(self.root)))

    def test_endpoint_evidence_cannot_become_a_default_or_product_gate(self) -> None:
        self.replace(ENDPOINT_MANIFEST, "default = []", 'default = ["integration-evidence"]')
        self.assertTrue(any("default features" in item for item in validate(self.root)))
        self.replace(
            ENDPOINT_EVIDENCE,
            "pub const PRODUCTION_ATOMIC_DM_PREPARE_ENABLED: bool = false;",
            "pub const PRODUCTION_ATOMIC_DM_PREPARE_ENABLED: bool = true;",
        )
        self.assertTrue(
            any("PRODUCTION_ATOMIC_DM_PREPARE_ENABLED" in item for item in validate(self.root))
        )

    def test_recovery_delete_evidence_cannot_open_a_product_gate(self) -> None:
        self.replace(
            RECOVERY_DELETE_EVIDENCE,
            "pub const PRODUCTION_RECOVERY_ENABLED: bool = false;",
            "pub const PRODUCTION_RECOVERY_ENABLED: bool = true;",
        )
        self.assertTrue(any("PRODUCTION_RECOVERY_ENABLED" in item for item in validate(self.root)))

    def test_default_feature_comment_cannot_spoof_toml_validation(self) -> None:
        self.replace(
            ENDPOINT_MANIFEST,
            "default = []",
            'default = ["integration-evidence"] # default = []',
        )
        self.assertTrue(any("default features" in item for item in validate(self.root)))

    def test_missing_distribution_is_rejected(self) -> None:
        self.replace(WORKFLOW, "image: fedora:44", "image: fedora:latest")
        self.assertTrue(any("fedora:44" in item for item in validate(self.root)))

    def test_commented_distribution_marker_cannot_spoof_matrix(self) -> None:
        self.replace(
            WORKFLOW,
            "            image: fedora:44",
            "            image: fedora:latest\n            # image: fedora:44",
        )
        self.assertTrue(any("matrix entries" in item for item in validate(self.root)))

    def test_distribution_id_is_bound_to_its_image(self) -> None:
        self.replace(WORKFLOW, "- id: fedora-44", "- id: fedora-latest")
        self.assertTrue(any("matrix entries" in item for item in validate(self.root)))

    def test_distribution_family_is_bound_to_its_image(self) -> None:
        self.replace(
            WORKFLOW,
            "- id: fedora-44\n            image: fedora:44\n            family: fedora",
            "- id: fedora-44\n            image: fedora:44\n            family: debian",
        )
        self.assertTrue(any("matrix entries" in item for item in validate(self.root)))

    def test_extra_malformed_distribution_entry_is_rejected(self) -> None:
        self.replace(
            WORKFLOW,
            "          - id: fedora-44\n",
            "          - id: incomplete-extra\n            image: example:1\n"
            "          - id: fedora-44\n",
        )
        self.assertTrue(any("matrix entries" in item for item in validate(self.root)))

    def test_secret_service_memory_lock_capability_is_required(self) -> None:
        self.replace(WORKFLOW, "      options: --cap-add=IPC_LOCK\n", "")
        self.assertTrue(any("IPC_LOCK" in item for item in validate(self.root)))

    def test_native_matrix_rust_version_is_exact(self) -> None:
        self.replace(
            WORKFLOW,
            "      - uses: dtolnay/rust-toolchain@1.91.0\n",
            "      - uses: dtolnay/rust-toolchain@stable\n",
        )
        self.assertTrue(any("rust-toolchain@1.91.0" in item for item in validate(self.root)))

    def test_trusted_main_concurrency_isolated_from_pull_requests(self) -> None:
        self.replace(
            WORKFLOW,
            "  group: linux-secure-dm-storage-${{ github.repository }}-${{ "
            "github.ref == 'refs/heads/main' && 'trusted-main' || "
            "format('{0}-{1}', github.event_name, "
            "github.event.pull_request.number || github.run_id) }}\n",
            "  group: linux-secure-dm-storage-${{ github.repository }}\n",
        )
        self.assertTrue(any("trusted-main" in item for item in validate(self.root)))

    def test_trusted_main_concurrency_never_cancels_in_progress(self) -> None:
        self.replace(WORKFLOW, "  cancel-in-progress: false\n", "  cancel-in-progress: true\n")
        self.assertTrue(any("cancel-in-progress" in item for item in validate(self.root)))

    def test_reporter_issue_permission_is_required(self) -> None:
        self.replace(WORKFLOW, "      issues: write\n", "      issues: read\n")
        self.assertTrue(any("reporter permissions" in item for item in validate(self.root)))

    def test_reporter_rejects_any_additional_write_permission(self) -> None:
        self.replace(
            WORKFLOW,
            "      issues: write\n",
            "      issues: write\n      id-token: write\n",
        )
        self.assertTrue(any("permissions" in item for item in validate(self.root)))

    def test_reporter_job_requires_always_condition(self) -> None:
        self.replace(
            WORKFLOW,
            "${{ always() && github.event_name != 'pull_request' &&",
            "${{ success() && github.event_name != 'pull_request' &&",
        )
        self.assertTrue(any("always()" in item for item in validate(self.root)))

    def test_reporter_job_is_restricted_to_main_pushes(self) -> None:
        self.replace_last(
            WORKFLOW,
            "github.ref == 'refs/heads/main'",
            "github.ref != 'refs/heads/main'",
        )
        self.assertTrue(any("refs/heads/main" in item for item in validate(self.root)))

    def test_reporter_module_rechecks_main_branch_authorization(self) -> None:
        self.replace(
            ISSUE_SCRIPT,
            'context?.ref === "refs/heads/main"',
            'context?.ref !== "refs/heads/main"',
        )
        self.assertTrue(any("refs/heads/main" in item for item in validate(self.root)))

    def test_reporter_module_rechecks_allowed_events(self) -> None:
        self.replace(
            ISSUE_SCRIPT,
            'WRITE_EVENTS = new Set(["push", "schedule", "workflow_dispatch"])',
            'WRITE_EVENTS = new Set(["pull_request_target"])',
        )
        self.assertTrue(any("WRITE_EVENTS" in item for item in validate(self.root)))

    def test_primary_report_step_runs_after_reporter_test_failure(self) -> None:
        self.replace(WORKFLOW, "        if: ${{ always() }}\n", "")
        self.assertTrue(any("if: ${{ always() }}" in item for item in validate(self.root)))

    def test_reporter_health_fallback_requires_failure_condition(self) -> None:
        self.replace(WORKFLOW, "        if: ${{ failure() }}\n", "")
        self.assertTrue(any("if: ${{ failure() }}" in item for item in validate(self.root)))

    def test_reporter_health_fallback_bounds_api_results(self) -> None:
        self.replace(
            WORKFLOW,
            "Array.isArray(response?.data)",
            "Boolean(response?.data)",
        )
        self.assertTrue(any("Array.isArray(response?.data)" in item for item in validate(self.root)))

    def test_atomic_test_must_be_in_native_job_and_fail_the_leg(self) -> None:
        self.replace(
            WORKFLOW,
            "          cargo test --locked -p wobbegong-secure-endpoint\n",
            "          # cargo test --locked -p wobbegong-secure-endpoint\n",
        )
        self.assertTrue(any("atomic DM evidence step" in item for item in validate(self.root)))

    def test_atomic_test_cannot_continue_on_error(self) -> None:
        self.replace(
            WORKFLOW,
            "      - name: Atomic DM endpoint/repository evidence\n",
            "      - name: Atomic DM endpoint/repository evidence\n        continue-on-error: true\n",
        )
        self.assertTrue(any("must fail the matrix leg" in item for item in validate(self.root)))

    def test_native_structured_endpoint_command_cannot_be_removed_or_commented(self) -> None:
        self.replace(
            WORKFLOW,
            "          export WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST=1\n          cargo test --locked -p wobbegong-secure-repository-linux\n          cargo test --locked -p wobbegong-secure-endpoint \\\n",
            "          export WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST=1\n          cargo test --locked -p wobbegong-secure-repository-linux\n          # cargo test --locked -p wobbegong-secure-endpoint \\\n",
        )
        self.assertTrue(any("native structured endpoint" in item for item in validate(self.root)))

    def test_native_structured_endpoint_opt_in_is_required(self) -> None:
        self.replace(
            WORKFLOW,
            "          export WOBBEGONG_RUN_LINUX_STRUCTURED_ENDPOINT_TEST=1\n",
            "",
        )
        self.assertTrue(any("STRUCTURED_ENDPOINT_TEST" in item for item in validate(self.root)))

    def test_native_structured_endpoint_feature_is_explicit_and_nondefault(self) -> None:
        self.replace(
            ENDPOINT_MANIFEST,
            'native-linux-integration-evidence = [\n    "integration-evidence",\n    "dep:wobbegong-secure-repository-linux",\n    "dep:tokio",\n    "dep:zbus",\n    "dep:futures-util",\n]',
            'native-linux-integration-evidence = ["integration-evidence"]',
        )
        self.assertTrue(any("native Linux evidence feature" in item for item in validate(self.root)))

    def test_lifecycle_runtime_cannot_be_implicit_or_unpinned(self) -> None:
        manifest = self.root / ENDPOINT_MANIFEST
        original = manifest.read_text(encoding="utf-8")
        runtime = 'tokio = { version = "=1.54.1", default-features = false, features = ["macros", "rt", "sync", "time"], optional = true }'
        self.assertIn(runtime, original)
        for replacement in (
            runtime.replace('optional = true', 'optional = false'),
            runtime.replace('"=1.54.1"', '"1.54"'),
            runtime.replace('default-features = false', 'default-features = true'),
            runtime.replace('"sync", ', ''),
        ):
            with self.subTest(replacement=replacement):
                manifest.write_text(original.replace(runtime, replacement, 1), encoding="utf-8")
                self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_lifecycle_runtime_cannot_move_to_non_linux_target(self) -> None:
        self.replace(ENDPOINT_MANIFEST, "[target.'cfg(target_os = \"linux\")'.dependencies]", "[target.'cfg(target_os = \"windows\")'.dependencies]")
        self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_lifecycle_runtime_cannot_add_an_unconditional_or_aliased_edge(self) -> None:
        manifest = self.root / ENDPOINT_MANIFEST
        original = manifest.read_text(encoding="utf-8")
        for extra in (
            'tokio = { version = "=1.54.1" }',
            'another-runtime = { package = "tokio", version = "=1.54.1" }',
        ):
            with self.subTest(extra=extra):
                manifest.write_text(
                    original.replace("[dependencies]\n", f"[dependencies]\n{extra}\n", 1),
                    encoding="utf-8",
                )
                self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_native_logind_edges_are_pinned_optional_and_linux_only(self) -> None:
        manifest = self.root / ENDPOINT_MANIFEST
        original = manifest.read_text(encoding="utf-8")
        replacements = (
            ('zbus = { version = "=6.2.1", default-features = false, features = ["tokio", "proxy", "service", "object-manager", "tracing"], optional = true }',
             'zbus = { version = "5.19", default-features = false, features = ["tokio"], optional = true }'),
            ('futures-util = { version = "=0.3.34", default-features = false, features = ["std"], optional = true }',
             'futures-util = { version = "=0.3.34", default-features = true, features = ["std"], optional = true }'),
            ('zbus = { version = "=6.2.1", default-features = false, features = ["tokio", "proxy", "service", "object-manager", "tracing"], optional = true }',
             'zbus = { version = "=6.2.1", default-features = false, features = ["tokio", "proxy", "service", "object-manager", "tracing"], optional = false }'),
            ('futures-util = { version = "=0.3.34", default-features = false, features = ["std"], optional = true }',
             'futures-util = { version = "=0.3.34", default-features = false, features = ["std"], optional = false }'),
            ('zbus = { version = "=6.2.1", default-features = false, features = ["tokio", "proxy", "service", "object-manager", "tracing"], optional = true }',
             ''),
            ('futures-util = { version = "=0.3.34", default-features = false, features = ["std"], optional = true }',
             ''),
        )
        for old, new in replacements:
            with self.subTest(new=new):
                self.assertIn(old, original)
                manifest.write_text(original.replace(old, new, 1), encoding="utf-8")
                self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_native_logind_alias_is_rejected(self) -> None:
        manifest = self.root / ENDPOINT_MANIFEST
        original = manifest.read_text(encoding="utf-8")
        alias = 'native-zbus = { package = "zbus", version = "=6.2.1", optional = true }\n'
        manifest.write_text(original.replace("[dependencies]\n", f"[dependencies]\n{alias}", 1), encoding="utf-8")
        self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_native_logind_alias_in_other_target_is_rejected(self) -> None:
        manifest = self.root / ENDPOINT_MANIFEST
        original = manifest.read_text(encoding="utf-8")
        target = ('\n[target.\'cfg(target_os = "windows")\'.dependencies]\n'
                  'native-zbus = { package = "zbus", version = "=6.2.1", optional = true }\n')
        manifest.write_text(original + target, encoding="utf-8")
        self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_native_repository_cannot_duplicate_its_edge_in_linux_target(self) -> None:
        self.replace(
            ENDPOINT_MANIFEST,
            "[target.'cfg(target_os = \"linux\")'.dependencies]\n",
            "[target.'cfg(target_os = \"linux\")'.dependencies]\n"
            'wobbegong-secure-repository-linux = { path = "../secure-repository-linux", optional = true }\n',
        )
        self.assertTrue(any("native Linux dependencies" in item for item in validate(self.root)))

    def test_native_structured_endpoint_cannot_continue_on_error(self) -> None:
        self.replace(
            WORKFLOW,
            "      - name: SQLCipher 4, encrypted Secret Service, recovery, deletion, and restart integration\n",
            "      - name: SQLCipher 4, encrypted Secret Service, recovery, deletion, and restart integration\n        continue-on-error: true\n",
        )
        self.assertTrue(any("native structured endpoint step must fail" in item for item in validate(self.root)))

    def test_native_job_level_continue_on_error_is_rejected(self) -> None:
        self.replace(
            WORKFLOW,
            "    timeout-minutes: 35\n",
            "    timeout-minutes: 35\n    continue-on-error: true\n",
        )
        self.assertTrue(any("every step error" in item for item in validate(self.root)))

    def test_native_structured_endpoint_command_cannot_be_a_dead_branch(self) -> None:
        self.replace(
            WORKFLOW,
            "          cargo test --locked -p wobbegong-secure-endpoint \\\n",
            "          if false; then cargo test --locked -p wobbegong-secure-endpoint \\\n",
        )
        errors = validate(self.root)
        self.assertTrue(
            any("fail-open shell marker" in item or "unconditionally" in item for item in errors)
        )

    def test_native_recovery_delete_opt_in_cannot_be_removed(self) -> None:
        self.replace(
            WORKFLOW,
            "          export WOBBEGONG_RUN_LINUX_RECOVERY_DELETE_TEST=1\n",
            "",
        )
        self.assertTrue(any("RECOVERY_DELETE_TEST" in item for item in validate(self.root)))

    def test_native_recovery_delete_command_cannot_be_removed(self) -> None:
        self.replace(
            WORKFLOW,
            "            integration_evidence::recovery_delete::tests::native_recovery_and_owned_delete_survive_restart \\\n",
            "            integration_evidence::recovery_delete::tests::native_recovery_and_owned_delete_is_skipped \\\n",
        )
        self.assertTrue(any("native_recovery_and_owned_delete" in item for item in validate(self.root)))

    def test_native_registered_recovery_opt_in_cannot_be_removed(self) -> None:
        self.replace(
            WORKFLOW,
            "          export WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST=1\n",
            "",
        )
        self.assertTrue(any("REGISTERED_RECOVERY_TEST" in item for item in validate(self.root)))

    def test_native_registered_recovery_command_cannot_be_removed(self) -> None:
        self.replace(
            WORKFLOW,
            "            integration_evidence::recovery_delete::tests::native_registered_recovery_schemas_19_to_22_survive_restart_and_owned_delete \\\n",
            "            integration_evidence::recovery_delete::tests::native_registered_recovery_schemas_19_to_22_is_skipped \\\n",
        )
        self.assertTrue(any("native_registered_recovery" in item for item in validate(self.root)))

    def test_native_registered_recovery_source_test_is_required(self) -> None:
        self.replace(
            RECOVERY_DELETE_EVIDENCE,
            "async fn native_registered_recovery_schemas_19_to_22_survive_restart_and_owned_delete",
            "async fn native_registered_recovery_schemas_19_to_22_is_skipped",
        )
        self.assertTrue(any("registered native recovery evidence" in item for item in validate(self.root)))

    def test_native_registered_recovery_source_opt_in_is_required(self) -> None:
        self.replace(
            RECOVERY_DELETE_EVIDENCE,
            'std::env::var_os("WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST")',
            'std::env::var_os("WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_DISABLED")',
        )
        self.assertTrue(any("registered native recovery evidence" in item for item in validate(self.root)))

    def test_pull_request_target_is_rejected(self) -> None:
        self.replace(WORKFLOW, "  pull_request:\n", "  pull_request_target:\n")
        self.assertTrue(any("pull_request_target" in item for item in validate(self.root)))

    def test_raw_log_ingestion_is_rejected(self) -> None:
        path = self.root / ISSUE_SCRIPT
        path.write_text(
            path.read_text(encoding="utf-8")
            + "\n// actions.downloadJobLogsForWorkflowRun\n",
            encoding="utf-8",
        )
        self.assertTrue(any("raw CI data" in item for item in validate(self.root)))

    def test_reporter_names_registered_recovery_restart_boundary(self) -> None:
        self.replace(
            ISSUE_SCRIPT,
            "registered schema-19–22 selected-history recovery/restart",
            "selected-history recovery",
        )
        self.assertTrue(any("registered schema-19–22" in item for item in validate(self.root)))

    def test_unbounded_issue_pagination_is_rejected(self) -> None:
        self.replace(
            ISSUE_SCRIPT,
            "github.rest.issues.listForRepo({",
            "github.paginate(github.rest.issues.listForRepo, {",
        )
        self.assertTrue(any("github.paginate" in item for item in validate(self.root)))

    def test_skipped_reporter_regression_is_required(self) -> None:
        self.replace(ISSUE_TEST, "const skipped =", "const omitted =")
        self.assertTrue(any("const skipped =" in item for item in validate(self.root)))


if __name__ == "__main__":
    unittest.main()
