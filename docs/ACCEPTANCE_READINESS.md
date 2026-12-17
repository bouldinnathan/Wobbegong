# Acceptance readiness — 2026-10-18

Qualified independent review is required before production encryption and remote
sending can be enabled. Inviting friends does not waive applicable security
reviews. Disposable VM development can continue behind the existing closed
gates. This is an internal readiness assessment, not independent acceptance or
a release decision.

The recent test-runner and build-profile changes can be used for routine
engineering checks. No separate external cryptographic approval requirement
was found for those tooling changes alone. They do not establish native workflow,
human-testing or production acceptance.

## Existing requirements and remaining work

| Scope | Evidence available | Still required for acceptance |
| --- | --- | --- |
| Test build profiles | Messaging-core's 33 tests and two overflow/debug-assertion probes pass in each of `test`, `test-fast` and `release`: 105 executions. Release profile bytes and non-profile manifest data were preserved. | Representative cold/repeated build measurements before claiming a general speedup. Keep native deadline/performance campaigns on their declared optimized profile; `test-fast` has no such acceptance. |
| Native encrypted messaging / A1 | Component and historical campaign evidence exists. The current exact-source native work is owned by the separate registry-namespace task. | Complete the joined [A1 workflow](PRIVATE_ALPHA_PLAN.md#a1-first-vm-milestone-acceptance-checklist) on the exact candidate, including two accounts, actual compose/send/history, restart, adversarial refusal and terminal cleanup. Do not substitute a historical artifact or an environment-returning native test. |
| Human testing / A2 | The maintained private-alpha checklist defines the admission requirements. | Working reviewed encrypted backup/restore, verified simple invites, per-person/per-build testing permission and the remaining [A2 requirements](PRIVATE_ALPHA_PLAN.md#a2-additional-requirements-before-human-testing). Existing endpoint/path/account/recovery and release reviews still apply. |
| Cryptography and protocol composition | Local adversarial tests, published vectors and separate backend checks provide useful evidence. | A qualified independent evaluator must review the declared exact scope and produce findings, remediation/retest evidence and an independence disclosure. Internal agent review does not satisfy this requirement. |
| Interoperability | [Olm](OLM_INTEROP_EVIDENCE.md) and [HPKE](PATH_HPKE_INTEROP_EVIDENCE.md) checks use separate implementations. Project-authored framing, fixtures and expectations are disclosed. | The independently produced interoperability report required by the review handoff, with shared implementation/fixture/oracle/dependency use disclosed. A second library alone is not an independent evaluator. |
| Recovery author attribution | A separate device-bound history foundation exists alongside the legacy format. | Resolve [legacy endpoint/recovery callers and historical trust/migration](security-review/RECOVERY_AUTHOR_ATTRIBUTION.md). Do not silently reinterpret old histories or count reproduction of the legacy attack as a security pass. |
| Linux storage, desktop and dependencies | Native component reports and bounded review-source tooling exist. | Current applicable storage/dependency failure cuts; actual graphical lock/idle/suspend evidence in the intended launch context; reviewed exact dependency manifests, SBOM/provenance, advisories, unsafe inventory and release artifacts. Physical key/data separation remains an unresolved claim. |

These requirements come from [ADR 0014's promotion gates](adrs/0014-cryptographic-suite-and-key-lifecycle.md#consequences-and-promotion-gates)
and the existing [review scope, independence and findings procedure](SECURITY_REVIEW_PACKET.md#findings-and-closure).
Group/media reviews apply when those milestones are proposed. The broader
platform/different-kernel backlog is advisory under the existing handoff; this
assessment adds no new release requirement.

## Work completed by this assessment

Evidence is retained in `target/acceptance-readiness-20261018/`:

- All 181 security-review packet regression tests pass.
- The bounded source-list preflight accepts all 1,241 listed sources within
  the existing 32 MiB limit. None of the 964 checked
  workspace build inputs is absent, and two content observations agree.
  Git preflight accepts the current base revision with an explicitly dirty
  worktree. These observations are not an immutable review packet.
- A stale secure-foundation allowlist was traced to the existing Linux-only
  test dependency on `rustix/thread`, used by the separate namespace probe.
  The isolated correction passes all 128 foundation regression tests and
  validates the live checkout. Added adversarial cases still reject production
  exposure, missing/reordered/duplicate test features and unrelated additions.
  No dependency or production feature is changed.
- The exact two-file correction from `foundation-correction.patch` is now
  integrated after endpoint build 81217 completed and its captured inputs and
  artifact archive were verified. All 128 live foundation regressions and the
  live foundation validator pass. The guest regression retains the separately
  identified pre-correction endpoint artifact; no Rust input changed. Results
  are in `integrated-foundation-tests.log` and `integrated-verification.json`.
- Both legacy recovery reproductions and all 15 separate device-bound
  adversarial checks pass, as recorded in `identity-boundary-checks.json`.
  A passing legacy reproduction confirms the limitation; it does not close
  the finding.

The earlier profile evidence remains in
`target/test-build-profiles-20261018/verification.json`. It is small functional
verification, not a representative compile-speed benchmark. No acceptance
checkbox, review flag, production gate, native deadline or active campaign was
changed by this assessment.

## Concrete handoff to an independent evaluator

1. Select the candidate and declared Linux launch scope after its applicable
   native campaigns finish. Freeze cooperating source writers, integrate any
   accepted staged correction and retain source/build/dependency identities.
2. Create and verify a fresh private source packet using the existing
   [packet commands and safeguards](SECURITY_REVIEW_PACKET.md#commands-for-a-reviewed-source-snapshot).
   Keep build output outside the packet. A packet digest proves consistency,
   not review approval. No packet was exported from the currently active tree.
3. Supply exact commands, toolchain/target/features, artifact hashes, applicable
   native completion records, failures/ignored/skipped cases, dependency
   inventories and the open recovery finding. Distinguish historical evidence
   from evidence for this candidate.
4. Obtain a qualified evaluator's identity, relevant scope and disclosure of
   personal/project/employment/financial conflicts, shared code, fixtures,
   dependencies, generated code, oracles and tools. The current owner/assistant
   arrangement does not supply the required independence. No evaluator was
   contacted and no qualifying report was identified in the maintained records
   examined for this assessment.
5. Use the existing [finding record](SECURITY_REVIEW_PACKET.md#findings-and-closure)
   for each issue. Complete remediation and exact-revision retests; record
   exclusions, unresolved limitations and reviewer disposition. The required
   interoperability report and native graphical/storage/dependency evidence
   remain distinct parts of the handoff.
6. Record any resulting authorized admission/release decision through the
   existing primary process. An evaluator's report alone grants no production
   authority. A1/A2 evidence and applicable licensing/testing permissions must
   also be satisfied for the proposed build.

The remaining qualified review cannot be replaced with additional internal
tests or an assistant signing its own work. Implementation and review
preparation can continue without claiming that acceptance has occurred.
