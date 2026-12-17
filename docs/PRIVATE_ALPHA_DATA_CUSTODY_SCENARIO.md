# Data-custody human scenario and admission sequence

This is a procedure for a future admitted human session. Preparing or reviewing
it does not execute TEST-A2.6, admit a tester or build, or complete A2.6. No human
session, credential entry, recovery, deletion or native/GTK test was performed
to prepare this document.

The original A2.6 acceptance and TEST-A2.6 expected result remain:

> Document persistent data, backup handling, explicit account deletion,
> remote-copy expiry and the limits of deletion/recovery before users rely on it.

The original TEST-A2.6 procedure remains:

> Execute the documented human-admission scenario; retain exact build,
> environment, review and permission scope.

Its context remains a private invited build, without implied public distribution
or independent review. The [tracker](PROJECT_TRACKER.md) controls work state and
acceptance. This document supplies no permission or authority decision.

## Ordering and unresolved decisions

Source review, procedure preparation and primary review may be recorded now.
They are preparation evidence only. A future human phase stays blocked wherever
its admission is unresolved; an operator must not infer an exception from this
procedure or substitute a document review for the original execution requirement.

| Decision | Exact unresolved issue | Required record before the affected phase |
| --- | --- | --- |
| D1: admission order | A2.4 depends on A2.6, while the existing desktop procedure requires applicable A2 work and exact-build permission before human build use. Whether a pre-use documentary review is an admissible phase of TEST-A2.6, and how runtime execution follows it, needs explicit resolution. | Primary/owner-reviewed ordering recorded in the canonical tracker, preserving the original test and permission requirements. This document removes no A2.4 dependency and chooses no interpretation. No human handoff or runtime exercise is admitted meanwhile. |
| D2: executable scope | The exact candidate needs admitted account, encrypted-DM, invitation, recovery, failure-state and environment evidence. A menu entry, synthetic model result or VM inventory is insufficient. | Exact candidate qualification and the permitted human actions, including the reviewed recovery clock/expiry profile and any retry/interruption scope. No default lifetime is selected here. |
| D3: account deletion | The custody handout discloses no accepted account-wide deletion workflow. A notice of unavailability is not a successful deletion exercise. | A reviewer disposition of that limitation against the original criterion. If an executable account-deletion action is required, its separately admitted workflow and explicit owner-confirmation scope must exist first. Otherwise the operational observation remains unrun; no deletion action is invented. |
| D4: remote expiry | No remote-copy/orphan expiry trigger, grace period, lifetime or deletion authority is selected. | An explicit scope disposition; any future enabled policy needs its own reviewed decision. Disclosure can be reviewed without claiming copies expire. Runtime expiry enforcement remains unrun until admitted. |
| D5: current evidence | The completed source audit found changed plan/recovery inputs and an absent historical compiler/feature tuple. Old model summaries do not qualify a current human build. | One reviewed current source/build tuple and its applicable current qualification. Historical evidence keeps its recorded manual/model scope. |

The [desktop procedure](DESKTOP_ADMISSION.md),
[private-testing form](../licensing/PRIVATE_TESTING.md),
[license policy](../LICENSE_POLICY.md) and
[ADR 0017](adrs/0017-private-testing-and-deferred-public-licensing.md)
remain controlling. An unexecuted form, repository access, product invitation,
manifest license field or `publish = false` admits no tester or artifact.

## Record one exact session tuple

Before a human handoff, the primary reviewer must resolve the applicable
decisions above and confirm the existing admission gates. Record the following
for the intended session; missing or conflicting evidence blocks that phase.

| Field | Required binding |
| --- | --- |
| Source and build | Git commit/tree, reviewed source manifest, Cargo manifest/lock and resolved feature/profile/compiler context, exact supplied artifact version and SHA-256. Qualification references must identify this same candidate. |
| Environment | Distribution/kernel, session/compositor, display/input/accessibility context, storage/custody setup and peer arrangement; identify physical versus virtual observations using the [desktop inventory](DESKTOP_TEST_INVENTORY.md) and recheck the actual session. |
| Readiness and review | Exact account, encrypted-DM, invitation, recovery/fresh-target, expiry/retry and failure/cleanup qualification references; applicable security/rights review; named reviewer and the decisions permitting each human action. |
| Permission | Private reference to explicit owner authorization and tester acceptance for this individual, exact artifact, covered material/dependency obligations, scope and period before delivery. Keep the completed recipient record outside the repository. |
| Run identity | Date, chosen tester alias, tuple references, allowed steps and cleanup plan. Keep source/target labels nonsecret; retain no account keys, credentials, invitation capabilities, message contents, state paths or private connection details. |

The tester operates the admitted interface directly with synthetic content in
fresh disposable test profiles. This procedure authorizes no agent to enter
credentials or create an account, and supplies no fault-injection, shell deletion
or clock-changing instructions. An ordinary human account flow still needs its
existing authorization. Existing encryption, production and moratorium gates
remain unchanged.

## Steps, observations and abort conditions

Each row records a separate observed outcome: pass, fail, blocked or unrun.
Run only actions covered by the resolved decisions and session tuple. An
unavailable action may support an accurate disclosure observation, but it does
not pass that action's operational criterion or the complete scenario.

| Step | Tester action and expected observation | Abort or leave open when |
| --- | --- | --- |
| S0: admit the phase | Before delivery/use, the reviewer checks D1-D5 and the exact tuple, owner approval and tester acceptance. Identify the instructions and actions actually admitted. Record the review/permission references. | Any required decision, candidate qualification, review, environment or permission reference is absent, mismatched or out of scope. Stop before human handoff/use; preparation remains preparation. |
| S1: identify persistent data before reliance | Read the [custody handout](PRIVATE_ALPHA_DATA_CUSTODY.md). Ask the tester to identify the private profile configuration, encrypted repository, Secret Service wrapping/anchor custody and possible extra copies such as caches, previews and OS backups. Confirm that database encryption does not establish protection of every secondary copy and that the database alone may not recover the account. Record understanding as a boolean/result summary, without recording actual state locations. | The displayed instructions contradict the admitted build, omit custody dependencies, or imply recovery from an unsupported database/keyring copy. Correct/review the instructions before reliance; retain the failed observation. |
| S2: check backup/recovery handling | Only after D2/D5 admission, use the supported UI with a fresh target. The tester verifies the one-use target offer, explicitly approves the selected account/history at the recovery-capable source, and checks the target account binding and selected synthetic history. Keep the source until those checks finish. Expected: approved device-to-device transfer, fresh device/session state, and no cloned ratchet/counter/writer state; bind internal guarantees to the current qualification rather than inferring them from a visible menu. | Recovery/fresh-target UI or qualification is unavailable, identity differs, scope is unclear, source custody is lost, or the workflow asks for an unapproved fallback. Do not copy database/keyring files or manually manufacture a backup. Mark the operational recovery step unrun or failed. |
| S3: inspect expiry, retry and recovery loss | Explain first-use expiry refusal, the reviewed exact already-committed reconciliation exception, and loss of all recovery-capable devices. Perform only expiry/cancellation/retry observations explicitly admitted in the tuple and supported by the reviewed clock profile. Expected: expired first use refuses; permitted reconciliation does not repeat an applied effect; losing all recovery-capable devices has no approved fallback. Record only results and current qualification references. | The expiry profile or specific action is unadmitted, a new numeric lifetime is required, a deadline is renewed, or behavior contradicts the reviewed contract. Do not adjust system clocks, extend a deadline, export secrets or use another account to continue. |
| S4: distinguish deletion scopes | Ask the tester to distinguish account shutdown, this device's local profile and an owned item. Check the actual admitted availability of each control. An unavailable account-wide action must be disclosed as unavailable. If D3 admits an executable action, the tester performs only that action with explicit owner confirmation and observes the affected scope. For admitted owned-item deletion/recovery, verify that the selected deleted synthetic marker does not reappear and reference the current authenticated tombstone qualification. | A required control is unavailable or unadmitted, confirmation/scope is missing, deletion is inferred from inactivity, or a deleted marker reappears. Do not delete database/keyring files as a substitute. Absence in the UI alone does not prove cryptographic erasure, tombstone completeness or physical-media deletion. |
| S5: explain remote-copy limits | Identify the meanings of `local_erased`, `remote_requested`, `backend_confirmed`, `expiry_pending` and `irreversible` in the admitted build. Confirm that a request is not a global-erasure guarantee and that recipients, screenshots, independent backups, malicious clients and unavailable providers may retain copies. State explicitly that no remote/orphan TTL is selected by this procedure. | An instruction or UI claims global erasure, labels a request as backend confirmation, or treats an unselected expiry policy as operating. Without D4 and a separately admitted policy/service, do not wait an invented interval, start cleanup or record remote expiry as passed. |
| S6: finish and retain bounded evidence | Use only the admitted shutdown/cleanup controls. Record each outcome and remaining task/decision references against the same tuple. Keep accurate unavailable/unrun results. An interruption, uncertain effect or cleanup failure stops further operation until reviewed; it is not permission to repeat a destructive action. | Unexpected plaintext, identity/key mismatch, an unbounded prompt, unclear data loss, source/candidate change, permission-scope violation or uncertain cleanup occurs. Preserve only bounded nonsecret diagnostics and stop before another tester/build. |

## Original-requirement crosswalk

| Original requirement | Procedure/evidence location | Still required for acceptance |
| --- | --- | --- |
| Persistent data | S1; source/build and environment tuple | Actual admitted-human observation that the instructions match the candidate and custody dependencies. |
| Backup handling | S2-S3; current recovery qualification | Admitted fresh-target workflow and observed results; historical synthetic controls are not a substitute. |
| Explicit account deletion | D3, S4 | Reviewed availability disposition and any required admitted owner-confirmed action. Unsupported behavior remains open. |
| Remote-copy expiry | D4, S5 | Accurate disclosure plus the explicit disposition of unselected policy; no operational expiry claim without its own admitted policy/service. |
| Limits of deletion/recovery | S1-S5 | Observed understanding, accurate scope and current qualification for claimed operational behavior; no global erasure, fallback or permanent-durability promise. |
| Before users rely on it | D1, S0-S1 | Resolved admission ordering and evidence of pre-reliance disclosure; preparation alone cannot discharge it. |
| Execute original human scenario | S0-S6 outcome record | Actual human execution in its admitted scope. This document is not that result. |
| Exact build | Source/build tuple | Exact supplied artifact, source and qualification identities. |
| Environment | Environment/run tuple | Observed session and physical/virtual limits; VM evidence proves no physical-device guarantee. |
| Review | S0 and review tuple | Named, scoped review of the exact candidate and unresolved decisions. A procedural review is not independent security acceptance. |
| Permission scope | S0 and private permission reference | Actual owner authorization and tester acceptance before handoff, with applicable rights/dependency obligations. |
| Private invited context | S0 and run tuple | The original scope remains private; no public distribution or independent review is implied. |

The primary reviewer retains the exact tuple, permitted and completed steps,
per-step outcomes, deviations, abort/cleanup results and unresolved decision/task
references. Keep the human result distinct from procedure preparation and from
historical documentation/model evidence. A2.6 and TEST-A2.6 remain open until
their original requirements have actual evidence and the existing review accepts
it. This procedure neither closes them nor changes A2.4 dependencies.

## Source requirements

Use the [private-alpha plan](PRIVATE_ALPHA_PLAN.md), the
[data-custody handout](PRIVATE_ALPHA_DATA_CUSTODY.md),
[ADR 0012](adrs/0012-default-deny-authorization-and-recovery.md),
[ADR 0014](adrs/0014-cryptographic-suite-and-key-lifecycle.md), the
[desktop workflow](DESKTOP_ADMISSION.md) and the permission/policy documents
linked above. The completed A2.6 custody and current-source audits retain their
exact historical scopes; their report/artifact identities and this procedure's
source/requirement crosswalk are bound in the task's preparation receipts.
