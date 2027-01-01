# Agent collaboration contract

For planned work, find the step in the [delivery checklist](docs/PROJECT_PLAN.md).
As each result is verified, run `./watch_coverage --check ID` and commit the
checkbox with the work. Use `--uncheck ID` if it regresses. Leave partial steps open.
When blocked, [record the cause and next action](docs/PROJECT_TRACKER.md#record-a-blocker)
in `./watch-coverage --blockers`. Remove the request when resolved.

Run `python3 task.py` for milestones and owner decisions. The small editable board
is `docs/project-tasks.v1.json`; update it with `task.py set` or a justified
`task.py add`. Git history holds the retired task and evidence system.

The owner coordinates external reviews and communicates decisions. Record
the owner's go-ahead and proceed. Track concrete defects separately.

## Delivery and branches

- `dev` is the working branch. Start isolated changes on `wip/<work>` from `dev`,
  then integrate verified changes into `dev`.
- `testing` carries the same product source plus the tools needed for disposable
  VM staging. Keep those tools available when merging development changes.
- `main` is reserved for an owner-approved, known-working human release. Do not
  infer human readiness from a component test, a merged branch, or a green CI job.
- Deliver accounts, verified invitations, encrypted text DMs, restart/offline
  delivery, and safe recovery before broadening human testing. Expand media,
  communities, calls, and other features according to observed user needs.

## Work and verification budget — owner direction 2026-11-21

The previous per-task evidence and test campaigns stalled delivery. Record
visible product progress in `task.py`; keep a concise blocker or result note.
Collect substantial release evidence at the Alpha, Beta, and production
transitions. A development test result is a diagnostic, not a release verdict.

- Run focused checks for code being changed. State the defect or trust boundary
  a new test protects and its expected runtime/compute cost before adding it.
- Run independent, deterministic tests in parallel when useful, with at most
  80% of the machine's available compute. Run timing-sensitive or VM workflows
  deliberately for a specific regression or a transition review.
- Keep existing high-value E2E and security checks. Retire tests tied only to
  removed implementations or the former task/evidence machinery.
- Fix a failure within the existing work item when possible. Add a task only
  for a distinct product blocker, with a reason and cost. Once the baseline is
  set, growth beyond 10% needs explicit justification in the progress board.
- For each transition review, retain one bounded summary with the exact commit,
  environment, pass/fail, known limits, and owner decision. Routine outputs can
  remain local and disposable. Do not build a historical evidence ledger.
- Apply adversarial checks proportional to a changed security boundary. A
  synthetic fixture never authorizes production enablement.

## Product security boundaries

- `clients/wobbegong-local` is a plaintext loopback prototype. Bind its data
  API only to numeric IPv4 loopback and never label it encrypted.
- Carrier-facing code accepts only opaque sealed envelopes. Production remote
  sending stays disabled until endpoint and path encryption are reviewed.
- GitHub update metadata, a same-service digest, and HTTPS do not authorize
  executing a downloaded release.
- Never put session capabilities, messages, state paths, content keys, tokens,
  credentials, or query strings in discovery records or logs.
- Workload-safety and crypto-economic moratoria remain active. Preserve
  isolation between messaging and contributor/compute code.
- The reviewed Linux `pam_unix` to `unix_chkpwd` anonymous-pipe password hop is
  the sole local-authentication encryption exception. It grants no deployment
  or production authority.
- Before native community, Discord migration, shared storage, or VPS capacity
  work, read [the confirmed community decisions](docs/DISCORD_COMMUNITY_BETA_PLAN.md).
  Imported Discord DMs remain excluded.

## Disposable test guests

The owner authorizes unattended task-related setup, tests, cleanup, and resets
inside an in-scope VM/LXC guest whose SSH profile says `ephemeral = true` and
`allow_shell = true`. Use available noninteractive sudo/root there. Keep this
authority inside that guest; hypervisors, persistent mounts, external secrets,
other hosts, and production systems remain outside it. Preserve SSH trust
checks and retain useful failure observations before reset.

## Coordination

Before editing, state the concrete work, owned paths, untouched paths, and
public seam in a concise handoff under `## Current status`. Use one writer per
file and preserve unrelated user changes. Remove the handoff when complete;
Git commits and the small progress board carry history. Do not append status
refreshes or test logs here.

Use `rg` for searches and `apply_patch` for edits. Read only relevant ranges of
large files. Use the shared `target/` for Rust builds; keep build outputs and
routine test logs out of Git. If a failure survives three focused attempts,
summarize what failed and what decision is needed instead of looping.

## Current status
