# Project progress board

## Watch the current checklist

Run `./watch_coverage` or `./watch-coverage` from the repository root.
Both names start the same watcher. The dashboard refreshes
when the [delivery plan](PROJECT_PLAN.md) or [Linux release checklist](RELEASE_015.md)
changes. Press Ctrl+C to leave.
Use `--once` for a snapshot or `--watch` to keep watching when piping output.

Use `./watch-coverage --recent` to see the last five commits on local
`dev`, including progress on tasks still waiting for hardware or review.
Choose one to twenty with a count, for example `./watch-coverage --recent 10`.
Each entry shows a short commit ID and a subject when it passes a plain-text
filter. Keep sensitive information out of commit messages. The command
doesn't contact a remote, change task counts or establish release readiness.
In a source archive or without a local `dev` branch, use `--once` instead.

Use `./watch-coverage --list PRIORITY` for Watch Together, the startup
update prompt and DM voice calls. The [v0.1.8 checklist](PROJECT_PLAN.md#linux-v018-release)
in `./watch-coverage --list V018` also includes ten groups of reliability
fixes covering twenty review findings. A fix can be implemented
while its Windows, Android or Home Assistant check is still open.

Use `./watch-coverage --list V017` for the [v0.1.7 UI update](PROJECT_PLAN.md#v017-ui-update).
This view combines the UI work with Markdown and default-browser links.
It reuses the existing tasks, so adding it does not change project totals.

Use `./watch-coverage --list UI` for the [Settings redesign](PROJECT_PLAN.md#a-simpler-chat-screen-and-updates),
[responsive phone layout](PROJECT_PLAN.md#responsive-chat-and-settings),
[four embed privacy levels](PROJECT_PLAN.md#four-embed-privacy-levels)
and [Custom settings](PROJECT_PLAN.md#custom-privacy-settings).
DAY-13 covers the layout and on-screen keyboard check. MEDIA-18 covers
the controls. MEDIA-19 covers the separate work to enforce those choices
when loading content. EXT-12 covers editing and saving individual choices
across categories, including which rule takes precedence when settings
conflict. The work shares the existing EXT-08 design and adds no new milestone.

Use `./watch-coverage --list V015` for Linux v0.1.5 publication and
`./watch-coverage --list ROADMAP` for that release and subsequent work.
The five SHIP steps cover different release outcomes. Update them
in a separate command from other tasks
so each edit changes one file atomically. Use `./watch_coverage --list ROUTING`
for all four routing rounds. Use `./watch-coverage --list ADAPTIVE` for
[adaptive routing](PROJECT_PLAN.md#round-4--adaptive-routing-redundancy-and-automatic-failover).
NET-29 through NET-41 cover network size, independent paths, receipt-based
retries, offline replicas, privacy minimums and mixed-version operation.
NET-19 through NET-23 cover two-router delivery. NET-28 checks the installed
services across separate networks and a forwarded port. NET-24 and NET-25
cover storage confirmations and diagnostics. NET-13 and NET-14 cover
private router lists and outbound connections.
The six steps for NET-23 are in the [delivery plan](PROJECT_PLAN.md#round-1--reliable-two-router-dms-target-v013).
Use `--list DAILY` for everyday client checks and
`--list PATCH` for the Linux v0.1.3 trial. Use `--list LINUX` for the
supported distributions, headless pairing and router startup checks.
Use `--list NETWORK` and `--list MOBILE`
for parallel work, `--list INFRA` for nodes and storage, `--list READY`
for Beta and production reviews, or `--list FULL` for every task.
A section such as `REL` lists its own steps only. The `RELEASE` view
keeps the original 22 checks for Linux v0.1.2 as new daily tasks are added.

| Action | Command |
| --- | --- |
| Read the complete plan and decision map | `./watch_coverage --plan` |
| See outstanding help requests and engineering blockers | `./watch-coverage --blockers` |
| List every task grouped by section | `./watch_coverage --list` |
| Show all four routing rounds in priority order | `./watch_coverage --list ROUTING` |
| Show adaptive routing and automatic failover | `./watch-coverage --list ADAPTIVE` |
| Show only networking tasks | `./watch_coverage --list NET` |
| Record implementation awaiting verification | `./watch_coverage --state implemented DAY-01` |
| Mark a verified result | `./watch_coverage --check DAY-01` |
| Mark a verified result as shipped | `./watch_coverage --state released DAY-01` |
| Flag a blocker and skip it in suggestions | `./watch_coverage --state blocked DAY-01` |
| Reset a task to open | `./watch_coverage --uncheck DAY-01` |

These examples show alternative actions. Enter the one that matches the
actual result in a second terminal. Give multiple IDs to update a batch.
Commit the checklist change with the work. The watcher reads task states
from the two Markdown checklists. It never infers them from code, tests or release tags.

Each task has one current state. An unchecked box means open, optionally
tagged `[implemented]` or `[blocked]` after its ID. A checked box means
verified, optionally tagged `[released]` after its ID. Blocking or reopening
a step clears prior credit. The implementation count includes verified
and released work. The verified count includes released work. Recording
a release requires verification first and never publishes anything.

Each view shows implemented and verified counts side by side. The bar
and percentage show verified steps divided by the total, including
blocked steps. Run `./watch-coverage --list MOBILE` to see which phone
features have code in place and what still needs device testing.
A task may serve several goals. The full project
counts each ID once. The revised plan retains all 84 post-v0.1.1 steps and
adds checks for daily use, missing workflows and later decisions. This expansion
makes the path to everyday use visible separately from optional work. It
leaves the milestone board and its acceptance rules unchanged.

## Record a blocker

Add one row to [Active blockers](PROJECT_PLAN.md#active-blockers) as soon as
a missing device, decision or dependency stops work. Use space-separated
task IDs or the exact release version. Choose `Owner` for a request the
owner can act on or `Engineering` for an internal dependency. Put the
specific request first and explain exactly what it enables. Leave out
addresses, credentials and pairing details.

Use `--state blocked` only when the whole task must stop. A request on its
own preserves the task state and percentage. The live dashboard puts new
or changed requests first, even when space is limited. Use `--blockers`
for all details or `--list MOBILE` for
the relevant steps. Remove a resolved request, and restore the previous task
state if it was on hold. Verified IDs disappear from the request automatically.
Remove release requests manually after a decision.

## Milestones and decisions

Run `python3 task.py` from the repository root to see the current Alpha, Beta,
and production work. `python3 task.py watch` refreshes the same human view;
Ctrl-C exits. `python3 task.py --json` exposes the small board for other tools.
The editable source is [project-tasks.v1.json](project-tasks.v1.json).

```sh
python3 task.py
python3 task.py watch --interval 5
python3 task.py next
python3 task.py show A-02
python3 task.py validate
```

The board records visible work state and short notes. It has no claim tokens,
test catalog, evidence records, or automatic acceptance. Mark a task when its
product result changes:

```sh
python3 task.py set A-02 in_progress --note 'Fixing offline delivery after restart.'
python3 task.py set A-02 done --note 'Two accounts exchange and acknowledge text after restart.'
```

An Alpha, Beta, or production milestone is complete only after the owner makes
the corresponding transition decision. `task.py set ALPHA done` requires
`--decision` and a concise note. A task result alone never accepts a release.

The starting list has **10 tasks**. Fixes normally stay within the task they
serve. Add a distinct product blocker only when it has a concrete reason and
expected cost. Growth beyond 10% of the starting list requires an explicit
extra justification:

```sh
python3 task.py add A-07 --milestone ALPHA --title 'Specific blocker' \
  --why 'The invited user flow cannot recover from this failure.' \
  --cost 'Two hours of focused work and a local regression check.'
```

The [delivery plan](PRIVATE_ALPHA_PLAN.md) defines the user flow and transition
scope. [Testing](TESTING.md) lists focused local checks and the staging tools.
The former 977-node tracker, its historical evidence, and generated 7,000-line
plan remain recoverable in Git history. They are no longer active work policy.
