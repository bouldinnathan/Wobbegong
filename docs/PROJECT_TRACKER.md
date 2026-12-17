# Project progress board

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
