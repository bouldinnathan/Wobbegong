#!/usr/bin/env python3
"""Human-readable progress board for Alpha, Beta, and production.

The board records work state and decisions. It is not a test or evidence ledger.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import time


REGISTRY = Path("docs/project-tasks.v1.json")
SCHEMA = "wobbegong-progress-v1"
STATES = {"todo", "in_progress", "blocked", "done"}
STAGES = ("ALPHA", "BETA", "PRODUCTION")
MAX_BYTES = 128 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def validate(data: object) -> dict:
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"expected {SCHEMA} registry")
    if set(data) != {"schema", "goal", "baseline_task_count", "updated_at", "milestones", "tasks"}:
        raise ValueError("progress registry has unexpected fields")
    if not isinstance(data.get("goal"), str) or not data["goal"].strip():
        raise ValueError("goal is required")
    if not isinstance(data.get("updated_at"), str) or not data["updated_at"]:
        raise ValueError("updated_at is required")
    baseline = data.get("baseline_task_count")
    if type(baseline) is not int or baseline < 1:
        raise ValueError("baseline_task_count must be positive")
    milestones = data.get("milestones")
    tasks = data.get("tasks")
    if not isinstance(milestones, list) or not isinstance(tasks, list):
        raise ValueError("milestones and tasks must be lists")
    if tuple(row.get("id") for row in milestones if isinstance(row, dict)) != STAGES:
        raise ValueError("milestones must be ALPHA, BETA, PRODUCTION in order")
    ids = set(STAGES)
    for row in [*milestones, *tasks]:
        if not isinstance(row, dict):
            raise ValueError("progress entries must be objects")
        ident = row.get("id")
        if not isinstance(ident, str) or not ident:
            raise ValueError("progress IDs must be nonempty strings")
        if row in tasks:
            if ident in ids:
                raise ValueError(f"duplicate progress ID: {ident}")
            ids.add(ident)
            if set(row) - {"id", "milestone", "title", "status", "note", "why", "cost", "growth_justification"}:
                raise ValueError(f"unexpected task field for {ident}")
        elif set(row) - {"id", "title", "status", "note"}:
            raise ValueError(f"unexpected milestone field for {ident}")
        if row.get("status") not in STATES:
            raise ValueError(f"invalid status for {ident}")
        if not isinstance(row.get("title"), str) or not row["title"].strip():
            raise ValueError(f"title is required for {ident}")
        if not isinstance(row.get("note", ""), str) or len(row.get("note", "")) > 500:
            raise ValueError(f"note is invalid for {ident}")
    for position, row in enumerate(tasks, 1):
        if row.get("milestone") not in STAGES:
            raise ValueError(f"unknown milestone for {row['id']}")
        if position > baseline and (not row.get("why") or not row.get("cost")):
            raise ValueError(f"new task {row['id']} needs a reason and cost")
        if 10 * position > 11 * baseline and not row.get("growth_justification"):
            raise ValueError("growth beyond 10% needs explicit justification")
    return data


def load(root: Path) -> dict:
    path = root / REGISTRY
    if path.is_symlink():
        raise ValueError("progress registry must be a regular file")
    with path.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("progress registry exceeds 128 KiB")
    return validate(json.loads(raw, object_pairs_hook=unique_pairs))


def save(root: Path, data: dict) -> None:
    validate(data)
    path = root / REGISTRY
    if path.is_symlink():
        raise ValueError("progress registry must be a regular file")
    encoded = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()
    if len(encoded) > MAX_BYTES:
        raise ValueError("progress registry exceeds 128 KiB")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".progress-", delete=False) as out:
            temporary = Path(out.name)
            out.write(encoded)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def format_status(data: dict) -> str:
    lines = ["Wobbegong progress", data["goal"], ""]
    for milestone in data["milestones"]:
        own = [task for task in data["tasks"] if task["milestone"] == milestone["id"]]
        complete = sum(task["status"] == "done" for task in own)
        lines.append(f"{milestone['id']} [{milestone['status']}] {milestone['title']} ({complete}/{len(own)} tasks)")
        for task in own:
            lines.append(f"  {task['id']:8} [{task['status']:11}] {task['title']}")
            if task["status"] in {"in_progress", "blocked"} and task.get("note"):
                lines.append(f"           {task['note']}")
        lines.append("")
    count = len(data["tasks"])
    baseline = data["baseline_task_count"]
    lines.append(f"Tasks: {count}; starting baseline: {baseline}; growth: {count - baseline:+d}")
    lines.append(f"Updated: {data.get('updated_at', 'unknown')}")
    lines.append("Post-v0.1.1 checklist: ./watch_coverage  |  All steps: ./watch_coverage --list")
    return "\n".join(lines)


def find_entry(data: dict, ident: str) -> dict:
    for entry in [*data["milestones"], *data["tasks"]]:
        if entry["id"] == ident:
            return entry
    raise ValueError(f"unknown progress ID: {ident}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--json", action="store_true", help="print the current board as JSON")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="show the board once (default)")
    watch = sub.add_parser("watch", help="refresh the human progress view")
    watch.add_argument("--interval", type=float, default=5, help="seconds between refreshes")
    show = sub.add_parser("show", help="show one milestone or task")
    show.add_argument("id")
    sub.add_parser("next", help="show the first active or ready task")
    sub.add_parser("validate", help="check the small progress registry")
    update = sub.add_parser("set", help="update work state without evidence records")
    update.add_argument("id")
    update.add_argument("state", choices=sorted(STATES))
    update.add_argument("--note", required=True, help="short user-visible reason or result")
    update.add_argument("--decision", action="store_true", help="owner approved a milestone transition")
    add = sub.add_parser("add", help="add a justified task")
    add.add_argument("id")
    add.add_argument("--milestone", choices=STAGES, required=True)
    add.add_argument("--title", required=True)
    add.add_argument("--why", required=True, help="specific product risk or blocker")
    add.add_argument("--cost", required=True, help="expected human/compute cost")
    add.add_argument("--growth-justification", help="required when the task list grows over 10%%")
    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list == ["--watch"]:
        args_list = ["watch"]
    args = build_parser().parse_args(args_list)
    root = args.root.resolve()
    try:
        data = load(root)
        command = args.command or "status"
        if command == "validate":
            print(f"Progress registry valid: {len(data['tasks'])} tasks, no evidence ledger")
        elif command == "watch":
            if not 0.2 <= args.interval <= 60:
                raise ValueError("watch interval must be 0.2–60 seconds")
            try:
                while True:
                    if sys.stdout.isatty():
                        print("\x1b[2J\x1b[H", end="")
                    print(format_status(load(root)), flush=True)
                    time.sleep(args.interval)
            except KeyboardInterrupt:
                return 0
        elif command == "show":
            print(json.dumps(find_entry(data, args.id), indent=2))
        elif command == "next":
            ready = next((task for task in data["tasks"] if task["status"] == "in_progress"), None)
            if ready is None:
                ready = next((task for task in data["tasks"] if task["status"] == "todo"), None)
            print("No open tasks" if ready is None else f"{ready['id']}: {ready['title']}")
        elif command == "set":
            entry = find_entry(data, args.id)
            if entry in data["milestones"] and args.state == "done" and not args.decision:
                raise ValueError("milestone completion needs the owner's decision")
            if not args.note.strip() or len(args.note) > 500:
                raise ValueError("note must be 1–500 characters")
            entry["status"] = args.state
            entry["note"] = args.note.strip()
            data["updated_at"] = utc_now()
            save(root, data)
            print(f"{args.id}: {args.state}")
        elif command == "add":
            if args.id in {entry["id"] for entry in [*data["milestones"], *data["tasks"]]}:
                raise ValueError("duplicate progress ID")
            if not all(value.strip() for value in (args.title, args.why, args.cost)):
                raise ValueError("title, reason, and cost must be nonempty")
            new_count = len(data["tasks"]) + 1
            if 10 * new_count > 11 * data["baseline_task_count"] and not args.growth_justification:
                raise ValueError("task growth above 10% needs --growth-justification")
            row = {"id": args.id, "milestone": args.milestone, "title": args.title,
                   "status": "todo", "note": "", "why": args.why, "cost": args.cost}
            if args.growth_justification:
                row["growth_justification"] = args.growth_justification
            data["tasks"].append(row)
            data["updated_at"] = utc_now()
            save(root, data)
            print(f"Added {args.id}; {new_count} tasks versus {data['baseline_task_count']} baseline")
        else:
            print(json.dumps(data, indent=2) if args.json else format_status(data))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"task.py: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
