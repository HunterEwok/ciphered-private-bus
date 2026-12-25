#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that the job `ci-ok` of .github/workflows/ci.yml waits for every job of a pull request.

The rules of the branch main require that one check, so a job it does not wait for could fail unseen:

  * ci.yml starts for every pull request and for a push to main, without a filter or another branch.
  * No other workflow starts for a pull request, but for those in STANDALONE.
  * A workflow that can be called is called by another one, and a workflow that is called is there.
  * `ci-ok` needs every other job of ci.yml, runs whatever happened to them, and no other job has its name.
  * Only a part of .github/changes.toml has a condition in ci.yml, and no job of a workflow called from there
    has one: a job that is left out counts as passed.
  * Nothing in these workflows has `continue-on-error`, which hides a failure.

It reads the blocks `on` and `jobs` of a workflow line by line, in the form this repository writes them (two
spaces a level, one key a line), and fails on a line it cannot read. actionlint checks the rest.

Usage: python3 .github/scripts/check_required_jobs.py
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import ci_parts

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = Path(".github") / "workflows"
ENTRY = "ci.yml"
LAST_JOB = "ci-ok"
ALWAYS = "always()"
# The workflows a pull request starts beside ci.yml, with the reason.
STANDALONE = {
    "hygiene.yml": "runs again when the title or the description of the pull request changes, and is required itself",
    "codeql.yml": "has a rule of its own, which requires code scanning results",
}
PULL_REQUEST_EVENTS = {"pull_request", "pull_request_target"}
CALL_EVENT = "workflow_call"
# What starts ci.yml, with the lines below each event.
ENTRY_EVENTS = {"push": ['branches: ["main"]'], "pull_request": []}
LOCAL_WORKFLOW = re.compile(r"\./\.github/workflows/([\w.-]+)")
KEY = re.compile(r"(?P<indent> *)(?P<name>[\w-]+):(?: +(?P<text>.*))?")
BLOCK_INDENT = 2
KEY_INDENT = 4


class ReadError(Exception):
    """A workflow is not written in the form this script reads."""


@dataclass
class Entry:
    """A key with the text after it and the lines below it."""

    text: str = ""
    lines: list[str] = field(default_factory=list)

    def names(self) -> list[str]:
        """The names of a list, written in one line, one below the other, or as a single name."""
        if self.lines:
            return [line.removeprefix("- ") for line in self.lines]
        return [name.strip() for name in self.text.strip("[]").split(",") if name.strip()]


@dataclass
class Workflow:
    """What this script needs of a workflow."""

    events: dict[str, Entry]
    jobs: dict[str, dict[str, Entry]]
    hides_failures: bool

    def called(self) -> set[str]:
        """The files of the workflows that its jobs call."""
        found = (LOCAL_WORKFLOW.fullmatch(job["uses"].text) for job in self.jobs.values() if "uses" in job)
        return {match[1] for match in found if match}


def without_comment(line: str) -> str:
    return re.sub(r"(^|\s)#.*", "", line).rstrip()


def block(lines: Iterable[str], name: str) -> list[str]:
    """The lines below the key `name` of the first level, without comments and empty lines."""
    found: list[str] | None = None
    for line in map(without_comment, lines):
        if not line:
            continue
        if not line.startswith(" "):
            if found is not None:
                break
            found = [] if line == f"{name}:" else None
        elif found is not None:
            found.append(line)
    if not found:
        message = f"has no block `{name}:`"
        raise ReadError(message)
    return found


def entries(lines: Iterable[str], indent: int) -> dict[str, Entry]:
    """The keys at one level, each with what is below it."""
    found: dict[str, Entry] = {}
    last: Entry | None = None
    for line in lines:
        depth = len(line) - len(line.lstrip())
        if depth > indent and last:
            last.lines.append(line)
            continue
        key = KEY.fullmatch(line)
        if depth != indent or not key or key["name"] in found:
            message = f"has a line this check cannot read: {line.strip()}"
            raise ReadError(message)
        last = found[key["name"]] = Entry(key["text"] or "")
    return found


def stripped(found: Mapping[str, Entry]) -> dict[str, Entry]:
    return {name: Entry(entry.text, [line.strip() for line in entry.lines]) for name, entry in found.items()}


def read_workflow(text: str) -> Workflow:
    lines = text.splitlines()
    jobs = entries(block(lines, "jobs"), BLOCK_INDENT)
    return Workflow(
        events=stripped(entries(block(lines, "on"), BLOCK_INDENT)),
        jobs={name: stripped(entries(job.lines, KEY_INDENT)) for name, job in jobs.items()},
        hides_failures=any(without_comment(line).lstrip(" -").startswith("continue-on-error:") for line in lines),
    )


def reached(workflows: Mapping[str, Workflow]) -> set[str]:
    """ci.yml, the workflows it calls, and those they call."""
    found: set[str] = set()
    ahead = {ENTRY}
    while ahead:
        name = ahead.pop()
        found.add(name)
        if name in workflows:
            ahead |= workflows[name].called() - found
    return found


def event_problems(workflows: Mapping[str, Workflow]) -> list[str]:
    """What is wrong with the events that start the workflows."""
    found = []
    events = {name: event.lines for name, event in workflows[ENTRY].events.items()}
    if events != ENTRY_EVENTS:
        found.append(f"{ENTRY} has to start for every pull request and for a push to main, and for nothing else")
    called = set().union(*(workflow.called() for workflow in workflows.values()))
    for name, workflow in workflows.items():
        starts = PULL_REQUEST_EVENTS & set(workflow.events)
        if starts and name != ENTRY and name not in STANDALONE:
            found.append(f"{name} starts for a pull request by itself; let {ENTRY} call it")
        if CALL_EVENT in workflow.events and name not in called:
            found.append(f"{name} can be called, but no workflow calls it")
    missing = called - {name for name, workflow in workflows.items() if CALL_EVENT in workflow.events}
    found += [f"{name} is called, but is not a workflow that can be called" for name in sorted(missing)]
    return found


def last_job_problems(workflows: Mapping[str, Workflow]) -> list[str]:
    """What is wrong with the job that the rules of the branch require."""
    jobs = workflows[ENTRY].jobs
    if LAST_JOB not in jobs:
        return [f"{ENTRY} has no job {LAST_JOB}"]
    last, found = jobs[LAST_JOB], []
    forgotten = set(jobs) - {LAST_JOB} - set(last.get("needs", Entry()).names())
    found += [f"{LAST_JOB} does not wait for the job {name} of {ENTRY}" for name in sorted(forgotten)]
    if last.get("if", Entry()).text != ALWAYS:
        found.append(f"{LAST_JOB} needs `if: {ALWAYS}`: a job that is skipped counts as passed")
    named = [
        (file, name)
        for file, workflow in workflows.items()
        for name, job in workflow.jobs.items()
        if job.get("name", Entry(name)).text.strip("\"'") == LAST_JOB
    ]
    if named != [(ENTRY, LAST_JOB)]:
        found.append(f"the job {LAST_JOB} of {ENTRY}, and no other, has to have the name {LAST_JOB}")
    return found


def hidden_problems(workflows: Mapping[str, Workflow], parts: Iterable[str]) -> list[str]:
    """What could keep a failure from the last job."""
    allowed = {(ENTRY, name): f"needs.{ci_parts.CHANGES_JOB}.outputs.{name} == 'true'" for name in parts}
    allowed[ENTRY, LAST_JOB] = ALWAYS
    found = []
    for file in sorted(reached(workflows) & set(workflows)):
        if workflows[file].hides_failures:
            found.append(f"{file} has continue-on-error, which hides a failure")
        for name, job in workflows[file].jobs.items():
            if "if" in job and job["if"].text != allowed.get((file, name)):
                found.append(f"the job {name} of {file} has a condition that .github/changes.toml does not explain")
    return found


def problems(workflows: Mapping[str, Workflow], parts: Iterable[str]) -> list[str]:
    if ENTRY not in workflows:
        return [f"there is no {ENTRY}"]
    return [*event_problems(workflows), *last_job_problems(workflows), *hidden_problems(workflows, parts)]


def main() -> int:
    workflows, found = {}, []
    for path in sorted((ROOT / WORKFLOWS).glob("*.y*ml")):
        try:
            workflows[path.name] = read_workflow(path.read_text(encoding="utf-8"))
        except ReadError as error:
            found.append(f"{path.name} {error}")
    found = found or problems(workflows, ci_parts.parts())
    for line in found:
        print(f"Required jobs: {line}", file=sys.stderr)
    if not found:
        print("Required jobs check passed.")
    return int(bool(found))


if __name__ == "__main__":
    sys.exit(main())
