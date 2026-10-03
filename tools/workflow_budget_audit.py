#!/usr/bin/env python3
"""Hang-bound gate: every workflow job has a ceiling, every matrix a width cap.

WHY THIS EXISTS. The account that owns this repository is a GitHub Free USER
account: at most 20 hosted jobs run at once across ALL of its repositories. Two
workflow-file defaults let one hung job starve every other repository of that
pool, and this repository's own self-hosted runner as well:

  * A job without `timeout-minutes` inherits the platform default of 360
    minutes. A hung job therefore keeps its runner for six hours, and -- under
    `cancel-in-progress: false`, which these workflows use on purpose -- keeps
    its concurrency group too, so every later run of that workflow sits pending
    behind it. On the single self-hosted `[netns]` runner a hang blocks the only
    machine that can run the netns lanes at all.
  * A `strategy.matrix` without `max-parallel` takes every free runner. On
    2026-10-02 one account-mate repository's 100-job matrix held the pool for
    about eight hours.

INVARIANTS, checked per workflow file:

  1. Every job that is not a `uses:` call declares `timeout-minutes` as a
     literal integer in [MIN_TIMEOUT, MAX_TIMEOUT]. (A `uses:` call cannot carry
     the key; the called workflow's own jobs are checked in their own file.)
  2. Every job whose `strategy` has a `matrix` declares `max-parallel` as a
     literal integer in [1, MAX_PARALLEL].

What this gate does NOT judge, deliberately: whether a given number is the RIGHT
one. The value is a hang bound sized from measured run durations (the longest
recent success, doubled once it reaches 20 minutes and tripled below that,
rounded up to a multiple of 5), and a measurement is not something a static
check can redo. This gate stops the key from being ABSENT or absurd; choosing
the number stays a reviewed decision. A literal is required because an
expression cannot be bounded without evaluating it.

Usage:
    tools/workflow_budget_audit.py [--check]    scan .github/workflows/
    tools/workflow_budget_audit.py --self-test  prove the gate fires
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # environment gap, not a policy failure -- say which
    sys.exit("workflow_budget_audit: PyYAML is required "
             "(sudo apt-get install -y python3-yaml)")

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_DIR = ROOT / ".github/workflows"

# A ceiling under 10 minutes fails a healthy cold-cache run for no gain; one
# over 330 is within a rounding error of the 360-minute default it replaces.
MIN_TIMEOUT = 10
MAX_TIMEOUT = 330

# Half of the account's 20-job pool: one matrix can never take it all.
MAX_PARALLEL = 10


def _literal_int(value: Any) -> bool:
    """True for a real integer. `bool` is an `int` subclass and is not one here."""
    return isinstance(value, int) and not isinstance(value, bool)


def _timeout_problem(job: dict) -> str | None:
    if "timeout-minutes" not in job:
        return "has no `timeout-minutes` (the platform default is 360)"
    value = job["timeout-minutes"]
    if not _literal_int(value):
        return f"`timeout-minutes: {value}` is not a literal integer"
    if not MIN_TIMEOUT <= value <= MAX_TIMEOUT:
        return (f"`timeout-minutes: {value}` is outside "
                f"[{MIN_TIMEOUT}, {MAX_TIMEOUT}]")
    return None


def _max_parallel_problem(job: dict) -> str | None:
    strategy = job.get("strategy")
    if not isinstance(strategy, dict) or "matrix" not in strategy:
        return None  # no matrix, nothing to fan out
    if "max-parallel" not in strategy:
        return "has a `strategy.matrix` but no `strategy.max-parallel`"
    value = strategy["max-parallel"]
    if not _literal_int(value):
        return f"`max-parallel: {value}` is not a literal integer"
    if not 1 <= value <= MAX_PARALLEL:
        return f"`max-parallel: {value}` is outside [1, {MAX_PARALLEL}]"
    return None


def analyze(workflows: dict[str, dict]) -> list[str]:
    """One message per violation. Pure -- the self-test drives it directly."""
    violations: list[str] = []
    for name in sorted(workflows):
        jobs = workflows[name].get("jobs")
        if not isinstance(jobs, dict):
            continue
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            problems: list[str] = []
            # A reusable-workflow call has no runner of its own to bound.
            if "uses" not in job:
                problems.append(_timeout_problem(job))
            problems.append(_max_parallel_problem(job))
            for problem in problems:
                if problem is not None:
                    violations.append(f"{name}: job `{job_id}` {problem}")
    return violations


def _load() -> dict[str, dict]:
    workflows: dict[str, dict] = {}
    for path in sorted(WORKFLOW_DIR.glob("*.y*ml")):
        try:
            parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            sys.exit(f"workflow_budget_audit: {path.name} is not valid YAML: {exc}")
        if not isinstance(parsed, dict):
            sys.exit(f"workflow_budget_audit: {path.name} is not a workflow mapping")
        workflows[path.name] = parsed
    return workflows


def _scan() -> int:
    workflows = _load()
    if not workflows:
        sys.exit(f"workflow_budget_audit: found 0 workflows under {WORKFLOW_DIR} "
                 "-- bad scan")
    violations = analyze(workflows)
    if violations:
        print("workflow_budget_audit: a job or matrix can hold the shared runner "
              "pool without a bound. Every job needs `timeout-minutes` in "
              f"[{MIN_TIMEOUT}, {MAX_TIMEOUT}]; every matrix needs `max-parallel` "
              f"<= {MAX_PARALLEL}.")
        for violation in violations:
            print(f"  {violation}")
        return 1
    jobs = sum(len(w["jobs"]) for w in workflows.values()
               if isinstance(w.get("jobs"), dict))
    print(f"workflow_budget_audit: OK -- {len(workflows)} workflow(s), {jobs} "
          "job(s), every one bounded")
    return 0


def _self_test() -> int:
    """Prove the gate FIRES, not merely that it is green on today's tree."""
    def wf(job: dict) -> dict[str, dict]:
        return {"a.yml": {"jobs": {"j": job}}}

    matrix = {"matrix": {"os": ["a", "b"]}}
    # Built from parts: spelled whole, the in-tree pointer gate would read it
    # as a reference to a workflow this repository does not hold.
    call = {"uses": "./.github/workflows/" + "lib.yml"}
    cases: list[tuple[str, dict[str, dict], bool]] = [
        ("a bounded job passes", wf({"timeout-minutes": 30}), False),
        ("a job with no timeout fails", wf({"runs-on": "x"}), True),
        ("the lower bound passes", wf({"timeout-minutes": MIN_TIMEOUT}), False),
        ("just under the lower bound fails",
         wf({"timeout-minutes": MIN_TIMEOUT - 1}), True),
        ("the upper bound passes", wf({"timeout-minutes": MAX_TIMEOUT}), False),
        ("just over the upper bound fails",
         wf({"timeout-minutes": MAX_TIMEOUT + 1}), True),
        ("zero fails", wf({"timeout-minutes": 0}), True),
        ("an expression is not a literal",
         wf({"timeout-minutes": "${{ vars.T }}"}), True),
        ("a bool is not an integer", wf({"timeout-minutes": True}), True),
        ("a float is not an integer", wf({"timeout-minutes": 30.5}), True),
        ("a reusable-workflow call needs no timeout",
         wf(call), False),
        ("a matrix without max-parallel fails",
         wf({"timeout-minutes": 30, "strategy": matrix}), True),
        ("a matrix with max-parallel passes",
         wf({"timeout-minutes": 30,
             "strategy": {**matrix, "max-parallel": 4}}), False),
        ("the width cap passes",
         wf({"timeout-minutes": 30,
             "strategy": {**matrix, "max-parallel": MAX_PARALLEL}}), False),
        ("over the width cap fails",
         wf({"timeout-minutes": 30,
             "strategy": {**matrix, "max-parallel": MAX_PARALLEL + 1}}), True),
        ("max-parallel 0 fails",
         wf({"timeout-minutes": 30,
             "strategy": {**matrix, "max-parallel": 0}}), True),
        ("an expression max-parallel is not a literal",
         wf({"timeout-minutes": 30,
             "strategy": {**matrix, "max-parallel": "${{ vars.W }}"}}), True),
        ("a fromJSON matrix without max-parallel fails",
         wf({"timeout-minutes": 30,
             "strategy": {"matrix": "${{ fromJSON(inputs.m) }}"}}), True),
        ("a strategy without a matrix needs no max-parallel",
         wf({"timeout-minutes": 30, "strategy": {"fail-fast": False}}), False),
        ("a matrix on a reusable-workflow call still needs max-parallel",
         wf({**call, "strategy": matrix}), True),
        ("one bad job beside a good one is still caught",
         {"a.yml": {"jobs": {"good": {"timeout-minutes": 30},
                             "bad": {"runs-on": "x"}}}}, True),
        ("a bad job in a second file is still caught",
         {"a.yml": {"jobs": {"good": {"timeout-minutes": 30}}},
          "b.yml": {"jobs": {"bad": {"runs-on": "x"}}}}, True),
        ("a workflow with no jobs mapping is skipped", {"a.yml": {}}, False),
    ]
    failures = 0
    for label, workflows, expect_violation in cases:
        if bool(analyze(workflows)) != expect_violation:
            verb = "did not fire" if expect_violation else "false-fired"
            print(f"self-test FAIL: {label} -- gate {verb}", file=sys.stderr)
            failures += 1
    # The message must name the job, or a red run says nothing about where.
    named = analyze({"a.yml": {"jobs": {"hung": {"runs-on": "x"}}}})
    if not (len(named) == 1 and "a.yml" in named[0] and "`hung`" in named[0]):
        print("self-test FAIL: a violation does not name its file and job",
              file=sys.stderr)
        failures += 1
    if failures:
        return 1
    print(f"workflow_budget_audit self-test: all {len(cases) + 1} checks passed")
    return 0


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--self-test":
        return _self_test()
    if argv and argv[0] != "--check":
        sys.exit("usage: workflow_budget_audit.py [--check | --self-test]")
    return _scan()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
