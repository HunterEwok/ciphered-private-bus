#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Run the checks of the membership model (R-VER-2, R-VER-3).

Modes:
  simulate  `safety` must hold on every instance under "checked" in
            checks.json: with and without the thief
            of the root key (the processed records are kept there;
            convergence is stated for an honest Root); every probe in
            checks.json must violate `safety`, by the simulator or, for the
            probes under "scenarioProbes", by its fixed scenario; every
            witness must be violated (the behaviour it names is reachable),
            by the simulator or, for the witnesses under
            "scenarioWitnesses", by its fixed scenario ending in the
            witness's negation (run with the scenarios below);
            the fixed scenarios in scenarios.qnt must pass. Seeds are fixed,
            so a run is reproducible.
  apalache  Bounded model checking of an invariant with Apalache.
  tlc       Exhaustive state exploration of an invariant with TLC.

Exit status 0 means every expectation was met. Each run prints the model
hash that the results table in README.md records.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from code_hash import code_hash  # noqa: E402
SPEC = "instances.qnt"
CHECKS = json.loads((HERE / "checks.json").read_text())
# The Apalache version is pinned with the other tools in tools/versions/versions.toml.
_versions = HERE.parents[1] / "tools" / "versions" / "versions.toml"
APALACHE = tomllib.loads(_versions.read_text())["apalache"]["version"] if _versions.exists() else None
CHECKED = CHECKS["checked"]
SEED = "0x5eed"


def model_hash():
    """Code hash of the model sources (code_hash.py): comments and blank lines
    do not count, so a change of comments keeps the hash of a checked model.
    A squash merge changes commit hashes, so the results table identifies the
    checked model by this hash."""
    return code_hash([HERE / name for name in ("membership.qnt", "instances.qnt")])


def quint(args, timeout):
    """Run quint in the model directory; return (status, combined output, seconds)."""
    start = time.monotonic()
    proc = subprocess.run(
        # On Windows npm installs quint.cmd, which subprocess finds only by its full path.
        [shutil.which("quint") or "quint", *args],
        cwd=HERE,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr, time.monotonic() - start


def verdict(output):
    if re.search(r"^\[ok\]", output, re.M):
        return "holds"
    if re.search(r"^\[violation\]", output, re.M):
        return "violated"
    return "error"


def simulate(steps, samples, timeout):
    scen = CHECKS.get("scenarioProbes", {})
    runs = [(m, "safety", "holds") for m in CHECKED]
    runs += [("probe_" + p, "safety", "violated") for p in CHECKS["probes"] if p not in scen]
    wscen = CHECKS.get("scenarioWitnesses", {})
    runs += [(CHECKS["witnessInstance"], w, "violated") for w in CHECKS["witnesses"] if w not in wscen]
    failures = 0
    for main, inv, expected in runs:
        _, out, secs = quint(
            ["run", f"--main={main}", f"--invariant={inv}", f"--max-steps={steps}",
             f"--max-samples={samples}", f"--seed={SEED}", "--backend=rust", SPEC],
            timeout,
        )
        got = verdict(out)
        ok = got == expected
        failures += not ok
        print(f"{'pass' if ok else 'FAIL'}  {main:28} {inv:20} {got:9} {secs:7.1f} s")
        if got == "error":
            print(out, file=sys.stderr)
    # The scenarios of the correct model, then each probe scenario: it must
    # pass under its defect and fail on the correct model.
    for w, run in wscen.items():
        if w not in CHECKS["witnesses"] or not re.search(rf"\brun {run} = .*\.expect\(not\({w}\)\)", (HERE / "scenarios.qnt").read_text()):
            print(f"FAIL  witness {w}: no scenario {run} ending in not({w})")
            failures += 1
    tests = [("scenarios", "Test$", True)]
    for p, run in scen.items():
        tests += [(f"scenarios_probe_{p}", f"^{run}$", True), ("scenarios", f"^{run}$", False)]
    for main, match, expect_pass in tests:
        status, out, secs = quint(
            ["test", f"--main={main}", f"--match={match}", f"--seed={SEED}",
             "--backend=typescript", "--max-samples=10", "scenarios.qnt"],
            timeout,
        )
        passed = status == 0 and "failing" not in out and "failed" not in out
        ok = passed == expect_pass
        failures += not ok
        what = "tests pass" if passed else "tests fail"
        print(f"{'pass' if ok else 'FAIL'}  {main:28} {match:20} {what:9} {secs:7.1f} s")
        if not ok:
            print(out, file=sys.stderr)
    return failures


def bounded(backend, main, invariant, expect, steps, timeout):
    args = ["verify", f"--main={main}", f"--invariant={invariant}", SPEC]
    if backend == "tlc":
        args.insert(1, "--backend=tlc")
    else:
        args[1:1] = [f"--max-steps={steps}"] + ([f"--apalache-version={APALACHE}"] if APALACHE else [])
    _, out, secs = quint(args, timeout)
    print(out)
    got = verdict(out)
    print(f"{backend}  {main}  {invariant}  {got}  {secs:.0f} s")
    return got != expect


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["simulate", "apalache", "tlc"])
    ap.add_argument("--steps", type=int, default=None, help="trace length (simulate: 60, apalache: 5)")
    ap.add_argument("--samples", type=int, default=10000, help="traces per simulator run")
    ap.add_argument("--main", default=None, help="instance for apalache and tlc (default tiny_tlc)")
    ap.add_argument("--invariant", default="safety", help="invariant for apalache and tlc")
    ap.add_argument("--expect", choices=["holds", "violated"], default="holds",
                    help="expected outcome for apalache and tlc (violated for a probe or a witness)")
    ap.add_argument("--timeout", type=int, default=None, help="seconds per run")
    a = ap.parse_args()
    print(f"model {model_hash()}")
    if a.mode == "simulate":
        failures = simulate(a.steps or 60, a.samples, a.timeout or 3600)
    else:
        failures = bounded(a.mode, a.main or CHECKS["tlcInstance"], a.invariant, a.expect, a.steps or 5, a.timeout)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
