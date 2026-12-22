#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok
"""Measures where ProVerif spends its time on the variants listed in variants.tsv.

Each variant is a ProVerif file of this folder. At most CHECKS_AT_ONCE of them run at once, the
first rows of the list first. Every minute a line per running variant says its time, its memory,
the last numbers of rules that ProVerif printed, and how far it has come: building the rules,
solving the query, looking for a trace. At the end of a variant a line gives its answer, its
seconds, its peak memory and the earlier answer that the list names. Ctrl-C stops every variant
and prints the answers so far.

Environment: PROVERIF (the program), MEASURE_WORK_DIR (where the outputs go), CHECKS_AT_ONCE and
ALIVE_SECONDS (the seconds between alive lines).
"""
import os
import re
import resource
import signal
import subprocess
import sys
import time

default_checks_at_once = 8
memory_per_check_gib = 8
bytes_per_kibibyte = 1024
kibibytes_per_mebibyte = 1024
mebibytes_per_gibibyte = 1024
default_seconds_between_alive_lines = 60
seconds_between_looks = 1
longest_printed_line = 240
most_hypothesis_lines = 12
read_size = 1 << 20
carried_tail = 400
no_core_file = (0, 0)

folder = os.path.dirname(os.path.abspath(__file__))
library = os.path.join(os.path.dirname(folder), "primitives")
proverif = os.environ["PROVERIF"]
work_dir = os.environ["MEASURE_WORK_DIR"]
checks_at_once = int(os.environ.get("CHECKS_AT_ONCE", default_checks_at_once))
seconds_between_alive_lines = int(os.environ.get("ALIVE_SECONDS", default_seconds_between_alive_lines))
memory_limit_bytes = memory_per_check_gib * mebibytes_per_gibibyte * kibibytes_per_mebibyte * bytes_per_kibibyte

rules_line = re.compile(rb"(\d+) rules inserted\. Base: (\d+) rules \((\d+) with conclusion selected\)\. Queue: (\d+) rules\.")
markers = {"query": b"Starting query", "derivation": b"goal reachable: ",
           "trace not found": b"Could not find a trace", "trace found": b"A trace has been found"}


def say(text):
    line = time.strftime("%H:%M:%S") + " " + text
    print(line[:longest_printed_line], flush=True)


class Variant:
    def __init__(self, name, expected, earlier):
        self.name, self.expected, self.earlier = name, expected, earlier
        self.output_name = os.path.join(work_dir, name + ".out")
        self.process = None
        self.started = None
        self.read_offset = 0
        self.tail = b""
        self.rules = None
        self.counts = {marker: 0 for marker in markers}
        self.answer = None

    def start(self):
        def limits():
            resource.setrlimit(resource.RLIMIT_AS, (memory_limit_bytes, memory_limit_bytes))
            resource.setrlimit(resource.RLIMIT_CORE, no_core_file)
        with open(self.output_name, "wb") as output:
            self.process = subprocess.Popen([proverif, "-lib", library, os.path.join(folder, self.name + ".pv")],
                                            stdout=output, stderr=subprocess.STDOUT, cwd=work_dir,
                                            preexec_fn=limits)
        self.started = time.monotonic()
        say(f"start {self.name}; earlier: {self.earlier}")

    def seconds(self):
        return round(time.monotonic() - self.started)

    def look(self):
        """Reads what ProVerif has written since the last look, without keeping it."""
        with open(self.output_name, "rb") as output:
            output.seek(self.read_offset)
            while True:
                chunk = output.read(read_size)
                if not chunk:
                    break
                self.read_offset += len(chunk)
                text = self.tail + chunk
                found = list(rules_line.finditer(text))
                if found:
                    self.rules = found[-1].groups()
                for marker, words in markers.items():
                    self.counts[marker] += text.count(words) - self.tail.count(words)
                self.tail = text[-carried_tail:]

    def stage(self):
        if self.counts["trace found"]:
            return "trace found"
        if self.counts["derivation"]:
            return (f"looking for a trace: derivations {self.counts['derivation']}, "
                    f"without a trace {self.counts['trace not found']}")
        if self.counts["query"]:
            return "solving the query"
        return "building the rules"

    def memory(self):
        values = {}
        try:
            with open(f"/proc/{self.process.pid}/status") as status:
                for line in status:
                    key, _, rest = line.partition(":")
                    if key in ("VmRSS", "VmHWM"):
                        values[key] = int(rest.split()[0]) // kibibytes_per_mebibyte
        except OSError:
            pass
        return values.get("VmRSS", 0), values.get("VmHWM", 0)

    def alive_line(self):
        self.look()
        now, peak = self.memory()
        rules = ("no rules line yet" if self.rules is None else
                 "rules inserted {}, base {} ({} selected), queue {}".format(*(int(v) for v in self.rules)))
        say(f"  {self.name}: {self.seconds()} s, memory {now} MiB (peak {peak}); {self.stage()}; {rules}")

    def finish(self, status, usage):
        self.look()
        seconds = self.seconds()
        peak = usage.ru_maxrss // kibibytes_per_mebibyte
        results, hypothesis, left = [], [], 0
        with open(self.output_name, "rb") as output:
            for raw in output:
                line = raw.decode(errors="replace").rstrip("\n")
                if left and (not line.strip() or line.startswith("RESULT ")):
                    left = 0
                if left:
                    hypothesis.append(line)
                    left -= 1
                if line.startswith("A trace has been found, assuming the following hypothesis"):
                    hypothesis, left = [], most_hypothesis_lines
                if line.startswith("RESULT "):
                    results.append(line)
        if os.WIFSIGNALED(status):
            self.answer = "nothing: ended by " + signal.Signals(os.WTERMSIG(status)).name
        elif not results:
            self.answer = "nothing: ProVerif ended with status " + str(os.WEXITSTATUS(status))
        elif all(line.endswith("is true.") for line in results):
            self.answer = "true"
        elif any(line.endswith("is false.") for line in results):
            self.answer = "false"
        else:
            self.answer = "cannot be proved"
        verdict = "PASS" if self.expected in ("any", self.answer) else "FAIL"
        say(f"{verdict} {self.name}: {self.answer} (expected {self.expected}) in {seconds} s, peak {peak} MiB; "
            f"{self.stage()}; earlier: {self.earlier}")
        if hypothesis:
            say(f"  the hypothesis of the trace of {self.name}:")
            for line in hypothesis:
                say("    " + line.strip())
        return verdict


def main():
    os.makedirs(work_dir, exist_ok=True)
    with open(os.path.join(folder, "variants.tsv")) as table:
        rows = [line.rstrip("\n").split("\t") for line in table][1:]
    waiting = [Variant(*row) for row in rows]
    total = len(waiting)
    running, verdicts = {}, []
    say(f"{total} variants, {checks_at_once} at once, {memory_per_check_gib} GiB of memory each; "
        f"outputs in {work_dir}")
    last_alive = time.monotonic()
    try:
        while waiting or running:
            while waiting and len(running) < checks_at_once:
                variant = waiting.pop(0)
                variant.start()
                running[variant.process.pid] = variant
            for pid in list(running):
                ended, status, usage = os.wait4(pid, os.WNOHANG)
                if ended:
                    verdicts.append(running.pop(pid).finish(status, usage))
            if time.monotonic() - last_alive >= seconds_between_alive_lines:
                last_alive = time.monotonic()
                say(f"alive: {len(verdicts)} of {total} done, {len(running)} running")
                for variant in running.values():
                    variant.alive_line()
            time.sleep(seconds_between_looks)
    except KeyboardInterrupt:
        # os.kill, not Popen.kill: Popen.kill would reap a variant that Ctrl-C has ended already,
        # and its status and peak memory would be lost.
        for pid in running:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid, variant in running.items():
            _, status, usage = os.wait4(pid, 0)
            verdicts.append(variant.finish(status, usage))
        say(f"stopped by the user: {len(verdicts)} of {total} done")
        return 1
    say(f"{len(verdicts)} of {total} done")
    say("ALL PASS" if all(verdict == "PASS" for verdict in verdicts) else "SOME FAILED")
    return 0 if all(verdict == "PASS" for verdict in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
