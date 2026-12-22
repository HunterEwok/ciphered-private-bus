#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok
"""Measures where ProVerif spends its time on the variants listed in variants.tsv.

Each variant is a ProVerif file of this folder. At most CHECKS_AT_ONCE of them run at once, the
first rows of the list first. Every minute a line per running variant says its time, its memory,
the last numbers of rules that ProVerif printed, and how far it has come: building the rules,
solving the query, looking for a trace. At the end of a variant a line gives its answer, its
seconds, its peak memory and the earlier answer that the list names. Ctrl-C stops every variant
and prints the answers so far. A variant without an answer after NO_ANSWER_SECONDS is stopped and
gives "no answer in N s" with its last numbers of rules, so the block ends by itself.

A variant whose file has "set verboseRules = true." prints every rule it makes. Those rules are
not written to its output: they are counted as they come, by the head of the conclusion, by the
head of the selected fact and by size, and the alive lines and the last lines give the counts.

Environment: PROVERIF (the program), MEASURE_WORK_DIR (where the outputs go), CHECKS_AT_ONCE,
ALIVE_SECONDS (the seconds between alive lines) and NO_ANSWER_SECONDS.
"""
import os
import re
import resource
import signal
import subprocess
import sys
import threading
import time
from collections import Counter

default_checks_at_once = 8
memory_per_check_gib = 8
bytes_per_kibibyte = 1024
kibibytes_per_mebibyte = 1024
mebibytes_per_gibibyte = 1024
default_seconds_between_alive_lines = 60
default_no_answer_seconds = 180
seconds_between_looks = 1
longest_printed_line = 240
most_hypothesis_lines = 12
read_size = 1 << 20
carried_tail = 400
no_core_file = (0, 0)
rules_shown_setting = b"set verboseRules = true."
large_rule_characters = 4000
heads_shown = 4
rules_between_kept_numbers = 200

folder = os.path.dirname(os.path.abspath(__file__))
library = os.path.join(os.path.dirname(folder), "primitives")
proverif = os.environ["PROVERIF"]
work_dir = os.environ["MEASURE_WORK_DIR"]
checks_at_once = int(os.environ.get("CHECKS_AT_ONCE", default_checks_at_once))
seconds_between_alive_lines = int(os.environ.get("ALIVE_SECONDS", default_seconds_between_alive_lines))
no_answer_seconds = int(os.environ.get("NO_ANSWER_SECONDS", default_no_answer_seconds))
memory_limit_bytes = memory_per_check_gib * mebibytes_per_gibibyte * kibibytes_per_mebibyte * bytes_per_kibibyte

rules_line = re.compile(rb"(\d+) rules inserted\. Base: (\d+) rules \((\d+) with conclusion selected\)\. Queue: (\d+) rules\.")
first_word = re.compile(r"[A-Za-z][A-Za-z0-9_']*")
numbered_word = re.compile(r"_[0-9]+$")
selected_hypothesis = b"Rule with hypothesis fact "
selected_conclusion = b"Rule with conclusion selected:"
query_start = b"Starting query"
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
        self.stopped_without_answer = False
        with open(os.path.join(folder, name + ".pv"), "rb") as model:
            self.counting = rules_shown_setting in model.read()
        self.reader = None
        self.conclusions, self.selected = Counter(), Counter()
        self.rules_shown, self.longest_rule, self.large_rules = 0, 0, 0

    def start(self):
        def limits():
            resource.setrlimit(resource.RLIMIT_AS, (memory_limit_bytes, memory_limit_bytes))
            resource.setrlimit(resource.RLIMIT_CORE, no_core_file)
        command = [proverif, "-lib", library, os.path.join(folder, self.name + ".pv")]
        if self.counting:
            self.process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                            cwd=work_dir, preexec_fn=limits)
            self.reader = threading.Thread(target=self.count_rules, daemon=True)
            self.reader.start()
        else:
            with open(self.output_name, "wb") as output:
                self.process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT, cwd=work_dir,
                                                preexec_fn=limits)
        self.started = time.monotonic()
        say(f"start {self.name}; earlier: {self.earlier}")

    def count_rules(self):
        """Counts the rules that ProVerif prints and writes every other line to the output."""
        stage = ""
        rule_follows = False
        with open(self.output_name, "wb") as output:
            for raw in self.process.stdout:
                if raw.startswith(selected_hypothesis):
                    self.selected[stage + head(raw.split(b" selected: ", 1)[-1])] += 1
                    rule_follows = True
                elif raw.startswith(selected_conclusion):
                    self.selected[stage + "conclusion"] += 1
                    rule_follows = True
                elif rule_follows:
                    rule_follows = False
                    rule = raw.rstrip()
                    self.rules_shown += 1
                    self.conclusions[stage + head(rule.rsplit(b" -> ", 1)[-1])] += 1
                    self.longest_rule = max(self.longest_rule, len(rule))
                    self.large_rules += len(rule) > large_rule_characters
                elif rules_line.search(raw):
                    if self.rules_shown % rules_between_kept_numbers == 0:
                        output.write(raw)
                        output.flush()
                elif raw.strip():
                    if raw.startswith(query_start):
                        stage = "query: "
                    output.write(raw)
                    output.flush()

    def count_lines(self):
        def listed(counter):
            return ", ".join(f"{name} {count}" for name, count in counter.most_common(heads_shown))
        say(f"    {self.name}: rules shown {self.rules_shown}; longest {self.longest_rule} characters, "
            f"{self.large_rules} over {large_rule_characters}")
        say(f"    conclusions: {listed(self.conclusions)}")
        say(f"    selected: {listed(self.selected)}")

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
        if self.counting:
            self.count_lines()

    def finish(self, status, usage):
        if self.reader:
            self.reader.join()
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
        if self.stopped_without_answer:
            rules = ("no rules line" if self.rules is None else
                     "last: rules inserted {}, base {} ({} selected), queue {}".format(*(int(v) for v in self.rules)))
            self.answer = f"no answer in {no_answer_seconds} s, {rules}"
        elif os.WIFSIGNALED(status):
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
        if self.counting:
            self.count_lines()
        if hypothesis:
            say(f"  the hypothesis of the trace of {self.name}:")
            for line in hypothesis:
                say("    " + line.strip())
        return verdict


def head(fact):
    """The predicate and the first function of a fact, as in attacker(sign or event(TransferPacketAccepted.
    A variable or a name stands as attacker(v), with its number left out; a tuple as attacker(tuple."""
    words = fact.decode(errors="replace").strip().split("(")
    if len(words) < 2:
        return words[0]
    found = first_word.match(words[1])
    if not found:
        return words[0] + "(tuple"
    word = numbered_word.sub("", found.group(0))
    return words[0] + "(" + (word if len(words) > 2 else word + ")")


def main():
    os.makedirs(work_dir, exist_ok=True)
    with open(os.path.join(folder, "variants.tsv")) as table:
        rows = [line.rstrip("\n").split("\t") for line in table][1:]
    waiting = [Variant(*row) for row in rows]
    total = len(waiting)
    running, verdicts = {}, []
    say(f"{total} variants, {checks_at_once} at once, {memory_per_check_gib} GiB of memory each; each without "
        f"an answer is stopped after {no_answer_seconds} s; outputs in {work_dir}")
    last_alive = time.monotonic()
    try:
        while waiting or running:
            while waiting and len(running) < checks_at_once:
                variant = waiting.pop(0)
                variant.start()
                running[variant.process.pid] = variant
            for pid, variant in running.items():
                if not variant.stopped_without_answer and variant.seconds() >= no_answer_seconds:
                    variant.stopped_without_answer = True
                    os.kill(pid, signal.SIGKILL)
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
