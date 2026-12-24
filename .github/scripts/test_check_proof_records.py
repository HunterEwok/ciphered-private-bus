# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_proof_records.py: the hash of each model is the one the script of its checks prints,
on the model itself and on a small text; and an output or a file of records is refused for each reason.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_proof_records.py'
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_proof_records as p

MODELS = p.ROOT / "models"

BUS = """# a comment

sort device   # a sort
safety [one] !dup\t
  # an indented comment
"""
KEYS = """/* a header
   of two lines */
theory keys // the name
#ifdef NO_PIPE_END
restriction PipeOnce: "short"
#else
restriction PipeOnce: "full"
#endif
#ifdef not NO_PIPE_END
rule EndPipe: [] --> []

#endif
#ifdef not NO_GROUP_COPY
rule TakeCopy: [] --> []
#endif
#ifdef not WITHOUT_ORIGIN & not NO_GROUP_COPY
rule Origin: [] --> []
#else
rule NoOrigin: [] --> []
#endif
"""
PROVERIF_PARTS = {
    "primitives.pvl": "(* a comment\n   of two lines *)\ntype key.  \n\n",
    "sessions.pv": "query true. (* why *)\n",
    "bootstrap.pv": "process 0\n",
}


def lines_of(script: Path, first: str, last: str) -> str:
    """The lines of a script from the one that begins with `first` to the one that begins with `last`."""
    lines = script.read_text(encoding="utf-8").splitlines()
    begin = next(index for index, line in enumerate(lines) if line.startswith(first))
    end = next(index for index, line in enumerate(lines) if index >= begin and line.startswith(last))
    return "\n".join(lines[begin : end + 1])


def printed_hash(shell: str, script: str, folder: Path) -> str:
    """The hash that lines of a script print in a folder."""
    done = subprocess.run([shell, "-c", script], cwd=folder, check=True, capture_output=True, text=True)
    return re.search(r"[0-9a-f]{64}", done.stdout)[0]


def bus_hash(folder: Path) -> str:
    begin = 'echo "model $(sed'
    return printed_hash("sh", lines_of(MODELS / "bus" / "check_bus.sh", begin, begin), folder)


def keys_hash(folder: Path) -> str:
    script = MODELS / "keys" / "check_keys.sh"
    flags = [lines_of(script, flag, flag) for flag in ("PIPE_FLAG=", "COPY_FLAG=")]
    model = lines_of(script, 'awk -v f="$PIPE_FLAG" -v g="$COPY_FLAG"', 'echo "model ')
    with tempfile.TemporaryDirectory() as work:
        return printed_hash("sh", "\n".join([f"T='{work}'", *flags, model]), folder)


def keys_proverif_hash(folder: Path) -> str:
    script = MODELS / "keys-proverif" / "check_keys_proverif.sh"
    model = lines_of(script, 'model_hash="$(', 'say "model code sha256')
    return printed_hash("bash", f'say() {{ echo "$*"; }}\nmodel_dir=.\n{model}', folder)


def bus_ivy_hash(folder: Path) -> str:
    program = "import sys; sys.path.insert(0, sys.argv[1]); import check_bus_ivy as c; "
    program += "print(c.code_hash(open('bus.ivy', encoding='utf-8').read()))"
    command = [sys.executable, "-B", "-c", program, str(MODELS / "bus-ivy")]
    done = subprocess.run(command, cwd=folder, check=True, capture_output=True, text=True)
    return done.stdout.strip()


SCRIPTS = {"bus": bus_hash, "bus-ivy": bus_ivy_hash, "keys": keys_hash, "keys-proverif": keys_proverif_hash}
SMALL_MODELS = {
    "bus": {"bus.pyv": BUS},
    "bus-ivy": {"bus.ivy": BUS},
    "keys": {"keys.spthy": KEYS},
    "keys-proverif": PROVERIF_PARTS,
}

# What each script prints, with HASH for the hash of the small model.
OUTPUTS = {
    "bus": """\
19:57:11 file  00  bus.pyv
19:57:11 model HASH  bus.pyv without comments
19:57:11 tool  mypyvy cd80557, Z3 5.5.0
19:57:29 PASS reachable a_run (goal 8)
20:05:14 PASS proof of the whole model: 30 obligations, the initial state and 2 steps in 3 questions
20:05:14 PASS proof of the whole model, second solver (CVC4 version 1.8): 30 obligations, the initial state and 2 steps
20:05:15 checks: 11 (the steps of the proof once), the initial state and the control
20:13:45 result by both solvers, each by itself: the same answer on every question
20:13:45 ALL PASS
""",
    "bus-ivy": """\
2026-12-23T22:34:52.8386047Z Ivy (ms-ivy) 1.8.26
2026-12-23T22:34:52.8386884Z Z3 5.5.0
2026-12-23T22:34:52.8615802Z model code sha256 HASH
2026-12-23T22:34:52.8616421Z 14 conditions, at the start and after 5 steps; 2 assertions; 86 checks
2026-12-23T22:35:27.3166008Z passed 86, failed 0, expected 86
2026-12-23T22:35:27.3167056Z ALL PASS
""",
    "keys": """\
file  00  keys.spthy
tool  tamarin-prover 1.12.0, jobs 4
tool  1111111111111111111111111111111111111111111111111111111111111111  /tools/tamarin-prover
tool  2222222222222222222222222222222222222222222222222222222222222222  /tools/maude
model HASH  keys.spthy with NO_PIPE_END and NO_GROUP_COPY off, comments left out
PASS property packet_is_authentic, 12 steps, 3 s (goal 7)
checks: 6 lemmas (3 property, 1 helper, 2 run), 4 breakages, 1 variants that keep a lemma, the well-formedness of each
ALL PASS
""",
    "keys-proverif": """\
22:35:13 tool: Proverif 2.05. Cryptographic protocol verifier, by its authors
22:35:13 model code sha256: HASH
22:39:49 kind property: 3 checks, 3 PASS, 0 FAIL, time 5 s (sum over the checks), largest peak 2 MiB
22:39:49 kind run: 2 checks, 2 PASS, 0 FAIL, time 5 s (sum over the checks), largest peak 2 MiB
22:39:49 kind breakage: 4 checks, 4 PASS, 0 FAIL, time 5 s (sum over the checks), largest peak 2 MiB
22:39:49 ALL PASS
""",
}
SAID = {
    "bus": (
        ["mypyvy, commit cd80557", "Z3 5.5.0", "CVC4 1.8"],
        ["30 obligations, 2 steps", "11 checks", "both solvers agree"],
    ),
    "bus-ivy": (["Ivy 1.8.26", "Z3 5.5.0"], ["14 conditions, 5 steps, 2 assertions", "86 checks"]),
    "keys": (
        ["Tamarin prover 1.12.0", f"Maude, program with the SHA-256 {'2' * 64}"],
        ["6 lemmas, 4 breakages, 1 variants that keep a lemma"],
    ),
    "keys-proverif": (["ProVerif 2.05"], ["3 properties", "2 runs", "4 breakages"]),
}


class SmallModels(unittest.TestCase):
    """A repository with four small models."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for name, files in SMALL_MODELS.items():
            folder = self.root / "models" / name
            folder.mkdir(parents=True)
            for file, text in files.items():
                (folder / file).write_text(text, encoding="utf-8")

    def output(self, name: str) -> str:
        return OUTPUTS[name].replace("HASH", p.model_hash(self.root, name))

    def record(self, name: str, output: str) -> None:
        path = self.root / "output.txt"
        path.write_text(output, encoding="utf-8")
        p.write_record(self.root, name, path)

    def record_all(self) -> None:
        for name in p.MODELS:
            self.record(name, self.output(name))

    def change(self, path: Path, old: str, new: str) -> None:
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")


class Hashes(SmallModels):
    def test_hash_of_each_model_is_the_one_its_script_prints(self) -> None:
        for name, script in SCRIPTS.items():
            with self.subTest(name):
                self.assertEqual(p.model_hash(p.ROOT, name), script(MODELS / name))

    def test_hash_of_each_small_model_is_the_one_the_script_prints(self) -> None:
        for name, script in SCRIPTS.items():
            with self.subTest(name):
                self.assertEqual(p.model_hash(self.root, name), script(self.root / "models" / name))

    def test_code_of_the_keys_model_has_the_searches_off(self) -> None:
        code = p.keys_code(self.root / "models" / "keys")
        self.assertIn('PipeOnce: "full"', code)
        self.assertIn("rule EndPipe", code)
        self.assertIn("#ifdef not WITHOUT_ORIGIN\n", code)
        self.assertNotIn("NO_", code)


class Records(SmallModels):
    def test_records_from_the_outputs_pass(self) -> None:
        self.record_all()
        self.assertEqual(p.errors_of(self.root), [])

    def test_record_says_what_the_output_says(self) -> None:
        for name, (tools, proved) in SAID.items():
            with self.subTest(name):
                record = p.record_of(name, self.output(name), p.model_hash(self.root, name))
                self.assertEqual((record["tools"], record["proved"]), (tools, proved))

    def test_changed_comment_needs_no_new_record(self) -> None:
        self.record_all()
        self.change(self.root / "models" / "bus" / "bus.pyv", "# a comment", "# another comment\n\n")
        self.change(self.root / "models" / "keys" / "keys.spthy", "a header", "another header")
        self.change(self.root / "models" / "keys-proverif" / "primitives.pvl", "a comment", "another comment")
        self.assertEqual(p.errors_of(self.root), [])

    def test_changed_code_needs_a_new_record(self) -> None:
        self.record_all()
        changes = {
            "bus": ("bus.pyv", "!dup", "dup"),
            "bus-ivy": ("bus.ivy", "!dup", "dup"),
            "keys": ("keys.spthy", "rule EndPipe", "rule EndOfPipe"),
            "keys-proverif": ("sessions.pv", "true", "false"),
        }
        for name, (file, old, new) in changes.items():
            self.change(self.root / "models" / name / file, old, new)
        errors = p.errors_of(self.root)
        self.assertEqual(len(errors), len(changes))
        for name, error in zip(sorted(changes), errors, strict=True):
            self.assertIn(f"[{name}]: the code of the model changed", error)

    def test_model_without_a_record_is_refused(self) -> None:
        self.record("bus", self.output("bus"))
        self.assertIn("models/keys has no record", p.errors_of(self.root))

    def test_missing_file_of_records_is_refused(self) -> None:
        self.assertEqual(p.errors_of(self.root), ["models/proofs.toml is missing"])

    def test_record_without_a_model_is_refused(self) -> None:
        self.record_all()
        shutil.rmtree(self.root / "models" / "bus-ivy")
        self.assertEqual(p.errors_of(self.root), ["[bus-ivy]: there is no such model in models/"])

    def test_model_the_program_does_not_know_is_refused(self) -> None:
        self.record_all()
        (self.root / "models" / "third").mkdir()
        self.assertIn("models/third: this program does not know how to hash it", p.errors_of(self.root))

    def test_file_changed_by_hand_is_refused(self) -> None:
        self.record_all()
        self.change(self.root / p.RECORDS, "[bus]\n", "[bus]\n\n")
        self.assertIn("is not as this program writes it", p.errors_of(self.root)[0])

    def test_record_with_another_field_is_refused(self) -> None:
        self.record_all()
        self.change(self.root / p.RECORDS, "[bus]\n", "[bus]\nnote = 'x'\n")
        self.assertIn("and no other", p.errors_of(self.root)[0])


class Outputs(SmallModels):
    def refused(self, name: str, output: str, why: str) -> None:
        with self.assertRaisesRegex(p.RecordError, why):
            self.record(name, output)
        self.assertFalse((self.root / p.RECORDS).exists())

    def test_output_of_another_model_is_refused(self) -> None:
        self.refused("bus", OUTPUTS["bus"].replace("HASH", "0" * 64), "of another model")

    def test_output_without_the_hash_is_refused(self) -> None:
        self.refused("bus", self.output("keys"), "does not name the hash")

    def test_output_that_does_not_end_is_refused(self) -> None:
        for name in p.MODELS:
            with self.subTest(name):
                self.refused(name, self.output(name).replace("ALL PASS", ""), "does not end with ALL PASS")

    def test_output_of_a_part_of_the_checks_is_refused(self) -> None:
        part = self.output("keys").replace("ALL PASS", "PART PASS: 2 of 11 checks")
        self.refused("keys", part, "does not end with ALL PASS")
        self.refused("keys", f"{part}ALL PASS\n", "PART PASS")

    def test_output_with_a_failed_check_is_refused(self) -> None:
        self.refused("bus", self.output("bus").replace("PASS reachable", "FAIL reachable"), "FAIL reachable")

    def test_output_of_the_first_solver_alone_is_refused(self) -> None:
        alone = re.sub(r".*(?:second solver|both solvers).*\n", "", self.output("bus"))
        self.refused("bus", alone, "has no line like")

    def test_output_with_fewer_checks_than_expected_is_refused(self) -> None:
        self.refused("bus-ivy", self.output("bus-ivy").replace("passed 86", "passed 85"), "has no line like")


if __name__ == "__main__":
    unittest.main()
