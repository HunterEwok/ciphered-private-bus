# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for build_platforms.py and reproducible_build.py: the commands of a platform, the table of the
document, that CI builds every group, and what a comparison of two builds finds.

Run: python3 -m unittest discover -s .github/scripts -p 'test_build_platforms.py'
"""

import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_platforms as p
import measure_library as m
import reproducible_build as r

WORKFLOW = p.ROOT / ".github" / "workflows" / "platforms.yml"
READY = p.Platform("x86_64-unknown-linux-gnu", "Linux", "linux")
FROM_SOURCE = p.Platform("mips-unknown-linux-musl", "MIPS", "linux", standard_library="source")
XTENSA = p.Platform("xtensa-esp32s3-none-elf", "ESP32-S3", "esp", compiler="xtensa")
# The profile of Cargo.toml that optimizes a whole library at once.
PROFILE = "microcontroller"


def matrix_values(key):
    """The values of a list of the matrices of the workflow."""
    lists = re.findall(rf"^ +{key}: \[([^\]]*)\]$", WORKFLOW.read_text(encoding="utf-8"), re.MULTILINE)
    return [value.strip() for values in lists for value in values.split(",")]


class PlatformFile(unittest.TestCase):
    def setUp(self):
        self.platforms = p.read_platforms(p.PLATFORMS.read_text(encoding="utf-8"))

    def test_ci_builds_every_group_once(self):
        self.assertEqual(sorted(matrix_values("group")), sorted({platform.group for platform in self.platforms}))

    def test_ci_builds_twice_only_platforms_of_the_file(self):
        targets = matrix_values("target")
        self.assertTrue(targets)
        self.assertLessEqual(set(targets), {platform.triple for platform in self.platforms})

    def test_ci_runs_the_tests_on_every_emulated_platform(self):
        emulated = {platform.triple for platform in self.platforms if platform.tests == "emulator"}
        found = set(re.findall(r"^ +- triple: (\S+)$", WORKFLOW.read_text(encoding="utf-8"), re.MULTILINE))
        self.assertEqual(found, emulated)

    def test_the_document_holds_the_table(self):
        self.assertEqual(p.write_table(self.platforms, check=True), 0)

    def test_an_unknown_word_is_refused(self):
        for line in ('color = "red"', 'tests = "maybe"', 'compiler = "other"', 'standard_library = "none"'):
            with self.subTest(line), self.assertRaises(p.PlatformError):
                p.read_platforms(f'[platform.some-target]\nsystem = "Some"\ngroup = "one"\n{line}\n')


class Commands(unittest.TestCase):
    def test_a_ready_platform_is_a_plain_build(self):
        command = p.build_command(READY)
        self.assertEqual(command[:2], ["cargo", "build"])
        self.assertNotIn("-Z", command)
        self.assertEqual(p.build_environment(READY), {})
        for package in p.LIBRARY_PACKAGES:
            self.assertIn(package, command)

    def test_a_platform_without_standard_library_builds_it(self):
        self.assertEqual(p.build_command(FROM_SOURCE)[-2:], ["-Z", "build-std=std,panic_abort"])
        self.assertEqual(p.build_environment(FROM_SOURCE), {"RUSTC_BOOTSTRAP": "1"})

    def test_xtensa_has_its_own_compiler_and_no_system(self):
        command = p.build_command(XTENSA)
        self.assertEqual(command[1], "+xtensa")
        self.assertEqual(command[-1], "build-std=core,alloc")

    def test_a_library_optimized_at_once_is_asked_for_alone(self):
        commands = p.whole_library_commands(READY, PROFILE)
        self.assertEqual(len(commands), len(p.LIBRARY_PACKAGES))
        for command, package in zip(commands, p.LIBRARY_PACKAGES, strict=True):
            self.assertEqual(command[:4], ["cargo", "rustc", "--crate-type", "staticlib"])
            self.assertEqual([word for word in command if word in p.LIBRARY_PACKAGES], [package])
            self.assertEqual(command[command.index("--profile") + 1], PROFILE)

    def test_only_what_is_needed_is_installed(self):
        self.assertEqual(p.prepare_commands([READY]), [["rustup", "target", "add", READY.triple]])
        self.assertEqual(p.prepare_commands([FROM_SOURCE]), [["rustup", "component", "add", "rust-src"]])
        self.assertEqual(p.prepare_commands([XTENSA]), [])

    def test_every_platform_is_built_after_one_failed(self):
        built = []

        def run(command, _environment):
            built.append(command)
            return FROM_SOURCE.triple not in command

        errors = io.StringIO()
        replaced = mock.patch.object(p, "run", run)
        with replaced, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            status = p.build_group([FROM_SOURCE, READY], "linux")
        self.assertEqual(status, 1)
        self.assertIn(FROM_SOURCE.triple, errors.getvalue())
        self.assertIn(p.build_command(READY), built)


class Table(unittest.TestCase):
    def test_the_table_replaces_the_old_one(self):
        document = f"before\n{p.TABLE_BEGIN}\nold\n{p.TABLE_END}\nafter\n"
        text = p.with_table(document, p.table_text([READY]))
        self.assertNotIn("old", text)
        self.assertIn(f"| Linux | `{READY.triple}` | Built |", text)
        self.assertTrue(text.startswith("before\n"))
        self.assertTrue(text.endswith("\nafter\n"))

    def test_a_document_without_marks_is_refused(self):
        with self.assertRaises(p.PlatformError):
            p.with_table("no table", "")

    def test_an_outdated_table_is_named(self):
        with tempfile.TemporaryDirectory() as folder:
            document = Path(folder, "platforms.md")
            document.write_text(f"{p.TABLE_BEGIN}\nold\n{p.TABLE_END}\n", encoding="utf-8")
            with mock.patch.object(p, "DOCUMENT", document), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(p.write_table([READY], check=True), 1)
                self.assertEqual(p.write_table([READY], check=False), 0)
                self.assertEqual(p.write_table([READY], check=True), 0)


class ReproducibleBuild(unittest.TestCase):
    def test_no_name_depends_on_the_folders_or_the_run_of_a_build(self):
        place = r.Place(Path("/work/repository"), Path("/work/cargo-folder"))
        flags = r.compiler_flags(place, Path("/toolchain"), "abc")
        self.assertEqual(
            flags,
            [
                "--remap-path-prefix=/work/repository=/source",
                "--remap-path-prefix=/work/cargo-folder=/cargo",
                "--remap-path-prefix=/toolchain/lib/rustlib/src/rust=/rustc/abc",
                "-Cllvm-args=-use-source-filename-for-promoted-locals",
            ],
        )

    def test_the_commit_of_the_compiler_is_read(self):
        self.assertEqual(r.compiler_commit("rustc 1.0\ncommit-hash: abc\nhost: x\n"), "abc")
        with self.assertRaises(r.BuildError):
            r.compiler_commit("rustc 1.0\n")

    def test_the_two_places_differ_in_length(self):
        self.assertEqual(len({len(name) for name in r.PLACES}), len(r.PLACES))

    def test_equal_and_different_libraries(self):
        with tempfile.TemporaryDirectory() as folder:
            first, same, other = (Path(folder, name) for name in ("first.a", "same.a", "other.a"))
            first.write_bytes(b"bytes")
            same.write_bytes(b"bytes")
            other.write_bytes(b"other")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertTrue(r.compare([(first, same)]))
                self.assertFalse(r.compare([(first, same), (first, other)]))

    def test_the_object_files_that_differ_are_named(self):
        first = {"same.o": b"1", "changed.o": b"1", "only-first.o": b"1"}
        second = {"same.o": b"1", "changed.o": b"2", "only-second.o": b"1"}
        self.assertEqual(r.differing_members(first, second), ["changed.o", "only-first.o", "only-second.o"])

    def test_the_libraries_stand_in_the_folder_of_their_profile(self):
        place = r.Place(Path("/work/repository"), Path("/work/cargo-folder"))
        for wanted, count in ((r.WHOLE_INTERFACE, 1), (m.Build(["--no-default-features"], [], PROFILE, True), 2)):
            with (
                self.subTest(profile=wanted.profile),
                mock.patch.object(r, "run") as run,
                mock.patch.object(r, "build_environment", return_value={}),
                mock.patch.object(r, "library_files", side_effect=lambda folder: [folder]),
            ):
                files = r.build(READY, place, wanted)
                self.assertEqual(files, [place.source / "target" / "reproducible" / READY.triple / wanted.profile])
                self.assertEqual(run.call_count, count)
                for call in run.call_args_list:
                    self.assertLessEqual(set(wanted.cargo_arguments), set(call.args[0]))

    def test_a_profile_that_leaves_the_library_in_parts_is_refused(self):
        place = r.Place(Path("/work/repository"), Path("/work/cargo-folder"))
        with self.assertRaisesRegex(r.BuildError, PROFILE):
            r.build(READY, place, m.Build([], [], PROFILE))

    def test_a_missing_library_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(r.BuildError):
            r.library_files(Path(folder))


if __name__ == "__main__":
    unittest.main()
