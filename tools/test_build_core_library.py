# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the build of the library of one commit (tools/build_core_library.sh), on a small package in
place of the implementation: the test needs git, a C compiler and the toolchain of rust-toolchain.toml."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "build_core_library.sh"
TOOLCHAIN = "rust-toolchain.toml"
SYSTEM_LIBRARIES = "system libraries: "
# The package that the script builds, with one function, so that it is built at once.
PACKAGE = """[package]
name = "cpb-ffi"
version = "0.0.0"
edition = "2024"

[lib]
crate-type = ["staticlib"]
"""
LOCK = """version = 4

[[package]]
name = "cpb-ffi"
version = "0.0.0"
"""
SOURCE = """#[unsafe(no_mangle)]
pub extern "C" fn cpb_interface_version() -> u32 {
    0
}
"""
AUTHOR = ("-c", "user.name=test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false")


class BuildOfTheLibraryTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.repository = Path(folder.name) / "repository"
        self.output = Path(folder.name) / "library"
        (self.repository / "src").mkdir(parents=True)
        (self.repository / "Cargo.toml").write_text(PACKAGE)
        (self.repository / "Cargo.lock").write_text(LOCK)
        (self.repository / "src" / "lib.rs").write_text(SOURCE)
        shutil.copy(ROOT / TOOLCHAIN, self.repository / TOOLCHAIN)
        self.git("init", "--quiet")
        self.git("add", ".")
        self.git(*AUTHOR, "commit", "--quiet", "--no-verify", "--message", "A small library")

    def git(self, *arguments: str) -> str:
        command = ["git", "-C", str(self.repository), *arguments]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()

    def build(self, **variables: str) -> list[str]:
        """Builds the library and gives the lines of build-info.txt."""
        environment = {**os.environ, "CPB_REPOSITORY": str(self.repository), **variables}
        command = ["sh", str(SCRIPT), self.git("rev-parse", "HEAD"), str(self.output)]
        built = subprocess.run(command, env=environment, capture_output=True, text=True, check=False)
        self.assertEqual(built.returncode, 0, built.stderr)
        self.assertTrue((self.output / "libcpb.so").is_file())
        return (self.output / "build-info.txt").read_text().splitlines()

    def test_the_library_is_built_without_optimization_when_asked(self) -> None:
        self.assertIn("build: unoptimized", self.build(CPB_LIBRARY_BUILD="unoptimized"))

    def test_the_system_libraries_are_read_without_the_codes_of_colours(self) -> None:
        lines = self.build(CARGO_TERM_COLOR="always")
        libraries = next(line for line in lines if line.startswith(SYSTEM_LIBRARIES)).removeprefix(SYSTEM_LIBRARIES)
        self.assertIn("-lc", libraries.split())
        self.assertTrue(all(library.startswith("-l") for library in libraries.split()), libraries)


if __name__ == "__main__":
    unittest.main()
