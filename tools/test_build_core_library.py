# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the build of the library of one commit (tools/build_core_library.sh), on a small package in
place of the implementation: the test needs git, a C compiler and the toolchain of rust-toolchain.toml."""

import os
import re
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

[dependencies]
dependency = { path = "dependency" }
"""
DEPENDENCY = """[package]
name = "dependency"
version = "0.0.0"
edition = "2024"
"""
LOCK = """version = 4

[[package]]
name = "cpb-ffi"
version = "0.0.0"
dependencies = ["dependency"]

[[package]]
name = "dependency"
version = "0.0.0"
"""
SOURCE = """#[unsafe(no_mangle)]
pub extern "C" fn cpb_api_version() -> u32 {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_poll_deadline(number: u32) -> u32 {
    if number > 3 { dependency::other(number) } else { number }
}

#[unsafe(no_mangle)]
pub static OPTIMIZATION: [&str; 2] = [concat!("the package at level ", env!("LEVEL")), dependency::OPTIMIZATION];
"""
SOURCE_OF_DEPENDENCY = """pub const OPTIMIZATION: &str = concat!("the dependency at level ", env!("LEVEL"));

#[inline(never)]
pub fn other(number: u32) -> u32 {
    if number > 9 { number / 2 } else { number + 1 }
}
"""
# The function of libFuzzer that a module calls whose branches are counted.
COUNTING = "__sanitizer_cov_8bit_counters_init"
# Tells a package at which level of optimization it is built.
BUILD_SCRIPT = """fn main() {
    println!("cargo::rustc-env=LEVEL={}", std::env::var("OPT_LEVEL").unwrap());
}
"""
AUTHOR = ("-c", "user.name=test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false")


class BuildOfTheLibraryTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.repository = Path(folder.name) / "repository"
        self.output = Path(folder.name) / "library"
        for package, manifest, source in (
            (self.repository, PACKAGE, SOURCE),
            (self.repository / "dependency", DEPENDENCY, SOURCE_OF_DEPENDENCY),
        ):
            (package / "src").mkdir(parents=True)
            (package / "Cargo.toml").write_text(manifest)
            (package / "build.rs").write_text(BUILD_SCRIPT)
            (package / "src" / "lib.rs").write_text(source)
        (self.repository / "Cargo.lock").write_text(LOCK)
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

    def levels(self) -> list[bytes]:
        """The levels of optimization that the packages in the built library name."""
        library = (self.output / "libcpb.a").read_bytes()
        return sorted(set(re.findall(rb"the (?:package|dependency) at level \d", library)))

    def test_the_dependencies_of_an_unoptimized_library_are_optimized(self) -> None:
        self.assertIn("build: unoptimized", self.build(CPB_LIBRARY_BUILD="unoptimized"))
        self.assertEqual(self.levels(), [b"the dependency at level 3", b"the package at level 0"])

    def test_the_released_library_is_optimized_whole(self) -> None:
        self.assertIn("build: released", self.build())
        self.assertEqual(self.levels(), [b"the dependency at level 3", b"the package at level 3"])

    def test_only_the_package_of_an_instrumented_library_counts(self) -> None:
        self.assertIn("build: instrumented", self.build(CPB_LIBRARY_BUILD="instrumented"))
        counting = [line for line in self.names("libcpb.a", "-A").splitlines() if line.endswith(COUNTING)]
        self.assertTrue(counting)
        self.assertTrue(all("cpb_ffi" in line and "dependency-" not in line for line in counting), counting)
        self.assertIn(f"U {COUNTING}", self.names("libcpb.so", "--dynamic"))
        self.assertEqual(self.names("libcpb.so"), "")

    def test_the_released_library_counts_nothing(self) -> None:
        self.build()
        self.assertNotIn(COUNTING, self.names("libcpb.a"))

    def names(self, library: str, *options: str) -> str:
        """The names in a file of the built library, as nm lists them."""
        command = ["nm", *options, str(self.output / library)]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout

    def test_the_system_libraries_are_read_without_the_codes_of_colours(self) -> None:
        lines = self.build(CARGO_TERM_COLOR="always")
        libraries = next(line for line in lines if line.startswith(SYSTEM_LIBRARIES)).removeprefix(SYSTEM_LIBRARIES)
        self.assertIn("-lc", libraries.split())
        self.assertTrue(all(library.startswith("-l") for library in libraries.split()), libraries)


if __name__ == "__main__":
    unittest.main()
