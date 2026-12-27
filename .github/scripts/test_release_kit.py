# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for release_kit.py: the targets of a release, the text and the bytes of an archive, the licenses
and the checksums.

Run: python3 -m unittest discover -s .github/scripts -p 'test_release_*.py'
"""

import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_platforms
import measure_library
import release_kit as k

LINUX = "x86_64-unknown-linux-gnu"
WINDOWS = "x86_64-pc-windows-msvc"
DEVICE = "thumbv7em-none-eabihf"
MOMENT = 1_800_000_000
FILES = {"kit/b.txt": b"second", "kit/a.txt": b"first"}


class Targets(unittest.TestCase):
    def setUp(self):
        self.targets = k.read_targets(k.TARGETS.read_text(encoding="utf-8"))

    def test_every_target_is_a_platform(self):
        """The platforms of docs/platforms.md hold every target, so that each pull request builds it."""
        text = build_platforms.PLATFORMS.read_text(encoding="utf-8")
        platforms = {platform.triple for platform in build_platforms.read_platforms(text)}
        self.assertLessEqual(self.targets.keys(), platforms)

    def test_every_build_is_measured_and_described(self):
        """The README says what a build holds, and CI measures its stack and size."""
        measured = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8")).builds
        for target in self.targets.values():
            self.assertLessEqual(set(target.builds), measured.keys() & k.BUILDS.keys())

    def test_the_first_build_holds_every_dependency(self):
        """The licenses are those of the first build, so each later one has a part of its features."""
        measured = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8")).builds
        for target in self.targets.values():
            first, *others = (measured[build].cargo_arguments for build in target.builds)
            for arguments in others:
                self.assertLessEqual(set(arguments[-1].split(",")), set(first[-1].split(",")))

    def test_jobs(self):
        """A target without an operating system has an archive and runs nothing."""
        jobs = k.job_lists(self.targets)
        self.assertEqual([each["target"] for each in jobs["archives"]], list(self.targets))
        self.assertNotIn(DEVICE, json.dumps([jobs["programs"], jobs["suites"]]))
        self.assertIn({"target": LINUX, "machine": "ubuntu-24.04"}, jobs["suites"])

    def test_windows_has_its_own_names(self):
        """The compiler names a library by the rules of the platform."""
        self.assertEqual(k.library_name(self.targets[WINDOWS], "cpb_ffi"), "cpb_ffi.lib")
        self.assertEqual(k.library_name(self.targets[LINUX], "cpb_ffi"), "libcpb_ffi.a")

    def test_readme(self):
        """The README names every library where the archive has it, and no mark of the text is left."""
        for target in self.targets.values():
            text = k.readme_text(target, "a system", "1.0.0-rc.1")
            for build in target.builds:
                self.assertIn(f"`{k.library_folder(target, build)}/{k.library_name(target, 'cpb_ffi')}`", text)
            self.assertNotRegex(text, r"[{}]")


class Archives(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def test_tar(self):
        """The archive has the files in order, the time given and no user."""
        first, second = self.folder / "first.tar.gz", self.folder / "second.tar.gz"
        k.write_tar(first, FILES, MOMENT)
        k.write_tar(second, dict(reversed(FILES.items())), MOMENT)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first) as archive:
            members = archive.getmembers()
            self.assertEqual([member.name for member in members], sorted(FILES))
            self.assertEqual({(member.mtime, member.uid, member.uname) for member in members}, {(MOMENT, 0, "")})

    def test_zip(self):
        """The same for the archive of Windows."""
        first, second = self.folder / "first.zip", self.folder / "second.zip"
        k.write_zip(first, FILES, MOMENT)
        k.write_zip(second, dict(reversed(FILES.items())), MOMENT)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with zipfile.ZipFile(first) as archive:
            self.assertEqual(archive.namelist(), sorted(FILES))
            self.assertEqual(archive.read("kit/a.txt"), b"first")

    def test_checksums(self):
        """The list is the one that sha256sum reads, and does not list itself."""
        (self.folder / "file").write_bytes(b"abc")
        for _ in range(2):
            text = k.write_checksums(self.folder).read_text(encoding="utf-8")
        # The digest of "abc", FIPS 180-4.
        self.assertEqual(text, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  file\n")

    def test_serial_number(self):
        """The list of dependencies has the fields that its attestation asks for, and the same list the same number."""
        first, second = (json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": v}) for v in (1, 2))
        listed = json.loads(k.with_serial_number(first))
        self.assertEqual(list(listed), ["bomFormat", "specVersion", "serialNumber", "version"])
        self.assertRegex(listed["serialNumber"], r"^urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
        self.assertEqual(k.with_serial_number(first), k.with_serial_number(first))
        self.assertNotEqual(listed["serialNumber"], json.loads(k.with_serial_number(second))["serialNumber"])
        with self.assertRaises(k.KitError):
            k.with_serial_number(json.dumps(listed))

    def test_licenses(self):
        """A crate without the text of its license stops the release."""
        package = {"name": "some", "version": "1.0.0", "manifest_path": str(self.folder / "Cargo.toml")}
        with self.assertRaisesRegex(k.KitError, "some 1.0.0"):
            k.license_files(package)
        for name in ("LICENSE-MIT", "COPYRIGHT", "build.rs"):
            (self.folder / name).touch()
        self.assertEqual([file.name for file in k.license_files(package)], ["COPYRIGHT", "LICENSE-MIT"])


if __name__ == "__main__":
    unittest.main()
