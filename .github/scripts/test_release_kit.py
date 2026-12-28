# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for release_kit.py: the archives of a release, the text and the bytes of an archive, the frameworks,
the licenses and the checksums.

Run: python3 -m unittest discover -s .github/scripts -p 'test_release_*.py'
"""

import json
import plistlib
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

LINUX = "linux-x86_64"
WINDOWS = "windows-x86_64"
DEVICE = "cortex-m4f"
# The first of the stand-in counts of memory.
FIRST_COUNT = 100000
ANDROID = "android"
APPLE = "ios"
MOMENT = 1_800_000_000
FILES = {"kit/b.txt": b"second", "kit/a.txt": b"first"}
ONE_ARCHIVE = """
[archive.some]
{keys}
"""


def counted_for(archive, memory):
    """Bytes of memory for every device and build of an archive, each different, as if the core were asked."""
    pairs = [(device.name, build) for device in memory.devices for build in archive.builds]
    return {pair: FIRST_COUNT + place for place, pair in enumerate(pairs)}


class Listed(unittest.TestCase):
    def setUp(self):
        self.text = k.TARGETS.read_text(encoding="utf-8")
        self.archives = k.read_archives(self.text)
        self.config = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8"))

    def test_every_target_is_a_platform(self):
        """The platforms of docs/platforms.md hold every target, so that each pull request builds it."""
        text = build_platforms.PLATFORMS.read_text(encoding="utf-8")
        platforms = {platform.triple for platform in build_platforms.read_platforms(text)}
        for archive in self.archives.values():
            self.assertLessEqual(set(archive.triples), platforms)

    def test_every_build_is_measured_and_described(self):
        """The README says what a build holds, and CI measures its stack and size."""
        for archive in self.archives.values():
            self.assertLessEqual(set(archive.builds), self.config.builds.keys() & k.BUILDS.keys())

    def test_a_device_has_the_memory_of_every_build(self):
        """The README of an archive for microcontrollers gives the flash, the stack and the memory of the core of
        each build."""
        memory = k.read_memory(self.text)
        devices = [archive for archive in self.archives.values() if archive.device]
        self.assertEqual({archive.name for archive in devices}, {DEVICE, "riscv32"})
        for archive in devices:
            counted = counted_for(archive, memory)
            text = k.memory_text(archive, memory, self.config, counted)
            for each in archive.libraries:
                flash = k.limit_on(self.config, self.config.flash_limits, each.triples[0], each.build)
                stack = k.limit_on(self.config, self.config.limits, each.triples[0], each.build)
                self.assertGreater(flash, stack)
                core = " | ".join(str(counted[device.name, each.build]) for device in memory.devices)
                self.assertIn(f"| `{each.folder}` | {flash} | {stack} | {core} |", text)
        self.assertEqual(k.memory_text(self.archives[LINUX], memory, self.config, {}), "")
        with self.assertRaisesRegex(k.KitError, "no limit"):
            k.limit_on(self.config, self.config.limits, "thumbv7em-none-eabihf", "full")

    def test_only_microcontrollers_get_the_build_for_little_flash(self):
        for archive in self.archives.values():
            for build in archive.builds:
                with self.subTest(archive=archive.name, build=build):
                    self.assertEqual(self.config.builds[build].is_whole_at_once, archive.device)

    def test_the_limits_of_a_device_are_those_of_the_interface(self):
        """The program that asks the core takes the limits in the order of `cpb_core_limits`."""
        header = k.HEADERS[0].read_text(encoding="utf-8")
        fields = header.split("typedef struct cpb_core_limits {")[1].split("} cpb_core_limits;")[0]
        names = [line.split()[1].rstrip(";") for line in fields.splitlines() if line.strip().startswith("uint32_t")]
        for device in k.read_memory(self.text).devices:
            self.assertEqual(list(device.limits), names)

    def test_one_cipher_suite(self):
        """The memory is asked for the one cipher suite of a build."""
        self.assertEqual(k.suite_of(self.config.builds["without-host-suite-0x0003-mldsa-native"]), "0x0003")
        with self.assertRaises(k.KitError):
            k.suite_of(self.config.builds["without-host"])

    def test_jobs(self):
        """An archive without a machine is built and runs nothing; one with an XCFramework is read on a Mac."""
        jobs = k.job_lists(self.archives)
        self.assertEqual([each["archive"] for each in jobs["archives"]], list(self.archives))
        self.assertEqual([each["archive"] for each in jobs["archives"] if each["device"]], [DEVICE, "riscv32"])
        self.assertNotIn(DEVICE, json.dumps([jobs["programs"], jobs["suites"]]))
        self.assertIn({"archive": LINUX, "machine": "ubuntu-24.04"}, jobs["suites"])
        self.assertEqual(jobs["frameworks"], [{"archive": APPLE}])

    def test_names(self):
        """An archive is named by what it is for, and a library by the rules of its platform."""
        self.assertEqual(k.archive_name(self.archives[LINUX], "1.0.0"), "ciphered-private-bus-1.0.0-linux-x86_64")
        self.assertEqual(k.library_name(self.archives[WINDOWS].triples[0], "cpb_ffi"), "cpb_ffi.lib")
        self.assertEqual(k.library_name(self.archives[LINUX].triples[0], "cpb_ffi"), "libcpb_ffi.a")
        self.assertTrue(self.archives[WINDOWS].zip and self.archives[APPLE].zip and not self.archives[LINUX].zip)

    def test_folders(self):
        """One target and one build lie in `lib`; several of either, each in a folder of its own."""
        self.assertEqual([each.folder for each in self.archives[LINUX].libraries], ["lib"])
        self.assertIn("lib/arm64-v8a", [each.folder for each in self.archives[ANDROID].libraries])
        self.assertIn("lib/suite-0x0002-post-quantum", [each.folder for each in self.archives[DEVICE].libraries])
        for archive in self.archives.values():
            folders = [each.folder for each in archive.libraries]
            self.assertEqual(len(folders), len(set(folders)))

    def test_slices_have_the_names_of_xcode(self):
        """A library of an XCFramework is named by its platform, its processors and the simulator."""
        self.assertEqual(k.slice_name("ios", ["aarch64-apple-ios"], simulator=False), "ios-arm64")
        both = ["x86_64-apple-ios", "aarch64-apple-ios-sim"]
        self.assertEqual(k.slice_name("ios", both, simulator=True), "ios-arm64_x86_64-simulator")
        self.assertTrue(self.archives[APPLE].framework)

    def test_readme(self):
        """The README names every library where the archive has it, and no mark of the text is left."""
        for archive in self.archives.values():
            counted = counted_for(archive, k.read_memory(self.text))
            text = k.readme_text(archive, archive.system or "a system", "1.0.0-rc.1", counted)
            for each in archive.libraries:
                file = k.library_name(each.triples[0], "cpb_ffi")
                wanted = "CipheredPrivateBus.xcframework" if archive.framework else f"{each.folder}/{file}"
                self.assertIn(f"`{wanted}`", text)
            for triple in archive.triples:
                self.assertIn(f"`{triple}`", text)
            self.assertEqual("## Memory" in text, archive.device)
            self.assertNotRegex(text, r"[{}]")

    def test_wrong_archives(self):
        """An archive says once where its libraries are for and which builds it holds."""
        wrong = {
            'build = "full"': "one of target",
            'target = "a"': "one of build",
            'target = "a"\ntargets = { b = "c" }\nbuild = "full"': "one of target",
            'targets = { b = "c", d = "e" }\nbuild = "full"': "needs `system`",
            'targets = { b = "c" }\nbuilds = { d = "full" }': "several builds",
            'target = "a"\nbuild = "full"\nsuite = true': "needs a machine",
            'target = "a"\nbuilds = { d = "full" }\nmachine = "m"': "one target and one build",
            'target = "a"\nbuild = "full"\nother = 1': "unknown keys other",
        }
        for keys, message in wrong.items():
            with self.assertRaisesRegex(k.KitError, message):
                k.read_archives(ONE_ARCHIVE.format(keys=keys))


class Frameworks(unittest.TestCase):
    def test_universal_library(self):
        """The header names each library with its processor, and each lies whole at a multiple of eight bytes."""
        first, second = b"a" * 5, b"b" * 9
        packed = k.universal_library([("arm64", first), ("x86_64", second)])
        magic, count = k.UNIVERSAL_HEADER.unpack_from(packed)
        self.assertEqual((magic, count), (0xCAFEBABE, 2))
        entries = [
            k.UNIVERSAL_ENTRY.unpack_from(packed, k.UNIVERSAL_HEADER.size + k.UNIVERSAL_ENTRY.size * index)
            for index in range(count)
        ]
        self.assertEqual([entry[:2] for entry in entries], [k.PROCESSOR_TYPES["arm64"], k.PROCESSOR_TYPES["x86_64"]])
        for (_, _, offset, size, bits), data in zip(entries, (first, second), strict=True):
            self.assertEqual(offset % (1 << bits), 0)
            self.assertEqual(packed[offset : offset + size], data)
        self.assertEqual(len(packed), entries[1][2] + len(second))

    def test_framework(self):
        """Each library has an XCFramework with its headers and a description that Xcode reads."""
        archive = k.read_archives(k.TARGETS.read_text(encoding="utf-8"))[APPLE]
        names = [k.library_name(archive.triples[0], crate) for crate in k.FRAMEWORKS]
        built = {(triple, "full"): {name: f"{triple} {name}".encode() for name in names} for triple in archive.triples}
        files = k.framework_files(archive, built)
        self.assertEqual(
            files["CipheredPrivateBus.xcframework/ios-arm64/libcpb_ffi.a"], b"aarch64-apple-ios libcpb_ffi.a"
        )
        simulator = "CipheredPrivateBusProtocols.xcframework/ios-arm64_x86_64-simulator"
        self.assertIn(b"x86_64-apple-ios libcpb_application_protocols_ffi.a", files[f"{simulator}/{names[1]}"])
        self.assertIn(f"{simulator}/Headers/cpb_application_protocols.h", files)
        self.assertNotIn("CipheredPrivateBus.xcframework/ios-arm64/Headers/cpb_application_protocols.h", files)
        described = plistlib.loads(files["CipheredPrivateBus.xcframework/Info.plist"])
        self.assertEqual(described["CFBundlePackageType"], "XFWK")
        device, both = described["AvailableLibraries"]
        self.assertEqual((device["LibraryIdentifier"], device["SupportedArchitectures"]), ("ios-arm64", ["arm64"]))
        self.assertNotIn("SupportedPlatformVariant", device)
        self.assertEqual(
            (both["SupportedArchitectures"], both["SupportedPlatformVariant"]), (["arm64", "x86_64"], "simulator")
        )
        self.assertEqual(both["LibraryPath"], "libcpb_ffi.a")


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
