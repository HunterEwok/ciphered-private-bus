# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_versions.py: the order of versions, every way an interface may and may not change,
and the check of a small repository with tags.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_versions.py'
"""

import contextlib
import copy
import io
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_versions as c

INTERFACE = """
[api]
name = "small"
[[group]]
name = "common"
[[constant]]
name = "CPB_API_VERSION_MAJOR"
value = {major}
[[constant]]
name = "CPB_API_VERSION_MINOR"
value = {minor}
[[constant]]
name = "CPB_API_VERSION_PATCH"
value = 0
[[constant]]
name = "CPB_LENGTH"
value = 32
description = "A length."
[[enum]]
name = "cpb_status"
values = [{{ name = "CPB_OK", value = 0, class = "NONE" }}, {{ name = "CPB_FULL", value = 1, class = "LATER" }}]
[[opaque]]
name = "cpb_core"
[[struct]]
name = "cpb_growing"
fields = [{{ name = "struct_size", type = "size_t" }}, {{ name = "count", type = "uint32_t" }}]
[[struct]]
name = "cpb_fixed"
fields = [{{ name = "salt", type = "uint8_t", length = "CPB_LENGTH" }}]
[[union]]
name = "cpb_detail"
fields = [{{ name = "fixed", type = "cpb_fixed" }}]
[[callback]]
name = "cpb_handler"
returns = "void"
parameters = [{{ name = "context", type = "void *" }}]
[[function]]
name = "cpb_count"
returns = "uint32_t"
thread_safe = true
parameters = [{{ name = "core", type = "cpb_core *" }}]
"""


def interface(major=1, minor=0):
    return tomllib.loads(INTERFACE.format(major=major, minor=minor))


def entry(description, kind, name):
    return next(item for item in description[kind] if item["name"] == name)


def version(text):
    return c.parse_version(text)


class Versions(unittest.TestCase):
    def test_the_order_is_that_of_the_standard(self):
        # The examples of point 11 of Semantic Versioning 2.0.0.
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "2.0.0",
            "2.1.0",
            "2.1.1",
        ]
        self.assertEqual(sorted(set(ordered), key=lambda text: version(text).precedence()), ordered)

    def test_a_version_is_written_as_it_is_read(self):
        for text in ("0.0.0", "1.0.0-rc.1", "10.20.30"):
            self.assertEqual(str(version(text)), text)

    def test_what_is_no_version_is_refused(self):
        for text in ("1.0", "01.0.0", "1.0.0-rc.01", "1.0.0-", "v1.0.0", "1.0.0+build", ""):
            self.assertIsNone(version(text), text)

    def test_the_last_release_is_the_highest_without_a_suffix(self):
        tags = ["v1.0.0", "v1.10.0", "v1.9.0", "v2.0.0-rc.1", "vector", "other"]
        self.assertEqual(c.last_release(tags), ("v1.10.0", version("1.10.0")))

    def test_without_a_release_it_is_the_highest_candidate(self):
        self.assertEqual(c.last_release(["v1.0.0-rc.2", "v1.0.0-rc.10"])[0], "v1.0.0-rc.10")

    def test_without_a_tag_there_is_none(self):
        self.assertIsNone(c.last_release([]))


class Changes(unittest.TestCase):
    def compare(self, change):
        new = interface()
        change(new)
        return c.compare_interfaces(interface(), new)

    def assert_breaking(self, change):
        self.assertTrue(self.compare(change).breaking)

    def assert_added(self, change):
        changes = self.compare(change)
        self.assertEqual(changes.breaking, [])
        self.assertEqual(len(changes.added), 1)

    def test_an_unchanged_interface_has_no_changes(self):
        self.assertEqual(self.compare(lambda new: None), c.Changes())

    def test_a_description_and_the_version_may_change(self):
        def change(new):
            entry(new, "constant", "CPB_LENGTH")["description"] = "Another text."
            entry(new, "constant", "CPB_API_VERSION_MINOR")["value"] = 7

        self.assertEqual(self.compare(change), c.Changes())

    def test_the_name_of_a_parameter_may_change(self):
        def change(new):
            entry(new, "function", "cpb_count")["parameters"][0]["name"] = "object"

        self.assertEqual(self.compare(change), c.Changes())

    def test_what_is_removed_breaks(self):
        for kind in ("enum", "opaque", "struct", "union", "callback", "function"):
            with self.subTest(kind):
                self.assert_breaking(lambda new, kind=kind: new[kind].pop())

    def test_a_removed_table_breaks(self):
        self.assert_breaking(lambda new: new.pop("function"))

    def test_a_new_entry_of_every_kind_is_added(self):
        for kind in ("constant", "enum", "opaque", "struct", "union", "callback", "function"):
            with self.subTest(kind):
                self.assert_added(
                    lambda new, kind=kind: new[kind].append({**copy.deepcopy(new[kind][-1]), "name": "cpb_new"})
                )

    def test_a_changed_constant_breaks(self):
        self.assert_breaking(lambda new: entry(new, "constant", "CPB_LENGTH").update(value=48))

    def test_values_join_an_enumeration_and_keep_their_number_and_class(self):
        def values(new):
            return entry(new, "enum", "cpb_status")["values"]

        self.assert_added(lambda new: values(new).append({"name": "CPB_NEW", "value": 2, "class": "NONE"}))
        self.assert_breaking(lambda new: values(new).pop())
        self.assert_breaking(lambda new: values(new)[1].update(value=2))
        self.assert_breaking(lambda new: values(new)[1].update({"class": "NONE"}))

    def test_a_structure_with_its_size_grows_at_the_end_only(self):
        def fields(new):
            return entry(new, "struct", "cpb_growing")["fields"]

        new_field = {"name": "limit", "type": "uint32_t"}
        self.assert_added(lambda new: fields(new).append(new_field))
        self.assert_breaking(lambda new: fields(new).insert(1, new_field))
        self.assert_breaking(lambda new: fields(new).pop())
        self.assert_breaking(lambda new: fields(new)[1].update(type="uint64_t"))

    def test_a_structure_without_its_size_never_grows(self):
        def fields(new):
            return entry(new, "struct", "cpb_fixed")["fields"]

        self.assert_breaking(lambda new: fields(new).append({"name": "more", "type": "uint8_t"}))
        self.assert_breaking(lambda new: fields(new)[0].update(length="CPB_OTHER"))

    def test_a_union_keeps_its_members(self):
        def members(new):
            return entry(new, "union", "cpb_detail")["fields"]

        self.assert_breaking(lambda new: members(new).append({"name": "more", "type": "uint8_t"}))

    def test_a_function_keeps_its_signature(self):
        def function(new):
            return entry(new, "function", "cpb_count")

        self.assert_breaking(lambda new: function(new).update(returns="uint64_t"))
        self.assert_breaking(lambda new: function(new)["parameters"][0].update(type="const cpb_core *"))
        self.assert_breaking(lambda new: function(new)["parameters"].append({"name": "n", "type": "size_t"}))
        self.assert_breaking(lambda new: function(new).pop("thread_safe"))

    def test_a_table_of_an_unknown_kind_is_refused(self):
        with self.assertRaises(ValueError):
            self.compare(lambda new: new.update(macro=[]))

    def test_every_table_of_the_interfaces_is_compared(self):
        for path in c.INTERFACES:
            description = tomllib.loads((c.ROOT / path).read_text(encoding="utf-8"))
            self.assertEqual(c.compare_interfaces(description, description), c.Changes())


class Judgment(unittest.TestCase):
    BREAKING = c.Changes(breaking=["removed: function cpb_count"])
    ADDED = c.Changes(added=["function cpb_new"])

    def judge(self, changes, new, old="1.2.0"):
        return c.judge_changes(changes, version(old), version(new))

    def test_a_break_needs_a_major_version(self):
        self.assertTrue(self.judge(self.BREAKING, "1.3.0"))
        self.assertEqual(self.judge(self.BREAKING, "2.0.0"), [])

    def test_an_addition_needs_a_minor_version(self):
        self.assertTrue(self.judge(self.ADDED, "1.2.1"))
        self.assertEqual(self.judge(self.ADDED, "1.3.0"), [])
        self.assertEqual(self.judge(self.ADDED, "2.0.0"), [])

    def test_no_change_needs_no_version(self):
        self.assertEqual(self.judge(c.Changes(), "1.2.0"), [])

    def test_a_version_never_goes_back(self):
        self.assertTrue(self.judge(c.Changes(), "1.1.0"))

    def test_a_stable_release_needs_stable_interfaces(self):
        interfaces = {"a.toml": version("0.1.0"), "b.toml": version("1.0.0")}
        self.assertEqual(len(c.check_stable(version("1.0.0"), interfaces)), 1)
        self.assertEqual(c.check_stable(version("1.0.0-rc.1"), interfaces), [])
        self.assertEqual(c.check_stable(version("0.0.0"), interfaces), [])


class Repository(unittest.TestCase):
    """The whole check, in a small repository."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "--quiet")
        self.write("1.0.0-rc.1", interface_text=INTERFACE.format(major=1, minor=0))

    def git(self, *arguments):
        identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=/dev/null"]
        subprocess.run(["git", *identity, *arguments], cwd=self.root, check=True, capture_output=True)

    def write(self, release, interface_text):
        for path in c.INTERFACES:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(interface_text, encoding="utf-8")
        manifest = f'[workspace.package]\nversion = "{release}"\n'
        (self.root / c.MANIFEST).write_text(manifest, encoding="utf-8")

    def tag(self, name):
        self.git("add", "--all")
        self.git("commit", "--quiet", "--message", "state", "--allow-empty")
        self.git("-c", "tag.gpgSign=false", "tag", name)

    def check(self):
        output = io.StringIO()
        root = mock.patch.object(c, "ROOT", self.root)
        with root, contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = c.main()
        return status, output.getvalue()

    def test_without_a_tag_it_says_so_and_passes(self):
        status, output = self.check()
        self.assertEqual(status, 0)
        self.assertIn("no release yet", output)

    def test_a_break_after_a_candidate_is_only_printed(self):
        self.tag("v1.0.0-rc.1")
        self.write("1.0.0-rc.2", INTERFACE.format(major=1, minor=0).replace("value = 32", "value = 48"))
        status, output = self.check()
        self.assertEqual(status, 0)
        self.assertIn("CPB_LENGTH, 32 to 48", output)

    def test_a_break_after_a_release_needs_both_major_versions(self):
        self.write("1.0.0", INTERFACE.format(major=1, minor=0))
        self.tag("v1.0.0")
        changed = INTERFACE.replace("value = 32", "value = 48")
        for release, major, expected in (("1.0.0", 1, 1), ("1.1.0", 2, 1), ("2.0.0", 2, 0)):
            with self.subTest(release=release, major=major):
                self.write(release, changed.format(major=major, minor=0))
                self.assertEqual(self.check()[0], expected)

    def test_a_release_with_an_unfinished_interface_fails(self):
        self.write("1.0.0", INTERFACE.format(major=0, minor=1))
        status, output = self.check()
        self.assertEqual(status, 1)
        self.assertIn("needs 1.0.0 or later", output)

    def test_a_manifest_without_a_version_of_the_standard_fails(self):
        self.write("1.0", INTERFACE.format(major=1, minor=0))
        self.assertEqual(self.check()[0], 1)


if __name__ == "__main__":
    unittest.main()
