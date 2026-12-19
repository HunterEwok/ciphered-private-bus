# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_test_layout.py: a layout it accepts, and one it rejects for each rule and for
each form of the CodeQL configuration it refuses.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_test_layout.py'
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_test_layout as t

CONFIG = """# A comment.

name: test

paths-ignore:
  - crates/**/tests.rs
  - "crates/**/unit_*.rs"
  - crates/**/*_tests.rs
"""

LIB = """//! A crate.
//!
//! In a doc comment, `#[cfg(test)] mod inline { }` is text, not code.

mod codec;
pub(crate) mod device;

/// A string that looks like a declaration.
const TEXT: &str = "#[cfg(test)] mod inline { }";
const RAW: &str = r#"mod hidden_unit; include!("unit_codec.rs")"#;
const QUOTE: char = '"';

#[cfg(kani)]
mod proofs {
    fn proof() {}
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "host"))]
#[allow(clippy::unwrap_used, reason = "tests")]
mod core_tests;
"""

CODEC = """pub fn read() {}

#[cfg(test)] mod unit_limits;
#[cfg(test)]
mod tests;
"""

DEVICE = """pub fn run() {}

#[cfg(test)]
mod unit_device;
"""

TEST_FILE = """use super::*;

#[cfg(feature = "published")]
mod published {
    #[test]
    fn reads() {}
}
"""


MANIFEST = """[package]
name = "core"

# path = "src/unit_commented.rs" is a comment.
[dependencies]
other = { path = "../other" }
"""


PACK_MANIFEST = """# The pack of models.

name: hunterewok/ciphered-private-bus-rust
version: 0.0.1
library: true
extensionTargets:
  codeql/rust-all: "*"
dataExtensions:
  - models/**/*.yml
"""

MODEL = """# Barriers.

extensions:
  - addsTo:
      pack: codeql/rust-all
      extensible: barrierModel
    data:
      - ["<cpb::crypto::hpke::HpkeContext>::nonce", "ReturnValue", "credentials-nonce", "manual"]
  # A second block of the same form.
  - addsTo:
      pack: codeql/rust-all
      extensible: barrierModel
    data:
      - ["<cpb::crypto::schedule::HostResponseKeys>::nonce", "ReturnValue", "credentials-nonce", "manual"]
"""

HPKE_ROW = '["<cpb::crypto::hpke::HpkeContext>::nonce", "ReturnValue", "credentials-nonce", "manual"]'


def clean_tree(root: Path) -> None:
    """A repository that keeps every rule."""
    write(root / t.CONFIG, CONFIG)
    write(root / t.CODEQL_FOLDER / t.MODEL_PACK_MANIFEST_FILE, PACK_MANIFEST)
    write(root / t.CODEQL_FOLDER / t.MODEL_FOLDER / "nonces.model.yml", MODEL)
    write(root / "crates" / "core" / "Cargo.toml", MANIFEST)
    src = root / "crates" / "core" / "src"
    write(src / "lib.rs", LIB)
    write(src / "codec.rs", CODEC)
    write(src / "codec" / "unit_limits.rs", TEST_FILE)
    write(src / "codec" / "tests.rs", TEST_FILE + "\n#[cfg(test)]\nmod unit_helpers;\n")
    write(src / "codec" / "tests" / "unit_helpers.rs", TEST_FILE)
    write(src / "device" / "mod.rs", DEVICE)
    write(src / "device" / "unit_device.rs", TEST_FILE)
    write(src / "tests.rs", TEST_FILE)
    write(src / "core_tests.rs", TEST_FILE)


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class LayoutTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        clean_tree(self.root)
        self.src = self.root / "crates" / "core" / "src"

    def tearDown(self) -> None:
        self.folder.cleanup()

    def errors(self) -> list[str]:
        return t.check(self.root)

    def assert_one_error(self, *parts: str) -> None:
        errors = self.errors()
        self.assertEqual(len(errors), 1, errors)
        for part in parts:
            self.assertIn(part, errors[0])

    def test_a_clean_layout_passes(self) -> None:
        self.assertEqual(self.errors(), [])
        self.assertEqual(t.main([str(self.root)]), 0)

    def test_a_repository_without_crates_passes(self) -> None:
        for path in sorted(self.src.rglob("*.rs"), reverse=True):
            path.unlink()
        self.assertEqual(self.errors(), [])

    def test_a_test_module_with_a_body_fails(self) -> None:
        write(self.src / "codec.rs", CODEC + "\n#[cfg(test)]\nmod checks {\n    #[test]\n    fn reads() {}\n}\n")
        self.assert_one_error("crates/core/src/codec.rs:", "inline:", "checks")
        self.assertEqual(t.main([str(self.root)]), 1)

    def test_a_test_module_with_a_body_after_other_attributes_fails(self) -> None:
        declaration = '#[cfg(test)] #[allow(dead_code, reason = "x")] mod checks { }\n'
        write(self.src / "device" / "mod.rs", DEVICE + declaration)
        self.assert_one_error("crates/core/src/device/mod.rs:", "inline:", "checks")

    def test_a_test_module_with_a_body_under_all_test_fails(self) -> None:
        write(self.src / "device" / "mod.rs", DEVICE + '#[cfg(all(feature = "x", test))]\nmod checks {}\n')
        self.assert_one_error("inline:", "checks")

    def test_a_test_file_included_without_cfg_test_fails(self) -> None:
        write(self.src / "codec.rs", CODEC.replace("#[cfg(test)] mod unit_limits;", "mod unit_limits;"))
        self.assert_one_error("crates/core/src/codec.rs:", "hidden:", "crates/core/src/codec/unit_limits.rs")

    def test_a_test_file_included_under_another_cfg_fails(self) -> None:
        declaration = "#[cfg(any(test, kani))] mod unit_limits;"
        write(self.src / "codec.rs", CODEC.replace("#[cfg(test)] mod unit_limits;", declaration))
        self.assert_one_error("hidden:", "unit_limits")

    def test_a_test_file_named_by_a_path_attribute_fails(self) -> None:
        write(self.src / "device" / "mod.rs", DEVICE + '#[path = "unit_device.rs"]\nmod device_code;\n')
        self.assert_one_error("hidden:", "crates/core/src/device/unit_device.rs")

    def test_a_test_file_read_with_include_fails(self) -> None:
        write(self.src / "device" / "mod.rs", DEVICE + 'include!("unit_device.rs");\n')
        self.assert_one_error("hidden:", "include!")

    def test_a_test_module_in_a_file_no_pattern_matches_fails(self) -> None:
        write(self.src / "codec.rs", CODEC + "#[cfg(test)]\nmod checks;\n")
        write(self.src / "codec" / "checks.rs", TEST_FILE)
        self.assert_one_error("crates/core/src/codec.rs:", "unmatched:", "crates/core/src/codec/checks.rs")

    def test_a_test_module_in_a_folder_of_its_own_fails(self) -> None:
        write(self.src / "codec.rs", CODEC + "#[cfg(test)]\nmod checks;\n")
        write(self.src / "codec" / "checks" / "mod.rs", TEST_FILE)
        self.assert_one_error("unmatched:", "crates/core/src/codec/checks/mod.rs")

    def test_a_test_module_without_a_file_fails(self) -> None:
        write(self.src / "codec.rs", CODEC + "#[cfg(test)]\nmod checks;\n")
        self.assert_one_error("unmatched:", "no file", "checks")

    def assert_errors(self, *expected: tuple[str, ...]) -> None:
        """One error for each tuple, holding all its parts, in any order."""
        errors = self.errors()
        self.assertEqual(len(errors), len(expected), errors)
        for parts in expected:
            self.assertTrue(any(all(part in error for part in parts) for error in errors), (parts, errors))

    def test_a_binary_target_that_matches_a_pattern_fails(self) -> None:
        write(self.src / "bin" / "unit_tool.rs", "fn main() {}\n")
        self.assert_one_error("crates/core/src/bin/unit_tool.rs", "target:", "crates/core/Cargo.toml")

    def test_a_binary_target_in_a_folder_that_matches_a_pattern_fails(self) -> None:
        write(self.src / "bin" / "unit_tool" / "main.rs", "fn main() {}\n")
        write(self.root / t.CONFIG, CONFIG + "  - crates/**/unit_tool/*.rs\n")
        self.assert_one_error("crates/core/src/bin/unit_tool/main.rs", "target:")

    def test_a_library_path_that_matches_a_pattern_fails(self) -> None:
        write(self.root / "crates" / "core" / "Cargo.toml", MANIFEST + '\n[lib]\npath = "src/unit_lib.rs"\n')
        write(self.src / "unit_lib.rs", "pub fn run() {}\n")
        self.assert_one_error("crates/core/src/unit_lib.rs", "target:", "crates/core/Cargo.toml")

    def test_cargo_integration_tests_that_match_a_pattern_fail(self) -> None:
        write(self.root / "crates" / "core" / "tests" / "codec_tests.rs", TEST_FILE)
        self.assert_one_error("crates/core/tests/codec_tests.rs", "target:")

    def test_a_pattern_that_takes_a_crate_root_fails(self) -> None:
        write(self.root / t.CONFIG, "paths-ignore:\n  - crates/**/*.rs\n")
        for path in sorted(self.src.rglob("*.rs"), reverse=True):
            path.unlink()
        write(self.src / "lib.rs", "pub fn run() {}\n")
        self.assert_one_error("crates/core/src/lib.rs", "target:")
        (self.root / "crates" / "core" / "Cargo.toml").unlink()
        self.assert_one_error("crates/core/src/lib.rs", "unreached:")

    def test_a_test_file_that_nothing_declares_fails(self) -> None:
        write(self.src / "unit_orphan.rs", TEST_FILE)
        self.assert_one_error("crates/core/src/unit_orphan.rs", "unreached:")

    def test_a_test_file_declared_only_by_an_unreached_test_file_fails(self) -> None:
        write(self.src / "unit_orphan.rs", TEST_FILE + "#[cfg(test)]\nmod unit_child;\n")
        write(self.src / "unit_orphan" / "unit_child.rs", TEST_FILE)
        self.assert_errors(
            ("crates/core/src/unit_orphan.rs", "unreached:"),
            ("crates/core/src/unit_orphan/unit_child.rs", "unreached:"),
        )

    def test_a_path_inside_cfg_attr_fails(self) -> None:
        write(self.src / "device" / "mod.rs", DEVICE + '#[cfg_attr(not(test), path = "unit_real.rs")]\nmod real;\n')
        write(self.src / "device" / "unit_real.rs", "pub fn run() {}\n")
        self.assert_errors(
            ("crates/core/src/device/mod.rs:", "form:", "real"),
            ("crates/core/src/device/unit_real.rs", "unreached:"),
        )

    def test_include_of_something_other_than_a_string_literal_fails(self) -> None:
        include = 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/unit_real.rs"));\n'
        write(self.src / "device" / "mod.rs", DEVICE + include)
        write(self.src / "unit_real.rs", "pub fn run() {}\n")
        self.assert_errors(
            ("crates/core/src/device/mod.rs:", "form:", "include!"),
            ("crates/core/src/unit_real.rs", "unreached:"),
        )

    def test_include_of_a_literal_file_no_pattern_matches_passes(self) -> None:
        write(self.src / "device" / "mod.rs", DEVICE + 'include!("table.rs",);\n')
        write(self.src / "device" / "table.rs", "const TABLE: u8 = 1;\n")
        self.assertEqual(self.errors(), [])

    def test_a_missing_configuration_fails(self) -> None:
        (self.root / t.CONFIG).unlink()
        self.assert_one_error(str(t.CONFIG))


class ExtensionsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        clean_tree(self.root)
        self.codeql = self.root / t.CODEQL_FOLDER
        self.model = self.codeql / t.MODEL_FOLDER / "nonces.model.yml"

    def tearDown(self) -> None:
        self.folder.cleanup()

    def assert_one_error(self, *parts: str) -> None:
        errors = t.check(self.root)
        self.assertEqual(len(errors), 1, errors)
        for part in parts:
            self.assertIn(part, errors[0])

    def test_the_named_barriers_pass(self) -> None:
        self.assertEqual(t.check(self.root), [])

    def test_the_repository_models_pass(self) -> None:
        self.assertEqual(t.codeql_folder_errors(t.REPO_ROOT), [])

    def test_another_file_in_the_folder_fails(self) -> None:
        for extra in (
            Path("queries.qls"),
            Path("extensions") / "other-pack" / "codeql-pack.yml",
            t.MODEL_FOLDER / "nested" / "more.model.yml",
            t.MODEL_FOLDER / "notes.md",
            t.MODEL_PACK / "README.md",
        ):
            with self.subTest(extra=extra):
                write(self.codeql / extra, "extensions: []\n")
                self.assert_one_error(str((t.CODEQL_FOLDER / extra).as_posix()), "extensions:", "holds only")
                (self.codeql / extra).unlink()

    def test_another_manifest_of_the_pack_fails(self) -> None:
        for changed in (
            PACK_MANIFEST.replace("models/**/*.yml", "../../**/*.yml"),
            PACK_MANIFEST.replace("codeql/rust-all", "codeql/cpp-all"),
            PACK_MANIFEST + "dependencies:\n  codeql/rust-all: '*'\n",
        ):
            with self.subTest(changed=changed):
                write(self.codeql / t.MODEL_PACK_MANIFEST_FILE, changed)
                self.assert_one_error("codeql-pack.yml", "extensions:", "manifest")

    def test_a_model_of_another_extensible_fails(self) -> None:
        for extensible in ("neutralModel", "sinkModel", "sourceModel", "summaryModel", "barrierGuardModel"):
            with self.subTest(extensible=extensible):
                write(self.model, MODEL.replace("extensible: barrierModel", f"extensible: {extensible}", 1))
                self.assert_one_error("nonces.model.yml:6:", "extensions:", "extensible: barrierModel")

    def test_a_model_for_another_library_fails(self) -> None:
        write(self.model, MODEL.replace("pack: codeql/rust-all", "pack: codeql/cpp-all", 1))
        self.assert_one_error("nonces.model.yml:5:", "pack: codeql/rust-all")

    def test_a_barrier_of_another_kind_fails(self) -> None:
        for kind in ("credentials-key", "credentials-password", "log-injection"):
            with self.subTest(kind=kind):
                write(self.model, MODEL.replace("credentials-nonce", kind, 1))
                self.assert_one_error("nonces.model.yml:8:", "extensions:", f"the kind {kind}")

    def test_a_new_barrier_row_fails(self) -> None:
        row = '      - ["<cpb::crypto::drbg::HmacDrbg>::generate", "ReturnValue", "credentials-nonce", "manual"]\n'
        write(self.model, MODEL.replace(HPKE_ROW + "\n", HPKE_ROW + "\n" + row, 1))
        self.assert_one_error("nonces.model.yml:9:", "<cpb::crypto::drbg::HmacDrbg>::generate", "not one this check")

    def test_a_barrier_on_another_value_or_by_another_provenance_fails(self) -> None:
        for old, new, part in (
            ('"ReturnValue"', '"Argument[0]"', "takes Argument[0]"),
            ('"manual"', '"df-generated"', "provenance df-generated"),
        ):
            with self.subTest(new=new):
                write(self.model, MODEL.replace(old, new, 1))
                self.assert_one_error("nonces.model.yml:8:", part)

    def test_a_model_in_another_form_fails(self) -> None:
        for changed, part in (
            ("extensions: []\n", "does not start"),
            (MODEL.replace("    data:\n", "    data: []\n", 1), "expected `data:`"),
            (MODEL.replace("  # A second block", "      - not a row\n  # A second block", 1), "expected `- addsTo:`"),
            (MODEL.replace(HPKE_ROW, '["<cpb::crypto::hpke::HpkeContext>::nonce", "ReturnValue"]', 1), "not 4"),
            (MODEL.replace(HPKE_ROW, "[<cpb::crypto::hpke::HpkeContext>::nonce]", 1), "quoted strings"),
            (MODEL.split("  # A second block")[0] + "  - addsTo:\n", "expected `pack"),
            ("\n".join(MODEL.splitlines()[:7]) + "\n", "without rows"),
        ):
            with self.subTest(changed=changed):
                write(self.model, changed)
                self.assert_one_error("nonces.model.yml:", "extensions:", part)


WORKFLOW = """name: codeql
jobs:
  analyze:
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000 # v1
        with:
          persist-credentials: false
      - name: Start
        uses: github/codeql-action/init@0000000000000000000000000000000000000000 # v1
        with:
          languages: ${{ matrix.language }}
          build-mode: none  # without a build
          config-file: ./.github/codeql/codeql-config.yml
      - with:
          languages: rust
          config-file: "./.github/codeql/codeql-config.yml"
        uses: "github/codeql-action/init@0000000000000000000000000000000000000000"
      - uses: github/codeql-action/analyze@0000000000000000000000000000000000000000 # v1
        with:
          category: rust
"""

FLOW_STEP = "      - {uses: github/codeql-action/init@0, with: {packs: a/b}}\n"
INIT_INPUTS_LINE = "          build-mode: none  # without a build\n"


class InitStepTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        clean_tree(self.root)
        self.workflow = self.root / t.WORKFLOW_FOLDER / "codeql.yml"
        write(self.workflow, WORKFLOW)

    def tearDown(self) -> None:
        self.folder.cleanup()

    def assert_one_error(self, *parts: str) -> None:
        errors = t.check(self.root)
        self.assertEqual(len(errors), 1, errors)
        for part in parts:
            self.assertIn(part, errors[0])

    def test_init_with_the_three_inputs_passes(self) -> None:
        self.assertEqual(t.check(self.root), [])

    def test_the_repository_workflows_pass(self) -> None:
        self.assertEqual(t.workflow_errors(t.REPO_ROOT), [])

    def test_another_input_of_init_fails(self) -> None:
        for extra in (
            "packs: codeql/rust-queries",
            "queries: security-extended",
            "config: '{paths-ignore: [crates]}'",
            "tools: latest",
            "dependency-caching: true",
        ):
            with self.subTest(extra=extra):
                write(self.workflow, WORKFLOW.replace(INIT_INPUTS_LINE, INIT_INPUTS_LINE + f"          {extra}\n"))
                self.assert_one_error("codeql.yml:13:", "init:", f"the input {extra.split(':')[0]}")

    def test_another_configuration_file_fails(self) -> None:
        write(self.workflow, WORKFLOW.replace("config-file: ./.github", "config-file: ./other", 1))
        self.assert_one_error("codeql.yml:13:", "init reads the configuration ./other/codeql/codeql-config.yml")

    def test_init_without_the_configuration_fails(self) -> None:
        write(self.workflow, WORKFLOW.replace("          config-file: ./.github/codeql/codeql-config.yml\n", "", 1))
        self.assert_one_error("codeql.yml:9:", "does not read")

    def test_a_workflow_with_the_other_suffix_is_read(self) -> None:
        self.workflow.unlink()
        write(
            self.root / t.WORKFLOW_FOLDER / "scan.yaml",
            WORKFLOW.replace(INIT_INPUTS_LINE, INIT_INPUTS_LINE + "          packs: a/b\n"),
        )
        self.assert_one_error("scan.yaml:13:", "the input packs")

    def test_init_in_another_form_fails(self) -> None:
        for old, new, part in (
            (
                "        with:\n          languages: ${{",
                "        with: {languages: rust, packs: a/b}\n          languages: ${{",
                "block mapping",
            ),
            (
                "      - name: Start\n        uses: github/codeql-action/init@",
                FLOW_STEP + "      - name: Start\n        uses: x/y@",
                "other than as `uses:`",
            ),
            (
                "          languages: ${{ matrix.language }}\n",
                "          languages: |\n            rust\n",
                "not `name: value`",
            ),
            ("        with:\n          languages: ${{", "        with: &inputs\n          languages: ${{", "anchor"),
        ):
            with self.subTest(new=new):
                write(self.workflow, WORKFLOW.replace(old, new, 1))
                errors = t.check(self.root)
                self.assertTrue(errors, new)
                self.assertTrue(any("init:" in error and part in error for error in errors), errors)

    def test_a_merge_key_in_the_inputs_fails(self) -> None:
        write(self.workflow, WORKFLOW.replace(INIT_INPUTS_LINE, INIT_INPUTS_LINE + "          <<: *more\n"))
        errors = t.check(self.root)
        self.assertTrue(any("init:" in error and "merge key" in error for error in errors), errors)


class ConfigTest(unittest.TestCase):
    def test_the_patterns_are_read_without_quotes(self) -> None:
        self.assertEqual(
            t.read_patterns(CONFIG),
            ["crates/**/tests.rs", "crates/**/unit_*.rs", "crates/**/*_tests.rs"],
        )

    def test_a_setting_that_leaves_out_other_code_is_refused(self) -> None:
        for extra in ("query-filters:\n  - exclude:\n      id: rust/x\n", "paths:\n  - crates\n", "packs:\n  - a/b\n"):
            with self.subTest(extra=extra), self.assertRaises(t.ConfigError):
                t.read_patterns(CONFIG + extra)

    def test_a_pattern_not_of_rust_files_in_the_crates_is_refused(self) -> None:
        for pattern in ("docs/**/tests.rs", "crates/**", "crates/../docs/a.rs", "**/tests.rs"):
            with self.subTest(pattern=pattern), self.assertRaises(t.ConfigError):
                t.read_patterns(f"paths-ignore:\n  - {pattern}\n")

    def test_a_configuration_without_a_block_list_is_refused(self) -> None:
        for text in ("name: test\n", "paths-ignore: [crates/**/tests.rs]\n", "paths-ignore:\nname: x\n"):
            with self.subTest(text=text), self.assertRaises(t.ConfigError):
                t.read_patterns(text)

    def test_the_repository_configuration_is_read(self) -> None:
        patterns = t.read_patterns((t.REPO_ROOT / t.CONFIG).read_text(encoding="utf-8"))
        self.assertTrue(patterns)


class PatternTest(unittest.TestCase):
    def test_two_stars_match_folders_and_one_star_part_of_a_name(self) -> None:
        tests = t.pattern_regex("crates/**/tests.rs")
        units = t.pattern_regex("crates/**/unit_*.rs")
        for path in ("crates/tests.rs", "crates/a/tests.rs", "crates/a/b/c/tests.rs"):
            with self.subTest(path=path):
                self.assertTrue(tests.match(path))
        for path in ("crates/a/mytests.rs", "crates/a/tests.rs.bak", "docs/a/tests.rs"):
            with self.subTest(path=path):
                self.assertFalse(tests.match(path))
        self.assertTrue(units.match("crates/a/src/unit_sources_0x0002.rs"))
        self.assertFalse(units.match("crates/a/src/unit_dir/lib.rs"))

    def test_only_cfg_test_and_all_with_test_count_as_test_only(self) -> None:
        for attribute in ("cfg(test)", "cfg( test )", 'cfg(all(test, feature = "a"))', "cfg(all(not(kani), test))"):
            with self.subTest(attribute=attribute):
                self.assertTrue(t.is_test_only(attribute))
        for attribute in ("cfg(any(test, kani))", "cfg(not(test))", "cfg(testing)", "cfg(all(not(test)))", "test"):
            with self.subTest(attribute=attribute):
                self.assertFalse(t.is_test_only(attribute))


if __name__ == "__main__":
    unittest.main()
