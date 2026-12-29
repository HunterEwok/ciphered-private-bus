#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the linter configuration: each check of lint.sh fails on a file that breaks one of
the rules chosen for this repository and passes on one that keeps it.

Each test builds a small Git repository with the configuration files of this one and the sample
files, and runs lint.sh there. CI runs the tests of one tool in the job of that tool:
python3 .github/scripts/test_lint.py ShellCheckTest
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINT = ROOT / ".github" / "scripts" / "lint.sh"
CONFIG_FILES = (
    ".editorconfig",
    ".editorconfig-checker.json",
    ".flake8",
    ".github/.markdownlint.yaml",
    ".markdownlint-cli2.yaml",
    ".markdownlint.yaml",
    "_typos.toml",
    "docs/spec/.markdownlint.yaml",
    "lychee.toml",
    "ruff.toml",
)
# The longest name the readable-code rule allows (CONTRIBUTING.md, Code style).
MAX_NAME_LENGTH = 64
# The shell that runs lint.sh, found before a test narrows PATH.
SHELL = shutil.which("sh") or "/bin/sh"


def run_check(check: str, files: dict[str, str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Runs one check of lint.sh in a new repository that holds the configuration and `files`."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        for name in CONFIG_FILES:
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, repo / name)
        for name, text in files.items():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
        subprocess.run(["git", "add", "--all"], cwd=repo, check=True)
        return subprocess.run([SHELL, str(LINT), check], cwd=repo, capture_output=True, text=True, check=False, env=env)


def run_with_only(check: str, files: dict[str, str], tools: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    """Runs one check of lint.sh with a PATH that holds Git and `tools` and nothing else."""
    with tempfile.TemporaryDirectory() as tmp:
        for tool in ("git", *tools):
            found = shutil.which(tool)
            if found is None:
                raise RuntimeError(f"{tool} is not installed; run sh .github/scripts/install_lint_tools.sh")
            (Path(tmp) / tool).symlink_to(Path(found).resolve())
        return run_check(check, files, {**os.environ, "PATH": tmp})


def leave_out_the_code(repo: Path) -> None:
    """Commits what `repo` holds, and leaves the folder code out of its working tree."""
    for command in (
        ("init", "--quiet"),
        ("add", "--all"),
        ("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "--quiet", "--message", "x"),
        ("sparse-checkout", "set", "--no-cone", "/*", "!/code/"),
    ):
        subprocess.run(["git", *command], cwd=repo, check=True, capture_output=True)


class LintTestCase(unittest.TestCase):
    check = ""
    tool = ""

    @classmethod
    def setUpClass(cls) -> None:
        # A missing tool would make every "fails" test pass; it is an error, not a skip.
        if not shutil.which(cls.tool):
            raise RuntimeError(f"{cls.tool} is not installed; run sh .github/scripts/install_lint_tools.sh")

    def assert_passes(self, files: dict[str, str]) -> None:
        result = run_check(self.check, files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_fails(self, files: dict[str, str], expected: str) -> None:
        result = run_check(self.check, files)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)


class ShellCheckTest(LintTestCase):
    check = "shellcheck"
    tool = "shellcheck"

    def test_unquoted_variable_fails(self) -> None:
        self.assert_fails({"run.sh": "#!/bin/sh\nrm -f $1\n"}, "SC2086")

    def test_git_hook_without_extension_is_checked(self) -> None:
        self.assert_fails({".githooks/pre-commit": "#!/bin/sh\nrm -f $1\n"}, "SC2086")

    def test_quoted_variable_passes(self) -> None:
        self.assert_passes({"run.sh": '#!/bin/sh\nrm -f "$1"\n'})

    def test_only_files_left_out_of_a_sparse_checkout_are_passed_over(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for name in ("run.sh", "code/run.sh"):
                (repo / name).parent.mkdir(exist_ok=True)
                (repo / name).write_text('#!/bin/sh\nrm -f "$1"\n', encoding="utf-8")
            leave_out_the_code(repo)
            command = [SHELL, str(LINT), self.check]
            self.assertFalse((repo / "code").exists())
            self.assertEqual(subprocess.run(command, cwd=repo, capture_output=True, check=False).returncode, 0)
            (repo / "run.sh").unlink()
            self.assertNotEqual(subprocess.run(command, cwd=repo, capture_output=True, check=False).returncode, 0)


class RuffTest(LintTestCase):
    check = "ruff"
    tool = "ruff"

    def test_unused_import_fails(self) -> None:
        self.assert_fails({"tool.py": "import os\n"}, "F401")

    def test_unformatted_code_fails(self) -> None:
        self.assert_fails({"tool.py": "VALUES = [1,2]\n"}, "would be reformatted")

    def test_models_are_excluded(self) -> None:
        self.assert_passes({"models/tool.py": "import os\n"})

    def test_clean_code_passes(self) -> None:
        self.assert_passes({"tool.py": "VALUES = [1, 2]\n"})


class WemakeTest(LintTestCase):
    check = "wemake"
    tool = "flake8"

    def test_bare_number_fails(self) -> None:
        self.assert_fails({"tool.py": "def size(count):\n    return count * 365\n"}, "WPS432")

    def test_named_number_passes(self) -> None:
        self.assert_passes({"tool.py": "DAYS_PER_YEAR = 365\n\n\ndef size(count):\n    return count * DAYS_PER_YEAR\n"})

    def test_long_name_fails(self) -> None:
        name = "a" * (MAX_NAME_LENGTH + 1)
        self.assert_fails({"tool.py": f"{name} = 1\n"}, "WPS118")

    def test_name_at_limit_passes(self) -> None:
        name = "a" * MAX_NAME_LENGTH
        self.assert_passes({"tool.py": f"{name} = 1\n"})

    def test_flake8_without_the_plugin_fails(self) -> None:
        # A flake8 that knows no wemake rules would pass every file; lint.sh must refuse to run it.
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "flake8"
            stub.write_text("#!/bin/sh\necho '7.5.0 (mccabe: 0.7.0, pycodestyle: 2.15.0, pyflakes: 4.1.0)'\n")
            stub.chmod(0o755)
            env = {**os.environ, "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}"}
            result = run_check(self.check, {"tool.py": "def size(count):\n    return count * 365\n"}, env)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("without wemake-python-styleguide", result.stderr)

    def test_models_are_excluded(self) -> None:
        self.assert_passes({"models/tool.py": "def size(count):\n    return count * 365\n"})

    def test_tests_may_state_expected_values(self) -> None:
        self.assert_passes({".github/scripts/test_tool.py": "def test_size():\n    assert 365 * 2 == 730\n"})


class TyposTest(LintTestCase):
    check = "typos"
    tool = "typos"

    def test_misspelling_fails(self) -> None:
        self.assert_fails({"notes.md": "# Notes\n\nThe receiver checks teh tag.\n"}, "teh")

    def test_listed_term_passes(self) -> None:
        self.assert_passes({"notes.md": "# Notes\n\nCOSE and the Secure Hash Standard (SHS).\n"})


class MarkdownlintTest(LintTestCase):
    check = "markdownlint"
    tool = "markdownlint-cli2"

    def test_fence_without_language_fails(self) -> None:
        self.assert_fails({"notes.md": "# Notes\n\n```\nx\n```\n"}, "MD040")

    def test_fence_without_language_passes_in_the_specification(self) -> None:
        self.assert_passes({"docs/spec/notes.md": "# Notes\n\n```\nstruct {} X;\n```\n"})

    def test_long_line_passes(self) -> None:
        self.assert_passes({"notes.md": "# Notes\n\n" + " ".join(["word"] * 100) + "\n"})

    def test_anchor_element_passes_and_other_html_fails(self) -> None:
        self.assert_passes({"notes.md": '# Notes\n\n<a id="style"></a>\n'})
        self.assert_fails({"notes.md": "# Notes\n\n<b>bold</b>\n"}, "MD033")

    def test_second_level_first_heading_passes_only_in_github(self) -> None:
        self.assert_passes({".github/PULL_REQUEST_TEMPLATE.md": "## Summary\n"})
        self.assert_fails({"notes.md": "## Summary\n"}, "MD041")

    def test_models_are_excluded(self) -> None:
        self.assert_passes({"models/notes.md": "# Notes\n\n```\nx\n```\n"})

    def test_configuration_names_only_known_rules(self) -> None:
        # markdownlint passes over a rule name or an option it does not know, so a misspelt name
        # in a configuration would turn nothing off and nothing on. The strict schema that comes
        # with markdownlint lists every rule and every option of each.
        schema = json.loads(markdownlint_strict_schema().read_text(encoding="utf-8"))
        rules = schema["properties"]
        for name in ("docs/spec/.markdownlint.yaml", ".github/.markdownlint.yaml", ".markdownlint.yaml"):
            for rule, option in configuration_names(ROOT / name):
                with self.subTest(file=name, rule=rule, option=option):
                    self.assertTrue(rule in rules, f"{rule} is not a markdownlint rule")
                    if option is not None:
                        self.assertTrue(option in rule_options(rules[rule]), f"{rule} has no option {option}")


def markdownlint_strict_schema() -> Path:
    """The strict configuration schema of the markdownlint that markdownlint-cli2 runs."""
    found = shutil.which("markdownlint-cli2")
    if found is None:
        raise RuntimeError("markdownlint-cli2 is not installed; run sh .github/scripts/install_lint_tools.sh")
    # npm installs markdownlint next to markdownlint-cli2 or inside it.
    package = Path(found).resolve().parent
    for modules in (package.parent, package / "node_modules"):
        schema = modules / "markdownlint" / "schema" / "markdownlint-config-schema-strict.json"
        if schema.is_file():
            return schema
    raise RuntimeError(f"no markdownlint schema next to {package}")


def configuration_names(path: Path) -> list[tuple[str, str | None]]:
    """The rule names of a markdownlint configuration, each with the options set under it.

    The configurations of this repository use plain YAML mappings, a rule at the margin and its
    options two spaces in; a line of any other form is an error, so that no name is missed.
    """
    names: list[tuple[str, str | None]] = []
    rule = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top = re.fullmatch(r"([$\w-]+):.*", line)
        nested = re.fullmatch(r"  ([\w-]+):.*", line)
        if top:
            rule = top.group(1)
            names.append((rule, None))
        elif nested and rule:
            names.append((rule, nested.group(1)))
        else:
            raise ValueError(f"{path}: line not understood: {line!r}")
    return names


def rule_options(rule: dict) -> set[str]:
    """The options a rule of the strict schema accepts."""
    options: set[str] = set()
    for variant in rule.get("oneOf", [rule]):
        options.update(variant.get("properties", {}))
    return options


class ActionlintTest(LintTestCase):
    check = "actionlint"
    tool = "actionlint"

    def test_unknown_key_fails(self) -> None:
        workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    stepz:\n      - run: echo\n"
        self.assert_fails({".github/workflows/a.yml": workflow}, "stepz")

    def test_valid_workflow_passes(self) -> None:
        workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
        self.assert_passes({".github/workflows/a.yml": workflow})

    def test_shell_step_is_checked_by_shellcheck(self) -> None:
        workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: rm -f $FILE\n"
        self.assert_fails({".github/workflows/a.yml": workflow}, "SC2086")

    def test_python_step_is_checked_by_pyflakes(self) -> None:
        step = "      - shell: python\n        run: import os\n"
        workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" + step
        self.assert_fails({".github/workflows/a.yml": workflow}, "imported but unused")

    def test_without_shellcheck_or_pyflakes_fails(self) -> None:
        # actionlint skips the scripts of "run:" steps when it cannot find these two, and passes.
        workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: rm -f $FILE\n"
        files = {".github/workflows/a.yml": workflow}
        for present in ("pyflakes", "shellcheck"):
            with self.subTest(present=present):
                result = run_with_only(self.check, files, ("actionlint", present))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("is not installed", result.stderr)


class EditorconfigTest(LintTestCase):
    check = "editorconfig"
    tool = "editorconfig-checker"

    def test_trailing_whitespace_fails(self) -> None:
        self.assert_fails({"notes.txt": "text \n"}, "Trailing whitespace")

    def test_missing_final_newline_fails(self) -> None:
        self.assert_fails({"notes.txt": "text"}, "no final newline")

    def test_clean_file_passes(self) -> None:
        self.assert_passes({"notes.txt": "text\n"})

    def test_indent_size_is_not_checked(self) -> None:
        self.assert_passes({"notes.txt": "list\n   item\n"})

    def test_license_texts_and_models_are_skipped(self) -> None:
        files = {"LICENSE": "text \n", "LICENSES/MPL-2.0.txt": "text \n", "models/notes.txt": "text \n"}
        self.assert_passes(files)


class LinksOfflineTest(LintTestCase):
    check = "links-offline"
    tool = "lychee"

    def test_missing_anchor_fails(self) -> None:
        files = {"a.md": "# A\n\n[b](b.md#missing)\n", "b.md": "# B\n"}
        self.assert_fails(files, "Cannot find fragment")

    def test_missing_file_fails(self) -> None:
        self.assert_fails({"a.md": "# A\n\n[c](c.md)\n"}, "File not found")

    def test_present_anchor_passes(self) -> None:
        files = {"a.md": "# A\n\n[b](b.md#section)\n", "b.md": "# B\n\n## Section\n"}
        self.assert_passes(files)

    def test_only_links_to_files_left_out_are_passed_over(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / "code").mkdir()
            (repo / "code/c.md").write_text("# C\n", encoding="utf-8")
            (repo / "a.md").write_text("# A\n\n[c](code/c.md#missing), [code](code/)\n", encoding="utf-8")
            leave_out_the_code(repo)
            command = [SHELL, str(LINT), self.check]
            self.assertFalse((repo / "code").exists())
            self.assertEqual(subprocess.run(command, cwd=repo, capture_output=True, check=False).returncode, 0)
            (repo / "a.md").write_text("# A\n\n[c](codec.md)\n", encoding="utf-8")
            self.assertNotEqual(subprocess.run(command, cwd=repo, capture_output=True, check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], *sys.argv[1:]])
