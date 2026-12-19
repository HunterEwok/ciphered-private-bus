# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that the unit tests of the Rust crates live in their own files, the files that code
scanning leaves out, and that no other code lives there; and that the models code scanning reads
stop no flow but the ones named here.

The file name patterns are those of paths-ignore in .github/codeql/codeql-config.yml; each one
lies under crates/ and names .rs files, and the configuration has no other setting that leaves
code out. Every .rs file under crates/ then keeps these rules:

- inline: a module under cfg(test) has no body; it is declared as `#[cfg(test)] mod name;`.
- hidden: a file that matches a pattern is a module only under cfg(test), and no file includes
  it with include!, so that code that is built into the library cannot leave the scanning by
  its file name.
- unmatched: a module declared under cfg(test) is a file that matches a pattern.
- unreached: every file that matches a pattern is the file of a module declared under
  cfg(test) in a file that no pattern matches, or of a module declared in such a test file,
  along the chain. A file that nothing declares, or that is only a crate root, is refused.
- target: no file that Cargo builds as a target of a crate matches a pattern: src/lib.rs,
  src/main.rs, build.rs, the files of src/bin/, tests/, benches/ and examples/, and every .rs
  file that a Cargo.toml names with `path`.
- form: a module names its file only by a plain `#[path = "..."]` attribute, never inside
  cfg_attr or another attribute, and include! takes one string literal, so that the check
  reads every file a module or include! can bring in.

One more rule holds for the folder .github/codeql:

- extensions: the folder holds only codeql-config.yml, the manifest of the pack of models
  extensions/ciphered-private-bus-rust/codeql-pack.yml, written as MODEL_PACK_MANIFEST, and the
  model files models/*.yml of that pack. A model file only adds rows to barrierModel of
  codeql/rust-all, and each row is a barrier of a kind in BARRIER_KINDS on the ReturnValue of a
  function named in ALLOWED_BARRIERS. A new barrier, or a model of any other kind, needs a change
  of this check.

And one for the workflows in .github/workflows:

- init: every step that runs github/codeql-action/init takes only the inputs languages,
  build-mode and config-file, and config-file is ./.github/codeql/codeql-config.yml, so that no
  workflow adds packs, queries or settings that this check does not read. The step is written in
  block form; any other form that names the action is refused.

A module counts as being under cfg(test) when one of its attributes is cfg(test) or
cfg(all(test, ...)). The modules that a test file declares are test code too: the rules inline
and unmatched do not apply inside a test file, the rules hidden and form do.

Run: python3 .github/scripts/check_test_layout.py [ROOT]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path(".github") / "codeql" / "codeql-config.yml"
CRATES = "crates"
PATTERN_KEY = "paths-ignore"
# The settings the configuration may hold: its name and the file patterns left out. Any other
# setting (query filters, paths, packs) needs its own decision and a change of this check.
ALLOWED_KEYS = {"name", PATTERN_KEY}
# Files whose modules lie beside them rather than in a folder of their own name.
DIRECTORY_OWNERS = {"lib.rs", "main.rs", "mod.rs", "build.rs"}
CRATE_ROOT_FOLDERS = {"bin", "tests", "benches", "examples"}
SKIPPED_FOLDERS = {"target"}

TOP_KEY_RE = re.compile(r"^(?P<key>[A-Za-z][A-Za-z0-9_-]*):\s*(?P<value>.*)$")
LIST_ITEM_RE = re.compile(r"^\s+-\s+(?P<item>\S.*)$")

# Comments and literals, removed before the code is read, so that text inside them is not
# taken for a declaration. Order matters: a comment opener inside a string is part of it.
LEXEME_RE = re.compile(
    r"""
      (?P<block>/\*.*?\*/)
    | (?P<line>//[^\n]*)
    | (?P<raw>b?r(?P<hashes>\#*)".*?"(?P=hashes))
    | (?P<string>b?"(?:\\.|[^"\\])*")
    | (?P<char>b?'(?:\\.|[^'\\\n])')
    """,
    re.DOTALL | re.VERBOSE,
)
MOD_RE = re.compile(r"(?<![\w#])(?P<visibility>pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r\#)?(?P<name>\w+)\s*(?P<end>[;{])")
INCLUDE_RE = re.compile(r"(?<![\w#])include\s*!\s*\(")
STRING_VALUE_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
PATH_ATTRIBUTE_RE = re.compile(r'^path\s*=\s*"((?:\\.|[^"\\])*)"$')
PATH_WORD_RE = re.compile(r"(?<![\w#])path\s*=")
STRING_LITERAL_RE = re.compile(r'^"((?:\\.|[^"\\])*)"$')
CARGO_MANIFEST = "Cargo.toml"
# The files and folders of a crate whose .rs files Cargo builds as targets by itself.
TARGET_FILES = ("src/lib.rs", "src/main.rs", "build.rs")
TARGET_FOLDERS = ("src/bin", "tests", "benches", "examples")
MANIFEST_PATH_RE = re.compile(r'(?<![\w-])path\s*=\s*"((?:\\.|[^"\\])*)"')


CODEQL_FOLDER = Path(".github") / "codeql"
MODEL_PACK = Path("extensions") / "ciphered-private-bus-rust"
MODEL_PACK_MANIFEST_FILE = MODEL_PACK / "codeql-pack.yml"
MODEL_FOLDER = MODEL_PACK / "models"
MODEL_SUFFIX = ".yml"
# The manifest of the pack of models, line by line, without comments and blank lines.
MODEL_PACK_MANIFEST = (
    "name: hunterewok/ciphered-private-bus-rust",
    "version: 0.0.1",
    "library: true",
    "extensionTargets:",
    '  codeql/rust-all: "*"',
    "dataExtensions:",
    "  - models/**/*.yml",
)
# The one form of a block of a model file: rows added to the barriers of the Rust library.
MODEL_TOP_LINE = "extensions:"
MODEL_BLOCK_LINES = (
    "  - addsTo:",
    "      pack: codeql/rust-all",
    "      extensible: barrierModel",
    "    data:",
)
MODEL_ROW_RE = re.compile(r"^      - (?P<row>\[.*\])$")
# A barrier row: the function, where its value is taken, the kind of value, and who wrote it.
BARRIER_ROW_LENGTH = 4
BARRIER_OUTPUT = "ReturnValue"
BARRIER_PROVENANCE = "manual"
# The kinds of value that a barrier may stop: the queries for hard-coded cryptographic values.
BARRIER_KINDS = ("credentials-nonce",)
# Every function whose return value may be a barrier. Each is named here so that a new barrier
# is a change of this check, with its reason in the model file.
ALLOWED_BARRIERS = (
    "<cpb::crypto::hpke::HpkeContext>::nonce",
    "<cpb::crypto::schedule::HostResponseKeys>::nonce",
)


WORKFLOW_FOLDER = Path(".github") / "workflows"
WORKFLOW_SUFFIXES = (".yml", ".yaml")
INIT_ACTION = "github/codeql-action/init"
# The inputs the step of init may take, and the one configuration file it may name.
INIT_INPUTS = ("languages", "build-mode", "config-file")
INIT_CONFIG_INPUT = "config-file"
INIT_CONFIG_FILE = "./" + CONFIG.as_posix()
STEP_USES_RE = re.compile(r"^(?P<lead>\s*)(?P<dash>-\s+)?uses:\s*(?P<quote>[\"']?)(?P<action>[^\s\"'#@]+)@")
STEP_KEY_RE = re.compile(r"^(?P<lead>\s*)(?P<dash>-\s+)?(?P<key>[A-Za-z][A-Za-z0-9_-]*):(?P<value>.*)$")
YAML_INDIRECTION_RE = re.compile(r"(^|\s)[&*]\w|<<\s*:")
INPUT_VALUE_QUOTES = "\"'"


class ConfigError(Exception):
    """The CodeQL configuration is not in the form this check reads."""


@dataclass
class Module:
    """A `mod` declaration in a source file."""

    name: str
    line: int
    start: int
    has_body: bool
    test_only: bool
    path_attribute: str | None
    hidden_path: bool
    body_end: int


def read_patterns(text: str) -> list[str]:
    """The patterns of paths-ignore in the CodeQL configuration, checked for their form."""
    patterns: list[str] = []
    key = None
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        top = TOP_KEY_RE.match(raw)
        if top:
            key = top["key"]
            if key not in ALLOWED_KEYS:
                raise ConfigError(f"line {number}: the setting {key} is not one this check allows")
            if key == PATTERN_KEY and top["value"].strip():
                raise ConfigError(f"line {number}: {PATTERN_KEY} is not written as a block list")
            continue
        item = LIST_ITEM_RE.match(raw)
        if not item or key != PATTERN_KEY:
            raise ConfigError(f"line {number}: not a pattern of {PATTERN_KEY}")
        pattern = item["item"].strip().strip("\"'")
        if not pattern.startswith(CRATES + "/") or not pattern.endswith(".rs") or ".." in pattern:
            raise ConfigError(f"line {number}: the pattern {pattern} does not name .rs files under {CRATES}/")
        patterns.append(pattern)
    if not patterns:
        raise ConfigError(f"no pattern in {PATTERN_KEY}")
    return patterns


def pattern_regex(pattern: str) -> re.Pattern[str]:
    """A pattern of paths-ignore as a regular expression: `**` is any number of folders, `*` any
    text inside one name."""
    parts = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            parts.append("(?:[^/]+/)*")
            index += len("**/")
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += len("**")
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("".join(parts) + r"\Z")


def blank_out(text: str) -> str:
    """The text with comments and literals turned into spaces, keeping every offset and line."""

    def spaces(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return LEXEME_RE.sub(spaces, text)


def closing(code: str, start: int, opening: str, close: str) -> int:
    """The offset just after the bracket that closes the one at `start`, or -1."""
    depth = 0
    for index in range(start, len(code)):
        if code[index] == opening:
            depth += 1
        elif code[index] == close:
            depth -= 1
            if depth == 0:
                return index + 1
    return -1


def attributes_before(code: str, text: str, start: int) -> list[str]:
    """The outer attributes written before the item that starts at `start`, as their text
    between `#[` and `]`, nearest last."""
    found = []
    index = start
    while True:
        index -= 1
        while index >= 0 and code[index].isspace():
            index -= 1
        if index < 0 or code[index] != "]":
            break
        depth = 0
        while index >= 0:
            if code[index] == "]":
                depth += 1
            elif code[index] == "[":
                depth -= 1
                if depth == 0:
                    break
            index -= 1
        if index < 1 or code[index - 1] != "#":
            break
        found.append(text[index + 1 : closing(code, index, "[", "]") - 1])
        index -= 1
    found.reverse()
    return found


def top_level_arguments(text: str) -> list[str]:
    """The comma-separated arguments of a cfg predicate list, split at depth zero."""
    arguments, depth, current = [], 0, []
    for char in text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            arguments.append("".join(current))
            current = []
        else:
            current.append(char)
    arguments.append("".join(current))
    return [argument.strip() for argument in arguments if argument.strip()]


def is_test_only(attribute: str) -> bool:
    """Whether the attribute is cfg(test) or cfg(all(test, ...))."""
    compact = re.sub(r"\s+", "", attribute)
    if not (compact.startswith("cfg(") and compact.endswith(")")):
        return False
    predicate = compact[len("cfg(") : -1]
    if predicate == "test":
        return True
    if predicate.startswith("all(") and predicate.endswith(")"):
        return "test" in top_level_arguments(predicate[len("all(") : -1])
    return False


def path_attribute(attributes: list[str]) -> str | None:
    for attribute in attributes:
        match = PATH_ATTRIBUTE_RE.match(attribute.strip())
        if match:
            return match.group(1)
    return None


def modules_of(text: str) -> list[Module]:
    """Every `mod` declaration of a source file."""
    code = blank_out(text)
    modules = []
    for match in MOD_RE.finditer(code):
        start = match.start()
        attributes = attributes_before(code, text, start)
        has_body = match["end"] == "{"
        body_end = closing(code, match.end() - 1, "{", "}") if has_body else match.end()
        modules.append(
            Module(
                name=match["name"],
                line=code.count("\n", 0, start) + 1,
                start=start,
                has_body=has_body,
                test_only=any(is_test_only(attribute) for attribute in attributes),
                path_attribute=path_attribute(attributes),
                hidden_path=any(
                    PATH_WORD_RE.search(blank_out(attribute)) and not PATH_ATTRIBUTE_RE.match(attribute.strip())
                    for attribute in attributes
                ),
                body_end=body_end,
            )
        )
    return modules


def includes_of(text: str) -> list[tuple[int, str | None]]:
    """The file names that include! reads, with their lines; None where the argument is not one
    string literal."""
    code = blank_out(text)
    found: list[tuple[int, str | None]] = []
    for match in INCLUDE_RE.finditer(code):
        end = closing(code, match.end() - 1, "(", ")")
        argument = text[match.end() : end - 1] if end > 0 else ""
        literal = STRING_LITERAL_RE.match(argument.strip().removesuffix(",").strip())
        found.append((code.count("\n", 0, match.start()) + 1, literal.group(1) if literal else None))
    return found


def module_folder(source: Path) -> Path:
    """The folder that holds the files of the modules that `source` declares."""
    if source.name in DIRECTORY_OWNERS or source.parent.name in CRATE_ROOT_FOLDERS:
        return source.parent
    return source.parent / source.stem


def resolve(source: Path, module: Module, enclosing: list[str]) -> Path | None:
    """The file of a module declared without a body, if it exists."""
    if module.path_attribute is not None:
        base = source.parent if not enclosing else module_folder(source).joinpath(*enclosing)
        candidate = base / module.path_attribute
        return candidate if candidate.is_file() else None
    folder = module_folder(source).joinpath(*enclosing)
    for candidate in (folder / f"{module.name}.rs", folder / module.name / "mod.rs"):
        if candidate.is_file():
            return candidate
    return None


def source_files(root: Path) -> list[Path]:
    crates = root / CRATES
    if not crates.is_dir():
        return []
    return sorted(
        path
        for path in crates.rglob("*.rs")
        if path.is_file() and not SKIPPED_FOLDERS.intersection(path.relative_to(crates).parts)
    )


def crate_targets(root: Path) -> list[tuple[Path, Path]]:
    """The .rs files that Cargo builds as targets of the crates under crates/, each with the
    Cargo.toml of its crate."""
    crates = root / CRATES
    if not crates.is_dir():
        return []
    found = []
    for manifest in sorted(crates.rglob(CARGO_MANIFEST)):
        if SKIPPED_FOLDERS.intersection(manifest.relative_to(crates).parts):
            continue
        crate = manifest.parent
        candidates = [crate / name for name in TARGET_FILES]
        for folder in TARGET_FOLDERS:
            if (crate / folder).is_dir():
                candidates.extend((crate / folder).glob("*.rs"))
                candidates.extend((crate / folder).glob("*/main.rs"))
        for raw in manifest.read_text(encoding="utf-8").splitlines():
            if raw.lstrip().startswith("#"):
                continue
            candidates.extend(crate / value for value in MANIFEST_PATH_RE.findall(raw) if value.endswith(".rs"))
        found.extend((manifest, path) for path in sorted(set(candidates)) if path.is_file())
    return found


def model_lines(text: str) -> list[tuple[int, str]]:
    """The lines of a YAML file other than comments and blank ones, with their numbers."""
    return [
        (number, raw.rstrip())
        for number, raw in enumerate(text.splitlines(), start=1)
        if raw.strip() and not raw.lstrip().startswith("#")
    ]


def barrier_row_errors(row: str) -> list[str]:
    """What is wrong with a row of barrierModel, written as a flow list of strings."""
    try:
        fields = json.loads(row)
    except json.JSONDecodeError:
        return ["the row is not a list of quoted strings"]
    if not isinstance(fields, list) or len(fields) != BARRIER_ROW_LENGTH or not all(isinstance(f, str) for f in fields):
        return [f"the row is not {BARRIER_ROW_LENGTH} quoted strings"]
    function, output, kind, provenance = fields
    errors = []
    if function not in ALLOWED_BARRIERS:
        errors.append(f"the barrier on {function} is not one this check names")
    if output != BARRIER_OUTPUT:
        errors.append(f"the barrier takes {output}, not {BARRIER_OUTPUT}")
    if kind not in BARRIER_KINDS:
        errors.append(f"the kind {kind} is not one this check allows")
    if provenance != BARRIER_PROVENANCE:
        errors.append(f"the provenance {provenance} is not {BARRIER_PROVENANCE}")
    return errors


def model_errors(text: str) -> list[tuple[int, str]]:
    """What is wrong with a model file, by line: it holds blocks of the one form, each with at
    least one row."""
    lines = model_lines(text)
    if not lines or lines[0][1] != MODEL_TOP_LINE:
        return [(lines[0][0] if lines else 1, f"the file does not start with `{MODEL_TOP_LINE}`")]
    errors: list[tuple[int, str]] = []
    index = 1
    while index < len(lines):
        for expected in MODEL_BLOCK_LINES:
            if index >= len(lines) or lines[index][1] != expected:
                number = lines[index][0] if index < len(lines) else lines[-1][0]
                return [*errors, (number, f"expected `{expected.strip()}` in its place")]
            index += 1
        rows = 0
        while index < len(lines):
            row = MODEL_ROW_RE.match(lines[index][1])
            if not row:
                break
            errors.extend((lines[index][0], error) for error in barrier_row_errors(row["row"]))
            rows += 1
            index += 1
        if not rows:
            number = lines[index][0] if index < len(lines) else lines[-1][0]
            return [*errors, (number, "a block of the model without rows")]
    return errors


def codeql_folder_errors(root: Path) -> list[str]:
    """Every breach of the rule extensions under `root`, as messages."""
    folder = root / CODEQL_FOLDER
    if not folder.is_dir():
        return []
    errors = []
    for path in sorted(p for p in folder.rglob("*") if not p.is_dir()):
        inside = path.relative_to(folder)
        shown = (CODEQL_FOLDER / inside).as_posix()
        if inside == CONFIG.relative_to(CODEQL_FOLDER):
            continue
        if inside == MODEL_PACK_MANIFEST_FILE:
            manifest = tuple(line for _, line in model_lines(path.read_text(encoding="utf-8")))
            if manifest != MODEL_PACK_MANIFEST:
                errors.append(f"{shown}: extensions: the manifest of the pack of models is not the one named here")
            continue
        if inside.parent == MODEL_FOLDER and inside.suffix == MODEL_SUFFIX and path.is_file() and not path.is_symlink():
            errors.extend(
                f"{shown}:{number}: extensions: {error}"
                for number, error in model_errors(path.read_text(encoding="utf-8"))
            )
            continue
        errors.append(
            f"{shown}: extensions: {CODEQL_FOLDER.as_posix()} holds only the configuration, the manifest "
            "of the pack of models and its model files"
        )
    return errors


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def step_lines(lines: list[str], uses_index: int, key_indent: int) -> list[tuple[int, str]]:
    """The lines of the step whose `uses:` key is on line `uses_index`, with their indexes: from
    the item that starts the step to the line before the next item or a shallower key."""
    start = uses_index
    while not re.match(rf"^ {{{key_indent - 2}}}-\s", lines[start]):
        start -= 1
        if start < 0 or (lines[start].strip() and indent_of(lines[start]) < key_indent - 2):
            return []
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and not line.lstrip().startswith("#") and indent_of(line) < key_indent:
            break
        end += 1
    return list(enumerate(lines[start:end], start=start))


def init_step_errors(text: str) -> list[tuple[int, str]]:
    """What is wrong with the steps of a workflow that run the init action, by line."""
    lines = text.splitlines()
    errors: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        if INIT_ACTION not in line or line.lstrip().startswith("#"):
            continue
        uses = STEP_USES_RE.match(line)
        if not uses or uses["action"] != INIT_ACTION:
            errors.append((index + 1, f"{INIT_ACTION} is named other than as `uses:` of a step in block form"))
            continue
        key_indent = len(uses["lead"]) + len(uses["dash"] or "")
        step = step_lines(lines, index, key_indent)
        if not step:
            errors.append((index + 1, "the step of init is not an item of a list of steps"))
            continue
        inputs: dict[str, tuple[int, str]] = {}
        in_with = False
        input_indent = None
        for number, raw in step:
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            if YAML_INDIRECTION_RE.search(raw):
                errors.append((number + 1, "the step of init uses a YAML anchor, alias or merge key"))
            key = STEP_KEY_RE.match(raw)
            if key and indent_of(raw) + len(key["dash"] or "") == key_indent:
                in_with = key["key"] == "with"
                value = key["value"].split(" #")[0].strip()
                if in_with and value:
                    errors.append((number + 1, "the inputs of init are not written as a block mapping"))
                continue
            if not in_with:
                continue
            if input_indent is None:
                input_indent = indent_of(raw)
            if key and not key["dash"] and indent_of(raw) == input_indent:
                value = key["value"].split(" #")[0].strip()
                inputs[key["key"]] = (number, value.strip(INPUT_VALUE_QUOTES))
            else:
                errors.append((number + 1, "a line of the inputs of init is not `name: value`"))
        for name, (number, value) in inputs.items():
            if name not in INIT_INPUTS:
                errors.append((number + 1, f"init takes the input {name}; it may take only {', '.join(INIT_INPUTS)}"))
            elif name == INIT_CONFIG_INPUT and value != INIT_CONFIG_FILE:
                errors.append((number + 1, f"init reads the configuration {value}, not {INIT_CONFIG_FILE}"))
        if INIT_CONFIG_INPUT not in inputs:
            errors.append((index + 1, f"init does not read {INIT_CONFIG_FILE}"))
    return errors


def workflow_errors(root: Path) -> list[str]:
    """Every breach of the rule init under `root`, as messages."""
    folder = root / WORKFLOW_FOLDER
    if not folder.is_dir():
        return []
    errors = []
    for path in sorted(p for p in folder.iterdir() if p.suffix in WORKFLOW_SUFFIXES and p.is_file()):
        shown = (WORKFLOW_FOLDER / path.name).as_posix()
        errors.extend(
            f"{shown}:{number}: init: {error}" for number, error in init_step_errors(path.read_text(encoding="utf-8"))
        )
    return errors


def check(root: Path) -> list[str]:
    """Every breach of the rules under `root`, as messages."""
    folder_errors = codeql_folder_errors(root) + workflow_errors(root)
    try:
        patterns = [pattern_regex(p) for p in read_patterns((root / CONFIG).read_text(encoding="utf-8"))]
    except (OSError, ConfigError) as error:
        return [f"{CONFIG}: {error}", *folder_errors]

    def relative_of(path: Path) -> str:
        return path.resolve().relative_to(root.resolve()).as_posix()

    def is_test_file(path: Path) -> bool:
        return any(p.match(relative_of(path)) for p in patterns)

    errors = folder_errors
    # The test files that each file brings in: those of its modules under cfg(test), and in a
    # test file those of all its modules.
    brought_in: dict[Path, list[Path]] = {}
    # The test files already reported as hidden, which are not reported again as unreached.
    reported: set[Path] = set()
    for source in source_files(root):
        relative = source.relative_to(root).as_posix()
        text = source.read_text(encoding="utf-8")
        in_test_file = is_test_file(source)
        modules = modules_of(text)
        brought_in[source.resolve()] = []
        for module in modules:
            if module.hidden_path:
                errors.append(
                    f"{relative}:{module.line}: form: the module {module.name} names its file inside "
                    f'another attribute; write it as a plain #[path = "..."]'
                )
            enclosing = [
                outer.name for outer in modules if outer.has_body and outer.start < module.start < outer.body_end
            ]
            if module.has_body:
                if module.test_only and not in_test_file:
                    errors.append(
                        f"{relative}:{module.line}: inline: the test module {module.name} has a body; "
                        f"move it into a test file and declare it as `#[cfg(test)] mod {module.name};`"
                    )
                continue
            target = resolve(source, module, enclosing)
            if target is None:
                if module.test_only and not in_test_file:
                    errors.append(f"{relative}:{module.line}: unmatched: no file for the test module {module.name}")
                continue
            target_relative = relative_of(target)
            if is_test_file(target) and (module.test_only or in_test_file):
                brought_in[source.resolve()].append(target.resolve())
            if is_test_file(target) and not module.test_only:
                reported.add(target.resolve())
                errors.append(
                    f"{relative}:{module.line}: hidden: {target_relative} is left out of code scanning "
                    f"but the module {module.name} is not under cfg(test)"
                )
            if module.test_only and not in_test_file and not is_test_file(target):
                errors.append(
                    f"{relative}:{module.line}: unmatched: the test module {module.name} is in "
                    f"{target_relative}, which no pattern of {CONFIG} matches"
                )
        for line, name in includes_of(text):
            if name is None:
                errors.append(f"{relative}:{line}: form: include! takes something other than one string literal")
                continue
            target = source.parent / name
            if target.is_file() and is_test_file(target):
                reported.add(target.resolve())
                errors.append(
                    f"{relative}:{line}: hidden: include! reads {relative_of(target)}, "
                    "which is left out of code scanning"
                )

    for manifest, target in crate_targets(root):
        if is_test_file(target):
            reported.add(target.resolve())
            errors.append(
                f"{relative_of(target)}: target: Cargo builds it as a target of "
                f"{relative_of(manifest)}, but it is left out of code scanning"
            )
    reached = set()
    waiting = [target for source, found in brought_in.items() if not is_test_file(source) for target in found]
    while waiting:
        file = waiting.pop()
        if file not in reached:
            reached.add(file)
            waiting.extend(brought_in.get(file, []))
    for source in source_files(root):
        file = source.resolve()
        if is_test_file(source) and file not in reached and file not in reported:
            errors.append(
                f"{relative_of(source)}: unreached: it is left out of code scanning but is not the file "
                f"of a module declared under cfg(test)"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", type=Path, default=REPO_ROOT, help="the repository to check")
    args = parser.parse_args(argv)
    errors = check(args.root)
    if errors:
        print("Test layout check failed:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("Test layout check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
