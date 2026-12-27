#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Repository hygiene checks.

Enforces English-only text, no traces of AI tooling (notices, trailers, chat links,
model names, tool configuration files, bot identities), clean commit identities, and no
local paths or leaked secrets. Vale (https://vale.sh) checks the terminology of every
tracked text file, file name, commit message, branch name, and pull request text against
the project's rules in .github/vale/CPB/ (configuration: .vale.ini).

Modes:
  check_hygiene.py                    tracked files, commits (BASE_SHA..HEAD_SHA), PR text
  check_hygiene.py --commit-msg FILE  additionally checks a commit message file
  check_hygiene.py --pre-commit       tracked files, the local author identity, and the
                                      current branch name
  check_hygiene.py --pre-push         tracked files and, for every ref on standard input
                                      (the Git pre-push format), the branch name and the
                                      commits about to be pushed

Environment:
  BASE_SHA, HEAD_SHA       commit range to check
  PR_TITLE, PR_BODY        pull request text to check
  PR_BRANCH                pull request source branch name to check
  HYGIENE_STRICT_AUTHORS   "1" to accept only the maintainer's commit identities
  VALE                     the Vale executable to run (default: "vale" on PATH)
  HYGIENE_EXTRA_RULES      a directory of additional Vale rule files (*.yml) to apply
"""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Identities accepted when HYGIENE_STRICT_AUTHORS=1 (the maintainer's own pull requests).
MAINTAINER_EMAILS = {
    "88090358+hunterewok@users.noreply.github.com",
    "noreply@github.com",
}

# Bot identities that are always accepted.
ALLOWED_BOT_EMAILS = {
    "49699333+dependabot[bot]@users.noreply.github.com",
    "41898282+github-actions[bot]@users.noreply.github.com",
}

# Commit identities of AI coding tools, rejected for every contributor.
BLOCKED_EMAIL_RE = re.compile(
    r"(?i)(?:@anthropic\.com|@openai\.com|@cursor\.(?:com|sh)|@aider\.chat|@codeium\.com"
    r"|@windsurf\.com|@cognition\.ai|@devin\.ai|@tabnine\.com|@sourcegraph\.com"
    r"|copilot|claude|codex|\[bot\]@)"
)

# Allowed non-ASCII characters (standard typographic punctuation and math/symbols).
ALLOWED_NON_ASCII = set("—–‘’“”•…·§©®™°±×÷≠≤≥→←↔⇒⇔")
ASCII_MAX = 127
# A git object name in SHA-1 form: 40 hexadecimal digits; all zeros stands for no object.
GIT_SHA1_HEX_LENGTH = 40
# The tags of releases (docs/releases.md), and the Git object that a tag with a message and a signature is.
RELEASE_TAG_PREFIX = "refs/tags/v"
ANNOTATED_TAG = "tag"
# The first line of the signature of a tag, as GnuPG, OpenSSH and a certificate (S/MIME) write it.
TAG_SIGNATURE_RE = re.compile(r"(?m)^-----BEGIN (PGP SIGNATURE|SSH SIGNATURE|SIGNED MESSAGE)-----$")
# How much of Vale's output an error message quotes.
VALE_OUTPUT_EXCERPT = 200

# Forbidden scripts (Cyrillic, CJK, Arabic, Hebrew, etc.).
FORBIDDEN_SCRIPT_RE = re.compile(
    r"[Ѐ-ӿ"  # Cyrillic
    r"Ԁ-ԯ"  # Cyrillic Supplement
    r"֐-׿"  # Hebrew
    r"؀-ۿ"  # Arabic
    r"぀-ヿ"  # Hiragana / Katakana
    r"一-鿿"  # CJK Unified Ideographs
    r"가-힯]"  # Hangul
)

_TOOL = (
    r"(?:ai|claude|anthropic|chatgpt|openai|gpt|copilot|codex|gemini|cursor|windsurf|aider"
    r"|devin|codeium|tabnine|cody|llm|antigravity|an?\s+(?:ai|llm|assistant|language\s+model))"
)

AI_TRACE_PATTERNS = [
    # Notices such as "Generated with [Tool](link)" or "Co-written by an AI".
    (
        re.compile(
            rf"(?i)\b(?:generated|made|written|created|authored|assisted|produced|drafted)"
            rf"\s+(?:by|with|using|via)\s+[\[(*_`\s]*{_TOOL}\b"
        ),
        "AI generation notice",
    ),
    (re.compile(r"(?i)\bai[- ](?:generated|assisted|written|authored|powered\s+coding)\b"), "AI generation notice"),
    (re.compile(r"(?i)\bas\s+an\s+ai\b"), "AI assistant phrasing"),
    # Product and vendor names.
    (re.compile(r"(?i)\b(?:claude|anthropic|chatgpt|openai|copilot|codex|antigravity)\b"), "AI tool or vendor name"),
    (
        re.compile(r"(?i)\b(?:cursor|windsurf|devin|codeium|tabnine)\s+(?:ai|agent|ide|chat|composer|rules)\b"),
        "AI tool name",
    ),
    (re.compile(r"(?i)\baider\.chat\b"), "AI tool name"),
    (re.compile(r"(?i)\b(?:llms?|large\s+language\s+models?|language\s+model)\b"), "language model reference"),
    # Model identifiers.
    (re.compile(r"(?i)\b(?:opus|sonnet|haiku)[ -]?\d"), "AI model identifier"),
    (re.compile(r"(?i)\bgemini[ -]?(?:\d+(?:\.\d+)?|cli|code\s+assist|pro|flash|ultra)\b"), "AI model identifier"),
    (re.compile(r"(?i)\bgpt-?\d"), "AI model identifier"),
    # Chat and session links.
    (re.compile(r"(?i)chatgpt\.com/"), "chat link"),
    (re.compile(r"(?i)chat\.openai\.com/"), "chat link"),
    (re.compile(r"(?i)gemini\.google\.com/"), "chat link"),
    (re.compile(r"(?i)aistudio\.google\.com/"), "chat link"),
    (re.compile(r"(?i)conversation://"), "internal conversation URI"),
    # Trailers that tools append to commit messages.
    (
        re.compile(r"(?im)^\s*(?:[a-z]+-session|ai-assisted|assisted-by|generated-by|co-developed-by)\s*:"),
        "AI tool trailer",
    ),
]

SECRET_AND_PATH_PATTERNS = [
    (re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"), "private key header"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "API secret key"),
    (re.compile(r"(?:/home|/Users)/[A-Za-z0-9._-]+/"), "local home directory path"),
    (re.compile(r"(?i)\b[A-Z]:\\Users\\"), "local home directory path"),
]

# Configuration files and directories of AI coding tools.
FORBIDDEN_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:claude\.md|agents\.md|gemini\.md|\.claude|\.cursor|\.cursorrules|\.cursorignore"
    r"|\.aider[^/]*|\.windsurf[^/]*|\.clinerules|\.cline|\.continue|\.codex|\.junie|\.roo[^/]*"
    r"|\.gemini|copilot-instructions\.md|\.copilot)(?:/|$)"
)

# Branch namespaces that AI coding tools create by default.
FORBIDDEN_BRANCH_RE = re.compile(
    r"(?i)(?:^|/)(?:claude|anthropic|codex|copilot|chatgpt|openai|gemini|cursor|windsurf|aider|devin"
    r"|codeium|tabnine|cody|jules|sweep|ai|llm|agent|bot)(?:[-_/]|$)"
)

CO_AUTHOR_RE = re.compile(r"(?im)^co-authored-by:\s*(.*?)\s*<([^>]*)>\s*$")

# Files that legitimately mention forbidden patterns as part of the hygiene rule itself.
SELF_EXEMPT = {
    ".github/scripts/check_hygiene.py",
    ".github/scripts/test_check_hygiene.py",
}

# Published sources of others, kept byte for byte: they may hold characters outside ASCII, such as
# those of a name or a formula. Every other rule applies to them, also the one on scripts.
UNCHANGED_SOURCE_PREFIXES = ("crates/cpb-mldsa-native/mldsa-native/",)

REPO_ROOT = Path(__file__).resolve().parents[2]
VALE_CONFIG = REPO_ROOT / ".vale.ini"
# Directories whose files state the terminology rules themselves.
VALE_EXEMPT_PREFIXES = (".github/vale/",)
# Oldest Vale that reads the rules; CI installs the version pinned in install_vale.sh.
VALE_MIN_VERSION = (3, 0, 0)
VALE_INSTALL_HINT = (
    "install Vale: `brew install vale` on macOS, or `sh .github/scripts/install_vale.sh` with Go installed"
)


def check_text(
    label: str, text: str, errors: list[str], *, check_scripts: bool = True, any_character: bool = False
) -> None:
    """Checks one text; `any_character` allows every character outside ASCII that is not of a forbidden script."""
    if check_scripts:
        for idx, line in enumerate(text.splitlines(), 1):
            m = FORBIDDEN_SCRIPT_RE.search(line)
            if m:
                errors.append(f"{label}:{idx}: non-English script character {m.group(0)!r} found")
                continue
            if any_character:
                continue
            for ch in line:
                if ord(ch) > ASCII_MAX and ch not in ALLOWED_NON_ASCII:
                    errors.append(f"{label}:{idx}: unexpected non-ASCII character {ch!r} (U+{ord(ch):04X})")
                    break

    for pattern, desc in AI_TRACE_PATTERNS + SECRET_AND_PATH_PATTERNS:
        m = pattern.search(text)
        if m:
            errors.append(f"{label}: forbidden {desc}: {m.group(0)!r}")


class ValeUnavailableError(Exception):
    """Vale is missing, too old, or failed to run."""


_vale_checked: list[str] = []


def vale_executable() -> str:
    """Returns the path of a usable Vale executable or raises ValeUnavailableError."""
    if _vale_checked:
        return _vale_checked[0]
    exe = shutil.which(os.environ.get("VALE", "vale"))
    if not exe:
        raise ValeUnavailableError(f"Vale is not installed; {VALE_INSTALL_HINT}")
    res = subprocess.run([exe, "--version"], capture_output=True, text=True, check=False)
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", res.stdout)
    if not m or tuple(int(x) for x in m.groups()) < VALE_MIN_VERSION:
        found = res.stdout.strip() or res.stderr.strip()
        raise ValeUnavailableError(
            f"Vale {'.'.join(map(str, VALE_MIN_VERSION))} or later is needed, found {found!r}; {VALE_INSTALL_HINT}"
        )
    _vale_checked.append(exe)
    return exe


_vale_config: list[str] = []


def vale_config() -> str:
    """Returns the Vale configuration to use: the project's, or a copy that adds the extra rules."""
    if _vale_config:
        return _vale_config[0]
    extra = os.environ.get("HYGIENE_EXTRA_RULES", "").strip()
    if not extra:
        _vale_config.append(str(VALE_CONFIG))
        return _vale_config[0]
    extra_dir = Path(extra).expanduser().resolve()
    if not extra_dir.is_dir():
        raise ValeUnavailableError(f"HYGIENE_EXTRA_RULES is not a directory: {extra}")
    styles = Path(tempfile.mkdtemp(prefix="hygiene-vale-"))
    atexit.register(shutil.rmtree, styles, True)
    (styles / "CPB").symlink_to(REPO_ROOT / ".github/vale/CPB", target_is_directory=True)
    (styles / "Extra").symlink_to(extra_dir, target_is_directory=True)
    text = VALE_CONFIG.read_text(encoding="utf-8")
    text = re.sub(r"(?m)^StylesPath\s*=.*$", f"StylesPath = {styles}", text)
    text = re.sub(r"(?m)^BasedOnStyles\s*=.*$", "BasedOnStyles = CPB, Extra", text)
    config = styles / "vale.ini"
    config.write_text(text, encoding="utf-8")
    _vale_config.append(str(config))
    return _vale_config[0]


def run_vale(args: list[str], stdin: str | None = None) -> dict[str, list[dict]]:
    """Runs Vale with the project configuration and returns its alerts by file."""
    exe = vale_executable()
    res = subprocess.run(
        [exe, "--config", vale_config(), "--output=JSON", *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )
    # Exit status 1 means alerts were found; anything else is a failure of Vale itself.
    if res.returncode not in (0, 1):
        raise ValeUnavailableError(
            f"Vale failed (exit status {res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        )
    try:
        return json.loads(res.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ValeUnavailableError(f"Vale output is not JSON ({exc}): {res.stdout[:VALE_OUTPUT_EXCERPT]!r}") from exc


def report_unavailable(label: str, exc: ValeUnavailableError, errors: list[str]) -> None:
    """Reports a missing or broken Vale once, not once per checked text."""
    message = f"terminology check: {exc}"
    if message not in errors:
        errors.append(message)


def report_vale(label: str, alerts: list[dict], errors: list[str]) -> None:
    for alert in alerts:
        errors.append(f"{label}:{alert.get('Line', '?')}: {alert.get('Message', '')} [{alert.get('Check', 'Vale')}]")


def check_terms(label: str, text: str, errors: list[str]) -> None:
    """Checks free text (commit message, branch name, pull request text) with Vale."""
    if not text.strip():
        return
    try:
        result = run_vale(["--ext=.txt"], stdin=text)
    except ValeUnavailableError as exc:
        report_unavailable(label, exc, errors)
        return
    for alerts in result.values():
        report_vale(label, alerts, errors)


def check_terms_in_files(paths: list[str], errors: list[str]) -> None:
    """Checks the given text files with Vale in one run."""
    if not paths:
        return
    try:
        result = run_vale(["--", *paths])
    except ValeUnavailableError as exc:
        report_unavailable("files", exc, errors)
        return
    for name, alerts in sorted(result.items()):
        report_vale(normalize_path(os.path.relpath(name) if Path(name).is_absolute() else name), alerts, errors)


def words_of_name(name: str) -> str:
    """Splits a branch or file name into words, so "feat/some_name-x" is read as "feat some name x"."""
    return re.sub(r"[-_/.]+", " ", name)


def check_identity(label: str, name: str, email: str, errors: list[str], *, strict: bool) -> None:
    email = email.strip().lower()
    if email in ALLOWED_BOT_EMAILS:
        return
    if BLOCKED_EMAIL_RE.search(email):
        errors.append(f"{label}: AI tool or bot identity <{email}>")
    elif strict and email not in MAINTAINER_EMAILS:
        errors.append(f"{label}: identity <{email}> is not the maintainer's")
    check_text(f"{label} name", name, errors)


def check_branch(label: str, branch: str, errors: list[str]) -> None:
    branch = branch.strip()
    if not branch:
        return
    m = FORBIDDEN_BRANCH_RE.search(branch)
    if m:
        errors.append(f"{label} {branch!r}: branch name points at an AI tool ({m.group(0).strip('/')!r})")
    check_text(label, branch, errors)
    check_terms(f"{label} {branch!r}", words_of_name(branch), errors)


def check_local_branch(errors: list[str]) -> None:
    res = subprocess.run(
        ["git", "symbolic-ref", "--quiet", "--short", "HEAD"], capture_output=True, text=True, check=False
    )
    check_branch("current branch", res.stdout, errors)


def normalize_path(rel: str) -> str:
    return rel.removeprefix("./")


def check_paths(paths: list[str], errors: list[str]) -> None:
    for rel in paths:
        if FORBIDDEN_PATH_RE.search(rel):
            errors.append(f"{rel}: AI tool configuration file must not be committed")
        check_text(f"path {rel}", rel, errors)
    named = [rel for rel in paths if not rel.startswith(VALE_EXEMPT_PREFIXES)]
    if named:
        # One line per path, so an alert's line number points at the path.
        errors_before = len(errors)
        check_terms("file names", "\n".join(words_of_name(rel) for rel in named), errors)
        for i in range(errors_before, len(errors)):
            m = re.match(r"file names:(\d+): (.*)", errors[i])
            if m and int(m.group(1)) <= len(named):
                errors[i] = f"path {named[int(m.group(1)) - 1]}: {m.group(2)}"


def tracked_files() -> list[str]:
    res = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True)
    return [normalize_path(p.decode("utf-8", errors="replace")) for p in res.stdout.split(b"\0") if p]


def check_tracked_files(errors: list[str]) -> None:
    paths = tracked_files()
    check_paths(paths, errors)
    text_files: list[str] = []
    for rel in paths:
        if rel in SELF_EXEMPT:
            continue
        p = Path(rel)
        if not p.is_file():
            continue
        raw = p.read_bytes()
        if b"\x00" in raw:
            continue  # Binary file
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rel}: file is not valid UTF-8")
            continue
        check_text(rel, text, errors, any_character=rel.startswith(UNCHANGED_SOURCE_PREFIXES))
        if not rel.startswith(VALE_EXEMPT_PREFIXES):
            text_files.append(rel)
    check_terms_in_files(text_files, errors)


def check_commits(base: str, head: str, errors: list[str], *, strict: bool) -> None:
    sep = "\x1e"
    field_sep = "\x1f"
    fmt = f"%H{field_sep}%an{field_sep}%ae{field_sep}%cn{field_sep}%ce{field_sep}%B{sep}"
    res = subprocess.run(
        ["git", "log", f"--format={fmt}", f"{base}..{head}" if head else base],
        capture_output=True,
        text=True,
        check=True,
    )
    for raw_record in res.stdout.split(sep):
        record = raw_record.strip("\n")
        if not record:
            continue
        parts = record.split(field_sep, 5)
        if len(parts) != 6:
            continue
        sha, author_name, author_email, committer_name, committer_email, msg = parts
        short = sha[:9]
        check_identity(f"commit {short} author", author_name, author_email, errors, strict=strict)
        check_identity(f"commit {short} committer", committer_name, committer_email, errors, strict=strict)
        for name, email in CO_AUTHOR_RE.findall(msg):
            check_identity(f"commit {short} co-author", name, email, errors, strict=strict)
        check_text(f"commit {short}", msg, errors)
        check_terms(f"commit {short}", msg, errors)


def check_local_identity(errors: list[str]) -> None:
    res = subprocess.run(["git", "var", "GIT_AUTHOR_IDENT"], capture_output=True, text=True, check=False)
    m = re.match(r"(.*?)\s*<([^>]*)>", res.stdout)
    if m:
        check_identity("local git author", m.group(1), m.group(2), errors, strict=False)


def local_identity_is_maintainer() -> bool:
    res = subprocess.run(["git", "var", "GIT_AUTHOR_IDENT"], capture_output=True, text=True, check=False)
    m = re.match(r".*?<([^>]*)>", res.stdout)
    return bool(m) and m.group(1).strip().lower() in MAINTAINER_EMAILS


def tag_is_signed(kind: str, content: str) -> bool:
    """True if a Git object of `kind` with `content` is a tag that carries a signature."""
    return kind == ANNOTATED_TAG and TAG_SIGNATURE_RE.search(content) is not None


def check_release_tag(remote_ref: str, local_sha: str, errors: list[str]) -> None:
    """A tag of a release is pushed only with a signature; GitHub verifies it before a release is built."""
    kind = subprocess.run(["git", "cat-file", "-t", local_sha], capture_output=True, text=True, check=False)
    content = subprocess.run(["git", "cat-file", "-p", local_sha], capture_output=True, text=True, check=False)
    if not tag_is_signed(kind.stdout.strip(), content.stdout):
        name = remote_ref[len("refs/tags/") :]
        errors.append(f"pushed tag {name}: the tag of a release has to be signed; set it with `git tag -s {name}`")


def check_push(lines: list[str], errors: list[str]) -> None:
    """Checks refs in the pre-push format: <local ref> <local sha> <remote ref> <remote sha>."""
    zero = "0" * GIT_SHA1_HEX_LENGTH
    strict = local_identity_is_maintainer()
    for line in lines:
        parts = line.split()
        if len(parts) != 4:
            continue
        _local_ref, local_sha, remote_ref, remote_sha = parts
        if local_sha == zero:
            continue  # Deleting a remote ref
        if remote_ref.startswith("refs/heads/"):
            check_branch("pushed branch", remote_ref[len("refs/heads/") :], errors)
        if remote_ref.startswith(RELEASE_TAG_PREFIX):
            check_release_tag(remote_ref, local_sha, errors)
        if remote_sha == zero:
            # New ref: check every commit that no remote-tracking branch has yet.
            res = subprocess.run(
                ["git", "rev-list", local_sha, "--not", "--remotes"], capture_output=True, text=True, check=True
            )
            for sha in res.stdout.split():
                check_commits(f"{sha}^!", "", errors, strict=strict)
        else:
            check_commits(remote_sha, local_sha, errors, strict=strict)


def main(argv: list[str]) -> int:
    errors: list[str] = []
    strict = os.environ.get("HYGIENE_STRICT_AUTHORS", "").strip() == "1"
    check_tracked_files(errors)

    base = os.environ.get("BASE_SHA", "").strip()
    head = os.environ.get("HEAD_SHA", "").strip()
    if base and head and base != "0" * GIT_SHA1_HEX_LENGTH:
        check_commits(base, head, errors, strict=strict)

    pr_title = os.environ.get("PR_TITLE", "")
    pr_body = os.environ.get("PR_BODY", "")
    if pr_title:
        check_text("PR title", pr_title, errors)
        check_terms("PR title", pr_title, errors)
    if pr_body:
        check_text("PR description", pr_body, errors)
        check_terms("PR description", pr_body, errors)
    check_branch("PR branch", os.environ.get("PR_BRANCH", ""), errors)

    if len(argv) == 2 and argv[0] == "--commit-msg":
        msg = Path(argv[1]).read_text(encoding="utf-8", errors="replace")
        # Comment lines are stripped by git before the commit is recorded.
        msg = "\n".join(line for line in msg.splitlines() if not line.startswith("#"))
        check_text("commit message", msg, errors)
        check_terms("commit message", msg, errors)
        for name, email in CO_AUTHOR_RE.findall(msg):
            check_identity("commit message co-author", name, email, errors, strict=False)
    elif argv == ["--pre-commit"]:
        check_local_identity(errors)
        check_local_branch(errors)
    elif argv == ["--pre-push"]:
        check_push(sys.stdin.read().splitlines(), errors)

    if errors:
        print("Hygiene check failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("Hygiene check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
