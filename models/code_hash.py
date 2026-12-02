# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Code hash of Quint sources, the same value as code-hash.js: the first 12 hex
# digits of SHA-256 over the code only, without comments, trailing blanks,
# empty lines or the kind of line endings, so that a change of comments never
# changes the hash of a checked model.
import hashlib
import re


def code_lines(text):
    out = []
    for raw in re.split(r"\r?\n", text):
        line, in_str = [], False
        for i, ch in enumerate(raw):
            if ch == '"':
                in_str = not in_str
            if not in_str and ch == "/" and raw[i + 1:i + 2] == "/":
                break
            line.append(ch)
        line = "".join(line).rstrip()
        if line:
            out.append(line)
    return out


def code_hash(paths):
    h = hashlib.sha256()
    for p in paths:
        h.update("".join(l + "\n" for l in code_lines(open(p, encoding="utf-8").read())).encode("utf-8"))
    return h.hexdigest()[:12]
