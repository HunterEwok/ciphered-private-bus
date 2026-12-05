#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Check that every parameterised import of a Quint module sets exactly the
constants that module declares. quint typecheck does not report a missing
constant, and a missing one stays undefined until a tool reads it.

Usage: python3 check_consts.py [models dir]   (exit code 1 on a mismatch)
"""
import glob
import os
import re
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
IMPORT = re.compile(r'import\s+(\w+)\s*\((.*?)\)\s*(?:\.\*|as\s+\w+)\s*from\s*"([^"]+)"', re.S)
_cache = {}


def modules(path):
    """The bodies of the modules of a file, by name (comments removed)."""
    if path not in _cache:
        s = re.sub(r'//[^\n]*', '', open(path).read())
        mods = {}
        for m in re.finditer(r'\bmodule\s+(\w+)\s*\{', s):
            i, depth = m.end(), 1
            while depth:
                depth += (s[i] == '{') - (s[i] == '}')
                i += 1
            mods[m.group(1)] = s[m.end():i - 1]
        _cache[path] = mods
    return _cache[path]


def main():
    bad = 0
    for f in sorted(glob.glob(os.path.join(ROOT, '**', '*.qnt'), recursive=True)):
        if 'node_modules' in f:
            continue
        for name, body in modules(f).items():
            for target, args, src in IMPORT.findall(body):
                path = os.path.normpath(os.path.join(os.path.dirname(f), src + '.qnt'))
                where = f'{os.path.relpath(f, ROOT)}:{name} -> {target}'
                if not os.path.exists(path) or target not in modules(path):
                    bad += 1
                    print(f'{where}: module not found')
                    continue
                consts = set(re.findall(r'^\s*const\s+(\w+)\s*:', modules(path)[target], re.M))
                given = set(re.findall(r'(\w+)\s*=(?!=)', args))
                if consts != given:
                    bad += 1
                    print(f'{where}: missing {sorted(consts - given)}, unknown {sorted(given - consts)}')
    print(f'{bad} import(s) with missing or unknown constants')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
