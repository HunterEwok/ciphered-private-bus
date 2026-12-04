#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Write link_scenarios.qnt from scenarios.qnt.

Every fixed scenario of the core model runs again with the link monitors:
each step `.then(X)` becomes `.then(lk(X)).expect(linkOk)`, where `lk`
updates the auxiliary variables of the links and `linkOk` is the
conjunction of the link monitors; `init` becomes `linkInitAction`. The
scenario module imports the link module (which imports the core) with the
scenario instance's constants. Run with --check to verify that the file is
up to date.
"""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "scenarios.qnt"
OUT = HERE / "link_scenarios.qnt"

NAMES = ('L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"), '
         'L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)), '
         'L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2", "r1", "r2"), '
         'L_HONV = 1, M_MAX_VER = 7, M_TK = 4')


def close(s, i):
    """Index just after the parenthesis that closes the one at s[i]."""
    depth = 0
    quote = False
    for j in range(i, len(s)):
        c = s[j]
        if c == '"':
            quote = not quote
        elif not quote and c in "([{":
            depth += 1
        elif not quote and c in ")]}":
            depth -= 1
            if depth == 0:
                return j + 1
    raise ValueError("unbalanced")


def split_args(text):
    """(name, value) pairs of a list "A = x, B = Map(...), ..."."""
    out, depth, cur, quote = [], 0, "", False
    for c in text + ",":
        if c == '"':
            quote = not quote
        if not quote and c in "([{":
            depth += 1
        if not quote and c in ")]}":
            depth -= 1
        if c == "," and depth == 0 and not quote:
            if cur.strip():
                k, v = cur.split("=", 1)
                out.append((k.strip(), v.strip()))
            cur = ""
        else:
            cur += c
    return out


def wrap_actions(body):
    """Actions of the scenarios made of several steps: each step is wrapped
    inside the action, and a call of the action is not wrapped again."""
    multi = set()
    def fix(m):
        name, text = m.group(1), m.group(2)
        if ".then(" not in text:
            return m.group(0)
        multi.add(name)
        k = re.match(r"\s*", text).end()
        j = text.find(".then(")
        text = text[:k] + "lk(" + text[k:j].rstrip() + ")" + text[j:].replace(".then(", ".then(lk(")
        # close each lk( opened by .then(lk( : one more parenthesis after each step
        res, i = [], 0
        while True:
            t = text.find(".then(lk(", i)
            if t < 0:
                res.append(text[i:])
                break
            p = t + len(".then(lk")
            q = close(text, p)
            res.append(text[i:q] + ")")
            i = q + 1
        return f"  action {name}{m.group(3)}" + "".join(res)
    body = re.sub(r"  action (\w+)((?:\([^)\n]*\))?(?:: bool)? =)(.*?)(?=\n\n|\n  (?:run|action|val|//))",
                  lambda m: fix(type("M", (), {"group": lambda self, i: (m.group(0), m.group(1), m.group(3), m.group(2))[i]})()), body, flags=re.S)
    return body, multi


def wrap_runs(body, multi):
    out = []
    i = 0
    runs = set(re.findall(r"\n  run (\w+) =", body)) | multi
    parts = re.split(r"(\n  run \w+ =)", body)
    out = [parts[0]]
    for k in range(1, len(parts), 2):
        head, run = parts[k], parts[k + 1]
        # the run ends where the next top-level declaration starts
        m = re.search(r"\n\n|\n  (action|val|def|pure|//)", run)
        end = m.start() if m else len(run)
        expr, rest = run[:end], run[end:]
        expr = re.sub(r"^(\s*)init\b", r"\1linkInitAction", expr)
        # a run that starts with another action than init or another run:
        # its first action is a step too
        lead = re.match(r"\s*", expr).end()
        if not expr[lead:].startswith("linkInitAction") and not re.match(r"(%s)\b" % "|".join(runs), expr[lead:]):
            k = lead
            while k < len(expr) and expr[k] not in "(.":
                k += 1
            if k < len(expr) and expr[k] == "(":
                k = close(expr, k)
            expr = expr[:lead] + "lk(" + expr[lead:k] + ").expect(linkOk)" + expr[k:]
        res = []
        j = 0
        while True:
            t = expr.find(".then(", j)
            if t < 0:
                res.append(expr[j:])
                break
            p = t + len(".then")
            q = close(expr, p)
            res.append(expr[j:t])
            inner = expr[p + 1:q - 1]
            callee = re.match(r"\w*", inner.strip()).group(0)
            if inner.strip() in runs or (callee in multi and re.fullmatch(r"\w+\(.*\)", inner.strip(), re.S)):
                # a fragment that is a run of its own: its steps are wrapped there
                res.append(".then(" + inner + ")" + ("" if inner.strip() in runs else ".expect(linkOk)"))
            else:
                res.append(".then(lk(" + inner + ")).expect(linkOk)")
            j = q
        out.append(head + "".join(res) + rest)
    return "".join(out)


def generate():
    src = SRC.read_text()
    m = re.search(r"module scen \{\n(.*?)\n\}\n", src, re.S)
    body = m.group(1)
    # The step's invitation always names a fresh introduction key; the fixed
    # scenario names key 2 each time, which an honest Root then signs again
    # as a checkpoint with no change. The link runs give each honest
    # invitation a key of its own.
    old = 'take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 })'
    assert body.count("run honestInvites =\n    " + old) == 1
    body = body.replace("run honestInvites =\n    " + old,
                        "run honestInvites =\n    " + old.replace("ik: 2", 'ik: 10 + nodes.get("r").rCp'))
    body, multi = wrap_actions(body)
    body = wrap_runs(body, multi)
    imp = re.search(r"  import core\((.*?)\)\.\* from \"\./core\"", body, re.S)
    args = re.sub(r"\b(\w+) = ", r"L_\1 = ", imp.group(1)).replace("L_TRACK = true", "").replace("L_MUTANT = MUT", "L_MUTANT = MUT")
    args = re.sub(r",\s*$", "", args.strip())
    # the link body is inlined (a module imported by another does not pass
    # on what it imports): the core with the scenario's constants, the
    # membership model with the link's, then the link's definitions
    link = (HERE / "link_membership.qnt").read_text()
    lbody = link.split(" as M from \"../membership/membership\"\n", 1)[1].rsplit("\n}", 1)[0]
    mimp = re.search(r"  import membership\((.*?)\) as M", link, re.S).group(1)
    consts = dict(split_args(args + ", " + NAMES))
    for k, v in consts.items():
        mimp = re.sub(rf"\b{k}\b", v, mimp)
    core_args = re.sub(r"\bL_(\w+) = ", r"\1 = ", args)
    new_imp = (f"  import core({core_args}, TRACK = false).* from \"./core\"\n"
               f"  import membership({mimp}) as M from \"../membership/membership\"\n"
               f"  pure val L_NAME = {consts['L_NAME']}\n  pure val L_INST = {consts['L_INST']}\n"
               f"  pure val L_HONV = {consts['L_HONV']}\n" + lbody)
    body = body.replace(imp.group(0), new_imp)
    tail = "\n".join(l for l in src[m.end():].splitlines() if l.startswith("module scenarios"))
    tail = tail.replace("import scen(", "import lscen(").replace('from "./scenarios"', 'from "./link_scenarios"')
    tail = re.sub(r"module scenarios", "module link_scenarios", tail)
    head = ("// SPDX-License-Identifier: MPL-2.0\n// Copyright (C) 2026 HunterEwok\n//\n"
            "// Generated by make_link_scenarios.py from scenarios.qnt: every fixed\n"
            "// scenario of the core model, with the link monitors checked after each\n"
            "// step. Do not edit; edit scenarios.qnt and run the script.\n\n")
    return head + "module lscen {\n" + body + "\n}\n\n" + tail + "\n"


if __name__ == "__main__":
    text = generate()
    if "--debug" in sys.argv:
        # diagnosis: the monitor records the first failing step in mBad
        # instead of stopping the run; one step more records the last one
        name = sys.argv[sys.argv.index("--debug") + 1]
        text = text.replace(".expect(linkOk)", "").replace("\n}\n\nmodule", f"\n  run dbgTest = {name}.then(lk(take(\"b\", {{ ...I, row: \"TimeRotate\" }})))\n}}\n\nmodule", 1)
        (HERE / "_link_debug.qnt").write_text(text.replace("from \"./link_scenarios\"", "from \"./_link_debug\""))
        sys.exit(0)
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            print("link_scenarios.qnt is out of date: run make_link_scenarios.py")
            sys.exit(1)
        print("link_scenarios.qnt is up to date")
    else:
        OUT.write_text(text)
        print("wrote", OUT.name)
