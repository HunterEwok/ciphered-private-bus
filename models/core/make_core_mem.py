#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Writes core_mem.qnt, the slice of core.qnt that the membership link
needs (cone of influence: Clarke, Grumberg and Peled, "Model Checking",
1999), mechanically, from core.qnt:

1. the rows of the input that are not membership rows are cut from the
   dispatch of a reaction (a branch `else if (r == "X") ...` with no
   membership row X can not be taken on a membership row);
2. the step keeps the branches the membership link checks (the other
   branches leave every field and variable of the slice unchanged: the
   frame lemma of the link);
3. the fields of a node and a message that the slice does not read are
   removed from the types and from every record written;
4. the definitions no longer used are removed.

Then `quint typecheck core_mem.qnt` is the check that no remaining
definition reads a removed field. Run with --check to verify that the file
is up to date."""
import re
import sys

KEEP_ROWS = {"Passport", "Checkpoint", "Page", "RootChange", "HaltProof", "Start", "KeyResult", "OpNoBus", "OpRootChange"}
MEM_ROWS = ["Passport", "Checkpoint", "Page", "RootChange", "HaltProof"]
OTHER_ROWS = ["BusKeys", "Call", "CallChunk", "ChanChunk", "ChunkGet", "DeviceProof", "Get", "Hello",
              "IntroAbort", "IntroHello", "IntroRequest", "JoinRequest", "KeyGrant", "KeyRequest", "LinkInit",
              "LinkReply", "Nonce", "NonceRequest", "NotFound", "Publication", "Refusal", "RelayRefusal",
              "Reply", "SealClaim"]
STEP = ["stepOpCreateBus", "stepOpRootChange", "stepHostKeyResult", "stepHostStart", "stepHostNewInstance",
        "stepThiefBranch"] + ['stepFrame("%s")' % t for t in MEM_ROWS] + ['faultRow("%s")' % t for t in OTHER_ROWS]
DROP_NODE = ["proofs", "claims", "rec", "codes", "fwd", "idle", "sch", "subs", "rch", "slots", "slotKey", "nc",
             "held", "heldKey", "fl", "rg", "rw", "rq", "rj", "cs", "slv", "opens", "rlv", "ft", "rck",
             # read by no kept guard and not by the projection (join requests,
             # candidates of a new generation)
             "jq", "cands",
             # message fields of rows outside the slice
             "dp", "cl", "ir", "ctxs", "gr", "pub", "kr", "call", "jr"]

# ghost variables no part of the link reads
DROP_VARS = ["broken", "seen", "got", "execd", "delivered", "issued"]
def core_text_between(a, b):
    """The text of core.qnt after a up to and including b (a patch target)."""
    t = open("core.qnt").read()
    i = t.index(a) + len(a)
    return t[i:t.index(b, i) + len(b)]


# Each patch replaces text that occurs once; each is a cut of a write the
# slice does not keep or a guard made free (more behaviours, never fewer).
PATCHES = [
    # channel key requests after a change of the own passport: frames of
    # rows outside the slice and fields outside it
    ("""      askKeys(d, n, n.subs.filter(c => srcOkAt(n, c)))""", """      drop(n)"""),
    # the channel part of a new checkpoint: the same
    ("""    val leaves = readerKeys(before).exists(k => not(okKey(n, k, READ)))
    val n1 = if (n.sch.key and leaves and MUTANT != "no_mark") { ...n} else n
    val gone = n1.subs.filter(c => not(n1.cache.union(Set(n1.own)).exists(x => x.key.dev == c and okKey(n1, x.key, PUBLISH))))
    val n2 = { ...n1}
    val back = n2.subs.filter(c => gone.contains(c) == false and not(n2.rch.get(c).has)
      and not(before.cache.union(Set(before.own)).exists(x => x.key.dev == c and srcValid(before, x.key))))
    askKeys(d, n2, back)""", """    drop(n)"""),
    # the end of live streams: chunk frames only
    ("""    if (o.n.sch.mark and o.n.slv != Set()) endLive(d, o.n) else drop(o.n)""", """    drop(o.n)"""),
    # a monitor of streams (its name goes only to the removed ghost broken)
    ("""      // R-STR-12: a relay hands out the opening of a stored stream only
      // with every chunk of it
      .union(if (o.f.exists(f => f.m.t == "Publication" and f.m.pub.sk == 2 and f.m.pub.src.dev != d and not(allChunks(n3, f.m.pub))))
               Set("servedPartial") else Set())
""", ""),
]
# Patches applied to core.qnt before the fields are removed.
PRE_PATCHES = [
    # the adversary's frames reach the slice only for membership rows, which
    # advFit leaves as they are
    (core_text_between("  pure def advFit(m: Msg, n: Node): Msg =\n", "    else m\n"), "    m\n"),
    # the adversary's frames of rows outside the slice (the slice takes only
    # membership rows from advMsgs)
    ("      .union(tuples(1.to(MAX_EP), Set(1, 2)).map(t => { ...msg(\"SealClaim\")"
     + core_text_between("      .union(tuples(1.to(MAX_EP), Set(1, 2)).map(t => { ...msg(\"SealClaim\")",
                         "codeCtx(k))) }))\n"), ""),
    # a monitor of calls (its name goes only to the removed ghost broken)
    ("""      // R-CALL-13: a refusal never makes an action of the confirmation
      // class run again without the user
      .union(if (i.row == "Refusal" and o.f.exists(f => f.m.t == "Call" and f.m.call.act == 2)) Set("confirmRetried") else Set())
""", ""),
]

LIT = re.compile(r'(?:(?<![\w.])r|\bi\.row)\s*==\s*"([A-Za-z]+)"')


def ind(l):
    return len(l) - len(l.lstrip(' '))


def cond_of(s):
    """The text of the condition of `else if (` up to its closing paren."""
    depth = 1
    for j, ch in enumerate(s):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                return s[:j]
    return s


def prune_rows(lines):
    out, i, cut = [], 0, []
    while i < len(lines):
        l = lines[i]
        m0 = re.match(r'^(\s+)if \((.*)$', l)
        if m0:
            c = cond_of(m0.group(2))
            rows = LIT.findall(c)
            disj = [x.strip() for x in re.split(r'\bor\b', c)]
            k = i + 1
            while k < len(lines) and (lines[k].strip() == '' or ind(lines[k]) > ind(l)
                                      or lines[k].strip().startswith("//")):
                k += 1
            if (rows and not (set(rows) & KEEP_ROWS) and all(LIT.search(x) for x in disj)
                    and k < len(lines) and re.match(r'^%selse if \(' % m0.group(1), lines[k])):
                cut.append(l.strip())
                lines[k] = lines[k].replace("else if (", "if (", 1)
                i = k
                continue
        m = re.match(r'^(\s+)else if \((.*)$', l)
        if m:
            c = cond_of(m.group(2))
            rows = LIT.findall(c)
            disj = [x.strip() for x in re.split(r'\bor\b', c)]
            if rows and not (set(rows) & KEEP_ROWS) and all(LIT.search(x) for x in disj):
                k = i + 1
                while k < len(lines) and (lines[k].strip() == '' or ind(lines[k]) > ind(l)):
                    k += 1
                cut.append(l.strip())
                i = k
                continue
        out.append(l)
        i += 1
    return out, cut


def set_step(text):
    a = text.index("  action step = any {")
    b = text.index("  }\n", a) + 4
    body = "".join("    %s,\n" % s for s in STEP)
    return text[:a] + "  action step = any {\n" + body + "  }\n" + text[b:]


def value_end(text, j):
    """End of the value that starts at j: the first top-level ',' or closing bracket."""
    depth = 0
    k = j
    while k < len(text):
        ch = text[k]
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            if depth == 0:
                return k
            depth -= 1
        elif ch == ',' and depth == 0:
            return k
        elif ch == '/' and text[k:k + 2] == '//':
            k = text.index('\n', k)
            continue
        k += 1
    return k


def opener(text, j):
    """The innermost bracket open at j."""
    depth = 0
    k = j - 1
    while k >= 0:
        ch = text[k]
        if ch in ')]}':
            depth += 1
        elif ch in '([{':
            if depth == 0:
                return ch
            depth -= 1
        k -= 1
    return ''


def drop_fields(text, names):
    pat = re.compile(r'(?<![\w.])(%s):\s' % "|".join(names))
    out, pos = [], 0
    for m in pat.finditer(text):
        if m.start() < pos or opener(text, m.start()) != '{':
            continue
        e = value_end(text, m.end())
        s = m.start()
        # remove the entry and one comma next to it
        if e < len(text) and text[e] == ',':
            e += 1
            while e < len(text) and text[e] == ' ':
                e += 1
        else:
            k = s - 1
            while k >= 0 and text[k] in ' \n':
                k -= 1
            if text[k] == ',':
                s = k
        out.append(text[pos:s])
        pos = e
    out.append(text[pos:])
    return "".join(out)


def drop_vars(text, names):
    """Removes ghost variables: the declaration and every assignment x' = e."""
    lines = [l for l in text.split('\n') if not re.match(r'^  var (%s):' % "|".join(names), l)]
    text = "\n".join(lines)
    pat = re.compile(r"(?<![\w.])(%s)' = " % "|".join(names))
    out, pos = [], 0
    for m in pat.finditer(text):
        if m.start() < pos:
            continue
        e = value_end(text, m.end())
        s = m.start()
        if e < len(text) and text[e] == ',':
            e += 1
            while e < len(text) and text[e] in ' ':
                e += 1
            if text[e] == '\n' and text[s - 1] == ' ':
                # a whole line: remove it
                k = s
                while text[k - 1] == ' ':
                    k -= 1
                s, e = k, e + 1
        else:
            k = s - 1
            while k >= 0 and text[k] in ' \n':
                k -= 1
            if text[k] == ',':
                s = k
        out.append(text[pos:s])
        pos = e
    out.append(text[pos:])
    return "".join(out)


def patch(text, pairs):
    for old, new in pairs:
        n = text.count(old)
        if n != 1:
            sys.exit("patch matches %d times: %r" % (n, old[:80]))
        text = text.replace(old, new)
    return text


def pid_to_pp(text):
    """Data refinement of the passport identifier (Hoare, "Proof of
    Correctness of Data Representations", 1972): an entry holds the passport
    itself instead of the injective number pidOf of it. The core only
    compares identifiers, makes them with pidOf and reads them with ppOf
    (ppOf(pidOf(p)) == p, pidOf(p) == 0 iff p == NOPP), so every use maps
    one to one."""
    text = text.replace("last: int, pid: int }", "last: int, pp: Pp }")
    text = re.sub(r'ppOf\(([\w.]+)\.pid\)', r'\1.pp', text)
    out, pos = [], 0
    for m in re.finditer(r'(?<!def )\bpidOf\(', text):
        if m.start() < pos:
            continue
        j = m.end()
        e = value_end(text, j)
        out.append(text[pos:m.start()] + "(" + text[j:e] + ")")
        pos = e + 1
    out.append(text[pos:])
    text = "".join(out)
    text = re.sub(r'\.pid != 0\b', '.pp != NOPP', text)
    text = re.sub(r'\.pid == 0\b', '.pp == NOPP', text)
    text = re.sub(r'(?<![\w.])pid: 0\b', 'pp: NOPP', text)
    text = re.sub(r'(?<![\w.])pid: ', 'pp: ', text)
    text = re.sub(r'\.pid\b', '.pp', text)
    return text


HDR = re.compile(r'^  (pure def|def|action|pure val|val|temporal|run)\s+([A-Za-z_][A-Za-z0-9_]*)')
KEEPHDR = re.compile(r'^  (type|const|var|import)\b')


def drop_unused(text, roots):
    lines = text.split('\n')
    blocks, cur = [], None
    for i, l in enumerate(lines):
        m = HDR.match(l)
        top = m or KEEPHDR.match(l) or l.startswith('}') or l.startswith('module')
        if top:
            if cur:
                blocks.append(cur)
            cur = {"name": m.group(2) if m else None, "lines": [l]}
        elif cur:
            cur["lines"].append(l)
        else:
            blocks.append({"name": None, "lines": [l]})
    if cur:
        blocks.append(cur)
    names = {b["name"]: b for b in blocks if b["name"]}
    ident = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
    refs = {}
    for b in blocks:
        body = re.sub(r'"[^"\n]*"', '', re.sub(r'//.*', '', "\n".join(b["lines"])))
        refs[id(b)] = set(x for x in ident.findall(body) if x in names)
    seen, st = set(), list(roots)
    for b in blocks:
        if not b["name"]:
            st += refs[id(b)]
    while st:
        x = st.pop()
        if x in seen or x not in names:
            continue
        seen.add(x)
        st += refs[id(names[x])]
    keep = [b for b in blocks if not b["name"] or b["name"] in seen]
    # comments directly above a removed definition go with it
    out = []
    for b in keep:
        ls = b["lines"]
        out += ls
    return "\n".join(out), sorted(n for n in names if n not in seen)


def build():
    text = open("core.qnt").read()
    text = text.replace("module core {", "module core_mem {", 1)
    text = patch(text, PRE_PATCHES)
    lines, cut = prune_rows(text.split('\n'))
    text = "\n".join(lines)
    text = set_step(text)
    text = drop_fields(text, DROP_NODE)
    text = drop_vars(text, DROP_VARS)
    text = patch(text, PATCHES)
    text = pid_to_pp(text)
    text, gone = drop_unused(text, ["init", "step"])
    head = ("// GENERATED by make_core_mem.py from core.qnt: do not edit.\n"
            "// %d reaction branches of other rows cut, %d definitions removed.\n" % (len(cut), len(gone)))
    return head + text


if __name__ == "__main__":
    t = build()
    if "--check" in sys.argv:
        if open("core_mem.qnt").read() != t:
            sys.exit("core_mem.qnt is out of date: run make_core_mem.py")
        print("core_mem.qnt is up to date")
    else:
        open("core_mem.qnt", "w").write(t)
        print("wrote core_mem.qnt")
