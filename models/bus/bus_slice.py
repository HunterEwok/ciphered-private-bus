#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Cone of influence of a run: writes a copy of a model with a run in which every memory cell that nothing in
the run reads is left out. A cell is read by a condition of a step, an axiom, a definition, an initial
condition of a cell that is read, the change of a cell that is read, or a claim of the run. A cell is left out
only if every change of it is a function of the cells before the step (`new(c(X, ..)) <-> e` or
`new(c(X, ..)) = e`, or `new(c) <-> e` for a cell without arguments, with distinct variables X, no `new` in e and no variable in e that is neither one of X
nor bound in e), no step changes it twice, and it has one initial condition, which only constrains the cell itself: such a cell has exactly one value after each step whatever the
other cells hold, and nothing else depends on it, so the copy has a run exactly when the model has one. The
properties (`safety`, `invariant`) are not part of a question about a run; those that name a left-out cell
are left out too.
usage: python3 bus_slice.py <in.pyv> <out.pyv>   (prints the cells left out)"""
import re, sys
src = open(sys.argv[1]).read()
ID = re.compile(r'[a-z_][a-z_0-9]*')
def split_top(s):
    out, depth, cur = [], 0, ''
    for ch in s:
        if ch == '(': depth += 1
        if ch == ')': depth -= 1
        if ch == '&' and depth == 0: out.append(cur.strip()); cur = ''
        else: cur += ch
    out.append(cur.strip()); return out
code = re.sub(r'#.*', '', src)
mut = set(re.findall(r'^mutable (?:relation|function|constant) (\w+)', code, re.M))
TR = re.compile(r'^transition (\w+)\((.*?)\)\n  modifies (.*?)\n((?:  .*\n)+)', re.M)
reads, defs = set(), {}          # defs: cell -> list of (conjunct or init line, the cells it reads)
twice = set()                   # cells with more than one change in one step, or more than one initial condition:
                                # together they may be a condition
def news(c): return set(re.findall(r'new\((\w+)', c))
for m in TR.finditer(code):
    seen = set()
    for c in split_top(m.group(4)):
        n = news(c)
        if not n: reads.update(ID.findall(c)); continue
        lead = re.match(r'\(?new\((\w+)', c)
        x = lead.group(1) if lead else (next(iter(n)) if len(n) == 1 else None)
        if x is None: reads.update(ID.findall(c)); continue
        if x in seen: twice.add(x)
        seen.add(x)
        defs.setdefault(x, []).append((c, set(ID.findall(c)) - {x}))
inits = set()
for l in re.findall(r'^init (.*)', code, re.M):
    cs = set(ID.findall(l)) & mut
    for x in cs:
        if x in inits: twice.add(x)
        inits.add(x)
    if len(cs) == 1: x = cs.pop(); defs.setdefault(x, []).append(('init ' + l, set()))
    else:
        for x in cs: defs.setdefault(x, []).append(('init ' + l, cs - {x}))
for b in re.findall(r'^(?:axiom|definition) .*(?:\n[ \t]+\S.*)*', code, re.M): reads.update(ID.findall(b))
tail = code[code.index(re.search(r'^(?:sat|unsat) trace', code, re.M).group(0)):]
reads.update(ID.findall(tail))
def enclosed(c):   # the first parenthesis closes at the very end
    d = 0
    for i, ch in enumerate(c):
        d += (ch == '(') - (ch == ')')
        if d == 0: return i == len(c) - 1
    return False
def functional(x, c):
    if c.startswith('init '):
        b = c[5:].strip()
        return re.fullmatch(r'!%s(\([A-Z0-9, ]*\))?' % x, b) is not None or \
               (re.match(r'%s(\([^()]*(\([^()]*\))?[^()]*\))? = ' % x, b) is not None and x not in ID.findall(b.split(' = ', 1)[1]))
    while c.startswith('(') and enclosed(c): c = c[1:-1].strip()
    # a cell without arguments (a flag) is written new(c), the others new(c(X, ..))
    m = re.fullmatch(r'new\(%s(?:\(([A-Z0-9, ]*)\))?\) (<->|=) (.*)' % x, c, re.S)
    if not m: return False
    args = [a.strip() for a in m.group(1).split(',')] if (m.group(1) or '').strip() else []
    # a variable of e that is neither one of X nor bound inside e would make the change a condition on the step
    bound = set(v.strip() for q in re.findall(r'(?:forall|exists) ([A-Z0-9, ]+)\.', m.group(3)) for v in q.split(','))
    free = set(re.findall(r'\b[A-Z][A-Z0-9]*\b', m.group(3))) - bound - set(args)
    return len(set(args)) == len(args) and 'new(' not in m.group(3) and not free
cone = reads & mut
while True:
    more = set()
    for x in cone:
        for c, r in defs.get(x, []): more |= r & mut
    # a cell whose change is not a function of the old state is kept, with what it reads
    for x in mut - cone:
        if x in twice or any(not functional(x, c) for c, _ in defs.get(x, [])): more.add(x)
    # mypyvy needs a step to modify something: a step all of whose cells would go keeps its first one
    for m in TR.finditer(code):
        mods = [x.strip() for x in m.group(3).split(',')]
        if not any(x in cone or x not in mut for x in mods): more.add(mods[0])
    if more <= cone: break
    cone |= more
drop = sorted(mut - cone)
def has(t): return any(re.search(r'\b%s\b' % s, t) for s in drop)
def tr(m):
    name, params, mods, body = m.groups()
    mods = [x.strip() for x in mods.split(',') if x.strip() not in drop]
    conj = [c for c in split_top(body) if not has(c)]
    return 'transition %s(%s)\n%s  %s\n' % (name, params, '  modifies %s\n' % ', '.join(mods), ' &\n  '.join(conj))
out = TR.sub(tr, code)
out = re.sub(r'^(?:safety|invariant) .*(?:\n[ \t]+\S.*)*', lambda m: '' if has(m.group(0)) else m.group(0), out, flags=re.M)
out = '\n'.join(l for l in out.split('\n') if not ((l.startswith('mutable') or l.startswith('init')) and has(l)))
open(sys.argv[2], 'w').write(out)
print(' '.join(drop))
