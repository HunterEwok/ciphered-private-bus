#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Cone of influence of a run: writes a copy of a model with a run in which everything the run does not depend on
is left out. The copy has a run exactly when the model has one. Left out are:

1. The steps the run does not name. A run names each of its steps, so no other step is taken in it.
2. The definitions that nothing left uses.
3. The memory cells that nothing in the run reads. A cell is read by a condition of a step of the run, an axiom, the
   change or the initial value of a cell that is read, a claim of the run, or a definition one of these uses. A cell
   is left out only if every step of the run sets it at most once, as a function of the cells before the step
   (`new(c(X, ..)) <-> e` or `new(c(X, ..)) = e`, or `new(c) <-> e` for a cell without arguments, with distinct
   variables X, no `new` in e and no variable in e that is neither one of X nor bound in e), and if it has at most one
   initial condition, which only gives it a value: such a cell has exactly one value after each step whatever the
   other cells hold, and nothing else depends on it.
4. The numbers taken in ascending order, where nothing but their order is asked. A sort is such a sort in a
   run if its symbols are one total order `le` with its axioms, a least element, and cells of which each begins at the
   least element, is only set to a parameter p of the step, and is only asked for `!le(p, c(..))` of a parameter p, and
   if nothing else the run reads names the sort, its symbols or such a parameter. The copy then has neither these
   conditions nor the cells and the order. A run of the copy is a run of the model: take the sort to be an endless
   ascending row of numbers and let the n-th step of the run take the n-th number above the least; every cell then
   holds a number of an earlier step or the least one, so every condition holds. A run of the model is a run of the
   copy, which has fewer conditions.

5. A memory cell that repeats another one. If a cell begins with the value of another (`init b(X) = a(X)`) and every step
   of the run that sets one of them sets the other in the same words, the two hold the same value in every state of the
   run; the copy has the first in the place of the second.

6. The immutable symbols nothing but axioms uses, together with those axioms, if such symbols can be found for every run
   of the copy. They can, one after another, for
   - a symbol nothing names: any will do;
   - a relation r all of whose axioms are `!r(..)` or `r(..) & .. -> ..`: the empty one;
   - a total order with its axioms and, if it has one, its least element: every set can be ordered so;
   - the functions of the elements of a sort that no other symbol names, if all their axioms are `.. -> A = B` for A and
     B of that sort: the sort may have one element.

The properties (`safety`, `invariant`) are not part of a question about a run; those that name something left out
are left out too.
usage: python3 bus_slice.py <in.pyv> <out.pyv>   (prints the names left out)"""
import re, sys

NAME = re.compile(r'[a-z_][a-z_0-9]*')
VARIABLE = re.compile(r'\b[A-Z][A-Z0-9]*\b')
STEP = re.compile(r'^transition (?P<name>\w+)\((?P<params>.*?)\)\n  modifies (?P<cells>.*?)\n(?P<body>(?:  .*\n)+)', re.M)
CONTINUED = r'(?:\n[ \t]+\S.*)*'   # the further lines of a declaration
DEFINITION = re.compile(r'^definition (?P<name>\w+).*' + CONTINUED, re.M)
AXIOM = re.compile(r'^axiom .*' + CONTINUED, re.M)
PROPERTY = re.compile(r'^(?:safety|invariant) .*' + CONTINUED, re.M)
INIT = re.compile(r'^init (?P<fact>.*)$', re.M)
SYMBOL = re.compile(r'^(?P<kind>mutable|immutable) (?:relation|function|constant) (?P<name>\w+)(?P<type>.*)$', re.M)
RUN = re.compile(r'^(?:sat|unsat) trace', re.M)
ORDER_AXIOMS = ('{le}(X, X)', '{le}(X, Y) & {le}(Y, Z) -> {le}(X, Z)', '{le}(X, Y) & {le}(Y, X) -> X = Y',
                '{le}(X, Y) | {le}(Y, X)', '{le}({least}, X)')

def names(text): return set(NAME.findall(text))
def flat(text): return ' '.join(text.split())

def split_top(body):   # the conjuncts of a step that are not inside brackets
    parts, depth, current = [], 0, ''
    for char in body:
        if char == '(': depth += 1
        if char == ')': depth -= 1
        if char == '&' and depth == 0: parts.append(current.strip()); current = ''
        else: current += char
    parts.append(current.strip()); return parts

def unwrapped(part):   # without the parentheses that enclose the whole of it
    def enclosed(text):
        depth = 0
        for place, char in enumerate(text):
            depth += (char == '(') - (char == ')')
            if depth == 0: return place == len(text) - 1
        return False
    while part.startswith('(') and enclosed(part): part = part[1:-1].strip()
    return part

def gives_value(head, part):   # is it `head(X, ..) = e` or `head(X, ..) <-> e`, with e a function of X and other cells
    found = re.fullmatch(head + r' (?:<->|=) (?P<value>.*)', part, re.S)
    if not found: return False
    args = [arg.strip() for arg in (found['args'] or '').split(',') if arg.strip()]
    value = found['value']
    # a variable of e that is neither one of X nor bound inside e would make the change a condition on the step
    bound = {name.strip() for group in re.findall(r'(?:forall|exists) ([A-Z0-9, ]+)\.', value) for name in group.split(',')}
    return len(set(args)) == len(args) and 'new(' not in value and not set(VARIABLE.findall(value)) - bound - set(args)

def sets_cell(cell, part): return gives_value(r'new\(%s(?:\((?P<args>[A-Z0-9, ]*)\))?\)' % cell, unwrapped(part))
def begins_cell(cell, fact):
    if re.fullmatch(r'!%s(\([A-Z0-9, ]*\))?' % cell, fact): return True
    return gives_value(r'%s(?:\((?P<args>[A-Z0-9, ]*)\))?' % cell, fact) and cell not in names(fact.split('=' , 1)[1])

source = open(sys.argv[1]).read()
code = re.sub(r'#.*', '', source)

def named_steps(text):   # the model with the steps the run names
    run = text[RUN.search(text).start():]
    return text if 'any transition' in run else STEP.sub(lambda found: found.group(0) if found['name'] in names(run) else '', text)

def without_repeats(text):   # rule 5; the cells left out, and the model without them
    repeats = []
    for found in re.finditer(r'^init (?P<second>\w+)\((?P<args>[A-Z0-9, ]*)\) = (?P<first>\w+)\((?P=args)\)$', re.sub(r'[ \t]+$', '', text, flags=re.M), re.M):
        first, second = found['first'], found['second']
        types = {symbol['name']: flat(symbol['type']) for symbol in SYMBOL.finditer(text) if symbol['kind'] == 'mutable'}
        if types.get(first) is None or types.get(first) != types.get(second): continue
        if sum(second in names(fact['fact']) for fact in INIT.finditer(text)) != 1: continue
        def changes(step, cell):
            return [flat(unwrapped(part)) for part in split_top(step['body']) if re.search(r'new\(%s\b' % cell, part)]
        def together(step):
            of_first, of_second = changes(step, first), changes(step, second)
            in_modifies = {cell.strip() for cell in step['cells'].split(',')} & {first, second}
            if not in_modifies: return True
            return len(of_first) == len(of_second) == 1 and len(in_modifies) == 2 and \
                sets_cell(first, of_first[0]) and of_second[0] == re.sub(r'\b%s\b' % first, second, of_first[0])
        if not all(together(step) for step in STEP.finditer(text)): continue
        def one_cell(step):
            cells = [cell.strip() for cell in step['cells'].split(',') if cell.strip() != second]
            parts = [part for part in split_top(step['body']) if not re.search(r'new\(%s\b' % second, part)]
            return 'transition %s(%s)\n  modifies %s\n  %s\n' % (step['name'], step['params'], ', '.join(cells), ' &\n  '.join(parts))
        text = STEP.sub(one_cell, text)
        text = re.sub(r'^(?:mutable function|init) %s\b.*\n' % second, '', text, flags=re.M)
        text = re.sub(r'\b%s\b' % second, first, text); repeats.append(second)
    return repeats, text

repeated, code = without_repeats(named_steps(code))
run = code[RUN.search(code).start():]
cells = {found['name'] for found in SYMBOL.finditer(code) if found['kind'] == 'mutable'}
definitions = {found['name']: names(found.group(0)) - {found['name']} for found in DEFINITION.finditer(code)}
steps = list(STEP.finditer(code))
bodies = {found['name']: split_top(found['body']) for found in steps}
facts = [found['fact'].strip() for found in INIT.finditer(code)]
axioms = [found.group(0) for found in AXIOM.finditer(code)]

def cone(free):
    """What the run reads, cells and definitions, with the conditions in `free` left out of the steps."""
    reads, reads_of, kept = names(run), {name: set(used) for name, used in definitions.items()}, set()
    for axiom in axioms: reads |= names(axiom)
    for step, parts in bodies.items():
        seen = set()
        for part in parts:
            if part in free: continue
            changed = set(re.findall(r'new\((\w+)', part))
            lead = re.match(r'\(?new\((\w+)', part)
            cell = lead.group(1) if lead else next(iter(changed)) if len(changed) == 1 else None
            if cell not in cells: reads |= names(part); continue   # a condition, or a change of no one cell
            # a cell changed twice in one step stays: together the two changes may be a condition
            if cell in seen or not sets_cell(cell, part): kept.add(cell)
            seen.add(cell)
            reads_of.setdefault(cell, set()).update(names(part) - {cell})
    begun = set()
    for fact in facts:
        named = names(fact) & cells
        head = NAME.match(fact.lstrip('!'))
        first = head.group(0) if head else None
        if first in cells and begins_cell(first, fact):
            if first in begun: kept.add(first)
            begun.add(first); reads_of.setdefault(first, set()).update(names(fact) - {first})
        else:   # a fact that binds cells to each other: each of them reads the others
            for cell in named:
                if cell in begun or not named - {cell}: kept.add(cell)
                begun.add(cell); reads_of.setdefault(cell, set()).update(names(fact) - {cell})
            kept |= named
    reach = (reads & (cells | set(definitions))) | kept
    while True:
        more = set().union(*(reads_of.get(name, set()) for name in reach)) & (cells | set(definitions))
        # mypyvy needs a step to modify something: a step all of whose cells would go keeps its first one
        for found in steps:
            changed = [cell.strip() for cell in found['cells'].split(',')]
            if not any(cell in reach for cell in changed): more.add(changed[0])
        if more <= reach: return reach
        reach |= more

def ascending(sort, free_before):
    """The conditions to leave out for a sort whose numbers are only taken in ascending order, together with those
    left out for other sorts, what the run reads then, and the symbols of the order; None for any other sort."""
    symbols = {found['name']: (found['kind'], flat(found['type']).split(' @')[0]) for found in SYMBOL.finditer(code)
               if re.search(r'\b%s\b' % sort, found['type'])}
    order = [name for name, (kind, _) in symbols.items() if kind == 'immutable']
    relations = [name for name in order if symbols[name][1] == '(%s, %s)' % (sort, sort)]
    least = [name for name in order if symbols[name][1] == ': ' + sort]
    if len(order) != 2 or len(relations) != 1 or len(least) != 1: return None
    wanted = {'axiom ' + text.format(le=relations[0], least=least[0]) for text in ORDER_AXIOMS}
    if {flat(axiom) for axiom in axioms if names(axiom) & set(order)} != wanted: return None
    numbered = {name for name, (kind, _) in symbols.items() if kind == 'mutable'}
    holders = {name for name in numbered if symbols[name][1].endswith('): ' + sort)
               and not re.search(r'\b%s\b' % sort, symbols[name][1].rsplit('):', 1)[0])
               and all(re.fullmatch(r'%s\([A-Z0-9, ]*\) = %s' % (name, least[0]), fact) for fact in facts if name in names(fact))}
    params = {found['name']: set(re.findall(r'(\w+): %s\b' % sort, found['params'])) for found in steps}
    free = set(free_before)
    for step, parts in bodies.items():
        for part in parts:
            asked = re.fullmatch(r'!%s\((\w+), (\w+)\((.*)\)\)' % relations[0], flat(part))
            if asked and asked[1] in params[step] and asked[2] in holders and not names(asked[3]) & (numbered | params[step]):
                free.add(part)
    left, gone = cone(free), {}
    own = set(symbols) | {sort}
    if left & numbered or names(run) & own: return None
    if any(definitions[name] & own for name in left & set(definitions)): return None
    for step, parts in bodies.items():
        for part in parts:
            if part in free: continue
            changed = re.match(r'\(?new\((\w+)', part)
            if changed and changed[1] in cells - left:
                # a cell of the sort is set to a parameter of the step or left as it is, and to nothing else
                if changed[1] in holders and not re.fullmatch(r'new\(%s\((?P<args>[A-Z0-9, ]*)\)\) = if (?P<when>.*) then (?:%s) else %s\((?P=args)\)'
                        % (changed[1], '|'.join(params[step]) or '-', changed[1]), flat(unwrapped(part))): return None
                continue
            if names(part) & (own | params[step]): return None
    return free, left, set(order)

free, left, order = set(), cone(set()), set()
for sort in re.findall(r'^sort (\w+)', code, re.M):
    # one sort after another, each on the copy the one before it gave
    found = ascending(sort, free)
    if found: free, left, order = found[0], found[1], order | found[2]
dropped = (cells - left) | (set(definitions) - left) | order

def used_by_axioms_only():
    """The immutable symbols and the axioms of rule 6, in the copy the other rules gave."""
    symbols = {found['name']: flat(found['type']).split(' @')[0] for found in SYMBOL.finditer(code)
               if found['kind'] == 'immutable' and found['name'] not in dropped}
    asked = [flat(axiom)[len('axiom '):] for axiom in axioms if not names(axiom) & dropped]
    used = set(names(run))
    for name in left & set(definitions): used |= definitions[name]
    for step, parts in bodies.items():
        for part in parts:
            changed = re.match(r'\(?new\((\w+)', part)
            if part not in free and not (changed and changed[1] in dropped): used |= names(part)
    for fact in facts:
        if not names(fact) & dropped: used |= names(fact)
    mutable_types = ' '.join(found['type'] for found in SYMBOL.finditer(code)
                             if found['kind'] == 'mutable' and found['name'] not in dropped)
    params = ' '.join(found['params'] for found in steps)
    gone = set()
    def of(group): return [axiom for axiom in asked if names(axiom) & group]
    def plain(axiom): return not re.search(r'<->|\bforall\b|\bexists\b', axiom)
    def empty(name): return all(plain(axiom) and re.match(r'!%s\([^()]*\)$|%s\([^()]*\) (?:& .*)?-> ' % (name, name), axiom)
                                and '|' not in axiom.split(' -> ')[0] for axiom in of({name}))
    def groups():
        for name, kind in symbols.items():
            if not of({name}) or kind.startswith('(') and ':' not in kind and empty(name): yield {name}
            pair = re.fullmatch(r'\((\w+), (\w+)\)', kind)
            if pair and pair[1] == pair[2]:
                for least in [None] + [other for other, its in symbols.items() if its == ': ' + pair[1]]:
                    wanted = {text.format(le=name, least=least) for text in ORDER_AXIOMS if least or '{least}' not in text}
                    if set(of({name, least} - {None})) == wanted: yield {name, least} - {None}
        for sort in re.findall(r'^sort (\w+)', code, re.M):
            group = {name for name, kind in symbols.items() if re.search(r'\b%s\b' % sort, kind)}
            if re.search(r'\b%s\b' % sort, mutable_types + ' ' + params + ' ' + run): continue
            field = r'\(%s\): (?!%s\b)\w+' % (sort, sort)
            if not group or not all(re.fullmatch(field, symbols[name]) for name in group): continue
            def one(axiom):
                equal = re.search(r' -> (\w+) = (\w+)$', axiom)
                of_the_sort = r'\b(?:%s)\(%s\)'
                return equal and plain(axiom) and all(re.search(of_the_sort % ('|'.join(group), side), axiom) for side in equal.groups())
            if all(one(axiom) for axiom in of(group)): yield group
    while True:
        group = next((group for group in groups() if not group & used), None)
        if group is None: return gone
        gone |= group; asked = [axiom for axiom in asked if not names(axiom) & group]
        for name in group: del symbols[name]
dropped |= used_by_axioms_only()

def whole(text): return re.sub(r'#.*', '', text)
def names_dropped(text): return bool(names(text) & dropped)
def step_left(found):
    changed = [cell.strip() for cell in found['cells'].split(',') if cell.strip() not in dropped]
    parts = [part for part in bodies[found['name']] if part not in free and not names_dropped(part)]
    return 'transition %s(%s)\n  modifies %s\n  %s\n' % (found['name'], found['params'], ', '.join(changed), ' &\n  '.join(parts))
def unless_dropped(found): return '' if names_dropped(whole(found.group(0))) else found.group(0)

out = STEP.sub(step_left, code)
for declared in (PROPERTY, AXIOM, DEFINITION, INIT, SYMBOL): out = declared.sub(unless_dropped, out)
open(sys.argv[2], 'w').write(out)
print(' '.join(sorted(dropped | set(repeated))))
