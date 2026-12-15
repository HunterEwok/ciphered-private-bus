# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Every step of a device in keys.spthy names the group it acts in, worked out from the rule's premises.

A rule whose premises hold what a device keeps as a member of a group (its group, a line it learned, an
exchange it made, a bootstrapping code it holds as host, a request it opened, a record it keeps, an entry it
signed) is a step of that device in that group, and carries the action `Acts(X, G)` for each such device X and
group G. The restrictions ClosedActsNothing, MovedActsNothing and RemovedActsNothing speak of that action:
a device that holds the group closure, that moved to the next epoch, or that was removed takes no step in that
group after it. So a step written without the action would be left to such a device; this script finds the
action from the premises, so no step can be left out by hand.

Exceptions are named here with the reason: the step that takes the group closure is not a step in the group,
and the host gives the owner key update record to the members of the group it left (`ActsLeft`). The rules of
the group owner and of the adversary carry no such action: the capture of a session is not a step of the device.

usage: python3 keys_acts.py           compare keys.spthy with the text this script writes, and say where they differ
       python3 keys_acts.py --write   write the actions into keys.spthy
"""

import difflib
import re
import sys

# fact -> (position of the device, position of the group) among its arguments
FACTS = {'Bound': (0, 1), 'Peer': (0, 1), 'Line': (0, 1), 'Made': (0, 7), 'CodeHost': (0, 5),
         'Opened': (0, 2), 'Update': (0, 1), 'Entry': (0, 1)}
# rules of the group owner, of the tool and of the adversary: no step of a device
NOT_DEVICE = {'Owner', 'Device', 'Found', 'ApproveRoot', 'ApproveUpdate', 'Approve', 'ApproveAbsent', 'ApproveClosure',
              'ToolRequest', 'ToolTake', 'Capture', 'CaptureSession', 'CaptureSecret', 'CaptureAdmissions',
              'CaptureNames', 'RevealOwner', 'RevealToolRequest', 'LeakCodeSecret', 'GuessCode', 'OfflineTest',
              'AdvTree', 'AdvAbsent'}
# rule -> (the action it carries instead, or None for none, and why)
EXEMPT = {'LearnClosure': (None, 'taking the group closure is not a step in the group (closed_acts_nothing)'),
          'SendMove': ('ActsLeft', 'the host gives the record to the members of the group it left (executable_move)')}
ACTIONS = ('Acts', 'ActsLeft')
RESTRICTIONS = ('ClosedActsNothing', 'MovedActsNothing', 'RemovedActsNothing')


def skip_comment(s, i):
    return s.index('\n', i) if s.startswith('//', i) else i


def balanced(s, i, op, cl):
    """index after the bracket that closes the one at s[i] == op; comments skipped"""
    assert s[i] == op, (s[i:i + 40])
    d = 0
    while True:
        if s.startswith('//', i):
            i = s.index('\n', i)
            continue
        c = s[i]
        if c == op:
            d += 1
        elif c == cl:
            d -= 1
            if d == 0:
                return i + 1
        i += 1


def args(t):
    """top-level arguments of a term list"""
    out, d, cur = [], 0, ''
    for c in t:
        if c in '(<':
            d += 1
        elif c in ')>':
            d -= 1
        if c == ',' and d == 0:
            out.append(cur)
            cur = ''
        else:
            cur += c
    out.append(cur)
    return [norm(a) for a in out]


def norm(t):
    return re.sub(r',\s*', ', ', re.sub(r'\s+', ' ', t)).strip()


def rules(s):
    """(name, start of premises, end of premises, start of actions or arrow, end of it) for every rule"""
    for m in re.finditer(r'^rule (\w+):', s, re.M):
        i = m.end()
        lt = re.compile(r'^\s*\[', re.M).search(s, i)
        p0 = lt.end() - 1
        p1 = balanced(s, p0, '[', ']')
        j = p1
        while s[j] in ' \t\n':
            j += 1
        if s.startswith('-->', j):
            yield m.group(1), p0, p1, j, j + 3
        else:
            assert s.startswith('--[', j), (m.group(1), s[j:j + 20])
            a1 = balanced(s, j + 2, '[', ']')
            assert s.startswith('->', a1), m.group(1)
            yield m.group(1), p0, p1, j, a1 + 2


def wanted(prem):
    pairs = []
    for m in re.finditer(r'!(\w+)\(', prem):
        if m.group(1) not in FACTS:
            continue
        e = balanced(prem, m.end() - 1, '(', ')')
        a = args(prem[m.end():e - 1])
        dx, dg = FACTS[m.group(1)]
        p = (a[dx], a[dg])
        if p not in pairs:
            pairs.append(p)
    return pairs


def strip_actions(act):
    """the action list without Acts and ActsLeft"""
    out = act
    for name in ACTIONS:
        while True:
            m = re.search(r'\b%s\(' % name, out)
            if not m:
                break
            e = balanced(out, m.end() - 1, '(', ')')
            tail = re.match(r',\s*', out[e:])
            if tail:
                out = out[:m.start()] + out[e + tail.end():]
            else:
                head = re.search(r',\s*$', out[:m.start()])
                out = out[:head.start() if head else m.start()] + out[e:]
    return out


def rewrite(s):
    errors = []
    names, held = set(), set()
    pieces, last = [], 0
    for name, p0, p1, a0, a1 in rules(s):
        names.add(name)
        prem = re.sub(r'//[^\n]*', '', s[p0:p1])
        pairs = wanted(prem)
        arrow = s[a0:a1]
        if name in NOT_DEVICE:
            if any(re.search(r'\b%s\(' % n, arrow) for n in ACTIONS):
                errors.append('the rule %s is not a step of a device and names a group it acts in' % name)
            continue
        kind = 'Acts'
        if name in EXEMPT:
            kind = EXEMPT[name][0]
            if pairs:
                held.add(name)
        new = [] if kind is None else ['%s(%s, %s)' % (kind, x, g) for x, g in pairs]
        items = ', '.join(new)
        inner = '' if arrow == '-->' else strip_actions(arrow[3:-3])
        if items and inner.strip():
            text = '--[ ' + items + ', ' + inner.lstrip() + ']->'
        elif items:
            text = '--[ ' + items + ' ]->'
        elif inner.strip():
            text = '--[' + inner + ']->'
        else:
            text = '-->'
        pieces.append(s[last:a0])
        pieces.append(text)
        last = a1
    pieces.append(s[last:])
    out = ''.join(pieces)
    for n in list(EXEMPT) + sorted(NOT_DEVICE):
        if n not in names:
            errors.append('the rule %s named in this script is not in the model' % n)
    for n in EXEMPT:
        if n in names and n not in held:
            errors.append('the rule %s is listed as an exception and holds nothing of a group' % n)
    for r in RESTRICTIONS:
        if not re.search(r'^restriction %s:' % r, out, re.M):
            errors.append('the restriction %s is not in the model' % r)
    return out, errors


def main():
    s = open('keys.spthy').read()
    out, errors = rewrite(s)
    for e in errors:
        print('keys_acts: ' + e)
    if errors:
        sys.exit(1)
    if '--write' in sys.argv[1:]:
        if out != s:
            open('keys.spthy', 'w').write(out)
        print('keys_acts: written')
        return
    if out != s:
        for l in difflib.unified_diff(s.split('\n'), out.split('\n'), 'keys.spthy', 'with the actions', lineterm='', n=0):
            print(l)
        print('keys_acts: a step of a device does not name the group it acts in as its premises say')
        sys.exit(1)
    print('keys_acts: every step of a device names the group it acts in, as its premises say')


if __name__ == '__main__':
    main()
