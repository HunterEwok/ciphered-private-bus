# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Every step of a device in keys.spthy names the group it acts in, worked out from the rule's premises.

A rule whose premises hold what a device keeps as a member of a group (its group, a line it learned, an
exchange it made, a bootstrapping code it holds as host, an entry it signed) is a step of
that device in that group, and carries the action `Acts(X, G)` for each such device X and group G. The
restrictions MovedActsNothing and StoppedActsNothing speak of that action: a device that moved to the next
epoch takes no step in the group it left, and a device that has stopped takes no step after it. So a step
written without the action would be left to such a device; this script finds the action from the premises, so
no step can be left out by hand.

Exceptions are named here with the reason: the step that takes the group closure is not a step in the group,
and the host that cannot bring a member of a group it left to its epoch says so (`ActsLeft`, which a stop
forbids and a move does not). The steps of a session exchange (`Answer`, `AnswerBack`, `Accept`) carry
`ActsLeft` as well, with `Exchange(X, G, H)`, H the host of the group state the step reads: a move forbids
them to every device but that host, so the host that moved, or took the group closure of a later epoch, still
answers a member of a group it left and can tell it so. The rules of the group owner and of the adversary carry no such action: the
capture of a session is not a step of the device.

A step of a device whose premises hold nothing of a group names no group: a device holds none for it. Each such
step is listed here with the reason, and a step of a device that names no group and is not listed is an error,
so a new rule is never left outside the restrictions by its premises alone.

The script also checks:
 - that every rule of the model is read: a rule written in a form it does not read would be left unchecked;
 - the bodies of the two restrictions, and of each variant of StoppedActsNothing, against the parts named here,
   and the lemmas that state them: a part left out by hand would leave a stopped device free;
 - that a device takes what the group owner signs from anybody: the rules that take an owner key, a group state, a removal,
   an owner key update record, the group closure or a group copy hold no session, so no sender is asked for.
Comments, `//` and `/* */`, are read as blanks.

usage: python3 keys_acts.py           compare keys.spthy with the text this script writes, and say where they differ
       python3 keys_acts.py --write   write the actions into keys.spthy
"""

import difflib
import re
import sys

# fact -> (position of the device, position of the group) among its arguments
FACTS = {'Bound': (0, 1), 'Peer': (0, 1), 'Line': (0, 1), 'Made': (0, 7), 'CodeHost': (0, 5),
         'Entry': (0, 1), 'OwnerKeyHeld': (0, 1)}
# rules of the group owner and of the adversary: no step of a device
NOT_DEVICE = {'NextOwner', 'Device', 'Found', 'ApproveRoot', 'ApproveUpdate', 'Approve', 'ApproveAbsent', 'ApproveClosure',
              'ProveNextKey', 'MakeOwnerKey', 'ConfirmOwnerKey',
              'Capture', 'CaptureSession', 'CaptureSecret', 'CaptureAdmissions', 'RevealNextOwner', 'RevealOwnerKey',
              'LeakCodeSecret', 'GuessCode', 'OfflineTest', 'OfflineNumber', 'OfflineConfirmation', 'ShortCodeKey', 'AdvTree',
              'AdvAbsent'}
# steps of a device that name no group, and why
NO_GROUP = {
    'Start': 'a session is drawn by the device, not in a group; a stopped device may only restart',
    'End': 'a session ends whatever group the device holds',
    'EndPipe': 'the pipe of two sessions ends with the erasure of its keys whatever group the device holds',
    'TakeEvidence': 'a device takes evidence about any device whatever group it holds',
    'CloseWindow': 'the window of a short code closes by time or by failed attempts, not by a step in a group',
    'BootstrapAnnounce': 'the first step of a new device, which holds no group yet',
    'BootstrapAnnounceShort': 'the first step of a new device with a short code, which holds no group yet',
    'BootstrapAnswerNew': 'the second step of a new device, which holds no group yet; the step that takes the '
                          'group names it (BootstrapTake)',
    'BootstrapAnswerNewShort': 'the second step of a new device with a short code, which holds no group yet; the step '
                               'that takes the group names it (BootstrapTake)',
    'TakeCopy': 'a new device takes its group from a group copy and holds none before it',
}
# rule -> (the action it carries instead, or None for none, and why)
EXEMPT = {'LearnClosure': (None, 'taking the group closure is not a step in the group '
                                 '(nothing_is_done_after_group_closure)'),
          'SendUnavailable': ('ActsLeft', 'the host tells a member of a group it left that the update is unavailable '
                                          '(host_reports_that_it_cannot_bring_a_member_to_the_epoch)')}
# rules of a session exchange: ActsLeft, and Exchange(device, group, host of the state of the !Peer it reads)
EXCHANGE = ('Answer', 'AnswerBack', 'Accept')
ACTIONS = ('Acts', 'ActsLeft', 'Exchange')
# the rules that take what the group owner signs: from anybody, so with no session among their premises
FROM_ANYONE = ('TakeOwnerKey', 'LearnState', 'PassEpoch', 'TakeRemoved', 'LearnClosure', 'TakeCopy')
SESSION_FACTS = ('Sess', 'Made', 'Got')

# MovedActsNothing, and the parts of StoppedActsNothing: (name, the variant that drops it, text); each part has a
# lemma of its own
MOVED_STEPS = '(All X G G2 s #i #j. Moved(X, G, G2, s) @ i & Acts(X, G) @ j ==> #j < #i | #j = #i)'
MOVED_EXCHANGE = '(All X G G2 s H #i #j. Moved(X, G, G2, s) @ i & Exchange(X, G, H) @ j & not (X = H) ==> #j < #i)'
MOVED = MOVED_STEPS + ' & ' + MOVED_EXCHANGE
# the variants that drop MovedActsNothing whole, and its second part only
MOVED_VARIANT = 'WITHOUT_LEAVING_THE_EARLIER_EPOCH'
MOVED_EXCHANGE_VARIANT = 'WITHOUT_END_OF_EXCHANGE_IN_EARLIER_EPOCH'
STOP_PARTS = (
    ('closure', 'WITHOUT_STOP_AFTER_GROUP_CLOSURE', 'LearnedClosure(X, G, e)', 'X G e', 'X, G', False),
    ('removal', 'WITHOUT_STOP_AFTER_REMOVAL', 'Removed(X, G, e)', 'X G e', 'X, G', True),
    ('evidence', 'WITHOUT_STOP_AFTER_OWN_KEY_EVIDENCE', 'Evidence(X, X, ek1, ek2, c)', 'X ek1 ek2 c G', 'X, G', False),
    ('raise', 'WITHOUT_END_OF_SESSION_AFTER_RAISE', 'Raised(X, c)', 'X c G', 'X, G', True),
)


# the lemma that states each part
LEMMAS = {'closure': 'nothing_is_done_after_group_closure', 'removal': 'nothing_is_done_after_removal',
          'evidence': 'nothing_is_done_after_evidence_against_the_own_key',
          'raise': 'nothing_is_done_after_a_raise_of_the_boot_count'}


def stop_part(part):
    """one part of StoppedActsNothing: no Acts after the stop (or at it, where the step that stops is a step in
    the group) and no ActsLeft after it"""
    _, _, fact, vs, grp, same = next(p for p in STOP_PARTS if p[0] == part)
    tail = '#j < #i | #j = #i' if same else '#j < #i'
    return ('(All %s #i #j. %s @ i & Acts(%s) @ j ==> %s)' % (vs, fact, grp, tail)
            + ' & (All %s #i #j. %s @ i & ActsLeft(%s) @ j ==> #j < #i)' % (vs, fact, grp))


def stop_body(drop=None):
    """the formula of StoppedActsNothing without the part named drop"""
    return ' & '.join(stop_part(name) for name, *_ in STOP_PARTS if name != drop)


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


def masked(s):
    """the text with every comment turned into blanks of the same length, line ends kept"""
    blank = lambda m: re.sub(r'[^\n]', ' ', m.group(0))
    return re.sub(r'/\*.*?\*/|//[^\n]*', blank, s, flags=re.S)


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


def formulas(s, kind):
    """(name, the #ifdef line before it or None, the formula without blanks) of each restriction or lemma"""
    out = []
    for m in re.finditer(r'^%s (\w+)[^:\n]*:\s*"([^"]*)"' % kind, s, re.M):
        before = s[:m.start()].rstrip('\n').split('\n')[-1]
        out.append((m.group(1), before if before.startswith('#ifdef') else None, re.sub(r'\s+', '', m.group(2))))
    return out


def flat(t):
    return re.sub(r'\s+', '', t)


def check_formulas(s):
    errors = []
    got = formulas(s, 'restriction')
    want = {('MovedActsNothing', '#ifdef not %s & not %s' % (MOVED_VARIANT, MOVED_EXCHANGE_VARIANT)): MOVED,
            ('MovedActsNothing', '#ifdef ' + MOVED_EXCHANGE_VARIANT): MOVED_STEPS,
            ('StoppedActsNothing', '#ifdef not ' + ' & not '.join(v for _, v, *_ in STOP_PARTS if v)): stop_body()}
    for name, variant, *_ in STOP_PARTS:
        if variant:
            want[('StoppedActsNothing', '#ifdef ' + variant)] = stop_body(name)
    seen = set()
    for name, ifdef, body in got:
        if (name, ifdef) in want:
            seen.add((name, ifdef))
            if body != flat(want[(name, ifdef)]):
                errors.append('the restriction %s under %s is not the one this script states' % (name, ifdef))
        elif name in ('MovedActsNothing', 'StoppedActsNothing'):
            errors.append('the restriction %s under %s is not one this script knows' % (name, ifdef))
    for k in want:
        if k not in seen:
            errors.append('the restriction %s under %s is not in the model' % k)
    lemmas = {n: b for n, _, b in formulas(s, 'lemma')}
    stated = [(LEMMAS[part], stop_part(part)) for part, *_ in STOP_PARTS]
    for name, body in [('nothing_is_done_in_an_epoch_already_left', MOVED), *stated]:
        if lemmas.get(name) != flat(body):
            errors.append('the lemma %s does not state its restriction' % name)
    return errors


def rewrite(s):
    errors = []
    names, held = set(), set()
    pieces, last = [], 0
    m_s = masked(s)
    every = re.findall(r'^\s*rule\b', m_s, re.M)
    for name, p0, p1, a0, a1 in rules(m_s):
        names.add(name)
        prem = m_s[p0:p1]
        pairs = wanted(prem)
        if name in FROM_ANYONE:
            for f in SESSION_FACTS:
                if re.search(r'!%s\(' % f, prem):
                    errors.append('the rule %s takes what the group owner signs and asks for a session (!%s)' % (name, f))
        arrow = s[a0:a1]
        if name in NOT_DEVICE:
            if any(re.search(r'\b%s\(' % n, arrow) for n in ACTIONS):
                errors.append('the rule %s is not a step of a device and names a group it acts in' % name)
            continue
        kind = 'Acts'
        if name in EXCHANGE:
            peers = []
            for m in re.finditer(r'!Peer\(', prem):
                e = balanced(prem, m.end() - 1, '(', ')')
                a = args(prem[m.end():e - 1])
                peers.append((a[0], a[1], a[4]))
            if len(peers) != 1:
                errors.append('the exchange step %s does not read one !Peer' % name)
            new = ['ActsLeft(%s, %s)' % (x, g) for x, g in pairs] + ['Exchange(%s, %s, %s)' % p for p in peers]
            kind = 'done'
        elif name in EXEMPT:
            kind = EXEMPT[name][0]
            if pairs:
                held.add(name)
        if kind != 'done':
            new = [] if kind is None else ['%s(%s, %s)' % (kind, x, g) for x, g in pairs]
        if name in NO_GROUP:
            if pairs:
                errors.append('the rule %s is listed as a step that names no group and holds a group' % name)
        elif name not in EXEMPT and kind != 'done' and not new:
            errors.append('the rule %s is a step of a device that names no group and is not listed with a reason'
                          % name)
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
    if len(every) != len(re.findall(r'^rule \w+:', m_s, re.M)):
        errors.append('the model has %d rules and %d of them are written as "rule Name:" at the start of a line'
                      % (len(every), len(re.findall(r'^rule \w+:', m_s, re.M))))
    for n in FROM_ANYONE:
        if n not in names:
            errors.append('the rule %s named in this script is not in the model' % n)
    for n in list(EXEMPT) + list(EXCHANGE) + sorted(NOT_DEVICE) + sorted(NO_GROUP):
        if n not in names:
            errors.append('the rule %s named in this script is not in the model' % n)
    for n in EXEMPT:
        if n in names and n not in held:
            errors.append('the rule %s is listed as an exception and holds nothing of a group' % n)
    errors += check_formulas(s)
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
