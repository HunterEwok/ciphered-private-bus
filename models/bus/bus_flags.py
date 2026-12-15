#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""The four stop flags in every step of a device, written by this script and not by hand.

Four properties say "this flag is never raised": `waits_for_session` (`acted`), `stops_on_own_copy` (`own_used`),
`closed_is_silent` (`spoke`) and `no_update_is_silent` (`after_no_update`). Each says nothing about a step that does
not raise its flag. So every step of a device raises all four, for every device that takes the step:

  (new(acted(D)) <-> acted(D) | D = x & pending(x))
  (new(own_used(D)) <-> own_used(D) | D = x & copied(x, x))
  (new(spoke(D)) <-> spoke(D) | D = x & closed_at(known(x)))
  (new(after_no_update(D)) <-> after_no_update(D) | D = x & no_update(x))

A step that must stop on the condition holds the condition as a guard; where it holds none, the proof has to show that
the condition never holds when the step is taken. Nothing is left out by a list of steps that "cannot" meet the
condition: a step may be exempt from a flag only by a line of EXEMPT that names the proved property that allows it.

Every parameter of sort `dev` of a step of a device is named either as a device that takes the step (ACTORS) or as
a device the step only speaks of (PASSIVE), so a new step or a new parameter is an error until it is classified.
The steps of the group owner, of the adversary and of the environment, and the restart and the end of the lifetime
of a session (NO_ACTOR), raise no flag.

usage: python3 bus_flags.py [--write] [model]   (default bus.pyv; without --write the model must already be as the
script would write it, byte for byte)"""
import re, sys

FLAGS = (('acted', 'pending({x})'), ('own_used', 'copied({x}, {x})'), ('spoke', 'closed_at(known({x}))'),
         ('after_no_update', 'no_update({x})'))
PROPERTY = {'acted': 'waits_for_session', 'own_used': 'stops_on_own_copy', 'spoke': 'closed_is_silent',
            'after_no_update': 'no_update_is_silent'}
ACTORS = {'bind': ['d'], 'bootstrap': ['h', 'd'], 'learn': ['d'], 'learn_host': ['h'], 'take_closure': ['d'],
          'announce': ['d'], 'take_announce': ['d'], 'answer': ['m'], 'take_own': ['d'], 'take_evidence': ['d'],
          'host_evidence': ['h'], 'host_send_evidence': ['h'], 'host_suspend': ['h'], 'host_cancel': ['h'],
          'host_certify': ['h'], 'host_send_state': ['h'], 'take_cstate': ['d'], 'host_trim': ['h'],
          'host_unavailable': ['h'], 'take_unavailable': ['d'], 'host_removed': ['h'], 'take_removed': ['d'],
          'host_lost': ['h'], 'setup': ['k_from(k)'], 'send': ['k_from(k)'], 'recv_setup': ['k_to(k)'],
          'recv_d': ['k_to(k)'], 'forget_t': ['d'], 'forget_q': ['k_to(k)']}
# devices a step of a device speaks of without taking the step: the sender of an announcement, the device whose key
# is copied, the member a host suspends or answers, the device a removal notice or an update unavailable packet goes to
PASSIVE = {'take_announce': ['f'], 'answer': ['f'], 'take_evidence': ['f'], 'host_evidence': ['f'],
           'host_send_evidence': ['d', 'f'], 'host_suspend': ['r'], 'host_cancel': ['r'], 'host_send_state': ['d'],
           'host_unavailable': ['d'], 'take_unavailable': ['h'], 'host_removed': ['d'], 'forget_t': ['f']}
NO_ACTOR = ['owner_decide', 'owner_close', 'owner_update', 'adv_steal', 'adv_update', 'adv_close',
            'adv_update_current', 'adv_close_current', 'restart', 'expire', 'adv_announce', 'adv_evidence',
            'adv_certify', 'adv_send_state', 'adv_unavailable', 'adv_send_setup', 'adv_send_d', 'adv_send_dl',
            'compromise']
# (step, flag cell): the proved property that allows the step while the condition of the flag holds. None now.
EXEMPT = {}

STEP = re.compile(r'^transition (\w+)\((.*?)\)\n  modifies (.*?)\n((?:  .*\n)+)', re.M)


def line(cell, cond, xs):
    return '(new(%s(D)) <-> %s(D) | %s)' % (cell, cell, ' | '.join('D = %s & %s' % (x, cond.format(x=x)) for x in xs))


def is_flag(c, cell):
    return c.startswith('(new(%s(D)) <-> %s(D) | ' % (cell, cell))


def rewrite(src):
    """The model with the flag lines of every step of a device as this script writes them, and a list of errors."""
    errors, out, last = [], [], 0
    steps = [m.group(1) for m in STEP.finditer(src)]
    for s in sorted(set(steps) ^ (set(ACTORS) | set(NO_ACTOR))):
        errors.append('step %s is %s' % (s, 'not classified in ACTORS or NO_ACTOR' if s in steps else 'not in the model'))
    for s in sorted(set(ACTORS) & set(NO_ACTOR)):
        errors.append('step %s is both in ACTORS and NO_ACTOR' % s)
    for (s, cell), p in sorted(EXEMPT.items()):
        if not re.search(r'^safety \[%s\] ' % re.escape(p), src, re.M):
            errors.append('the exemption of %s from %s names %s, which is not a safety property' % (s, cell, p))
    for cell, p in PROPERTY.items():
        if not re.search(r'^safety \[%s\] !%s\(D\)$' % (p, cell), src, re.M):
            errors.append('no property %s: !%s(D)' % (p, cell))
    for m in STEP.finditer(src):
        name, params, mods, body = m.groups()
        out.append(src[last:m.start()]); last = m.end()
        cs = [c.strip() for c in body.split(' &\n')]
        if name in NO_ACTOR:
            for cell, _ in FLAGS:
                if any('new(%s(' % cell in c for c in cs):
                    errors.append('step %s of no device raises %s' % (name, cell))
            out.append(m.group(0)); continue
        if name not in ACTORS:
            out.append(m.group(0)); continue
        devs = [p.split(':')[0].strip() for p in params.split(',') if p.split(':')[-1].strip() == 'dev']
        named = [x for x in ACTORS[name] + PASSIVE.get(name, []) if re.fullmatch(r'\w+', x)]
        for x in sorted(set(devs) - set(named)):
            errors.append('step %s: parameter %s is neither a device that takes the step nor one it speaks of' % (name, x))
        for x in sorted(set(named) - set(devs)):
            errors.append('step %s: %s is named but is no parameter of sort dev' % (name, x))
        ms = [x.strip() for x in mods.split(',')]
        for cell, cond in FLAGS:
            if (name, cell) in EXEMPT:
                if any(is_flag(c, cell) for c in cs):
                    errors.append('step %s is exempt from %s and raises it' % (name, cell))
                continue
            want = line(cell, cond, ACTORS[name])
            at = [i for i, c in enumerate(cs) if is_flag(c, cell)]
            if len(at) > 1:
                errors.append('step %s raises %s in %d lines' % (name, cell, len(at)))
            if at:
                cs[at[0]] = want
            else:
                # after the last flag line of the step, or at its end
                fl = [i for i, c in enumerate(cs) if any(is_flag(c, f) for f, _ in FLAGS)]
                cs.insert(fl[-1] + 1 if fl else len(cs), want)
            if cell not in ms:
                ms.append(cell)
        out.append('transition %s(%s)\n  modifies %s\n  %s\n' % (name, params, ', '.join(ms), ' &\n  '.join(cs)))
    out.append(src[last:])
    return ''.join(out), errors


def main(argv):
    write = '--write' in argv
    args = [a for a in argv if a != '--write']
    path = args[0] if args else 'bus.pyv'
    src = open(path).read()
    new, errors = rewrite(src)
    for e in errors:
        print('bus_flags: ' + e)
    if errors:
        return 1
    if write:
        if new != src:
            open(path, 'w').write(new)
        return 0
    if new != src:
        import difflib
        sys.stdout.writelines(difflib.unified_diff(src.splitlines(True), new.splitlines(True), path, path + ' (as written)'))
        print('bus_flags: the flag lines of %s differ from what the script writes; run with --write' % path)
        return 1
    print('bus_flags: every step of a device raises the four flags for every device that takes it')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
