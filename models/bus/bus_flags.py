#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""The three stop flags in every step of a device and the flag of the steps of the host, written by this script and
not by hand, and the stop guards.

Three properties say "this flag is never raised": `device_without_a_session_takes_no_step` (`acted`), `stopped_device_takes_no_step_in_the_group` (`stop_used`)
and `host_after_group_closure_only_brings_members_that_fell_behind` (`close_used`). Each says nothing about a step that does not raise its flag. So every
step of a device raises the first two, for every device that takes the step:

  (new(acted(D)) <-> acted(D) | D = x & pending(x))
  (new(stop_used(D)) <-> stop_used(D) | D = x & stopped(x))

and every step of a device that is not in the table BRINGING of bus_axioms.py raises the third:

  (new(close_used(D)) <-> close_used(D) | D = x & closing(x))

A host without a group state (`stateless`) has to start a session and cannot: it takes no step but the three of the
table SESSIONLESS, which the group owner makes on it, the taking of its first group state, an owner key update and the
confirmation of the owner key of its epoch. In these three the flag `acted` leaves such a host out, and the script
checks that they hold the guard `(pending(x) -> stateless(x))` in the place of `!pending(x)`.

A fourth property, `only_the_current_host_acts_as_the_host` (`host_used`), speaks of the steps of the table HOST, which
only the host takes: each raises the flag where the group state the device holds does not name it the host, or the group
owner did not begin on it the epoch it holds, and holds the guard named there. The flag reads the group state and
the epoch and not the cell `hosting` the guard reads, so a cell set or kept wrongly raises it.

A device that has stopped (`stopped`: evidence that its own key is copied, removed, or the group closure
held) takes no step of the bus again, so every step of a device holds the guard
`!stopped(x)` for every device that takes it; the script checks that it is there. The host that took the group
closure of its group (`closing`) brings members that fell behind and does nothing else: every step of a device that
is not in BRINGING holds the guard `!closing(x)` as well, and a step in BRINGING holds neither that guard nor the flag. Whether a step holds `!pending(x)`
is the step's own: where it holds none, the proof has to show that the device never takes it while it has to start a
session. Nothing is left out by a list of steps that "cannot" meet the condition: a step may be exempt from a flag
only by a line of EXEMPT that names the proved property that allows it.

Every parameter of sort `dev` of a step of a device is named either as a device that takes the step (ACTORS) or as
a device the step only speaks of (PASSIVE), so a new step or a new parameter is an error until it is classified.
The steps of the group owner, of the adversary and of the environment, the discarding of a message, which changes no
memory of a device, and the restart and the end of the lifetime of a session (NO_ACTOR), raise no flag.

A flag property "this flag is never raised" holds in the initial state only if the model says the flag starts down:
every relation without arguments (a flag) has its line `init !flag`; a flag without one is an error.

usage: python3 bus_flags.py [--write] [model]   (default bus.pyv; without --write the model must already be as the
script would write it, byte for byte)"""
import re, sys

FLAGS = (('acted', 'pending({x})'), ('stop_used', 'stopped({x})'), ('close_used', 'closing({x})'))
PROPERTY = {'acted': 'device_without_a_session_takes_no_step', 'stop_used': 'stopped_device_takes_no_step_in_the_group', 'close_used': 'host_after_group_closure_only_brings_members_that_fell_behind',
            'host_used': 'only_the_current_host_acts_as_the_host'}
GUARD = '!stopped({x})'
# the host that took the group closure of its group takes only the steps of the table BRINGING of bus_axioms.py:
# every other step of a device holds this guard and raises close_used; those steps hold neither
CLOSE_GUARD = '!closing({x})'
# the steps the group owner makes on a device, which a host without a group state takes though it has no session
SESSIONLESS = ('take_state', 'host_update', 'confirm_key')
SESSIONLESS_GUARD = '(pending({x}) -> stateless({x}))'
SESSIONLESS_ACTED = 'pending({x}) & !stateless({x})'
# the steps of the host: the device that takes the step, the guard, and the condition of the flag
HOST_FLAG = 'host_used'
NOT_BEGUN = '!begun_on({x}, oepoch({x}))'
NOT_NAMED = '!host(known({x}), {x})'
AS_HOST = ('hosting({x})', '(%s | %s)' % (NOT_BEGUN, NOT_NAMED))
AS_HOST_OR_CLOSING = ('(hosting({x}) | closing({x}))', '(%s | %s & !closing({x}))' % (NOT_BEGUN, NOT_NAMED))
HOST = {'bootstrap': ('h', AS_HOST), 'host_evidence': ('h', AS_HOST), 'host_send_evidence': ('h', AS_HOST),
        'host_suspend': ('h', AS_HOST), 'host_cancel': ('h', AS_HOST), 'host_certify': ('h', AS_HOST),
        'host_send_state': ('h', AS_HOST), 'host_unavailable': ('h', AS_HOST_OR_CLOSING)}
ACTORS = {'bind': ['d'], 'create_group': ['d'], 'continue_group': ['d'], 'host_update': ['d'], 'confirm_key': ['d'], 'bootstrap': ['h', 'd'], 'take_state': ['d'],
          'announce': ['d'], 'take_announce': ['d'], 'take_announce_again': ['d'],
          'take_answer': ['d'], 'open_first_packet': ['d'], 'see_line': ['d'], 'answer': ['m'], 'take_own': ['d'], 'take_evidence': ['d'],
          'host_evidence': ['h'], 'host_send_evidence': ['h'], 'host_suspend': ['h'], 'host_cancel': ['h'],
          'host_certify': ['h'], 'host_send_state': ['h'], 'take_cstate': ['d'], 'host_trim': ['h'],
          'host_unavailable': ['h'], 'take_unavailable': ['d'], 'pass_epoch': ['d'], 'setup': ['k_from(k)'], 'send': ['k_from(k)'],
          'recv_setup': ['k_to(k)'], 'recv_d': ['k_to(k)'], 'forget_t': ['d'], 'forget_q': ['k_to(k)']}
# devices a step of a device speaks of without taking the step: the sender of an announcement, the device whose key
# is copied, the member a host suspends or answers, the device an update unavailable packet goes to
PASSIVE = {'take_announce': ['f'], 'take_announce_again': ['f'], 'take_answer': ['f'], 'open_first_packet': ['f'],
           'see_line': ['f'], 'answer': ['f'], 'take_evidence': ['f'], 'host_evidence': ['f'],
           'host_send_evidence': ['d', 'f'], 'host_suspend': ['r'], 'host_cancel': ['r'], 'host_send_state': ['d'],
           'host_unavailable': ['d'], 'take_unavailable': ['h'], 'forget_t': ['f']}
NO_ACTOR = ['owner_decide', 'owner_close', 'owner_update', 'adv_steal', 'adv_decide', 'adv_confirm', 'adv_update', 'adv_close',
            'adv_update_current', 'adv_close_current', 'restart', 'expire', 'adv_announce', 'adv_answer', 'drop_announcement',
            'drop_answer', 'adv_evidence',
            'adv_certify', 'adv_send_state', 'adv_unavailable', 'adv_send_setup', 'adv_send_d', 'adv_send_dl',
            'compromise']
# (step, flag cell): the proved property that allows the step while the condition of the flag holds. None now.
EXEMPT = {}

STEP = re.compile(r'^transition (\w+)\((.*?)\)\n  modifies (.*?)\n((?:  .*\n)+)', re.M)


def line(cell, cond, xs):
    return '(new(%s(D)) <-> %s(D) | %s)' % (cell, cell, ' | '.join('D = %s & %s' % (x, cond.format(x=x)) for x in xs))


def atoms(cs):
    """The conditions of a step that stand in one line with others, each apart: only those without brackets around '&'."""
    return [a.strip() for c in cs if not c.startswith('(new(') for a in re.split(r' & (?![^()]*\))', c)]


def is_flag(c, cell):
    return c.startswith('(new(%s(D)) <-> %s(D) | ' % (cell, cell))


def rewrite(src):
    """The model with the flag lines of every step of a device as this script writes them, and a list of errors."""
    import bus_axioms
    bringing = set(bus_axioms.BRINGING)
    errors, out, last = [], [], 0
    steps = [m.group(1) for m in STEP.finditer(src)]
    for s in sorted(bringing - set(ACTORS)):
        errors.append('step %s of the host after the group closure is no step of a device' % s)
    for s in sorted(set(steps) ^ (set(ACTORS) | set(NO_ACTOR))):
        errors.append('step %s is %s' % (s, 'not classified in ACTORS or NO_ACTOR' if s in steps else 'not in the model'))
    for s in sorted((set(SESSIONLESS) | set(HOST)) - set(ACTORS)):
        errors.append('step %s of SESSIONLESS or HOST is no step of a device' % s)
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
        flags = [(cell, SESSIONLESS_ACTED if cell == 'acted' and name in SESSIONLESS else cond, ACTORS[name])
                 for cell, cond in FLAGS]
        if name in HOST:
            x, (guard, cond) = HOST[name]
            flags.append((HOST_FLAG, cond, [x]))
            if guard.format(x=x) not in atoms(cs):
                errors.append('step %s of the host: no guard %s' % (name, guard.format(x=x)))
        elif any(is_flag(c, HOST_FLAG) for c in cs):
            errors.append('step %s is not in HOST and raises %s' % (name, HOST_FLAG))
        for x in ACTORS[name] if name in SESSIONLESS else []:
            if SESSIONLESS_GUARD.format(x=x) not in cs:
                errors.append('step %s: no guard %s' % (name, SESSIONLESS_GUARD.format(x=x)))
        for x in ACTORS[name]:
            if (name, 'stop_used') not in EXEMPT and GUARD.format(x=x) not in cs:
                errors.append('step %s: no guard %s' % (name, GUARD.format(x=x)))
            if name in bringing and CLOSE_GUARD.format(x=x) in cs:
                errors.append('step %s is a step of the host after the group closure and holds %s' % (name, CLOSE_GUARD.format(x=x)))
            if name not in bringing and CLOSE_GUARD.format(x=x) not in cs:
                errors.append('step %s: no guard %s' % (name, CLOSE_GUARD.format(x=x)))
        for cell, cond, actors in flags:
            if cell == 'close_used' and name in bringing:
                if any(is_flag(c, cell) for c in cs):
                    errors.append('step %s is a step of the host after the group closure and raises %s' % (name, cell))
                continue
            if (name, cell) in EXEMPT:
                if any(is_flag(c, cell) for c in cs):
                    errors.append('step %s is exempt from %s and raises it' % (name, cell))
                continue
            want = line(cell, cond, actors)
            at = [i for i, c in enumerate(cs) if is_flag(c, cell)]
            if len(at) > 1:
                errors.append('step %s raises %s in %d lines' % (name, cell, len(at)))
            if at:
                cs[at[0]] = want
            else:
                # after the last flag line of the step, or at its end
                fl = [i for i, c in enumerate(cs) if any(is_flag(c, f) for f in PROPERTY)]
                cs.insert(fl[-1] + 1 if fl else len(cs), want)
            if cell not in ms:
                ms.append(cell)
        out.append('transition %s(%s)\n  modifies %s\n  %s\n' % (name, params, ', '.join(ms), ' &\n  '.join(cs)))
    out.append(src[last:])
    return ''.join(out), errors


def flags_start_down(src):
    # a relation without arguments is a flag: it must start down, or its property fails in the initial state
    flags = re.findall(r'^mutable relation (\w+)\(\)', src, re.M)
    return ['flag %s has no line init !%s' % (f, f) for f in flags if not re.search(r'^init !%s\s*$' % f, src, re.M)]


def main(argv):
    write = '--write' in argv
    args = [a for a in argv if a != '--write']
    path = args[0] if args else 'bus.pyv'
    src = open(path).read()
    new, errors = rewrite(src)
    errors += flags_start_down(src)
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
    print('bus_flags: every step of a device raises the stop flags and holds the stop guards for every device that takes it; every flag starts down')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
