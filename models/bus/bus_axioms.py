#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""The axioms of the bus, checked in the steps of bus.pyv from one table each, not from a list kept by hand.

A guard cannot be replaced by a property: a step is taken whenever its guard holds. What an axiom gives the model is
one place: the conditions it demands are written here once, and this script checks that every step it covers holds
them, and that no other step does what it covers. The properties that the conditions are there for are proved by
mypyvy; bus_mutants.py removes the conditions one by one (the alarms of the pipe come from the table below).

  - Membership: packets pass only between members of the group, each side by the group state it holds; the host
    alone has two exceptions, the bootstrapping of a new device and the update unavailable packet to a device that has
    fallen behind. Every step that makes or takes a packet holds its condition of membership.
  - Subordination: a device takes the signature of its superior if and only if it is current, whoever delivers it.
    Each step that takes a signature of a superior holds exactly the conditions listed for it below and nothing else:
    those of a current signature, those of the pipe and of the numbers (the other axioms) and the device's own (it has
    not stopped and need not start a session first). `take_state` (a group state or the group closure) and
    `pass_epoch` (an owner key update record) say nothing about a sender; `take_cstate` (a group state certificate)
    and `take_unavailable` (an update unavailable packet) take the signature of the host only from the host of the
    group state the device holds, in the session of it the device holds. No other step writes what these steps take.
  - Pipe: a device takes a packet only in its current pipe with the sender (its own current session, the
    session of the sender it holds, no session of the sender older than one it took in its own session), and at most
    once. Every step that takes a packet holds the four conditions and raises the flag of each, the negation of the
    condition (for a data packet the open transfer holds the first three). Every step of a device that makes a
    packet seals it with the key of its direction under a sequence number above the last one sealed with that key,
    keeps that number and raises the flag of a key and number sealed twice; no other step of a device makes a packet.
  - Goal 8: a device exchanges nothing with a device of whose key it holds evidence that it is copied; with a device
    other than its superior it also exchanges nothing while the group state certificate it holds revokes its key (a key
    revocation; `marked` in the model). A revocation never stops a device from taking what its superior signs.

The stop of a device (`stopped`) is checked by bus_flags.py.

usage: python3 bus_axioms.py [model]   (default bus.pyv)"""
import re, sys
import bus_flags

STEP = bus_flags.STEP

# ---------- subordination ----------
# the device's own conditions, in every step of a device (bus_flags.py)
OWN = ['!stopped(d)', '!closing(d)', '!pending(d)']
# ... and in the steps the group owner makes on a device, which a host without a group state takes without a session
OWN_SESSIONLESS = ['!stopped(d)', '!closing(d)', '(pending(d) -> stateless(d))']
# an owner key update the group owner makes on a device: the record of the device's epoch, approved by the group owner
UPDATE_ON_DEVICE = ['next_e(oepoch(d), w)', 'own_upd(oepoch(d))', 'upd_suite(oepoch(d)) = g_suite']
# the guard of each step that takes a signature of a superior, whole: every condition that is not the change of a
# cell. Each is a condition of a current signature, of the pipe, of the numbers, or the device's own; nothing else
GUARD = {
    # a group state or the group closure the group owner signed: a current signature of the group owner, a number above
    # the one held, and nothing about a sender. The host of an epoch is one: a state of the epoch of a state the device
    # holds, or was shown, names the same host. A state that names the device itself the host is taken only by an
    # approval on it, so only by the host or by a host without a group state, in the epoch begun on it, and a host
    # without a group state takes no other. Current = signed with an owner key confirmed for the epoch of the state, the
    # one the device keeps if it keeps one of that epoch
    'take_state': ['issued(e)', 'chained(oepoch(d), g_epoch(e))', 'bound(d)', '!le_g(e, shown(d))',
                   '(closed_at(e) | member(e, d) | member(known(d), d))',
                   '!le_g(e, known(d))', '(stateless(d) -> host(e, d))', '(host(e, d) -> hosting(d) | stateless(d))',
                   '(host(e, d) -> g_epoch(e) = oepoch(d))',
                   '(forall H. host(known(d), H) & g_epoch(known(d)) = g_epoch(e) & !closed_at(e) -> host(e, H))',
                   '(forall H. host(shown(d), H) & g_epoch(shown(d)) = g_epoch(e) & !closed_at(e) -> host(e, H))',
                   '(closed_at(e) | confirmed(g_epoch(e), s_key(e)))',
                   '(forall Y. holds_key(d, Y) & g_epoch(e) = oepoch(d) & !closed_at(e) -> s_key(e) = Y)',
                   # no condition of the device: what the group owner names (assumption 12 of bus.pyv)
                   '(forall F. member(e, F) & !member(known(d), F) & cut_off(d, boot(d), F, boot(F)) -> bad(F))']
                  + OWN_SESSIONLESS,
    # the owner key update record of the device's epoch: signed with the recovery key of that epoch; nothing about a
    # sender
    'pass_epoch': ['next_e(oepoch(d), w)', 'updated(oepoch(d))', 'upd_suite(oepoch(d)) = g_suite'] + OWN,
    # the group owner begins the next epoch on a device that is not the host, which holds a group copy: the owner key
    # update records of the copy lead to the epoch of the device
    'continue_group': ['bound(d)', '!hosting(d)', 'chained(low, oepoch(d))'] + UPDATE_ON_DEVICE + OWN,
    # ... and on the host, or once more on a host without a group state
    'host_update': ['(hosting(d) | stateless(d))'] + UPDATE_ON_DEVICE + OWN_SESSIONLESS,
    # the group owner confirms the owner key of the epoch on the host: once in an epoch, and never beside a key it keeps
    'confirm_key': ['(hosting(d) | stateless(d))', '(forall Y. !holds_key(d, Y))', '(forall D. !key_on(D, oepoch(d)))']
                   + OWN_SESSIONLESS,
    # a group state certificate: current = made by the host of the group state the device holds, for that state and in
    # the session of the host the device holds, of the device's epoch, neither revoking nor suspending that host (a
    # malformed certificate);
    # pipe = in the device's own session, from no session of the host older than one it took in this session; numbers =
    # not below the one held, not the one held again, no other certificate under a number taken
    'take_cstate': ['state_packet(d, n, m, l)',
                    '(exists H. host(known(d), H) & peer(d, H, m))', 'l_gstate(l) = known(d)',
                    'g_epoch(known(d)) = oepoch(d)', '(forall H. host(known(d), H) -> !l_copied(l, H))',
                    '(forall H. host(known(d), H) -> !l_susp(l, H))',
                    'n = boot(d)', '(forall H, X. host(known(d), H) & taken(d, n, H, X) -> le_s(X, m))',
                    'le_l(held_l(d), l_num(l))', '!(has_l(d) & l_num(l) = held_l(d))',
                    '(ever_l(d, l_num(l)) -> l = the_l(d))'] + OWN,
    # an update unavailable packet: current = made by the host of the group state the device holds, in the session of
    # it the device holds; pipe = in the device's own session, from no older session of the host than one it took
    # in this session; numbers = a sequence number above that of every such packet taken under the key
    'take_unavailable': ['unavail(d, n, h, m, p)', 'host(known(d), h)', 'peer(d, h, m)',
                         'n = boot(d)', '(forall X. taken(d, n, h, X) -> le_s(X, m))',
                         '!le_n(p, unav_top(key_of(h, m, d, n)))'] + OWN,
}
# what a device takes from its superior, by the cell that keeps it, and the only steps that write that cell
TAKES = {'known': {'take_state'}, 'oepoch': {'take_state', 'pass_epoch', 'continue_group', 'host_update'},
         # the owner key of the epoch: taken with a group state, shown or confirmed, and dropped with the epoch
         'holds_key': {'take_state', 'bootstrap', 'confirm_key', 'pass_epoch', 'continue_group', 'host_update'},
         'the_l': {'take_cstate'}, 'unav_taken': {'take_unavailable'},
         # the role of the host: one way to it, a step the group owner makes on the device and then the group state
         # that names it, and the ways out of it
         'stateless': {'create_group', 'continue_group', 'take_state'}, 'hosting': {'take_state', 'pass_epoch'}}
# the steps that take a signature of the host: only from the host of the group state the device holds
SUPERIOR = {'take_cstate': '(exists H. host(known(d), H) & peer(d, H, m))', 'take_unavailable': 'host(known(d), h)'}

# ---------- membership ----------
# the cells a step writes when it makes or takes a packet
PACKET_CELLS = {'net_setup', 'net_d', 'net_dl', 'state_packet', 'hstate_packet', 'unavail', 'hunav_sent', 'hev_sent',
                'acc_setup', 'acc_d', 'acc_state', 'unav_taken'}
MEMBERSHIP = {
    'setup': 'allowed(known(k_from(k)), k_from(k), k_to(k))',
    'send': 'mine(k, len)',                       # inside the transfer setup opened
    'recv_setup': 'allowed(known(k_to(k)), k_from(k), k_to(k))',
    'recv_d': 'open(k, len)',                     # inside the transfer recv_setup accepted
    'host_send_state': 'member(known(h), d)',
    'host_send_evidence': '(allowed(known(h), d, f) | allowed(known(h), f, d))',
    'take_cstate': SUPERIOR['take_cstate'],       # the host is a member (`host_is_a_group_member`)
    'take_unavailable': SUPERIOR['take_unavailable'],
}
MEMBER_EXCEPTIONS = {'bootstrap': 'the bootstrapping of a new device',
                     'host_unavailable': 'the update unavailable packet to a device that has fallen behind'}
# the host that took the group closure of its group (`closing`) does one thing: it brings the members that fell
# behind, under the exception of the host in this axiom. These are the steps it takes; bus_flags.py writes the guard
# !closing and the flag close_used into every other step of a device
# (`host_after_group_closure_only_brings_members_that_fell_behind`)
BRINGING = {'announce': 'it announces a session, so that a member that fell behind can take its packet',
            'host_unavailable': 'it tells a member it cannot bring that it cannot',
            'host_trim': 'it drops its earliest owner key update records',
            'take_own': 'it takes an announcement of its own key under a higher boot count, the evidence of a copy, which stops it',
            'take_evidence': 'it takes evidence that its own key is copied, which stops it'}
CLOSING_GUARD = {'host_unavailable': '(hosting(h) | closing(h))'}

# ---------- pipe ----------
# step: (current session of the receiver, its flag), (session of the sender held, its flag), (no session of the sender
# older than one the receiver took in its session, its flag), (at most once, its flag), and the mutants that remove
# each condition (for the alarms of bus_mutants.py). The condition of the older session reads `taken`, which the
# device keeps for its session in the place of the erased keys of a pipe that ended (assumption 11 of bus.pyv); its
# flag reads the ghost `ann_taken`, written by the same steps (`session_taken_from_a_sender_is_remembered`), so a step
# that forgot to write `taken` raises it.
OLD_SESS = '(new(old_sess) <-> old_sess | %s)'
NOT_HELD = '(new(not_held) <-> not_held | %s)'
OLD_PEER = '(new(old_peer) <-> old_peer | %s)'
# an update unavailable packet changes nothing a device keeps but the sequence number of the last one taken: the
# step keeps that number, and beside its cell it changes only these ghost cells
ONLY_ITS_NUMBER = {'take_unavailable': ('unav_top',
                                        '(new(unav_top(C)) = if C = key_of(h, m, d, n) then p else unav_top(C))',
                                        {'unav_taken', 'unav_num', 'unav_not_host', 'old_sess', 'old_peer', 'not_held', 'from_copied',
                                         'dup'} | set(bus_flags.PROPERTY))}
PIPE = {
    'recv_setup': (('k_rs(k) = boot(k_to(k))', OLD_SESS % 'k_rs(k) != boot(k_to(k))'),
                   ('peer(k_to(k), k_from(k), k_ss(k))', NOT_HELD % '!peer(k_to(k), k_from(k), k_ss(k))'),
                   ('(forall X. taken(k_to(k), k_rs(k), k_from(k), X) -> le_s(X, k_ss(k)))',
                    OLD_PEER % '(exists X. ann_taken(k_to(k), k_rs(k), k_from(k), X) & !le_s(X, k_ss(k)))'),
                   ('(forall L. !open(k, L))', '(new(dup) <-> dup | (exists L. acc_setup(k, L)))'),
                   {'accepted_packet_is_of_the_current_session_of_the_receiver': 'a_setup_packet_for_another_session_is_accepted', 'packet_is_accepted_only_from_the_session_held_of_its_sender': 'a_setup_packet_is_accepted_from_any_session_of_the_sender', 'no_packet_from_an_older_session_of_the_sender': 'a_setup_packet_is_accepted_from_an_older_session',
                    'packet_is_accepted_at_most_once': 'a_transfer_is_accepted_twice_with_two_lengths'}),
    'recv_d': (('open(k, len)', OLD_SESS % 'k_rs(k) != boot(k_to(k))'),
               ('open(k, len)', NOT_HELD % '!peer(k_to(k), k_from(k), k_ss(k))'),
               ('open(k, len)', OLD_PEER % '(exists X. ann_taken(k_to(k), k_rs(k), k_from(k), X) & !le_s(X, k_ss(k)))'),
               ('!seen(k, q)', '(new(dup) <-> dup | (exists C. acc_d(k, q, C)))'),
               {'accepted_packet_is_of_the_current_session_of_the_receiver': 'data_is_accepted_without_a_setup_packet', 'packet_is_accepted_only_from_the_session_held_of_its_sender': 'data_is_accepted_without_a_setup_packet', 'no_packet_from_an_older_session_of_the_sender': 'data_is_accepted_without_a_setup_packet',
                'packet_is_accepted_at_most_once': 'a_data_packet_is_accepted_again'}),
    'take_cstate': (('n = boot(d)', OLD_SESS % 'n != boot(d)'),
                    (SUPERIOR['take_cstate'], NOT_HELD % '!(exists H. host(known(d), H) & peer(d, H, m))'),
                    ('(forall H, X. host(known(d), H) & taken(d, n, H, X) -> le_s(X, m))',
                     OLD_PEER % '(exists H, X. host(known(d), H) & ann_taken(d, n, H, X) & !le_s(X, m))'),
                    ('!(has_l(d) & l_num(l) = held_l(d))', '(new(dup) <-> dup | has_l(d) & l_num(l) = held_l(d))'),
                    {'accepted_packet_is_of_the_current_session_of_the_receiver': 'a_certificate_packet_for_another_session_is_taken', 'packet_is_accepted_only_from_the_session_held_of_its_sender': 'a_certificate_is_taken_from_any_session',
                     'no_packet_from_an_older_session_of_the_sender': 'a_certificate_is_taken_from_an_older_session_of_the_host', 'packet_is_accepted_at_most_once': 'the_held_certificate_is_taken_again_in_the_session'}),
    # the content has no number of its own: at most once by the sequence number under the key
    'take_unavailable': (('n = boot(d)', OLD_SESS % 'n != boot(d)'),
                         ('peer(d, h, m)', NOT_HELD % '!peer(d, h, m)'),
                         ('(forall X. taken(d, n, h, X) -> le_s(X, m))',
                          OLD_PEER % '(exists X. ann_taken(d, n, h, X) & !le_s(X, m))'),
                         ('!le_n(p, unav_top(key_of(h, m, d, n)))', '(new(dup) <-> dup | unav_num(key_of(h, m, d, n), p))'),
                         {'accepted_packet_is_of_the_current_session_of_the_receiver': 'update_unavailable_for_another_session_is_taken', 'packet_is_accepted_only_from_the_session_held_of_its_sender': 'update_unavailable_is_taken_from_any_session',
                          'no_packet_from_an_older_session_of_the_sender': 'update_unavailable_is_taken_from_an_older_session',
                          'packet_is_accepted_at_most_once': 'update_unavailable_is_taken_twice'}),
}
TAKEN_CELLS = {'acc_setup', 'acc_d', 'acc_state', 'unav_taken'}

# ---------- one key, one sequence number, one packet ----------
# step that makes a packet: the key of its direction (sender, its session, receiver, the session of the receiver),
# and the mutant that removes the condition (for the alarms of bus_mutants.py). The step holds the condition that
# the sequence number is above the last one sealed with the key, keeps the number, and raises the flag, which reads
# the ghost `sealed` and not the cell `last_n` the condition reads, so a step that forgot to keep the number raises it.
SEALED_FLAG = 'sealed_twice'
SEALED_PROPERTY = 'no_two_packets_are_sealed_with_one_key_and_sequence_number'
TRANSFER_KEY = ('k_from(k)', 'k_ss(k)', 'k_to(k)', 'k_rs(k)')
HOST_KEY = ('h', 'boot(h)', 'd', 'n')
SEAL = {'setup': (TRANSFER_KEY, 'a_setup_packet_is_sealed_under_a_number_used'),
        'send': (TRANSFER_KEY, 'a_data_packet_is_sealed_under_a_number_used'),
        'host_send_state': (HOST_KEY, 'a_certificate_packet_is_sealed_under_a_number_used'),
        'host_unavailable': (HOST_KEY, 'update_unavailable_is_sealed_under_a_number_used'),
        'host_send_evidence': (HOST_KEY, 'an_evidence_packet_is_sealed_under_a_number_used')}
# the cells a step writes when it makes a packet
MADE_CELLS = {'net_setup', 'net_d', 'net_dl', 'hstate_packet', 'hunav_sent', 'hev_sent'}
SEAL_LINES = ('!le_n(p, last_n(key_of(%s, %s, %s, %s)))',
              '(new(last_n(C)) = if C = key_of(%s, %s, %s, %s) then p else last_n(C))',
              '(new(sealed(C, P)) <-> sealed(C, P) | C = key_of(%s, %s, %s, %s) & P = p)',
              '(new(' + SEALED_FLAG + ') <-> ' + SEALED_FLAG + ' | sealed(key_of(%s, %s, %s, %s), p))')

# ---------- goal 8 ----------
# receiver, sender, kind: 'peer' (evidence and revocation), 'superior' (evidence only: no revocation), 'bootstrap'
# (evidence only, as a guard)
FROM = {'take_announce': ('d', 'f', 'peer'), 'take_announce_again': ('d', 'f', 'peer'),
        'take_answer': ('d', 'f', 'peer'), 'recv_setup': ('k_to(k)', 'k_from(k)', 'peer'),
        'recv_d': ('k_to(k)', 'k_from(k)', 'peer'), 'take_cstate': ('d', 'H', 'superior'),
        'take_unavailable': ('d', 'h', 'superior'), 'bootstrap': ('d', 'h', 'bootstrap')}
FROM_FLAG = {'take_cstate': '(new(from_copied) <-> from_copied | (exists H. host(known(d), H) & copied(d, H)))'}
# sender, receiver, kind: 'peer' (evidence and revocation), 'host' (its own evidence as a guard, no revocation),
# 'answer' (an announcement sent back, no packet: neither; it goes back only to a session the sender holds, and a
# device holds no session of a device of whose key it holds evidence that it is copied, format 7.3)
TO = {'setup': ('k_from(k)', 'k_to(k)', 'peer'), 'send': ('k_from(k)', 'k_to(k)', 'peer'),
      'answer': ('m', 'f', 'answer'), 'host_send_state': ('h', 'd', 'host'), 'host_unavailable': ('h', 'd', 'host'),
      'host_send_evidence': ('h', 'd', 'host'), 'bootstrap': ('h', 'd', 'host')}


def atoms(body):
    """The conjuncts of a step, split at every top-level '&'."""
    out = []
    for chunk in body.split(' &\n'):
        depth, cur = 0, ''
        parts = re.split(r'( & |[()])', chunk.strip())
        for p in parts:
            if p == '(':
                depth += 1
            elif p == ')':
                depth -= 1
            if p == ' & ' and depth == 0:
                out.append(cur.strip()); cur = ''
            else:
                cur += p
        out.append(cur.strip())
    return [a for a in out if a]


def check(src):
    errors = []
    steps = {m.group(1): (m.group(3), atoms(m.group(4))) for m in STEP.finditer(src)}
    mods = {s: {c.strip() for c in m.split(',')} for s, (m, _) in steps.items()}

    def need(st, a, why):
        if st not in steps:
            errors.append('%s: no step %s' % (why, st))
        elif a not in steps[st][1]:
            errors.append('%s: step %s lacks %s' % (why, st, a))

    # subordination
    for st, want in GUARD.items():
        if st not in steps:
            errors.append('subordination: no step %s' % st)
            continue
        guard = [a for a in steps[st][1] if not a.startswith('(new(')]
        for a in sorted(set(guard) - set(want)):
            errors.append('subordination: %s holds %s, which is no condition of a current signature, the pipe, '
                          'the numbers or the device itself' % (st, a))
        for a in sorted(set(want) - set(guard)):
            errors.append('subordination: %s lacks %s' % (st, a))
    for c, allowed in TAKES.items():
        writers = {st for st in steps if c in mods[st]}
        for st in sorted(writers - allowed):
            errors.append('subordination: step %s writes %s, which only %s may write' % (st, c, ', '.join(sorted(allowed))))
        for st in sorted(allowed - writers):
            errors.append('subordination: step %s does not write %s' % (st, c))
    for st, a in SUPERIOR.items():
        need(st, a, 'subordination')
    # membership
    for st, a in MEMBERSHIP.items():
        need(st, a, 'membership')
    for st in MEMBER_EXCEPTIONS:
        if st not in steps:
            errors.append('membership: the exception %s is no step' % st)
    for st in steps:
        if st in bus_flags.NO_ACTOR:
            continue
        if mods[st] & PACKET_CELLS and st not in MEMBERSHIP and st not in MEMBER_EXCEPTIONS:
            errors.append('membership: step %s makes or takes a packet and is not in the table' % st)
    # the host after the group closure: the steps it takes exist, and the step that sends the update unavailable
    # packet holds the guard that lets it
    for st in BRINGING:
        if st not in steps:
            errors.append('membership: the step %s of the host after the group closure is no step' % st)
    for st, a in CLOSING_GUARD.items():
        need(st, a, 'membership')
    # pipe
    for st, (rs, ss, pipe, once, _) in PIPE.items():
        for g, f in (rs, ss, pipe, once):
            need(st, g, 'pipe')
            need(st, f, 'pipe')
    for st in steps:
        if mods[st] & TAKEN_CELLS and st not in PIPE:
            errors.append('pipe: step %s takes a packet and is not in the table' % st)
    for st, (number, kept, ghosts) in ONLY_ITS_NUMBER.items():
        need(st, kept, 'pipe')
        for c in sorted(mods[st] - {number} - ghosts if st in mods else ()):
            errors.append('pipe: step %s changes %s, though its packet changes nothing but the number taken' % (st, c))
    # one key, one sequence number, one packet
    for st, (key, _) in SEAL.items():
        for a in SEAL_LINES:
            need(st, a % key, 'sequence number')
    for st in steps:
        if st in bus_flags.NO_ACTOR:
            continue
        if mods[st] & MADE_CELLS and st not in SEAL:
            errors.append('sequence number: step %s makes a packet and is not in the table' % st)
        if SEALED_FLAG in mods[st] and st not in SEAL:
            errors.append('sequence number: step %s raises %s and is not in the table' % (st, SEALED_FLAG))
    # goal 8
    for st, (r, x, kind) in FROM.items():
        need(st, FROM_FLAG.get(st, '(new(from_copied) <-> from_copied | copied(%s, %s))' % (r, x)), 'goal 8')
        marks = [a for a in steps.get(st, ('', []))[1] if 'marked(' in a]
        if kind == 'peer':
            need(st, '!marked(%s, %s)' % (r, x), 'goal 8')
            need(st, '(new(mark_used) <-> mark_used | marked(%s, %s))' % (r, x), 'goal 8')
        elif kind == 'bootstrap':
            need(st, '!copied(%s, %s)' % (r, x), 'goal 8')
        if kind != 'peer' and [a for a in marks if 'marked(%s, ' % r in a]:
            errors.append('goal 8: step %s checks a key revocation on what its superior signs or on the host that bootstraps it'
                          % st)
    for st, (s, x, kind) in TO.items():
        if kind == 'answer' and [a for a in steps.get(st, ('', []))[1] if 'marked(' in a]:
            errors.append('goal 8: step %s checks a key revocation on an announcement it sends back' % st)
        if kind == 'peer':
            need(st, '!marked(%s, %s)' % (s, x), 'goal 8')
            need(st, '(new(mark_used) <-> mark_used | marked(%s, %s))' % (s, x), 'goal 8')
            need(st, '(new(to_copied) <-> to_copied | copied(%s, %s))' % (s, x), 'goal 8')
        if kind == 'answer':
            need(st, 'peer(%s, %s, s)' % (s, x), 'goal 8')
        if kind == 'host':
            need(st, '!copied(%s, %s)' % (s, x), 'goal 8')
            need(st, '(new(to_copied) <-> to_copied | copied(%s, %s))' % (s, x), 'goal 8')
            if [a for a in steps.get(st, ('', []))[1] if a.startswith('!marked(%s, ' % s)]:
                errors.append('goal 8: the host checks a key revocation in step %s: it holds its own evidence' % st)
    for st, (_, body) in steps.items():
        if any('marked(' in a for a in body) and st not in FROM and st not in TO:
            errors.append('goal 8: step %s checks a key revocation and is not in the table' % st)
        if any(a.startswith('(new(from_copied)') for a in body) and st not in FROM:
            errors.append('goal 8: step %s raises from_copied and is not in the table' % st)
        if any(a.startswith('(new(to_copied)') for a in body) and st not in TO:
            errors.append('goal 8: step %s raises to_copied and is not in the table' % st)
    return errors


def main(argv):
    path = argv[0] if argv else 'bus.pyv'
    errors = check(open(path).read())
    for e in errors:
        print('bus_axioms: ' + e)
    if errors:
        return 1
    print('bus_axioms: subordination, membership (with the host after the group closure), pipe, the sequence numbers '
          'and goal 8 hold in every step the tables name, and no other step does what they cover')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
