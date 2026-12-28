#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Every single removal in bus.pyv: for each step of the bus that is not a step of the adversary, one variant per
condition of the step (the condition removed) and one per memory cell the step changes (the cell left as it was).
Ghost cells and the cells of the network are not varied.
For a removal that bus_sweep_expected.txt lists as "again X" one more file is written, <step>__<tag>.again.pyv: the
model with the condition turned round in that step, X denied, and a flag the step raises, with the property that
the flag is never raised.
usage: python3 bus_sweep.py <out-dir>   (writes <step>__<tag>.pyv and .txt, prints the names)"""
import re, sys
src = open('bus.pyv').read()
AGAIN = dict(m.groups() for m in re.finditer(r'^(\w+) again (.+)$', open('bus_sweep_expected.txt').read(), re.M))
GHOST = {'max_known','sent_setup','sent_d','sent_d_len','acc_setup','acc_d','acc_d_len','dup','old_sess','old_state','used_s','net_setup','net_d',
         'state_packet','hstate_packet','hstate','l_legit','ever_l','announced','issued','bad','gone',
         'net_dl','sent_end','acc_end','acc_plain','adopted','old_peer','late_to',
         'updated','upd_suite','own_upd','own_closed','moved','left','ended','acted','stop_used','close_used','closed_from',
         'bootstrapped','base_l','signed','answered','own_raised','evidence','from_copied','to_copied','susp_used','unready',
         'ever_copied','ref_taken','below_threshold','unavail','hunav_sent','hunav_for','unav_taken','unav_num','beyond_window','unav_off','unav_not_host','rm_by','hev_sent','ev_other',
         'mark_used','begun_on','updated_on','held_host','other_host_taken','host_used','hunav_low','first_l','acc_state','substituted','ann_taken','not_held','other_epoch','back_state','host_revoked','host_suspended',
         'sealed','sealed_twice','own_ann','forged','count_twice','own_issued','adv_conf','took_key','key_on',
         'answer_made','made_twice','had_keys','announcement_due','answer_due','answer_to_host_due','cut_off','mark_seen'}
def split_top(s):
    out, depth, cur = [], 0, ''
    for ch in s:
        if ch == '(': depth += 1
        if ch == ')': depth -= 1
        if ch == '&' and depth == 0:
            out.append(cur.strip()); cur = ''
        else: cur += ch
    out.append(cur.strip()); return out
def lead(c):   # the cell a conjunct sets, if it begins with one: a ghost cell is kept as the step sets it, read
               # from the memory the variant keeps
    m = re.match(r'\(?new\((\w+)', c)
    return m.group(1) if m else None
names = []
for m in re.finditer(r'^transition (\w+)\((.*?)\)\n  modifies (.*?)\n((?:  .*\n)+)', src, re.M):
    name, params, mods, body = m.groups()
    if name.startswith('adv_') or name == 'compromise': continue
    conj = split_top(body)
    mods = [x.strip() for x in mods.split(',')]
    def emit(tag, cs, ms):
        t = src[:m.start()] + 'transition %s(%s)\n  modifies %s\n  %s\n' % (name, params, ', '.join(ms), ' &\n  '.join(cs)) + src[m.end():]
        fn = '%s__%s' % (name, tag)
        open(sys.argv[1] + '/' + fn + '.pyv', 'w').write(t); names.append(fn)
    gi = 0
    for i, c in enumerate(conj):
        if 'new(' in c: continue
        gi += 1
        rest = conj[:i] + conj[i+1:]
        open('%s/%s__g%d.txt' % (sys.argv[1], name, gi), 'w').write('%s has not the condition %s\n' % (name, ' '.join(c.split())))
        emit('g%d' % gi, rest, mods)
        x = AGAIN.get('%s__g%d' % (name, gi))
        if x:
            cs = rest + ['!(%s)' % c, '!(%s)' % x, 'new(sw_again)']
            open('%s/%s__g%d.again.pyv' % (sys.argv[1], name, gi), 'w').write(
                src[:m.start()] + 'mutable relation sw_again()\ninit !sw_again\nsafety [sw_again_never] !sw_again\n'
                + 'transition %s(%s)\n  modifies %s\n  %s\n' % (name, params, ', '.join(mods + ['sw_again']), ' &\n  '.join(cs))
                + src[m.end():])
    for x in mods:
        if x in GHOST: continue
        rest = [re.sub(r'new\((%s\([^()]*\))\)' % x, r'\1', c) if lead(c) in GHOST else c
                for c in conj if not re.search(r'new\(%s[(),= ]' % x, c) or lead(c) in GHOST]
        if len(rest) == len(conj) or not any('new(' in c for c in rest): continue
        open('%s/%s__u_%s.txt' % (sys.argv[1], name, x), 'w').write('%s leaves %s as it was\n' % (name, x))
        emit('u_' + x, rest, [y for y in mods if y != x])
print('\n'.join(names))
