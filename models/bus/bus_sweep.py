#!/usr/bin/env python3
"""Every single removal in bus.pyv: for each step of the bus that is not a step of the adversary, one variant per
condition of the step (the condition removed) and one per memory cell the step changes (the cell left as it was).
Ghost cells and the cells of the network are not varied.
usage: python3 bus_sweep.py <out-dir>   (writes <step>__<tag>.pyv and .txt, prints the names)"""
import re, sys
src = open('bus.pyv').read()
GHOST = {'max_known','s_legit','hrep_dec','ever_n','sent_g','sent_d','sent_d_len','acc_g','acc_g_der','acc_g_dec',
         'acc_d','acc_d_der','acc_d_dec','acc_d_len','dup','roll_r','roll_s','old_sess','old_state','used_s','net_g','net_d',
         'rep_list','hrep_list','l_legit','ever_l','hello','issued','bad','gone','sent_g_der','sent_g_dec','sent_d_der','sent_d_dec',
         'net_dl','sent_end','acc_end','acc_plain','adopted','has_peer','old_peer','late_to',
         'first_from','handed','same','hs','moved','left','ended','s_era','acted','spoke',
         'intro','got_l','base_l','early','evidence','from_copied','to_copied'}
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
        open('%s/%s__g%d.txt' % (sys.argv[1], name, gi), 'w').write(c + '\n')
        emit('g%d' % gi, rest, mods)
    for x in mods:
        if x in GHOST: continue
        rest = [re.sub(r'new\((%s\([^()]*\))\)' % x, r'\1', c) if lead(c) in GHOST else c
                for c in conj if not re.search(r'new\(%s[(),= ]' % x, c) or lead(c) in GHOST]
        if len(rest) == len(conj) or not any('new(' in c for c in rest): continue
        open('%s/%s__u_%s.txt' % (sys.argv[1], name, x), 'w').write('keeps %s unchanged\n' % x)
        emit('u_' + x, rest, [y for y in mods if y != x])
print('\n'.join(names))
