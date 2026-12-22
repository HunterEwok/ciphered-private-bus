# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Prints a run the solver found so that it can be read: the start, and then what each step changes.

usage: python3 bus_show.py PREFIX < the output of `mypyvy trace`

mypyvy prints a run it finds as whole states, one after another. Here the first state is printed as it
is and, for every later one, the step that leads to it with the cells that differ: a relation that holds
from now on, one that holds no longer (`no longer`), and the new value of a function or a constant. Of a
relation only the elements it holds of are printed. PREFIX goes in front of every line, so that the lines
of several checks that end together can be told apart; each line is written at once.
Exit status: 0 a run was printed, 1 the output holds no run.
"""
import re
import sys

WORLD, STATE = 'world', 'state'


def read(lines):
    """The lines that hold in every state, and the states: each the name of the step to it and its cells."""
    world, states, part, step = [], [], None, None
    for line in lines:
        text = line.strip()
        if text in ('universes:', 'immutable:'):
            part = WORLD
        elif re.fullmatch(r'transition \w+', text):
            step = text.split()[1]
        elif re.fullmatch(r'state \d+:', text):
            part = STATE
            states.append((step, {}))
            step = None
        elif text.startswith('error') or 'trace declared' in text:
            break
        elif text and part == WORLD:
            world.append(text)
        elif text and part == STATE:
            cell, equals, value = text.partition(' = ')
            states[-1][1][cell] = value if equals else None
    return world, states


def line_of(cell, value):
    return cell if value is None else '%s = %s' % (cell, value)


def show(world, states):
    yield 'in every state: ' + '; '.join(world)
    _, before = states[0]
    yield 'start: ' + '; '.join(line_of(*item) for item in before.items())
    for number, (step, after) in enumerate(states[1:], start=1):
        changes = [line_of(cell, value) for cell, value in after.items()
                   if cell not in before or before[cell] != value]
        changes += ['no longer ' + cell for cell in before if cell not in after]
        yield 'step %d, %s: %s' % (number, step or 'not named', '; '.join(changes) or 'nothing changes')
        before = after


def main():
    prefix = sys.argv[1]
    world, states = read(sys.stdin)
    if not states:
        return 1
    sys.stdout.reconfigure(line_buffering=True)
    for line in show(world, states):
        print(prefix + line)
    return 0


if __name__ == '__main__':
    sys.exit(main())
