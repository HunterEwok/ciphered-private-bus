# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Narrows the question on a run to a world of the size of the one a solver found the run in.

usage: python3 bus_world.py QUESTION < the output of `mypyvy trace`

mypyvy prints the world of a run it finds: the elements of each sort. A line of this output with their number is
added to the question as an axiom: each sort has at most so many elements. The program writes the narrowed question to
QUESTION.world and prints that name; if the output shows no run, it prints QUESTION.

The other solver is given the narrowed question (`bus_other.py`). A run it finds is a run of the model, since the axiom
only leaves worlds out, and it finds that run by itself: it is told the size of the world, and none of the steps'
arguments or values. If it shows that there is no such run in a world of that size, one of the two solvers is wrong, and
the check says so.
"""
import re
import sys

SORT, UNIVERSES = 'sort', 'universes:'
END_OF_WORLD = re.compile(r'immutable:|state \d+:')
AT_LEAST = 1        # no sort is empty; mypyvy prints none of its elements where the run speaks of none
RUN = re.compile(r'^(?:un)?sat trace\b', re.M)


def sizes(output):
    """The number of elements of each sort in the world printed, or nothing if none is."""
    found, sort, inside = {}, None, False
    for line in output.splitlines():
        words = line.split()
        if words == [UNIVERSES]:
            inside = True
        elif inside and END_OF_WORLD.fullmatch(line.strip()):
            break
        elif inside and words[:1] == [SORT]:
            sort = words[1]
            found[sort] = 0
        elif inside and words and sort:
            found[sort] += 1
    return found


def at_most(sort, number):
    names = ['only_%s_%d' % (sort, place) for place in range(max(number, AT_LEAST))]
    lines = ['immutable constant %s: %s' % (name, sort) for name in names]
    return '\n'.join(lines + ['axiom forall X:%s. %s' % (sort, ' | '.join('X = ' + name for name in names))])


def main():
    question = sys.argv[1]
    world = sizes(sys.stdin.read())
    if not world:
        print(question)
        return
    with open(question) as source:
        text = source.read()
    place = RUN.search(text).start()
    narrow = '\n'.join(at_most(*one) for one in world.items())
    with open(question + '.world', 'w') as narrowed:
        narrowed.write(text[:place] + narrow + '\n' + text[place:])
    print(question + '.world')


if __name__ == '__main__':
    main()
