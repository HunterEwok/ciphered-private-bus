# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Keeps what check_bus.sh prints readable on a terminal: no line is longer than LINE_LIMIT characters.

usage: python3 bus_print.py FOLDER < the lines of the check

A longer line is printed without its middle, since its end says what came of the check, and is written
in full to FOLDER/lines.txt. The other scripts take the limits from here.
"""
import os
import signal
import sys

LINE_LIMIT = 230    # a program that puts the time in front of a line has ten characters more for it
RUN_LINES = 200     # of one run that is found
CUT = ' [...] '
LONG_LINES = 'lines.txt'


def fit(line):
    if len(line) <= LINE_LIMIT:
        return line
    end = (LINE_LIMIT - len(CUT)) // 3
    return line[:LINE_LIMIT - len(CUT) - end] + CUT + line[-end:]


def main():
    # stopped by hand, the check still prints its last lines; this program ends when they do
    for by_hand in (signal.SIGINT, signal.SIGTERM):
        signal.signal(by_hand, signal.SIG_IGN)
    path = os.path.join(sys.argv[1], LONG_LINES)
    sys.stdout.reconfigure(line_buffering=True)
    any_cut = False
    for line in sys.stdin:
        line = line.rstrip('\n')
        if len(line) > LINE_LIMIT:
            if not any_cut:
                print('a line longer than %d characters is printed without its middle; in full: %s'
                      % (LINE_LIMIT, path))
            any_cut = True
            with open(path, 'a') as full:
                full.write(line + '\n')
        print(fit(line))


if __name__ == '__main__':
    main()
