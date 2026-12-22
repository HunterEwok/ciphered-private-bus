# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Runs one solver when one of the places for solvers is free.

usage: python3 bus_slot.py FOLDER PLACES COMMAND...

A place is a file in FOLDER, taken by a lock on it. The program waits until one of the PLACES files is
free, takes its lock and becomes COMMAND, which keeps the lock until it ends, however it ends: the
system releases the lock of a program that was stopped. So no more than PLACES solvers run at the same
time, whatever checks they serve. A command waits here before it starts, so a time limit that is part of
it counts only the time it runs.
If WAITED names a file, the seconds spent waiting are added to it as a line.
"""
import fcntl
import os
import random
import sys
import time

PAUSE_SECONDS = 0.1


def take(folder, places):
    order = list(range(places))
    while True:
        random.shuffle(order)
        for number in order:
            place = os.open(os.path.join(folder, str(number)), os.O_RDWR | os.O_CREAT)
            try:
                fcntl.flock(place, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(place)
                continue
            os.set_inheritable(place, True)
            return
        time.sleep(PAUSE_SECONDS)


def main():
    folder, places, command = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
    if places < 1 or not command:
        sys.exit('usage: bus_slot.py FOLDER PLACES COMMAND...')
    began = time.time()
    take(folder, places)
    if os.environ.get('WAITED'):
        with open(os.environ['WAITED'], 'a') as waited:
            waited.write('%.1f\n' % (time.time() - began))
    os.execvp(command[0], command)


if __name__ == '__main__':
    main()
