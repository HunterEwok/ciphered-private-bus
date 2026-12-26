# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Puts one question about a proof to Z3 under several random seeds beside each other.

usage: python3 bus_seeds.py FOLDER PLACES NAME VERIFY...

VERIFY is a `verify` command of mypyvy. It is started with the seeds 0 and 1 at once. While there is no
answer, two more seeds are asked beside them, each time the newest attempts have run for ten seconds,
up to eight attempts at once. An attempt is stopped after forty seconds, and the next eight seeds are
given twice the time in each respect, and so on without an end. So a question that has an answer in a
second under some seed soon meets such a seed, and one that is answered surely but slowly is not cut off
when the next seeds begin. Each attempt waits for one of the PLACES in FOLDER (`bus_slot.py`), and only
the time it runs is counted.

The first attempt that answers ends the question: `seed N`, the seed of that attempt, is printed, then its
output, and the others are stopped. An answer under any seed is an answer: a completed proof is a proof, and
a state that breaks a property is such a state. An attempt that is stopped, or in which Z3 ends with
"unknown", is no answer and never counts as one. The question is asked on until it has an answer, and a
line on the standard error names it, by NAME, each time eight more seeds have given none.
"""
import os
import signal
import subprocess
import sys
import tempfile
import time

SEEDS_TOGETHER = 2
ATTEMPTS_AT_ONCE = 8
FIRST_PAUSE = 10        # seconds the newest attempts run before more are started
PAUSES_TO_LIMIT = 4     # an attempt is stopped after so many pauses
LOOK_SECONDS = 0.1
VERIFY = 'verify'
NO_ANSWER = 'Solver.check: encountered unknown'
PLACE_PROGRAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bus_slot.py')


class Attempt:
    def __init__(self, folder, places, command, seed, notes):
        self.seed = seed
        self.pause = FIRST_PAUSE * 2 ** (seed // ATTEMPTS_AT_ONCE)
        self.waited = os.path.join(notes, str(seed))
        self.out, self.began = tempfile.TemporaryFile(), None
        options = command.index(VERIFY) + 1
        self.proc = subprocess.Popen([sys.executable, PLACE_PROGRAM, folder, places, *command[:options],
                                      '--seed', str(seed), *command[options:]],
                                     stdout=self.out, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, WAITED=self.waited))

    def seconds(self):
        """The seconds it has run; None while it waits for a place, which `bus_slot.py` ends by writing WAITED."""
        if self.began is None and os.path.exists(self.waited):
            self.began = time.monotonic()
        return None if self.began is None else time.monotonic() - self.began

    def runs_for(self, pauses):
        seconds = self.seconds()
        return seconds is not None and seconds >= pauses * self.pause

    def output(self):
        self.out.seek(0)
        return self.out.read().decode('utf-8', 'replace')

    def stop(self):
        self.proc.kill()   # `bus_slot.py` becomes the solver, so this is the solver itself
        self.proc.wait()
        self.out.close()


def ask(folder, places, name, command, notes):
    """The seed that answered first and what the solver printed under it."""
    under_way, seed, began = [], 0, time.monotonic()
    try:
        while True:
            for attempt in list(under_way):
                if attempt.proc.poll() is not None:
                    said = attempt.output()
                    if NO_ANSWER not in said:
                        return attempt.seed, said
                elif not attempt.runs_for(PAUSES_TO_LIMIT):
                    continue
                attempt.stop()
                under_way.remove(attempt)
            if (len(under_way) <= ATTEMPTS_AT_ONCE - SEEDS_TOGETHER
                    and all(attempt.runs_for(1) for attempt in under_way[-SEEDS_TOGETHER:])):
                if seed and seed % ATTEMPTS_AT_ONCE == 0:
                    print('open  %s: no answer of Z3 under %d seeds in %d s, asked on under new ones'
                          % (name, seed, time.monotonic() - began), file=sys.stderr, flush=True)
                for _ in range(SEEDS_TOGETHER):
                    under_way.append(Attempt(folder, places, command, seed, notes))
                    seed += 1
            time.sleep(LOOK_SECONDS)
    finally:
        for attempt in under_way:
            attempt.stop()


def main():
    if len(sys.argv) < 5 or VERIFY not in sys.argv[4:]:
        sys.exit('usage: bus_seeds.py FOLDER PLACES NAME VERIFY...')
    folder, places, name, command = *sys.argv[1:4], sys.argv[4:]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))
    with tempfile.TemporaryDirectory() as notes:
        seed, said = ask(folder, places, name, command, notes)
    print('seed %d' % seed)
    sys.stdout.write(said)


if __name__ == '__main__':
    main()
