# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Asks of the other solver every question on a run and on a breakage that one solver has answered.

usage: TRACE=COMMAND VERIFY=COMMAND python3 bus_other.py FOLDER PLACES CVC4_FOLDER FULL_FOLDER [TIMES_FILE]

check_bus.sh takes the first answer of Z3 and CVC4 on a run (checks 2 and 3), on a step no run names
(check 4) and on a breakage (checks 3, 5 and 6), and writes each answer it takes as a line of
FOLDER/asked: the check, the solver, the kind of question (`trace` or `verify`), the answer and the
question itself, with tabs between them. The answers are `found` and `absent` for a run, `lost` and
`kept` for the proof of a property. This program then puts each question to the solver whose answer was
not taken, PLACES solvers at a time, so that every such question is answered by each of the two by
itself. It starts from nothing: the solver is told neither the first answer nor that there is one.

No question has a limit. A solver that has not answered is stopped after a while and asked anew, with
twice the time and, for Z3, another seed, so a question it needs long for leaves its place to the others
between two attempts. The first attempts go in the order of the seconds the check took, the longest
first. Every minute the check says how many questions are still open and names those open for longest, each
with its solver and the minutes. At the end, or when stopped by hand, a table counts the questions both solvers confirm and names those that
have no second answer and those on which the two differ.

The lines of the failures are written to FOLDER/other.fail as well. FULL_FOLDER gets the names of all
questions not asked yet (`not_asked.txt`) and each run that is found. TIMES_FILE keeps the seconds of each
question. Exit status: 0 both solvers gave the same answer on every question, 1 they did not, 130 it was
stopped by hand.
"""
import collections
import heapq
import itertools
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time

import bus_show

Z3, CVC4 = 'z3', 'cvc4'
OTHER_SOLVER = {Z3: CVC4, CVC4: Z3}
# the checks whose questions are asked, by their first word, and the part of the table they are counted in
FORBIDDEN, REACHABLE, BREAKAGES = 'forbidden runs', 'reachable runs and steps', 'breakages'
PART_OF_CHECK = {'reachable': REACHABLE, 'fire': REACHABLE, 'impossible': FORBIDDEN, 'unguarded': BREAKAGES,
                 'removal': BREAKAGES, 'harm': BREAKAGES, 'alarm': BREAKAGES, 'single': BREAKAGES}
TRACE = 'trace'
FOUND, ABSENT, LOST, KEPT = 'found', 'absent', 'lost', 'kept'
# Z3 is asked as check_bus.sh asks it: four seeds briefly, the same seeds longer, then a new seed each time
Z3_SEEDS, Z3_LIMITS = 4, (20, 120)
FIRST_LIMIT = {Z3: 240, CVC4: 120}   # the seconds of the attempt from which on each has twice the time of the last
UNKNOWN_ENDS = 8                     # Z3 has no answer once it has ended by itself without one under so many seeds
ALIVE_SECONDS, PAUSE_SECONDS, MINUTE = 60, 0.1, 60
NAMED_WHILE_WAITING = 5              # of the open questions, those named every minute
STOPPED_BY_HAND = 130

Taken = collections.namedtuple('Taken', 'check solver kind answer question')


class Question:
    def __init__(self, kind, text, taken, seconds):
        self.kind, self.text, self.checks = kind, text, sorted({answer.check for answer in taken})
        self.said = {answer.solver: answer.answer for answer in taken}
        self.twofold = len({(answer.solver, answer.answer) for answer in taken}) > len(self.said)
        self.solver = OTHER_SOLVER[taken[0].solver] if len(self.said) == 1 else None
        self.seconds = seconds       # of the longest check that asks it
        self.attempts, self.unknown_ends, self.spent, self.since, self.ended = 0, 0, 0.0, None, False
        self.output = ''
        self.part = PART_OF_CHECK[self.checks[0].split()[0]]

    def name(self):
        return '%s [%s]' % (self.checks[0], '/'.join(sorted(set(self.said.values()))))

    def differs(self):
        return self.twofold or len(set(self.said.values())) > 1

    def confirmed(self):
        return len(self.said) == len(OTHER_SOLVER) and not self.differs()

    def attempt(self):
        """The limit in seconds and the seed of the next attempt."""
        n = self.attempts
        if self.solver == Z3:
            if n < Z3_SEEDS * len(Z3_LIMITS):
                return Z3_LIMITS[n // Z3_SEEDS], n % Z3_SEEDS
            n -= Z3_SEEDS * len(Z3_LIMITS)
            return FIRST_LIMIT[Z3] * 2 ** n, Z3_SEEDS + n
        return FIRST_LIMIT[CVC4] * 2 ** n, None

    def answer_in(self, output):
        """The answer a solver printed, or None: the words of mypyvy, read as check_bus.sh reads them."""
        if self.kind == TRACE:
            if 'trace declared sat but was unsat' in output:
                return ABSENT
            if 'trace declared unsat but was sat' in output:
                return FOUND
            if 'checked 1 traces and found 0 errors' in output:
                with open(self.text.split()[-1]) as run:
                    return ABSENT if re.search(r'^unsat trace', run.read(), re.M) else FOUND
            return None
        if 'Solver.check: encountered unknown' in output:
            return None
        if 'is not preserved' in output:
            return LOST
        return KEPT if output.rstrip().endswith('all ok!') else None


def lines_of(path):
    if not os.path.exists(path):
        return []
    with open(path) as lines:
        return lines.read().splitlines()


def seconds_of_checks(folder):
    spent = {}
    for line in lines_of(os.path.join(folder, 'times.out')):
        seconds, check = line.split(' ', 1)
        spent[check] = int(seconds)
    return spent


def questions(folder, spent):
    by_check = collections.defaultdict(list)
    for line in lines_of(os.path.join(folder, 'asked')):
        taken = Taken(*line.split('\t'))
        if taken.check.split()[0] in PART_OF_CHECK:
            by_check[taken.check].append(taken)
    by_question = collections.defaultdict(list)
    for check, taken in by_check.items():
        # a single removal is asked property by property until one is lost: that one is what the check rests on
        lost = [answer for answer in taken if answer.answer == LOST]
        for answer in lost[:1] if lost and check.startswith('single ') else taken:
            by_question[answer.kind, answer.question].append(answer)
    return [Question(kind, text, taken, max(spent.get(answer.check, 0) for answer in taken))
            for (kind, text), taken in by_question.items()]


def without_question(everything, spent):
    """The checks that ended and left no question here: one that has no answer at all, or a fault of the check.
    A step that is taken in a run found (`fire`) asks nothing."""
    asking = {check for question in everything for check in question.checks}
    return sorted(check for check in spent if check.split()[0] in PART_OF_CHECK and check not in asking
                  and not check.startswith('fire '))


def start(question, cvc4_folder):
    limit, seed = question.attempt()
    command = shlex.split(os.environ[question.kind.upper()])
    environment = dict(os.environ)
    if question.solver == CVC4:
        command.append('--cvc4')
        environment['PATH'] = cvc4_folder + os.pathsep + environment['PATH']
    else:
        command += ['--seed', str(seed)]
    out = tempfile.TemporaryFile()
    # a session of its own, so that the solver and the programs it starts are stopped together
    proc = subprocess.Popen(command + question.text.split(), stdout=out, stderr=subprocess.STDOUT,
                            env=environment, start_new_session=True)
    question.attempts += 1
    now = time.time()
    question.since = question.since or now
    return proc, out, now, now + limit


def stop(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    proc.wait()


def ended(question, output):
    """Takes what a solver printed when it ended by itself; says whether the question is done with."""
    answer = question.answer_in(output)
    if answer:
        question.said[question.solver], question.output = answer, output
        return True
    question.unknown_ends += 1
    question.ended = question.solver == CVC4 or question.unknown_ends == UNKNOWN_ENDS
    return question.ended


def minutes(question):
    return '%s %s, %d min' % (question.solver, question.name(), (time.time() - question.since) // MINUTE)


def ask_all(asked, places, cvc4_folder):
    order = itertools.count()
    waiting = [(question.attempt()[0], -question.seconds, next(order), question) for question in asked]
    heapq.heapify(waiting)
    under_way, done, alive = {}, 0, time.time() + ALIVE_SECONDS
    try:
        while waiting or under_way:
            while waiting and len(under_way) < places:
                question = heapq.heappop(waiting)[-1]
                under_way[question] = start(question, cvc4_folder)
            time.sleep(PAUSE_SECONDS)
            now = time.time()
            for question, (proc, out, began, until) in list(under_way.items()):
                over = proc.poll() is not None
                if not over and now < until:
                    continue
                stop(proc)
                question.spent += now - began
                del under_way[question]
                out.seek(0)
                if over and ended(question, out.read().decode('utf-8', 'replace')):
                    done += 1
                else:
                    heapq.heappush(waiting, (question.attempt()[0], -question.seconds, next(order), question))
                out.close()
            if now >= alive:
                alive = now + ALIVE_SECONDS
                still = [question for question in asked if question.since and now - question.since >= MINUTE
                         and len(question.said) == 1 and not question.ended]
                still.sort(key=lambda question: question.since)
                more = len(still) - NAMED_WHILE_WAITING
                print('alive %d of %d questions answered by the other solver; open for a minute or more: %d%s'
                      % (done, len(asked), len(still), ', %d of them not named here' % more if more > 0 else ''))
                for question in still[:NAMED_WHILE_WAITING]:
                    print('alive   ' + minutes(question))
    finally:
        for question, (proc, _, began, _) in under_way.items():
            stop(proc)
            question.spent += time.time() - began


def table(everything, full_folder):
    """Prints the table; the lines of the failures."""
    failures, never_asked = [], os.path.join(full_folder, 'not_asked.txt')
    for part in (REACHABLE, FORBIDDEN, BREAKAGES):
        those = [question for question in everything if question.part == part]
        open_ones = [question for question in those if len(question.said) == 1]
        print('both  %s: %d questions, confirmed by both solvers %d, without a second answer %d, different answers %d'
              % (part, len(those), sum(question.confirmed() for question in those), len(open_ones),
                 sum(question.differs() for question in those)))
        not_asked = [question for question in open_ones if not question.since]
        if not_asked:
            with open(never_asked, 'a') as names:
                names.writelines('%s %s\n' % (question.solver, question.name()) for question in not_asked)
            print('both  not asked yet: %d, named in %s' % (len(not_asked), never_asked))
        for question in sorted(open_ones, key=lambda one: -one.spent):
            why = 'ended without an answer' if question.ended else 'no answer yet' if question.since else 'not asked yet'
            if question.since:
                print('both  no second answer: %s %s: %s, %d s in %d attempts'
                      % (question.solver, question.name(), why, question.spent, question.attempts))
            failures.append('FAIL second answer of %s on %s: %s' % (question.solver, question.name(), why))
    for question in everything:
        if question.differs():
            said = ', '.join('%s says %s' % pair for pair in sorted(question.said.items()))
            failures.append('FAIL the two solvers differ on %s: %s' % ('; '.join(question.checks), said))
            if FOUND in question.said.values() and question.output:
                name = question.checks[0].split()[-1]
                path = os.path.join(full_folder, 'run_%s_%s.txt' % (name, question.solver))
                for line in bus_show.printed('found run %s, ' % name, question.output, path):
                    print(line)
    return failures


def main():
    folder, places, cvc4_folder, full_folder = sys.argv[1], int(sys.argv[2]), *sys.argv[3:5]
    sys.stdout.reconfigure(line_buffering=True)
    spent = seconds_of_checks(folder)
    everything = questions(folder, spent)
    asked = [question for question in everything if question.solver]
    print('second answers: %d questions, %d of them for CVC4 and %d for Z3, %d solvers at a time'
          % (len(asked), sum(question.solver == CVC4 for question in asked),
             sum(question.solver == Z3 for question in asked), places))
    for by_hand in (signal.SIGINT, signal.SIGTERM):
        signal.signal(by_hand, signal.default_int_handler)
    stopped = False
    try:
        ask_all(asked, places, cvc4_folder)
    except KeyboardInterrupt:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        stopped = True
        print('stopped by hand before every question had its second answer')
    failures = table(everything, full_folder)
    failures += ['FAIL no answer of the first solver to compare on ' + check
                 for check in without_question(everything, spent)]
    if len(sys.argv) > 5:
        with open(sys.argv[5], 'w') as times:
            for question in sorted(asked, key=lambda one: -one.spent):
                times.write('%d %s %s %s\n' % (question.spent, question.solver, question.said.get(question.solver, '-'),
                                               question.name()))
    with open(os.path.join(folder, 'other.fail'), 'w') as failed:
        failed.writelines(line + '\n' for line in failures)
    if stopped:
        return STOPPED_BY_HAND
    return 1 if failures or not everything else 0


if __name__ == '__main__':
    sys.exit(main())
