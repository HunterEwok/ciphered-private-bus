# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

r"""Asks of the other solver every question on a run and on a breakage that one solver has answered.

usage: TRACE=COMMAND VERIFY=COMMAND [EARLIER=TIMES_FILE] \
           python3 bus_other.py FOLDER PLACES CVC4_FOLDER FULL_FOLDER [TIMES_FILE]

check_bus.sh takes the first answer of Z3 and CVC4 on a run (checks 2 and 3), on a step no run names
(check 4) and on a breakage (checks 3, 5 and 6), and writes each answer it takes as a line of
FOLDER/asked: the check, the solver, the kind of question (`trace` or `verify`), the answer and the
question itself, with tabs between them. The answers are `found` and `absent` for a run, `lost` and
`kept` for the proof of a property. This program then puts each question to the solver whose answer was
not taken, PLACES solvers at a time, so that every such question is answered by each of the two by
itself. It starts from nothing: the solver is told neither the first answer nor that there is one. Only the
question on a run that was found has been narrowed to a world of the size it was found in (`bus_world.py`),
so the solver finds a run of its own there, or says that there is none, and then the two differ.

No question has a limit. Every question is asked once before any is asked again, those that took longest
first: by the seconds of an earlier check (EARLIER is the TIMES_FILE of one, and a question that had no
answer there goes before all others), or else by those its check took in this one. While questions wait for
a place, an attempt has a limit, short at first and longer each time the question is asked again. At its
limit an attempt goes on as long as no more than four fifths of the places are held by attempts past their
limits, the oldest of them first, so that a long question loses nothing of what its solver has done. Beyond
that the solver is stopped for a question that was given less time so far, and its own waits again.

Once no question waits, no attempt is stopped, and a free place goes to one more attempt on the question
that has fewest under way: the first of them to answer answers the question, and the others are stopped.
Such an attempt is lent: when a question waits again, the place is taken from the question with most
attempts, and never from one that has a single attempt while another has more.

The attempts on one question differ. Z3 has another random seed in each. CVC4 is asked first as mypyvy
starts it, with finite model finding, then once with enumerative instantiation in its place
(`--full-saturate-quant`), which finds no run but may show one to be absent, and then with finite model
finding and a part of the decisions of its SAT solver made at random, under another seed each time. An
answer is an answer under each of these: they change the order of the search and not what is asked.

Every minute the check says how many questions are still open and names them, or those open for longest
if there are many, each with its solver, the minutes, the attempts under way and the minutes of the longest.
At the end, or when stopped by hand, a table counts the questions both solvers confirm and names those that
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
from fractions import Fraction

import bus_show

Z3, CVC4 = 'z3', 'cvc4'
OTHER_SOLVER = {Z3: CVC4, CVC4: Z3}
# the checks whose questions are asked, by their first word, and the part of the table they are counted in
FORBIDDEN, REACHABLE, BREAKAGES = 'forbidden runs', 'reachable runs and steps', 'breakages'
PART_OF_CHECK = {'reachable': REACHABLE, 'fire': REACHABLE, 'impossible': FORBIDDEN, 'unguarded': BREAKAGES,
                 'removal': BREAKAGES, 'harm': BREAKAGES, 'alarm': BREAKAGES, 'single': BREAKAGES}
TRACE = 'trace'
FOUND, ABSENT, LOST, KEPT = 'found', 'absent', 'lost', 'kept'
# as check_bus.sh asks Z3: under each of the first seeds briefly, under the same seeds longer, then with twice the time
# of the last attempt each time and a new seed; CVC4 has one attempt of each length as mypyvy starts it, then the others
FIRST_SEEDS = {Z3: 4, CVC4: 1}
FIRST_LIMITS = (20, 120)             # in seconds
DOUBLED_FROM = 240
PAST_LIMITS = Fraction(4, 5)         # the part of the places that attempts past their limits may hold while others wait
ATTEMPTS_AT_ONCE = 8                 # on one question
INSTANTIATION = '--no-finite-model-find --full-saturate-quant'
RANDOM_DECISIONS = '--random-freq=0.05 --random-seed=%d'
UNKNOWN_ENDS = 8                     # a solver has no answer once so many attempts have ended by themselves without one
ALIVE_SECONDS, PAUSE_SECONDS, MINUTE = 60, 0.1, 60
NAMED_ALL, NAMED_OF_MORE = 20, 5     # open questions named every minute: so many or fewer all, of more the oldest
STOPPED_BY_HAND = 130
NOT_ANSWERED = '-'                   # in a times file
NEVER_ANSWERED_FIRST = 10 ** 6       # seconds: a question with no answer goes before all that had one

Attempt = collections.namedtuple('Attempt', 'question variant proc out began until')
Taken = collections.namedtuple('Taken', 'check solver kind answer question')


class Question:
    def __init__(self, kind, text, taken, seconds):
        self.kind, self.text, self.checks = kind, text, sorted({answer.check for answer in taken})
        self.said = {answer.solver: answer.answer for answer in taken}
        self.twofold = len({(answer.solver, answer.answer) for answer in taken}) > len(self.said)
        self.solver = OTHER_SOLVER[taken[0].solver] if len(self.said) == 1 else None
        self.seconds = seconds       # of the longest check that asks it, or of the question in an earlier check
        self.attempts, self.unknown_ends, self.spent, self.since, self.ended = 0, 0, 0.0, None, False
        self.under_way = []          # attempts at this moment
        self.turns = 0               # its attempts taken in turn, not lent
        self.tried = set()           # what made its attempts differ
        self.output = ''
        self.part = PART_OF_CHECK[self.checks[0].split()[0]]

    def name(self):
        asked_of = re.search(r'--check-invariant (\w+)', self.text)
        # a single removal does not name the property in its check, and may ask about each of them
        of_property = ' ' + asked_of[1] if asked_of and asked_of[1] not in self.checks[0].split() else ''
        return '%s%s [%s]' % (self.checks[0], of_property, '/'.join(sorted(set(self.said.values()))))

    def differs(self):
        return self.twofold or len(set(self.said.values())) > 1

    def confirmed(self):
        return len(self.said) == len(OTHER_SOLVER) and not self.differs()

    def turn(self):
        """The limit in seconds of the next attempt taken in turn, and what makes it differ from the others."""
        seeds = FIRST_SEEDS[self.solver]
        later = self.turns - seeds * len(FIRST_LIMITS)
        if later < 0:
            return FIRST_LIMITS[self.turns // seeds], self.variant(self.turns % seeds)
        return DOUBLED_FROM * 2 ** later, self.variant(seeds + later)

    def variant(self, number):
        """What makes an attempt differ: a seed of Z3, or the options CVC4 is given beside those of mypyvy."""
        if self.solver == Z3:
            return str(number)
        return ('', INSTANTIATION)[number] if number < 2 else RANDOM_DECISIONS % (number - 1)

    def not_tried(self):
        return next(variant for variant in map(self.variant, itertools.count()) if variant not in self.tried)

    def place(self):
        """Its place among the questions that wait: the one that was given least time so far goes first."""
        return self.spent, self.turn()[0], -self.seconds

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


def earlier_times(path):
    """The questions of an earlier check: (solver, name) -> its seconds and whether it had an answer."""
    found = {}
    for line in lines_of(path):
        seconds, solver, answer, name = line.split(' ', 3)
        found[solver, name] = int(seconds), answer != NOT_ANSWERED
    return found


def order_by(earlier, asked):
    """Puts the seconds of an earlier check in place of those of this one; how many had no answer there."""
    asked_in_vain = 0
    for question in asked:
        seconds, answered = earlier.get((question.solver, question.name()), (None, True))
        if seconds is None:
            continue
        question.seconds = seconds
        if seconds > 0 and not answered:
            question.seconds += NEVER_ANSWERED_FIRST
            asked_in_vain += 1
    return asked_in_vain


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


def start(question, limit, variant, cvc4_folder):
    command = shlex.split(os.environ[question.kind.upper()])
    environment = dict(os.environ)
    if question.solver == CVC4:
        command.append('--cvc4')
        environment.update(PATH=cvc4_folder + os.pathsep + environment['PATH'], CVC4_MORE=variant)
    else:
        command += ['--seed', variant]
    out = tempfile.TemporaryFile()
    # a session of its own, so that the solver and the programs it starts are stopped together
    proc = subprocess.Popen(command + question.text.split(), stdout=out, stderr=subprocess.STDOUT,
                            env=environment, start_new_session=True)
    now = time.time()
    question.attempts += 1
    question.tried.add(variant)
    question.since = question.since or now
    attempt = Attempt(question, variant, proc, out, now, now + limit)
    question.under_way.append(attempt)
    return attempt


def with_options(folder, cvc4_folder):
    """A folder with a `cvc4` that starts the one of `cvc4_folder` with the options of the attempt as well:
    mypyvy starts the `cvc4` it finds on PATH and has no option to pass them on."""
    path = os.path.join(folder, 'cvc4_with_options')
    os.makedirs(path, exist_ok=True)
    program = os.path.join(path, 'cvc4')
    with open(program, 'w') as script:
        real = shlex.quote(os.path.join(os.path.abspath(cvc4_folder), 'cvc4'))
        script.write('#!/bin/sh\nexec %s "$@" $CVC4_MORE\n' % real)
    os.chmod(program, 0o755)
    return path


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
    question.ended = question.unknown_ends == UNKNOWN_ENDS
    return question.ended


def minutes(question):
    now = time.time()
    longest = max((now - attempt.began for attempt in question.under_way), default=0)
    return ('%s %s, %d min, attempts at this moment: %d, the longest %d min'
            % (question.solver, question.name(), (now - question.since) // MINUTE, len(question.under_way),
               longest // MINUTE))


class Asking:
    """The questions that wait, the attempts under way and the places they take."""

    def __init__(self, asked, places, cvc4_folder):
        self.asked, self.places, self.cvc4_folder = asked, places, cvc4_folder
        self.order, self.under_way, self.waiting = itertools.count(), [], []
        for question in asked:
            self.wait(question)

    def wait(self, question):
        heapq.heappush(self.waiting, (question.place(), next(self.order), question))

    def take_turn(self):
        """The first of the questions that wait is asked."""
        question = heapq.heappop(self.waiting)[-1]
        limit, variant = question.turn()
        question.turns += 1
        self.under_way.append(start(question, limit, variant, self.cvc4_folder))

    def lend(self):
        """One more attempt on the open question that has fewest under way, the longest first; False if none."""
        able = [question for question in self.asked if is_open(question) and len(question.under_way) < ATTEMPTS_AT_ONCE]
        if not able:
            return False
        question = min(able, key=lambda one: (len(one.under_way), -one.seconds))
        self.under_way.append(start(question, 0, question.not_tried(), self.cvc4_folder))
        return True

    def take_back(self):
        """Stops the newest attempt on the question that has most under way; False if none has more than one."""
        most = max((attempt.question for attempt in self.under_way), key=lambda one: len(one.under_way))
        if len(most.under_way) == 1:
            return False
        self.end(most.under_way[-1])
        return True

    def fill(self):
        """Gives the places away: to the questions that wait, and then to more attempts on those that are open."""
        while self.waiting and (len(self.under_way) < self.places or self.take_back()):
            self.take_turn()
        while len(self.under_way) < self.places and self.lend():
            pass

    def end(self, attempt):
        stop(attempt.proc)
        self.under_way.remove(attempt)
        attempt.question.under_way.remove(attempt)
        attempt.question.spent += time.time() - attempt.began

    def look(self):
        """Takes the answers that have come, and places of attempts past their limits while questions wait."""
        for attempt in list(self.under_way):
            question = attempt.question
            if attempt not in self.under_way or attempt.proc.poll() is None:
                continue   # another attempt has answered its question meanwhile, or it goes on
            self.end(attempt)
            attempt.out.seek(0)
            if ended(question, attempt.out.read().decode('utf-8', 'replace')):
                for other in list(question.under_way):
                    self.end(other)
            elif not question.under_way:
                self.wait(question)
        self.change_places()

    def change_places(self):
        """Stops attempts past their limits, beyond the part of the places these may hold, for questions that wait."""
        if len(self.under_way) < self.places or any(len(one.question.under_way) > 1 for one in self.under_way):
            return   # there is a free place, or one that is lent: `fill` gives it to a question that waits
        now = time.time()
        past_limit = sorted((one for one in self.under_way if now >= one.until), key=lambda one: one.began)
        for attempt in reversed(past_limit[int(self.places * PAST_LIMITS):]):
            given = attempt.question.spent + now - attempt.began
            if self.waiting and self.waiting[0][-1].spent < given:
                self.end(attempt)
                self.take_turn()
                self.wait(attempt.question)


def is_open(question):
    return len(question.said) == 1 and not question.ended


def say_alive(asked):
    now = time.time()
    still = sorted((question for question in asked if question.since and now - question.since >= MINUTE
                    and is_open(question)), key=lambda question: question.since)
    of_each = ', '.join('%s %d' % (solver, sum(one.solver == solver for one in still)) for solver in OTHER_SOLVER)
    answered, not_asked = sum(len(one.said) > 1 for one in asked), sum(not one.since for one in asked)
    named = still if len(still) <= NAMED_ALL else still[:NAMED_OF_MORE]
    title = '' if not still else ':' if len(named) == len(still) else ', the longest:'
    print('alive %d of %d questions answered by the other solver; not asked yet: %d; '
          'open for a minute or more: %d (%s)%s'
          % (answered, len(asked), not_asked, len(still), of_each, title))
    for question in named:
        print('alive   ' + minutes(question))


def ask_all(asked, places, cvc4_folder):
    """Asks until every question is answered; True if it was stopped by hand before that."""
    # only noted here, and seen between two looks, so that no solver is left without its program
    signals = []
    for by_hand in (signal.SIGINT, signal.SIGTERM):
        signal.signal(by_hand, lambda number, _: signals.append(number))
    asking, alive = Asking(asked, places, cvc4_folder), time.time() + ALIVE_SECONDS
    try:
        asking.fill()
        while asking.under_way and not signals:
            time.sleep(PAUSE_SECONDS)
            asking.look()
            asking.fill()
            if time.time() >= alive:
                alive += ALIVE_SECONDS
                say_alive(asked)
    finally:
        for attempt in list(asking.under_way):
            asking.end(attempt)
    return bool(signals)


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
            why = ('ended without an answer' if question.ended else
                   'no answer yet' if question.since else 'not asked yet')
            if question.since:
                print('both  no second answer: %s %s: %s, %d s of the solver in %d attempts'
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
    asked_in_vain = order_by(earlier_times(os.environ.get('EARLIER', '')), asked)
    if asked_in_vain:
        print('second answers: %d of these had no answer in the earlier check: asked first' % asked_in_vain)
    stopped = ask_all(asked, places, with_options(folder, cvc4_folder))
    if stopped:
        print('stopped by hand before every question had its second answer')
    failures = table(everything, full_folder)
    failures += ['FAIL no answer of the first solver to compare on ' + check
                 for check in without_question(everything, spent)]
    if len(sys.argv) > 5:
        with open(sys.argv[5], 'w') as times:
            for question in sorted(asked, key=lambda one: -one.spent):
                said = question.said.get(question.solver, NOT_ANSWERED)
                times.write('%d %s %s %s\n' % (question.spent, question.solver, said, question.name()))
    with open(os.path.join(folder, 'other.fail'), 'w') as failed:
        failed.writelines(line + '\n' for line in failures)
    if stopped:
        return STOPPED_BY_HAND
    return 1 if failures or not everything else 0


if __name__ == '__main__':
    sys.exit(main())
