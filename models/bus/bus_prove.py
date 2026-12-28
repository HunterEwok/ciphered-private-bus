# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Asks one solver whether steps of a model keep its properties, each property apart and on what it reads.

usage: MYPYVY=FOLDER python3 bus_prove.py [--cvc4] [--seed N] [--about WORD] [--check-transition STEP]
           [--check-invariant PROPERTY] MODEL

Without STEP every step is asked, without PROPERTY every property. The model is read and translated by
mypyvy, and the answers are printed in its words: "preserves invariant P... ok" for a property a step
keeps, "invariant P is not preserved by transition S" for the first one it does not, and in the last line
"all ok!" or "program has errors.". The initial state is not asked here (mypyvy is asked about it).

mypyvy asks whether a step keeps a property with all conditions of the step, all its changes and all
properties before the step as premises. Most of them have nothing to do with the property, and the more
of them there are, the longer a solver wanders. Here a question has two parts less:
- of the changes of a step only those are given that set a cell the property reads after the step, or a cell
  such a change reads after the step. A change is left out only if it gives a cell its new value by a
  definition, in terms of the state before the step, so that nothing it says can forbid the step; the
  conditions of the step are all given;
- of the properties before the step only the asked one is given at first. Where the solver finds a state
  from which the step loses the property, the other properties are computed in that state. Those that are
  false there cannot be left out, and some of them are given too; the question is then put again.
Fewer premises can only make a proof harder, so an answer "kept" is a proof from all of them. A property is
lost only if every property holds in the state found; that state is what mypyvy itself would have to
find. A question ends with one of the two answers. Where a solver has none within a second, it is asked
again with some more of the properties and another random seed, and after every few such attempts for a
longer time, without an end.

Z3 is asked by default and CVC4 with --cvc4, a program `cvc4` on PATH, and neither is told anything of the
other: each finds the properties it needs by the states it finds itself. --seed is the first random seed.
--about WORD asks the properties that speak of WORD first, which finds the property a changed model loses
sooner and changes no answer.
"""
import argparse
import collections
import itertools
import logging
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.environ.get('MYPYVY', '/tmp/mypyvy'), 'src'))
sys.setrecursionlimit(100000)   # mypyvy walks a formula of a step by recursion

import mypyvy  # noqa: E402
import sexp  # noqa: E402
import solver  # noqa: E402
import solver_cvc4  # noqa: E402
import syntax  # noqa: E402
import utils  # noqa: E402
import z3  # noqa: E402
from translator import Z3Translator  # noqa: E402

STATES = 2                      # the state before a step and the one after it
BEFORE, AFTER = Z3Translator._get_keys(STATES)
FIRST_SECONDS = 1.0             # what a solver is given for one attempt at first,
ATTEMPTS_OF_ONE_LENGTH = 4      # after so many attempts without an answer
LONGER = 1.6                    # so many times more
SHORT_ONES_ADDED = 2            # properties given beside the nearest one, the shortest of those that are false
MILLISECONDS = 1000

Step = collections.namedtuple('Step', 'name conditions changes')
Change = collections.namedtuple('Change', 'formula cells is_definition')


def names_in(formula, seen=None):
    """The names of the relations, functions and constants a formula of the solver speaks of."""
    seen = {} if seen is None else seen
    key = formula.get_id()
    if key not in seen:
        if z3.is_quantifier(formula):
            names = names_in(formula.body(), seen)
        elif z3.is_app(formula):
            own = formula.decl()
            names = {own.name()} if own.kind() == z3.Z3_OP_UNINTERPRETED else set()
            names = names.union(*(names_in(part, seen) for part in formula.children()))
        else:
            names = set()
        seen[key] = names
    return seen[key]


def with_constants(formula, prefix, number_of=itertools.count()):
    """The body of a quantified formula with new constants in place of its variables, and these constants."""
    constants = [z3.Const('%s%d_%s' % (prefix, next(number_of), formula.var_name(place)), formula.var_sort(place))
                 for place in range(formula.num_vars())]
    return z3.substitute_vars(formula.body(), *reversed(constants)), constants


def conjuncts(formula):
    """The formulas whose conjunction the formula is; "for all X, A and B" is "for all X, A" and "for all X, B"."""
    if z3.is_and(formula):
        return [part for child in formula.children() for part in conjuncts(child)]
    if z3.is_quantifier(formula) and formula.is_forall() and z3.is_and(formula.body()):
        body, constants = with_constants(formula, 'each')
        parts = []
        for part in conjuncts(body):
            spoken_of = names_in(part)
            used = [constant for constant in constants if constant.decl().name() in spoken_of]
            parts.append(z3.ForAll(used, part) if used else part)
        return parts
    return [formula]


def is_after(name):
    return name.startswith(AFTER + '_')


def defines_a_cell(formula):
    """Does the formula say only "for all X, the new value of a cell at X is ...", in terms of the old state?"""
    while z3.is_quantifier(formula) and formula.is_forall():
        formula = formula.body()
    if z3.is_not(formula):
        formula = formula.arg(0)
        return is_new_cell(formula)
    if z3.is_eq(formula):
        new, value = formula.children()
        return is_new_cell(new) and not any(map(is_after, names_in(value)))
    return is_new_cell(formula)


def is_new_cell(term):
    if not z3.is_app(term) or term.decl().kind() != z3.Z3_OP_UNINTERPRETED or not is_after(term.decl().name()):
        return False
    places = [z3.get_var_index(part) for part in term.children() if z3.is_var(part)]
    return len(places) == term.num_args() == len(set(places))


class Model:
    """A model as mypyvy reads it, with its formulas as the solver takes them."""

    def __init__(self, path):
        mypyvy.parse_args(['verify', path])
        utils.logger.setLevel(logging.CRITICAL)
        self.program = mypyvy.parse_file(path)
        assert mypyvy.typecheck_program(self.program), 'mypyvy finds a mistake in ' + path
        syntax.the_program = self.program
        scope = self.program.scope
        properties = {found.name: found.expr for found in self.program.invs()}
        self.plain = {name: syntax.expand_macros(scope, expr) for name, expr in properties.items()}
        text = {name: str(expr) for name, expr in self.plain.items()}
        cells = {decl.name for decl in self.program.relations_constants_and_functions() if decl.mutable}
        self.length = {name: len(words) for name, words in text.items()}
        self.cells = {name: cells.intersection(re.findall(r'\w+', words)) for name, words in text.items()}
        mypyvy_solver = solver.Solver()
        self.translator = mypyvy_solver.get_translator(STATES)
        self.axioms = list(mypyvy_solver.z3solver.assertions())
        translate = self.translator.translate_expr
        self.before = {name: translate(expr) for name, expr in properties.items()}
        self.lost_after = {name: translate(syntax.New(syntax.Not(expr))) for name, expr in properties.items()}

    def step(self, transition):
        formula = self.translator.translate_expr(transition.as_twostate_formula(self.program.scope))
        while z3.is_quantifier(formula) and formula.is_exists():
            formula, _ = with_constants(formula, 'of_step')
        parts = [(part, set(filter(is_after, names_in(part)))) for part in conjuncts(formula)]
        times = collections.Counter(cell for _, cells in parts for cell in cells)
        return Step(transition.name, [part for part, cells in parts if not cells],
                    [Change(part, cells, len(cells) == 1 and max(times[cell] for cell in cells) == 1
                            and defines_a_cell(part)) for part, cells in parts if cells])


def changes_read(step, formula):
    """The changes of a step a formula about the state after it depends on, and those that define no cell."""
    given = [change for change in step.changes if not change.is_definition]
    read = set(filter(is_after, names_in(formula))).union(*(change.cells for change in given))
    return [change.formula for change in step.changes if change.cells & read]


def ask_z3(question, seconds, seed):
    question.set('timeout', int(seconds * MILLISECONDS))
    question.set('random_seed', seed)
    answer = question.check()
    return answer, question.model() if answer == z3.sat else None


def with_all_elements(model):
    """The model CVC4 prints, as mypyvy reads it. mypyvy knows the elements of a sort by lines "; rep: ELEMENT". CVC4
    prints `(declare-fun groundTerm_N () SORT)` in their place for a sort no term of the question belongs to."""
    met = collections.Counter()

    def element(line):
        sort = line['sort']
        met[sort] += 1
        return '; rep: @uc_%s_%d' % (sort, met[sort] - 1)
    return re.sub(r'^\(declare-fun groundTerm_\d+ \(\) (?P<sort>\w+)\)$', element, model, flags=re.M)


def ask_cvc4(question, seconds, seed):
    text = solver_cvc4.cvc4_preprocess(question.to_smt2()) + '\n(get-model)\n'
    options = ['--tlimit-per=%d' % int(seconds * MILLISECONDS), '--seed=%d' % seed]
    asked = subprocess.run([solver_cvc4.CVC4EXEC, *options], input=text, capture_output=True, text=True)
    answer, _, model = asked.stdout.partition('\n')
    if answer == 'unsat':
        return z3.unsat, None
    if answer != 'sat':
        return z3.unknown, None
    parser = sexp.get_parser(with_all_elements(model))
    return z3.sat, solver_cvc4.CVC4Model(next(iter(parser.parse())))


def keeps(model, step, name, ask, seed):
    """Does the step keep the property? Asks until there is an answer (see the text at the top of the file)."""
    question = z3.Solver()
    question.add(*model.axioms, *step.conditions, *changes_read(step, model.lost_after[name]), model.lost_after[name],
                 model.before[name])
    given, seconds, without_answer = [name], FIRST_SECONDS, 0

    def nearest_first(other):
        """By the part of its cells that the asked property reads, then of those that the given ones read."""
        read = model.cells[other]
        of_given = set().union(*(model.cells[one] for one in given))
        return (-len(read & model.cells[name]) / max(1, len(read)), -len(read & of_given) / max(1, len(read)),
                model.length[other])

    while True:
        answer, found = ask(question, seconds, seed + without_answer)
        if answer == z3.unsat:
            return True
        more = [other for other in model.plain if other not in given]
        if answer == z3.sat:
            state = Z3Translator.model_to_trace(found, STATES).as_state(0)
            more = [other for other in more if state.eval(model.plain[other]) is not True]
            if not more:
                return False
        else:
            without_answer += 1
            if without_answer % ATTEMPTS_OF_ONE_LENGTH == 0:
                seconds *= LONGER
        if more:
            nearest = min(more, key=nearest_first)
            short = sorted((other for other in more if other != nearest), key=model.length.get)
            added = [nearest] + short[:SHORT_ONES_ADDED]
            given += added
            question.add(*(model.before[other] for other in added))


def main():
    options = argparse.ArgumentParser()
    options.add_argument('--cvc4', action='store_true')
    options.add_argument('--seed', type=int, default=0)
    options.add_argument('--about', default='')
    options.add_argument('--check-transition')
    options.add_argument('--check-invariant')
    options.add_argument('model')
    asked = options.parse_args()
    model = Model(asked.model)
    names = [asked.check_invariant] if asked.check_invariant else sorted(
        model.plain, key=lambda name: asked.about not in re.findall(r'\w+', str(model.plain[name])))
    steps = [step for step in model.program.transitions() if asked.check_transition in (None, step.name)]
    assert steps and set(names) <= set(model.plain), 'no such step or property'
    ask = ask_cvc4 if asked.cvc4 else ask_z3
    for transition in steps:
        print('checking transition %s:' % transition.name, flush=True)
        step = model.step(transition)
        for name in names:
            if not keeps(model, step, name, ask, asked.seed):
                print('error: invariant %s is not preserved by transition %s' % (name, step.name))
                print('program has errors.')
                return 1
            print('  preserves invariant %s... ok' % name, flush=True)
    print('all ok!')
    return 0


if __name__ == '__main__':
    sys.exit(main())
