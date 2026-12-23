# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""The questions of the proof of bus.pyv: the initial state, and every step, a long one in cases.

The proof that a step keeps the properties may be asked in cases: the step with one condition more is asked for each of
them. What the model says does not change by it, and no step is added: a case is a copy of the model for one question.
The cases of a step leave nothing out, whatever their conditions say: each one denies the conditions of all the cases
before it, and the last one has no condition of its own, only those denials. With the condition known, the solver is
spared the choice between the branches of every change of the step.

A copy has a contradiction for its initial state, from which every property follows at once: the initial state is a
question of its own, asked of the model as it stands, and not again with every step.

usage: python3 bus_cases.py OUT_DIR   (writes proof_STEP.pyv or proof_STEP__CASE.pyv and prints "STEP" or "STEP CASE")
"""
import re
import sys

MODEL = "bus.pyv"
START_APART = "init dup & !dup\n"
# step: the name of each case and its condition; the last case is what is left
REST = None
CASES = {
    "take_state": (
        ("host_takes_the_group_closure", "closed_at(e) & hosting(d)"),
        ("another_device_takes_the_group_closure", "closed_at(e)"),
        ("group_state_names_the_device_as_the_host", "host(e, d)"),
        ("group_state_does_not_name_the_device", "!member(e, d)"),
        ("group_state_of_the_epoch_the_device_holds", "g_epoch(e) = oepoch(d)"),
        ("group_state_of_a_later_epoch", REST),
    ),
}
STEP = re.compile(r"^transition (?P<name>\w+)\(.*\)\n  modifies .*\n", re.M)
INIT = re.compile(r"^init .*\n", re.M)


def start_apart(model):
    """The model without its initial state, for a question about a step."""
    return INIT.sub("", model) + "\n" + START_APART


def cases_of(step):
    """The name of each case of a step with the condition added to the step."""
    denied = []
    named = CASES[step]
    for place, (name, condition) in enumerate(named, start=1):
        is_last = place == len(named)
        assert (condition is REST) == is_last, (step, name, "the last case, and no other, is what is left")
        yield name, " & ".join(denied + ([] if is_last else ["(%s)" % condition]))
        if not is_last:
            assert "new(" not in condition, (step, name, "a case speaks of the state before the step")
            denied.append("!(%s)" % condition)


def main(out_dir):
    model = start_apart(open(MODEL).read())
    steps = {found["name"]: found for found in STEP.finditer(model)}
    unknown = set(CASES) - set(steps)
    assert not unknown, ("no such step", unknown)
    for step, head in steps.items():
        if step not in CASES:
            open("%s/proof_%s.pyv" % (out_dir, step), "w").write(model)
            print(step)
            continue
        for name, condition in cases_of(step):
            text = model[:head.end()] + "  " + condition + " &\n" + model[head.end():]
            open("%s/proof_%s__%s.pyv" % (out_dir, step, name), "w").write(text)
            print(step, name)


if __name__ == "__main__":
    main(sys.argv[1])
