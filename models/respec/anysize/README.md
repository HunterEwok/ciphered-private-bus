# The bus model proved for any size

`bus.pyv` is the model of the bus in first-order logic: the main group approved by the owner, the
one-way stars under it, star decisions of the main host, device sessions, transfers with a declared
length and the receiver's limit, and an adversary that owns the network and may capture any device.
It is the only record of the model. `../star/bus.qnt` is an earlier record of the same automaton in
Quint, checked at three devices; it is kept for reference and is not maintained.

Devices, main states, star decisions, sessions, transfers and packets are unbounded sorts. The proof
therefore holds for any number of each.

## What is checked

`sh check_bus.sh` prints the hash of the model (comments and blank lines do not count), one `PASS` or
`FAIL` line per check, and ends with `ALL PASS`.

1. **Proof.** Every `safety` and `invariant` line of `bus.pyv` holds in the initial state and is
   preserved by every transition. The `safety` lines are the properties of the bus; the `invariant`
   lines are auxiliary facts the induction needs.
2. **Every transition can be taken.** For each transition, a copy of the model claims it never fires;
   the proof of that claim must fail at that transition. This shows no guard contradicts the invariants.
3. **The expected situations are reachable.** `bus_traces.pyv.part` holds six runs the solver must build
   from the initial state: data in the sender's own star; a star handed to another host and used;
   acceptance after a restart; a packet of a captured device accepted; the group closed and a device
   learning it; a star decision of a captured main host taken by an honest device.
4. **Every rule is needed.** `bus_mutants.py` removes one rule at a time (18 variants) and names the
   property the rule is there for. The proof of each variant must fail on that property. For the four
   variants where the proof fails first on an auxiliary fact, `bus_mutant_traces.py` holds a run of the
   variant that violates the named property itself.

Checks 2 to 4 guard against an empty proof: a model in which nothing can happen, or a property that
cannot fail, would pass check 1 alone.

## Tool

mypyvy (https://github.com/wilcoxjay/mypyvy, commit cd80557) with Z3 (`pip install z3-solver
typing_extensions networkx`). Run: `MYPYVY=/path/to/mypyvy sh check_bus.sh`.

mypyvy does not check that the verification conditions lie in a decidable fragment. A result
"all ok" is a proof; the solver could in principle answer "unknown", which the script reports as `FAIL`.

## Limits

- The properties are those written in `bus.pyv`. Secrecy of the packet body, wire formats, the
  cryptographic algorithms and liveness are not in the model.
- `star.pyv` with `check.sh` and `mutants.py` is the same method on a single star.
