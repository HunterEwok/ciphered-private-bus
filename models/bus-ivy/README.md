<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The bus model in Ivy

This model is in development and proves nothing yet.

`bus.ivy` will be a second, independent model of the rules of the bus, written from the text of the
specification ([goals](../../docs/spec/goals.md), [glossary](../../docs/spec/glossary.md),
[message format](../../docs/spec/format.md)) in another tool, Ivy [1]. Like the model in
[`../bus/`](../bus/README.md), it is to prove its properties for any number of devices, sessions and
transfers by an inductive invariant in first-order logic.

## What it is to check

The goals that bear on the rules of the bus:

- the [axioms](../../docs/spec/goals.md#axioms): a device performs only permitted actions, only
  group members exchange packets, a device accepts a signature of one above it only if it is
  current, never rolls back what it has accepted, and accepts a packet only in its current pipe
  with the sender and at most once;
- [group integrity](../../docs/spec/goals.md#2-group-integrity): group states the group owner
  approves, the group state certificate the host issues, and removal of a group member by a new
  group state;
- [transfer independence](../../docs/spec/goals.md#3-direct-exchange-and-transfer-independence)
  and [flow control](../../docs/spec/goals.md#4-flow-control): a transfer ends with a change of the
  group state or a restart of its sender or receiver, and the receiver accepts no packet beyond the
  transfer length, its own limit or its threshold;
- [limiting damage](../../docs/spec/goals.md#8-limiting-damage): sessions and boot counts,
  evidence of a copied key and key revocation;
- [suspension](../../docs/spec/goals.md#9-suspension): suspensions the host records under a host
  number, and no exchange with devices other than the host before the group state certificate;
- [recovery, owner key update and group closure](../../docs/spec/goals.md#10-recovery-owner-key-update-and-group-closure):
  the change of the host, epochs and the owner key updates the host keeps, and group closure.

## Tool

| Program | Version | Source |
| --- | --- | --- |
| Ivy | 1.8.26 (Python package `ms-ivy`, with Z3 5.5.0) | <https://github.com/microsoft/ivy> |

[`requirements.txt`](requirements.txt) pins the packages by version and hash.

```sh
python3 models/bus-ivy/check_bus_ivy.py
```

The script proves every condition of the invariant at the start and after each step, and every
assertion inside a step. It prints a line for each step as soon as it is done, then one line for
each condition with its address, the sentence of the goals that it states or the property that it
helps to prove, and at the end `ALL PASS` or `SOME FAILED`. The address comes from the comment
above the condition in the model; a condition without one is an error. `ivy_check summary=true
bus.ivy` only reads the model: it checks that the conditions are in the decidable fragment of the
tool and lists what is assumed and what is to be proved.

```sh
python3 models/bus-ivy/bus_ivy_controls.py
```

This script shows that the proof is not an empty one: it changes the model in one named place at a
time and expects the tool to refuse each variant. The start exists and the axioms hold together,
every step and every branch of a step can happen where all conditions hold, and each property fails
when a rule it rests on is taken away. The last shows that the induction breaks without the rule,
not that the violation is reachable from the start.

```sh
python3 models/bus-ivy/bus_ivy_reachability.py
```

This script shows that what the properties speak about does happen: it asks the tool for runs from
the creation of the group on, among them a transfer between two group members, a new host on a new
device, on a bootstrapped device and on a group member, a former host that learns of the change, a
group member that passes through the epochs it missed, one that waits for owner key updates the host
no longer keeps, a copied key that the host revokes, a
suspension that is lifted, the group closure, and what the thief of an owner key can do. Every
step of the model is in at least one run.

The last two scripts check several variants at a time, half as many as there are processors;
`--jobs` sets another number.

## What it does not have yet

`bus.ivy` declares the state of the bus, its steps, the properties named from the goals above and the
auxiliary conditions of the inductive invariant. They are not proved yet, and there is no check in
CI.

## References

1. O. Padon, K. L. McMillan, A. Panda, M. Sagiv, S. Shoham. Ivy: safety verification by
   interactive generalization. Proceedings of the 37th ACM SIGPLAN Conference on Programming
   Language Design and Implementation (PLDI 2016), pp. 614-630. doi:10.1145/2908080.2908118
