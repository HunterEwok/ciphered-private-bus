<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The bus model in Ivy

`bus.ivy` is a second, independent model of the rules of the bus, written from the text of the
specification ([goals](../../docs/spec/goals.md), [glossary](../../docs/spec/glossary.md),
[message format](../../docs/spec/format.md), [interface](../../docs/spec/api.md)) in another
language and proved by another tool, Ivy [1], than the model in [`../bus/`](../bus/README.md). It
proves its properties for any number of devices, group states, epochs, sessions, transfers and
packets.

## What it checks

Each property and each assertion states one sentence of the goals or of their assumptions; the
comment above it names the place. They cover:

- the [axioms](../../docs/spec/goals.md#axioms): a device performs only permitted actions, only
  group members exchange packets, a device accepts a signature of one above it only if it is
  current, never rolls back what it has accepted, and accepts a packet only in its current pipe
  with the sender and at most once; so too for a kind of packet that has only its sequence number,
  and for the sessions of a sender whose link was taken away and given back;
- [group integrity](../../docs/spec/goals.md#2-group-integrity): group states the group owner
  approves, the group state certificate the host issues, and removal of a group member by a new
  group state;
- [transfer independence](../../docs/spec/goals.md#3-direct-exchange-and-transfer-independence)
  and [flow control](../../docs/spec/goals.md#4-flow-control): a transfer ends with a change of the
  group state or a restart of its sender or receiver, and the receiver accepts no packet beyond the
  transfer length, its own limit or its threshold; it makes room for a new transfer by forgetting a
  finished one, while the open ones go on below the threshold;
- common keys, without which nothing goes [directly from the sender to the
  receiver](../../docs/spec/goals.md#3-direct-exchange-and-transfer-independence): once all that two
  devices of one epoch have sent each other is delivered, and each is to exchange packets with the
  other, both hold the same pipe, and what one seals the other opens, in both directions. The two
  hold the same group state, or one is the host that the group state of the other names, whatever
  group state the host has reached. Neither key is copied, and neither device has seen the other
  revoked;
- [confidentiality](../../docs/spec/goals.md#7-confidentiality-and-authenticity): a device seals no
  two packets with the same key and sequence number;
- [limiting damage](../../docs/spec/goals.md#8-limiting-damage): sessions, boot counts
  that a device stores before it announces them, evidence of a copied key, key revocation, and no
  return of a copied key by bootstrapping;
- [suspension](../../docs/spec/goals.md#9-suspension): suspensions the host records under a host
  number, and no exchange with devices other than the host before the group state certificate;
- [recovery, owner key update and group closure](../../docs/spec/goals.md#10-recovery-owner-key-update-and-group-closure):
  the change of the host by the approval of the group owner on the new host, epochs and the owner
  key updates the host keeps, the owner key of each epoch and its confirmation by the recovery key
  that began the epoch, a group member that waits for missing updates, and group closure.

In the code of the model the recovery key is named `next_owner_key`.

The attacker owns the network: it delivers any message at any time, in any order, any number of
times, or never. It may compromise any device, the host included, at any time and as often as it
likes, and act with its keys. It may steal the owner key of any epoch once the group owner has
confirmed it, and a recovery key once that key has signed its owner key update. With the first it
signs group states; with the second it confirms owner keys of its own for the epoch that the key
began, and leads devices still in the epoch before into a branch of its own or closes the group for
them.

## How to run it

Ivy needs CPython 3.10; [`requirements.txt`](requirements.txt) pins the packages by version and
hash.

| Program | Version | Source |
| --- | --- | --- |
| Ivy | 1.8.26 (Python package `ms-ivy`) | <https://github.com/microsoft/ivy> |
| Z3 [3] | 5.5.0 (Python package `z3-solver`) | <https://github.com/Z3Prover/z3> |

With `ivy_check` of that package on the `PATH`:

```sh
python3 models/bus-ivy/check_bus_ivy.py
python3 models/bus-ivy/bus_ivy_controls.py
python3 models/bus-ivy/bus_ivy_reachability.py
```

Each prints one `PASS` or `FAIL` line for each check, with the place in the goals that it is about,
and ends with `ALL PASS` or `SOME FAILED`. A property, a step, a control or a run without a place
is an error. CI runs all three whenever a file of the model changes
([`bus-ivy.yml`](../../.github/workflows/bus-ivy.yml)).

**The proof**, `check_bus_ivy.py`. The properties, together with auxiliary conditions, hold at the
start and are preserved by every step, so they hold in every state that the steps can reach. Every
assertion inside a step holds where the step meets it. The conditions stay in a fragment of
first-order logic that the solver decides [2], so a failure comes with a counterexample. The script
prints the hash of the code of the model without its comments.

**The controls**, `bus_ivy_controls.py`. The proof must not hold for an empty reason, so the script
changes the model in one named place at a time and expects the tool to refuse each variant. The
start exists and the axioms hold together; every step and every branch of a step can happen where
all conditions hold; and each property and each assertion fails when a rule it rests on is taken
away. The last shows that the induction breaks without the rule, not that the violation can be
reached from the start.

**The runs**, `bus_ivy_reachability.py`. The script asks the tool for sequences of steps from the
creation of the group on, to show that what the properties speak about does happen: a transfer
between two group members, a new host on a new device, on a bootstrapped device and on a group
member, a former host that learns of the change, a group member that passes through the epochs it
missed, one that waits for owner key updates the host no longer keeps, a copied key that the host
revokes, a suspension that is lifted, a link that is taken away and given back, a device that
restarts between storing a boot count and announcing it, an open transfer that goes on after a
later one has made room for another, the group closure, and what the goals name as residual risk
of a stolen owner key and of a stolen recovery key. Four runs go from a lost chance to common keys:
an answer discarded for the line beside it comes again with the next group state or for an
announcement, a pipe that one end lost comes back in a new session, and a new host that has gone on
to its second group state answers again. Three others show the way back from a theft: the next owner
key update after the theft of either key, and a stolen new host that a device with the older group
copy replaces by the same owner key update and one more. Every step of the model is in at least one
run.

The same script shows four losses. Each leaves one rule out of the model and goes from the creation
of the group to a state where all is delivered and two linked devices have no common keys. The rules
are: an answer is sent again with a later group state; it is sent again for an announcement of the
same session; a device begins a new session after a pipe it had answered ended for lack of a
permission; and it does so even if that pipe had no keys yet.

The last two scripts check several variants at a time, half as many as there are processors;
`--jobs` sets another number. The longest runs start first.

## What it assumes

The numbers are those of the
[assumptions of the goals](../../docs/spec/goals.md#attacker-and-assumptions).

- **1.** A recovery key is new and unknown to the attacker until the owner key update that
  reveals it, and an owner key until it is confirmed. The group owner confirms once with a key, and
  each time a new owner key. It approves the first group state of an epoch on one device alone, and
  a second owner key update from the same epoch names the same new key. That no number of a group
  state is approved twice, that an epoch has one host, and that no owner key is confirmed in two
  epochs is then proved.
- **2.** A signature exists only if its owner or someone with the key made it. A packet opens only
  in the pipe it was sealed for, and only who knows a session of the pipe seals one. A hash names
  one key.
- **3, 10.** The keys of an ended session are gone, and no two sessions have the same keys.
- **4, 5, 7.** A device keeps in nonvolatile memory what the message format lists, and loses
  nothing within a session.
- **6.** A group member holds its group state whole.
- **8.** Only the host and the new device know a bootstrapping code; a compromised host may use it.

What a device knows of a copied key it keeps in the model for good. By the message format the host
keeps the evidence as long as the group state has a line with that key.

An encapsulation is made for one pipe, and a device derives the keys of a pipe once: while the pipe
lasts, another encapsulation for the same two sessions changes nothing.

A device takes one owner key in an epoch. If a thief with the recovery key that began the epoch
gave it one, the device does not listen to the group owner until the next owner key update. A group
state of the group owner and one of such a thief may then have the same number in the same epoch. A
packet names its group state by that number alone, so two devices that hold the two group states can
exchange packets, each within the permissions of the one it holds. The bus does not prevent either;
the properties speak of the group state that each device holds.

Numbers of epochs, group states, sessions, transfers and packets, and sequence numbers, are ordered
and do not wrap. A group state and a group state certificate are well formed, as Sections 6.1, 6.2
and 6.7 of the message format require.

## What it leaves out

- **Delivery itself.** The model shows that nothing bad happens, and that two linked devices have
  common keys once all is delivered. It does not show that a message arrives: the attacker may stop
  any of them, and a message lost stays undelivered in the model.
- **The way to one group state.** That two devices reach the same group state is not shown. The host
  brings a group state to a group member in a packet, which needs the common keys with the host, or,
  to a group member that does not know it yet, in a HostLine (Section 7.4 of the message format). The
  model proves those keys, also while the group member holds an earlier group state of that host;
  neither message is in it, and a device may take a signed group state at any time or never.
- **What packets need besides keys.** A device sends in a pipe only once it holds the line of the
  other device in its group state, and a transfer needs a group state certificate. The property
  speaks of the keys alone.
- **Room for sessions and keys.** A device that discards an announcement for lack of memory, or ends
  its session to make room, is left out, so the property says nothing of it.
- **Cryptography and bytes.** Encodings, lengths and the exchange of bootstrapping belong to the
  message format and to the models of the keys.
- **Gaps in sequence numbers.** Under one key they only grow; that they grow by one is left out,
  which allows more. A packet with a number of its own, such as a data packet, is taken under any
  key between the two sessions, which gives the attacker more than the message format does.
- **State request and evidence packets, and what a line packet says.** Of the kinds without a number
  of their own the model has the update unavailable packet; a sequence number guards the others in
  the same way. A line packet only opens in the model. What a line or evidence says may be delivered
  at any time without a packet.
- **The way of a confirmation.** Which message carries the confirmation of an owner key, and whether
  a group copy is saved before others have it, is left open. In the model anyone may have it once it
  is signed and deliver it alone or with a group state, which allows more.
- **Inclusion proofs.** A device reads names and permissions from the signed group state itself.
- **Time, queues and limits of memory**, display names, application protocols, admission requests
  (the host adds to a group state only devices that it has bootstrapped) and the count of packets that fail authentication.
- **Messages that only ask for another one**: `KeyNotInGroup` and `AnnouncementWithState`. What they
  ask for may be delivered at any time without them.
- **What a session stands for.** One step begins a new session both after a restart and within
  one startup. Each time the device forgets the sessions of the others, which allows more: by the
  message format it keeps them when its own session ends without a restart.

The model is written by hand from the specification. That it says what the specification says is a
matter of reading it, which the comments with the sections of the message format make easier; no
tool checks it.

## References

1. O. Padon, K. L. McMillan, A. Panda, M. Sagiv, S. Shoham. Ivy: safety verification by
   interactive generalization. Proceedings of the 37th ACM SIGPLAN Conference on Programming
   Language Design and Implementation (PLDI 2016), pp. 614-630. doi:10.1145/2908080.2908118
2. K. L. McMillan, O. Padon. Deductive Verification in Decidable Fragments with Ivy. Static
   Analysis (SAS 2018), Lecture Notes in Computer Science, pp. 43-55.
   doi:10.1007/978-3-319-99725-4_4
3. L. de Moura, N. Bjorner. Z3: An Efficient SMT Solver. Tools and Algorithms for the Construction
   and Analysis of Systems (TACAS 2008), Lecture Notes in Computer Science, pp. 337-340.
   doi:10.1007/978-3-540-78800-3_24
