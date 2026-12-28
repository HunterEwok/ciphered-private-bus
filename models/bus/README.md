<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The bus model proved for any size

`bus.pyv` is the model of the bus in first-order logic. It covers:

- the group states approved by the group owner, each with its number, its host, its members (the host
  among them) and the permissions between them; group closure under the greatest number of an epoch,
  after which a device accepts nothing further;
- the group state the host certifies: the group state, a number of the host, the members whose outgoing
  transfers the host suspends, and the members of whose key it holds evidence that it is copied (a key
  revocation); a member takes a newer group state the group owner approved from anybody who brings it,
  and then the group state certificate of it, with the suspensions and key revocations in force, only
  from a message of the host made for its own session, and before that it exchanges no packet with
  another member; it never takes another group state certificate under a number it has already taken one
  under, nor one that revokes the key of its own host or suspends its own host, which is malformed; the
  first group state certificate the host signs for a group state suspends no member; the host keeps its
  suspensions in persistent memory;
- the owner key of an epoch, which alone approves the group states of that epoch, and the recovery key,
  whose hash the epoch holds and which confirms the owner key of the epoch it begins (the one of the first
  epoch is confirmed with a key made for that alone); a device takes a group state, one that removes it
  included, only under an owner key confirmed for the epoch of that state, keeps that key while it holds the
  epoch, and takes no group state of the epoch under another one, confirmed or not; a new device keeps the
  owner key of the group state it is shown; the group owner confirms the owner key of an epoch on one device,
  the host, also before it holds a group state of that epoch;
- the owner key update, which opens the next epoch and which only the recovery key approves, as it alone
  closes the group (pre-rotation); every two adjacent epochs are so
  linked, a fact the reachable runs are asked with and the proof does without (check 2); the move
  of a device to it, epoch by epoch through the record of each, by the device's own comparison of
  the epochs, in one step; a
  member may also pass into the next epoch by the record of its epoch alone, with the group state it
  holds, and then takes nothing of the epoch it left and, until it holds a group state of its new epoch,
  takes no group state certificate, opens no transfer and accepts no setup packet; the records are taken
  from anybody, the host brings them; group closure carries only the signature of the recovery key,
  anybody may deliver it, a device takes it in the epoch it closes, which a device that missed updates
  reaches by the records (the model takes group closure of a later epoch in one step, with the records);
  a device keeps the group closure it took in persistent memory;
- the owner key update records the host keeps, from an epoch on, and the update unavailable packet
  that only the host of the group state sends, to a member of an epoch earlier than every record it
  keeps; the member that takes it keeps its session, its epoch and its group state and waits for the
  missing records, which it takes from anybody, and without them it comes back only by bootstrapping,
  as another device; the host that took group closure keeps its records and goes on bringing members
  that fell behind, and takes no other step; every other device that takes group closure stops;
- removal by a newer group state, approved by the group owner, that leaves the key of a device out:
  the device takes that state from anybody who brings it, the host of that state, any member or anybody else; a device that no group state has named yet is not
  removed by it; after it the device takes no step in its group;
- the one way to become the host: the group owner creates the group on a device, or brings a copy of
  the group to it, a new device or a member, and updates the owner key on it, which begins the next
  epoch there; the device is then a host without a group state and takes nothing but the first group
  state of that epoch that the group owner approves on it and that names it the host; the group owner
  also updates the owner key on the present host, which stays the host;
- the ways to be the host no more: an owner key update made elsewhere, by its record or by a group
  state of a later epoch, and, for a host that began an epoch and holds no group state of it yet, the
  first group state of that epoch that names another host; the former host goes on as a member, or
  stops if that state does not name it. A host that holds a group state of its epoch takes none that
  names another host, so a second host in one epoch needs the same owner key update made on two
  devices, and the group states of the epoch are then approved on one of them (assumption 1 of
  `bus.pyv`). A former host here keeps the evidence that keys are copied, which it held as the host:
  the model lets it keep more than it needs;
- device sessions and their order, the session lifetime, after which a device starts a new session
  before any other step, session announcements, which the host answers only when they are signed with
  the key of the device, and the one session of each other device a device holds; packets pass only
  between members of the group, each side by the group state it holds (the host alone also bootstraps a
  new device and tells a member that has fallen behind that it cannot bring it to its epoch), and a
  device takes a packet only from the session of the sender it holds, in its own current session, and at
  most once; in one session of its own it takes nothing of a session of a sender older than one whose
  announcement it took, also after a group state that does not name the sender dropped the session it
  held (the keys of a pipe are erased when the pipe ends); a stop by the group closure of the epoch a
  device holds or a removal ends the session as well; evidence that its
  own key is copied stops a device without a step that ends its session, since such evidence exists
  only when the key is copied and the sessions of the device are the adversary's already; a device
  that has stopped takes no further step: it comes back only by bootstrapping, with a new device key;
- evidence that the key of a device is copied, which takes the place of that session for good in every
  device that holds it, and after which a device that holds it of its own key stops; the host names the
  devices whose key is copied in the group state it certifies and sends each member, in packets of their
  own, the evidence about the devices that member may exchange packets with, and a group state
  certificate brings none; a device keeps such evidence, and refuses a device for good, only by evidence
  it has checked itself and only of a key whose line it holds (its own, the host's, those of the devices
  whose sessions it holds); a group member keeps only the key reference, the host keeps the evidence
  itself, and a host that knows a copied key only by the reference it kept as a member revokes that key
  and sends no evidence of it until it takes the evidence again; a device whose key the group state certificate revokes is refused, as under
  a suspension, also before its evidence arrives, until a later group state certificate no longer
  revokes that key (the key revocation is `l_copied` in the model, and a device so held back `marked`);
  a device that takes an announcement of another device under a lower boot count than the one it holds
  sends that one back, also to a device whose key the group state certificate it holds revokes, and a
  device that takes an announcement signed with its own key under a boot count above the one it keeps
  raises the count it keeps to that one, announces a session under it, holds the evidence and stops, in
  one step;
- the boot count a device keeps in persistent memory: it is written at the start of a session, before
  the session is announced, a device announces a session only under a count it keeps, and it begins no
  second session under a count under which it announced one;
- the sequence number under which every packet is sealed with the key of its direction: a sender never
  seals two packets with one key and one sequence number, and a receiver takes a packet whose content
  has no number of its own, here the update unavailable packet, only under a sequence number above that
  of every such packet it took under the key, so at most once; the key of a direction is here given by the
  two devices with their sessions, and the numbers of a pipe they open again go on, where the format begins
  them anew;
- the keys of a pipe, which come from the answers of both devices: a device announces its session with its
  line, and again with each group state it takes; a device that takes the announcement and exchanges packets
  with that device makes one answer for the two sessions, keeps it until a packet of the pipe opens, and
  sends the same answer again when it takes a later group state of the epoch and when the announcement comes
  again, the host also when the line beside it is of an earlier group state (format 7.2 and 7.4). A device
  holds the keys once it has made its answer and taken the other one. A member that ends a pipe because no
  permission links the two any more begins a new session with the next group state if it had made its answer
  (format 7.1), so two sessions never have two sets of keys. The model remembers every announcement and every
  answer that is sent and neither taken nor discarded yet. Once nothing of that kind is left between two
  devices that exchange packets, both hold the keys made of the same two answers: two members in one group
  state (`linked_group_members_have_common_keys`), and a member or a new device with the host its group state
  names, whatever later group state that host holds (`group_member_and_its_host_have_common_keys`);
- bootstrapping of a new device by the host of the group state it holds;
- transfers opened by a setup packet, with a declared length and an end-of-transfer flag, the
  receiver's own limit on packet numbers and the receiver's thresholds of transfers and packets: an
  explicit forgetting drops every transfer up to its threshold, while a receiver that frees the record
  of a finished transfer to make room for a new one raises its threshold and keeps its open transfers;
- an adversary that owns the network and may compromise any device at any time, and may steal any
  owner key or recovery key: a stolen owner key approves group states of its own epoch and gives nothing
  in the next one; a stolen recovery key, also after its owner key update, gives the record and the
  closure of the epoch before to the devices still in it, and confirms an owner key of the thief for the
  devices that keep none of the epoch it began (the second record a thief of such a key may sign after the
  group owner's is in the model of the keys).

It is the only record of the model.

Devices, epochs, group states, group state certificates, sessions, transfers and packets are unbounded
sorts. The proof therefore holds for any number of each.

## What is checked

`sh check_bus.sh` prints the hash of the model (comments and blank lines do not count), the versions
of mypyvy and Z3 it runs with, one `PASS` or `FAIL` line per check, the seconds the proof of each step
took each solver, the seconds of the proof, the runs and the breakages, the number of checks, and ends
with `ALL PASS`. A line names what was checked and, in brackets, the place in
[the goals](../../docs/spec/goals.md) that asks for it, with the sentence. Where a rule was taken away, the
line says what is lost "when" the change is made. The names, the places and the sentences are read from
the comments of the model and of the runs by `bus_names.py`, which fails if a property or a run has no
place in the goals, if its sentence is not there word for word, or if a name is no plain words or is
longer than 64 characters.

`JOBS` sets how many solvers run at the same time (`bus_slot.py`). Every check asks the solver about a
file of its own, so it changes no answer. All checks wait in one queue, whatever their kind, half as
many of them under way at once as there are solvers, since a question is asked under two seeds.
`TIMES_OUT` names a file that keeps the seconds of each check, and `TIMES` such a file of an earlier
run: the longest checks then start first. Neither changes any answer. A line too long for a terminal is
printed without its middle and a run that is found has a limit of lines (`bus_print.py`); `FULL_OUT`
names a folder that gets them whole.

1. **Proof.** Every `safety` and `invariant` line of `bus.pyv` holds in the initial state and is
   preserved by every step. The `safety` lines are the properties of the bus; the `invariant` lines
   are auxiliary facts the induction needs, each with the property it helps. The initial state and each
   step are proved in a run of the solver of their own, so that what the solver learns on one step does
   not change its search on another. Of a step each property is asked apart (`bus_prove.py`), with fewer
   premises than the model has: all conditions of the step, but only those of its changes that the
   property reads, and only those of the other properties that turn out to be needed. Fewer premises
   never make a false obligation true, so an answer "kept" is a proof from all of them. The line of the
   proof counts the obligations of the initial state and those of every step.
2. **The expected situations are reachable.** `bus_traces.pyv.part` holds the runs the solver must build
   from the initial state. A long run may also state what holds part of the way; the solver must then
   build a run that passes through such states, which shortens its search. It may also name the
   arguments of its steps, the device that takes a step or the certificate it takes, by constants that
   no axiom speaks of, and say how many devices, group states and sessions there are: the solver then
   does not look for them, and the run it finds is a run of the same steps. Three runs end with the
   common keys of two devices where nothing is left undelivered, each after an answer was discarded or a
   permission taken away, so the properties on common keys are not empty. Where check 6 claims that such
   a run is gone, it is asked without the names, with any arguments. The runs are asked with the axioms
   of `bus_traces_axioms.pyv.part` as well: facts of the bus the proof does without. The group has three
   epochs, each right after the one before, and no run needs more. Such a fact only narrows the worlds a
   run is looked for in, so a run is found in a world where it holds, as it does on the bus; the proof
   and every other check are asked without it and so hold also where it does not.
3. **The forbidden situations are not.** `bus_impossible.pyv.part` holds runs the solver must show
   impossible, and one of them is also claimed to exist, to see the search report it as absent. Where
   the solver finds such a run all the same, the check fails and prints the run: its start and what
   each step changes (`bus_show.py`).
4. **Every step can be taken.** A step of a reachable run found in check 2 is taken in a reachable
   state. For a step no run names, a copy of the model claims it never fires; the proof of that claim
   must fail at that step, which shows the step can be taken from a state where all proved facts hold.
   Either way no condition of the step contradicts the proved facts.
5. **The named rules.** `bus_mutants.py` removes one rule at a time and names the properties the
   rule is there for. The proof of each named property must fail on the variant, or
   `bus_mutant_traces.py` holds a run that violates the named property itself; the run must be found
   on the variant and be absent on the model. A run shows more than a proof that fails, and it is
   needed where the property is still preserved step by step because the removed rule breaks an
   auxiliary fact first; where there is a run, it is asked and the proof is not. Every `safety` line
   of `bus.pyv` must be named by at least one removal; the check fails otherwise. Some of the
   removals lift an assumption on the environment instead of a rule of the bus: they show which
   property rests on it.
   Many properties have the form "this flag is never raised" (nothing sent or accepted against a
   suspension, nothing taken, sent or accepted against a key revocation, nothing sent but to the host,
   and nothing but packets of the host accepted, before the group state certificate, this session,
   this group state, at most once, no second packet sealed with one key and one sequence number,
   no second session of a device under a boot count under which it announced one,
   only the session of a sender that the receiver holds, no older
   session of a sender, no older session of a receiver, no group state certificate taken, no transfer
   opened and no setup packet accepted while the group state held is not of the device's epoch, no
   group state of an epoch the device has left, no group state certificate that revokes the key of
   its own host or suspends its own host, nothing accepted from and
   nothing sent to a device whose key is known to be copied, no packet at or below a threshold of its
   receiver, no certificate packet beyond the owner key update records the host keeps, no update unavailable
   packet but from the host of the group state, no evidence taken of a key whose line the device does
   not hold, no other group state certificate under a number already taken).
   Such a property says nothing at a step that does not raise its flag. For every step that sends or
   accepts a packet, a message of the host or an announcement and every flag it must carry,
   `bus_mutants.py` names the removal that lets that step do the forbidden thing; the property must
   then fail at that very step. More properties say that no device takes a step it must not
   take: before it has started a new session where it has to, after it has stopped (evidence of a
   copied key of its own, group closure, or a group state that does not name it), for the host that
   took group closure, any step but those that bring members that fell behind (one table of
   `bus_axioms.py`), and, for a device that is not the host, any step of the host. `bus_flags.py`
   writes the flag of each of them into every step of a device that it covers, for every device that takes it, and checks that every
   such step holds the condition that the device has not stopped and, outside that table, that it is
   not that host; the check compares the text of the model with what it writes; no list of steps says
   where a flag is not needed. It also checks that every flag of the model starts down (`init !flag`). `bus_axioms.py` checks, from one table each, that every step that makes or
   takes a packet holds its condition of membership, that each step that takes what a superior signs
   (a group state, an owner key update record, a group state certificate, an update unavailable
   packet) holds exactly the conditions of a current signature, of the pipe, of the numbers and of the
   device itself, and nothing else, so that it takes a current signature of the group owner whoever
   delivers it and one of the host from the session of the host it holds, and that no other step
   writes what these steps take, that every step that takes a packet
   holds the conditions of its pipe (the step that takes an update unavailable packet changes nothing the
   device keeps but the sequence number of the last one it took), that every step of a device that makes a
   packet seals it under a sequence number above the last one sealed with the key of its direction and keeps
   that number, and the conditions of goal 8 on copied keys and key
   revocations; no other step may do what a table covers. The removals of the conditions of the
   pipe and of the sequence numbers, and the properties each must break, come from their tables. A step that does not hold the condition
   itself leaves the proof to show that the condition never holds when the step is taken. Every
   parameter of sort `dev` of a step of a device is named either as a device that takes the step or as one the step
   only speaks of, so a new step or parameter fails the check until it is named.
6. **Every single removal.** `bus_sweep.py` makes one variant for each condition of each step of the bus
   (the condition removed) and one for each memory cell a step changes (the cell left as it was), unless
   the step would then change nothing; steps of the adversary, ghost cells and the network are not
   varied. The proof of every variant must fail. `bus_sweep_expected.txt` lists the only removals
   allowed to pass, with the reason: a removal that makes the bus do less, in which case a named run of
   check 2 must become impossible; a cell that is only dropped to free memory, or cleared where it is
   never read again or is set anew before it is read (only `seen`, `threshold_t`, `next_t`, `held_l` and
   `answer_kept`, which the check compares); or a condition that follows from the other conditions of
   the step and the proved properties, which the check shows. Any other removal that passes, or a listed
   one that stops passing, fails the check.
   For a removal named in `bus_sweep_runs.pyv.part` the failure of the proof is shown by a run instead
   of by the solver's answer on one step: the run ends in a state where a proved property is false; it
   must be found on the variant and be absent on the model.
   A removal that gives the same model as a removal of check 5 (the two texts are equal once comments and
   spaces are left out) is not asked again: its line names that removal and the property it breaks.

Checks 2 to 6 guard against an empty proof: a model in which nothing can happen, a property that
cannot fail, or a rule no property needs would pass check 1 alone.

## Tool

mypyvy (https://github.com/wilcoxjay/mypyvy, commit cd80557) with Z3 5.5.0 (`pip install z3-solver
typing_extensions networkx`). Run: `MYPYVY=/path/to/mypyvy sh check_bus.sh`. The programs, the
methods and the literature are listed in [`../README.md`](../README.md#tools-methods-and-references).

With `CVC4=/path/to/dir`, a folder that holds the `cvc4` program (CVC4 1.8), the proof is asked of a
second solver as well: it is asked the same obligations and finds the premises each of them needs by
itself, so an obligation wrongly passed by one solver would have to be wrongly passed by the other too.
The two proofs are kept apart: `cvc4` is on `PATH` only for the commands that ask CVC4, because mypyvy
asks a `cvc4` it finds there by itself where Z3 ends with "unknown". A question on which Z3 ends so has
no answer from Z3 and is put to Z3 again with a new seed.

Every question of checks 2 to 6, on a run or on a breakage, is also answered by each of the two solvers
by itself, in two passes. In the first the two are asked beside each other and the first answer is
taken, which gives a first result of the whole check early. A run is asked of Z3 under its seeds in the
way described below, and of CVC4 beside it (`bus_race.py`): at once for a run that is looked for, which
CVC4 finds by finite model finding, and after twenty seconds for a run that must not exist. In the
second pass `bus_other.py` puts each of these questions to the solver whose answer was not taken, from
nothing. A run that one solver found the other one looks for in a world of the same size: `bus_world.py`
adds to the question how many devices, group states, sessions and elements of the other sorts there are
at most, and nothing of the run itself. Such a fact only leaves worlds out, so what is found is again a run
of the model; if there is none, the two answers differ and the check fails. The check passes only if both
solvers have answered every question and their answers are the same: a run found or absent, a property
lost or kept. No question has a limit of time. Every question is
asked once before any is asked again, the longest questions of an earlier check first (`TIMES`), those
that had no answer there before all others. While questions wait for a place, an attempt has a limit,
short at first and longer each time. An attempt at its limit goes on as long as such attempts hold no
more than four fifths of the places, so that a long question is not begun anew; beyond that it is
stopped for a question that was given less time. Once no question waits, the free places go to more
attempts on the questions still open, beside each other: the first of them to answer answers the
question. A question that waits again takes the place of such an additional attempt, never that of the
only attempt on another question while there is one to take. The attempts on one question differ in the
order of the search: Z3 has another random seed in each; CVC4 is asked with finite model finding, then
once with enumerative instantiation in its place ([18] in
[`../README.md`](../README.md#tools-methods-and-references)), and then with finite model finding and
random decisions of its SAT solver. Every minute the check says how many questions are not asked yet and
names those open for a minute or more, or the longest of them, with the attempts under way. Stopped by
hand, the check prints what both solvers have confirmed, the questions with no second answer and the
answers that differ. For a single removal the second solver is asked on the property the first one found
lost. Three kinds of lines have no second answer: a step that a run of check 2 takes, a single removal
that gives the same model as a removal of check 5, and the control of check 3. Without `CVC4` every run
is asked of Z3 alone, under its seeds. A solver that gives no answer on a run is reported as such, not
as a run that does not exist.

Every run starts at the initial state. mypyvy takes a run whose first line is a claim (`assert`) to start at
any state, so a run that begins with claims about its world has `assert init` before them, and the check
stops at a run without it.

A run is asked on the cone of influence of the run (`bus_slice.py`): the copy of the model given to
the solver leaves out what the run does not depend on, so the copy has a run exactly when the model has
one. It leaves out the steps the run does not name, since a run names each of its steps, and the memory
cells that nothing in the run reads, that is no condition of a step of the run, axiom, definition in use
or claim of the run, and no change or initial value of a cell that is read. A cell is left out only if
each step of the run sets it at most once, as a function of the state before the step; it then has
exactly one value after each step and nothing depends on it. Most of these cells are ghost cells that
only the properties read, and the properties are not part of a question about a run. Numbers that the
steps of the run only take in ascending order, each above the last one of its row, are left out too if
the run asks nothing else of them: a number above the last one always exists, so the condition forbids
no run. The sequence numbers of packets are such numbers in a run that takes no update unavailable
packet and claims nothing about them. A cell that begins with the value of another one and is set with it,
in the same words, by every step of the run repeats it, and the copy has one of the two: so the boot count
a device keeps is the boot count of its session in a run in which no device takes an announcement of its own.
Symbols that never change and that nothing but axioms uses are left out with these axioms where they can be
found for every run of the copy, whatever else it holds: an order of a sort, the adjacency of epochs with the
owner keys of an epoch, the fields of a transfer key. So nothing the solver is asked about stands unused.

mypyvy does not check that the verification conditions lie in a decidable fragment. A result "all ok" is
a proof. The time a solver takes on one question depends on its premises and on its random seed: a second
under one seed and no answer in minutes under another, on the same property of the same step. No question
is therefore left to one seed; the methods and their sources are under "Premises chosen by
counterexamples" and "Restarts and a portfolio of solvers" in
[`../README.md`](../README.md#tools-methods-and-references).

Whether a step keeps a property is asked by `bus_prove.py`, of the model itself and of its variants. The
question begins with the asked property as the only one that holds before the step. If the solver finds a
state from which the step loses it, the other properties are computed in that state, and some of those
that are false there are given as premises before the question is put again; if every property holds in
that state, the property is lost. If the solver has no answer within a second, it is given some more of
the properties and another seed, and after every four such attempts more time, without an end. A step is
proved only when every property has an answer. The initial state is asked by mypyvy as it stands.

The proof of the model itself is taken from each solver apart. A question about a variant of the model
(checks 4 to 6), whether its proof fails, is put to Z3 and, if Z3 has not answered in twenty seconds, to
CVC4 beside it (`bus_race.py`). The first pass takes the first answer of either solver, a state that
breaks the proof or a proof, and the check names at its end the variants CVC4 answered first. In check 6
the properties of the step that speak of the memory the variant leaves as it was are asked first.

A run is put to Z3 with the seeds 0 and 1 at once and then 2 and 3 at once, twenty seconds each, then with
the same seeds two minutes each, then with a new seed and twice the time each time, until there is an
answer or Z3 has ended with "unknown" under eight new seeds, which leaves the run without an answer.

The check of a step stops at the first property that fails. The checks above therefore ask about one named
property (`--check-invariant`) or one step (`--check-transition`) at a time where it matters.

## Limits

- The properties are those written in `bus.pyv`. Secrecy of the packet body, wire formats, the
  cryptographic algorithms and liveness are not in the model.
- The assumptions on the environment are listed at the top of `bus.pyv`.
- The properties on common keys say what holds once everything two devices sent each other is taken or
  discarded. That a message arrives, that two members come to hold one group state, and that a device has
  the memory for a session, a line or a key is progress, which the model does not prove. Common keys alone
  let no packet pass: a device also needs the line of the other one and its group state certificate.
- The model is narrower than the format where it takes for granted that a device the host left out is not
  named or bootstrapped again in the same two sessions (assumption 12 of `bus.pyv`; format 8.2): the device
  comes back through the bootstrapping, in a new session. A captured device is excepted. Two removals of
  check 5 show what rests on it.
- The properties on common keys do not speak of two members one of which held, in its present session and
  group state, a certificate that revokes the key of the other: an announcement discarded under a
  revocation is not sent again until the next group state or session. Only a captured host revokes the key
  of a device that is not captured.
- Packets do not ask for the keys of the pipe here: a device sends and takes them by the sessions and the
  group states alone, also where the two have no common keys yet. A member that ends a pipe for a lost
  permission keeps the session it holds of the other device, and may end it before it holds the line that
  shows the loss. The model is wider in both.
- That an owner key is confirmed is a fact of the model (`confirmed`): that the confirmation is a signature
  of the recovery key over the group and the owner key is not in it, and neither is the message that
  carries it. A host takes its first group state of an epoch in the model also without the step
  `confirm_key`; in the bus the owner key is confirmed first.
- Two group states of one epoch never have one number in the model, also where they are signed under two
  owner keys, one of them confirmed by a thief. In the bus the thief counts by itself, so a device it led
  away and one it did not may hold two group states under one number; what the two then do with each other
  is not shown.
- A device that took an owner key confirmed by a thief refuses the group states of the group owner until the
  end of the epoch: the next owner key update brings it back, and nothing before it does. A device that such
  a group state removed has stopped, and comes back only by bootstrapping, as another device.
- That the owner key is new in every epoch is a duty of the group owner (Attacker and Assumptions, 1). The
  model does not take it as a fact: it has a run in which a stolen owner key confirmed again in the next
  epoch approves a group state there.
- The key of a direction is given by the two devices and their sessions in the model (`key_of`). The model
  does not say that two directions have two keys: what is proved holds in every world, those included in
  which they have, as on the bus. In the format a pipe that two sessions open
  again has keys of its own and sequence numbers from zero (Sections 7.2 and 9.2); here the numbers go
  on, and the receiver keeps the number it took for its whole session. A sequence number is any number
  above the last one, not the next one, and the limit of the packets sealed with one key is not in the
  model. The bootstrapping is one step, and a state request packet and a line packet are no steps, so
  nothing is shown of their sequence numbers.
- A session number is the boot count in the model, so two sessions under one boot count differ only by
  who announced them. The start of a session writes the boot count and begins the session in one step:
  a start cut short before the count is written is no step of the model. That a device announces a
  session at every start is progress, which the model does not prove.
- Some of what a device stores is in neither model as stored state: the admission requests a host
  holds and the groups of earlier epochs it keeps for the owner key update records it gives (the keys
  model has them only as facts that last), the count of failed attempts of a short code, and which
  evidence a host has sent.
- That the evidence about a device reaches a member is not guaranteed. The model has a run in which
  it arrives, and the host sends it only if it keeps the evidence and the member may exchange packets
  with that device; the network, which the adversary owns, may drop it, a host that is captured or
  stopped need not send it, and a member keeps none of a device whose line it does not hold. Until it
  arrives the member refuses that device as under a suspension, for as long as the group state
  certificate it holds revokes its key.
- The host of the model never forgets that a key is copied, nor the evidence. The format has it keep the
  evidence as long as the group state it hosts has a line of that key (Section 7.3), so the model is
  narrower there: it has no run in which a host accepts such a key again after the evidence is dropped.
- The announcement of a session has no epoch in the model, so a member of an earlier epoch may take the
  one the host makes in its own epoch. In the format (Section 7.1) that member learns of a new session of
  the host only from the addressed session announcement that answers its own announcement. The model is
  wider there: every run of the bus is in it, and some more.
