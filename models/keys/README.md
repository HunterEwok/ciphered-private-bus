<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The keys and messages of the bus

`keys.spthy` is the symbolic model (Tamarin) of what proves the origin of the messages of the bus:
the group owner's approval of a group state and of group closure, the owner key update, the group
state the host certifies and the message of the host that carries it, a session announcement, a
packet of a transfer, the evidence of a copied key, and bootstrapping of a new device by a
bootstrapping code. `../bus/bus.pyv` is the model
of the bus itself; it takes these facts as assumptions on the environment (assumptions 1, 2, 3, 5, 9 and 10
in its header). Here they are lemmas. Some rest on restrictions that state a fact of a device: that it
never uses a boot count twice (`Once`), that a session that has ended can no longer be captured
(`EndedSession`), that the session of a device ends when the device passes to the next epoch
(`SessionEndsAtOwnerKeyUpdate`), and the comparisons a device makes itself.

The two models split the work. This one says where a message comes from and who can read it; whether a
device takes it, as a member of the group state it holds now and in which order, is said in
`../bus/bus.pyv`. So a packet here is taken from a device whose line the receiver learned in some group
state of the group, not necessarily the one it holds now, and a device takes a removal from the group
owner once it is bound to the group, member or not; the bus model asks the current group state for a
packet and an earlier membership and a later group state for a removal.

The model does not name the algorithms. A signature, a key encapsulation, an authenticated
encryption and a hash are perfect primitives. The lemmas are about the messages built from them;
whether a suite of real algorithms meets that idealisation is outside the model.

## The design in the model

- The group owner has signing keys of two kinds and chooses the cipher suite of its group. The owner key
  approves the group states of one epoch and nothing else, and every epoch has a new one. The next owner
  key, kept apart from the host, signs four things: once, when it is made, that it is the next owner
  key of the group; the owner key update into the epoch it begins; once, the confirmation of the owner
  key of that epoch; and group closure. The group of one epoch is named by the public half of the key
  that began the epoch, together with the number of the epoch and the hash of the next owner key (the
  structure Group of the format), and every approval of the group owner names the group. In the first
  epoch the key that names the group is made for that alone, and confirms the first owner key.
- A device takes the owner key of its epoch with its confirmation, which names the group, holds it while
  it holds the epoch, and takes no other in that epoch; it takes a group state only under the owner key
  it holds. A stolen owner key gives the attacker the group states of its epoch and no more. A stolen
  key that confirmed an owner key gives it only the devices that hold no owner key of that epoch yet
  (`confirming_key_does_not_mislead_a_holder_of_the_owner_key`). After the next owner key update both are
  cured for the devices that took it: the prover must build a run for each.
- Three places are wider than the bus. A device may take the confirmation of the owner key without a
  group state and from anybody, so no lemma rests on the message that carries it. The group owner may
  confirm the owner key of an epoch before the owner key update that begins it. The destruction of
  the keys that have done their work is not modelled: any key of the group owner may be stolen at any
  time. That a key signs once what the format has it sign once, and that the owner key of every epoch
  is a new one, are duties of the group owner, which no device checks; the model leaves the other
  runs out, and two variants show what fails in them.
- A device has a persistent signing key. At every start it takes a session key pair of a key encapsulation mechanism, kept in volatile memory only,
  and a boot count it has never used.
- The group owner signs a group state as the root of a hash tree, with the number and the host of the
  state; each line of the state names one member, and a device takes a line with its proof of
  inclusion under the signed root. The hash is ideal in the model. A device takes what the group
  owner signs from anybody who brings it: the confirmation of the owner key, a group state with its line, the
  owner key update record,
  the group closure, and a group state with the proof that its key is absent; no host signs any of
  it.
- Every signed message begins with a label, the cipher suite, the group and the key of the signer;
  the group closure, signed with the next owner key, has only the hash of that key, as the group holds it.
  The first announcement of a new device has, in place of the cipher suite and the group, what its
  bootstrapping code names of them.
- A session announcement is signed with the persistent key. It carries the public half of its session key pair, the
  boot count and an addressee: nobody, or one session of one device together with a secret
  encapsulated to that session.
- Two session announcements of one device with one boot count and two session key pairs, each with its
  signature, are evidence that the key of that device is copied. A device checks the two signatures
  and compares the numbers and the keys itself, whoever brings the announcements. They exist only
  after the persistent key of that device is captured. The packet in which the host gives such
  evidence to a member is a step of `../bus/bus.pyv` that changes nothing a device reads; here a
  device takes the evidence from anybody.
- A device that holds a session of another device and takes an announcement of it under a lower boot
  count sends back the announcement it holds. The model is wider: the device needs only a line of the
  other device, the boot counts and the addressees are not compared, and a device may send back to
  itself; what is sent back is an announcement the adversary holds already. A device that takes an
  announcement signed with its own key under a boot count above its own raises its boot count to that
  one and announces a session under it in the same step, so it makes the evidence of its copied key
  itself; an old
  announcement of its own played again does nothing. In the model the session under the raised boot
  count is drawn as every session is, and the rule of the raise is the check that comes with it.
- A device answers a session of a group member once for each pipe of the two sessions, with an
  announcement addressed to it, and only a device whose line in a group state of the group it has
  learned. It answers an announcement addressed to nobody or to its own session; an announcement
  addressed to another session is not taken. A device makes no exchange with itself. A pipe ends with
  the erasure of its keys and of both encapsulated secrets; a new pipe of the same two sessions has new
  secrets, and nothing is taken under a key of an ended pipe. When a pipe ends is in `../bus/bus.pyv`. An exchange of two members
  and a bootstrapping exchange between the same two sessions are two exchanges, each with its own key.
  A device keeps the secret it made and the secret it took each with the suite and the group of its
  announcement, and derives a key only from the two of one group: the pipe of two sessions has one
  Group (format, Sections 7.1 and 10.2).
- The key of the packets from one session to another is derived from the two encapsulated secrets,
  a label of the exchange, the cipher suite, the group and what the two addressed announcements say:
  both devices, the public halves of both session key pairs and both boot counts. A packet is encrypted and authenticated with
  it; the authentication covers the kind of the packet and its header. A setup packet, a data packet
  and a message of the host are taken only under the key of an exchange of two members; under the
  key of a bootstrapping only its two packets are.
- The host certifies a group state: it signs, as a whole, the group state, a number, and what it says
  of every member: whether its outgoing transfers are suspended and whether its key is revoked.
  A member takes what a group state certificate
  says of a member only from a message of the host: a packet of its own kind from a session of the
  host of the group state the member holds, to the member's own session, carrying the signed
  group state certificate, the display name of the member it names, the name of the group, and what else
  the group state holds only by its hash: the other display names, which only the two sessions read. A
  line of a group state carries the hash of the display name of its member and the group state the hash
  of the name of the group, and the member compares each name with its hash: a name it takes is the one
  the group owner gave, and a member, or the group, has one name under one number of a group state at
  every device. A group state
  certificate is signed as a whole, with the group state and its number, and the host signs one whole
  under one number; which one is the newer is in `../bus/bus.pyv`. The host tells a member in a message
  of the same kind that it cannot bring it to its epoch (update unavailable); the member stops nothing
  by it, waits, and goes on once anybody brings it the records it lacks, which is a run the prover must
  build.
- An owner key update, by pre-rotation (KERI: draft-ssmith-keri, 'Pre-rotation'). The record of the
  update names the group it leaves, with its epoch, the next owner key with its cipher suite, and the hash
  of the next owner key after it, and nothing else: no host, no members and no new epoch, which a device counts
  itself from the epoch of the group it leaves. It is signed with the next owner key of the group it
  leaves, which shows itself in it; the owner key of the
  epoch left signs nothing of it, so its loss or theft neither moves the group nor closes it. The record
  does not name the owner key of the next epoch either, which the same next owner key confirms apart
  from it. So a second device can take the same record when the first new host is stolen, and the group
  goes on from there by the next update (run `group_returns_after_the_new_host_is_stolen`). A device takes the
  record from anybody: it checks the signature, that the key that signed is the one whose hash its
  group holds, and that the record names its group and its cipher suite, and moves to the group of
  the next epoch with the same persistent key; it is not bootstrapped again. The host, the members and
  the permissions stay. The group owner may give the next owner key another cipher suite here, which
  is wider (in the format a group has one suite), so the suite a device compares in a record has a
  lemma of its own. The order of the epochs, and that a device takes nothing of an earlier epoch, are
  in `../bus/bus.pyv`.
- A thief of a next owner key that has made its owner key update, also after the group has moved on, signs
  a record of its own, and a device that lags in the epoch before that update
  takes it and moves into the thief's branch of the group, with any host; the prover must build such a run.
- Group closure carries only the signature of the next owner key of the group, and anybody may
  deliver it; a device takes it only in the epoch it closes. A device that missed updates first
  passes the epochs it missed by their records, which the host brings it and which it takes from
  anybody, checked as in a move, one step for each epoch, and then takes the closure of its group.
  The host that took the group closure brings the members that fell behind, and tells one it cannot
  bring that it cannot. A device keeps the group closure it took in persistent memory: nothing in
  the model takes it back.
- A device of an earlier epoch takes a group state of a later epoch with the chain of owner key
  update records from its own epoch, which anybody may deliver. It passes the epochs by the chain as
  above, each record checked against the hash the group before it holds, and takes the group
  state signed by the owner key of the last of them, taken with its confirmation. A device that passes an epoch belongs to its
  group also before it takes the closure or a group state there, as the format allows; the order of
  these steps is checked in `../bus/bus.pyv`.
- Every step a device takes as a member or as the host of a group names that group, and which group
  it names follows from what the step reads; `keys_acts.py` checks every rule against that. A device
  that moved from a group to the next epoch takes no step in the group it left. A device that has
  stopped takes no step after it: in the group whose closure it holds or from which the group owner
  removed it; and in no group once it holds evidence that its own key is copied, or has raised its boot
  count on an announcement of its own key. Each of the four has a lemma and a variant of its own. Three
  steps are outside it: taking the closure, taking evidence, and the host that
  cannot bring a member of a group it left to its epoch saying so, which a stop forbids and a move
  does not. Some steps name no group, since the device holds none for them: a start, the end of a
  session or of a pipe, taking evidence, the window of a short code, and the first two steps of a new
  device; `keys_acts.py` lists each with its reason and takes no other. The steps of a session exchange are forbidden by a move to every device but the host of
  the group state they read, so the host that moved, or took the group closure, still answers a
  member of a group it left; it announces no session there itself, which is narrower: the member
  announces and the host answers. The session a device had ends when it passes to the next epoch
  (format, Section 7.1): it does nothing more and cannot be captured, which is the lemma
  `session_ended_by_an_owner_key_update_is_not_exposed_after_it`, and the host answers a member of a
  group it left in the session it began after the move. After the group closure the host takes no
  step in the group it closed,
  not even the announcement of a session, which the format allows it so that a member that fell behind
  finds it: here a member of an earlier epoch announces in its own group and the host answers there, and
  a member of the epoch of the closure takes the records and the closure from anybody, so no lemma rests
  on that announcement. A device that has stopped comes back to no group with the same key: it comes back only by
  bootstrapping, with a new device key. That a device which holds the closure moves to no other group,
  and that a former host stops being host, are in `../bus/bus.pyv`.
- In a bootstrapping the new device announces its session with the code number and a
  tag made from the code secret, and the host answers only a new device whose tag is right. A short
  code is sent with neither: the host answers any new device, and the code secret in the key decides.
  The announcement of a new device that runs a short code therefore does not say which code it runs.
  For a long code a lemma says that the device whose key the application names announced that
  session for the code; for a short code, that this device itself answered the host in that session
  with the code. With a short code the addressed announcement of the new device carries, under its
  signature, a key confirmation made from the code secret and the exchange, which the host checks
  (confirmV of SPAKE2+; with SESPAKE MAC_B, which the new device signs in a message of its own after
  MAC_A, format 8.6): it binds the answer of the device to the code, and a variant whose
  host does not check it breaks that lemma. The two exchange addressed announcements, and the code secret is added to the key. The host
  gives its own line of a group state, which names it as host; the new device takes the group only when
  the owner's signature on the root and the proof of that line are right, and both sides record the
  number and the root of that group state. The new device proposes its display name, which only the
  host reads; the host files the application, the code number, the key of the new device and the
  proposed name, as an admission request on which the group owner decides at the host, and the
  bootstrapping code is closed. The host keeps the admission requests it filed in persistent memory,
  so the capture of its device gives them. A bootstrapping code may name the key of the new device, the key of
  the host and the group; a side takes only what its bootstrapping code names.
- A bootstrapping code is long, a secret of at least 128 bits, or short, a few digits a person types
  in. A short code runs through a password-authenticated key exchange (SPAKE2+, RFC 9383, or SESPAKE,
  RFC 8133, in the suite that uses it; one suite has no short code) whose output
  is mixed into the keys of the bootstrapping, so a recorded run tests no guess: the adversary tests
  one guess in each run it takes part in (the query TestPwd of password-based key exchange: Canetti,
  Halevi, Katz, Lindell and MacKenzie, 2005, Figure 2). Neither exchange itself is in the model: a short
  code runs through the exchange of a long one, with the key confirmation of the new device added. The
  shared key of the password exchange is a value of the code and the two sessions that only a holder
  of the code computes; the key confirmation and the key of the bootstrapping packets are made from it
  and not from the code. One rule stands for a guess: it takes a step of the exchange made by a side
  of the code, the answer of the host or the answer of the new device, and uses that step up, so one
  attempt tests one guess (`each_guess_of_a_short_code_takes_one_attempt`); every such guess is right.
  An attempt is each announcement and each answer of the new device, and
  each guess; none is made after the window of the code closes. The host is not stopped there, and a
  new device that ended its exchange before the window closed may still take the bootstrapping packet
  after it, which the format does not allow: both are wider than the format. A value made from a
  short code itself and sent, a tag, a code number or a key confirmation, would let the adversary test
  every guess offline; the model gives the code to an adversary that holds one, and a lemma says that
  none is sent. That the key of the password exchange tests no guess offline is taken from the two
  exchanges and is not derived here.
- A new device can take the group from a group copy, when the host is lost (format 11.5): the next
  owner key of a group signs once that it is the next owner key of that group, and the group owner makes
  that proof only for a group it created or moved to. The new device has the public next owner key from
  its application and everything else from anybody: it checks the hash in the group and the proof, holds
  the group, and then takes an owner key update, the owner key of the new epoch and a group state as a
  member does, the one that names it
  as host. The group state inside the copy is not taken as such, which is narrower: the device takes the
  group states as from anybody.
- A removal. A device whose key a later group state of its group leaves out takes, from anybody, the
  state signed by the group owner and the proof that its key is absent from it; it then takes no step
  in that group. The host of that state is never absent from it. In the format the
  group state holds a second tree, of the keys of its members in sorted order, and the absence of a
  key is shown by the two leaves around it (as NSEC shows a name absent from a signed zone, RFC 4034,
  4). The model draws no second tree: a tree of the group owner either holds a line of a key or proves
  its absence.
- When the group owner names another host in a group state, that state reaches the former host as
  well, and the former host stops being host (as a connection that loses a well-known name
  gets `NameLost`: D-Bus, Message Bus Names). The former host takes that state as any member does,
  and a former host whose line the state does not hold stops as a removed device; what it is to stop
  being host is in `../bus/bus.pyv`.

## What is checked

`TAMARIN=/path/to/tools sh check_keys.sh` takes the prover and maude from the folder `TAMARIN` names
and does not start without it, nor with a folder that another user of the machine may write to. It
prints the hash of the model, of the prover and of maude, and then one `PASS` or `FAIL` line per
check: the kind of the check, the name of the lemma, the steps of the answer, the seconds it took,
and the place of the goals with the statement:

```text
PASS property accepted_packet_is_made_by_its_sender, ... (goal 7: an accepted packet is one that its sender made, unchanged)
PASS breakage accepted_packet_is_made_by_its_sender, ... (goal 7), when the packet authentication leaves out the header
PASS run group_member_takes_a_setup_packet, ... (goal 4: a transfer begins between two group members)
```

It ends with the seconds of the proof, of the breakages and of the runs, each added up over its checks,
and with `ALL PASS`.

1. **Well-formedness.** The model and every variant pass the checks of the prover. The check of
   what a rule can derive from its premises is made on the model and names only the eight rules that
   the header states: those that take a key out of a message by its form; a check that runs out of
   time is a failure. Every step of a device
   names the group it acts in, as its premises say (`keys_acts.py`): the rules on a device that holds
   the closure of its group, has moved or was removed speak of that note, so a step without it would
   be left to such a device. Every lemma, every line of the header that names a variant, and every
   variant is read: a variant must change a rule, a macro or a restriction of the model, not only the
   small world it is searched in, and the model has no directive of the preprocessor but `#ifdef`,
   `#else` and `#endif`. The sources the prover computes for the model take every message
   apart completely: a message left half taken apart makes every search that meets it grow without
   end, so the checks do not start then.
2. **Lemmas.** Every lemma must be verified. The comment above each says what it is and where the goals
   ask for it: the goal, the axiom or the section of [`goals.md`](../../docs/spec/goals.md) and its words,
   in quotation marks, and a short statement, which the check prints with the result. `keys_names.py`
   reads these comments and the list of variants, and fails on a lemma with no such place, on words that
   do not stand there, on a lemma that no variant breaks and on a name that is not made of whole words.
   There are four kinds:
   - a **property** holds in all runs;
   - a **helper** holds in all runs and serves only the proof of the properties it names. Five lemmas are
     used by the ones after them: the secret encapsulated to a session stays with its two sessions, a
     device learns the group states of one group until an owner key update, the code secret stays with
     its holders, a session of an uncaptured device is announced only by that device, and a device moves
     to the next epoch only by a record the next owner key approved, unless that key is revealed or is no
     key of a group owner;
   - a **run** is one the prover must build, named by what happens in it: a bootstrapping by a long code
     and by a short one, two members that exchange packets, a pipe made again after its end, the owner
     key update and the closure with their members behind, a former host, a new device that becomes the
     host from a group copy after the host is lost, a member that becomes the host, a group that goes on
     after its owner key, the key that confirmed it or the new host is stolen, a removal and a new
     group state brought by anybody, and a device that finds its key copied;
   - an **exception** is a run too. A property names its exceptions, such as a session captured while it
     ran, and for every exception there is a run the prover must build, in a small world stated in the
     lemma, with no capture the exception does not name: an exception no run reaches would make the
     property say less than it seems to. One exception has no run: the capture of the host in the lemma
     on the display names of a certificate packet. The host keeps those names in persistent memory, so
     the lemma names its capture at any time, and no rule of the model gives them out.

   A run whose exception has nothing to do with an owner key update may be shown in one epoch; the
   lemma then says so. A run may also name every honest step it is made of and say that there is no other:
   it is then one run of the model, and the prover is spared the search for the steps. The run of
   `read_code_admits_a_device_that_took_no_group`, in which a host files an admission request
   under a leaked code secret, is narrower than its exception: the code is long, the host founded
   the group and the group owner has approved no group state yet, and the run has one exchange.
   It shows that the exception is reached, not that a short code or a later group state reaches it.
3. **Variants.** The header of `keys.spthy` lists variants of the model with one defect each, named
   `WITHOUT_...` by the check they leave out, and the lemma each must falsify; the prover must find the
   counterexample. The output calls it a **breakage** of that lemma and says after `when` what the
   variant changes. A variant is searched in
   a small world, stated in the model: two devices, one session of each, no more moves of the
   adversary than the counterexample needs, and one epoch where the defect has nothing to do with an
   owner key update. A run of the small world is a run of the variant, so
   the counterexample stands. For many variants the lemma is stated, in that variant only, for one
   run named step by step, with any other step making it hold; a counterexample to that narrower
   statement is one to the lemma; that narrower statement holds wherever the lemma does. So is the variant
   in which a device that holds a group takes another: its counterexample is a device that founds two
   groups and learns a group state of each. Every property
   and every helper is named by at least one variant,
   so no lemma holds for a reason other than the rule it is there for. That is not completeness: a
   variant shows that one check is needed for its lemma, not that the lemmas say everything the format
   asks of a device, nor that no other defect of an implementation breaks them.
4. **Rules bound twice.** Where a rule has a second line behind it, the header lists the variants
   that drop one line and the lemma each must keep, and the prover must verify it; the output says that
   the lemma **holds** when the variant changes that line. The prover takes
   every lemma used by others above the one it checks as given, so each of those is checked to be
   kept by that variant as well. The epoch of a group state is named in the confirmation of the owner key,
   which signs the group states of one epoch only, and again in the signature on the state: a group
   state stays approved by the group owner without the second line. The group is
   named in the announcements and in the key of the packets: the variant that drops both lines is in
   the list of 3 and is searched in one epoch; the two that drop one are checked in its small world
   with one owner key update besides, approved once and passed by one device, which then holds the
   group it left and the group it moved to. The world of one epoch is a part of that one, so the two
   answers are of one world: with one line dropped the lemma must hold there, with both it must not.
   More than one owner key update, and two devices that pass one, are not in that world. In a
   bootstrapping the signature
   of the first announcement of the new device shows its key; the signature of its addressed
   announcement is the second line for that lemma, and is needed for another: without it the host
   and the new device do not agree on the announcements of the exchange, which a variant in the list
   of 3 must show.

The search for a run, of a lemma that is a run to be built and of the counterexample of a variant,
goes without the rules it does not need. `NO_PIPE_END` leaves out the rule `EndPipe`, the only rule that
ends a pipe, with the restriction that then binds nothing and the cases of one answer per pipe that
follow an end, unless the check is about the pipe. `NO_GROUP_COPY` leaves out the rules `ProveNextKey` and
`TakeCopy`, by which a new device takes its group from a group copy, unless the check is about the copy.
What is left is the model without its runs that take those steps: a run found so is a run of the model,
and a variant that needs one of the steps for its counterexample fails its check. A lemma that holds in
all runs, a variant that keeps a lemma, and a check that names what a flag leaves out never get that flag;
`check_keys.sh` checks the places of the two flags and prints the hash of the model with both off, and a
line of its output ends with what was left out.

`JOBS` sets how many checks run at the same time, `CORES` the cores of one prover and `MEM` its
largest heap; none changes an answer. A check that ends with no answer under `MEM` is asked again
after the others with the heap `MEM2` (no limit when it is not set), `JOBS2` such checks at the same
time (one when it is not set). `TIMES` names the output
of an earlier run of the check: the checks are then started from the longest to the shortest by the
seconds printed there, and a check with no time there is started first. The order changes no answer;
it shortens the whole run, since the long checks do not end alone after the others. `PREPARE_JOBS` sets how many
runs of the prover go at the same time before the first check. `ONLY` names a file with the checks to
make, and the last line is then `PART PASS`. The tools: Tamarin 1.12.0, and Maude 3.5.1, which Tamarin
starts itself. The programs, the methods and the literature are listed in
[`../README.md`](../README.md#tools-methods-and-references).

## What the model leaves out

Permissions, numbers, thresholds and limits are in `../bus/bus.pyv`. The time limit of a
bootstrapping code, the number of failed attempts and the time after which the window of a short
code closes (here one step closes it), the session lifetime, the carrier of a bootstrapping code and of the keys that
cross outside the bus at the creation of a group, and the sizes of messages are outside this model. The salt of a display name is left
out: the two names a device compares are public here, and a hash only binds its name.

A packet here is its kind and a header in the clear and a sealed content. The sequence number, the
nonce and the key pointer of a packet of the format (Sections 9.1 and 9.2) are left out, and the
cipher of the model takes no nonce: that a sender never seals two packets with the same key and
sequence number is a rule of the format that no lemma here covers.

The signed group state names the host by the index of its line, as in the format, and a device
takes for the host the key of the line proved to it at that index (Sections 7.4 and 9.9); the
variant `WITHOUT_COMPARISON_OF_HOST_LINE_INDEX` drops the comparison of the two indexes. An index is
a public value here, and the order of the lines by index plays no part. A device that learns of its
removal does not learn the host of that group state.

A group state certificate is signed as a whole, as in the format (Section 6.7), and the lemma
`certificate_is_taken_whole_as_the_one_the_host_signed` shows that the whole a device takes is the one
whole the host signed under its number. The whole is a public value here, and what it says of a
member is a function of the whole and the member: which members it names, and that it names every
suspension and every revoked key, are in `../bus/bus.pyv`. That the host signs one whole under one
number is a restriction, `OneCertificate`: in the format the host keeps the last certificate it
issued in nonvolatile memory and certifies only under a higher number.

The host bootstraps no device whose key it holds as copied (format, Sections 7.3 and 8.4): a
restriction, `CopiedKeyNotBootstrapped`, and the lemma
`host_bootstraps_no_device_whose_key_it_holds_as_copied`. A device here takes evidence of any key and
holds it for good; the format has the host take it of the key of a line of its group state and hold
it while that state has the line, so the host here refuses in more runs than the format has it refuse.

The capture of a host gives the display name of an admission request it filed when the new device
proposed that name to this host. This keeps nothing from the adversary: a name filed in any other
way the adversary knew before the host filed it, which the lemma `admission_request_keeps_the_name_its_device_proposed` states.
