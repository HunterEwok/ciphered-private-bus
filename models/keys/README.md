<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The keys and messages of the bus

`keys.spthy` is the symbolic model (Tamarin) of what proves the origin of the messages of the bus:
the group owner's approval of a group state and of group closure, the owner key update, the group
state the host certifies and the message of the host that carries it, a session announcement, a
packet of a transfer, the evidence of a copied key, bootstrapping of a new device by a bootstrapping
code, and the sealed exchange of the group owner's tool with the host. `../bus/bus.pyv` is the model
of the bus itself; it takes these facts as assumptions on the environment (assumptions 1, 2, 3, 5, 9 and 10
in its header). Here they are lemmas. Some rest on restrictions that state a fact of a device: that it
never uses a boot count twice (`Once`), that a session that has ended can no longer be captured
(`EndedSession`), and the comparisons a device makes itself.

The model does not name the algorithms. A signature, a key encapsulation, an authenticated
encryption and a hash are perfect primitives. The lemmas are about the messages built from them;
whether a suite of real algorithms meets that idealisation is outside the model.

## The design in the model

- The group owner has a signing key and chooses the cipher suite of its group. An epoch is the time
  of one owner key; the group of one epoch is named by the public half of the owner key together
  with the number of the epoch and the hash of the next owner key, which the group owner keeps apart
  (the structure Group of the format), and every approval of the group owner names the group. A device has a persistent signing key. At every
  start it takes a session key pair of a key encapsulation mechanism, kept in volatile memory only,
  and a boot count it has never used.
- The group owner signs a group state as the root of a hash tree, with the number and the host of the
  state; each line of the state names one member, and a device takes a line with its proof of
  inclusion under the signed root. The hash is ideal in the model. A device takes what the group
  owner signs from anybody who brings it: a group state with its line, the owner key update record,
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
  one and announces a session under it, so it makes the evidence of its copied key itself; an old
  announcement of its own played again does nothing. In the model the session under the raised boot
  count is drawn as every session is, and the rule of the raise is the check that comes with it.
- A device answers a session of a group member once for each pipe of the two sessions, with an
  announcement addressed to it, and only a device whose line in a group state of the group it has
  learned. It answers an announcement addressed to nobody or to its own session; an announcement
  addressed to another session is not taken. A device makes no exchange with itself. A pipe ends with
  the erasure of its keys and of both encapsulated secrets; a new pipe of the same two sessions has new
  secrets, and nothing is taken under a key of an ended pipe. When a pipe ends is in `../bus/bus.pyv`. An exchange of two members
  and a bootstrapping exchange between the same two sessions are two exchanges, each with its own key.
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
  every device. The model takes a group
  state certificate one entry at a time, each entry signed with the group state and the number; which one
  is the newer is in `../bus/bus.pyv`. The host tells a member in a message of the same kind that it
  cannot bring it to its epoch (update unavailable).
- An owner key update, by pre-rotation (KERI: draft-ssmith-keri, 'Pre-rotation'). The record of the
  update names the group it leaves, the new owner key with its cipher suite and the new epoch, and the
  hash of the owner key after it, and nothing else: no host and no members. It is signed with the new
  owner key, the next owner key of the group it leaves, which shows itself in it; the owner key of the
  epoch left signs nothing of it, so its loss or theft neither moves the group nor closes it. The new
  owner key approves the group states of the next epoch as any owner key does. A device takes the
  record from anybody: it checks the signature, that the key that signed is the one whose hash its
  group holds, and that the record names its group and its cipher suite, and moves to the group of
  the next epoch with the same persistent key; it is not bootstrapped again. The host, the members and
  the permissions stay. The group owner may give the next owner key another cipher suite here, which
  is wider (in the format a group has one suite), so the suite a device compares in a record has a
  lemma of its own. The order of the epochs, and that a device takes nothing of an earlier epoch, are
  in `../bus/bus.pyv`.
- The owner key of an epoch is the next owner key of the epoch before it. A thief of that key, also
  after the group has moved on, signs a record of its own, and a device that lags in the epoch before
  takes it and moves into the thief's branch of the group, with any host; the model shows such a run.
  The owner's tool erases the copies of a past owner key that the bus holds, which is not modelled:
  here a past owner key may be stolen at any time.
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
  state signed by the owner key of the last of them. A device that passes an epoch belongs to its
  group also before it takes the closure or a group state there, as the format allows; the order of
  these steps is checked in `../bus/bus.pyv`.
- Every step a device takes as a member or as the host of a group names that group, and which group
  it names follows from what the step reads; `keys_acts.py` checks every rule against that. A device
  that moved from a group to the next epoch takes no step in the group it left. A device that has
  stopped takes no step after it: in the group whose closure it holds, from which the group owner
  removed it, or for which the host told it that it cannot bring it to its epoch; and in no group
  once it holds evidence that its own key is copied, or has raised its boot count on an announcement
  of its own key. Three steps are outside it: taking the closure, taking evidence, and the host that
  cannot bring a member of a group it left to its epoch saying so, which a stop forbids and a move
  does not. Some steps name no group, since the device holds none for them: a start, the end of a
  session or of a pipe, taking evidence, the window of a short code, and the first two steps of a new
  device; `keys_acts.py` lists each with its reason and takes no other. The steps of a session exchange are forbidden by a move to every device but the host of
  the group state they read, so the host that moved, or took the group closure, still answers a
  member of a group it left; it announces no session there itself, which is narrower: the member
  announces and the host answers. A device that has stopped comes back to no group with the same key: it comes back only by
  bootstrapping, with a new device key. That a device which holds the closure moves to no other group,
  and that a former host stops being host, are in `../bus/bus.pyv`.
- In a bootstrapping the new device announces its session with the code number and a
  tag made from the code secret, and the host answers only a new device whose tag is right. A short
  code is sent with neither: the host answers any new device, and the code secret in the key decides.
  The announcement of a new device that runs a short code therefore does not say which code it runs.
  For a long code the model shows that the device whose key the application names announced that
  session for the code; for a short code, that this device itself answered the host in that session
  with the code. With a short code the addressed announcement of the new device carries, under its
  signature, a key confirmation made from the code secret and the exchange, which the host checks
  (confirmV of SPAKE2+; with SESPAKE MAC_B, which the new device signs in a message of its own after
  MAC_A, format 8.6): it binds the answer of the device to the code, and a variant whose
  host does not check it breaks that lemma. The two exchange addressed announcements, and the code secret is added to the key. The host
  gives a line of a group state that names it as host; the new device takes the group only when the
  owner's signature on the root and the proof of that line are right, proposes its display name,
  which only the host reads, and the bootstrapping code is closed. A bootstrapping code may name the key of the new device, the key of
  the host and the group; a side takes only what its bootstrapping code names.
- A bootstrapping code is long, a secret of at least 128 bits, or short, a few digits a person types
  in. A short code runs through a password-authenticated key exchange (SPAKE2+, RFC 9383, or SESPAKE,
  RFC 8133, in the suite that uses it; one suite has no short code) whose output
  is mixed into the keys of the bootstrapping, so a recorded run tests no guess: the adversary tests
  one guess in each run it takes part in (the query TestPwd of password-based key exchange: Canetti,
  Halevi, Katz, Lindell and MacKenzie, 2005, Figure 2). Neither exchange itself is in the model: a short
  code runs through the exchange of a long one, with the key confirmation of the new device added, and
  one rule stands for the one guess of each attempt;
  every such guess is right. An attempt is each announcement and each answer of the new device, and
  each guess; none is made after the window of the code closes. The host is not stopped there, and a
  new device that ended its exchange before the window closed may still take the bootstrapping packet
  after it, which the format does not allow: both are wider than the format. A value made from a
  short code and sent, a tag or a code number, would let the adversary test every guess offline;
  the model gives the code to an adversary that holds one, and a lemma shows that none is sent.
- A removal. A device whose key a later group state of its group leaves out takes, from anybody, the
  state signed by the group owner and the proof that its key is absent from it; it then takes no step
  in that group. The host of that state is never absent from it. In the format the
  group state holds a second tree, of the keys of its members in sorted order, and the absence of a
  key is shown by the two leaves around it (as NSEC shows a name absent from a signed zone, RFC 4034,
  4). The model draws no second tree: a tree of the group owner either holds a line of a key or proves
  its absence.
- When the group owner names another host in a group state, its tool sends that state to the former
  host as well, and the former host stops being host (as a connection that loses a well-known name
  gets `NameLost`: D-Bus, Message Bus Names). The former host takes that state as any member does,
  and a former host whose line the state does not hold stops as a removed device; what it is to stop
  being host is in `../bus/bus.pyv`.
- The group owner's tool sends the host the messages of the group owner sealed to a session of the
  host (HPKE in base mode, RFC 9180, 5.1.1, in the manner of Oblivious HTTP, RFC 9458, 4.3 and 4.4).
  It takes the session key pair from the host's session announcement in the group and checks it
  with the device key of the host line. The group owner may name any key as host, so the tool seals to
  any host line. What it seals is secret, and the admission requests it takes are the host's, when
  the host is a device: a host key that is not a device's is the adversary's. A request carries an authorization, the group owner's signature over the group,
  the host, its session and the encapsulation; the host opens a request only with its own line as
  host of a group state of that group, and answers only such a request with the
  admission requests it holds, each signed with its device key and sealed with a key exported from
  the context of the request. The tool takes a response only if it opens with the context of its own
  request. The host keeps the display names and the admission requests in persistent memory, so
  the capture of its device gives them; it gives every display name the tool sealed to that host,
  opened or not (wider). The owner key and what the tool keeps of a request go together.

## What is checked

`sh check_keys.sh` prints one `PASS` or `FAIL` line per check, with the seconds it took, and ends with
`ALL PASS`.

1. **Well-formedness.** The model and every variant pass the checks of the prover. The check of
   what a rule can derive from its premises is made on the model and names only the seven rules that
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
2. **Lemmas.** Every lemma is verified. Nineteen of them are runs the prover must build: a
   bootstrapping that ends with the application of the new device, by a long code and by a short
   code that nobody guessed; two members that learn a group
   state, exchange announcements, pass a data packet and take a message of the host with an entry of
   a group state certificate; a setup packet between two members, also after one of them ended
   their pipe and made it again; a host that moves to the next epoch
   and then tells a member of the epoch it left that it cannot bring it to its epoch, once also
   after it took the group closure of the next epoch, over an exchange made after it; a host and a
   member that both move to the next epoch by the owner key update record, the member also taking its
   line there; a member that takes the closure of its group;
   a device that missed an owner key update and takes the closure of the next epoch; a device of an
   earlier epoch that takes a group state of the next epoch with the owner key update record, brought
   by anybody; a host that
   moves its group through three epochs with three owner keys; a session a host starts after a move and a
   member of the next epoch learns; a session that ends; a request of the group owner's tool that
   the host answers with an admission request the tool takes; a device whose key is copied that
   takes the adversary's announcement sent back by a member, raises its boot count, and whose evidence
   a device that is not captured takes; and a member that learned its line takes a later group state of
   its group, once one that leaves it out and once one that names another host, while that host takes no
   step at all: what the group owner signs needs nobody to deliver it; a former host is removed so too. Five are used by other lemmas: the secret
   encapsulated to a session stays with its two sessions, the code secret stays with its holders, a
   session of an uncaptured device is announced only by that device, the host answers only a request
   the group owner's tool made, and a device moves to the next epoch only by a record the next owner
   key approved, unless that key is revealed or is no owner key.
   A lemma that states a property names its exceptions, such as a session captured while it ran.
   For every exception there is a run the prover must build (`exception_...`), in a small world
   stated in the lemma, with no capture the exception does not name: an exception no run reaches
   would make the lemma say less than it seems to. Two exceptions have no run: the capture of the host
   in the lemma on the display names of a certificate packet and in the lemma on the name a new device
   proposes. The host keeps those names in persistent memory, so each lemma names its capture at any
   time, and no rule of the model gives them out.
   A run whose exception has nothing to do with an owner key update may be shown in one epoch; the
   lemma then says so.
3. **Variants.** The header of `keys.spthy` lists variants of the model with one defect each and
   the lemma each must falsify; the prover must find the counterexample. A variant is searched in
   a small world, stated in the model: two devices, one session of each, no more moves of the
   adversary than the counterexample needs, and one epoch where the defect has nothing to do with an
   owner key update. A run of the small world is a run of the variant, so
   the counterexample stands. For a few variants the lemma is stated, in that variant only, for one
   run named step by step, with any other step making it hold; a counterexample to that narrower
   statement is one to the lemma; that narrower statement holds wherever the lemma does. Every lemma
   that states a property is named by at least one variant,
   so no lemma holds for a reason other than the rule it is there for.
4. **Rules bound twice.** Where a rule has a second line behind it, the header lists the variants
   that drop one line and the lemma each must keep, and the prover must verify it. The prover takes
   every lemma used by others above the one it checks as given, so each of those is checked to be
   kept by that variant as well. The group is
   named in the announcements and in the key of the packets: the variant that drops both lines is in
   the list of 3, and the two that drop one are checked in its small world, so the two answers are of
   one world: with one line dropped the lemma holds there, with both it does not. That world has one
   epoch; the header of the model says what changes with an owner key update. In a bootstrapping the signature
   of the first announcement of the new device shows its key; the signature of its addressed
   announcement is the second line for that lemma, and is needed for another: without it the host
   and the new device do not agree on the announcements of the exchange, which a variant in the list
   of 3 shows.

The search for a run, of a lemma that is a run to be built and of the counterexample of a variant,
goes without the end of a pipe unless the check is about the pipe: `NO_PIPE_END` leaves out the rule
`EndPipe`, the only rule that ends a pipe, with the restriction that then binds nothing and the cases
of one answer per pipe that follow an end. That is the model without its runs that end a pipe: a run
found so is a run of the model, and a variant that needs the end of a pipe for its counterexample
fails its check. A lemma that holds in all runs, a variant that keeps a lemma and a lemma that names
the end of a pipe are never checked so; `check_keys.sh` checks the three places of the flag and prints
the hash of the model with the flag off, and each line of its output says when a check was searched so.

`JOBS` sets how many checks run at the same time, `CORES` the cores of one prover and `MEM` its
largest heap; none changes an answer. A check that ends with no answer under `MEM` is asked again
after the others with the heap `MEM2` (no limit when it is not set), `JOBS2` such checks at the same
time (one when it is not set). `TIMES` names the output
of an earlier run of the check: the checks are then started from the longest to the shortest by the
seconds printed there, and a check with no time there is started first. The order changes no answer;
it shortens the whole run, since the long checks do not end alone after the others. The tools: Tamarin 1.12.0, and Maude 3.5.1, which Tamarin
starts itself. The programs, the methods and the literature are listed in
[`../README.md`](../README.md#tools-methods-and-references).

## What the model leaves out

Permissions, numbers, thresholds and limits are in `../bus/bus.pyv`. The time limit of a
bootstrapping code, the number of failed attempts and the time after which the window of a short
code closes (here one step closes it), the session lifetime, the carrier of a bootstrapping code and of the keys that
cross outside the bus at the creation of a group, a request of the group owner's tool without an
authorization, and the sizes of messages are outside this model. The salt of a display name is left
out: the two names a device compares are public here, and a hash only binds its name.
