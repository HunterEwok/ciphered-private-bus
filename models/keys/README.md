# The keys and messages of the bus

`keys.spthy` is the symbolic model (Tamarin) of what proves the origin of the messages of the bus:
the owner's approval of a main state and of the closing of the group, the change of the owner key
to a successor key, a list of star decisions and
a report of the main host, a session announcement, a packet of a transfer, and the introduction of
a new device to a group by an invitation.
`../bus/bus.pyv` is the model of the bus itself; it takes these facts as assumptions on the
environment (assumptions 1, 2, 3, 5 and 9 in its header). Here they are lemmas.

The model does not name the algorithms. A signature, a key encapsulation, an authenticated
encryption and a hash are perfect primitives. The lemmas are about the messages built from them;
whether a suite of real algorithms meets that idealisation is outside the model.

## The design in the model

- The owner has a signing key and chooses the suite number of its group. An era is the time of one
  owner key; the group is the public half of the owner key together with the number of the era, and
  every approval of the owner names both. A device has a persistent
  signing key. At every start it takes a session key, a key pair of a key encapsulation mechanism,
  kept in volatile memory only, and a start number it has never used.
- The owner signs a main state as the root of a hash tree, with the number and the main host of the
  state; each line of the state names one member, and a device takes a line with its proof of
  inclusion under the signed root. The hash is ideal in the model.
- Every signed message begins with a label, the suite number, the group and the key of the signer.
  The first announcement of a new device has, in place of the suite number and the group, what its
  invitation names of them.
- A session announcement is signed with the persistent key. It carries the session key, the start
  number and an addressee: nobody, or one session of one device together with a secret encapsulated
  to that session.
- Two session announcements of one device with one start number and two session keys, each with its
  signature, are evidence that the key of that device is copied. A device checks the two signatures
  and compares the numbers and the keys itself, whoever brings the announcements.
- A device answers a session of a group member once, with an announcement addressed to it. It
  answers an announcement addressed to nobody or to its own session; an announcement addressed to
  another session is not taken. A device makes no exchange with itself.
- The key of the packets from one session to another is derived from the two encapsulated secrets,
  a label of the exchange, the suite number, the group and what the two addressed announcements
  say: both devices, both session keys and both start numbers. A packet is
  encrypted and authenticated with it; the authentication covers the kind of the packet and its
  header. A greeting, a data packet and a report are taken only under the key of an exchange of two
  members; under the key of an introduction only the two packets of the introduction are.
- The main host signs a numbered list of its star decisions as a whole: the main state, the number
  of the list, and for every star the decision about it or the word that there is none. A device
  takes a decision, or the word that there is none, only from a report: a packet of its own kind
  from a session of the main host of the main state the device holds, carrying the signed list.
  The model takes a list one entry at a time, each entry signed with the main state and the number
  of its list; which list is the newer is in `../bus/bus.pyv`.
- The owner may hand the group to a successor key. The successor key signs the first main state of
  the next era, which names the group it follows; the owner of the era signs once in the era the
  record of the change, which names the successor key, its era and suite, and that first state by
  hash. A device that holds both, with the suite of its group, moves to the group of the next era
  with the same persistent key and is not introduced again. The order of the eras, and that a
  device takes nothing of an earlier era, are in `../bus/bus.pyv`.
- A device that holds the closing of its group takes no step of an introduction as its host: it
  makes no invitation, answers no candidate and gives no line of a main state. That it announces
  no session and takes no announcement is in `../bus/bus.pyv`.
- A device that moved to the next era takes no step of an introduction as host of the group it
  left. That a device moves only to the era next after its own, and that a host which was replaced
  introduces no device, are in `../bus/bus.pyv`.
- Two announcements of one device with one start number and two session keys are seen only after
  its persistent key is captured; a device that sees them tells its application.
- In an introduction the new device announces its session with the number of the invitation and a
  tag made from the invitation secret, and the host answers only a candidate whose tag is right. The
  two exchange addressed announcements, and the invitation secret is added to the key. The host
  gives a line of a main state that names it as main host, the first state of an era included; the
  new device takes the group only when the owner's signature on the root and the proof of that line
  are right, gives its name, and the invitation is closed. An invitation may name the key of the new
  device, the key of the host and the group; a side takes only what its invitation names.

## What is checked

`sh check_keys.sh` prints one `PASS` or `FAIL` line per check, with the seconds it took, and ends with
`ALL PASS`.

1. **Well-formedness.** The model and every variant pass the checks of the prover. The check of
   what a rule can derive from its premises is made on the model and names only the five rules that
   the header states: those that take a key out of a message by its form. Every rule that writes or
   reads the record a host keeps of an invitation carries the note of a step of a host: the rules on
   a host that holds the closing of its group, or has moved, speak of that note, so a step without it
   would be left to such a host.
2. **Lemmas.** Every lemma is verified. Eight of them are runs the prover must build: an introduction
   that ends with the application of the new device, the same with a line of the first main state of
   an era, two members that learn a main state, exchange announcements, pass a data packet and take
   a report with a star decision, a device that moves to the next era and takes a line of its
   first main state, a member that takes the closing of its group, a device that moves through three
   eras with three owner keys and both approvals at each move, a session a device starts after a move and a member of the next era learns, and
   a session that ends. The first and the third, and the run of an introduction under a revealed owner
   key, are shown in one era. Three are used by other lemmas: the secret encapsulated to a session
   and the secret of an invitation stay with their holders, and a session of an uncaptured device is
   announced only by that device.
   A lemma that states a property names its exceptions, such as a session captured while it ran.
   For every exception there is a run the prover must build (`exception_...`), in a small world
   stated in the lemma: an exception no run reaches would make the lemma say less than it seems to.
   A run whose exception has nothing to do with a change of the owner key may be shown in one era;
   the lemma then says so.
3. **Variants.** The header of `keys.spthy` lists variants of the model with one defect each and
   the lemma each must falsify; the prover must find the counterexample. A variant is searched in
   a small world, stated in the model: two devices, one session of each, no more moves of the
   adversary than the counterexample needs, and one era where the defect has nothing to do with a
   change of the owner key. A run of the small world is a run of the variant, so
   the counterexample stands. Every lemma that states a property is named by at least one variant,
   so no lemma holds for a reason other than the rule it is there for.
4. **Rules bound twice.** Where a rule has a second line behind it, the header lists the variants
   that drop one of the two lines and the lemma each must keep; the prover must verify it, in the
   same small world as the variant that drops both lines, which is in the list of 3. The two answers
   are of one world: with one line dropped the lemma holds there, with both it does not. For the
   group named in the announcements and in the key of the packets that world has one era; the
   header of the model says what changes with a change of the owner key.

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

Rights, numbers, windows and limits are in `../bus/bus.pyv`. The time limit of an invitation,
the carrier of an invitation and the sizes of messages are outside this model.
