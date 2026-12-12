# The keys and messages of the bus

`keys.spthy` is the symbolic model (Tamarin) of what proves the origin of the messages of the bus:
the owner's approval of a main state and of the closing of the group, a star decision and a report
of the main host, a session announcement, a packet of a transfer, and the introduction of a new
device to a group by an invitation.
`../bus/bus.pyv` is the model of the bus itself; it takes these facts as assumptions on the
environment (assumptions 1, 2, 3, 5 and 9 in its header). Here they are lemmas.

The model does not name the algorithms. A signature, a key encapsulation, an authenticated
encryption and a hash are perfect primitives. The lemmas are about the messages built from them;
whether a suite of real algorithms meets that idealisation is outside the model.

## The design in the model

- The owner has a signing key and chooses the suite number of its group. A device has a persistent
  signing key. At every start it takes a session key, a key pair of a key encapsulation mechanism,
  kept in volatile memory only, and a start number it has never used.
- Every signed message begins with a label, the suite number, the group and the key of the signer.
  The first announcement of a new device has, in place of the suite number and the group, what its
  invitation names of them.
- A session announcement is signed with the persistent key. It carries the session key, the start
  number and an addressee: nobody, or one session of one device together with a secret encapsulated
  to that session and the number above which the signer takes transfers of that device.
- A device answers a session of a group member once, with an announcement addressed to it. It
  answers an announcement addressed to nobody or to its own session; an announcement addressed to
  another session is not taken. A device makes no exchange with itself.
- The key of the packets from one session to another is derived from the two encapsulated secrets,
  a label of the exchange, the suite number, the group and what the two addressed announcements
  say: both devices, both session keys, both start numbers and both numbers named. A packet is
  encrypted and authenticated with it; the authentication covers the kind of the packet and its
  header. A greeting, a data packet and a report are taken only under the key of an exchange of two
  members; under the key of an introduction only the two packets of the introduction are.
- A star decision is signed by the main host. A device takes a decision, or the word that there is
  none, only from a report: a packet of its own kind from a session of the main host of the main
  state the device holds.
- In an introduction the new device announces its session with the number of the invitation and a
  tag made from the invitation secret, and the host answers only a candidate whose tag is right.
  The two exchange addressed announcements, and the invitation secret is added to the key. The host
  gives a line of a main state that names it as main host; the new device takes the group only when
  the owner's signature on that line is right, gives its name, and the invitation is closed. An
  invitation may name the key of the new device, the key of the host and the group; a side takes
  only what its invitation names.

## What is checked

`sh check_keys.sh` prints one `PASS` or `FAIL` line per check and ends with `ALL PASS`.

1. **Well-formedness.** The model and every variant pass the checks of the prover.
2. **Lemmas.** Every lemma is verified. Two of them are runs the prover must build: an introduction
   that ends with the application of the new device, and two members that learn a main state,
   exchange announcements, pass a data packet and take a report with a star decision. Two are used by other lemmas: the
   secret encapsulated to a session and the secret of an invitation stay with their holders.
   A lemma that states a property names its exceptions, such as a session captured while it ran.
   For every exception there is a run the prover must build (`exception_...`), in a small world
   stated in the lemma: an exception no run reaches would make the lemma say less than it seems to.
3. **Variants.** The header of `keys.spthy` lists variants of the model with one defect each and
   the lemma each must falsify; the prover must find the counterexample. A variant is searched in
   a small world, stated in the model: two devices, one session of each, and no more moves of the
   adversary than the counterexample needs. A run of the small world is a run of the variant, so
   the counterexample stands. Every lemma that states a property is named by at least one variant,
   so no lemma holds for a reason other than the rule it is there for.
4. **Rules bound twice.** Where a rule has a second line behind it, the header lists the variants
   that drop one of the two lines and the lemma each must keep; the prover must verify it, in the
   same small world as the variant that drops both lines, which is in the list of 3. The two answers
   are of one world: with one line dropped the lemma holds there, with both it does not.

`JOBS` sets how many checks run at the same time, `CORES` the cores of one prover and `MEM` its
largest heap; none changes an answer. The tools: Tamarin 1.12.0, and Maude 3.5.1, which Tamarin
starts itself. The programs, the methods and the literature are listed in
[`../README.md`](../README.md#tools-methods-and-references).

## What the model leaves out

Rights, numbers, windows and limits are in `../bus/bus.pyv`. The time limit of an invitation,
the carrier of an invitation and the sizes of messages are outside this model.
