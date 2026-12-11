# The keys and messages of the bus

`keys.spthy` is the symbolic model (Tamarin) of what proves the origin of the messages of the bus:
the owner's approval of a main state, a star decision of the main host, a session announcement, a
packet of a transfer, and the introduction of a new device to a group by an invitation.
`../anysize/bus.pyv` is the model of the bus itself; it takes these facts as assumptions on the
environment (assumptions 1, 2, 3, 5 and 9 in its header). Here they are lemmas.

The model does not name the algorithms. A signature, a key encapsulation, an authenticated
encryption and a hash are perfect primitives, so the lemmas hold for every suite of algorithms of
this form.

## The design in the model

- A device has a persistent signing key. At every start it takes a session key, a key pair of a key
  encapsulation mechanism, kept in volatile memory only.
- A session announcement is signed with the persistent key. It carries the session key and an
  addressee: nobody, the number of an invitation, or one session of one device together with a
  secret encapsulated to that session and the number above which the signer takes transfers of
  that device.
- A device answers a session of a group member once, with an announcement addressed to it. It
  answers an announcement addressed to nobody or to its own session; an announcement addressed to
  another session is not taken. The key
  of the packets from one session to another is derived from the two encapsulated secrets, the two
  devices and the two session keys. A packet is encrypted and authenticated with it; the
  authentication covers the kind of the packet and its header.
- An introduction is the same exchange with the invitation secret added to the key. The main host
  gives the key of the owner, the new device gives its name, and the invitation is closed. The
  main host does not introduce itself.

## What is checked

`sh check_keys.sh` prints one `PASS` or `FAIL` line per check and ends with `ALL PASS`.

1. **Well-formedness.** The model and every variant pass the checks of the prover.
2. **Lemmas.** Every lemma is verified. Two of them are runs the prover must build: an introduction
   followed by packets both ways, and two members that learn a main state, exchange announcements,
   pass a data packet and take a star decision. Two are used by other lemmas: the secret
   encapsulated to a session and the secret of an invitation stay with their holders.
3. **Variants.** The header of `keys.spthy` lists variants of the model with one defect each and
   the lemma each must falsify; the prover must find the counterexample. A variant is searched in
   a small world, stated in the model: two devices, one session of each, and no more moves of the
   adversary than the counterexample needs. A run of the small world is a run of the variant, so
   the counterexample stands. Every lemma that states a property is named by at least one variant,
   so no lemma holds for a reason other than the rule it is there for.

`JOBS` sets how many checks run at the same time, `CORES` the cores of one prover and `MEM` its
largest heap; none
changes an answer. The tools: Tamarin 1.12.0 and Maude 3.5.1.

## What the model leaves out

Rights, numbers, windows and limits are in `../anysize/bus.pyv`. The time limit of an invitation,
the carrier of an invitation and the sizes of messages are outside this model.
