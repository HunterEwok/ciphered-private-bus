<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The keys and messages of the bus in ProVerif

ProVerif 2.05 proves all 34 properties of this model for any number of devices, groups and sessions.
Each of its 22 runs reaches the events of a property, and each of its 53 breakages gives an attack on
the property it breaks; one property has no breakage (see [Limits of the checks](#limits-of-the-checks)).
A property stated in several parts counts once for each of them.

These files are a second, independent model of the keys and messages of the bus, written from the
text of the specification ([goals](../../docs/spec/goals.md),
[glossary](../../docs/spec/glossary.md), [message format](../../docs/spec/format.md)) in another
tool, ProVerif [1, 2]. Like the model in [`../keys/`](../keys/README.md), it is a symbolic model
with an attacker that controls the network [3], for any number of devices, groups and sessions.

## What it checks

Each property carries, in the comment above it, the sentence of the goals that it states. A property
says who can have made or read a message, not which of two messages is newer.

| Part | Subject |
| --- | --- |
| `sessions.pv` | Session announcements, the keys of a pipe and the packets sent with them: origin, permission in the approved group state, secrecy of the payload, and what a compromised device, a compromised host and a stolen owner key do not expose, also after an owner key update has ended the session |
| `evidence.pv` | Evidence of a copied device key, and the announcement by which a device learns that another uses its key |
| `owner.pv` | What the group owner and the host sign: group states and the host that their line index names, owner key updates, group closure, group state certificates and their host numbers, removal, and the change of the host from a group copy |
| `bootstrap.pv` | Bootstrapping with a bootstrapping code of each of the three kinds, any number of times with one code: whose key gets an admission request, which group state and which host the new device takes, and that the host bootstraps no device whose key it keeps as copied |
| `short_code_spake2plus.pv` | Bootstrapping with a short bootstrapping code checked with SPAKE2+ [4]: the same questions, and that an attempt tests one guess |
| `short_code_sespake.pv` | Bootstrapping with a short bootstrapping code checked with SESPAKE [5], as with SPAKE2+ |

Three sentences of the goals are proved by a query that another property asks as well:
`owner_key_approves_only_its_own_epoch` asks that of `group_state_is_approved_by_the_group_owner`,
`host_records_suspensions_in_its_certificate` that of `certificate_is_issued_by_the_named_host`, and
`one_compromised_member_exposes_only_its_links` that of
`payload_is_read_only_by_sender_and_receiver`.

## The parts and the whole

The parts share `primitives.pvl`, and ProVerif checks each part by itself. That their properties hold
for the whole bus rests on the following argument, which ProVerif does not check.

- **Signing keys.** A device signs the messages of all parts with one key, and so does the group
  owner. Each signature names the kind of its message (format, Section 3.4), so in each part the
  attacker obtains signatures of the same keys on every kind that the other parts model, on content
  of its choice. This gives the attacker more than the whole bus does.
- **The host as a former new device.** A device that was bootstrapped may later become a host
  (format, Section 11.6). In the parts on bootstrapping, the key of a host is never the key of a new
  device in the same part; instead, the attacker obtains from it every signature that a new device
  makes.
- **Session key pairs.** Each part has its own, while on the bus the sessions of a bootstrapping go
  on to set up an ordinary pipe (format, Sections 7.2 and 9.9). A device uses a session private key
  only to open an encapsulation, and the secret it obtains only to derive packet keys. The key
  context begins with the kind of exchange: pair, bootstrapping or short code (format, Section
  10.2). So no packet key of one kind of exchange is a packet key of another, and a packet of one is
  not opened in another.

## How to read a result

`check_keys_proverif.sh` runs three kinds of check.

- **Property**: ProVerif must answer "true". The answer covers any number of sessions.
- **Run**: ProVerif must find a trace in which the events of a property happen, so that no property
  holds only because nothing happens.
- **Breakage**: the model with one check removed or one key exposed. ProVerif must find an attack on
  the property, so that the property depends on that check.

"Cannot be proved" is never a pass. ProVerif may answer so for a property that holds, because it
works on an abstraction of the processes; it does not answer "true" for a property that fails [1].

Runs and breakages use a narrower condition than the properties for a line in a list, an index in a
list and a key absent from the key tree. The narrower condition holds only where the full one does, so
each trace found is a trace of the full model. Properties use lists of any length.

A breakage may also leave out parallel branches of a process that its attack does not use, each named
in the model with the reason it is not needed. A run or a breakage may tell ProVerif not to unify
derivations while it looks for a trace, and a breakage may tell it which variables tell the names of
two copies of a process apart. All three change only the search: an answer "false" still comes with
a trace of the process, and the properties and runs keep every branch.

A property may tell ProVerif in the same way which variables tell the names of two copies apart, and
not to look for rules that follow from several others. Both change only the time that ProVerif takes
to build its rules: an answer "true" still proves the same statement about the same processes.

## Assumptions

About the parties, each with its place in the assumptions of the
[goals](../../docs/spec/goals.md#attacker-and-assumptions):

- Owner keys are secret except where an event of the model says that one is stolen (1).
- The group owner does not make two owner key updates with one next owner key, nor approve two group
  states with one number (1).
- The host keeps its last host number in nonvolatile memory, so each group state certificate that it
  issues gets a host number of its own (5).
- The algorithms of the cipher suite are ideal (2); see below.
- A device that is not compromised keeps its keys secret, and its session private key ends with its
  session (3).
- The boot count of a device only increases: it does not sign two session key pairs under one boot
  count (4).
- Only the host and the new device know a bootstrapping code, except where an event of the model says
  that it has leaked (8).
- The device on which the group owner approves is not compromised at that moment (9).
- Random values are fresh and independent (10).

Where the model gives the attacker more than the bus does:

- The attacker chooses the Group that a device holds, in place of the chain of owner key updates that
  led to it. The properties of `owner.pv` therefore hold for every Group.
- A host compares the key of a new device, at each step of a bootstrapping, with one key that the
  attacker chooses, in place of all the keys that it keeps as copied. A host that keeps many goes a
  step only where the host of the model goes it with each of them.
- With a short bootstrapping code, the attacker chooses the group state that the host sends.
- A device sets up a pipe with any device of its group state, not only with those it is linked to by
  a permission or through the host.
- The attacker obtains every signature that the other parts model, on content of its choice.
- The group owner signs with an owner key, on content of the attacker's choice, the four kinds of
  message that the format gives that key: group states, owner key updates, group closure and the proof
  of the next owner key.

A finished exchange with the true short bootstrapping code leaves no secret on the host (format,
Section 8.6). The new device's record of the short code is not captured, since it allows an offline
search of the code (format, Section 15).

## Primitives and what their models do not capture

| Primitive | Model | Not captured |
| --- | --- | --- |
| Signature | Signature with appendix that reveals its content and public key [1] | A second valid signature on the same content, and other subtle behavior of real schemes [6] |
| KEM | Ideal KEM with explicit randomness | Implicit rejection and binding properties [7] |
| AEAD | Ideal, with nonce and associated data | Nonce reuse, and limits on the use of one key |
| Hash, HKDF, HMAC | Functions without an inverse and without collisions | Attacks on the functions themselves |
| Diffie-Hellman in the short code exchanges | Exponents commute; the mask is taken off only with the same secret, as for encrypted key exchange [8]; guessing by weak secrets [9] | Small subgroups, checks of points, and the cost of the password hash |
| Inclusion proof, proof of absence | The list whose hash is the root | The shape of the tree |

## Limits of the checks

No breakage shows that the permission check of `transfer_needs_permission_in_approved_group_state` is
needed. Without that check ProVerif does not finish building its rules: each owner-approved group
state that a derivation goes through stays in the rule as a begin fact with the attacker facts of its
variables, and the rules grow with the number of such group states. The property itself is proved,
and the run `a_group_member_accepts_a_transfer` shows that a group member accepts a transfer.

## Outside this model

- Lengths, encodings and limits.
- The order of group states, host numbers and boot counts, and replay within a pipe.
- The number of attempts allowed with a short bootstrapping code, and the count of failed attempts.
  The model shows that the confirmation and the packet keys come from the key exchange, so an attempt
  tests one guess and gives no offline search.
- A session that goes on across group states. In the model a session belongs to the group state in
  which it begins, and both ends of a pipe hold that group state. On the bus a session outlives a new
  group state of its epoch, and the host also keeps a pipe with a group member of an earlier epoch
  (format, Section 7.1).
- Packets of the host: certificate packets, group state update packets, update unavailable packets,
  and the names that the host sends. In the model a device takes a group state certificate from the
  network, checked by its host signature alone.
- The step from an admission request to a line of a group state. A new device enters a draft only
  through an admission request (format, Sections 8.5 and 11.3); the model shows that the host holds
  none for a key it keeps as copied.
- That the host stays the same within an epoch (format, Sections 6.1 and 7.4).
- An attacker with a quantum computer.
- Loss of nonvolatile memory, and a copy of the random seed.

## Run the checks

The checks take about 1,700 seconds in all, one after another. The largest check needs about
4.5 GiB of memory, and nine need more than 1.5 GiB; the others need less than 1.2 GiB. By default the
script runs as many checks at once as the processors and the free memory allow, leaving 10 processors
and 8 GiB free; `CHECKS_AT_ONCE` sets the number. With 12 checks at once, all checks end
within about six minutes.

| Program | Version | Source |
| --- | --- | --- |
| ProVerif | 2.05 | <https://bblanche.gitlabpages.inria.fr/proverif/> |

```sh
bash check_keys_proverif.sh
```

The script prints the version of ProVerif, the hash of the code of the model (comments and empty lines
left out), a line for each check, and a summary by part and by kind.

## References

1. B. Blanchet. Modeling and Verifying Security Protocols with the Applied Pi Calculus and
   ProVerif. Foundations and Trends in Privacy and Security 1(1-2), pp. 1-135, 2016.
   doi:10.1561/3300000004
2. B. Blanchet, V. Cheval, V. Cortier. ProVerif with Lemmas, Induction, Fast Subsumption, and Much
   More. 2022 IEEE Symposium on Security and Privacy, pp. 69-86, 2022.
   doi:10.1109/SP46214.2022.9833653
3. D. Dolev, A. Yao. On the security of public key protocols. IEEE Transactions on Information
   Theory 29(2), pp. 198-208, 1983. doi:10.1109/TIT.1983.1056650
4. T. Taubert, C. A. Wood. SPAKE2+, an Augmented Password-Authenticated Key Exchange (PAKE)
   Protocol. RFC 9383, 2023. doi:10.17487/RFC9383
5. S. Smyshlyaev, E. Alekseev, I. Oshkin, V. Popov. The Security Evaluated Standardized
   Password-Authenticated Key Exchange (SESPAKE) Protocol. RFC 8133, 2017. doi:10.17487/RFC8133
6. D. Jackson, C. Cremers, K. Cohn-Gordon, R. Sasse. Seems Legit: Automated Analysis of Subtle
   Attacks on Protocols that Use Signatures. CCS 2019, pp. 2165-2180, 2019.
   doi:10.1145/3319535.3339813
7. C. Cremers, A. Dax, N. Medinger. Keeping Up with the KEMs: Stronger Security Notions for KEMs and
   Automated Analysis of KEM-based Protocols. CCS 2024, pp. 1046-1060, 2024.
   doi:10.1145/3658644.3670283
8. S. Bellovin, M. Merritt. Encrypted key exchange: password-based protocols secure against
   dictionary attacks. 1992 IEEE Computer Society Symposium on Research in Security and Privacy,
   pp. 72-84, 1992. doi:10.1109/RISP.1992.213269
9. B. Blanchet, M. Abadi, C. Fournet. Automated verification of selected equivalences for security
   protocols. The Journal of Logic and Algebraic Programming 75(1), pp. 3-51, 2008.
   doi:10.1016/j.jlap.2007.06.002
