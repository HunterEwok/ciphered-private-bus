<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Enrollment model

A Quint [model](enrollment.qnt) of device enrollment (Section 7 of the
[specification](../../docs/spec/requirements.md) and Appendix B, Section B.11): an introduction key
carried outside the bus in either direction, as a pairing code made by the device or an invitation
made by the root device; the introduction request; the join request through any member; the root
device's queue of waiting requests; and the owner's admission with the fingerprint. It is the second
of the small models of gate G0: it carries the inductive proof of the enrollment properties, and the
core model ([`models/core`](../core)) is linked to it by a monitor on every branch of its step.
Signatures, hashes and sealing are perfect here; Tamarin covers them. [Abstractions](#abstractions)
lists every abstraction.

## Instances

| Instance | Joiners | Members that forward | Introduction keys | Generations | Sealing epochs | Requests per member at the Root | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | `j`, `k` (with user presence) | `a`, the root device `r`, the compromised `c` | 4 | 3 | 2 | 2 | Simulator in CI, witnesses |
| `tiny` | as `small` | as `small` | 3 | 2 | 2 | 1 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

Every instance also has the adversary's own device key `x`. The inductive instances `tiny_ind` and
`small_ind` have the sizes of `tiny` and `small`.

### Why `small` is large enough

The safety proof runs at `small_ind`. Every property relates at most the following roles at the same
time, and `small` holds a copy of each:

- two joiners, one with a user-presence key and one without, so that a request that carries another
  presence key or name than the device signed meets a device that signed something else
  (`asSigned`, probe `sig_key_only`), and the adversary's own key is a third key that may be put in
  a request (`intended`, probe `no_fingerprint_compare`);
- three members that forward: an honest member, the root device itself (rule 7 of Section B.11), and a
  compromised member. The compromised member shares everything with the network adversary, so a
  second one would know nothing more and could send nothing more; its requests meet the honest
  member's at the Root's queue (`ownEvict`, probe `evict_any`);
- four introduction keys: a code, an invitation, a copy of either in the adversary's hands, and a
  second invitation or a new code that replaces the first. Introduction keys are compared only for
  equality, and every property is about one key and the requests made with it;
- three generations: a past one, the current one, and a future one that the adversary may put into
  an IntroHello signed with a copied code. Generations are compared only for equality and order with
  the current one (`invGen`, probe `old_invite`);
- two sealing epochs, an old one whose key the root device has destroyed and the current one: the
  device must seal again (Progress, probe `no_reseal_ind`);
- two requests per member at the Root, the least at which a full queue chooses which of the member's
  own requests to evict. The profile's value is 4 (Section 13.2); the count is compared only with the
  bound, so a larger bound repeats the same choice (`ownEvict`, probes `evict_any` and
  `evict_new_ind`).

A third joiner or a second honest member repeats one of these roles. The proof covers further
introductions, requests and admissions from every state of `IndInv`, not only from reachable ones.

## Properties

| Invariant | Requirement | Property |
| --- | --- | --- |
| `intended` | R-JOIN-6 | P4, N8: a device admitted by a pairing code is the device whose fingerprint the owner named |
| `asSigned` | R-JOIN-11 | P4: an honest device's passport carries exactly the presence key and name it signed |
| `oneInvite` | R-JOIN-9 | one invitation admits one device key |
| `invGen` | R-JOIN-9 | A2: an invitation admits only in the generation it was made for |
| `onePassport` | R-JOIN-7, rule 6 of B.11 | a device key holds at most one passport |
| `keptIntro` | R-JOIN-10, rules 4 and 5 of B.11 | A10: an introduction ends only by a new one, the device's own passport, a root change record of a higher generation, or a reboot of a joiner; never by an abort or anything else the adversary sends |
| `ownEvict` | R-JOIN-7 | P14: a member's requests evict only its own at the root device |
| `rootOnly` | R-JOIN-5 | A1: every passport is issued by the Root |

Step properties are checked by a monitor when the step is taken, as in the membership model.

`Progress` (A10) is proved from the inductive invariant: a device whose introduction can still
succeed always has a helpful input, and taking it strictly lowers its rank. An introduction can still
succeed when it is an invitation open in the current generation, or a code that an honest member
holds and that has given the device no generation other than the current one. The helpful inputs, in
order, are an IntroHello from that member, the root device's current sealing key claim, the device's
request, an honest member forwarding it, the owner admitting it with the device's fingerprint, and
the device's own passport.

Probes, each expected to violate `safety`:

| Probe | Defect |
| --- | --- |
| `no_fingerprint_compare` | The root device admits a code's request without comparing the fingerprint |
| `sig_key_only` | The root device does not verify the device's own signature |
| `keep_invite` | An admission leaves the invitation open |
| `old_invite` | A root change leaves the invitations open, and they are admitted in the new generation |
| `no_member_drop` | A request for a key that holds a valid passport is kept and admitted |
| `evict_any` | A full queue evicts another member's request |
| `close_on_abort` | The device ends its introduction on an abort |
| `acceptor_issues` | The compromised member issues a passport |

`evict_any` needs a specific sequence and is checked by the fixed scenario `evictAnyProbe` in
[`scenarios.qnt`](scenarios.qnt).

Probes of `Progress`, each expected to violate it from the inductive invariant:

| Probe | Defect |
| --- | --- |
| `probe_no_reseal_ind` | The device keeps the first sealing key claim it got and never seals again |
| `probe_evict_new_ind` | A full queue drops the new request instead of evicting one of the member's own |

Witnesses, each expected to be violated (the behaviour is reachable): admission by a code, by an
invitation, of the adversary's key with a copied invitation (N10), a device becoming a member, an
eviction, an introduction closed by a root change, and a tampered request dropped.

The fixed scenarios in [`scenarios.qnt`](scenarios.qnt) show both directions end to end, a copied
invitation (N10), a code read by the compromised member, a tampered request, sealing again after the
root device replaces its key, an abort, a root change, and eviction.

## Abstractions

What a green run of this model does and does not show:

- Signatures, hashes and sealing are perfect; Tamarin covers them. An introduction request is named by
  its content: the device key, the introduction key, the generation and the sealing epoch. The
  device's signature binds the key, the presence key, the name, the introduction key and the
  generation, so a request of an honest device cannot be moved to another introduction, key or
  generation, or changed, and only that device makes it. A request sealed to a destroyed sealing key
  cannot be opened by the root device.
- One bus. A pairing code read by the adversary can take the device into a bus of its own (N10); that
  admits nobody to this bus, and the model keeps only what the adversary can do here with the code,
  including an IntroHello with any generation.
- The members that forward are fixed: an honest member, the root device, and a compromised member that
  shares everything with the network adversary. Membership, revocation and root change records are
  the membership model's. Here a root change is one event that moves the generation; the passports of
  the past generation stop counting (their reissue to candidates is a membership step), and no
  invitation stays open.
- An acceptor checks an invitation against the Root's current list and its generation against the
  Root's. A stale acceptor only answers IntroAbort more often, and an abort is a hint the device keeps
  its introduction through (rule 5), as it does with the adversary's.
- The acceptor's own store of join requests and its quota at a relay belong to the relay model; here a
  request reaches the Root through an acceptor whenever the acceptor's checks hold, any number of
  times. The acceptor's expiry of a code it holds is not modelled; it only forwards less.
- The owner names the fingerprint of the device in front of them, an honest device. Which device that
  is, is the owner's input (N8). Rights and permits are the owner's input at the admission and travel
  in no message (note 2 of Section B.11); they are left out.
- The root device's queue evicts any of the member's own requests where the specification says the
  oldest; every choice is covered.

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-JOIN-1 | a joiner has at most one active code; a new code cancels the previous one | `makeCode` replaces the introduction; `keptIntro` allows only this replacement |
| R-JOIN-1 | an introduction key is one-time, of one suite; an invitation carries the algorithm | abstraction: one suite, keys named by number |
| R-JOIN-2 | the device learns the bus from the other side: the invitation, or an IntroHello signed with the code | `hello` (code), `placeInv` (invitation) |
| R-JOIN-2 | a higher generation closes the introduction | `closeRc`; witness `witnessClosed`; scenario `rootChangeTest` |
| R-JOIN-3 | the request is signed by the introduction key; the body is sealed to the root device's sealing key; the member forwards it in a join request | `introSig`, `rootOk` (epoch), `forward`; scenario `resealTest` |
| R-JOIN-4 | a passport is issued only after the owner admits on the root device; declining signs nothing | `rootOnly`; probe `acceptor_issues`; `admit` is the only issuing step |
| R-JOIN-5 | no sequence of messages without a Root signature makes a member; an acceptor cannot issue a passport | `rootOnly`; probe `acceptor_issues` |
| R-JOIN-6 | for a code, the root device admits only the key whose fingerprint the owner gave | `intended`; probe `no_fingerprint_compare`; scenario `codeReadByAdversaryTest` |
| R-JOIN-7 | the root device keeps one request per (introduction key, device key), a bounded number per member; a new one evicts the same member's | `forward`; `ownEvict`; probes `evict_any`, `evict_new_ind`; scenario `evictTest` |
| R-JOIN-7 | a request for a key that holds a valid passport is dropped | `rootOk`, `admitOk`; `onePassport`; probe `no_member_drop` |
| R-JOIN-9 | an invitation is listed open, cancelled by the owner, closed by the admission; none is open after a root change | `invite`, `cancelInv`, `admit`, `rootChange`; `oneInvite`, `invGen`; probes `keep_invite`, `old_invite`; scenarios `invitationTest`, `copiedInvitationTest` |
| R-JOIN-10 | the device keeps its introduction through aborts and NotFound, seals again to a newer claim, sends again, and erases the introduction when its own passport verifies | `abort`, `claim`, `sendReq`, `deliverPp`; `keptIntro`; probe `close_on_abort`; `Progress`; probe `no_reseal_ind` |
| R-JOIN-11 | the member checks the generation, the introduction key's signature, and that the introduction is open at it; the root device checks both signatures and the acceptor | `accOk`, `rootOk`, `devSig`; `asSigned`; probe `sig_key_only`; scenario `tamperTest` |
| N10 | a copy of an invitation can be admitted in place of the device it was meant for | witness `witnessCopyAdmitted`; scenario `copiedInvitationTest` |

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states these lemmas: an introduction key below the
counter is a code of one joiner or an invitation of a past or current generation, and an open
invitation is of the current generation and unused; a device's introduction is its own, it knows a
generation no higher than the current one unless the adversary holds its code, and an epoch the root
device reached; a request a device sent was made with its own introduction; a waiting request for an
honest key carries what that device signed and was made with its introduction, and one for the
adversary's key needs a copy of the introduction; every member has at most its bound of waiting
requests; and a passport is the Root's, issued under a used invitation or with the owner's
fingerprint of its key, carrying what an honest device signed.

`indInit` draws every variable one key and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/enrollment/check.py simulate                # CI run
bash models/run-inductive.sh -M enrollment -m small_ind    # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model enrollment -Split -WorkDir <folder> -Java <path to java>
```
