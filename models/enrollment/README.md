<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Enrollment model

A Quint [model](enrollment.qnt) of device enrollment (Section 7 of the
[specification](../../docs/spec/requirements.md) and Appendix B, Section B.11): an introduction key
carried outside the bus in either direction, as a pairing code made by the device or an invitation
made by the root device; the introduction request; the join request through any member; the root
device's queue of waiting requests; and the owner's admission with the fingerprint or decline. It is the second
of the small models of gate G0: it carries the inductive proof of the enrollment properties.
Signatures, hashes and sealing are perfect here; Tamarin covers them. [Abstractions](#abstractions)
lists every abstraction.

## Instances

| Instance | Joiners | Members that forward | Introduction keys | Generations | Sealing epochs (total / retained) | Requests per member at the Root | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | `j`, `k` (with user presence) | `a`, the root device `r`, the compromised `c` | 4 | 3 | 3 / 2 | 2 | Simulator in CI, witnesses |
| `tiny` | as `small` | as `small` | 3 | 2 | 3 / 2 | 1 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

Every instance also has the adversary's own device key `x`. The inductive instances `tiny_ind` and
`small_ind` have the sizes of `tiny` and `small`. The fixed scenarios run at the sizes of `small`
with one request per member, so that one more request fills a member's place; the inductive probes
run at the size of `tiny_ind`.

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
  member's at the Root's queue (`ownEvict`, probe `evict_any`). Two honest members holding the same
  code each keep their own entry for one request, which the owner declines or admits once
  (`decidedOnce`, probe `admit_keeps_others`, scenario `twoAcceptorsTest`);
- four introduction keys: a code, an invitation, a copy of either in the adversary's hands, and a
  second invitation or a new code that replaces the first. Introduction keys are compared only for
  equality, and every property is about one key and the requests made with it;
- three generations: a past one, the current one, and a future one that the adversary may put into
  an IntroHello signed with a copied code or a lagging member's older one. Generations are compared
  only for equality and order with the current one (`invGen`, `genFromHolder`, probes `old_invite`,
  `rc_keeps_code`, `hello_no_auth`);
- two retained sealing keys (`KEEP_EP = 2`), the minimum allowed by R-KEY-4. Three successive
  epochs (`MAX_EP = 3`) are the smallest range that also reaches erasure. At epoch 3 the root
  device holds keys 2 and 3 and has erased key 1. This covers forwarding with a retained previous
  key, replay after erasure and resealing (`sealedToHeld`, `Progress`, probes `old_epoch` and
  `no_reseal_ind`);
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
| `withdrawnClosed` | R-JOIN-9 | a withdrawn invitation never admits as an invitation |
| `onePassport` | R-JOIN-7, rule 6 of B.11 | a device key holds at most one passport |
| `keptIntro` | R-JOIN-10, rules 4 and 5 of B.11 | A10: an introduction ends only by a new one, the device's own passport, a root change record of a higher generation, a reboot of a joiner with a code, or the device cancelling it; never by an abort or anything else the adversary sends |
| `ownEvict` | R-JOIN-7 | P14: a member's requests evict only its own at the root device |
| `acceptorChecks` | R-JOIN-11, rule 3 of B.11 | an honest member forwards only a request of the current generation, signed by the introduction key, of an introduction it holds: an invitation of the current generation, or a code given to it in the current generation whose device holds no passport yet |
| `claimOfGen` | R-JOIN-2 | a device takes the sealing key claim only under the generation it learned |
| `ppInIntro` | R-JOIN-10, Table 12.3 | a device takes its own passport only in an introduction, under the generation it learned |
| `restartForgetsEp` | Table 12.1 | a reboot keeps an invitation and its generation and forgets the sealing key claim |
| `closeOnlyHigher` | R-JOIN-2, rule 1 of B.11 | only a root change record of a higher generation closes an introduction (step monitor) |
| `sealedToHeld` | R-KEY-4, R-JOIN-3, R-JOIN-11 | the root device holds the request's sealing key when the request enters its queue (step monitor) |
| `helloSigned` | R-JOIN-2 | a device takes an IntroHello from the adversary only when the adversary holds a copy of its code, at every generation (step monitor) |
| `rootOnly` | R-JOIN-5 | A1: every passport is issued by the Root |
| `advNeedsCopy` | R-JOIN-11, N10 | the adversary's own key holds a passport only through a copy of the invitation it was admitted under |
| `genFromHolder` | R-JOIN-2 | a joiner holds a generation above the Root's only from the adversary holding a copy of its code |
| `queueBound` | R-JOIN-7 | at most the bound of waiting requests per member |
| `decidedOnce` | R-JOIN-4, R-JOIN-7 | no entry waits for a key that holds a passport, so the owner decides on each key once |

Step properties are checked by a monitor when the step is taken, as in the membership model.

`Progress` (A10) is proved from the inductive invariant: a device whose introduction can still
succeed always has a helpful input, the input's step is enabled, and taking it strictly lowers the
device's rank, computed in the state after the step by the same functions the steps use. An
introduction can still succeed when the device's passport is issued under the generation it learned,
when it is an invitation open in the current generation, or when it is a code that an honest member
holds in the current generation and that has given the device no generation other than the current
one. The helpful inputs, in order, are an IntroHello from that member, the root device's current
claim if the device lacks a held epoch, the device's request, an honest member forwarding it, the owner admitting it with
the device's fingerprint, and the device's own passport.

Probes, each expected to violate `safety`:

| Probe | Defect |
| --- | --- |
| `no_fingerprint_compare` | The root device admits a code's request without comparing the fingerprint |
| `sig_key_only` | The root device does not verify the device's own signature |
| `keep_invite` | An admission leaves the invitation open |
| `withdraw_keeps` | A withdrawal leaves the invitation open |
| `old_invite` | A root change leaves the invitations open, and they are admitted in the new generation |
| `no_member_drop` | A request for a key that holds a valid passport is kept and admitted |
| `evict_any` | A full queue evicts another member's request |
| `close_on_abort` | The device ends its introduction on an abort |
| `acceptor_issues` | The compromised member issues a passport |
| `acc_unchecked` | An honest member forwards a request without its checks |
| `rc_keeps_code` | A root change leaves the codes at the members, and a member forwards on a code of the past generation |
| `code_after_member` | A member keeps forwarding on a code after its device holds a passport |
| `no_intro_sig` | The root device does not verify the introduction key's signature |
| `hello_no_auth` | The device takes an IntroHello the adversary makes without its code |
| `close_any_gen` | A root change record that is not higher closes the introduction |
| `old_epoch` | The root device takes a request sealed to an epoch whose private key it has erased |
| `claim_any_gen` | The device takes a sealing key claim under a generation other than the one it learned |
| `reboot_drops_invite` | A reboot ends an invitation |
| `restart_keeps_ep` | A reboot keeps the sealing key claim |
| `pp_any` | The device takes its passport outside an introduction or under another generation |
| `no_bound` | A full queue keeps the new request without evicting |
| `admit_keeps_others` | An admission leaves the entries of the same key from other members waiting |

The `keepInviteProbe` scenario checks that admitting two keys under the same invitation violates
`oneInvite` when `keep_invite` leaves the used invitation open.

`evict_any`, `rc_keeps_code`, `code_after_member` and `admit_keeps_others` need a specific sequence and
are checked by the fixed scenarios `evictAnyProbe`, `rcKeepsCodeProbe`, `codeAfterMemberProbe` and
`admitKeepsOthersProbe` in [`scenarios.qnt`](scenarios.qnt).

The `oldEpochProbe` scenario delivers the same epoch-1 request at epoch 3. It checks both the
queue entry and the violation of `sealedToHeld`. The inductive probe `probe_old_epoch_ind` must
also violate `IndInv` in one honest forwarding step.

Probes of `Progress`, each expected to violate it from the inductive invariant:

| Probe | Defect |
| --- | --- |
| `probe_no_reseal_ind` | The device keeps the first sealing key claim it got and never seals again |
| `probe_evict_new_ind` | A full queue drops the new request instead of evicting one of the member's own |

Witnesses, each expected to be violated (the behaviour is reachable): admission by a code, by an
invitation, of the adversary's key with a copied invitation (N10), a device becoming a member, an
eviction, a member's entry replaced by its repeat, an introduction closed by a root change, a
tampered request dropped, a declined request, a withdrawn invitation, and an IntroHello of an older
generation from a lagging member.

The fixed scenarios in [`scenarios.qnt`](scenarios.qnt) show both directions end to end, a copied
invitation (N10) after which the device's own request can only be declined or admitted with its
fingerprint, a code read by the compromised member, a tampered request, acceptance under the previous
retained key (`previousHeldEpochTest`), rejection of epoch 1 at epoch 3 followed by successful
resealing to epoch 2 (`resealTest`), an abort, a root change, eviction, one request from two members
declined once and admitted once, the codes erased by a root change, a withdrawn invitation and a cancelled
introduction, a reboot keeping an invitation, an IntroHello of an older generation followed by
the root change record, an older IntroHello from the adversary holding a copy that is not counted as
a lagging member's (`advHelloNotStaleTest`), the root device refusing to forward a withdrawn
invitation that a lagging member still forwards (`rootRejectsWithdrawnTest`), and a device admitted by a code that reboots before it verifies its
passport and recovers with a new code (`rebootedCodeJoinerTest`).

## Abstractions

What a green run of this model does and does not show:

- Signatures, hashes and sealing are perfect; Tamarin covers them. One signature suite stands for the
  two suites of a generation: every check here is the same under either. An introduction request is named by
  its content: the device key, the introduction key, the generation and the sealing epoch. The
  device's signature binds the key, the presence key, the name, the introduction key and the
  generation, so a request of an honest device cannot be moved to another introduction, key or
  generation, or changed, and only that device makes it.
- The Root's epoch starts at 1 and advances by one on rotation. Private keys are represented by
  the window `ep - KEEP_EP < request epoch <= ep` over positive epochs (R-KEY-4). The adversary
  may retain all public claims up to `ep` and replay old ciphertext. The Root checks the window
  when opening a request. The queue stores the opened contents, so later rotation preserves them.
- One bus. A pairing code read by the adversary can take the device into a bus of its own (N10); that
  admits nobody to this bus, and the model keeps only what the adversary can do here with the code,
  including an IntroHello with any generation.
- The members that forward are fixed: an honest member, the root device, and a compromised member that
  shares everything with the network adversary. Membership, revocation and root change records are
  the membership model's. Here a root change is one event that moves the generation; the passports of
  the past generation stop counting (their reissue to candidates is a membership step), and no
  invitation stays open.
- The honest member `a` may lag behind the Root; the root device `r` never does. An IntroHello of
  `a` may carry an older generation: the device then takes no sealing key claim under it, so it
  sends no request, and the root change record closes the introduction (rule 1), so the device
  starts a new one (scenario `staleHelloTest`). `a` may forward an invitation of the current
  generation that the Root has already withdrawn or used; that request takes one of `a`'s own places
  in the queue until the owner declines it or a newer request of `a` evicts it, and it is never
  admitted as an invitation. `r` forwards only an open invitation, and its IntroHello carries the
  current generation. When `a` checks a request under a pairing code, it checks the code against the
  generation the code was given in, which is the Root's: a root change erases the codes it holds
  (R-MEM-12). A member that holds the passport of the code's device forwards no request under the
  code but still answers the device's IntroHello, so a device admitted by a code that rebooted before
  its passport verified fetches its passport (rule 3, scenario `rebootedCodeJoinerTest`); the model
  lets the member keep the code after it answered, which only adds IntroHellos the device already
  accepts. The order of an acceptor's checks and its abort codes (step 5 of Section B.11) only
  choose which hint the device reports; an abort is a hint the device keeps its introduction through
  (rule 5), as it does with the adversary's.
- The acceptor's own store of join requests and its quota at a relay belong to the relay model; here a
  request reaches the Root through an acceptor whenever the acceptor's checks hold, any number of
  times. The member's application may cancel a code at any time (`cancel_pairing_code`); the expiry of
  a code at its own second "reset nonces" event with no introduction frame of that code in between
  (Section B.11, rule 3) is such a cancellation; that each code keeps its own count is checked in the
  core model and its link (`codesExpireTest`, `codesOwnExpiryTest` in `models/core/link_enrollment.qnt`).
- The owner names the fingerprint of the device in front of them, an honest device. Which device that
  is, is the owner's input (N8). Rights and permits are the owner's input at the admission and travel
  in no message (note 2 of Section B.11); they are left out.
- The root device's queue keeps one entry per (introduction key, device key, member) and evicts any of
  the member's own entries where the specification says the oldest; every choice is covered.

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-JOIN-1 | a joiner has at most one active code; a new code cancels the previous one | `makeCode` replaces the introduction; `keptIntro` allows only this replacement |
| R-JOIN-1 | an introduction key is one-time, of one suite; an invitation carries the algorithm | abstraction: one suite, keys named by number |
| R-JOIN-2 | the device learns the bus from the other side: the invitation, or an IntroHello signed with the code | `hello` (code), `placeInv` (invitation) |
| R-JOIN-2 | a higher generation closes the introduction | `closeRc`; `closeOnlyHigher`; probe `close_any_gen`; witness `witnessClosed`; scenario `rootChangeTest` |
| R-KEY-4 | the root device retains private keys for the most recent epochs and erases evicted keys | `heldEpoch`, `sealedToHeld`; scenarios `previousHeldEpochTest` and `resealTest`; probe `old_epoch` |
| R-JOIN-3 | the request is signed by the introduction key; the body is sealed to the root device's sealing key; the member forwards it in a join request | `introSig`, `rootOk` (epoch), `forward`; `sealedToHeld`; probe `old_epoch`; scenario `resealTest` |
| R-JOIN-4 | a passport is issued only after the owner admits on the root device; declining signs nothing and leaves the other members' entries of the key | `rootOnly`, `decidedOnce`; probes `acceptor_issues`, `admit_keeps_others`; `admit` is the only issuing step, `decline` signs nothing; scenario `twoAcceptorsTest` |
| R-JOIN-5 | no sequence of messages without a Root signature makes a member; an acceptor cannot issue a passport | `rootOnly`; probe `acceptor_issues` |
| R-JOIN-6 | for a code, the root device admits only the key whose fingerprint the owner gave | `intended`; probe `no_fingerprint_compare`; scenario `codeReadByAdversaryTest` |
| R-JOIN-7 | the root device keeps one entry per (introduction key, device key, member), a bounded number per member; a repeat from the same member replaces its entry; a new one evicts the same member's; admitting a key drops all its entries | `forward`, `admit`; `ownEvict`, `queueBound`, `decidedOnce`; probes `evict_any`, `no_bound`, `admit_keeps_others`, `evict_new_ind`; scenarios `evictTest`, `twoAcceptorsTest` |
| R-JOIN-7 | a request for a key that holds a valid passport is dropped | `rootOk`, `admitOk`; `onePassport`; probe `no_member_drop` |
| R-JOIN-9 | an invitation is listed open, withdrawn by the owner, closed by the admission; none is open after a root change | `invite`, `cancelInv`, `admit`, `rootChange`; `oneInvite`, `invGen`, `withdrawnClosed`; probes `keep_invite`, `withdraw_keeps`, `old_invite`; scenarios `invitationTest`, `copiedInvitationTest`, `withdrawTest` |
| R-JOIN-10 | the device keeps its introduction through aborts and NotFound, seals again to a newer claim, sends again, and erases the introduction when its own passport verifies; the application may cancel it | `abort`, `claim`, `sendReq`, `deliverPp`, `cancelIntro`; `keptIntro`, `ppInIntro`; probes `close_on_abort`, `pp_any`; `Progress`; probe `no_reseal_ind` |
| R-JOIN-10 | a reboot ends a code and keeps an invitation with its generation; the claim is not kept | `restart`; `keptIntro`, `restartForgetsEp`; probes `reboot_drops_invite`, `restart_keeps_ep`; scenario `restartInviteTest` |
| R-JOIN-2 | the device takes an IntroHello only signed with its code, and the claim only under the generation it learned | `hello`, `claim`; `helloSigned`, `genFromHolder`, `claimOfGen`; probes `hello_no_auth`, `claim_any_gen` |
| R-JOIN-11 | the member checks the generation, the introduction key's signature, and that it holds the introduction; the root device checks both signatures | `accChecks`, `accOk`, `rootOk`, `devSig`; `acceptorChecks`, `asSigned`, `advNeedsCopy`; probes `acc_unchecked`, `sig_key_only`, `no_intro_sig`; scenario `tamperTest` |
| R-MEM-12, rule 3 of B.11 | a root change erases the codes a member holds; a member that holds the passport of a code's device forwards no request of the code and still answers its IntroHello | `rootChange`, `accOk`, `hello`; `acceptorChecks`; probes `rc_keeps_code`, `code_after_member`; scenarios `rootChangeCodeTest`, `rebootedCodeJoinerTest` |
| N10 | a copy of an invitation can be admitted in place of the device it was meant for | witness `witnessCopyAdmitted`; scenario `copiedInvitationTest` |

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states these lemmas: an introduction key below the
counter is a code of one joiner or an invitation of a past or current generation, and an open
invitation is of the current generation and unused; a device's introduction is its own, it knows a
generation no higher than the current one unless the adversary holds its code, and an epoch the root
device reached; a code a member holds was given to it in the current generation; a request a device
sent was made with its own introduction at an epoch the Root reached; a waiting request for an
honest key matches a send under that introduction in the current generation, including sends whose
sealing key has since been erased. A waiting request for the adversary's key requires a copy of the
introduction. No entry waits for a key that holds a passport; every member has at most its bound
of waiting requests; and a passport is the Root's, issued under a used invitation or with the owner's
fingerprint of an honest key, carrying what an honest device signed, and the adversary's key holds one
only through an invitation it holds a copy of.

`indInit` draws every variable one key and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/enrollment/check.py simulate                # CI run
bash models/run-inductive.sh -M enrollment -m small_ind    # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model enrollment -Split -WorkDir <folder> -Java <path to java>
```
