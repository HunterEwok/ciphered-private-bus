<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Calls model

A Quint [model](calls.qnt) of calls (Sections 10.1 and 10.2 of the
[specification](../../docs/spec/requirements.md)): one target and the devices that call it; nonce
requests and the nonce slots; the order of the target's checks; the two open refusals and the
commander's automatic retries; the reply and the next nonce it carries; "reset nonces" and reboot of
the target; "reset nonces" at a commander and the one call in flight per target; rotation of the
target's sealing key; changes of the target's passport and revocation; the target ceasing to be
valid at a commander; and the commander's choice of the signing key. It is the fourth of the small
models of gate G0. [Abstractions](#abstractions) lists every abstraction.

## Instances

| Instance | Devices | Nonces | Key epochs (kept) | Calls per device | Target resets | Commander resets | Passport changes | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | `a`, `b`, root `r`, dishonest `x` | 7 | 3 (2) | 2 | 2 | 2 | 2 | Simulator in CI, witnesses |
| `tiny` | as `small` | 5 | 3 (2) | 2 | 1 | 2 | 2 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

The inductive instances `tiny_ind` and `small_ind` have the sizes of `tiny` and `small`.

### Why `small` is large enough

One target is enough: each target keeps its own slots, passport and key epoch, and a body sealed for
another target carries a nonce this target never issued, which the adversary already supplies. Every
property relates at most the following roles at the same time, and `small` holds each:

- `a`, a commander with both classes of action and a user-presence key; `b`, a commander with only the
  automatic action and no user-presence key, so that an action one of them may not sign meets one the
  other may (`permitted`, `keyChoice`, probes `no_right_check`, `presence_not_required`). A nonce
  issued to one is another device's nonce for the other (`freshNonce`). Either can lose its rights or
  be revoked (`slotsKnown`, `noReplyToInvalid`, probes `keep_revoked_slot`, `reply_to_revoked`);
- the root device `r`, with a user-presence key, whose passport gives its own keys only the automatic
  action, so that the root key signs the other one, and whose device key cannot (probes
  `root_device_all_rights`, `root_key_first`); a call it signs with the root key is not retried
  (`noConfirmRetry`, scenario `rootNotRetriedTest`);
- the dishonest device `x`, never named at the start, with its own device and user-presence keys: it
  asks for a slot it may not have, signs any action with any key it holds, and may be given a class by
  a passport change, so that the target, not the commander's rule, decides the right (probes
  `slot_for_anyone`, `no_right_check`, `presence_not_required`). A passport change between an honest
  commander's call and its arrival is what `revoked_calls` needs (scenario `staleViewTest`);
- two actions, which give every pair of classes (none, automatic, confirmation) under one passport;
- seven nonces: what a step does with a nonce depends only on whether it is the slot of the sending
  device, a value of another device, a consumed one, or one from before a reset, and seven give each of
  the three devices that can hold a slot a current and a stale value with one to spare for a retry;
- three key epochs with two kept: the epoch a body was sealed to, a newer one the target still opens
  (`retainedOpens`, probe `epoch_exact`), and one two steps on that makes the first stale
  (`epochGrows`, `refusalChecked`, probes `accept_any_epoch`, `any_refusal`, `strict_epoch`, scenarios
  `epochRetryTest`, `claimFirstTest`, `claimThenMismatchTest`);
- two calls per device, so that a body of an earlier call is replayed while a later call is in flight
  (`atMostOnce`); three bodies per call: the first and one retry after each kind of refusal
  (`oneRetryPerKind`, probe `retry_twice`);
- two resets of the target, a reset and a reboot or two resets, so that a nonce issued between them
  goes stale (`freshNonce`, probes `reset_keeps_slots`, `reboot_keeps_slots`), and a reboot finds a
  reply not yet sent (`rebootDropsReplies`); two "reset nonces" events at the commanders, which is
  what ends a call in flight (`endsAtReset`, probe `keep_in_flight`);
- two passport changes, so that a class is taken away and given back, or a device loses its last
  right (`slotsKnown`, probe `keep_revoked_slot`).

A third honest commander repeats `a` or `b`, since every property is about one device's slot, calls
and rights against the target's state. Further calls, epochs, nonces or resets repeat one of the
sequences above, and the proof covers them from every state of `IndInv`, not only from reachable ones.

## Properties

| Invariant | Requirement | Property |
| --- | --- | --- |
| `atMostOnce` | R-CALL-5, R-CALL-13 | P10: a call that is not idempotent is executed at most once, also across automatic retries |
| `freshNonce` | R-CALL-1, R-CALL-8, R-CORE-6 | P10: a nonce is consumed only if the target issued it to this device since its latest reset or reboot and did not consume it before |
| `permitted` | R-CALL-4 | P10: an action runs only for a device that may have a slot, signed by a key it holds, with the right and the key class under the target's current passport |
| `slotsKnown` | R-CALL-7 | P14: slots only for valid commanders named in the passport and for the root device |
| `mismatchKeepsSlot` | R-CALL-6 | P14: a mismatch does not change the slot |
| `ownerConsumes` | R-CALL-5 | a body whose signature does not verify consumes no nonce |
| `replyNonce` | R-CALL-5 | a reply carries the value the slot holds when the reply is sent |
| `noReplyToInvalid` | R-CALL-7 | no reply to a device that is no longer valid |
| `noConfirmRetry` | R-CALL-13, R-CORE-2 | a call signed with the user-presence key or the root key is never retried automatically |
| `oneRetryPerKind` | R-CALL-13 | per call, at most one automatic retry per kind of open refusal |
| `epochGrows` | R-KEY-3, R-CALL-13 | the key epoch a commander knows never goes back |
| `keyChoice` | R-CALL-4 | the commander signs with the key its rule chooses from its copy of the passport |
| `endsAtReset` | R-CALL-8 | a call in flight at the previous "reset nonces" event ends at this one |
| `replyFromValid` | R-CALL-8 | a reply is accepted only from a valid target |
| `staleOnMatch` | R-CALL-5, R-CALL-13 | "stale key epoch" answers only a body whose nonce matched the slot |
| `retainedOpens` | R-KEY-4, R-CALL-13 | a body sealed to an epoch the target still keeps is not refused as stale |
| `nonceInFlight` | R-CALL-8 | a commander takes a shown nonce only for a call in flight waiting for one |
| `rebootDropsReplies` | R-CORE-6 | a reboot cancels every reply not yet sent |
| `resetForgets` | R-CALL-8 | "reset nonces" leaves no held nonce at a commander with no call in flight |
| `refusalChecked` | R-CALL-13 | a "stale key epoch" refusal is taken only with a claim not below the known epoch and above the epoch of the latest body |

Step properties are checked by a monitor when the step is taken, on the common path of the step, so a
defect in the correct branch is seen as well as a mutant.

Probes, each expected to violate `safety`:

| Probe | Defect |
| --- | --- |
| `no_erase` | A matched nonce is not replaced |
| `mismatch_changes` | A mismatch replaces the slot with a new nonce |
| `slot_for_anyone` | A slot is created for a device that may not have one |
| `no_right_check` | An action runs without the right |
| `presence_not_required` | A confirmation-class action runs under the device key |
| `revoked_calls` | The target checks the passport it started with, not the current one |
| `retry_on_mismatch` | The commander retries a call that is not idempotent after a mismatch |
| `retry_confirmation` | The commander retries a call signed with the user-presence or root key after a newer key claim |
| `retry_confirmation_mismatch` | The commander retries a call signed with the user-presence or root key after a mismatch |
| `retry_twice` | The commander retries a call twice after the same kind of refusal |
| `accept_any_epoch` | The commander accepts a key claim that is not newer |
| `reset_keeps_slots` | "Reset nonces" does not erase the slots |
| `reboot_keeps_slots` | A reboot does not erase the slots |
| `keep_revoked_slot` | The slot of a device that stops being a commander, or is revoked, survives |
| `root_device_all_rights` | Every key of the root device has every right, not only the root key |
| `consume_before_sig` | The target consumes the nonce before it verifies the signature |
| `reply_stale_next` | The reply carries the nonce the slot took at the call, even after the slot was erased |
| `reply_to_revoked` | The target sends the reply to a device that is no longer valid |
| `root_key_first` | The root device signs every call with the root key |
| `keep_in_flight` | A call in flight stays in flight past the second "reset nonces" event |
| `accept_after_gone` | The commander keeps a call to a target that stopped being valid and accepts its reply |
| `epoch_first` | The target checks the key epoch before the nonce |
| `epoch_exact` | The target refuses a body sealed to a kept epoch that is not the latest |
| `reboot_keeps_replies` | A reboot keeps the replies not yet sent |
| `learn_idle` | A commander with no call in flight takes a shown nonce |
| `reset_keeps_nonce` | "Reset nonces" keeps the nonce held by a commander with no call in flight |
| `any_refusal` | The commander takes any "stale key epoch" refusal, whatever the epoch of its claim |

`retry_on_mismatch` and `accept_after_gone` need a specific sequence and are checked by the fixed
scenarios `retryOnMismatchProbe` and `acceptAfterGoneProbe` in [`scenarios.qnt`](scenarios.qnt): each
passes under its defect and cannot complete on the correct model. `strict_epoch` (the commander takes a
"stale key epoch" refusal only if its claim is above the epoch it knows, so a claim that arrived first
leaves the call waiting) violates no safety property: it is a progress defect, shown by the scenario
`strictEpochProbe` and by `probe_strict_epoch_ind` breaking `Progress`. The other scenarios show a replay
after a withheld reply that is answered with a mismatch, not retried, and still ends with the late
reply; an idempotent call retried once after a mismatch; a retry after a stale epoch executed once; a
confirmation-class call not retried and ending at the second "reset nonces" event; a reset making a
held nonce stale; the root device signing with the root key only what its passport does not give it;
a local refusal when no key may sign; a passport change between the call and its arrival answered with
"no right"; a reply after "reset nonces" carrying no next nonce; a reboot cancelling a reply not yet
sent; a call that waited for a nonce ending unsent; a revoked device losing its slot and its reply; a
claim that reaches the commander before the refusal, after which the refusal is still taken and the
call retried; the root device's root-key call not retried; and an idle commander forgetting a held
nonce at "reset nonces".

Non-vacuity witnesses, each expected to be violated: `witnessExecuted`, `witnessNoRight`,
`witnessStaleView`, `witnessNotServed`, `witnessUnknown`, `witnessNeverSent`, `witnessStaleNonce`,
`witnessStaleEpoch`, `witnessEpochRetryExecuted`, `witnessMismatchRetryExecuted`, `witnessLateReply`,
`witnessReplyNoNonce`, `witnessForgedDropped`, `witnessRootKey`, `witnessLocalRefusal`,
`witnessOlderEpochOpened`.

## Abstractions

- Signatures, sealing and the reply's encryption are perfect: nobody signs with a key it does not
  hold, opens a command or a reply, or forges a signed sealing key claim. Nonces are fresh counter
  values: a random 16-byte nonce is not guessed and does not repeat by chance.
- The network and every relay are a pool of every body and reply ever sent; any of them reaches its
  end at any time, any number of times, or never. Nonce answers and refusals are unsigned and in the
  open, so the adversary shows a commander any nonce value that appeared in the open and replays any
  sealing key claim the target signed. It also sends bodies whose signature does not verify, under any
  device's name and with any nonce seen in the open.
- One target; a body for another target is a body with a nonce this target never issued.
- A call names one of two actions; arguments, data and streams are not modelled. The checks after the
  nonce is consumed that belong to handlers and streams (action served, streams carried, a free stream
  slot) are one nondeterministic outcome "not served"; the streams model covers them.
- Membership is what the target's passport says: a class per action and device, and validity. A
  passport change sets one class of one device; a revocation clears a device for good; the root device
  is never revoked. At a commander, the target stops being valid at most once.
- The target is instantaneous up to the reply: an executed body leaves a reply sent in a later step,
  so a slot can be erased between the call and the reply. The order "erase, then execute" of R-CALL-5
  is a property of the implementation (storage test).
- The halt of a target and its halt proof are the membership model's (R-MEM-10).

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-CALL-1 | A slot exists per pair (commander, target), in RAM only | one target, `slots` per device; `freshNonce`; probes `reset_keeps_slots`, `reboot_keeps_slots` |
| R-CALL-1 | holds 16 random bytes | abstraction: fresh counter values |
| R-CALL-4 | executes only if the nonce matched and the key has the right under the passport | `freshNonce`, `permitted`; probes `no_erase`, `no_right_check`, `revoked_calls` |
| R-CALL-4 | the class of an action is the target's, from its passport | the target reads the class from `pp` at the call; scenario `staleViewTest` |
| R-CALL-4 | automatic by the device key, confirmation by the user-presence or root key | `permitted`; probe `presence_not_required` |
| R-CALL-4 | the root key has every right; the root device's other keys only the passport's | `permitted`; probe `root_device_all_rights`, scenario `rootDeviceKeyTest` |
| R-CALL-4 | the commander's core chooses the key from the passport, and refuses if none applies | `keyChoice`; probe `root_key_first`, scenario `localRefusalTest` |
| R-CALL-5 | check order: nonce, key epoch, signature, opening; then the slot takes a fresh value; then right and handler checks | branch order in `targetCall`; `freshNonce`, `staleOnMatch`; probe `epoch_first`, witnesses `witnessNoRight`, `witnessNotServed` |
| R-CALL-5 | a call that fails the signature is dropped and leaves the slot unchanged | `ownerConsumes`; probe `consume_before_sig` |
| R-CALL-5 | one nonce executes at most one action | `freshNonce`, `atMostOnce`; probe `no_erase` |
| R-CALL-5 | the reply carries the value the slot holds when sent; none if erased | `replyNonce`; probe `reply_stale_next`, scenario `replyAfterResetTest` |
| R-CALL-6 | on a mismatch the slot does not change | `mismatchKeepsSlot`; probe `mismatch_changes` |
| R-CALL-6 | the answer needs neither decapsulation nor a signature | the mismatch branch reads only the slot |
| R-CALL-6 | without a slot the answer is that to a nonce request | `mismatch`; scenario `resetStaleTest` |
| R-CALL-7 | slots only for named commanders and the root device; others not answered | `slotsKnown`; probe `slot_for_anyone` |
| R-CALL-7 | a call signed by the root key comes from the root device | `hasKey`: only the root device holds the root key |
| R-CALL-7 | a device that stops being a commander loses its slot in the same event | `slotsKnown`; probe `keep_revoked_slot` |
| R-CALL-7 | no reply to a device that is no longer valid | `noReplyToInvalid`; probe `reply_to_revoked`, scenario `revokedNoReplyTest` |
| R-CALL-8 | "reset nonces" and reboot erase all slots | `freshNonce`; probes `reset_keeps_slots`, `reboot_keeps_slots` |
| R-CALL-8 | raised from the host's uptime counter | abstraction: a nondeterministic event |
| R-CALL-8 | a commander forgets held nonces with no call in flight | `resetForgets`; probe `reset_keeps_nonce`, scenario `idleDropsNonceTest` |
| R-CALL-8 | an idle commander drops a Nonce answer | `learnOk`; `nonceInFlight`; probe `learn_idle`, scenario `idleDropsAnswerTest` |
| R-CALL-8 | one call in flight per target; a call waits in flight for a nonce | `cmdStart` guard; phase 1; `nonceInFlight`, probe `learn_idle` |
| R-CALL-8 | a call in flight at the previous event ends at this one, with a code if never sent, else unknown | `endsAtReset`; probe `keep_in_flight`, scenarios `neverSentTest`, `confirmNotRetriedTest` |
| R-CALL-8 | a call ends when its target is no longer valid; a reply only from a valid target | `replyFromValid`; probe `accept_after_gone` |
| R-CALL-13 | two open refusals, mismatch before stale epoch | branch order in `targetCall` |
| R-CALL-13 | refusals are unsigned and do not consume the nonce | the adversary forges them; the stale-epoch branch consumes nothing |
| R-CALL-13 | after "stale key epoch" one automatic retry with the same nonce and the new key | `epochRetry`; scenario `epochRetryTest` |
| R-CALL-13 | the refusal is taken if its claim is not below the known epoch and above the body's epoch | `refusalTaken`; `refusalChecked`; probes `any_refusal`, `strict_epoch` (progress), scenario `claimFirstTest` |
| R-CALL-13 | after "nonce mismatch" no automatic retry except an idempotent call; the call stays in flight and a late reply is accepted | `atMostOnce`; probe `retry_on_mismatch`, scenarios `replayNotRetriedTest`, `idempotentRetryTest` |
| R-CALL-13 | "no right" only after decapsulation, the nonce consumed | `freshNonce`; scenario `staleViewTest` |
| R-CALL-13 | at most one automatic retry per kind of refusal | `oneRetryPerKind`; probe `retry_twice` |
| R-CALL-13 | a call signed with the user-presence or root key is never retried automatically | `noConfirmRetry`; probes `retry_confirmation`, `retry_confirmation_mismatch`, scenario `rootNotRetriedTest` |
| R-KEY-3 | a sealing key claim on its own is taken only with an epoch above the known one; the known epoch never falls | `cmdClaim`; `epochGrows`; probe `accept_any_epoch` |
| R-KEY-4 | the target keeps the keys of the latest epochs | `epochOk` with two kept epochs; `retainedOpens`; probe `epoch_exact` |
| R-CORE-6 | nonce slots do not survive a reboot | `freshNonce`; probe `reboot_keeps_slots` |
| R-CORE-6 | reply keys do not survive a reboot | `rebootDropsReplies`; probe `reboot_keeps_replies`, scenario `rebootNoReplyTest` |

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states these lemmas: nonces are issued in order, each
to one device in one era, and only issued ones are consumed or shown; a slot holds a nonce issued to its
own device in the current era and not consumed, and only a device that may have a slot has one; the
root device is valid and a revoked device has no right; calls are started in order, an honest
commander signs with the key of its rule and the dishonest device with a key it holds; the bodies of a
call are sent in order over issued nonces and reached epochs, the bodies of an honest call that is not
idempotent share the nonce of the first, and a confirmation-class call has one body; a reply answers a
body whose nonce was consumed, a reply "done" means the call was executed, and an executed honest call
that is not idempotent consumed the nonce of its first body; a commander with a call in flight holds no
nonce, has made as many retries as it has bodies after the first, and, while it may still retry after
a newer claim, its latest body is sealed to an epoch not above the one it knows.

`Progress` (A10): an honest commander's call in flight always has a helpful input. Each conjunct
names a situation of the call by what the commander and the target hold, not by the guards of the
actions that move it on, and states that those actions are enabled together with the facts their
guards need that only `IndInv` gives: the latest body was sent, the slot holds a nonce of the
commander's own, of this era, not yet used, a retry is still allowed because the latest body counts the
retries made, and a reply is to a body that was sent and consumed. Waiting for a nonce, the target
answers (`answerOk`), the answer is taken (`learnOk`), and the nonce in the slot is one the target will
accept. If the latest body carries the nonce of its slot and the target can open it, the body is
consumed and leaves a reply to be sent. If it carries the slot's nonce and is sealed to an epoch the
target no longer keeps, an automatic call not yet retried for the epoch is refused with the claim of
the current epoch, which is taken, whether or not the claim reached the commander first, and makes it
retry. If it carries another nonce than the slot's, an idempotent automatic call not yet retried for a
mismatch is refused with the slot's nonce in the open, the target making a slot when there is none,
and is retried (`mismatchRetry`). A reply pending or sent for one of its bodies while the commander is
valid is sent (`targetReply`) and taken, which ends the call (`replyOk`). A call in flight at the
previous "reset nonces" event ends at the next one, so no call stays in flight for good. The probes
`probe_no_reply_ind`, `probe_no_epoch_retry_ind`, `probe_strict_epoch_ind`, `probe_keep_in_flight_ind`,
`probe_no_answer_ind`, `probe_no_mismatch_retry_ind` and `probe_reply_dropped_ind` break it.

`indInit` draws every variable one key and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/calls/check.py simulate               # CI run
bash models/run-inductive.sh -M calls -m small_ind   # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model calls -Split -WorkDir <folder> -Java <path to java>
```
