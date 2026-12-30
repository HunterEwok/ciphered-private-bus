// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Evidence that the key of a group member is copied reaches a device whose storage fails, and the same evidence
//! reaches it once more: the core asks at once to write it again, before the application has told it the time
//! (api.md 5.2), and acts on the evidence once the record is confirmed (format 7.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{Member, settle_network, step};
use cpb_conformance::kept_group::KeptGroup;
use cpb_conformance::observe::{reported_kind, required};
use cpb_conformance::waiting::{Application, Marks, come_to_rest};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x434F_5059_4147_4149;

/// The application takes every output after each step, and the core has the default room for them.
const TAKES_ALL: Application = Application { holds_few: false, leaves_events: false };

const REPORTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE;

/// The evidence comes to `holder`: gives the status of `cpb_core_receive` and whether the core asked to write the
/// record `kind` before anything else happened.
fn comes(
    world: &mut World,
    kept: &KeptGroup,
    holder: &Member,
    kind: cpb_record_kind,
) -> Result<(cpb_status, bool), Failure> {
    let (participant, mark) = (Participant::Device(holder.device), world.mark());
    let call = world.inject(participant, &kept.evidence.from_address, kept.evidence.bytes.clone())?;
    let asked = world.stores_asked_since(participant, mark);
    Ok((call.status, asked.iter().any(|(name, is_written)| *is_written && name.kind == kind.0)))
}

/// A host and a group member are given the evidence, whose record cannot be written, and then the same evidence with
/// storage that works: the second time the record is asked for at once, the evidence is reported, and in the end every
/// device refuses the copied key.
///
/// Requirement: T-022
/// Requirement: T-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn evidence_whose_record_failed_is_written_when_it_comes_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/copied_key_evidence_given_again.rs::\
                        evidence_whose_record_failed_is_written_when_it_comes_again";
    const EVIDENCE: cpb_record_kind = cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE;
    let kept = KeptGroup::new(TEST, SEED)?;
    let mut due = Marks::default();
    due.revoked.insert(kept.copied.reference.clone());
    let mut failed = Vec::new();
    for (name, holder) in [("host", &kept.group.host), ("group member", &kept.second)] {
        let mut world = kept.begun_again(TEST, SEED, (holder.device, TAKES_ALL))?;
        let mark = world.mark();
        world.fails_at_write.push((holder.device, EVIDENCE));
        let (first, is_asked) = comes(&mut world, &kept, holder, EVIDENCE)?;
        step(
            &world,
            TEST,
            "format 7.3, api.md 5.2",
            "a device that is given evidence of a copied key asks to write it, which fails, and does not report it",
            &format!("{name}: {first:?}, asked {is_asked}"),
            is_asked && !reported_kind(&world, holder.device, mark, REPORTED),
        )?;
        world.fails_at_write.clear();
        let (again, is_asked) = comes(&mut world, &kept, holder, EVIDENCE)?;
        let is_reported = reported_kind(&world, holder.device, mark, REPORTED);
        settle_network(&mut world, TEST)?;
        come_to_rest(&mut world, TEST, holder.device)?;
        let wrong = kept.wrong_marks(&mut world, &due)?;
        let observed = format!(
            "{name}: the evidence comes again: {again:?}, asked to write it at once {is_asked}, reported it {is_reported}; {}",
            wrong.join("; ")
        );
        let claim = required(
            TEST,
            &["T-022", "T-023"],
            "format 7.3, C.3; api.md 5.2",
            "a device whose write of copied key evidence failed and that is given the same evidence again asks at once \
             to write it, reports CPB_EVENT_COPIED_KEY_EVIDENCE once that is confirmed, and in the end the host has \
             revoked the key at every device",
        );
        if record(&world, claim, &observed, is_asked && is_reported && wrong.is_empty())? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
