// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the group owner's tool does with an owner key held outside the library once its epoch has
//! ended (format 11; api.md 5.4, 8): it asks the application to delete it from its key store,
//! reports a store that cannot, and asks no more for that key.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, OwnerKeys, owner_held_group, supported_suites};
use cpb_conformance::group::{Group, settle_network, step_ok};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::tool::KeyErasure;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_status, cpb_tool_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4552_4153_5552_4531;
/// The error code the key store gives when it cannot delete a key.
const KEY_STORE_ERROR_CODE: i32 = 0x4b53;
/// The error code given with a key the store deleted: none.
const NO_ERROR_CODE: i32 = 0;

/// The tool of `group` moves the group to the next owner key, its key store `owner` holding the
/// owner key after it; gives the key erasure requests the tool made since the move began.
fn move_to_the_next_owner_key(
    world: &mut World,
    test: &str,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
) -> Result<Vec<KeyErasure>, Failure> {
    let after_next = captured.new_owner_key(owner)?;
    let call = world.set_external_next_owner_key(group.tool, &after_next)?;
    step_ok(world, test, "api.md 5.4, 8", call)?;
    let mark = world.mark();
    let call = world.update_owner_key(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.5", call)?;
    settle_network(world, test)?;
    Ok(world.key_erasures_since(Participant::Tool(group.tool), mark).into_iter().cloned().collect())
}

/// How a list of key erasure requests reads in a result line.
fn described(erasures: &[KeyErasure]) -> String {
    let epochs: Vec<u16> = erasures.iter().map(|erasure| erasure.epoch).collect();
    format!("{} requests, for epochs {epochs:?}", erasures.len())
}

/// A tool whose owner keys are held outside the library moves the group to the next owner key: it
/// asks the application to delete the owner key of the epoch that ended, naming that epoch and that
/// key. The application answers that its store cannot delete it: the tool reports
/// `CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED` for that epoch with a log record of
/// `CPB_STATUS_KEY_NOT_ERASED`, and at the next move asks only for the key of the epoch that move
/// ended; a key the store deletes gives no such event (format 11; api.md 8).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_tool_asks_to_erase_an_ended_owner_key_and_reports_a_store_that_cannot() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_erasure.rs::the_tool_asks_to_erase_an_ended_owner_key_and_reports_a_store_that_cannot";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let tool = Participant::Tool(group.tool);
        let ended = world.group_of_tool(group.tool)?;
        let first = move_to_the_next_owner_key(&mut world, TEST, &captured, &owner, &group)?;
        let asked = match first.as_slice() {
            [erasure] => erasure.epoch == ended.epoch && erasure.public_key == ended.owner_key,
            _ => false,
        };
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 11; api.md 8",
            expected: "once the owner key update is confirmed, the tool asks once to delete the owner key of the \
                       epoch that ended, naming that epoch and that public key",
            strength: Strength::Required,
        };
        let observed = format!("{}; the epoch that ended {}", described(&first), ended.epoch);
        if record(&world, claim, &observed, asked)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let Some(request) = first.first() else { continue };
        let mark = world.mark();
        let call = world.confirm_key_erasure(
            group.tool,
            request.request_id,
            cpb_status::CPB_STATUS_KEY_NOT_ERASED,
            KEY_STORE_ERROR_CODE,
        )?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let reported = world.tool_events_since(tool, mark).iter().any(|event| {
            event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED.0 && event.epoch == ended.epoch
        });
        let logged = world.logs_since(tool, mark).iter().any(|log| log.status == cpb_status::CPB_STATUS_KEY_NOT_ERASED);
        let claim = Claim {
            expected: "a key store that cannot delete the key is answered with CPB_STATUS_KEY_NOT_ERASED: the tool \
                       reports CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED for that epoch and logs CPB_STATUS_KEY_NOT_ERASED",
            ..claim
        };
        let observed = format!("event reported: {reported}; logged: {logged}");
        if record(&world, claim, &observed, reported && logged)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let moved = world.group_of_tool(group.tool)?;
        let mark = world.mark();
        let second = move_to_the_next_owner_key(&mut world, TEST, &captured, &owner, &group)?;
        let only_the_new = !second.is_empty() && second.iter().all(|erasure| erasure.epoch == moved.epoch);
        for erasure in &second {
            let call =
                world.confirm_key_erasure(group.tool, erasure.request_id, cpb_status::CPB_STATUS_OK, NO_ERROR_CODE)?;
            step_ok(&world, TEST, "api.md 8", call)?;
        }
        let deleted_quietly = !world.tool_events_since(tool, mark).iter().any(|event| {
            event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED.0 && event.epoch == moved.epoch
        });
        let claim = Claim {
            expected: "the tool asks no more for a key its store could not delete: the next move asks only for the \
                       owner key of the epoch that move ended, and a key the store deletes is reported as no failure",
            ..claim
        };
        let observed =
            format!("{}; the epoch that ended {}; quiet: {deleted_quietly}", described(&second), moved.epoch);
        if record(&world, claim, &observed, only_the_new && deleted_quietly)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
