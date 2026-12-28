// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of open bootstrapping codes share (api.md 7.2): as many codes as a host has room for, and
//! the codes it reported closed.

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_code_close_reason, cpb_event_kind, cpb_status};

use crate::Failure;
use crate::group::{CODE_VALID_SECONDS, step_ok};

/// The open codes that the hosts of the tests have room for, at the most.
pub const MOST_CODES: u32 = 40;

/// The codes that `host` reported closed since `mark`, in the order it reported them: the number it gave
/// each, and why it closed.
#[must_use]
pub fn closed_codes(world: &World, host: usize, mark: usize) -> Vec<(u32, u32)> {
    world
        .events_since(Participant::Device(host), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED)
        .filter_map(|event| match &event.detail {
            EventDetail::Bootstrapping { code_id, close_reason, .. } => Some((*code_id, *close_reason)),
            _ => None,
        })
        .collect()
}

/// Whether the codes that `host` issued since it started can take every place it has. The place of a code that closed
/// unused is free at once, that of a used one later (api.md 7.2).
#[must_use]
pub fn may_have_no_place_left(world: &World, host: usize) -> bool {
    let is_of_the_host = |participant: Participant| participant == Participant::Device(host);
    let start = world
        .history
        .iter()
        .rposition(|entry| is_of_the_host(entry.participant) && matches!(entry.happening, Happening::PowerLost))
        .unwrap_or(0);
    let is_issued = |happening: &Happening| matches!(happening, Happening::Call(call) if call.is_ok() && call.function == "cpb_core_issue_bootstrapping_code");
    let since = world.history.get(start..).unwrap_or_default();
    let issued = since.iter().filter(|entry| is_of_the_host(entry.participant) && is_issued(&entry.happening)).count();
    let closed = closed_codes(world, host, start);
    let unused = closed.iter().filter(|(_, reason)| *reason != cpb_code_close_reason::CPB_CODE_USED.0).count();
    let places = world.devices.get(host).map_or(0, |holder| holder.config.limits.max_bootstrapping_codes);
    u32::try_from(issued.saturating_sub(unused)).is_ok_and(|taken| taken >= places)
}

/// Issues codes on `host` until it has no place for another; gives their numbers.
///
/// # Errors
///
/// The host refused a code for another reason, or opened more than `MOST_CODES`.
pub fn fill_with_issued_codes(world: &mut World, test: &str, host: usize) -> Result<Vec<u32>, Failure> {
    let mut issued = Vec::new();
    for _ in 0..=MOST_CODES {
        let (call, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        if call.status == cpb_status::CPB_STATUS_CAPACITY {
            return Ok(issued);
        }
        step_ok(world, test, "api.md 7.2", call)?;
        issued.push(code.code_id);
    }
    Err(Failure::from(format!("the host opened more than {MOST_CODES} codes")))
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::{Call, DeviceConfig};
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::world::{Entry, Happening};
    use cpb_simulator::{Participant, World};
    use cpb_sys::{cpb_code_close_reason, cpb_event_kind, cpb_status};

    use super::may_have_no_place_left;
    use crate::life_cycle_suite;

    #[test]
    fn a_code_takes_a_place_until_it_closes_unused() {
        const SEED: u64 = 1;
        const PLACES: usize = 2;
        let mut config = DeviceConfig::new(life_cycle_suite());
        config.limits.max_bootstrapping_codes = u32::try_from(PLACES).unwrap_or_default();
        let has_none_left = |happenings: Vec<Happening>| {
            let mut world = World::new(SEED);
            let host = world.add_device("host", config.clone());
            let of_the_host = |happening| Entry { time: 0, participant: Participant::Device(host), happening };
            world.history.extend(happenings.into_iter().map(of_the_host));
            may_have_no_place_left(&world, host)
        };
        let function = "cpb_core_issue_bootstrapping_code";
        let issued = || Happening::Call(Call { function, status: cpb_status::CPB_STATUS_OK });
        let closed = |reason: cpb_code_close_reason| {
            Happening::Event(Event {
                kind: cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED,
                state_version: 0,
                detail: EventDetail::Bootstrapping {
                    device: Vec::new(),
                    code_number: Vec::new(),
                    proposed_display_name: Vec::new(),
                    code_id: 1,
                    close_reason: reason.0,
                },
            })
        };
        assert!(!has_none_left(vec![issued()]));
        assert!(has_none_left(vec![issued(), issued()]));
        assert!(!has_none_left(vec![issued(), issued(), closed(cpb_code_close_reason::CPB_CODE_TIME_PASSED)]));
        assert!(has_none_left(vec![issued(), issued(), closed(cpb_code_close_reason::CPB_CODE_USED)]));
        assert!(!has_none_left(vec![issued(), Happening::PowerLost, issued()]));
    }
}
