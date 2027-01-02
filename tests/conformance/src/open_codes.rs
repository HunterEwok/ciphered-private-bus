// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of open bootstrapping codes share (api.md 7.2): a code of each kind, as many codes as a host
//! has room for, and the codes it reported closed.

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_code_close_reason, cpb_event_kind, cpb_message_kind, cpb_status,
};

use crate::Failure;
use crate::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_suites};
use crate::group::{CODE_VALID_SECONDS, step_ok};
use crate::runs::run_suite;

/// The open codes that the hosts of the tests have room for, at the most.
pub const MOST_CODES: u32 = 40;

/// The display name the new device proposes when it begins with a code.
pub const PROPOSED_NAME: &[u8] = b"new device";

/// Where a code the host holds open comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeSource {
    /// The host issued it (`cpb_core_issue_bootstrapping_code`).
    Host,
    /// The host issued it for one new device, which it names (`cpb_core_issue_bootstrapping_code`).
    HostForOneDevice,
    /// The new device issued it and the host took it (`cpb_core_accept_bootstrapping_code`).
    NewDevice,
    /// A short code of the new device that a person typed on the host (`cpb_core_enter_short_code`).
    Typed,
}

impl CodeSource {
    /// Whether the host issued the code, which then names the Group of one epoch (format 8.1).
    #[must_use]
    pub const fn is_the_host(self) -> bool {
        matches!(self, Self::Host | Self::HostForOneDevice)
    }
}

/// A code the host holds open: its number there, and the code the new device begins with, none for
/// a short code, whose registration the new device holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCode {
    /// Its number on the host.
    pub code_id: u32,
    /// The code itself, none for a short code.
    pub code: Option<Vec<u8>>,
}

impl OpenCode {
    /// Opens a code of `source` on `host` for `device`.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn of(world: &mut World, test: &str, source: CodeSource, host: usize, device: usize) -> Result<Self, Failure> {
        let (call, issued, code) = match source {
            CodeSource::Host | CodeSource::HostForOneDevice => {
                let named = world.key_reference_of(device)?;
                let named = (source == CodeSource::HostForOneDevice).then_some(named.as_slice());
                let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, named)?;
                let code = issued.code.clone();
                (call, issued, Some(code))
            }
            CodeSource::NewDevice => {
                let (call, own_code) = world.issue_device_bootstrapping_code(device)?;
                step_ok(world, test, "api.md 7.2", call)?;
                let (call, issued) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &own_code)?;
                (call, issued, Some(own_code))
            }
            CodeSource::Typed => {
                let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
                step_ok(world, test, "api.md 7.3", call)?;
                let (call, issued) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
                (call, issued, None)
            }
        };
        step_ok(world, test, "api.md 7.2, 7.3", call)?;
        Ok(Self { code_id: issued.code_id, code })
    }

    /// `device` begins bootstrapping with the code.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn begin(&self, world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
        let call = match &self.code {
            Some(code) => world.start_bootstrapping(device, code, PROPOSED_NAME)?,
            None => world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?,
        };
        step_ok(world, test, "api.md 7.2, 7.3", call)
    }

    /// The message of the new device that the host waits for once it has answered the first one
    /// (format 8.4, 8.6).
    #[must_use]
    pub const fn awaited(&self) -> cpb_message_kind {
        match self.code {
            Some(_) => cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
            None => cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
        }
    }
}

/// A code of each source, with a cipher suite that has it.
///
/// # Errors
///
/// The library supports no suite.
pub fn code_sources(test: &str) -> Result<Vec<(cpb_cipher_suite, CodeSource)>, Failure> {
    let suite = run_suite(test)?;
    let mut sources =
        [CodeSource::Host, CodeSource::HostForOneDevice, CodeSource::NewDevice].map(|source| (suite, source)).to_vec();
    sources.extend(short_code_suites().first().map(|suite| (*suite, CodeSource::Typed)));
    Ok(sources)
}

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
