// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A device that took part in its group goes on after a restart (api.md 3.3, 5.2). It starts stopped only for a stop
//! that it recorded, or asked to record, and that nothing it took since has overtaken: a later group state that
//! names it, or a later epoch, ends what it recorded of a removal, and a later epoch what it recorded of the group
//! closure. What the application still holds of such a record, since its deletion failed or its write was reported as
//! failed, changes nothing. A host stays the host of the group state it holds, unless it asked to record that one as a member.

use std::collections::BTreeMap;

use cpb_simulator::Participant;
use cpb_simulator::world::{Entry, Happening};
use cpb_sys::{cpb_core_state, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

use crate::owed::Finding;

const SECTION: &str = "api.md 3.3, 5.2, 7.4; format 11.3";
const START_SESSION: &str = "cpb_core_start_session";
/// The roles in which a device takes part in its group, or is about to.
const GOING: [cpb_role; 4] = [
    cpb_role::CPB_ROLE_NEW_DEVICE,
    cpb_role::CPB_ROLE_MEMBER,
    cpb_role::CPB_ROLE_HOST,
    cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE,
];

/// The epoch of a device and the number of the group state it holds, in the order in which they grow.
type Place = (u16, u32);

fn place_of(state: &cpb_core_state) -> Place {
    (state.epoch, state.group_state_number)
}

/// What a device held when it asked to record why it stops; none until it is quiet after that.
#[derive(Clone, Copy, Debug)]
struct Asked {
    held: Option<Place>,
}

/// What one device showed and asked.
#[derive(Clone, Copy, Debug, Default)]
struct Device {
    last: Option<(cpb_role, Place)>,
    removal: Option<Asked>,
    closure: Option<Asked>,
    /// It asked to record a group state as a member: another device may be the host of its epoch too, if the group
    /// owner had two hosts made from copies of one epoch.
    membership: Option<Asked>,
    /// It asked to record that a key is copied; its own may be.
    has_evidence: bool,
    /// It lost its power and has not begun a session since.
    is_starting: bool,
    /// The first session after that was refused since the device had stopped.
    starts_stopped: bool,
}

impl Device {
    fn sees(&mut self, happening: &Happening) {
        match happening {
            Happening::PowerLost => self.is_starting = true,
            Happening::Call(call) if call.function == START_SESSION => {
                self.starts_stopped = self.is_starting && call.status == cpb_status::CPB_STATUS_STOPPED;
                self.is_starting = false;
            }
            Happening::StoreAsked { name, record: Some(_), .. } => match cpb_record_kind(name.kind) {
                cpb_record_kind::CPB_RECORD_REMOVED => self.removal = Some(Asked { held: None }),
                cpb_record_kind::CPB_RECORD_GROUP_CLOSURE => self.closure = Some(Asked { held: None }),
                cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE | cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE => {
                    self.has_evidence = true;
                }
                cpb_record_kind::CPB_RECORD_GROUP_STATE => self.membership = Some(Asked { held: None }),
                _ => {}
            },
            _ => {}
        }
    }

    /// Whether the device may have stopped for `reason`.
    fn may_stop_for(&self, reason: cpb_stop_reason) -> bool {
        match reason {
            cpb_stop_reason::CPB_STOP_REMOVED => self.removal.is_some(),
            cpb_stop_reason::CPB_STOP_GROUP_CLOSED => self.closure.is_some(),
            cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED => self.has_evidence,
            _ => true,
        }
    }

    /// The device shows `state`; `is_quiet` says whether its application has answered all it asked. What it does
    /// otherwise than the text says.
    fn shows(&mut self, state: &cpb_core_state, is_quiet: bool) -> Option<String> {
        let now = (state.role, place_of(state));
        let starts_stopped = std::mem::take(&mut self.starts_stopped);
        let is_wrong = match self.last {
            Some((before, _)) if state.role == cpb_role::CPB_ROLE_STOPPED => {
                starts_stopped && GOING.contains(&before) && !self.may_stop_for(state.stop_reason)
            }
            Some((cpb_role::CPB_ROLE_HOST, held)) => {
                state.role == cpb_role::CPB_ROLE_MEMBER && held == now.1 && self.membership.is_none()
            }
            _ => false,
        };
        let observed = is_wrong.then(|| {
            format!("role and group state {:?} before, {now:?} now, stop reason {:?}", self.last, state.stop_reason)
        });
        let (epoch, _) = now.1;
        let is_passed = |asked: &mut Asked| {
            if let Some(held) = asked.held {
                return now.1 > held;
            }
            asked.held = is_quiet.then_some(now.1);
            false
        };
        if state.role != cpb_role::CPB_ROLE_STOPPED {
            self.removal.take_if(is_passed);
            self.membership.take_if(is_passed);
            self.closure.take_if(|asked| is_passed(asked) && asked.held.is_some_and(|(before, _)| epoch > before));
        }
        self.last = Some(now);
        observed
    }
}

/// The oracle's memory of why each device may stop.
#[derive(Clone, Debug, Default)]
pub struct Stops {
    devices: BTreeMap<usize, Device>,
}

impl Stops {
    /// Looks at the `entries` of a step.
    pub fn sees(&mut self, entries: &[Entry]) {
        for entry in entries {
            if let Participant::Device(device) = entry.participant {
                self.devices.entry(device).or_default().sees(&entry.happening);
            }
        }
    }

    /// Forgets a device whose core was erased.
    pub fn forgets(&mut self, device: usize) {
        self.devices.remove(&device);
    }

    /// Looks at what a device shows after a step; `is_quiet` says whether its application has answered every store
    /// request.
    pub fn shows(&mut self, device: usize, state: &cpb_core_state, is_quiet: bool) -> Option<Finding> {
        let observed = self.devices.entry(device).or_default().shows(state, is_quiet)?;
        Some(Finding {
            section: SECTION,
            expected: "a device that took part in its group before a restart goes on in it from the records it holds, a \
                       host as the host, unless it asked to record why it stops and took nothing later since",
            observed: format!("device {device}: {observed}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Happening, RecordMark};
    use cpb_sys::{cpb_core_state, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

    use super::{Device, START_SESSION};

    const MEMBER: cpb_role = cpb_role::CPB_ROLE_MEMBER;
    const STOPPED: cpb_role = cpb_role::CPB_ROLE_STOPPED;
    const REMOVED: cpb_stop_reason = cpb_stop_reason::CPB_STOP_REMOVED;
    const CLOSED: cpb_stop_reason = cpb_stop_reason::CPB_STOP_GROUP_CLOSED;

    fn state(role: cpb_role, epoch: u16, group_state_number: u32, stop_reason: cpb_stop_reason) -> cpb_core_state {
        cpb_core_state { role, epoch, group_state_number, stop_reason, ..Default::default() }
    }

    fn asks(kind: cpb_record_kind) -> Happening {
        let record = Some(RecordMark { length: 0, hash: 0 });
        Happening::StoreAsked { store_id: 1, name: RecordName { kind: kind.0, index: 0 }, record }
    }

    /// Whether a device that asked to record `kind` in group state 1 of epoch 0 and then showed `later` may start
    /// stopped for `reason`.
    fn may_start_stopped(kind: cpb_record_kind, later: Option<(u16, u32)>, reason: cpb_stop_reason) -> bool {
        let mut device = Device::default();
        let none = cpb_stop_reason::CPB_STOP_NONE;
        assert_eq!(device.shows(&state(MEMBER, 0, 1, none), true), None);
        device.sees(&asks(kind));
        assert_eq!(device.shows(&state(MEMBER, 0, 1, none), true), None);
        if let Some((epoch, number)) = later {
            assert_eq!(device.shows(&state(MEMBER, epoch, number, none), true), None);
        }
        device.sees(&Happening::PowerLost);
        device.sees(&Happening::Call(Call { function: START_SESSION, status: cpb_status::CPB_STATUS_STOPPED }));
        device.shows(&state(STOPPED, 0, 0, reason), true).is_none()
    }

    #[test]
    fn a_later_group_state_ends_a_removal_and_a_later_epoch_a_closure() {
        const IN_THE_EPOCH: Option<(u16, u32)> = Some((0, 2));
        const IN_THE_NEXT: Option<(u16, u32)> = Some((1, 1));
        let (removal, closure) = (cpb_record_kind::CPB_RECORD_REMOVED, cpb_record_kind::CPB_RECORD_GROUP_CLOSURE);
        for (kind, later, reason, is_lawful) in [
            (removal, None, REMOVED, true),
            (removal, IN_THE_EPOCH, REMOVED, false),
            (removal, IN_THE_NEXT, REMOVED, false),
            (removal, None, CLOSED, false),
            (closure, None, CLOSED, true),
            (closure, IN_THE_EPOCH, CLOSED, true),
            (closure, IN_THE_NEXT, CLOSED, false),
            (cpb_record_kind::CPB_RECORD_OWN_LINE, None, REMOVED, false),
        ] {
            assert_eq!(may_start_stopped(kind, later, reason), is_lawful, "{kind:?} {later:?} {reason:?}");
        }
    }

    #[test]
    fn a_host_stays_the_host_of_its_group_state() {
        let none = cpb_stop_reason::CPB_STOP_NONE;
        let mut device = Device::default();
        assert_eq!(device.shows(&state(cpb_role::CPB_ROLE_HOST, 1, 2, none), true), None);
        assert!(device.shows(&state(MEMBER, 1, 2, none), true).is_some());
        assert_eq!(device.shows(&state(cpb_role::CPB_ROLE_HOST, 1, 2, none), true), None);
        assert_eq!(device.shows(&state(MEMBER, 2, 1, none), true), None);
    }
}
