// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What devices tell of the display names of the group and of themselves (format 6.3, 7.4; api.md A.2). This part of
//! the oracle looks at every `CPB_EVENT_GROUP_STATE_ACCEPTED`, which gives both names or neither, and at every
//! `CPB_EVENT_GROUP_DISPLAY_NAMES`, which gives them once for the group state that was told last, if that came
//! without, and once after each start for the group state that a group member or a host has in its records.

use std::collections::BTreeMap;

use cpb_simulator::Participant;
use cpb_simulator::interface::EventDetail;
use cpb_simulator::owner::GroupStateOrder;
use cpb_simulator::world::{Entry, Happening};
use cpb_sys::{cpb_event_kind, cpb_role};

use crate::owed::Finding;

const SECTION: &str = "format 6.3, 7.4; api.md A.2";
/// The roles in which a host holds a group state: also after the group closure (format C.1).
const HOSTS: [cpb_role; 2] = [cpb_role::CPB_ROLE_HOST, cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE];

/// What the application of a device knows of the names in the group state it was told last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Names {
    /// It has them.
    Told(GroupStateOrder),
    /// It was told that group state without them.
    Lacking(GroupStateOrder),
}

/// The oracle's memory of the names each device told since its last start; a device without an entry has told no
/// group state since, and owes the names of the one it holds.
#[derive(Clone, Debug, Default)]
pub struct ToldNames {
    names: BTreeMap<usize, Names>,
}

impl ToldNames {
    /// Looks at the `entries` of a step.
    pub fn after_step(&mut self, entries: &[Entry]) -> Option<Finding> {
        let mut first = None;
        for entry in entries {
            let Participant::Device(device) = entry.participant else { continue };
            match &entry.happening {
                Happening::PowerLost | Happening::RecordsRestored => {
                    self.names.remove(&device);
                }
                Happening::Event(event) => {
                    let finding = self.told_by(device, event.kind, &event.detail);
                    first = first.or(finding);
                }
                _ => {}
            }
        }
        first
    }

    fn told_by(&mut self, device: usize, kind: cpb_event_kind, detail: &EventDetail) -> Option<Finding> {
        let EventDetail::GroupState {
            epoch,
            group_state_number: number,
            role,
            own_display_name,
            group_display_name,
            ..
        } = detail
        else {
            return None;
        };
        let order = GroupStateOrder { epoch: *epoch, number: *number };
        let lacking = [own_display_name, group_display_name].iter().filter(|name| name.is_empty()).count();
        let observed = |before: Option<Names>| {
            format!(
                "device {device}, role {role}, reported {kind:?} for group state {number} of epoch {epoch} without \
                 {lacking} of the two names; before that: {before:?}"
            )
        };
        if kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED {
            let names = if lacking == 0 { Names::Told(order) } else { Names::Lacking(order) };
            let before = self.names.insert(device, names);
            let is_half = lacking != 0 && !(own_display_name.is_empty() && group_display_name.is_empty());
            return is_half.then(|| Finding {
                section: SECTION,
                expected: "a device reports a group state with the display names of the group and of itself, or, after \
                           a HostLine, with neither",
                observed: observed(before),
            });
        }
        if kind != cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES {
            return None;
        }
        let before = self.names.insert(device, Names::Told(order));
        let is_member = *role == cpb_role::CPB_ROLE_MEMBER.0;
        let is_due = match before {
            None => is_member || HOSTS.iter().any(|host| host.0 == *role),
            Some(told) => is_member && told == Names::Lacking(order),
        };
        let is_right = is_due && lacking == 0;
        (!is_right).then(|| Finding {
            section: SECTION,
            expected: "CPB_EVENT_GROUP_DISPLAY_NAMES gives both names once: a group member reports it for the group \
                       state it reported last, if it reported that one without names, and a group member or a host \
                       after a start for the group state it holds",
            observed: observed(before),
        })
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::Participant;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::world::{Entry, Happening};
    use cpb_sys::{cpb_event_kind, cpb_role};

    use super::ToldNames;

    /// The device that reports.
    const DEVICE: usize = 0;
    /// The numbers of the group state it holds and of a later one.
    const HELD: u32 = 2;
    const LATER: u32 = 3;
    const NAME: &[u8] = b"name";
    const NONE: &[u8] = b"";
    const ACCEPTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED;
    const NAMES: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES;

    fn told(kind: cpb_event_kind, number: u32, own_name: &[u8], group_name: &[u8]) -> Happening {
        told_as(cpb_role::CPB_ROLE_MEMBER, kind, number, [own_name, group_name])
    }

    fn told_as(role: cpb_role, kind: cpb_event_kind, number: u32, [own_name, group_name]: [&[u8]; 2]) -> Happening {
        let detail = EventDetail::GroupState {
            epoch: 0,
            group_state_number: number,
            role: role.0,
            own_display_name: own_name.to_vec(),
            group_display_name: group_name.to_vec(),
            application_data_hash: Vec::new(),
        };
        Happening::Event(Event { kind, state_version: 0, detail })
    }

    /// Whether the oracle finds something wrong when `happenings` befall the device.
    fn is_wrong(happenings: impl IntoIterator<Item = Happening>) -> bool {
        let entries: Vec<Entry> = happenings
            .into_iter()
            .map(|happening| Entry { time: 0, participant: Participant::Device(DEVICE), happening })
            .collect();
        ToldNames::default().after_step(&entries).is_some()
    }

    #[test]
    fn names_come_once_for_the_group_state_told_without() {
        let nameless = || told(ACCEPTED, HELD, NONE, NONE);
        let names = |number| told(NAMES, number, NAME, NAME);
        assert!(!is_wrong([nameless(), names(HELD)]));
        assert!(is_wrong([nameless(), names(HELD), names(HELD)]));
        assert!(is_wrong([nameless(), told(ACCEPTED, LATER, NONE, NONE), names(HELD)]));
        assert!(is_wrong([told(ACCEPTED, HELD, NAME, NAME), names(HELD)]));
        assert!(!is_wrong([nameless(), Happening::PowerLost, names(HELD)]));
    }

    #[test]
    fn names_come_once_after_each_start() {
        let taken = || told(ACCEPTED, HELD, NAME, NAME);
        let names = |role| told_as(role, NAMES, HELD, [NAME, NAME]);
        for role in [cpb_role::CPB_ROLE_MEMBER, cpb_role::CPB_ROLE_HOST, cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE] {
            assert!(!is_wrong([taken(), Happening::PowerLost, names(role), Happening::PowerLost, names(role)]));
            assert!(is_wrong([taken(), Happening::PowerLost, names(role), names(role)]));
            assert!(is_wrong([Happening::PowerLost, told(ACCEPTED, LATER, NAME, NAME), names(role)]));
        }
        let host = cpb_role::CPB_ROLE_HOST;
        assert!(is_wrong([told_as(host, ACCEPTED, HELD, [NONE, NONE]), names(host)]));
        assert!(is_wrong([Happening::PowerLost, names(cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE)]));
    }

    #[test]
    fn both_names_come_together() {
        assert!(is_wrong([told(ACCEPTED, HELD, NAME, NONE)]));
        assert!(is_wrong([told(ACCEPTED, HELD, NONE, NONE), told(NAMES, HELD, NONE, NAME)]));
    }
}
