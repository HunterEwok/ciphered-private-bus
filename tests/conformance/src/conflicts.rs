// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What devices report of two different group states with one number (format 6.1, 7.4, 9.7; api.md 5.3). This part
//! of the oracle looks at every `CPB_EVENT_CONFLICTING_GROUP_STATE`: the group owner, or whoever holds the owner
//! keys, signed more than one group state with the epoch and the number it names, and the device has not reported it
//! since it was last started.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::Participant;
use cpb_simulator::interface::EventDetail;
use cpb_simulator::owner::GroupStateOrder;
use cpb_simulator::world::{Entry, Happening};
use cpb_sys::cpb_event_kind;

use crate::owed::Finding;

const SECTION: &str = "format 7.4, 9.7; api.md 5.3, A.2";

/// The oracle's memory of the group states that were signed and reported in a run.
#[derive(Clone, Debug, Default)]
pub struct Conflicts {
    /// The epochs and numbers that a group state was signed with.
    signed: BTreeSet<GroupStateOrder>,
    /// Those that a second one was signed with.
    signed_again: BTreeSet<GroupStateOrder>,
    /// The epoch and number each device reported a conflict of last, since it was started.
    reported: BTreeMap<usize, GroupStateOrder>,
}

impl Conflicts {
    /// Looks at the `entries` of a step.
    pub fn after_step(&mut self, entries: &[Entry]) -> Option<Finding> {
        let mut first = None;
        for entry in entries {
            match (entry.participant, &entry.happening) {
                (_, Happening::OwnerSignedGroupState { order }) => {
                    if !self.signed.insert(*order) {
                        self.signed_again.insert(*order);
                    }
                }
                (Participant::Device(device), Happening::PowerLost | Happening::RecordsRestored) => {
                    self.reported.remove(&device);
                }
                (Participant::Device(device), Happening::Event(event))
                    if event.kind == cpb_event_kind::CPB_EVENT_CONFLICTING_GROUP_STATE =>
                {
                    let finding = self.reported_by(device, &event.detail);
                    first = first.or(finding);
                }
                _ => {}
            }
        }
        first
    }

    fn reported_by(&mut self, device: usize, detail: &EventDetail) -> Option<Finding> {
        let EventDetail::GroupState { epoch, group_state_number: number, .. } = detail else {
            return None;
        };
        let order = GroupStateOrder { epoch: *epoch, number: *number };
        let observed = |what: &str| {
            format!(
                "device {device} reported a conflicting group state beside number {number} of epoch {epoch}, {what}"
            )
        };
        if !self.signed_again.contains(&order) {
            return Some(Finding {
                section: SECTION,
                expected: "a device reports a conflicting group state only if two group states with the number of the \
                           one it holds were signed with the owner key",
                observed: observed("of which only one was signed"),
            });
        }
        (self.reported.insert(device, order) == Some(order)).then(|| Finding {
            section: SECTION,
            expected: "a device reports a conflicting group state at most once for each group state it holds, until a \
                       restart",
            observed: observed("which it had reported since it was started"),
        })
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::Participant;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::owner::GroupStateOrder;
    use cpb_simulator::world::{Entry, Happening};
    use cpb_sys::{cpb_event_kind, cpb_role};

    use super::Conflicts;

    /// The device that reports.
    const DEVICE: usize = 0;
    /// The group state it holds, and a later one.
    const HELD: GroupStateOrder = GroupStateOrder { epoch: 1, number: 2 };
    const LATER: GroupStateOrder = GroupStateOrder { epoch: 1, number: 3 };

    fn signed(order: GroupStateOrder) -> Happening {
        Happening::OwnerSignedGroupState { order }
    }

    fn reported(order: GroupStateOrder) -> Happening {
        let detail = EventDetail::GroupState {
            epoch: order.epoch,
            group_state_number: order.number,
            role: cpb_role::CPB_ROLE_MEMBER.0,
            own_display_name: Vec::new(),
            group_display_name: Vec::new(),
            application_data_hash: Vec::new(),
        };
        Happening::Event(Event { kind: cpb_event_kind::CPB_EVENT_CONFLICTING_GROUP_STATE, state_version: 0, detail })
    }

    /// Whether the oracle finds something wrong when `happenings` befall the device.
    fn is_wrong(happenings: impl IntoIterator<Item = Happening>) -> bool {
        let entries: Vec<Entry> = happenings
            .into_iter()
            .map(|happening| Entry { time: 0, participant: Participant::Device(DEVICE), happening })
            .collect();
        Conflicts::default().after_step(&entries).is_some()
    }

    #[test]
    fn a_report_needs_two_signed_group_states_with_the_number() {
        assert!(is_wrong([signed(HELD), reported(HELD)]));
        assert!(is_wrong([signed(HELD), signed(LATER), reported(HELD)]));
        assert!(!is_wrong([signed(HELD), signed(HELD), reported(HELD)]));
    }

    #[test]
    fn a_report_comes_once_for_each_group_state_until_a_restart() {
        let twice = || [signed(HELD), signed(HELD), signed(LATER), signed(LATER)];
        assert!(is_wrong(twice().into_iter().chain([reported(HELD), reported(HELD)])));
        assert!(!is_wrong(twice().into_iter().chain([reported(HELD), reported(LATER)])));
        assert!(!is_wrong(twice().into_iter().chain([reported(HELD), Happening::PowerLost, reported(HELD)])));
    }
}
