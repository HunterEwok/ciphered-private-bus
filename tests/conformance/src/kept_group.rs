// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group of core devices that is kept without power, so that many runs begin from the same records: a host, two
//! group members and a third one, about whose key there is copied key evidence that no device of the group knows of.
//! `Shown` is what a device of such a run shows of the group state certificate it holds.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::{Envelope, Start, World};
use cpb_sys::cpb_message_kind;

use crate::Failure;
use crate::catalog::start_from_older_records;
use crate::group::{Group, Member, begin_member_sessions, group_with_members, settle_network, state_of, step_ok};
use crate::observe::sent_by_device;
use crate::runs::{member_at, run_suite};
use crate::waiting::{Application, Marks};

/// The group members: the two that go on and the one whose key is copied.
const GROUP_MEMBERS: usize = 3;

/// What a device shows of the group state certificate it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// Its host number.
    pub number: u32,
    /// Whether the device may open transfers.
    pub ready: bool,
    /// The marks on itself and on the devices whose sessions it holds.
    pub marks: Marks,
    /// The devices asked about whose sessions it does not hold.
    pub unseen: BTreeSet<Vec<u8>>,
}

impl Shown {
    /// What `device` shows, with the marks on itself and on `others`. A key that it holds as copied counts as
    /// revoked: it deals with the device no more either way.
    ///
    /// # Errors
    ///
    /// The device gives no state.
    pub fn by(world: &mut World, device: &Member, others: &[&Member]) -> Result<Self, Failure> {
        let state = state_of(world, device.device)?;
        let mut marks = Marks::default();
        let mut unseen = BTreeSet::new();
        if state.suspended {
            marks.suspended.insert(device.reference.clone());
        }
        let holder = world.devices.get_mut(device.device).ok_or("no such device")?;
        for other in others {
            let Some(peer) = holder.peer_named(&other.reference)? else {
                unseen.insert(other.reference.clone());
                continue;
            };
            if peer.suspended {
                marks.suspended.insert(other.reference.clone());
            }
            if peer.key_revoked || peer.key_copied {
                marks.revoked.insert(other.reference.clone());
            }
        }
        Ok(Self { number: state.host_number, ready: state.ready, marks, unseen })
    }

    /// Whether these are the marks `expected`, as far as the device can show them, of a certificate that makes it
    /// ready.
    #[must_use]
    pub fn is_of(&self, expected: &Marks) -> bool {
        self.ready && self.marks == expected.without(&self.unseen)
    }

    /// What it shows for a result line, each device as `names` calls it.
    #[must_use]
    pub fn told(&self, names: &BTreeMap<Vec<u8>, &str>) -> String {
        format!("host number {}, ready {}, {}", self.number, self.ready, self.marks.told(names))
    }
}

/// A group of core devices without power.
#[derive(Debug)]
pub struct KeptGroup {
    /// The devices and what they stored.
    pub world: World,
    /// The group, whose members are the three below.
    pub group: Group,
    /// The first group member.
    pub first: Member,
    /// The second group member.
    pub second: Member,
    /// The group member whose key is copied.
    pub copied: Member,
    /// The evidence of that, as the first group member made it in a run of its own.
    pub evidence: Envelope,
}

/// The devices of `world` start one after another from their records.
fn start_all(world: &mut World, test: &str) -> Result<(), Failure> {
    for device in 0..world.devices.len() {
        let call = world.start_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1, 5.2", call)?;
        settle_network(world, test)?;
    }
    Ok(())
}

impl KeptGroup {
    /// Builds the group, whose key pairs and random values follow from `seed`.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn new(test: &str, seed: u64) -> Result<Self, Failure> {
        let mut kept = World::new(seed);
        let group = group_with_members(&mut kept, test, run_suite(test)?, GROUP_MEMBERS)?;
        begin_member_sessions(&mut kept, test, &group)?;
        kept.leave_out_the_ending();
        for device in 0..kept.devices.len() {
            kept.lose_power(device)?;
        }
        let [first, second, copied] = [0, 1, 2].map(|place| member_at(&group, place));
        let (first, second, copied) = (first?, second?, copied?);
        // The evidence is made in a run of its own: no device of the others knows of it.
        let mut world = kept.begun_again(!seed)?;
        world.leave_out_the_ending();
        start_all(&mut world, test)?;
        start_from_older_records(&mut world, test, copied.device)?;
        let evidence = sent_by_device(&world, first.device, cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE)
            .pop()
            .ok_or("the group member sent no copied key evidence")?;
        Ok(Self { world: kept, group, first, second, copied, evidence })
    }

    /// A run in which every device has started from the records kept, one of them with the core that `application`
    /// asks for.
    ///
    /// # Errors
    ///
    /// A device did not start.
    pub fn begun_again(
        &self,
        test: &str,
        seed: u64,
        (device, application): (usize, Application),
    ) -> Result<World, Failure> {
        let mut world = self.world.begun_again(seed)?;
        world.leave_out_the_ending();
        application.configure(&mut world, device)?;
        start_all(&mut world, test)?;
        Ok(world)
    }

    /// The names of the group members in result lines, by key reference.
    #[must_use]
    pub fn names(&self) -> BTreeMap<Vec<u8>, &'static str> {
        let of = |member: &Member, name| (member.reference.clone(), name);
        BTreeMap::from([of(&self.first, "first"), of(&self.second, "second"), of(&self.copied, "copied")])
    }

    /// Who of the host and the two group members does not show the marks `expected`, all of one certificate.
    ///
    /// # Errors
    ///
    /// A device gives no state.
    pub fn wrong_marks(&self, world: &mut World, expected: &Marks) -> Result<Vec<String>, Failure> {
        let names = self.names();
        let of_host = Shown::by(world, &self.group.host, &[&self.first, &self.second])?;
        let mut failed = Vec::new();
        let of_the_host = Marks { suspended: expected.suspended.clone(), revoked: BTreeSet::new() };
        if !of_host.is_of(&of_the_host) {
            failed.push(format!("the host shows {}", of_host.told(&names)));
        }
        for (member, other) in [(&self.first, &self.second), (&self.second, &self.first)] {
            let shown = Shown::by(world, member, &[other, &self.copied])?;
            if shown.number != of_host.number || !shown.is_of(expected) {
                failed.push(format!(
                    "the {} shows {}, the host number {}",
                    names.get(&member.reference).copied().unwrap_or_default(),
                    shown.told(&names),
                    of_host.number
                ));
            }
        }
        Ok(failed)
    }
}
