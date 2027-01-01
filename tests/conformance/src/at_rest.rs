// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The end of every run in which a group was built: the network loses nothing and reaches everyone, what
//! waited is done, the time passes on beyond the deadlines, and then each device holds in its nonvolatile
//! memory the records that belong to the state it is in and no other (format Appendix C.1; api.md A.3), and
//! takes its full load (`crate::full_load`). The oracle asks for it (`Observer::ending`), so no test has to.
//!
//! What a device should hold is read from its state snapshot, from what it reported and from the calls it
//! was given. Where the text does not say whether a state keeps a record, either is right.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_core_state, cpb_event_kind, cpb_key_location, cpb_record_kind, cpb_role, cpb_stop_reason};

use crate::group::{CODE_VALID_SECONDS, settle_network, state_of};
use crate::observe::milliseconds;
use crate::{Claim, Failure, Strength, check, full_load};

/// How long the devices are left alone: longer than every bootstrapping code of the setup is open.
const REST_SECONDS: u32 = CODE_VALID_SECONDS + 1;
/// The most deadlines passed on the way: a session may be as short as a second.
const MOST_DEADLINES: usize = 64;
/// The functions of a startup that follow the loading of the records, the second on a host without a group state
/// (api.md 3.1, 8.3).
const START_SESSION: &str = "cpb_core_start_session";
const HANDLE_TIMEOUT: &str = "cpb_core_handle_timeout";
const TAKE_GROUP_COPY: &str = "cpb_core_take_group_copy";
const CONFIRM_STORE: &str = "cpb_core_confirm_store";

/// The kinds of record that a device holds more than one of: their index is a slot or an epoch (api.md A.3).
const NUMBERED: [cpb_record_kind; 5] = [
    cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE,
    cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
];

/// The kinds of record that a device may hold under two indexes at once, the one taken last and the one before:
/// their index is one of `TWO_SLOTS` (api.md 5.2, A.3).
const TWOFOLD: [cpb_record_kind; 3] = [
    cpb_record_kind::CPB_RECORD_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_OWN_LINE,
    cpb_record_kind::CPB_RECORD_HOST_LINE,
];
const TWO_SLOTS: std::ops::RangeInclusive<u32> = 0..=1;

/// What a device holds as host. A device that has stopped being the host deletes it, and after a restart in
/// between it first finishes deleting it (format 11.6).
const OF_THE_HOST: [cpb_record_kind; 8] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
];

/// Of `OF_THE_HOST`, what no group copy leaves with a device (format 11.5).
const OF_THE_HOST_ALONE: [cpb_record_kind; 3] = [
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
];

/// Whether a device in some state holds a record of some kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// It holds one.
    Due,
    /// The text does not say, or it depends on more than the interface shows.
    Open,
    /// It holds none.
    Leftover,
}

/// Whether a device holds what a group copy left with it (format 11.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum GroupCopy {
    /// It took none, or has dropped it since.
    #[default]
    None,
    /// It took one and is not the host yet.
    Held,
    /// It took one, and its power failed since.
    Unclear,
}

/// What happened to a device at least once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mark {
    /// Its records were replaced by others.
    Restored,
    /// It lost its power: it may have stored what it had no time to report.
    LostPower,
    /// It began to run with the records it was given last.
    Runs,
    /// The group copy made last could not be saved.
    CopyNotSaved,
}

/// What an event of a device came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Cause {
    /// A message it was given.
    Message,
    /// The answer to a store request that had waited: the message or the call it belongs to is an earlier one.
    LateAnswer,
    /// A call of its application, or the time.
    #[default]
    Call,
}

/// What the history says of one device and its records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Past {
    marks: BTreeSet<Mark>,
    /// The epoch it reported last; none before the first report since its power failed.
    epoch: Option<u16>,
    copy: GroupCopy,
    /// The devices whose key it reported copied.
    copied: BTreeSet<Vec<u8>>,
    /// The records that the core asked for at least once.
    asked_for: BTreeSet<RecordName>,
    /// The records whose deletion failed since the last startup and was not asked for again.
    not_deleted: BTreeSet<RecordName>,
    /// The records that the last startup found although their deletion had failed, or although the power had
    /// failed at a store request, after which their deletion may have been due. The device goes on from what
    /// the application holds, and the text asks no second deletion of it (api.md 5.2).
    left_by_a_startup: BTreeSet<RecordName>,
}

impl Past {
    fn has(&self, mark: Mark) -> bool {
        self.marks.contains(&mark)
    }

    fn mark(&mut self, mark: Mark, is_so: bool) {
        if is_so {
            self.marks.insert(mark);
        } else {
            self.marks.remove(&mark);
        }
    }

    /// Whether a record that the state of the device has no use for may still be there.
    fn is_excused(&self, name: RecordName) -> bool {
        let is_of_the_host = |kind: &cpb_record_kind| kind.0 == name.kind;
        let has_to_go = self.was_the_host() && OF_THE_HOST.iter().any(is_of_the_host);
        self.not_deleted.contains(&name) || (self.left_by_a_startup.contains(&name) && !has_to_go)
    }

    /// Whether the device was the host at some time.
    fn was_the_host(&self) -> bool {
        self.asked_for.iter().any(|asked| asked.kind == cpb_record_kind::CPB_RECORD_HOSTED_GROUP.0)
    }

    /// Whether a record of `kind` may still be there although its deletion was due.
    fn excuses_one_of(&self, kind: cpb_record_kind) -> bool {
        self.not_deleted.iter().chain(&self.left_by_a_startup).any(|name| name.kind == kind.0)
    }

    fn starts_with(&mut self, held: &[RecordName], is_interrupted: bool) {
        self.left_by_a_startup.append(&mut self.not_deleted);
        if is_interrupted {
            self.left_by_a_startup.extend(held);
        }
        self.left_by_a_startup.retain(|name| held.contains(name));
    }

    fn of(world: &World, device: usize) -> Self {
        let mut past = Self::default();
        let mut requests: BTreeMap<u32, (RecordName, bool)> = BTreeMap::new();
        let mut waiting: BTreeSet<u32> = BTreeSet::new();
        let mut cause = Cause::default();
        // Whether the device was given its records since its power failed last.
        let mut has_its_records = false;
        let entries = world.history.iter().filter(|entry| entry.participant == Participant::Device(device));
        for entry in entries {
            match &entry.happening {
                Happening::RecordsRestored => past.mark(Mark::Restored, true),
                Happening::PowerLost => {
                    past.mark(Mark::LostPower, true);
                    past.mark(Mark::Runs, false);
                    has_its_records = false;
                    past.epoch = None;
                    waiting.clear();
                    if past.copy == GroupCopy::Held {
                        past.copy = GroupCopy::Unclear;
                    }
                }
                Happening::RecordsHeld(held) => {
                    past.mark(Mark::Runs, false);
                    has_its_records = true;
                    let held: Vec<RecordName> = held.iter().map(|(name, _)| *name).collect();
                    // A request that the last run left without an answer interrupted what it was doing.
                    past.starts_with(&held, !requests.is_empty());
                    requests.clear();
                }
                Happening::Delivered { .. } => cause = Cause::Message,
                Happening::Call(call) => {
                    if call.function != CONFIRM_STORE {
                        cause = Cause::Call;
                    }
                    // A core without its records is told the time too.
                    let is_start =
                        call.function == START_SESSION || (call.function == HANDLE_TIMEOUT && has_its_records);
                    if call.is_ok() && is_start {
                        past.mark(Mark::Runs, true);
                    }
                    if call.is_ok() && call.function == TAKE_GROUP_COPY {
                        past.copy = GroupCopy::Held;
                    }
                }
                Happening::StoreAsked { store_id, name, record } => {
                    requests.insert(*store_id, (*name, record.is_some()));
                    past.asked_for.insert(*name);
                    past.not_deleted.remove(name);
                    past.left_by_a_startup.remove(name);
                }
                Happening::StoreWaits { store_id } => {
                    waiting.insert(*store_id);
                }
                Happening::Stored { store_id, written } => {
                    if waiting.remove(store_id) {
                        cause = Cause::LateAnswer;
                    }
                    past.answered(requests.remove(store_id), *written);
                }
                Happening::Event(event) => past.reported(event.kind, &event.detail, cause),
                _ => {}
            }
        }
        past
    }

    fn answered(&mut self, request: Option<(RecordName, bool)>, is_done: bool) {
        let Some((name, is_write)) = request else { return };
        if name.is_group_copy() {
            self.mark(Mark::CopyNotSaved, !is_done);
        }
        if !is_write && !is_done {
            self.not_deleted.insert(name);
        }
    }

    fn reported(&mut self, kind: cpb_event_kind, detail: &EventDetail, cause: Cause) {
        match (kind, detail) {
            (cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE, EventDetail::Device { device, .. }) => {
                self.copied.insert(device.clone());
            }
            // The owner key update made on the device itself, after which it is still to become the host with the
            // copy (format 11.6).
            (cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, EventDetail::GroupState { role, .. })
                if *role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE.0 => {}
            // One that came in a message was not made on the device (format 11.5).
            (cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, _) if cause == Cause::Message => self.copy = GroupCopy::None,
            // The links of the copy lead to a later epoch too.
            (cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, _)
                if cause == Cause::LateAnswer && self.copy == GroupCopy::Held =>
            {
                self.copy = GroupCopy::Unclear;
            }
            // A device that stops keeps what it holds of a copy.
            (cpb_event_kind::CPB_EVENT_HOST_LOST, _) => self.copy = GroupCopy::None,
            // The host leads a member to a later epoch without the event of an owner key update.
            (cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, EventDetail::GroupState { epoch, role, .. })
                if *role == cpb_role::CPB_ROLE_MEMBER.0 && self.copy == GroupCopy::Held =>
            {
                self.copy = match (cause, self.epoch) {
                    (Cause::Call, _) => GroupCopy::Held,
                    (_, Some(known)) if *epoch <= known => GroupCopy::Held,
                    (Cause::Message, Some(_)) => GroupCopy::None,
                    (Cause::Message, None) | (Cause::LateAnswer, _) => GroupCopy::Unclear,
                };
            }
            _ => {}
        }
        if let (
            cpb_event_kind::CPB_EVENT_EPOCH_CHANGED | cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
            EventDetail::GroupState { epoch, .. },
        ) = (kind, detail)
        {
            self.epoch = Some(*epoch);
        }
    }
}

/// What a device is as far as its records follow from it.
#[derive(Clone, Copy, Debug)]
struct Standing {
    role: cpb_role,
    stop_reason: cpb_stop_reason,
    has_a_certificate: bool,
    /// Of the record of its device key.
    device_key: Place,
    copy: GroupCopy,
    copy_not_saved: bool,
    was_the_host: bool,
}

impl Standing {
    /// `Due` in the first of these roles, open in the second, and a leftover in every other.
    fn in_roles(self, due: &[cpb_role], open: &[cpb_role]) -> Place {
        if due.contains(&self.role) {
            Place::Due
        } else if open.contains(&self.role) {
            Place::Open
        } else {
            Place::Leftover
        }
    }

    /// Of a record that only a host, or a device with a group copy, holds: what a device that is neither the
    /// host nor stopped holds of the copy.
    const fn of_the_copy(self) -> Place {
        match self.copy {
            GroupCopy::None => Place::Leftover,
            GroupCopy::Held => Place::Due,
            GroupCopy::Unclear => Place::Open,
        }
    }

    /// Whether what a stopped device held as host has to be gone: a former host deletes it, the one that the
    /// group owner removed before it stops (format 11.6), and a device that took the group closure from another
    /// was the host no more.
    fn stopped_as_a_former_host(self) -> bool {
        let is_no_host = self.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
            || self.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED;
        self.was_the_host && is_no_host
    }

    /// Of a stopped device: the record of why it stopped is there, and what it had to delete before is not. Of
    /// anything else it held when it stopped, the text asks no deletion.
    fn place_when_stopped(self, kind: cpb_record_kind) -> (Place, &'static str) {
        let is_due = |reason: cpb_stop_reason| if self.stop_reason == reason { Place::Due } else { Place::Open };
        match kind {
            cpb_record_kind::CPB_RECORD_DEVICE_KEY => (self.device_key, "goals, assumption 3"),
            cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED => (Place::Due, "format 7.3, 15"),
            cpb_record_kind::CPB_RECORD_REMOVED => {
                (is_due(cpb_stop_reason::CPB_STOP_REMOVED), "format 7.6; api.md 7.4")
            }
            cpb_record_kind::CPB_RECORD_GROUP_CLOSURE => (is_due(cpb_stop_reason::CPB_STOP_GROUP_CLOSED), "format 6.6"),
            cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE => {
                (is_due(cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED), "format 7.3")
            }
            cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION | cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES
                if self.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
                    || self.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED =>
            {
                // It was in a group, and so was bootstrapped, created the group or took a group copy.
                (Place::Leftover, "format 8.6; api.md A.3")
            }
            _ if self.stopped_as_a_former_host()
                && OF_THE_HOST.contains(&kind)
                && (self.copy == GroupCopy::None || OF_THE_HOST_ALONE.contains(&kind)) =>
            {
                (Place::Leftover, "format 11.6")
            }
            _ => (Place::Open, "api.md A.3"),
        }
    }

    /// Of a record that a host holds, `hosting` for the host itself.
    fn of_a_host(self, hosting: Place, before: Place, of_the_copy: Place) -> Place {
        match self.role {
            cpb_role::CPB_ROLE_HOST => hosting,
            cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE => Place::Open,
            cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE => before,
            cpb_role::CPB_ROLE_MEMBER | cpb_role::CPB_ROLE_NEW_DEVICE => of_the_copy,
            _ => Place::Leftover,
        }
    }

    /// Whether the device holds a record of `kind`, with the sections that say so (format Appendix C.1 and
    /// api.md A.3 for every kind).
    fn place_of(self, kind: cpb_record_kind) -> (Place, &'static str) {
        const OUTSIDE: cpb_role = cpb_role::CPB_ROLE_OUTSIDE;
        const BEFORE: cpb_role = cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE;
        const BOOTSTRAPPED: cpb_role = cpb_role::CPB_ROLE_NEW_DEVICE;
        const MEMBER: cpb_role = cpb_role::CPB_ROLE_MEMBER;
        const HOST: cpb_role = cpb_role::CPB_ROLE_HOST;
        const CLOSED: cpb_role = cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE;
        if self.role == cpb_role::CPB_ROLE_STOPPED {
            return self.place_when_stopped(kind);
        }
        let one_if = |is_due: bool| if is_due { Place::Due } else { Place::Leftover };
        let in_a_group = if self.role == OUTSIDE { Place::Leftover } else { Place::Open };
        let copied = self.of_the_copy();
        let maybe_copied = if copied == Place::Due { Place::Open } else { copied };
        match kind {
            cpb_record_kind::CPB_RECORD_DEVICE_KEY => (self.device_key, "goals, assumption 3"),
            cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED => (Place::Due, "format 7.3, 15"),
            cpb_record_kind::CPB_RECORD_GROUP => {
                (self.in_roles(&[BEFORE, BOOTSTRAPPED, MEMBER, HOST, CLOSED], &[]), "format 11.2, 13.3")
            }
            cpb_record_kind::CPB_RECORD_GROUP_STATE => {
                // What the host holds of it is in its full group state (format 6.4).
                (self.in_roles(&[MEMBER], &[BOOTSTRAPPED, HOST, CLOSED]), "format 6.1, 11.6")
            }
            // A new device that lost power before its first group state was stored may hold the lines of it.
            cpb_record_kind::CPB_RECORD_OWN_LINE | cpb_record_kind::CPB_RECORD_HOST_LINE => {
                (self.in_roles(&[MEMBER], &[BOOTSTRAPPED, HOST, CLOSED]), "format 7.5, 11.6")
            }
            cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER => {
                let due: &[cpb_role] = if self.has_a_certificate { &[MEMBER] } else { &[] };
                (self.in_roles(due, &[BEFORE, BOOTSTRAPPED, MEMBER, HOST, CLOSED]), "format 6.7")
            }
            cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE => {
                (if self.role == MEMBER { Place::Leftover } else { in_a_group }, "goals, goal 2; format C.1")
            }
            cpb_record_kind::CPB_RECORD_REMOVED => (Place::Leftover, "format 7.6; api.md 7.4"),
            cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION | cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES => {
                (self.in_roles(&[], &[OUTSIDE]), "format 8.6")
            }
            cpb_record_kind::CPB_RECORD_GROUP_CLOSURE => (one_if(self.role == CLOSED), "format 6.6"),
            cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE => {
                (self.of_a_host(Place::Due, copied, copied), "format 6.4, 11.5, 11.6")
            }
            cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE => {
                let hosting = if self.has_a_certificate { Place::Due } else { Place::Open };
                (self.of_a_host(hosting, Place::Leftover, Place::Leftover), "format 6.7, 11.6")
            }
            cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE | cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH => {
                (self.of_a_host(Place::Open, Place::Open, maybe_copied), "format 11.5, 11.6, 13.3")
            }
            cpb_record_kind::CPB_RECORD_HOSTED_GROUP => {
                (self.of_a_host(Place::Due, Place::Open, Place::Leftover), "format 11.6, 13.3")
            }
            cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST => {
                let place = if self.role == HOST { Place::Open } else { Place::Leftover };
                (place, "format 6.6, 8.5, 11.6")
            }
            cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF => {
                (self.of_a_host(Place::Due, Place::Due, copied), "format 6.9, 11.2, 11.5, 11.6")
            }
            cpb_record_kind::CPB_RECORD_APPROVED_CHANGE => {
                let is_unsaved = self.copy_not_saved || self.copy == GroupCopy::Unclear;
                let waits = if is_unsaved { Place::Open } else { Place::Leftover };
                (self.of_a_host(waits, waits, waits), "format 11.3, 11.4")
            }
            cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE | cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE => {
                (in_a_group, "format 7.3")
            }
            _ => (Place::Leftover, "api.md A.3"),
        }
    }
}

/// The kinds of record of `cpb_record_kind` but the group copy, which leaves the device.
const KINDS: [cpb_record_kind; 22] = [
    cpb_record_kind::CPB_RECORD_DEVICE_KEY,
    cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED,
    cpb_record_kind::CPB_RECORD_GROUP,
    cpb_record_kind::CPB_RECORD_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_OWN_LINE,
    cpb_record_kind::CPB_RECORD_HOST_LINE,
    cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER,
    cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_REMOVED,
    cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION,
    cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES,
    cpb_record_kind::CPB_RECORD_GROUP_CLOSURE,
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
    cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE,
    cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE,
];

/// The records of one device beside what the text says of them.
#[derive(Clone, Debug)]
struct Holding {
    state: cpb_core_state,
    standing: Standing,
    past: Past,
    held: Vec<RecordName>,
    found: Vec<String>,
}

impl Holding {
    fn of(world: &mut World, device: usize) -> Result<Option<Self>, Failure> {
        let past = Past::of(world, device);
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        let is_quiet = holder.store.pending().is_empty();
        if past.has(Mark::Restored) || !past.has(Mark::Runs) || !is_quiet || !holder.gives_a_state() {
            return Ok(None);
        }
        let holds_its_key = holder.config.device_key_location == cpb_key_location::CPB_KEY_IN_LIBRARY;
        let held = holder.store.names();
        let state = holder.state()?;
        let standing = Standing {
            role: state.role,
            stop_reason: state.stop_reason,
            has_a_certificate: state.host_number > 0,
            device_key: if holds_its_key { Place::Due } else { Place::Open },
            copy: past.copy,
            copy_not_saved: past.has(Mark::CopyNotSaved),
            was_the_host: past.was_the_host(),
        };
        Ok(Some(Self { state, standing, past, held, found: Vec::new() }))
    }

    /// The indexes of the records of `kind`, in order.
    fn indexes(&self, kind: cpb_record_kind) -> Vec<u32> {
        self.held.iter().filter(|name| name.kind == kind.0).map(|name| name.index).collect()
    }

    fn find(&mut self, section: &str, what: &str) {
        self.found.push(format!("{what} ({section})"));
    }

    /// Each kind of record is there or not, as the state says.
    fn compare_the_kinds(&mut self) {
        for kind in KINDS {
            let (place, section) = self.standing.place_of(kind);
            let indexes = self.indexes(kind);
            if place == Place::Due && indexes.is_empty() {
                self.find(section, &format!("holds no {kind:?}"));
            }
            // A test may put a record there that the core never asked for.
            let left = indexes.iter().map(|index| RecordName { kind: kind.0, index: *index }).filter(|name| {
                place == Place::Leftover && self.past.asked_for.contains(name) && !self.past.is_excused(*name)
            });
            let left: Vec<u32> = left.map(|name| name.index).collect();
            if !left.is_empty() {
                self.find(section, &format!("still holds {kind:?}, index {left:?}"));
            }
            if TWOFOLD.contains(&kind) {
                if indexes.iter().any(|index| !TWO_SLOTS.contains(index)) {
                    self.find("api.md A.3", &format!("holds {kind:?} under the indexes {indexes:?}"));
                }
            } else if indexes.len() > 1 && !NUMBERED.contains(&kind) {
                self.find("api.md A.3", &format!("holds {} records {kind:?}", indexes.len()));
            }
        }
    }

    /// The updates a host keeps are the latest, and the Groups are of epochs it reached.
    fn compare_the_epochs(&mut self, kept_updates: u32, hosted_epochs: u32) {
        if self.state.role != cpb_role::CPB_ROLE_HOST && self.state.role != cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE {
            return;
        }
        let updates = self.indexes(cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE);
        let epoch = u32::from(self.state.epoch);
        let count = u32::try_from(updates.len()).unwrap_or(u32::MAX);
        let latest: Vec<u32> = (epoch.saturating_sub(count)..epoch).collect();
        if self.past.excuses_one_of(cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE)
            || self.past.excuses_one_of(cpb_record_kind::CPB_RECORD_HOSTED_GROUP)
        {
            return;
        }
        if count > kept_updates || updates != latest {
            let text = format!("in epoch {epoch} keeps the owner key updates {updates:?}, at most {kept_updates}");
            self.find("format 13.3", &text);
        }
        let groups = self.indexes(cpb_record_kind::CPB_RECORD_HOSTED_GROUP);
        let is_the_host = self.state.role == cpb_role::CPB_ROLE_HOST;
        let earlier = groups.iter().filter(|index| **index < epoch).count();
        let has_too_many = u32::try_from(earlier).unwrap_or(u32::MAX) > hosted_epochs;
        if groups.iter().any(|index| *index > epoch) || (is_the_host && !groups.contains(&epoch)) || has_too_many {
            let text = format!(
                "in epoch {epoch} keeps the Groups of the epochs {groups:?}, at most {hosted_epochs} earlier ones"
            );
            self.find("format 13.3; api.md 10, A.3", &text);
        }
    }

    /// At most one evidence and one reference for each device whose key the device reported copied, and evidence
    /// only where it has still to be sent, or on the host. A host has to keep that of a device of its group state;
    /// of the evidence of a removed device the text says nothing, and the host bootstraps no device with a key it
    /// keeps as copied. A device that became the host may hold both of one device: the reference is of the time
    /// when it was a group member.
    fn compare_the_copied_keys(&mut self, holds_the_host: bool) {
        // After a power loss the device may hold evidence that it had no time to report.
        if self.past.has(Mark::LostPower) {
            return;
        }
        let evidence = self.indexes(cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE).len();
        let references = self.indexes(cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE).len();
        let copied = self.past.copied.len();
        let is_excused = self.past.excuses_one_of(cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE);
        if is_excused || self.state.role == cpb_role::CPB_ROLE_STOPPED {
            return;
        }
        if evidence > copied || references > copied {
            let text = format!("holds {evidence} evidence and {references} references of {copied} copied keys");
            self.find("format 7.3", &text);
        }
        if self.state.role == cpb_role::CPB_ROLE_MEMBER && self.state.ready && holds_the_host && evidence > 0 {
            self.find(
                "format 7.3",
                &format!("with the session of its host still holds evidence about {evidence} devices"),
            );
        }
    }
}

/// What the records of `device` are, beside what they should be; none if the text says nothing of them.
fn holding(world: &mut World, device: usize) -> Result<Option<Holding>, Failure> {
    let Some(mut holding) = Holding::of(world, device)? else { return Ok(None) };
    holding.compare_the_kinds();
    let limits = world.devices.get(device).ok_or("no such device")?.config.limits;
    holding.compare_the_epochs(limits.kept_owner_key_updates, limits.max_hosted_epochs);
    if holding.state.role == cpb_role::CPB_ROLE_HOST {
        let (_, requests) = world.admission_requests(device)?;
        let held = holding.indexes(cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
        let is_excused = holding.past.excuses_one_of(cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
        if held.len() != requests.len() && !is_excused {
            let text = format!("holds {} records of the {} admission requests it gives", held.len(), requests.len());
            holding.find("format 8.5", &text);
        }
        let of_copies = requests.iter().filter(|request| holding.past.copied.contains(&request.device)).count();
        if of_copies != 0 {
            holding.find("format 7.3, 8.5", &format!("gives {of_copies} admission requests with a copied key"));
        }
    }
    let holds_the_host = holds_its_host(world, device, holding.state.peer_count)?;
    holding.compare_the_copied_keys(holds_the_host);
    Ok(Some(holding))
}

/// Whether a device holds the session of its host, whose key it does not know to be copied.
fn holds_its_host(world: &mut World, device: usize, peers: u32) -> Result<bool, Failure> {
    for position in 0..peers {
        let (call, peer) = world.devices.get_mut(device).ok_or("no such device")?.peer(position)?;
        if call.is_ok() && peer.is_host {
            return Ok(!peer.key_copied);
        }
    }
    Ok(false)
}

/// Every device holds the records of its state and no other; `when` says which rest this is. Gives how many
/// devices were looked at.
///
/// # Errors
///
/// A device holds more or less.
pub fn check_records(world: &mut World, test: &str, when: &str) -> Result<usize, Failure> {
    let mut found = Vec::new();
    let mut checked = 0usize;
    for device in 0..world.devices.len() {
        let Some(holding) = holding(world, device)? else { continue };
        checked = checked.saturating_add(1);
        if !holding.found.is_empty() {
            let state = holding.state;
            found.push(format!(
                "device {device}, role {:?}, stop reason {:?}, epoch {}, group state {}: {}",
                state.role,
                state.stop_reason,
                state.epoch,
                state.group_state_number,
                holding.found.join("; ")
            ));
        }
    }
    if checked == 0 {
        return Ok(checked);
    }
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 6.4, 6.6, 6.7, 7.3, 8.5, 8.6, 11.3 to 11.6, 13.3, C.1; api.md 5.2, A.3",
        expected: "at rest each device holds the records of the state it is in and no other",
        strength: Strength::Required,
    };
    let is_right = found.is_empty();
    check(world, claim, &format!("{when}, {checked} devices: {}", said(&found)), is_right)?;
    Ok(checked)
}

/// What was found, or that nothing was.
pub(crate) fn said(found: &[String]) -> String {
    if found.is_empty() { "nothing else was seen".to_owned() } else { found.join("\n") }
}

/// The time passes until `REST_SECONDS` from now or `MOST_DEADLINES` deadlines are over.
fn pass_the_deadlines(world: &mut World, test: &str) -> Result<(), Failure> {
    let until = world.now.saturating_add(milliseconds(REST_SECONDS));
    for _ in 0..MOST_DEADLINES {
        let is_near = |deadline: &Option<u64>| deadline.is_some_and(|time| time <= until);
        if !world.deadlines.iter().any(is_near) {
            break;
        }
        world.step()?;
        settle_network(world, test)?;
    }
    Ok(())
}

/// The ending of a run: calm, the records, the full load of every device and the records again.
///
/// # Errors
///
/// A device did not do what the text says.
pub fn end_at_rest(world: &mut World, test: &str) -> Result<(), Failure> {
    // Devices with a layer above the core are the subject of other tests, which drive them themselves.
    let is_of_the_bus = world.devices.iter().any(cpb_simulator::Device::is_powered)
        && world.devices.iter().all(|device| device.layer.is_none());
    if !is_of_the_bus {
        return Ok(());
    }
    rest(world, test, "after the run")?;
    if full_load::is_due(test) {
        full_load::check_full_load(world, test)?;
        settle_network(world, test)?;
        check_records(world, test, "after the full load")?;
    }
    Ok(())
}

/// Calm, the deadlines and the records. Gives how many devices were looked at.
///
/// # Errors
///
/// A device did not do what the text says.
pub fn rest(world: &mut World, test: &str, when: &str) -> Result<usize, Failure> {
    world.calm()?;
    settle_network(world, test)?;
    if world.start_again_after_failures()? {
        settle_network(world, test)?;
    }
    pass_the_deadlines(world, test)?;
    check_records(world, test, when)
}

/// The state of a device, if it has power and its core gives one.
pub(crate) fn state_if_any(world: &mut World, device: usize) -> Result<Option<cpb_core_state>, Failure> {
    if !world.devices.get_mut(device).is_some_and(cpb_simulator::Device::gives_a_state) {
        return Ok(None);
    }
    state_of(world, device).map(Some)
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, Happening, RecordMark};
    use cpb_simulator::{Participant, World};
    use cpb_sys::{cpb_core_state, cpb_event_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

    use super::{
        CONFIRM_STORE, GroupCopy, HANDLE_TIMEOUT, Holding, KINDS, Mark, Past, Place, Standing, TAKE_GROUP_COPY,
    };

    const EPOCH: u16 = 3;
    const KEPT_UPDATES: u32 = 2;
    const HOSTED_EPOCHS: u32 = 2;
    const STORE: u32 = 1;
    const OTHER_STORE: u32 = 2;
    const MARK: RecordMark = RecordMark { length: 0, hash: 0 };

    fn standing(role: cpb_role, copy: GroupCopy) -> Standing {
        Standing {
            role,
            stop_reason: cpb_stop_reason::CPB_STOP_NONE,
            has_a_certificate: true,
            device_key: Place::Due,
            copy,
            copy_not_saved: false,
            was_the_host: false,
        }
    }

    fn past_of(happenings: Vec<Happening>) -> Past {
        let mut world = World::new(0);
        world.history.extend(happenings.into_iter().map(|happening| Entry {
            time: 0,
            participant: Participant::Device(0),
            happening,
        }));
        Past::of(&world, 0)
    }

    fn call(function: &'static str) -> Happening {
        Happening::Call(Call { function, status: cpb_status::CPB_STATUS_OK })
    }

    fn delivered() -> Happening {
        Happening::Delivered { id: 0, call: Call { function: "receive", status: cpb_status::CPB_STATUS_OK } }
    }

    fn holding(role: cpb_role, held: &[(cpb_record_kind, u32)]) -> Holding {
        let held: Vec<RecordName> =
            held.iter().map(|(kind, index)| RecordName { kind: kind.0, index: *index }).collect();
        Holding {
            state: cpb_core_state { role, epoch: EPOCH, ..cpb_core_state::default() },
            standing: standing(role, GroupCopy::None),
            past: Past { asked_for: held.iter().copied().collect(), ..Past::default() },
            held,
            found: Vec::new(),
        }
    }

    #[test]
    fn a_member_holds_what_a_host_holds_only_with_a_group_copy() {
        const OF_A_HOST: [cpb_record_kind; 2] =
            [cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE, cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF];
        let place = |role, copy, kind| standing(role, copy).place_of(kind).0;
        for kind in OF_A_HOST {
            assert_eq!(place(cpb_role::CPB_ROLE_MEMBER, GroupCopy::None, kind), Place::Leftover);
            assert_eq!(place(cpb_role::CPB_ROLE_MEMBER, GroupCopy::Held, kind), Place::Due);
            assert_eq!(place(cpb_role::CPB_ROLE_MEMBER, GroupCopy::Unclear, kind), Place::Open);
            assert_eq!(place(cpb_role::CPB_ROLE_HOST, GroupCopy::None, kind), Place::Due);
        }
        let hosted = cpb_record_kind::CPB_RECORD_HOSTED_GROUP;
        assert_eq!(place(cpb_role::CPB_ROLE_MEMBER, GroupCopy::Held, hosted), Place::Leftover);
    }

    #[test]
    fn a_new_device_may_hold_the_lines_of_a_group_state_it_never_stored() {
        const LINES: [cpb_record_kind; 2] =
            [cpb_record_kind::CPB_RECORD_OWN_LINE, cpb_record_kind::CPB_RECORD_HOST_LINE];
        for line in LINES {
            let place = |role| standing(role, GroupCopy::None).place_of(line).0;
            assert_eq!(place(cpb_role::CPB_ROLE_NEW_DEVICE), Place::Open);
            assert_eq!(place(cpb_role::CPB_ROLE_MEMBER), Place::Due);
            assert_eq!(place(cpb_role::CPB_ROLE_OUTSIDE), Place::Leftover);
        }
    }

    #[test]
    fn a_device_outside_a_group_holds_its_key_its_boot_count_and_a_short_code() {
        let outside = standing(cpb_role::CPB_ROLE_OUTSIDE, GroupCopy::None);
        let of = |wanted: Place| -> Vec<cpb_record_kind> {
            KINDS.into_iter().filter(|kind| outside.place_of(*kind).0 == wanted).collect()
        };
        assert_eq!(
            of(Place::Due),
            [cpb_record_kind::CPB_RECORD_DEVICE_KEY, cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED]
        );
        assert_eq!(
            of(Place::Open),
            [cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION, cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES]
        );
    }

    #[test]
    fn a_stopped_device_holds_why_it_stopped() {
        let reasons = [
            (cpb_stop_reason::CPB_STOP_REMOVED, cpb_record_kind::CPB_RECORD_REMOVED),
            (cpb_stop_reason::CPB_STOP_GROUP_CLOSED, cpb_record_kind::CPB_RECORD_GROUP_CLOSURE),
            (cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED, cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE),
        ];
        for (stop_reason, kind) in reasons {
            let stopped = Standing { stop_reason, ..standing(cpb_role::CPB_ROLE_STOPPED, GroupCopy::None) };
            assert_eq!(stopped.place_of(kind).0, Place::Due, "{kind:?}");
        }
    }

    /// A stopped device may hold what it held, but not what a former host had to delete before.
    #[test]
    fn a_stopped_device_deletes_only_what_it_held_as_host() {
        let place = |stop_reason, was_the_host, copy, kind| {
            let stopped = standing(cpb_role::CPB_ROLE_STOPPED, copy);
            Standing { stop_reason, was_the_host, ..stopped }.place_of(kind).0
        };
        for kind in super::OF_THE_HOST {
            for reason in [cpb_stop_reason::CPB_STOP_REMOVED, cpb_stop_reason::CPB_STOP_GROUP_CLOSED] {
                assert_eq!(place(reason, false, GroupCopy::Held, kind), Place::Open, "{kind:?}");
                assert_eq!(place(reason, true, GroupCopy::None, kind), Place::Leftover, "{kind:?}");
                let is_of_a_copy = !super::OF_THE_HOST_ALONE.contains(&kind);
                let with_a_copy = if is_of_a_copy { Place::Open } else { Place::Leftover };
                assert_eq!(place(reason, true, GroupCopy::Held, kind), with_a_copy, "{kind:?}");
            }
            let copied = cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED;
            assert_eq!(place(copied, true, GroupCopy::None, kind), Place::Open, "{kind:?}");
        }
    }

    /// Only an owner key update that came in a message ends what a device holds of a group copy.
    #[test]
    fn a_group_copy_lasts_until_an_owner_key_update_from_the_network() {
        let changed = in_the_next_epoch(cpb_role::CPB_ROLE_MEMBER);
        let taken = vec![delivered(), call(TAKE_GROUP_COPY), call(CONFIRM_STORE), changed.clone()];
        assert_eq!(past_of(taken.clone()).copy, GroupCopy::Held);
        let mut from_the_network = taken.clone();
        from_the_network.extend([delivered(), call(CONFIRM_STORE), changed]);
        assert_eq!(past_of(from_the_network).copy, GroupCopy::None);
        let mut without_power = taken;
        without_power.push(Happening::PowerLost);
        assert_eq!(past_of(without_power).copy, GroupCopy::Unclear);
    }

    /// The event of a device that came to the next epoch.
    fn in_the_next_epoch(role: cpb_role) -> Happening {
        told_of(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, EPOCH, role)
    }

    /// An event with the group state of a device in `epoch`.
    fn told_of(kind: cpb_event_kind, epoch: u16, role: cpb_role) -> Happening {
        let detail = EventDetail::GroupState {
            epoch,
            group_state_number: 0,
            role: role.0,
            own_display_name: Vec::new(),
            group_display_name: Vec::new(),
            application_data_hash: Vec::new(),
        };
        Happening::Event(Event { kind, state_version: 0, detail })
    }

    /// A group state of a later epoch that the host brings ends what a member holds of a copy; one of the same
    /// epoch does not, and neither does one that its application gave it.
    #[test]
    fn a_group_copy_lasts_until_a_group_state_of_a_later_epoch() {
        let accepted =
            |epoch| told_of(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, epoch, cpb_role::CPB_ROLE_MEMBER);
        let taken = [accepted(EPOCH), call(TAKE_GROUP_COPY), call(CONFIRM_STORE)];
        for (then, copy) in [
            (vec![delivered(), accepted(EPOCH)], GroupCopy::Held),
            (vec![delivered(), accepted(EPOCH + 1)], GroupCopy::None),
            (vec![accepted(EPOCH + 1)], GroupCopy::Held),
            (vec![Happening::PowerLost, delivered(), accepted(EPOCH + 1)], GroupCopy::Unclear),
            (vec![Happening::PowerLost, call(TAKE_GROUP_COPY), delivered(), accepted(EPOCH + 1)], GroupCopy::Unclear),
        ] {
            let happenings = taken.iter().cloned().chain(then.iter().cloned()).collect();
            assert_eq!(past_of(happenings).copy, copy, "{then:?}");
        }
    }

    /// The update made on the device leaves it a host without a group state, whatever message came while its
    /// record waited to be saved; what a waiting answer to another brings may be of the copy or of the network.
    #[test]
    fn an_owner_key_update_made_on_the_device_keeps_its_group_copy() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP_COPY.0, index: 0 };
        let waited = vec![
            call(TAKE_GROUP_COPY),
            Happening::StoreAsked { store_id: STORE, name, record: Some(MARK) },
            Happening::StoreWaits { store_id: STORE },
            delivered(),
            Happening::Stored { store_id: STORE, written: true },
            call(CONFIRM_STORE),
        ];
        for (role, copy) in [
            (cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE, GroupCopy::Held),
            (cpb_role::CPB_ROLE_MEMBER, GroupCopy::Unclear),
        ] {
            let mut happenings = waited.clone();
            happenings.push(in_the_next_epoch(role));
            assert_eq!(past_of(happenings.clone()).copy, copy);
            happenings.extend([delivered(), in_the_next_epoch(cpb_role::CPB_ROLE_MEMBER)]);
            assert_eq!(past_of(happenings).copy, GroupCopy::None);
        }
    }

    /// The happenings of a device that writes the record `name` and then fails to delete it.
    fn with_a_failed_deletion(name: RecordName) -> Vec<Happening> {
        vec![
            Happening::StoreAsked { store_id: STORE, name, record: Some(MARK) },
            Happening::Stored { store_id: STORE, written: true },
            Happening::StoreAsked { store_id: OTHER_STORE, name, record: None },
            Happening::Stored { store_id: OTHER_STORE, written: false },
        ]
    }

    fn started_with(held: &[RecordName]) -> [Happening; 2] {
        [Happening::RecordsHeld(held.iter().map(|name| (*name, MARK)).collect()), call("cpb_core_start_session")]
    }

    /// A deletion that failed excuses its record, also after a startup, until the device asks for it again.
    #[test]
    fn a_failed_deletion_excuses_its_record() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE.0, index: 0 };
        let mut happenings = with_a_failed_deletion(name);
        assert!(past_of(happenings.clone()).is_excused(name));
        happenings.extend(started_with(&[name]));
        let past = past_of(happenings.clone());
        assert!(past.is_excused(name) && past.has(Mark::Runs));
        happenings.push(Happening::StoreAsked { store_id: STORE, name, record: None });
        assert!(!past_of(happenings).is_excused(name));
    }

    /// What a former host held it finishes deleting after a restart (format 11.6).
    #[test]
    fn a_former_host_finishes_its_deletions_after_a_startup() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_HOSTED_GROUP.0, index: 0 };
        let mut happenings = with_a_failed_deletion(name);
        assert!(past_of(happenings.clone()).is_excused(name));
        happenings.extend(started_with(&[name]));
        assert!(!past_of(happenings).is_excused(name));
    }

    /// Power that failed at a store request excuses what the device held; power that failed at rest nothing.
    #[test]
    fn a_power_loss_excuses_records_only_at_a_store_request() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE.0, index: 0 };
        let written = with_a_failed_deletion(name).into_iter().take(2);
        let mut at_rest: Vec<Happening> = written.collect();
        let mut at_a_request = at_rest.clone();
        at_rest.push(Happening::PowerLost);
        at_rest.extend(started_with(&[name]));
        assert!(!past_of(at_rest).is_excused(name));
        let group = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP.0, index: 0 };
        at_a_request.push(Happening::StoreAsked { store_id: OTHER_STORE, name: group, record: Some(MARK) });
        at_a_request.push(Happening::PowerLost);
        at_a_request.extend(started_with(&[name]));
        assert!(past_of(at_a_request).is_excused(name));
    }

    #[test]
    fn records_beyond_those_of_the_state_are_found() {
        let member = [
            (cpb_record_kind::CPB_RECORD_DEVICE_KEY, 0),
            (cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED, 0),
            (cpb_record_kind::CPB_RECORD_GROUP, 0),
            (cpb_record_kind::CPB_RECORD_GROUP_STATE, 0),
            (cpb_record_kind::CPB_RECORD_OWN_LINE, 0),
            (cpb_record_kind::CPB_RECORD_HOST_LINE, 0),
            (cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER, 0),
        ];
        let mut right = holding(cpb_role::CPB_ROLE_MEMBER, &member);
        right.compare_the_kinds();
        assert_eq!(right.found, Vec::<String>::new());
        let twofold = super::TWOFOLD.map(|kind| (kind, 1));
        let mut right = holding(cpb_role::CPB_ROLE_MEMBER, &[member.as_slice(), &twofold].concat());
        right.compare_the_kinds();
        assert_eq!(right.found, Vec::<String>::new());
        let mut wrong: Vec<(cpb_record_kind, u32)> = member.into_iter().skip(1).collect();
        wrong.push((cpb_record_kind::CPB_RECORD_GROUP_STATE, 2));
        wrong.extend([(cpb_record_kind::CPB_RECORD_HOSTED_GROUP, 1), (cpb_record_kind::CPB_RECORD_GROUP, 1)]);
        let mut wrong = holding(cpb_role::CPB_ROLE_MEMBER, &wrong);
        wrong.compare_the_kinds();
        assert_eq!(
            wrong.found,
            [
                "holds no CPB_RECORD_DEVICE_KEY (goals, assumption 3)",
                "holds 2 records CPB_RECORD_GROUP (api.md A.3)",
                "holds CPB_RECORD_GROUP_STATE under the indexes [0, 2] (api.md A.3)",
                "still holds CPB_RECORD_HOSTED_GROUP, index [1] (format 11.6, 13.3)",
            ]
        );
    }

    #[test]
    fn a_host_keeps_the_latest_updates_and_the_groups_of_its_epochs() {
        let update = |epoch| (cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE, epoch);
        let group = |epoch| (cpb_record_kind::CPB_RECORD_HOSTED_GROUP, epoch);
        let epoch = u32::from(EPOCH);
        let cases = [
            (vec![update(1), update(2), group(2), group(epoch)], 0),
            (vec![update(0), update(1), group(epoch)], 1),
            (vec![update(0), update(1), update(2), group(epoch)], 1),
            (vec![group(2)], 1),
            (vec![group(0), group(1), group(2), group(epoch)], 1),
        ];
        for (held, expected) in cases {
            let mut host = holding(cpb_role::CPB_ROLE_HOST, &held);
            host.compare_the_epochs(KEPT_UPDATES, HOSTED_EPOCHS);
            assert_eq!(host.found.len(), expected, "{:?}", host.found);
        }
    }

    #[test]
    fn no_admission_request_outlives_the_group_closure() {
        let request = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST;
        let place_in = |role| standing(role, GroupCopy::None).place_of(request).0;
        assert_eq!(place_in(cpb_role::CPB_ROLE_HOST), Place::Open);
        assert_eq!(place_in(cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE), Place::Leftover);
    }

    #[test]
    fn a_host_holds_its_full_group_state_and_at_times_what_it_held_as_a_member() {
        let host = standing(cpb_role::CPB_ROLE_HOST, GroupCopy::None);
        assert_eq!(host.place_of(cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE).0, Place::Due);
        for kind in super::TWOFOLD {
            assert_eq!(host.place_of(kind).0, Place::Open, "{kind:?}");
        }
        let both = [
            (cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE, 0),
            (cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE, 0),
        ];
        let mut host = holding(cpb_role::CPB_ROLE_HOST, &both);
        host.past.copied.insert(b"copied device".to_vec());
        host.compare_the_copied_keys(true);
        assert_eq!(host.found, Vec::<String>::new());
    }

    #[test]
    fn evidence_stays_only_with_the_host_and_of_copied_keys_alone() {
        let evidence = [(cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE, 0)];
        let found = |role, is_copied: bool| {
            let mut holding = holding(role, &evidence);
            holding.state.ready = true;
            holding.past.copied.extend(is_copied.then(|| b"copied device".to_vec()));
            holding.compare_the_copied_keys(true);
            holding.found.len()
        };
        assert_eq!(found(cpb_role::CPB_ROLE_HOST, true), 0);
        assert_eq!(found(cpb_role::CPB_ROLE_HOST, false), 1);
        assert_eq!(found(cpb_role::CPB_ROLE_MEMBER, true), 1);
    }

    /// A device that its application powers on without its records, or with a few of them, is not in the state they
    /// are of, also when it is told the time.
    #[test]
    fn a_device_runs_only_from_the_records_it_was_given() {
        let started = started_with(&[]).to_vec();
        assert!(past_of(started.clone()).has(Mark::Runs));
        let mut without_records = started;
        without_records.push(Happening::PowerLost);
        assert!(!past_of(without_records.clone()).has(Mark::Runs));
        without_records.push(call(HANDLE_TIMEOUT));
        assert!(!past_of(without_records.clone()).has(Mark::Runs));
        without_records.extend([Happening::RecordsHeld(Vec::new()), call(HANDLE_TIMEOUT)]);
        assert!(past_of(without_records).has(Mark::Runs));
    }
}
