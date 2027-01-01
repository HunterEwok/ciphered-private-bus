// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The end of the part a group member has in its group, by a message it took: a removal (format
//! 7.6, 9.7) or the group closure (format 6.6).
//!
//! The core writes first the record that says so, and only once it is written it reports
//! `CPB_EVENT_STOPPED` and takes no further step in the group, also after a restart (`api.md` 3.3,
//! 5.2). One whose record failed is asked for again as time passes, until the core holds what outdates it: a
//! group state later than that of the removal, or the Group of a later epoch. It then has the record deleted:
//! the application may hold one whose write it reported as failed. A start that finds such a record beside
//! what outdates it goes on and has it deleted.

use super::Core;
use super::failure::{Failure, here};
use super::group::{
    OWN_TAIL, close, decode_group, encode_group_record, group_length, open, place, refused, refused_set, with_header,
    with_tails,
};
use super::host::decode_full_group_state;
use super::manage_records::Leftover;
use super::names::{RecordKind, Rule, StopReason};
use super::receive::{Discard, Refusal};
use super::records::RecordRefusal;
use super::session::held_group;
use super::state::PendingState;
use super::store::{OwedRecord, StoreContent, StoreQueue};
use crate::codec::{
    CipherSuite, Element, Group, GroupClosure, MESSAGE_HEADER_LENGTH, Number, Reader, Sink, split_signature,
};
use crate::crypto::{Signer, SuiteCrypto};
use crate::signed::verify_signed;
use crate::status::Status;

/// The section of the group closure.
const SECTION_CLOSURE: &core::ffi::CStr = c"format 6.6";
/// The section of the records and their confirmation.
const SECTION_STORE: &core::ffi::CStr = c"api 5.2";

/// The records an end writes.
const ENDING_RECORDS: usize = 1;

/// The form of `CPB_RECORD_GROUP_CLOSURE` that this library writes.
pub(crate) const GROUP_CLOSURE_FORM: u16 = 1;

/// The name of the record of the group closure in the places of its fields.
const GROUP_CLOSURE_RECORD: &str = "GroupClosureRecord";

/// What ended the part of a group member in its group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The group owner removed the device by a group state: `CPB_RECORD_REMOVED`.
    Removed(Removal),
    /// The group owner closed the group: `CPB_RECORD_GROUP_CLOSURE`.
    GroupClosed,
}

/// The group state that removed the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct Removal {
    /// Its epoch; `None` in a record of the first form, which does not hold it.
    pub(crate) epoch: Option<u16>,
    /// Its number.
    pub(crate) group_state_number: Number,
}

impl Removal {
    /// Whether the group state `held`, its epoch and its number, is later: group states are ordered by epoch,
    /// then by number (format 6.1).
    fn is_before(self, held: (u16, Number)) -> bool {
        self.epoch.is_some_and(|epoch| (epoch, self.group_state_number) < held)
    }
}

impl Ending {
    /// Whether an end whose record failed stays when `next` is taken: the group closure tells of the whole
    /// group, and a later removal replaces an earlier one.
    fn outlasts(self, next: Self) -> bool {
        match (self, next) {
            (_, Self::GroupClosed) => false,
            (Self::GroupClosed, Self::Removed(_)) => true,
            (Self::Removed(held), Self::Removed(taken)) => {
                (held.epoch, held.group_state_number) > (taken.epoch, taken.group_state_number)
            }
        }
    }

    /// The kind of its record.
    pub(super) const fn record_kind(self) -> RecordKind {
        match self {
            Self::Removed(_) => RecordKind::Removed,
            Self::GroupClosed => RecordKind::GroupClosure,
        }
    }

    /// The deletion of its record.
    const fn leftover(self) -> Leftover {
        match self {
            Self::Removed(_) => Leftover::Removal,
            Self::GroupClosed => Leftover::GroupClosure,
        }
    }

    /// The reason the core gives when it stops.
    pub(super) const fn stop_reason(self) -> StopReason {
        match self {
            Self::Removed(_) => StopReason::Removed,
            Self::GroupClosed => StopReason::GroupClosed,
        }
    }
}

/// An end whose record is being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingEnding {
    /// The end.
    ending: Ending,
    /// Where its record stands.
    record: OwedRecord,
    /// The epoch of the group state that removed the device, or that of the Group closed: the Group of a later
    /// one outdates the end.
    epoch: Option<u16>,
    /// Whether it took the place of a removal, whose record the application may hold.
    after_removal: bool,
    /// Whether the core was the host until then: it deletes the records of a host before it stops.
    was_host: bool,
}

impl PendingEnding {
    /// Whether the Group of `epoch` outdates the end, or the group state of that epoch numbered
    /// `group_state_number`, if there is one.
    fn is_outdated_by(&self, epoch: u16, group_state_number: Option<Number>) -> bool {
        self.epoch.is_some_and(|ended| epoch > ended)
            || matches!(self.ending, Ending::Removed(removal)
                if group_state_number.is_some_and(|number| removal.is_before((epoch, number))))
    }
}

/// Bytes of a `GroupClosure` of `suite` in this minor version, without a tail (format 6.6, 13.4).
#[must_use]
pub(crate) fn group_closure_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    // `cipher_suite`, and that of `closing_key`.
    let suites = size_of::<u16>().saturating_add(size_of::<u16>());
    [suites, group_length(suite), lengths.owner_key, lengths.owner_signature]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `GroupClosure` of `suite` the core holds: that of this minor version and
/// the longest tail (format 3.3).
pub(super) fn longest_group_closure(suite: CipherSuite) -> usize {
    with_tails(group_closure_length(suite), OWN_TAIL)
}

/// Bytes of the longest record of the group closure of `suite`.
#[must_use]
pub(crate) fn longest_group_closure_record(suite: CipherSuite) -> usize {
    with_header(longest_group_closure(suite))
}

/// Reads the record of the group closure whose header is checked: its cipher suite, the message as
/// it came, and the message read.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a group closure that is malformed or followed by other bytes.
pub(super) fn decode_group_closure<'a>(
    bytes: &'a [u8],
    config: &super::config::Config,
) -> Result<(CipherSuite, &'a [u8], GroupClosure<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, GROUP_CLOSURE_RECORD, config)?;
    let message = reader.take_rest();
    if message.len() > longest_group_closure(suite) {
        return Err(RecordRefusal::invalid("group_closure"));
    }
    let mut fields = Reader::new(message);
    let closure = GroupClosure::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok((suite, message, closure))
}

/// Checks `closure`, whose bytes are `message`, against the Group `group` held (format 6.6); the
/// costliest check, its signature, comes last.
fn check_group_closure(
    crypto: &dyn SuiteCrypto,
    group: &Group<'_>,
    closure: &GroupClosure<'_>,
    message: &[u8],
) -> Result<(), Rule> {
    if closure.group != *group {
        return Err(Rule::Epoch);
    }
    // Reading refused a closing key of another suite than that of the group.
    let owner_key = closure.closing_key.public_key;
    if !super::epoch::is_recovery_key(crypto, group, owner_key).map_err(|_| Rule::None)? {
        return Err(Rule::RecoveryKey);
    }
    let (to_be_signed, signature) =
        split_signature(message, crypto.suite().lengths().owner_signature).map_err(|_| Rule::Malformed)?;
    verify_signed(crypto, Signer::Owner, owner_key, group, to_be_signed, signature).map_err(|_| Rule::Signature)
}

impl Core<'_> {
    /// Takes the group closure `closure`, whose bytes are `message`, from anyone (format 6.6; C.3,
    /// group member and host, `group_closure`): the core stores it and stops, or goes on as the host after
    /// the group closure ([`super::closure`]).
    pub(super) fn take_group_closure(&mut self, closure: &GroupClosure<'_>, message: &[u8]) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        let internal = |location| Failure::new(Status::Internal, SECTION_CLOSURE, location);
        self.check_room_for_ending().map_err(|rule| discard(rule, SECTION_STORE, here!()))?;
        let (suite, crypto) = self.group_crypto()?;
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        check_group_closure(crypto, &group, closure, message)
            .map_err(|rule| discard(rule, SECTION_CLOSURE, here!()))?;
        let length = encode_group_record(
            RecordKind::GroupClosure,
            suite,
            &|sink: &mut dyn Sink| sink.put(message, place(GROUP_CLOSURE_RECORD, "group_closure")),
            self.areas.group_closure,
        )
        .map_err(|_| internal(here!()))?;
        self.group_records.group_closure = Some(length);
        self.begin_ending(Ending::GroupClosed, SECTION_CLOSURE)
    }

    /// One change of the group held is written at a time, and an end needs room for its record.
    pub(super) fn check_room_for_ending(&self) -> Result<(), Rule> {
        // A change whose record failed and is to be written again gives way to the end, but not one that leads
        // to a later epoch, which would outdate it: the application may hold that record.
        let leaves_epoch = self.pending_epoch.is_some()
            || self.pending_state.is_some_and(|pending| Some(pending.epoch) > self.group_epoch());
        if leaves_epoch
            || (self.changes_group() && !self.next_records_failed())
            || !StoreQueue::has_room(self.store_table, ENDING_RECORDS)
        {
            return Err(Rule::Capacity);
        }
        Ok(())
    }

    /// Asks for the record of `ending`, found in `section`: the core stops once it is written. An end whose
    /// record failed is asked for instead where it says more than `ending`.
    pub(super) fn begin_ending(&mut self, ending: Ending, section: &'static core::ffi::CStr) -> Result<(), Refusal> {
        if self.next_records_failed() {
            self.pending_state = None;
            self.drop_next_generation();
        }
        let record = OwedRecord::Writing;
        let epoch = match ending {
            Ending::Removed(removal) => removal.epoch,
            Ending::GroupClosed => self.group_epoch(),
        };
        let was_removed = |held: PendingEnding| held.after_removal || matches!(held.ending, Ending::Removed(_));
        let after_removal = ending == Ending::GroupClosed && self.pending_ending.is_some_and(was_removed);
        let pending = match self.pending_ending {
            Some(held) if held.ending.outlasts(ending) => PendingEnding { record, ..held },
            _ => PendingEnding { ending, record, epoch, after_removal, was_host: false },
        };
        self.queue_record(StoreContent::Ending(pending.ending))?;
        // The record written takes the place of an earlier one still to be deleted.
        self.management.leftovers.remove(pending.ending.leftover());
        self.pending_ending = Some(pending);
        self.step(section, here!());
        Ok(())
    }

    /// Takes the confirmation of the record of `ending`: a record written makes the core stop at
    /// the next chance; one that failed is asked for again later.
    pub(super) fn ending_record_stored(&mut self, ending: Ending, written: bool) {
        if let Some(pending) = self.pending_ending.as_mut().filter(|pending| pending.ending == ending) {
            pending.record.confirmed(written);
        }
    }

    /// Has the record of an end asked for again if it could not be written. A group state whose record failed
    /// too, and which does not outdate the end, gives way to it.
    pub(super) fn retry_ending(&mut self) {
        let Some(mut ending) = self.pending_ending.filter(|ending| ending.record.is_missing()) else { return };
        ending.record.retry();
        self.pending_ending = Some(ending);
        let gives_way = |state: PendingState| !ending.is_outdated_by(state.epoch, Some(state.group_state_number));
        if self.next_records_failed() && self.pending_state.is_some_and(gives_way) {
            self.pending_state = None;
            self.drop_next_generation();
        }
    }

    /// The epoch of the Group held; `None` without one.
    fn group_epoch(&self) -> Option<u16> {
        held_group(self.areas.group, self.group_records.group, &self.config).ok().map(|group| group.epoch)
    }

    /// Whether an end holds back every other change of the group held. One whose record failed lets others
    /// begin: a later group state or the Group of a later epoch outdates it once the core holds it.
    pub(super) fn writes_ending(&self) -> bool {
        self.pending_ending.is_some_and(|pending| pending.record != OwedRecord::Failed)
    }

    /// Drops an end whose record could not be written once what the core holds outdates it, and has that record
    /// deleted: the application may hold it all the same (`api.md` 5.2).
    pub(super) fn drop_outdated_ending(&mut self) {
        let Some(ending) = self.pending_ending else { return };
        let is_written_or_queued = matches!(ending.record, OwedRecord::None | OwedRecord::Writing);
        let Some(epoch) = self.group_epoch().filter(|_| !is_written_or_queued) else { return };
        let number = self.group.filter(|held| held.state_epoch == epoch).map(|held| held.group_state_number);
        if ending.is_outdated_by(epoch, number) {
            self.drop_ending();
            self.management.leftovers.add(ending.ending.leftover(), true);
            self.management.leftovers.add(Leftover::Removal, ending.after_removal);
        }
    }

    /// Whether an end to be written again waits: one change of the group held is written at a time, and one
    /// begun while the record of the end could not be written is over first.
    fn ending_waits(&self) -> bool {
        self.pending_state.is_some()
            || self.pending_epoch.is_some()
            || self.management.has_begun_taking()
            || self.management.is_taking() && StoreQueue::holds(self.store_table, StoreContent::is_managed_record)
            || !StoreQueue::has_room(self.store_table, ENDING_RECORDS)
    }

    /// Drops an end whose record is not written.
    pub(super) fn drop_ending(&mut self) {
        self.pending_ending = None;
        self.group_records.group_closure = None;
        zeroize::Zeroize::zeroize(&mut *self.areas.group_closure);
    }

    /// Stops the core after an end whose record is written, once the table of events has room for
    /// `CPB_EVENT_STOPPED`.
    pub(super) fn advance_ending(&mut self) -> Result<(), Failure> {
        let Some(mut pending) = self.pending_ending else { return Ok(()) };
        if pending.record == OwedRecord::Owed && !self.ending_waits() {
            self.queue_record(StoreContent::Ending(pending.ending))?;
            pending.record = OwedRecord::Writing;
            self.pending_ending = Some(pending);
        }
        if pending.record.is_missing() {
            return Ok(());
        }
        if pending.ending == Ending::GroupClosed && self.group.is_some_and(|held| held.is_host()) {
            // The end is over before the session begins, which may stop the core.
            self.pending_ending = None;
            if self.close_as_host()? {
                // The host goes on: a start that finds the record of the removal would stop it.
                self.management.leftovers.add(Leftover::Removal, pending.after_removal);
            } else {
                self.pending_ending = Some(pending);
            }
            return Ok(());
        }
        if self.is_group_host() {
            if !self.events.has_room(self.event_table) {
                return Ok(());
            }
            self.stop_hosting()?;
            pending.was_host = true;
            self.pending_ending = Some(pending);
            self.begin_deletions_before_stop();
        }
        if pending.was_host && self.has_records_of_a_host() || !self.events.has_room(self.event_table) {
            return Ok(());
        }
        self.pending_ending = None;
        self.stop(pending.ending.stop_reason())
    }

    /// Has the core stop by `ending`, whose record was given back, once the records of a host given back
    /// with it are deleted.
    pub(super) fn end_after_deletions(&mut self, ending: Ending) {
        let epoch = self.group_epoch();
        let record = OwedRecord::None;
        self.pending_ending = Some(PendingEnding { ending, record, epoch, after_removal: false, was_host: true });
        self.step(SECTION_STORE, here!());
    }

    /// Whether the record of the end is written, and the core only deletes the records of a host before
    /// it stops: it takes and sends nothing more (C.3, host, `host_line`).
    pub(super) fn ends_after_deletions(&self) -> bool {
        self.pending_ending.is_some_and(|pending| pending.was_host)
    }

    /// Whether the core takes no message any more: it stopped, or only deletes records before it does.
    pub(super) fn is_stopping(&self) -> bool {
        matches!(self.phase, super::Phase::Stopped(_)) || self.ends_after_deletions()
    }

    /// Checks the group closure given back, if there is one, against the Group given back (format
    /// 6.6).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_RECORD` for the closure of another Group or cipher suite, or one not of the group
    /// owner.
    pub(super) fn check_closure_record(&self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CLOSURE, location);
        let Some(length) = self.group_records.group_closure else { return Ok(()) };
        let Some(group_length) = self.group_records.group else { return Err(internal(here!())) };
        let record = self.areas.group_closure.get(..length).ok_or_else(|| internal(here!()))?;
        let (suite, message, closure) = decode_group_closure(record, &self.config).map_err(|_| internal(here!()))?;
        let record = self.areas.group.get(..group_length).ok_or_else(|| internal(here!()))?;
        let (group_suite, group) = decode_group(record, &self.config).map_err(|_| internal(here!()))?;
        if suite != group_suite {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        let crypto = crate::crypto::suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        check_group_closure(crypto, &group, &closure, message).map_err(|rule| refused_set(rule, here!()))
    }

    /// The removal whose record was given back, unless other records given back outdate it: the Group of a later
    /// epoch or a later group state, which names the device again, or the group closure of the Group held, which
    /// takes the place of a removal.
    pub(super) fn given_removal(&self) -> Option<Removal> {
        self.removed_by.filter(|removal| {
            let Some(epoch) = self.group_epoch() else { return true };
            let is_later = removal.epoch.is_some_and(|removed| epoch > removed)
                || self.given_state_place().is_some_and(|held| removal.is_before(held));
            !is_later && self.given_closure_epoch().is_none_or(|closed| self.given_epoch() > Some(closed))
        })
    }

    /// The epoch and the number of the latest group state given back: of those whose records as a group member
    /// holds it are all given back, or the one the device hosts.
    fn given_state_place(&self) -> Option<(u16, Number)> {
        let length = self.group_records.full_group_state;
        let hosted = length.filter(|_| self.group_epoch().is_some_and(|epoch| self.hosts_epoch(epoch)));
        let hosted = hosted.and_then(|length| self.areas.full_group_state.get(..length));
        let hosted = hosted.and_then(|record| decode_full_group_state(record, &self.config).ok());
        let hosted = hosted.map(|(_, full, _)| (full.group_state.group().epoch, full.group_state.group_state_number));
        self.given_member_state().ok().flatten().max(hosted)
    }

    /// The epoch of the group closure given back.
    fn given_closure_epoch(&self) -> Option<u16> {
        let record = self.areas.group_closure.get(..self.group_records.group_closure?)?;
        decode_group_closure(record, &self.config).ok().map(|(_, _, closure)| closure.group.epoch)
    }

    /// The epoch that the records given back bring the device to: that of the Group, or of a group state written
    /// before its Group.
    fn given_epoch(&self) -> Option<u16> {
        self.group_epoch().max(self.given_state_place().map(|(epoch, _)| epoch))
    }

    /// Has the records of ends given back deleted that the other records outdate: the application held them
    /// after a write that it reported as failed, or the power was lost before their deletion.
    pub(super) fn drop_outdated_given_ends(&mut self) {
        if self.given_removal().is_none() && self.removed_by.take().is_some() {
            self.management.leftovers.add(Leftover::Removal, true);
        }
        if self.given_closure_epoch().is_some_and(|closed| self.given_epoch() > Some(closed)) {
            self.group_records.group_closure = None;
            zeroize::Zeroize::zeroize(&mut *self.areas.group_closure);
            self.management.leftovers.add(Leftover::GroupClosure, true);
        }
    }

    /// Refuses a group closure given back without a Group. The core takes a group closure only for the Group
    /// it holds, whose record is written by then, and deletes that record only on a device outside any group.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_RECORD` for such a group closure.
    pub(super) const fn check_closure_has_group(&self) -> Result<(), Failure> {
        if self.group_records.group_closure.is_some() && self.group_records.group.is_none() {
            return Err(refused_set(Rule::None, here!()));
        }
        Ok(())
    }
}
