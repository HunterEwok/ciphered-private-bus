// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the records given back say of the group owner's work on this device (format 11.2 to 11.6;
//! `api.md` 5.2).
//!
//! The records of a change are written in one order (see [`super::manage_records`]), so any loss of power
//! leaves one of these:
//!
//! - a full group state, a recovery key proof or owner key updates without a Group: a new device whose
//!   group was not created, or whose group copy was not taken. The records are deleted;
//! - a Group and no records of a group member or a host in that epoch, with the proof of that Group or of
//!   the one that an approved owner key update leads on to: a host without a group state;
//! - an approved change that leads on from what the core holds: the core gives the application the group
//!   copy again and takes the change;
//! - an approved change that the core holds already: the records left of the state before are deleted;
//! - a recovery key proof, an approved change or parts of a group copy that belong to no Group held:
//!   they are deleted.

use super::approved::{ApprovedChange, decode_approved_change, decode_recovery_key_proof};
use super::epoch::{follow_link, names_its_confirming_key};
use super::failure::{Failure, here};
use super::former_host::FormerHost;
use super::group::{HeldGroup, decode_group_state, refused_set};
use super::host::decode_full_group_state;
use super::host_part::HostPart;
use super::manage::{Change, ProofHeld, Step, Subject, WithoutState};
use super::manage_records::Leftover;
use super::names::{Rule, StopReason};
use super::store::RecordPlace;
use super::{Core, DeviceKey, Phase, RecordLength};
use crate::codec::{CipherSuite, Group, GroupState, Number, split_signature};
use crate::crypto::suite_crypto;
use crate::signed::verify_group_state;
use crate::status::Status;

/// The section of the records given back.
const SECTION_LOAD: &core::ffi::CStr = c"api 5.2";

/// What the records of the group given back make of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GivenRole {
    /// A device outside any group that has records of a change it did not take.
    NewDevice,
    /// A host without a group state.
    WithoutState,
    /// The host in an epoch it went into by the owner key update made on it, or of the first group state
    /// approved on it, before it recorded that it is.
    NewHost,
    /// What its other records say.
    Other,
}

/// How an approved change given back stands to the Group given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GivenChange {
    /// It leads on from it.
    Follows(Subject),
    /// It led to what the core holds.
    Taken(Subject),
}

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_LOAD, location)
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // What the records say.

    /// The Group of the record given back.
    fn given_group(&self) -> Result<Group<'_>, Failure> {
        self.managed_group()
    }

    /// Whether `suite` is that of the device key: a record of another one belongs to no group of the device.
    fn is_own_suite(&self, suite: CipherSuite) -> bool {
        self.device_key.is_some_and(|key| key.suite == suite)
    }

    /// The approved change given back, if there is one.
    fn given_change(&self) -> Result<Option<ApprovedChange<'_>>, Failure> {
        let Some((length, _)) = self.group_records.approved_change.zip(HostPart::OF_THIS_BUILD) else {
            return Ok(None);
        };
        let record = self.areas.approved.get(..length.get()).ok_or_else(|| internal(here!()))?;
        // The records were read alone when they were given back.
        let (suite, change) = decode_approved_change(record, &self.config).map_err(|_| internal(here!()))?;
        Ok(self.is_own_suite(suite).then_some(change))
    }

    /// The Group of the recovery key proof given back, and whether it was asked for on this device.
    fn given_proof(&self) -> Result<Option<(Group<'_>, bool)>, Failure> {
        let Some((length, _)) = self.group_records.recovery_key_proof.zip(HostPart::OF_THIS_BUILD) else {
            return Ok(None);
        };
        let record = self.areas.recovery_key_proof.get(..length.get()).ok_or_else(|| internal(here!()))?;
        let kept = decode_recovery_key_proof(record, &self.config).map_err(|_| internal(here!()))?;
        Ok(self.is_own_suite(kept.suite).then_some((kept.proof.group, kept.made_here)))
    }

    /// Whether the proof given back is of the Group given back.
    fn has_given_proof(&self) -> Result<bool, Failure> {
        let group = self.given_group()?;
        Ok(self.given_proof()?.is_some_and(|(proven, _)| proven == group))
    }

    /// Whether the proof given back is of the Group given back, or of the one that an owner key update on the way
    /// from it reaches: the proof is written before that Group.
    fn has_given_proof_or_next(&self) -> Result<bool, Failure> {
        if self.has_given_proof()? {
            return Ok(true);
        }
        let Some(ApprovedChange::OwnerKeyUpdate(update)) = self.given_change()? else { return Ok(false) };
        let reaches = |(proven, _)| proven == update.proof.group;
        Ok(update.update.group == self.given_group()? && self.given_proof()?.is_some_and(reaches))
    }

    /// The message of the full group state given back and its group state. A former host holds none: what it held
    /// of the group state it hosted is erased, and the record is deleted with its other records of a host.
    fn given_full_state(&self) -> Result<Option<(&[u8], GroupState<'_>)>, Failure> {
        if self.former_host.deletes() {
            return Ok(None);
        }
        let Some((length, _)) = self.group_records.full_group_state.zip(HostPart::OF_THIS_BUILD) else {
            return Ok(None);
        };
        let record = self.areas.full_group_state.get(..length.get()).ok_or_else(|| internal(here!()))?;
        let (_, full, _) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
        let message = record.get(super::group::with_header(0)..).ok_or_else(|| internal(here!()))?;
        Ok(Some((message, full.group_state)))
    }

    /// How the approved change given back stands to what the other records say; `None` for one of another
    /// Group, or without one.
    fn given_change_stands(&self) -> Result<Option<GivenChange>, Failure> {
        let Some(change) = self.given_change()? else { return Ok(None) };
        let group = self.given_group()?;
        Ok(match change {
            ApprovedChange::GroupState { message, full, .. } => (full.group_state.group() == group).then_some(
                if self.given_full_state()?.is_some_and(|(held, _)| held == message) {
                    GivenChange::Taken(Subject::GroupState)
                } else {
                    GivenChange::Follows(Subject::GroupState)
                },
            ),
            ApprovedChange::OwnerKeyUpdate(update) if update.update.group == group => {
                Some(GivenChange::Follows(Subject::OwnerKeyUpdate))
            }
            ApprovedChange::OwnerKeyUpdate(update) => {
                (update.proof.group == group).then_some(GivenChange::Taken(Subject::OwnerKeyUpdate))
            }
        })
    }

    /// Checks the Group given back and the approved change that stands to it. No device takes a Group that names
    /// its own confirming key as its recovery key (format 6.5). The change is signed by the group owner (format
    /// 6.1, 6.5), an owner key update reaches the Group its recovery key proof is of, and an approved group state
    /// is later than the one held. The signature of the proof is not checked: no record holds the key it
    /// verifies with (format 6.9).
    fn check_given_change(&self) -> Result<(), Failure> {
        let Some(length) = self.group_records.group else { return Ok(()) };
        let record = self.areas.group.get(..length.get()).ok_or_else(|| internal(here!()))?;
        let (suite, group) = super::group::decode_group(record, &self.config).map_err(|_| internal(here!()))?;
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        if names_its_confirming_key(crypto, &group)? {
            return Err(refused_set(Rule::RecoveryKey, here!()));
        }
        let stands = self.given_change_stands()?;
        match self.given_change()?.filter(|_| stands.is_some()) {
            // One held already has the bytes of the full group state.
            Some(ApprovedChange::GroupState { full, state, .. })
                if stands == Some(GivenChange::Follows(Subject::GroupState)) =>
            {
                // The order of group states is that of their epochs, then of their numbers (format 6.1).
                let place = |state: &GroupState<'_>| (state.group().epoch, state.group_state_number);
                let held = self.given_full_state()?.map(|(_, held)| place(&held));
                if held.is_some_and(|held| place(&full.group_state) <= held) {
                    return Err(refused_set(Rule::GroupStateNumber, here!()));
                }
                verify_group_state(crypto, &full.group_state, state).map_err(|_| refused_set(Rule::Signature, here!()))
            }
            Some(ApprovedChange::OwnerKeyUpdate(approved)) => {
                let (to_be_signed, _) = split_signature(approved.message, crypto.suite().lengths().owner_signature)
                    .map_err(|_| internal(here!()))?;
                let reached = follow_link(crypto, &approved.update.group, &approved.update, to_be_signed)
                    .map_err(|rule| refused_set(rule, here!()))?;
                if reached == approved.proof.group { Ok(()) } else { Err(refused_set(Rule::RecoveryKey, here!())) }
            }
            _ => Ok(()),
        }
    }

    /// The epoch and the number of the latest group state whose records as a group member holds it are all given back, under
    /// either index: the one the device holds is under the second as often as under the first. What is left of
    /// a set that was not all written says nothing: the device did not come to hold that group state.
    pub(super) fn given_member_state(&self) -> Result<Option<(u16, Number)>, Failure> {
        let (lengths, areas) = (self.group_records, &self.areas);
        let sets = [
            (
                (lengths.group_state, lengths.own_line, lengths.host_line),
                (&*areas.group_state, &*areas.own_line, &*areas.host_line),
            ),
            (
                (lengths.next_group_state, lengths.next_own_line, lengths.next_host_line),
                (&*areas.next_group_state, &*areas.next_own_line, &*areas.next_host_line),
            ),
        ];
        let mut latest = None;
        for (lengths, areas) in sets {
            if super::whole_generation(&self.config, lengths, areas)?.is_some() {
                let record = lengths.0.and_then(|length| length.record_in(areas.0)).ok_or_else(|| internal(here!()))?;
                let state = decode_group_state(record, &self.config).map_err(|_| internal(here!()))?.state;
                latest = latest.max(Some((state.group().epoch, state.group_state_number)));
            }
        }
        Ok(latest)
    }

    /// Its epoch.
    fn given_state_epoch(&self) -> Result<Option<u16>, Failure> {
        Ok(self.given_member_state()?.map(|(epoch, _)| epoch))
    }

    /// What the records of the group given back make of the device.
    fn given_role(&self) -> Result<GivenRole, Failure> {
        let lengths = self.group_records;
        let has_member = lengths.has_member_records();
        if lengths.group.is_none() {
            let managed = lengths.full_group_state.is_some()
                || lengths.recovery_key_proof.is_some()
                || lengths.approved_change.is_some()
                || self.has_given_kept_records();
            let of_host = lengths.issued_certificate.is_some() || self.has_hosted();
            return Ok(if managed && !has_member && !of_host { GivenRole::NewDevice } else { GivenRole::Other });
        }
        let epoch = self.given_group()?.epoch;
        let hosts = lengths.full_group_state.is_some() && self.hosts_epoch(epoch);
        match self.given_change_stands()? {
            Some(GivenChange::Taken(Subject::GroupState)) if self.given_state_epoch()?.is_none() => {
                return Ok(if hosts { GivenRole::Other } else { GivenRole::NewHost });
            }
            // Unless a group state of the epoch reached, or of a later one, was taken after the update.
            Some(GivenChange::Taken(Subject::OwnerKeyUpdate)) if self.given_state_epoch()? < Some(epoch) => {
                let was_host = lengths.full_group_state.is_some()
                    && epoch.checked_sub(1).is_some_and(|left| self.hosts_epoch(left) && self.left_as_host(left));
                return Ok(if hosts {
                    GivenRole::Other
                } else if was_host {
                    GivenRole::NewHost
                } else {
                    GivenRole::WithoutState
                });
            }
            _ => {}
        }
        let is_without_state = !has_member && !hosts && self.has_given_proof_or_next()?;
        Ok(if is_without_state { GivenRole::WithoutState } else { GivenRole::Other })
    }

    /// Whether the records given back are those of a host without a group state, which are not taken yet. A host
    /// that was removed is none: the call that begins a session stops it.
    pub(super) fn is_given_without_state(&self) -> bool {
        self.phase == Phase::Loading
            && self.loading.is_none()
            && self.given_removal().is_none()
            && !self.group_taken.taken
            && self.given_role().is_ok_and(|role| role == GivenRole::WithoutState)
    }

    // ---------------------------------------------------------------------------------------
    // The core takes them.

    /// Takes the records given back if they make the device a host without a group state, which has no
    /// session to take them with (`api.md` 3.1). The set may not be whole yet when the time is told: what
    /// looks like the records of a new device is taken with the first session alone.
    pub(super) fn take_records_without_state(&mut self) -> Result<(), Failure> {
        let waits = self.phase == Phase::Loading && self.loading.is_none() && !self.group_taken.taken;
        let Some(key) = self.device_key.filter(|_| waits && self.given_removal().is_none()) else { return Ok(()) };
        if self.given_role()? != GivenRole::WithoutState {
            return Ok(());
        }
        self.take_given_group(key)?;
        if self.shown_group_state.is_some() {
            self.shown_record = RecordPlace::Held;
        }
        let Some(WithoutState { suite, .. }) = self.management.without_state else { return Ok(()) };
        // Evidence that the own key is copied stops the device again (format 7.3).
        let copied = self.check_copied_records(Some(suite));
        if copied.as_ref().is_err_and(|failure| failure.status != Status::Internal) {
            self.refuse_records();
        }
        if copied? {
            return self.stop(StopReason::OwnKeyCopied);
        }
        // The admission requests of the host it was are deleted (format 8.5).
        self.take_admission_requests(None)?;
        self.phase = Phase::Started;
        Ok(())
    }

    /// Takes the records of a device that is no group member and no host yet from those given back; whether
    /// it is one. The device that is a host by its last change is made one by its records first.
    pub(super) fn take_owner_records(&mut self, key: DeviceKey) -> Result<bool, Failure> {
        self.note_given_member_records();
        self.place_group_aside()?;
        self.check_given_change()?;
        match self.given_role()? {
            GivenRole::NewDevice => {
                self.drop_given_copy();
                self.management.leftovers.add(Leftover::Approved, self.group_records.approved_change.is_some());
                self.forget_given();
                if self.shown_group_state.is_some() {
                    self.shown_record = RecordPlace::Held;
                    self.delete_shown_records();
                }
                Ok(true)
            }
            GivenRole::WithoutState => self.take_without_state(key).map(|()| true),
            GivenRole::NewHost => {
                let group = self.group_records.group.and_then(|length| length.record_in(self.areas.group));
                let (suite, group) = super::group::decode_group(group.ok_or_else(|| internal(here!()))?, &self.config)
                    .map_err(|_| internal(here!()))?;
                let epoch = group.epoch;
                self.host_given_epoch(suite, epoch)?;
                Ok(false)
            }
            GivenRole::Other => Ok(false),
        }
    }

    /// Takes the records of a host without a group state.
    fn take_without_state(&mut self, key: DeviceKey) -> Result<(), Failure> {
        let part = HostPart::required(here!())?;
        let group = self.group_records.group.and_then(|length| length.record_in(self.areas.group));
        let (suite, group) = super::group::decode_group(group.ok_or_else(|| internal(here!()))?, &self.config)
            .map_err(|_| internal(here!()))?;
        if suite != key.suite {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        let epoch = group.epoch;
        if !self.has_given_proof_or_next()? {
            return Err(refused_set(Rule::RecoveryKey, here!()));
        }
        self.take_kept_epochs(suite, epoch, None)?;
        self.check_given_full_state(suite)?;
        self.management.without_state = Some(WithoutState { suite, epoch, part });
        self.take_given_proof()?;
        self.take_given_change()?;
        if self.management.has_member_records() {
            // It was a group member before the update made on it.
            self.management.leftovers.add(Leftover::Member, true);
            self.group_records = super::GroupRecordLengths {
                group: self.group_records.group,
                full_group_state: self.group_records.full_group_state,
                ..super::GroupRecordLengths::default()
            };
            self.areas.erase_member();
        }
        Ok(())
    }

    /// Checks that the full group state given back is of the suite and of a Group the kept owner key
    /// updates lead from, as far as they are kept, and is signed by the group owner.
    fn check_given_full_state(&self, suite: CipherSuite) -> Result<(), Failure> {
        let Some(length) = self.group_records.full_group_state else { return Ok(()) };
        let record = self.areas.full_group_state.get(..length.get()).ok_or_else(|| internal(here!()))?;
        let (given, full, state) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
        let named = full.group_state.group();
        if given != suite {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        let held = self.given_group()?;
        let agrees = if named.epoch == held.epoch {
            named == held
        } else {
            named.epoch < held.epoch
                && self.kept_updates().update(named.epoch).is_none_or(|kept| kept.update.group == named)
        };
        if !agrees {
            return Err(refused_set(Rule::Epoch, here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        verify_group_state(crypto, &full.group_state, state).map_err(|_| refused_set(Rule::Signature, here!()))
    }

    /// Takes with `held`, the group state of the records given back, what the group owner had made on the
    /// device, and has the rest deleted.
    pub(super) fn take_given_management(&mut self, held: HeldGroup) -> Result<(), Failure> {
        let hosts = held.is_host();
        let has_proof = self.has_given_proof()?;
        let follows = self.given_change_stands()?;
        // A group member has a group copy only whole: its proof is the last of its records. The proof of an
        // update on the way is of the Group after the one held.
        // One that took the group closure takes nothing more the group owner approved (format 11.3, 11.4).
        let closed = self.group_records.group_closure.is_some();
        let on_the_way = !closed && follows == Some(GivenChange::Follows(Subject::OwnerKeyUpdate));
        let has_copy = self.group_records.full_group_state.is_some()
            && self.group_records.recovery_key_proof.is_some()
            && (has_proof || on_the_way)
            && !self.former_host.deletes();
        if hosts {
            // Of a host in a later epoch than that of its group state nobody else may have the updates between
            // them: whether it sent them before is not known, and a device takes each once.
            self.management.update_to_send = Some(held.state_epoch).filter(|left| *left < held.epoch);
            if has_proof || on_the_way {
                self.take_given_proof()?;
            } else {
                self.management.leftovers.add(Leftover::Proof, self.group_records.recovery_key_proof.is_some());
            }
        } else if has_copy {
            self.check_given_full_state(held.suite)?;
            self.take_given_proof()?;
        } else {
            self.drop_given_copy();
        }
        if !closed && (hosts || (has_copy && on_the_way)) {
            self.take_given_change()?;
        } else {
            self.management.leftovers.add(Leftover::Approved, self.group_records.approved_change.take().is_some());
        }
        // Records of a group member that are being deleted as no whole set say nothing of the device.
        let was_member = self.management.has_member_records() && !self.management.leftovers.has(Leftover::Member);
        let issued = self.former_host.has_certificate() || was_member;
        if hosts && self.management.proof.is_some() && !issued {
            // It went on from a host without a group state and has told no group member yet.
            if let Some(hosted) = self.hosted.as_mut() {
                hosted.became_host = true;
            }
        }
        Ok(())
    }

    /// Holds the recovery key proof given back.
    fn take_given_proof(&mut self) -> Result<(), Failure> {
        let made_here = self.given_proof()?.map(|(_, made_here)| made_here);
        let length = self.group_records.recovery_key_proof.take().map(RecordLength::get);
        let held = length.zip(made_here).zip(HostPart::OF_THIS_BUILD);
        self.management.proof = held.map(|((length, made_here), part)| ProofHeld { length, made_here, part });
        Ok(())
    }

    /// Goes on with the approved change given back, or has its record deleted.
    fn take_given_change(&mut self) -> Result<(), Failure> {
        let stands = self.given_change_stands()?;
        let Some(length) = self.group_records.approved_change.take() else { return Ok(()) };
        match stands {
            Some(GivenChange::Follows(subject)) => {
                self.management.change =
                    Some(Change::at(HostPart::required(here!())?, subject, Step::Copying, length.get()));
            }
            _ => self.management.leftovers.add(Leftover::Approved, true),
        }
        Ok(())
    }

    /// Has the records of a group copy given back that is not whole, or of no Group held, deleted.
    pub(super) fn drop_given_copy(&mut self) {
        self.management.leftovers.add(Leftover::Proof, self.group_records.recovery_key_proof.take().is_some());
        self.areas.recovery_key_proof.fill(0);
        let has_full_group_state = self.group_records.full_group_state.take().is_some();
        // A former host has those it held deleted with its other records.
        if !self.former_host.deletes() {
            self.management.leftovers.add(Leftover::FullGroupState, has_full_group_state);
            self.management.leftovers.add(Leftover::OldestEpoch, self.has_given_kept_records());
            self.drop_every_update();
        }
    }

    /// Holds nothing of the records of the group given back, which are to be deleted.
    fn forget_given(&mut self) {
        self.group_records = super::GroupRecordLengths::default();
        self.former_host = FormerHost::default();
    }
}
