// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the group owner does on this device: creates the group, approves a group state, updates the
//! owner key and signs the group closure (format 11; `api.md` 8).
//!
//! One change is made at a time, and each stage begins once what the one before it stores is
//! confirmed (format 11.3, 11.4):
//!
//! 1. [`Step::Salting`]: the names a draft that is approved adds get their salts.
//! 2. [`Step::Signing`]: the group owner is asked for the owner signatures of what is to be approved,
//!    which lies in its area with room for them.
//! 3. [`Step::Approving`]: `CPB_RECORD_APPROVED_CHANGE` is written.
//! 4. [`Step::Copying`]: the group copy is written ([`super::group_copy`]).
//! 5. [`Step::Taking`]: the records of what the core holds then are written, in an order that a loss
//!    of power leaves whole (see [`super::manage_records`]), and the core takes the change
//!    ([`super::take_change`]).
//!
//! The creation of a group and a group copy taken on this device ([`super::take_copy`]) have no copy
//! to give: they go from the signature, or from the checks, to the last stage. The record of what was
//! approved is deleted last. A record of these whose write failed is written again, with the same bytes,
//! at the next `cpb_core_handle_timeout`, when a session begins, or after a restart.

use super::approved::{
    ApprovedChange, ApprovedUpdate, decode_approved_change, decode_recovery_key_proof, encode_recovery_key_proof,
};
use super::drafts::Draft;
use super::epoch::recovery_key_hash;
use super::failure::{Failure, SECTION_LIMITS, SECTION_NUMBERS, SECTION_SIGNATURES, here};
use super::group::{OWN_TAIL, encode_group_record, with_header, with_tails};
use super::host::hosted_members;
use super::host_part::HostPart;
use super::kept::Epochs;
use super::log::LogRecord;
use super::manage_records::{Leftover, Leftovers, ManagedRecord, MemberRecords};
use super::names::{LogLevel, RecordKind, Rule};
use super::session::{
    SIGNING_KEY_CONFIRMING, SIGNING_KEY_OWNER, SIGNING_KEY_RECOVERY, held_group, write_signature_content,
};
use super::store::{StoreContent, StoreQueue};
use super::take_copy::IncomingCopy;
use super::{Core, Phase};
use crate::codec::{
    CipherSuite, Element, FIRST_EPOCH, Group, GroupClosure, MESSAGE_HEADER_LENGTH, MessageKind, OWN_MINOR_VERSION,
    OwnerKeyUpdate, RecoveryKey, RecoveryKeyProof, SliceWriter, owner_key_confirmation_in, split_signature,
};
use crate::crypto::{Signer, SuiteCrypto, suite_crypto};
use crate::limits::next_epoch;
use crate::signed::verify_signed;
use crate::status::Status;
use zeroize::Zeroize;

/// The section of the management of the group.
const SECTION_MANAGEMENT: &core::ffi::CStr = c"api 8";
/// The section of the creation of a group.
const SECTION_CREATION: &core::ffi::CStr = c"format 11.2";
/// The section of the owner key update made on this device.
const SECTION_OWNER_KEY_UPDATE: &core::ffi::CStr = c"format 11.4";
/// The section of the group closure made on this device.
const SECTION_CLOSURE: &core::ffi::CStr = c"format 6.6";

/// The section of the approval of a group state.
const SECTION_APPROVAL: &core::ffi::CStr = c"format 11.3";

/// The purpose of the signature of a group state, as the interface gives it.
const PURPOSE_GROUP_STATE: &core::ffi::CStr = c"approve a group state";
/// The purpose of the signature of an owner key confirmation.
const PURPOSE_OWNER_KEY_CONFIRMATION: &core::ffi::CStr = c"confirm the owner key of the epoch";
/// The purpose of the signature of an owner key update.
const PURPOSE_OWNER_KEY_UPDATE: &core::ffi::CStr = c"move the group to the recovery key";
/// The purpose of the signature of a recovery key proof.
const PURPOSE_RECOVERY_KEY_PROOF: &core::ffi::CStr = c"prove that the recovery key is held";
/// The purpose of the signature of a group closure.
const PURPOSE_GROUP_CLOSURE: &core::ffi::CStr = c"close the group";

/// The most owner signatures one change needs: those of an owner key update and of its proof, or those of
/// an owner key confirmation and of the first group state of its epoch.
const CHANGE_SIGNATURES: usize = 2;
/// The place of the signature of the owner key confirmation among those of a group state: it comes first,
/// since the group state signs it (format 6.1, 11.3).
const CONFIRMATION_PLACE: usize = 0;

/// What a change changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Subject {
    /// The group is created.
    Creation,
    /// A group state is approved.
    GroupState,
    /// The owner key is updated.
    OwnerKeyUpdate,
    /// A group copy that passed its checks is taken, with the owner key updates of these epochs.
    Copy {
        /// The epochs of the updates of the copy that the core keeps.
        updates: Epochs,
        /// Whether the core moves to the latest Group of the copy, or holds it already.
        moves: bool,
        /// Bytes of the record of the recovery key proof of the copy, after that of its full group state in
        /// the area of what was approved.
        proof_length: usize,
    },
}

/// Where a change stands (see the head of this file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// The names of the draft wait for their salts.
    Salting,
    /// Owner signatures are asked for.
    Signing,
    /// The record of what was approved is written.
    Approving,
    /// The group copy is written.
    Copying,
    /// The records of what the core holds then are written: how many are.
    Taking(usize),
}

/// Where an owner signature stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnerSignature {
    /// It is not needed, or was given.
    Done,
    /// It is to be asked for.
    Needed,
    /// It was asked for in the request of this number.
    Requested(u32),
}

/// A change the group owner makes on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Change {
    /// What it changes.
    pub(super) subject: Subject,
    /// Where it stands.
    pub(super) step: Step,
    /// The signatures it needs, in the order of the messages in its area.
    signatures: [OwnerSignature; CHANGE_SIGNATURES],
    /// Bytes of the record of what was approved, of the full group state of a group copy, or of the recovery
    /// key proof of a group created.
    pub(super) length: usize,
    /// Whether the first of the records of what the core is to hold was asked for.
    pub(super) begun: bool,
    /// Only a device that hosts a group, or is to host it, changes it.
    _part: HostPart,
}

impl Change {
    /// A change that stands at `step`.
    pub(super) const fn at(part: HostPart, subject: Subject, step: Step, length: usize) -> Self {
        Self { subject, step, signatures: [OwnerSignature::Done; CHANGE_SIGNATURES], length, begun: false, _part: part }
    }

    /// A change that waits for its first `count` signatures.
    pub(super) fn signing(part: HostPart, subject: Subject, length: usize, count: usize) -> Self {
        let mut change = Self::at(part, subject, Step::Signing, length);
        change.signatures.iter_mut().take(count).for_each(|signature| *signature = OwnerSignature::Needed);
        change
    }

    /// The approval of a group state that waits for its signature, and before it for that of its owner
    /// key confirmation if `confirms`: in the first approval of an epoch (format 11.3).
    pub(super) fn signing_state(part: HostPart, length: usize, confirms: bool) -> Self {
        let mut change = Self::signing(part, Subject::GroupState, length, CHANGE_SIGNATURES);
        if let Some(confirmation) = change.signatures.get_mut(CONFIRMATION_PLACE).filter(|_| !confirms) {
            *confirmation = OwnerSignature::Done;
        }
        change
    }

    /// Whether the group owner approved it with every signature, and the core has not taken it yet.
    pub(super) const fn is_approved(self) -> bool {
        matches!(self.step, Step::Approving | Step::Copying | Step::Taking(_))
    }
}

/// A group closure made on this device: it is given to the application and not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClosureMade {
    /// Bytes of the message in its area.
    length: usize,
    /// Its signature.
    signature: OwnerSignature,
    /// Only a host, or a device that is to become it, makes one.
    _part: HostPart,
}

/// The recovery key proof of the Group held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProofHeld {
    /// Bytes of its record in its area.
    pub(super) length: usize,
    /// Whether it was asked for on this device.
    pub(super) made_here: bool,
    /// Only a host, or a device that is to become it, holds it.
    pub(super) part: HostPart,
}

/// A host without a group state (format 11.2, 11.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WithoutState {
    /// The cipher suite of the group.
    pub(super) suite: CipherSuite,
    /// The epoch of the Group it holds.
    pub(super) epoch: u16,
    /// The part of the build that hosts.
    pub(super) part: HostPart,
}

/// Which owner signature a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wanted {
    /// The signature of this place of the change.
    OfChange(usize),
    /// The signature of the group closure.
    OfClosure,
}

/// What the group owner does on this device, beside the areas it lies in.
#[derive(Debug, Default)]
pub(super) struct Management {
    /// The device is a host without a group state.
    pub(super) without_state: Option<WithoutState>,
    /// The recovery key proof of the Group held: of a host, of a host without a group state, or of
    /// the group copy that a group member holds.
    pub(super) proof: Option<ProofHeld>,
    /// The draft of the next group state.
    pub(super) draft: Option<Draft>,
    /// The change being made.
    pub(super) change: Option<Change>,
    closure: Option<ClosureMade>,
    /// The earliest epoch left by an owner key update that is still to be sent to all devices: it and those
    /// after it are.
    pub(super) update_to_send: Option<u16>,
    /// The records to be deleted.
    pub(super) leftovers: Leftovers,
    /// The records of a group member the application has.
    pub(super) member_records: MemberRecords,
    /// The group copy whose parts come.
    pub(super) incoming: Option<IncomingCopy>,
    /// A record failed: the next is written at the next `cpb_core_handle_timeout`, or when a session
    /// begins.
    pub(super) waits: bool,
}

impl Management {
    /// Whether the application has a record of a group member.
    pub(super) fn has_member_records(&self) -> bool {
        self.member_records.contains(&true)
    }

    /// Whether something the group owner approved, or that is being approved or taken, is not taken yet.
    pub(super) const fn has_change(&self) -> bool {
        self.change.is_some()
    }

    /// Whether the records of what the core is to hold are being written.
    pub(super) fn is_taking(&self) -> bool {
        self.change.is_some_and(|change| matches!(change.step, Step::Taking(_)))
    }

    /// Whether the application may have one of those records: the first was asked for, and may be written also
    /// after its write was reported failed (`api.md` 5.2).
    pub(super) fn has_begun_taking(&self) -> bool {
        self.change.is_some_and(|change| change.begun)
    }
}

/// Who may manage the group on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Manager {
    /// The host.
    Host {
        /// The cipher suite of the group.
        suite: CipherSuite,
    },
    /// The host without a group state.
    WithoutState {
        /// The cipher suite of the group.
        suite: CipherSuite,
        /// Whether its epoch began on this device: not after a group copy, until the owner key is updated.
        own_epoch: bool,
    },
    /// A group member with a group copy.
    MemberWithCopy {
        /// The cipher suite of the group.
        suite: CipherSuite,
    },
}

impl Manager {
    /// The cipher suite of the group.
    const fn suite(self) -> CipherSuite {
        match self {
            Self::Host { suite } | Self::WithoutState { suite, .. } | Self::MemberWithCopy { suite } => suite,
        }
    }
}

/// An owner signature request (`api.md` 5.4).
#[derive(Clone, Copy, Debug)]
pub(super) struct OwnerRequest {
    /// Its number.
    pub(super) request_id: u32,
    /// Bytes of the content to sign in its area.
    pub(super) content_length: usize,
    /// The kind of the message signed.
    pub(super) message_kind: MessageKind,
    /// What it is for.
    pub(super) purpose: &'static core::ffi::CStr,
}

/// A message that waits for an owner signature, whose last bytes are its room.
struct Unsigned<'a> {
    /// The message.
    message: &'a [u8],
    /// The end of the message in its area.
    end: usize,
    /// The Group whose signature content it is of.
    group: Group<'a>,
    /// The key that signs it.
    key: &'a [u8],
    kind: MessageKind,
    purpose: &'static core::ffi::CStr,
}

/// Bytes of the longest signature content of a message the group owner signs on a host of `members`
/// lines with `suite`; 0 for a device that never hosts.
#[must_use]
pub(super) fn longest_owner_signature_content(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    // A group state made here takes in the owner key confirmation as it came, with its tail.
    let longest = with_tails(super::group::group_state_length(suite), OWN_TAIL)
        .max(super::kept::longest_kept_update(suite))
        .max(super::ending::longest_group_closure(suite))
        .max(super::approved::longest_recovery_key_proof(suite));
    super::session::signature_content_length(suite, longest)
}

/// Bytes of the area of the public key of the group owner given with a call: the recovery key that signs a
/// proof, or the owner key of an approval; 0 for a device that never hosts.
#[must_use]
pub(super) fn given_key_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { suite.lengths().owner_key }
}

/// Bytes of the area of a group closure made on the device; 0 for a device that never hosts.
#[must_use]
pub(super) fn owner_closure_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { super::ending::longest_group_closure(suite) }
}

/// Bytes of the area in which a host of `members` lines puts together what it needs only for a while:
/// the index of keys of a group state, the room of an owner signature, or a message of a group copy.
#[must_use]
pub(super) fn owner_scratch_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    super::host::hosted_keys_length(suite, members)
        .max(suite.lengths().owner_signature)
        .max(super::kept::longest_kept_update(suite))
        .max(super::approved::longest_recovery_key_proof(suite))
}

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_MANAGEMENT, location)
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // Who manages the group.

    /// Who manages the group on this device, for a call of the group owner.
    pub(super) fn manager(&mut self, section: &'static core::ffi::CStr) -> Result<Manager, Failure> {
        HostPart::required(here!())?;
        self.check_going(section)?;
        self.manager_now(section)
    }

    /// Who manages the group on this device, for a call of the group owner that begins a change of the
    /// group. None is begun while another change of the group held is being written: it would be made
    /// from what that change is about to replace.
    pub(super) fn manager_of_change(&mut self, section: &'static core::ffi::CStr) -> Result<Manager, Failure> {
        let manager = self.manager(section)?;
        if self.writes_group_change() {
            return Err(Failure::new(Status::WrongState, section, here!()));
        }
        Ok(manager)
    }

    /// Who manages the group on this device, as the records taken so far say.
    pub(super) fn manager_now(&self, section: &'static core::ffi::CStr) -> Result<Manager, Failure> {
        HostPart::required(here!())?;
        self.check_going(section)?;
        if let Some(WithoutState { suite, .. }) = self.management.without_state {
            let own_epoch = self.management.proof.is_some_and(|proof| proof.made_here);
            return Ok(Manager::WithoutState { suite, own_epoch });
        }
        // The records of a group are taken with the first session.
        if self.phase == Phase::Loading && self.group_records.group.is_some() {
            return Err(Failure::new(Status::WrongState, section, here!()));
        }
        let held = self.group.ok_or_else(|| Failure::new(Status::NotHost, section, here!()))?;
        if self.is_group_host() {
            // The group owner changes nothing more in a closed group (`api.md` 7.1).
            if self.is_closed() {
                return Err(Failure::new(Status::WrongState, section, here!()));
            }
            return Ok(Manager::Host { suite: held.suite });
        }
        if self.holds_copy() {
            return Ok(Manager::MemberWithCopy { suite: held.suite });
        }
        Err(Failure::new(Status::NotHost, section, here!()))
    }

    /// Whether a group member holds a group copy: its recovery key proof is the last of its records.
    pub(super) const fn holds_copy(&self) -> bool {
        self.management.proof.is_some()
    }

    /// The cipher suite of the group held, also by a host without a group state.
    pub(super) fn managed_suite(&self) -> Option<CipherSuite> {
        self.group.map(|held| held.suite).or(self.management.without_state.map(|without| without.suite))
    }

    /// The Group the core holds.
    pub(super) fn managed_group(&self) -> Result<Group<'_>, Failure> {
        held_group(self.areas.group, self.group_records.group, &self.config)
    }

    // ---------------------------------------------------------------------------------------
    // The calls (`api.md` 8.2 to 8.4).

    /// Creates a group of epoch 0 on this new device (`cpb_core_create_group`; format 11.2).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` on a core that holds a group or is creating one, without a device key,
    /// while a record is being given back or after [`Self::wipe`]; `CPB_STATUS_STOPPED` once stopped;
    /// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
    /// `CPB_STATUS_INVALID_ARGUMENT` for a suite other than that of the device key or a key that is not
    /// Nko bytes, and with `CPB_CHECK_RECOVERY_KEY` for a recovery key that is the confirming key;
    /// `CPB_STATUS_CAPACITY` on a device whose configuration hosts no group.
    pub fn create_group(
        &mut self,
        cipher_suite: u32,
        confirming_key: &[u8],
        recovery_key: &[u8],
    ) -> Result<(), Status> {
        self.call(|core| {
            let result = core.begin_creation(cipher_suite, confirming_key, recovery_key);
            core.finish_management(result)
        })
    }

    fn begin_creation(&mut self, cipher_suite: u32, confirming_key: &[u8], recovery_key: &[u8]) -> Result<(), Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_CREATION, location);
        let part = HostPart::required(here!())?;
        self.check_going(SECTION_CREATION)?;
        self.check_outside_group(SECTION_CREATION)?;
        let key = self.device_key.ok_or_else(|| refuse(Status::WrongState, here!()))?;
        let suite = self.configured_suite(cipher_suite)?;
        let lengths = suite.lengths();
        if suite != key.suite || confirming_key.len() != lengths.owner_key || recovery_key.len() != lengths.owner_key {
            return Err(refuse(Status::InvalidArgument, here!()));
        }
        // A Group does not name its own confirming key as its recovery key (format 6.5).
        if recovery_key == confirming_key {
            return Err(refuse(Status::InvalidArgument, here!()).with_rule(Rule::RecoveryKey));
        }
        if hosted_members(self.config.limits()) == 0 {
            return Err(Failure::new(Status::Capacity, SECTION_LIMITS, here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let hash = recovery_key_hash(crypto, recovery_key)?;
        let recovery_key_hash = hash.get(..lengths.hash).ok_or_else(|| internal(here!()))?;
        let group = Group { confirming_key, epoch: FIRST_EPOCH, recovery_key_hash };
        self.management.incoming = None;
        let areas = &mut self.areas;
        let proof = RecoveryKeyProof {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: suite,
            group,
            tail: &[],
            owner_signature: areas.owner_scratch.get(..lengths.owner_signature).ok_or_else(|| internal(here!()))?,
        };
        let write = |sink: &mut dyn crate::codec::Sink| proof.write(suite, sink);
        let length =
            encode_recovery_key_proof(suite, true, &write, areas.recovery_key_proof).map_err(|_| internal(here!()))?;
        areas.given_key.get_mut(..recovery_key.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(recovery_key);
        self.management.change = Some(Change::signing(part, Subject::Creation, length, 1));
        self.step(SECTION_CREATION, here!());
        Ok(())
    }

    /// Refuses a call for a device outside any group on one that holds a group, or is getting one.
    fn check_outside_group(&self, section: &'static core::ffi::CStr) -> Result<(), Failure> {
        let given = self.phase == Phase::Loading && self.group_records.group.is_some();
        let held = self.group.is_some() || self.management.without_state.is_some() || self.management.has_change();
        if held || given || self.given_removal().is_some() || self.loading.is_some() {
            return Err(Failure::new(Status::WrongState, section, here!()));
        }
        Ok(())
    }

    /// The group owner approves the draft with the owner key `owner_key` of the epoch
    /// (`cpb_core_approve_draft`; format 11.3). The first approval of an epoch asks for two signatures in
    /// turn: that of the owner key confirmation, with the confirming key of the Group, then that of the
    /// group state, with `owner_key`. A later one asks for that of the group state alone.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a key that is not Nko bytes, and with `CPB_CHECK_OWNER_KEY` for
    /// one that is not the owner key of the group state of the epoch which the device hosts, or that in
    /// the first approval of an epoch is the confirming key of the Group, the recovery key it names, or the
    /// owner key of the group state from which the draft is made; `CPB_STATUS_WRONG_STATE` without a draft that has a line of this device, a session lifetime and
    /// the display name of the group, while something approved is not taken yet, and on a host that lacks
    /// the recovery key proof of its Group, without which there is no group copy, or whose group is
    /// closed, and while another change of the group held is being written; `CPB_STATUS_NOT_HOST` and `CPB_STATUS_STOPPED` as
    /// [`Self::draft_begin`]; `CPB_STATUS_NEEDS_ENTROPY` without a random seed for the salts of new names, and
    /// `CPB_STATUS_SEED_NOT_STORED` until the record of the random seed of this startup is confirmed: nothing
    /// is begun then, and the same draft is approved by a later call;
    /// `CPB_STATUS_NUMBER_EXHAUSTED` once the epoch has no group state number left.
    pub fn approve_draft(&mut self, now: u64, owner_key: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.begin_approval(owner_key);
            core.finish_management(result)
        })
    }

    fn begin_approval(&mut self, owner_key: &[u8]) -> Result<(), Failure> {
        self.manager_of_change(SECTION_MANAGEMENT)?;
        self.check_draft_complete()?;
        if self.management.proof.is_none() || self.lends_approved() {
            return Err(Failure::new(Status::WrongState, SECTION_MANAGEMENT, here!()));
        }
        self.check_approving_key(owner_key)?;
        // The salts of the new names are random values: none is made before the record of the random seed
        // of this startup is confirmed (`api.md` 2.5), and nothing is begun until then.
        self.ready_random()?;
        let given = self.areas.given_key.get_mut(..owner_key.len()).ok_or_else(|| internal(here!()))?;
        given.copy_from_slice(owner_key);
        self.management.change = Some(Change::at(HostPart::required(here!())?, Subject::GroupState, Step::Salting, 0));
        self.step(SECTION_MANAGEMENT, here!());
        Ok(())
    }

    /// Checks the owner key given with an approval (format 11.3). If the device hosts a group state of the
    /// epoch of its Group, the key is the owner key of that group state. Otherwise the approval is the first
    /// of the epoch and the key is a new one: not the confirming key of the Group, not the recovery key that
    /// the Group names, not the owner key of the group state from which the draft is made.
    fn check_approving_key(&self, owner_key: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_APPROVAL, location);
        let suite = self.managed_suite().ok_or_else(|| internal(here!()))?;
        if owner_key.len() != suite.lengths().owner_key {
            return Err(invalid(here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let group = self.managed_group()?;
        let is_excluded = match self.state_drafted_from()? {
            Some(state) if state.group().epoch == group.epoch => state.owner_key() != owner_key,
            earlier => {
                owner_key == group.confirming_key
                    || super::epoch::is_recovery_key(crypto, &group, owner_key)?
                    || earlier.is_some_and(|state| state.owner_key() == owner_key)
            }
        };
        if is_excluded {
            return Err(invalid(here!()).with_rule(Rule::OwnerKey));
        }
        Ok(())
    }

    /// The group owner moves the group to the recovery key, `next`, and names `new_next` as the one
    /// after it (`cpb_core_update_owner_key`; format 6.5, 11.4). A host that takes the update closes the
    /// bootstrapping codes it issued (format 8.1).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a key that is not Nko bytes, and with `CPB_CHECK_RECOVERY_KEY`
    /// for a `next` that the Group does not name and for a `new_next` that is `next`, the key the update
    /// reveals; `CPB_STATUS_WRONG_STATE` on a device that created the group
    /// before its first group state, while something approved is not taken yet, while another change of the
    /// group held is being written, and after the group closure; `CPB_STATUS_NOT_HOST` and
    /// `CPB_STATUS_STOPPED` as [`Self::draft_begin`]; `CPB_STATUS_NUMBER_EXHAUSTED` in the last epoch;
    /// `CPB_STATUS_CAPACITY` for one owner key update more after the full group state held than the device
    /// makes: as many as it keeps on a device that took a group copy and made none yet, one fewer on any
    /// other, and none if the core no longer keeps one of them.
    pub fn update_owner_key(&mut self, now: u64, next: &[u8], new_next: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.begin_update(next, new_next);
            core.finish_management(result)
        })
    }

    fn begin_update(&mut self, next: &[u8], new_next: &[u8]) -> Result<(), Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_OWNER_KEY_UPDATE, location);
        let manager = self.manager_of_change(SECTION_OWNER_KEY_UPDATE)?;
        let suite = manager.suite();
        let full_length = self.group_records.full_group_state;
        if self.management.has_change() || full_length.is_none() || self.lends_approved() {
            return Err(refuse(Status::WrongState, here!()));
        }
        let lengths = suite.lengths();
        if new_next.len() != lengths.owner_key {
            return Err(refuse(Status::InvalidArgument, here!()));
        }
        let crypto = self.check_named_key(suite, next, SECTION_OWNER_KEY_UPDATE)?;
        // The new recovery key is not the one that the update reveals (format 6.5).
        if new_next == next {
            return Err(refuse(Status::InvalidArgument, here!()).with_rule(Rule::RecoveryKey));
        }
        let epoch = self.managed_group()?.epoch;
        let reached = next_epoch(epoch).map_err(|_| Failure::new(Status::NumberExhausted, SECTION_NUMBERS, here!()))?;
        if !self.has_room_for_update(manager)? {
            return Err(Failure::new(Status::Capacity, SECTION_LIMITS, here!()));
        }
        let hash = recovery_key_hash(crypto, new_next)?;
        let recovery_key_hash = hash.get(..lengths.hash).ok_or_else(|| internal(here!()))?;
        self.management.incoming = None;
        // The update ends the epoch that a group closure not signed yet would close.
        if self.management.closure.is_some_and(|closure| closure.signature != OwnerSignature::Done) {
            self.drop_closure_begun();
        }
        let areas = &mut self.areas;
        let group = held_group(areas.group, self.group_records.group, &self.config)?;
        let owner_signature = areas.owner_scratch.get(..lengths.owner_signature).ok_or_else(|| internal(here!()))?;
        let update = OwnerKeyUpdate {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: suite,
            group,
            confirming_key: RecoveryKey { cipher_suite: suite, public_key: next },
            recovery_key_hash,
            tail: &[],
            owner_signature,
        };
        let proof = RecoveryKeyProof {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: suite,
            group: Group { confirming_key: next, epoch: reached, recovery_key_hash },
            tail: &[],
            owner_signature,
        };
        let write = |sink: &mut dyn crate::codec::Sink| {
            update.write(suite, sink)?;
            proof.write(suite, sink)
        };
        let length = encode_group_record(RecordKind::ApprovedChange, suite, &write, areas.approved)
            .map_err(|_| internal(here!()))?;
        areas.given_key.get_mut(..new_next.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(new_next);
        self.management.change =
            Some(Change::signing(HostPart::required(here!())?, Subject::OwnerKeyUpdate, length, CHANGE_SIGNATURES));
        self.step(SECTION_OWNER_KEY_UPDATE, here!());
        Ok(())
    }

    /// Makes the group closure of the current epoch, which `next` signs, for the application
    /// (`cpb_core_sign_group_closure`; format 6.6).
    ///
    /// # Errors
    ///
    /// As [`Self::update_owner_key`] for the key and the role; `CPB_STATUS_WRONG_STATE` while something
    /// approved is not taken yet, another group closure is being made, or another change of the group held
    /// is being written.
    pub fn sign_group_closure(&mut self, next: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.begin_closure(next);
            core.finish_management(result)
        })
    }

    fn begin_closure(&mut self, next: &[u8]) -> Result<(), Failure> {
        let part = HostPart::required(here!())?;
        let suite = self.manager_of_change(SECTION_CLOSURE)?.suite();
        if self.management.has_change() || self.management.closure.is_some() {
            return Err(Failure::new(Status::WrongState, SECTION_CLOSURE, here!()));
        }
        self.check_named_key(suite, next, SECTION_CLOSURE)?;
        self.management.incoming = None;
        let areas = &mut self.areas;
        let group = held_group(areas.group, self.group_records.group, &self.config)?;
        let owner_signature = areas.owner_scratch.get(..suite.lengths().owner_signature);
        let closure = GroupClosure {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: suite,
            group,
            closing_key: RecoveryKey { cipher_suite: suite, public_key: next },
            tail: &[],
            owner_signature: owner_signature.ok_or_else(|| internal(here!()))?,
        };
        let mut writer = SliceWriter::new(areas.owner_closure);
        closure.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        let length = writer.written();
        self.management.closure = Some(ClosureMade { length, signature: OwnerSignature::Needed, _part: part });
        self.step(SECTION_CLOSURE, here!());
        Ok(())
    }

    /// Checks that `next` is the recovery key the Group held names; the provider of `suite`.
    fn check_named_key(
        &self,
        suite: CipherSuite,
        next: &[u8],
        section: &'static core::ffi::CStr,
    ) -> Result<&'static dyn SuiteCrypto, Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, section, location);
        if next.len() != suite.lengths().owner_key {
            return Err(invalid(here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        if !super::epoch::is_recovery_key(crypto, &self.managed_group()?, next)? {
            return Err(invalid(here!()).with_rule(Rule::RecoveryKey));
        }
        Ok(crypto)
    }

    /// Ends a call of the group owner: what it began goes on at once.
    pub(super) fn finish_management<T>(&mut self, result: Result<T, Failure>) -> Result<T, Status> {
        let result = self.finish(result);
        if result.is_ok() {
            self.advance_and_log();
        }
        result
    }

    // ---------------------------------------------------------------------------------------
    // Owner signatures (format 11.1; `api.md` 5.4, 8.1).

    /// What the change being made and the group closure still have to be signed, with where each stands.
    fn wanted_signatures(&self) -> impl Iterator<Item = (Wanted, OwnerSignature)> + use<> {
        let change = self.management.change.filter(|change| change.step == Step::Signing);
        let of_change = change.map_or([OwnerSignature::Done; CHANGE_SIGNATURES], |change| change.signatures);
        let of_closure = self.management.closure.map(|closure| (Wanted::OfClosure, closure.signature));
        of_change
            .into_iter()
            .enumerate()
            .map(|(place, signature)| (Wanted::OfChange(place), signature))
            .chain(of_closure)
            .filter(|(_, signature)| *signature != OwnerSignature::Done)
    }

    fn set_signature(&mut self, wanted: Wanted, stands: OwnerSignature) {
        let place = match wanted {
            Wanted::OfChange(place) => {
                self.management.change.as_mut().and_then(|change| change.signatures.get_mut(place))
            }
            Wanted::OfClosure => self.management.closure.as_mut().map(|closure| &mut closure.signature),
        };
        if let Some(place) = place {
            *place = stands;
        }
    }

    /// The message `wanted` is the signature of.
    fn unsigned_message(&self, wanted: Wanted) -> Result<Unsigned<'_>, Failure> {
        let areas = &self.areas;
        let place = match wanted {
            Wanted::OfClosure => {
                let length = self.management.closure.ok_or_else(|| internal(here!()))?.length;
                let message = areas.owner_closure.get(..length).ok_or_else(|| internal(here!()))?;
                let suite = self.managed_suite().ok_or_else(|| internal(here!()))?;
                let closure = GroupClosure::read(&mut crate::codec::Reader::new(message), suite)
                    .map_err(|_| internal(here!()))?;
                return Ok(Unsigned {
                    message,
                    end: length,
                    group: closure.group,
                    key: closure.closing_key.public_key,
                    kind: MessageKind::GroupClosure,
                    purpose: PURPOSE_GROUP_CLOSURE,
                });
            }
            Wanted::OfChange(place) => place,
        };
        let change = self.management.change.ok_or_else(|| internal(here!()))?;
        if change.subject == Subject::Creation {
            let record = areas.recovery_key_proof.get(..change.length).ok_or_else(|| internal(here!()))?;
            let kept = decode_recovery_key_proof(record, &self.config).map_err(|_| internal(here!()))?;
            return self.unsigned_proof(kept.message, change.length, kept.proof.group);
        }
        match self.approved_change()? {
            // The owner key confirmation is the first field of the group state (format 6.1).
            ApprovedChange::GroupState { full, state, .. } if place == CONFIRMATION_PLACE => {
                let confirmation = owner_key_confirmation_in(state).ok_or_else(|| internal(here!()))?;
                let start = with_header(MESSAGE_HEADER_LENGTH).saturating_add(MESSAGE_HEADER_LENGTH);
                Ok(Unsigned {
                    message: confirmation,
                    end: start.saturating_add(confirmation.len()),
                    group: full.group_state.group(),
                    key: full.group_state.group().confirming_key,
                    kind: MessageKind::OwnerKeyConfirmation,
                    purpose: PURPOSE_OWNER_KEY_CONFIRMATION,
                })
            }
            ApprovedChange::GroupState { full, state, .. } => Ok(Unsigned {
                message: state,
                end: with_header(MESSAGE_HEADER_LENGTH).saturating_add(state.len()),
                group: full.group_state.group(),
                key: full.group_state.owner_key(),
                kind: MessageKind::GroupState,
                purpose: PURPOSE_GROUP_STATE,
            }),
            ApprovedChange::OwnerKeyUpdate(update) if place == 0 => Ok(Unsigned {
                message: update.message,
                end: with_header(update.message.len()),
                group: update.update.group,
                key: update.update.confirming_key.public_key,
                kind: MessageKind::OwnerKeyUpdate,
                purpose: PURPOSE_OWNER_KEY_UPDATE,
            }),
            ApprovedChange::OwnerKeyUpdate(update) => {
                self.unsigned_proof(update.proof_message, change.length, update.proof.group)
            }
        }
    }

    /// The recovery key proof `message` of `group`, which ends at `end` in its area, as a message that waits
    /// for its signature.
    fn unsigned_proof<'a>(&'a self, message: &'a [u8], end: usize, group: Group<'a>) -> Result<Unsigned<'a>, Failure> {
        let key = self.areas.given_key.get(..group.confirming_key.len()).ok_or_else(|| internal(here!()))?;
        Ok(Unsigned {
            message,
            end,
            group,
            key,
            kind: MessageKind::RecoveryKeyProof,
            purpose: PURPOSE_RECOVERY_KEY_PROOF,
        })
    }

    /// What is being approved, or was approved and is not taken yet, from its area.
    pub(super) fn approved_change(&self) -> Result<ApprovedChange<'_>, Failure> {
        let length = self.management.change.ok_or_else(|| internal(here!()))?.length;
        let record = self.areas.approved.get(..length).ok_or_else(|| internal(here!()))?;
        decode_approved_change(record, &self.config).map(|(_, change)| change).map_err(|_| internal(here!()))
    }

    /// The owner key update that was approved.
    pub(super) fn approved_update(&self) -> Result<ApprovedUpdate<'_>, Failure> {
        match self.approved_change()? {
            ApprovedChange::OwnerKeyUpdate(update) => Ok(update),
            ApprovedChange::GroupState { .. } => Err(internal(here!())),
        }
    }

    /// Writes the content of the signature `wanted` into its area; its length.
    fn write_owner_content(
        &mut self,
        wanted: Wanted,
    ) -> Result<(usize, MessageKind, &'static core::ffi::CStr), Failure> {
        let suite = self.managed_or_created_suite()?;
        // The content is taken from the core while it is read from its areas.
        let content = core::mem::take(&mut self.areas.signature_content);
        let written = self.unsigned_message(wanted).and_then(|unsigned| {
            let (to_be_signed, _) =
                split_signature(unsigned.message, suite.lengths().owner_signature).map_err(|_| internal(here!()))?;
            let place = crate::codec::Place::new("SignatureContent", "to_be_signed", "3.4");
            let length =
                write_signature_content(suite, &unsigned.group, &|sink| sink.put(to_be_signed, place), content)?;
            Ok((length, unsigned.kind, unsigned.purpose))
        });
        self.areas.signature_content = content;
        written
    }

    /// The cipher suite of the group held, or of the one being created.
    pub(super) fn managed_or_created_suite(&self) -> Result<CipherSuite, Failure> {
        self.managed_suite().or(self.device_key.map(|key| key.suite)).ok_or_else(|| internal(here!()))
    }

    /// Opens the owner signature request that is due. The signatures of a change are asked for in turn; the
    /// change and the group closure do not wait for each other (`api.md` 5.4).
    pub(super) fn owner_request_in_turn(&mut self) -> Result<Option<OwnerRequest>, Failure> {
        let is_of_change = |wanted: Wanted| matches!(wanted, Wanted::OfChange(_));
        let is_open = |change: bool| {
            self.wanted_signatures().any(|(wanted, stands)| {
                is_of_change(wanted) == change && matches!(stands, OwnerSignature::Requested(_))
            })
        };
        let due = self.wanted_signatures().find(|(wanted, _)| !is_open(is_of_change(*wanted)));
        let Some((wanted, _)) = due else { return Ok(None) };
        let (content_length, message_kind, purpose) = self.write_owner_content(wanted)?;
        self.last_request_id = self.last_request_id.wrapping_add(1);
        let request_id = self.last_request_id;
        self.set_signature(wanted, OwnerSignature::Requested(request_id));
        self.step(SECTION_SIGNATURES, here!());
        Ok(Some(OwnerRequest { request_id, content_length, message_kind, purpose }))
    }

    /// The signature asked for in the request `request_id`.
    fn requested_signature(&self, request_id: u32) -> Option<Wanted> {
        self.wanted_signatures()
            .find(|(_, stands)| *stands == OwnerSignature::Requested(request_id))
            .map(|(wanted, _)| wanted)
    }

    /// The key that signs the request `request_id`, if it is one of the group owner: its value of
    /// `cpb_signing_key`, its public key and its cipher suite.
    pub(super) fn owner_request_key(&self, request_id: u32) -> Option<(u32, &[u8], CipherSuite)> {
        let unsigned = self.unsigned_message(self.requested_signature(request_id)?).ok()?;
        let signing_key = match unsigned.kind {
            MessageKind::GroupState => SIGNING_KEY_OWNER,
            MessageKind::OwnerKeyConfirmation => SIGNING_KEY_CONFIRMING,
            _ => SIGNING_KEY_RECOVERY,
        };
        Some((signing_key, unsigned.key, self.managed_or_created_suite().ok()?))
    }

    /// Takes the owner signature of the request `request_id`; `None` if it is no such request.
    pub(super) fn take_owner_signature(&mut self, request_id: u32, signature: &[u8]) -> Option<Result<(), Failure>> {
        let wanted = self.requested_signature(request_id)?;
        Some(self.check_owner_signature(wanted, signature))
    }

    fn check_owner_signature(&mut self, wanted: Wanted, signature: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, location);
        let suite = self.managed_or_created_suite()?;
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let length = suite.lengths().owner_signature;
        if signature.len() != length {
            return Err(invalid(here!()));
        }
        let unsigned = self.unsigned_message(wanted)?;
        let (to_be_signed, _) = split_signature(unsigned.message, length).map_err(|_| internal(here!()))?;
        verify_signed(crypto, Signer::Owner, unsigned.key, &unsigned.group, to_be_signed, signature)
            .map_err(|_| invalid(here!()).with_rule(Rule::Signature))?;
        let end = unsigned.end;
        let creates = self.management.change.is_some_and(|change| change.subject == Subject::Creation);
        let area = match wanted {
            Wanted::OfClosure => &mut *self.areas.owner_closure,
            Wanted::OfChange(_) if creates => &mut *self.areas.recovery_key_proof,
            Wanted::OfChange(_) => &mut *self.areas.approved,
        };
        end.checked_sub(length)
            .and_then(|start| area.get_mut(start..end))
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(signature);
        self.areas.signature_content.zeroize();
        self.set_signature(wanted, OwnerSignature::Done);
        if let Some(change) = self.management.change.as_mut()
            && change.step == Step::Signing
            && change.signatures.iter().all(|stands| *stands == OwnerSignature::Done)
        {
            change.step = if creates { Step::Taking(0) } else { Step::Approving };
        }
        self.step(SECTION_SIGNATURES, here!());
        self.advance_and_log();
        Ok(())
    }

    /// Takes the word of the application that the owner signature of the request `request_id` will not
    /// come: the call that asked for it is undone (`api.md` 8.1). `None` if it is no such request.
    pub(super) fn drop_owner_request(&mut self, request_id: u32) -> Option<()> {
        match self.requested_signature(request_id)? {
            Wanted::OfClosure => self.management.closure = None,
            Wanted::OfChange(_) => self.drop_change(),
        }
        self.areas.signature_content.zeroize();
        let failure = Failure::new(Status::SignatureCancelled, SECTION_SIGNATURES, here!());
        let record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
        self.log.push(self.log_table, record);
        Some(())
    }

    // ---------------------------------------------------------------------------------------
    // What goes out, and what ends all of it.

    /// Writes the group closure made for the application into the area of messages lent; its length.
    pub(super) fn write_made_closure(&mut self) -> Result<Option<usize>, Failure> {
        let signed = |closure: &ClosureMade| closure.signature == OwnerSignature::Done;
        let Some(closure) = self.management.closure.filter(signed) else { return Ok(None) };
        self.management.closure = None;
        let message = self.areas.owner_closure.get(..closure.length).ok_or_else(|| internal(here!()))?;
        self.areas.message_out.get_mut(..closure.length).ok_or_else(|| internal(here!()))?.copy_from_slice(message);
        self.areas.owner_closure.zeroize();
        self.step(SECTION_CLOSURE, here!());
        Ok(Some(closure.length))
    }

    /// Writes the owner key update that follows taken on this device that has not gone to all devices into the area
    /// of messages lent; its length (format 6.5).
    pub(super) fn write_made_update(&mut self) -> Result<Option<usize>, Failure> {
        let Some(epoch) = self.management.update_to_send.take() else { return Ok(None) };
        let held = self.managed_group()?.epoch;
        let served = self.served_epochs().among(
            self.areas.group,
            self.areas.kept_updates,
            self.areas.hosted_groups,
            &self.config,
        );
        // Its place holds it also on a host that keeps none; one whose place a later one took by now is as
        // one the transport lost.
        let mut unsent = (epoch..held).filter_map(|epoch| Some((epoch, served.lent_update(u32::from(epoch))?)));
        let Some((sent, message)) = unsent.next() else { return Ok(None) };
        self.management.update_to_send = next_epoch(sent).ok().filter(|next| *next < held);
        self.areas.message_out.get_mut(..message.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(message);
        let length = message.len();
        self.step(SECTION_OWNER_KEY_UPDATE, here!());
        Ok(Some(length))
    }

    /// Drops what the group owner began on this device and the group copy a group member holds: the device
    /// moves to another epoch by an owner key update that was not made on it, stops being the host or
    /// stops (format 11.3, 11.5). The records of it are deleted, unless the core stopped.
    pub(super) fn drop_management(&mut self) {
        // A former host has the record of the full group state it hosted deleted with its others.
        let copied = self.hosted.is_none() && self.management.proof.is_some();
        let leftovers = &mut self.management.leftovers;
        leftovers.add(Leftover::Proof, self.management.proof.is_some());
        leftovers.add(Leftover::FullGroupState, copied);
        leftovers.add(Leftover::OldestEpoch, copied);
        if copied {
            self.drop_every_update();
        }
        self.drop_approved();
        self.management.proof = None;
        self.management.draft = None;
        self.management.closure = None;
        self.management.update_to_send = None;
        self.management.incoming = None;
        self.group_records.full_group_state = None;
        self.areas.erase_management();
    }

    /// Drops the group closure the group owner began on this device, signed or not, which the application
    /// has not taken.
    pub(super) fn drop_closure_begun(&mut self) {
        let Some(closure) = self.management.closure.take() else { return };
        // The content lent for its signature is of this group closure.
        if matches!(closure.signature, OwnerSignature::Requested(_)) {
            self.areas.signature_content.zeroize();
        }
        self.areas.owner_closure.zeroize();
    }

    /// Drops what the group owner approved on this device and it has not taken (format 11.3, 11.4), and has
    /// its record deleted. The deletion does not wait for a later time as the group copy of it would, had
    /// that not been saved.
    pub(super) fn drop_approved(&mut self) {
        // One that is still being written is deleted after that, and the application may hold also one whose
        // write it reported failed (`api.md` 5.2).
        self.management.leftovers.add(Leftover::Approved, self.management.change.is_some_and(Change::is_approved));
        self.drop_change();
        self.management.waits = false;
    }

    /// Drops the change being made. The group copy, which is lent from areas that change now, is lent no
    /// further; a record of what was approved is lent to its end.
    pub(super) fn drop_change(&mut self) {
        self.management.change = None;
        self.areas.given_key.zeroize();
        StoreQueue::unqueue(self.store_table, StoreContent::is_managed);
        self.store.abandon(self.store_table, |content| *content == StoreContent::Managed(ManagedRecord::GroupCopy));
    }
}
