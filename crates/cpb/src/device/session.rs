// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The device's own session (format 7.1, 7.5; `api.md` 5.4): its key pair, its announcement and
//! the signature of the announcement, made in the library or asked of the application, and the
//! lifetime of the session (`api.md` 4.2).
//!
//! A session begins with [`Core::start_session`], which queues the record of its boot count. Once
//! the application confirms that record (`api.md` 5.2), a group member or host makes the session
//! key pair from the generator of the core, signs its `SessionAnnouncement` over the Group of the
//! epoch it holds (format 3.4) and queues it: a group member inside an `AnnouncementWithLine`, the
//! host alone (format 7.5). The session ends when its lifetime has passed, at the next
//! [`Core::start_session`], and when the core stops; its private key is erased then (format 7.1).

use core::ffi::CStr;

use zeroize::{Zeroize, Zeroizing};

use super::events::Event;
use super::failure::{Failure, SECTION_SESSION, SECTION_SIGNATURES, SECTION_TIME, here};
use super::group::{self, OWN_TAIL, with_tails};
use super::log::{KeyReference, LogRecord};
use super::names::{KeyLocation, LogLevel, StopReason};
use super::peers::Answer;
use super::pipes::AnswerStage;
use super::{Core, Phase, RecordLength};
use crate::codec::{
    CipherSuite, EncodeError, Group, MessageKind, Number, OWN_MINOR_VERSION, SessionAnnouncement, Sink, SliceWriter,
};
use crate::crypto::{Signer, SuiteCrypto, library_signer, sign_with_new_draws, suite_crypto};
use crate::device::StoreQueue;
use crate::stack::LeftOnStack;
use crate::status::Status;

/// The most bytes the core draws from its generator at once: the input of a session key pair or
/// the random input of one signature, in every suite (a test checks each).
pub(crate) const MAX_DRAWN_BYTES: usize = 64;

/// Milliseconds in a second: the session lifetime is in seconds (format 6.1), the time of the
/// application in milliseconds (`api.md` 4.2).
pub(crate) const MILLISECONDS_PER_SECOND: u64 = 1000;

/// The value of `cpb_signing_key` for the device key (`api.md` 5.4).
pub const SIGNING_KEY_DEVICE: u32 = 0;
/// `CPB_SIGNING_KEY_OWNER`: the owner key of the current epoch.
pub const SIGNING_KEY_OWNER: u32 = 1;
/// `CPB_SIGNING_KEY_RECOVERY`: the recovery key.
pub const SIGNING_KEY_RECOVERY: u32 = 2;
/// `CPB_SIGNING_KEY_CONFIRMING`: the confirming key of the current epoch.
pub const SIGNING_KEY_CONFIRMING: u32 = 3;

/// The purpose of the signature of a session announcement, in the words of `api.md` 5.4.
pub const PURPOSE_SESSION_ANNOUNCEMENT: &CStr = c"announce a new session of this device";
/// The purpose of the signature of a new device announcement, in the words of `api.md` 5.4.
pub const PURPOSE_NEW_DEVICE_ANNOUNCEMENT: &CStr = c"begin bootstrapping of this device";

/// Bytes of `cipher_suite` and of `epoch` in `SignatureContent` (format 3.4).
const NUMBER_FIELD: usize = 2;

/// Where the announcement of the own session stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Announcing {
    /// The record of the boot count is not confirmed yet: nothing is announced before it (`api.md`
    /// 5.2).
    WaitsForRecord,
    /// The record is confirmed: the key pair and the announcement are to be made.
    KeysNeeded,
    /// The key pair is made; the signature of the device key, held outside the library, is to be
    /// asked of the application.
    SignatureNeeded,
    /// The signature is asked with this request.
    SignatureRequested(u32),
    /// The announcement is signed; `queued` while it waits to be polled.
    Made {
        /// Not yet given by [`Core::poll_transmit`].
        queued: bool,
    },
    /// Nothing is announced in this session: the core holds no group, or the application cancelled
    /// the signature, until the next [`Core::start_session`] (`api.md` 5.4).
    Unannounced,
}

/// What the signature of the own announcement held covers. The same session is announced to a group
/// with another content than before bootstrapping (format 7.1, 8.2), so a device that came to hold a
/// group in it signs once more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AnnouncementSignature {
    /// The `NewDeviceAnnouncement`: no `SessionAnnouncement` of this session is signed yet.
    NewDevice,
    /// The same, and the signature of the `SessionAnnouncement` is asked with this request.
    Requested(u32),
    /// The `SessionAnnouncement`, with the Group held.
    Session,
}

/// A session begun with [`Core::start_session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OwnSession {
    /// The boot count of the session.
    pub(super) boot_count: Number,
    /// The record that holds the boot count.
    pub(super) store_id: u32,
    /// Whether that record is confirmed.
    pub(super) stored: bool,
    /// The time at which the session began, in milliseconds of the application's clock.
    pub(super) began: u64,
    /// Where its announcement stands.
    pub(super) announcing: Announcing,
    /// What the signature held covers, once the session is announced.
    pub(super) signature: AnnouncementSignature,
    /// `RefHash("CPB session reference", session_key)` once the key pair is made; none before.
    pub(super) reference: KeyReference,
    /// Group member: whether it answered a `KeyNotInGroup` in this session (format 7.6).
    pub(super) state_shown: bool,
    /// Group member: whether this session made its answer for a pipe that ended because no permission links
    /// the two devices any more: the next group state of the epoch begins a new session (format 7.1).
    pub(super) answer_outlived_pipe: bool,
}

impl OwnSession {
    /// A session begun at `began` whose boot count is queued as `store_id`.
    pub(super) const fn new(boot_count: Number, store_id: u32, began: u64) -> Self {
        Self {
            boot_count,
            store_id,
            stored: false,
            began,
            announcing: Announcing::WaitsForRecord,
            signature: AnnouncementSignature::Session,
            reference: KeyReference::NONE,
            state_shown: false,
            answer_outlived_pipe: false,
        }
    }
}

/// A signature the core asks of the application: of a device key held outside the library, or of the
/// group owner (`cpb_signature_request`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureRequest<'a> {
    /// The number to give the signature back with.
    pub request_id: u32,
    /// The suite whose device signature algorithm to use.
    pub cipher_suite: CipherSuite,
    /// Which key signs: [`SIGNING_KEY_DEVICE`], [`SIGNING_KEY_OWNER`], [`SIGNING_KEY_RECOVERY`] or
    /// [`SIGNING_KEY_CONFIRMING`].
    pub signing_key: u32,
    /// The public key that signs.
    pub public_key: &'a [u8],
    /// The message the signature is for.
    pub message_kind: MessageKind,
    /// The same in short English text.
    pub purpose: &'static CStr,
    /// The whole `SignatureContent` to sign (format 3.4).
    pub signed_content: &'a [u8],
}

/// Bytes of the longest `SignatureContent` the core signs with the device key in `suite`, or checks of
/// another device: that of an addressed session announcement with its tail (format 3.3, 3.4, 7.2).
#[must_use]
pub(crate) fn longest_signature_content(suite: CipherSuite) -> usize {
    signature_content_length(suite, with_tails(super::messages::addressed_announcement_length(suite), OWN_TAIL))
}

/// Bytes of the `SignatureContent` in `suite` whose `to_be_signed` is `to_be_signed` bytes long
/// (format 3.4).
#[must_use]
pub(crate) fn signature_content_length(suite: CipherSuite, to_be_signed: usize) -> usize {
    let lengths = suite.lengths();
    [NUMBER_FIELD, lengths.owner_key, NUMBER_FIELD, lengths.hash, to_be_signed]
        .into_iter()
        .fold(0, usize::saturating_add)
}

/// The Group of the record of the group the core holds.
pub(super) fn held_group<'a>(
    area: &'a [u8],
    length: Option<RecordLength>,
    config: &super::config::Config,
) -> Result<Group<'a>, Failure> {
    let internal = || Failure::new(Status::Internal, SECTION_SESSION, here!());
    let bytes = length.and_then(|length| length.record_in(area)).ok_or_else(internal)?;
    group::decode_group(bytes, config).map(|(_, group)| group).map_err(|_| internal())
}

/// Writes `SignatureContent` (format 3.4) of `group` and the `to_be_signed` that `write` writes
/// into the start of `out`; returns its length.
pub(super) fn write_signature_content(
    suite: CipherSuite,
    group: &Group<'_>,
    write: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
    out: &mut [u8],
) -> Result<usize, Failure> {
    let internal = |_| Failure::new(Status::Internal, SECTION_SIGNATURES, here!());
    let place = crate::codec::Place::new("SignatureContent", "to_be_signed", "3.4");
    let mut writer = SliceWriter::new(out);
    writer.put(&suite.value().to_be_bytes(), place).map_err(internal)?;
    writer.put(group.confirming_key, place).map_err(internal)?;
    writer.put(&group.epoch.to_be_bytes(), place).map_err(internal)?;
    writer.put(group.recovery_key_hash, place).map_err(internal)?;
    write(&mut writer).map_err(internal)?;
    Ok(writer.written())
}

/// Signs `content` with the device key `private` held in the library into `signature`, with random
/// input of the generator `random`: new input while the signature asks for a new random value.
pub(super) fn sign_in_library(
    crypto: &dyn SuiteCrypto,
    private: &[u8],
    content: &[u8],
    random: &mut super::random::RandomSource,
    signature: &mut [u8],
) -> Result<(), Failure> {
    let signer = library_signer(crypto).ok_or_else(|| Failure::new(Status::NotBuilt, SECTION_SIGNATURES, here!()))?;
    let lengths = crypto.private_lengths().signature(Signer::Device);
    let mut drawn = Zeroizing::new([0; MAX_DRAWN_BYTES]);
    let randomness = drawn
        .get_mut(..lengths.randomness)
        .ok_or_else(|| Failure::new(Status::Internal, SECTION_SIGNATURES, here!()))?;
    // A signature that asks for a new random value gets the next bytes of the generator.
    let made = sign_with_new_draws(
        randomness,
        &mut |bytes| random.fill(bytes).map_err(|not_ready| not_ready.failure(here!())),
        &mut |bytes| signer.sign_as_device(private, &[content], bytes, signature),
    )?;
    made.map_err(|_| Failure::new(Status::Internal, SECTION_SIGNATURES, here!()))
}

/// What the core did of late.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Progress {
    /// Counts what the core did: a pass over its steps that leaves the count as it was had nothing to do.
    pub(super) count: u64,
    /// Whether a function polled after the messages took a step since [`Core::poll_transmit`] last had none
    /// to give: one may wait since.
    pub(super) message_may_wait: bool,
    /// Whether the application took something out of a queue since the core last had no step to take: the
    /// room it left may open one.
    pub(super) output_taken: bool,
    /// Whether the session ended without room for the next one, which begins once there is room.
    pub(super) session_owed: bool,
    /// What the call that is on left on the stack.
    pub(super) left_on_stack: LeftOnStack,
    /// Why the core stopped, until the application is told of it, which is after the end of every transfer.
    pub(super) stop_to_report: Option<StopReason>,
}

/// The most passes over its steps the core makes in one call. A pass takes every step that is open and a few
/// of them follow one another; a core that is never done has a defect, which the log names then.
const MOST_PASSES: usize = 64;

impl Core<'_> {
    /// The provider of the suite of the group the core holds, or of the one a new device is bootstrapped
    /// into.
    pub(super) fn group_crypto(&self) -> Result<(CipherSuite, &'static dyn SuiteCrypto), Failure> {
        let suite = self
            .group
            .map(|group| group.suite)
            .or_else(|| self.bootstrapping.map(|bootstrapping| bootstrapping.suite))
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_SESSION, here!()))?;
        let crypto = suite_crypto(suite).ok_or_else(|| Failure::new(Status::Internal, SECTION_SESSION, here!()))?;
        Ok((suite, crypto))
    }

    /// Erases the session key pair and the announcement of the own session, and forgets the
    /// session (format 7.1: the device erases its session private key when the session ends).
    pub(super) fn end_own_session(&mut self) {
        self.areas.session_private.zeroize();
        self.areas.session_public.zeroize();
        self.areas.session_signature.zeroize();
        self.areas.signature_content.zeroize();
        self.session = None;
        self.note_secrets_left(true);
        self.progress.session_owed = false;
        self.end_session_of_certificates();
        // A certificate that waits for its group state to be written is not taken yet, and ends with
        // the session (format 9.5, 9.6).
        if let Some(pending) = self.pending_state.as_mut() {
            pending.certificate = None;
        }
        self.drop_next_certificate();
        self.end_transfers(None, super::transfers::EndReason::SessionEnded);
        self.transfers.last_number = None;
        self.end_bootstrapping_session();
        self.end_pipes();
        self.forget_taken_sessions();
    }

    /// Makes the key pair and the announcement of the own session once its record is confirmed,
    /// when the table of events has room for `CPB_EVENT_SESSION_STARTED`. Without a group only a
    /// session of a bootstrapping is announced.
    pub(super) fn advance_own_session(&mut self) -> Result<(), Failure> {
        let Some(session) = self.session.filter(|session| session.announcing == Announcing::KeysNeeded) else {
            return self.sign_for_group_held();
        };
        let announces = self.group.is_some() || self.bootstrapping.is_some();
        if !announces || !matches!(self.phase, Phase::Started) {
            self.set_announcing(Announcing::Unannounced);
            return Ok(());
        }
        // The application is told of the end of the transfers of the session before it is told of this one.
        if !self.report_ended_transfers()? || !self.events.has_room(self.event_table) {
            return Ok(());
        }
        let key = self.device_key.ok_or_else(|| Failure::new(Status::Internal, SECTION_SESSION, here!()))?;
        // A seed that was erased when the write of an earlier record of it failed is made again, and the
        // key pair waits for its record (`api.md` 2.5, 5.2).
        match self.require_stored_seed() {
            Err(failure) if failure.status == Status::SeedNotStored => return Ok(()),
            ready => ready?,
        }
        self.make_session_key_pair()?;
        let content_length = self.write_own_announcement_content(session.boot_count)?;
        match key.location {
            KeyLocation::InLibrary => {
                self.sign_own_announcement(content_length)?;
                self.announcement_made()
            }
            KeyLocation::External => {
                self.set_announcing(Announcing::SignatureNeeded);
                Ok(())
            }
        }
    }

    /// Signs the first `content_length` bytes of the area of content to sign with the device key in
    /// the library: the signature of the own announcement.
    fn sign_own_announcement(&mut self, content_length: usize) -> Result<(), Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let lengths = crypto.private_lengths().signature(Signer::Device);
        let internal = || Failure::new(Status::Internal, SECTION_SIGNATURES, here!());
        let areas = &mut self.areas;
        let private = areas.device_private.get(..lengths.private_key).ok_or_else(internal)?;
        let content = areas.signature_content.get(..content_length).ok_or_else(internal)?;
        let signature = areas.session_signature.get_mut(..suite.lengths().device_signature).ok_or_else(internal)?;
        sign_in_library(crypto, private, content, &mut self.random, signature)?;
        self.areas.signature_content.zeroize();
        Ok(())
    }

    /// Signs the `SessionAnnouncement` of a session announced before the device held a group, now
    /// that it holds one, if the device key is in the library: the signature held till then covers
    /// the `NewDeviceAnnouncement` (format 7.1, 8.2).
    fn sign_for_group_held(&mut self) -> Result<(), Failure> {
        let Some(session) = self.session_signed_as_new_device() else { return Ok(()) };
        if self.device_key.is_none_or(|key| key.location != KeyLocation::InLibrary) {
            return Ok(());
        }
        let content_length = self.write_own_announcement_content(session.boot_count)?;
        self.sign_own_announcement(content_length)?;
        self.set_announcement_signature(AnnouncementSignature::Session);
        self.step(SECTION_SESSION, here!());
        self.complete_own_evidence()
    }

    /// The own session if the device holds a group, but only the `NewDeviceAnnouncement` of the
    /// session is signed.
    fn session_signed_as_new_device(&self) -> Option<OwnSession> {
        self.session.filter(|session| {
            self.group.is_some()
                && matches!(session.announcing, Announcing::Made { .. })
                && session.signature == AnnouncementSignature::NewDevice
        })
    }

    /// Whether the announcement the device now sends of its session is signed: a
    /// `NewDeviceAnnouncement` without a group, a `SessionAnnouncement` with one.
    pub(super) fn own_announcement_is_signed(&self) -> bool {
        self.session.is_some_and(|session| {
            matches!(session.announcing, Announcing::Made { .. })
                && (self.group.is_none() || session.signature == AnnouncementSignature::Session)
        })
    }

    /// Sets what the signature of the own announcement held covers.
    fn set_announcement_signature(&mut self, signature: AnnouncementSignature) {
        if let Some(session) = self.session.as_mut() {
            session.signature = signature;
        }
    }

    /// Has the own session, which a bootstrapping that ends began, go on without its announcement: neither the
    /// message nor its signature is waited for any more.
    pub(super) fn withdraw_announcement(&mut self) {
        let is_begun = |session: &OwnSession| {
            matches!(
                session.announcing,
                Announcing::SignatureNeeded | Announcing::SignatureRequested(_) | Announcing::Made { .. }
            )
        };
        if self.session.as_ref().is_some_and(is_begun) {
            self.set_announcing(Announcing::Unannounced);
        }
    }

    /// Sets where the announcement of the own session stands.
    fn set_announcing(&mut self, announcing: Announcing) {
        self.note_progress();
        if let Some(session) = self.session.as_mut() {
            session.announcing = announcing;
        }
    }

    /// Makes the session key pair from `kem_seed` bytes of the generator (format 7.1, RFC 9180
    /// `DeriveKeyPair`).
    fn make_session_key_pair(&mut self) -> Result<(), Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let private_lengths = crypto.private_lengths();
        let internal = || Failure::new(Status::Internal, SECTION_SESSION, here!());
        let mut seed = Zeroizing::new([0; MAX_DRAWN_BYTES]);
        let seed = seed.get_mut(..private_lengths.kem_seed).ok_or_else(internal)?;
        self.random.fill(seed).map_err(|not_ready| not_ready.failure(here!()))?;
        let private = self.areas.session_private.get_mut(..private_lengths.kem_private_key).ok_or_else(internal)?;
        let public = self.areas.session_public.get_mut(..suite.lengths().session_key).ok_or_else(internal)?;
        if crypto.kem_derive_key_pair(seed, private, public).is_err() {
            self.areas.session_private.zeroize();
            self.areas.session_public.zeroize();
            return Err(internal());
        }
        let public = self.areas.session_public.get(..suite.lengths().session_key).ok_or_else(internal)?;
        let reference = self.reference(crate::codec::label::SESSION_REFERENCE, public)?;
        if let Some(session) = self.session.as_mut() {
            session.reference = reference;
        }
        Ok(())
    }

    /// Writes the `SignatureContent` of the own `SessionAnnouncement` (format 3.4, 7.1), or what a new
    /// device signs in place of it (format 8.2), into the area of content to sign; returns its
    /// length.
    fn write_own_announcement_content(&mut self, boot_count: Number) -> Result<usize, Failure> {
        if self.group.is_none() {
            return self.write_new_device_announcement_content();
        }
        let (suite, _) = self.group_crypto()?;
        let device = self.device_reference().ok_or_else(|| Failure::new(Status::Internal, SECTION_SESSION, here!()))?;
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        let session_key = self
            .areas
            .session_public
            .get(..suite.lengths().session_key)
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_SESSION, here!()))?;
        let announcement = SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: group.epoch,
            device: device.as_bytes(),
            session_key,
            boot_count,
            tail: &[],
            device_signature: &[],
        };
        write_signature_content(
            suite,
            &group,
            &|sink| announcement.write_to_be_signed(suite, sink),
            self.areas.signature_content,
        )
    }

    /// The announcement is signed: it is queued, and `CPB_EVENT_SESSION_STARTED` reported.
    fn announcement_made(&mut self) -> Result<(), Failure> {
        self.set_announcement_signature(if self.group.is_some() {
            AnnouncementSignature::Session
        } else {
            AnnouncementSignature::NewDevice
        });
        self.set_announcing(Announcing::Made { queued: true });
        self.announced_session = self.session.map(|session| (session.boot_count, session.reference));
        self.report(Event::SessionStarted)?;
        self.step(SECTION_SESSION, here!());
        self.complete_own_evidence()
    }

    /// Queues `event` with the next `state_version`.
    pub(super) fn report(&mut self, event: Event) -> Result<(), Failure> {
        let state_version = self.state_version.saturating_add(1);
        if !self.events.push(self.event_table, event, state_version) {
            return Err(Failure::new(Status::Capacity, super::failure::SECTION_LIMITS, here!()));
        }
        self.state_version = state_version;
        self.note_progress();
        Ok(())
    }

    /// Group member: forgets the device of slot `slot`, with which no permission of the group state held
    /// links it: their pipe ends. If the own answer was made for it, sent or given to be signed, the next
    /// group state of the epoch begins a new session (format 7.1): the other device may have taken that
    /// answer and still hold the keys made with it, and a second one in this session leads to others.
    pub(super) fn forget_unlinked_peer(&mut self, slot: usize) {
        let answer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).map(|peer| peer.pipe.answer);
        let being_signed = self.answering.is_some_and(|answering| {
            answering.slot == slot && matches!(answering.stage, AnswerStage::SignatureRequested(_))
        });
        self.forget_peer(slot);
        if let Some(session) = self.session.as_mut() {
            session.answer_outlived_pipe |= answer == Some(Answer::Made) || being_signed;
        }
    }

    /// Whether the next group state of the epoch begins a new session instead of announcing the one held
    /// again (format 7.1).
    pub(super) fn next_state_begins_session(&self) -> bool {
        self.session.is_some_and(|session| session.answer_outlived_pipe)
    }

    /// Takes every step the core can take without a further input, those that one of them opens too: the
    /// application polls each queue once after an input (`api.md` 3.2). A failure of a step is logged: the
    /// call that gave the core the chance still did what it was asked.
    pub(super) fn advance_and_log(&mut self) {
        // A stopped core takes no further step (format 9.8): it only tells the application of its stop.
        if matches!(self.phase, Phase::Stopped(_)) {
            let reported = self.report_stop();
            self.log_failed_advance(reported);
            return;
        }
        // One that has not taken the records given back takes none on them: they may not be whole, and say
        // nothing of the device yet (`api.md` 3.1).
        if self.holds_records_not_taken() {
            return;
        }
        for _ in 0..MOST_PASSES {
            let count_before = self.progress.count;
            let advanced = self.advance_once();
            let failed = advanced.is_err();
            self.log_failed_advance(advanced);
            let stepped = self.progress.count != count_before;
            self.note_secrets_left(stepped || failed);
            if failed || matches!(self.phase, Phase::Stopped(_)) {
                return;
            }
            if !stepped {
                self.progress.output_taken = false;
                return;
            }
        }
        self.log_failed_advance(Err(Failure::new(Status::Internal, SECTION_SESSION, here!())));
    }

    /// As [`Self::advance_and_log`], in a function polled after [`Self::poll_transmit`]: a step it takes may
    /// leave a message.
    pub(super) fn advance_after_messages(&mut self) {
        let count_before = self.progress.count;
        self.advance_and_log();
        self.progress.message_may_wait |= self.progress.count != count_before;
    }

    /// One pass over the steps the core can take by itself.
    fn advance_once(&mut self) -> Result<(), Failure> {
        self.begin_owed_session()
            .and_then(|()| self.advance_own_session())
            .and_then(|()| self.advance_certificate())
            .and_then(|()| self.record_certificate_number())
            .and_then(|()| self.report_certificate_and_names())
            .and_then(|()| self.advance_group_state())
            .and_then(|()| self.advance_name_records())
            .and_then(|()| self.report_group_names())
            .and_then(|()| self.advance_ending())
            .and_then(|()| self.advance_epoch_records())
            .and_then(|()| self.advance_epoch())
            .and_then(|()| self.advance_management())
            .and_then(|()| self.advance_copied())
            .and_then(|()| self.advance_bootstrapping())
            .and_then(|()| self.advance_answers())
            .and_then(|()| self.complete_pipes())
            .and_then(|()| self.report_transfers())
    }

    /// Logs the failure of a step the core took by itself.
    pub(super) fn log_failed_advance(&mut self, advanced: Result<(), Failure>) {
        if let Err(failure) = advanced {
            let record = LogRecord::of_failure(&failure, LogLevel::Error, self.time, self.effective_diagnostics());
            self.log.push(self.log_table, record);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Signature requests (`api.md` 5.4).

    /// The next content to sign with a device key held outside the library
    /// (`cpb_core_poll_signature_request`), or `None`. One request is open at a time; its bytes
    /// stay valid until the next call into the core.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Core::wipe`] or a refused record; `CPB_STATUS_INTERNAL` for a
    /// defect.
    pub fn poll_signature_request(&mut self) -> Result<Option<SignatureRequest<'_>>, Status> {
        let next = self.frequent_call(|core| {
            let result = core
                .check_serves()
                .map(|()| core.advance_after_messages())
                .and_then(|()| core.next_signature_request());
            core.note_secrets_left(!matches!(result, Ok(None)));
            core.finish(result)
        })?;
        let Some((request_id, content_length, message_kind, purpose)) = next else {
            return Ok(None);
        };
        self.progress.output_taken = true;
        let (signing_key, public_key, suite) = match self.owner_request_key(request_id) {
            Some(owner) => owner,
            None => (
                SIGNING_KEY_DEVICE,
                self.device_public_key().ok_or(Status::Internal)?,
                self.group_crypto().map_err(|failure| failure.status)?.0,
            ),
        };
        let signed_content = self.areas.signature_content.get(..content_length).ok_or(Status::Internal)?;
        Ok(Some(SignatureRequest {
            request_id,
            cipher_suite: suite,
            signing_key,
            public_key,
            message_kind,
            purpose,
            signed_content,
        }))
    }

    /// Opens the next signature request: writes its content and gives its number, its length,
    /// the kind of the message and the purpose. The own announcement comes before any answer.
    fn next_signature_request(&mut self) -> Result<Option<(u32, usize, MessageKind, &'static CStr)>, Failure> {
        let Some(session) = self.session.filter(|session| session.announcing == Announcing::SignatureNeeded) else {
            if let Some((request_id, length)) = self.next_group_announcement_request()? {
                return Ok(Some((request_id, length, MessageKind::SessionAnnouncement, PURPOSE_SESSION_ANNOUNCEMENT)));
            }
            if let Some((request_id, length)) = self.next_certificate_request()? {
                return Ok(Some((
                    request_id,
                    length,
                    MessageKind::GroupStateCertificate,
                    super::certify::PURPOSE_CERTIFICATE,
                )));
            }
            if let Some(request) = self.next_exchange_request()? {
                return Ok(Some(request));
            }
            if let Some((request_id, length)) = self.next_answer_request()? {
                return Ok(Some((
                    request_id,
                    length,
                    MessageKind::AddressedSessionAnnouncement,
                    super::pipes::PURPOSE_ADDRESSED_ANNOUNCEMENT,
                )));
            }
            let request = self.owner_request_in_turn()?;
            return Ok(request
                .map(|request| (request.request_id, request.content_length, request.message_kind, request.purpose)));
        };
        let content_length = self.write_own_announcement_content(session.boot_count)?;
        self.last_request_id = self.last_request_id.wrapping_add(1);
        let request_id = self.last_request_id;
        self.set_announcing(Announcing::SignatureRequested(request_id));
        self.step(SECTION_SIGNATURES, here!());
        let (kind, purpose) = if self.group.is_some() {
            (MessageKind::SessionAnnouncement, PURPOSE_SESSION_ANNOUNCEMENT)
        } else {
            let short = self.announces_short_code();
            let kind = if short { MessageKind::ShortCodeAnnouncement } else { MessageKind::NewDeviceAnnouncement };
            (kind, PURPOSE_NEW_DEVICE_ANNOUNCEMENT)
        };
        Ok(Some((request_id, content_length, kind, purpose)))
    }

    /// Asks for the signature of the `SessionAnnouncement` of a session announced before the device
    /// held a group, once a message that carries it waits to be sent or evidence about the own key waits for
    /// it: the number of the request and the length of its content.
    fn next_group_announcement_request(&mut self) -> Result<Option<(u32, usize)>, Failure> {
        let Some(session) = self.session_signed_as_new_device() else { return Ok(None) };
        let waited_for = session.announcing == (Announcing::Made { queued: true })
            || self.owes_state_shown()
            || self.evidence_asks_for_announcement();
        if !waited_for {
            return Ok(None);
        }
        let content_length = self.write_own_announcement_content(session.boot_count)?;
        self.last_request_id = self.last_request_id.wrapping_add(1);
        let request_id = self.last_request_id;
        self.set_announcement_signature(AnnouncementSignature::Requested(request_id));
        self.step(SECTION_SIGNATURES, here!());
        Ok(Some((request_id, content_length)))
    }

    /// Takes the signature for request `request_id` (`cpb_core_supply_signature`): the message that
    /// waited for it is queued.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a request that is not open, or a signature that is not Nsd
    /// bytes or does not verify with the device key over the content asked (`CPB_CHECK_SIGNATURE`);
    /// the request stays open. `CPB_STATUS_CAPACITY` when the table of events has no room for
    /// `CPB_EVENT_SESSION_STARTED` of a signed announcement; the request stays open.
    /// `CPB_STATUS_WRONG_STATE` after [`Core::wipe`] or a refused record.
    pub fn supply_signature(&mut self, request_id: u32, signature: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.take_signature(request_id, signature);
            core.finish_and_advance(result)
        })
    }

    fn take_signature(&mut self, request_id: u32, signature: &[u8]) -> Result<(), Failure> {
        self.check_serves()?;
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, location);
        let Some(session) =
            self.session.filter(|session| session.announcing == Announcing::SignatureRequested(request_id))
        else {
            return self
                .take_group_announcement_signature(request_id, signature)
                .or_else(|| self.take_certificate_signature(request_id, signature))
                .or_else(|| self.take_exchange_signature(request_id, signature))
                .or_else(|| self.take_answer_signature(request_id, signature))
                .or_else(|| self.take_owner_signature(request_id, signature))
                .unwrap_or_else(|| Err(invalid(here!())));
        };
        self.check_announcement_signature(session.boot_count, signature)?;
        // The announcement is made only with `CPB_EVENT_SESSION_STARTED`: nothing changes without
        // room for it, and the request stays open.
        if self.events.room(self.event_table) == 0 {
            return Err(Failure::new(Status::Capacity, super::failure::SECTION_LIMITS, here!()));
        }
        self.hold_announcement_signature(signature)?;
        self.announcement_made()
    }

    /// Takes the signature of the `SessionAnnouncement` of a session announced before the device
    /// held a group; `None` if `request_id` is not that request.
    fn take_group_announcement_signature(&mut self, request_id: u32, signature: &[u8]) -> Option<Result<(), Failure>> {
        let session =
            self.session.filter(|session| session.signature == AnnouncementSignature::Requested(request_id))?;
        Some(self.check_announcement_signature(session.boot_count, signature).and_then(|()| {
            self.hold_announcement_signature(signature)?;
            self.set_announcement_signature(AnnouncementSignature::Session);
            self.step(SECTION_SESSION, here!());
            self.complete_own_evidence()
        }))
    }

    /// Checks `signature` over the content of the own announcement of `boot_count`.
    fn check_announcement_signature(&mut self, boot_count: Number, signature: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, location);
        let (suite, crypto) = self.group_crypto()?;
        if signature.len() != suite.lengths().device_signature {
            return Err(invalid(here!()));
        }
        // The content is written again from what the core holds: the request lent it, and the
        // application might have written into the bytes it was lent.
        let content_length = self.write_own_announcement_content(boot_count)?;
        let public =
            self.device_public_key().ok_or_else(|| Failure::new(Status::Internal, SECTION_SIGNATURES, here!()))?;
        let content = self
            .areas
            .signature_content
            .get(..content_length)
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_SIGNATURES, here!()))?;
        if crypto.verify(Signer::Device, public, &[content], signature).is_err() {
            return Err(invalid(here!()).with_rule(super::names::Rule::Signature));
        }
        Ok(())
    }

    /// Holds `signature`, just checked, as that of the own announcement.
    fn hold_announcement_signature(&mut self, signature: &[u8]) -> Result<(), Failure> {
        self.areas
            .session_signature
            .get_mut(..signature.len())
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_SIGNATURES, here!()))?
            .copy_from_slice(signature);
        self.areas.signature_content.zeroize();
        Ok(())
    }

    /// Takes the word of the application that the signature for `request_id` will not come
    /// (`cpb_core_cancel_signature_request`): the announcement that waited for it is dropped, and a
    /// log record with `CPB_STATUS_SIGNATURE_CANCELLED` is queued. The session stays unannounced
    /// until [`Core::start_session`].
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a request that is not open; `CPB_STATUS_WRONG_STATE` after
    /// [`Core::wipe`] or a refused record.
    pub fn cancel_signature_request(&mut self, request_id: u32) -> Result<(), Status> {
        self.call(|core| {
            let result = core.drop_signature_request(request_id);
            core.finish_and_advance(result)
        })
    }

    fn drop_signature_request(&mut self, request_id: u32) -> Result<(), Failure> {
        self.check_serves()?;
        if !self.session.is_some_and(|session| session.announcing == Announcing::SignatureRequested(request_id)) {
            return self
                .drop_group_announcement_request(request_id)
                .or_else(|| self.drop_certificate_request(request_id))
                .or_else(|| self.drop_exchange_request(request_id))
                .or_else(|| self.drop_answer_request(request_id))
                .or_else(|| self.drop_owner_request(request_id))
                .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, here!()));
        }
        self.set_announcing(Announcing::Unannounced);
        self.log_cancelled_announcement();
        Ok(())
    }

    /// Drops what waited for the signature of the `SessionAnnouncement` of a session announced before
    /// the device held a group; the next message that carries it asks again. `None` if `request_id` is
    /// not that request.
    fn drop_group_announcement_request(&mut self, request_id: u32) -> Option<()> {
        self.session.filter(|session| session.signature == AnnouncementSignature::Requested(request_id))?;
        self.set_announcement_signature(AnnouncementSignature::NewDevice);
        self.set_announcing(Announcing::Made { queued: false });
        self.drop_state_shown();
        self.stop_asking_for_announcement();
        self.log_cancelled_announcement();
        Some(())
    }

    /// Erases the content whose signature the application cancelled, and logs that.
    fn log_cancelled_announcement(&mut self) {
        self.areas.signature_content.zeroize();
        let failure = Failure::new(Status::SignatureCancelled, SECTION_SIGNATURES, here!());
        let record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
        self.log.push(self.log_table, record);
    }

    // ---------------------------------------------------------------------------------------
    // The lifetime of the session (format 7.1, `api.md` 4.2).

    /// Shortens the session lifetime below `max_session_lifetime` of the group state
    /// (`cpb_core_set_session_lifetime`); the lower of the two holds, from now on.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for 0 seconds, below `min_session_lifetime` (format 2.4);
    /// `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Core::wipe`] or a refused record.
    pub fn set_session_lifetime(&mut self, seconds: u32) -> Result<(), Status> {
        self.call(|core| {
            let result = core.check_not_ended(SECTION_SESSION).and_then(|()| {
                if seconds < crate::codec::MIN_SESSION_LIFETIME {
                    return Err(Failure::new(Status::InvalidArgument, SECTION_SESSION, here!()));
                }
                Ok(())
            });
            core.finish(result)?;
            core.session_lifetime = Some(seconds);
            core.step(SECTION_SESSION, here!());
            Ok(())
        })
    }

    /// The time at which the own session ends, if a session of a group is on: at the latest the last time there
    /// is. No time comes after that one, so a session that begins at it reaches no end.
    fn session_deadline(&self) -> Option<u64> {
        let session = self.session.filter(|session| session.began < u64::MAX)?;
        let group = self.group?;
        let seconds =
            self.session_lifetime.map_or(group.max_session_lifetime, |own| own.min(group.max_session_lifetime));
        Some(session.began.saturating_add(u64::from(seconds).saturating_mul(MILLISECONDS_PER_SECOND)))
    }

    /// Whether the session is on past its lifetime at the time held.
    pub(super) fn session_is_over(&self) -> bool {
        self.session_deadline().is_some_and(|deadline| deadline <= self.time)
    }

    /// Ends the session that is on if its lifetime is over at the time held, and begins a new one
    /// (format 7.1; C.3, `session_lifetime_end`).
    pub(super) fn end_session_at_its_lifetime(&mut self) -> Result<(), Failure> {
        if !self.session_is_over() {
            return Ok(());
        }
        self.step(SECTION_TIME, here!());
        self.renew_session()
    }

    /// Takes the time of a call: a session whose lifetime is over ends before the call does anything. That
    /// the core stops after the last session is what the call itself finds.
    pub(super) fn take_time(&mut self, now: u64) {
        if self.phase == Phase::Wiped {
            return;
        }
        self.time = now;
        let ended = self.end_session_at_its_lifetime();
        if !ended.as_ref().is_err_and(|failure| failure.status == Status::Stopped) {
            self.log_failed_advance(ended);
        }
    }

    /// The time at which the application calls [`Core::handle_timeout`] (`cpb_core_poll_deadline`),
    /// or `None`.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Core::wipe`] or a refused record.
    pub fn poll_deadline(&self) -> Result<Option<u64>, Status> {
        if !self.serves() {
            return Err(Status::WrongState);
        }
        let now = self.has_output_to_give().then_some(self.time);
        Ok([now, self.session_deadline(), self.bootstrapping_deadline()].into_iter().flatten().min())
    }

    /// Whether a record or an event waits to be polled, or a message may. What waits for a confirmation
    /// or a signature is not to give, nor is anything while records are given back to the core.
    /// A signature request is left out: an application whose device key is in the library need not poll
    /// for one.
    fn has_output_to_give(&self) -> bool {
        !self.holds_records_not_taken()
            && (self.store.lending().is_some()
                || StoreQueue::next_queued(self.store_table, |one, other| self.have_one_place(one, other)).is_some()
                || !self.events.is_empty()
                || self.transmit.is_some()
                || self.progress.message_may_wait
                || self.has_transfer_packet_to_give())
    }

    /// Takes the time when a deadline has come (`cpb_core_handle_timeout`): at the end of the
    /// session lifetime the core ends its session and begins a new one (format 7.1; C.3,
    /// `session_lifetime_end`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Core::wipe`] or a refused record. Without room for the record of the new session the old one ends
    /// all the same: the device is without a session until there is room, and the new one begins then by
    /// itself.
    pub fn handle_timeout(&mut self, now: u64) -> Result<(), Status> {
        self.frequent_call(|core| {
            let count_before = core.progress.count;
            let result = core.check_not_ended(SECTION_TIME).and_then(|()| {
                core.time = now;
                core.retry_failed_records();
                core.take_records_without_state()?;
                core.advance_and_log();
                core.bootstrapping_timeout();
                core.end_session_at_its_lifetime()
            });
            core.note_secrets_left(core.progress.count != count_before);
            core.finish_and_advance(result)
        })
    }
}

#[cfg(test)]
mod tests;
