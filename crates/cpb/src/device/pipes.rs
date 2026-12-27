// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Pipes (format 7.2, 10.2): the own addressed session announcement made once for each pipe, and
//! the keys of its two directions once both secrets are held.
//!
//! Once the own session is announced, the core answers each session it holds whose pipe owes an
//! answer, one at a time: it encapsulates a secret to that session public key, signs the addressed
//! session announcement in the library or asks the application (`api.md` 5.4), and queues it to
//! that device, a group member's inside an `AnnouncementWithLine`, the host's alone (format 7.5).
//!
//! The other device discards an answer beside a line of another group state than its own (format 7.5).
//! So the core keeps the encapsulation and the signature of its answer until a packet of the pipe opens,
//! and sends the same announcement again beside its own line, each once for a group state:
//!
//! 1. when it takes a later group state in the session, except to its host, which takes an answer beside
//!    any line;
//! 2. when the other device sends the `SessionAnnouncement` of the same session again beside its line in
//!    the group state held.
//!
//! When the own announcement is signed and the secret of the other device is decapsulated, the
//! core derives the keys of the two directions over a `KeyContext` that names both encapsulations,
//! erases both secrets and reports `CPB_EVENT_PEER_SESSION_STARTED`.

use core::ffi::CStr;

use zeroize::{Zeroize, Zeroizing};

use super::events::Event;
use super::failure::{Failure, SECTION_SIGNATURES, here};
use super::log::{KeyReference, LogRecord, MAX_HASH_LENGTH};
use super::names::{KeyLocation, LogLevel, Rule};
use super::peers::{
    Answer, KeptAnswer, MAX_SHARED_SECRET_LENGTH, ONCE_KINDS, PeerPart, PipeKeys, ReceiveKey, answer_signature,
    peer_bytes, peer_part,
};
use super::receive::Discard;
use super::session::{Announcing, MAX_DRAWN_BYTES, sign_in_library, write_signature_content};
use super::{Core, Phase};
use crate::codec::{
    AddressedSessionAnnouncement, Announcement, Exchange, KeyContext, OWN_MINOR_VERSION, REGISTERED_SUITES, label,
};
use crate::crypto::schedule::{PacketKeyInput, PacketKeys};
use crate::limits::{FailedOpenCounter, SealCounter};
use crate::status::Status;

/// The section of pipes.
pub(super) const SECTION_PIPES: &CStr = c"format 7.2";
/// The section of packet keys.
const SECTION_KEYS: &CStr = c"format 10.2";

/// The longest encapsulation of the registered suites: the room of a trial encapsulation.
pub(super) const LONGEST_ENCAPSULATION: usize = longest_encapsulation();

/// The longest `Nenc` of the registered suites.
const fn longest_encapsulation() -> usize {
    let mut longest = 0;
    let mut rest = REGISTERED_SUITES.as_slice();
    while let [first, tail @ ..] = rest {
        let length = first.lengths().encapsulation;
        if length > longest {
            longest = length;
        }
        rest = tail;
    }
    longest
}

/// The purpose of the signature of an addressed session announcement, in the words of `api.md`
/// 5.4.
pub const PURPOSE_ADDRESSED_ANNOUNCEMENT: &CStr = c"answer the session of another device";

/// Where the own addressed session announcement being made stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AnswerStage {
    /// The signature of the device key, held outside the library, is to be asked.
    SignatureNeeded,
    /// The signature is asked with this request.
    SignatureRequested(u32),
    /// Signed: it waits for the area of messages lent.
    Signed,
}

/// The own addressed session announcement being made, to the peer of slot `slot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Answering {
    /// The slot of the peer.
    pub(super) slot: usize,
    /// Where it stands.
    pub(super) stage: AnswerStage,
}

impl Core<'_> {
    /// Makes the next answer owed, if none is being made and the own session is announced.
    pub(super) fn advance_answers(&mut self) -> Result<(), Failure> {
        self.take_back_answer_to_revoked();
        if self.answering.is_some() || !matches!(self.phase, Phase::Started) {
            return Ok(());
        }
        if !self.session.is_some_and(|session| matches!(session.announcing, Announcing::Made { .. })) {
            return Ok(());
        }
        let Some(slot) = self.peer_table.iter().position(|entry| {
            // No pipe is made with a device whose key is copied (format 7.3) or revoked by the group
            // state certificate held (format 6.7), nor with one that no permission of the group state
            // held links to this one any longer (format 7.2).
            entry.peer.as_ref().is_some_and(|peer| {
                peer.pipe.answer == Answer::Owed
                    && !peer.marks.keep_away()
                    && !self.answer_waits_for_request(peer)
                    && (peer.place_unknown || peer.link.lets_packets_pass() || peer.is_bootstrapped())
            })
        }) else {
            return Ok(());
        };
        if !self.encapsulate_to(slot)? {
            return Ok(());
        }
        let key = self.device_key.ok_or_else(|| internal(here!()))?;
        match key.location {
            KeyLocation::InLibrary => {
                let content_length = self.write_answer_content(slot)?;
                let (suite, crypto) = self.group_crypto()?;
                let lengths = crypto.private_lengths().signature(crate::crypto::Signer::Device);
                let areas = &mut self.areas;
                let private = areas.device_private.get(..lengths.private_key).ok_or_else(|| internal(here!()))?;
                let content = areas.signature_content.get(..content_length).ok_or_else(|| internal(here!()))?;
                let signature =
                    answer_signature(areas.answer_signatures, suite, slot).ok_or_else(|| internal(here!()))?;
                sign_in_library(crypto, private, content, &mut self.random, signature)?;
                self.areas.signature_content.zeroize();
                self.answer_signed(slot);
            }
            KeyLocation::External => {
                self.answering = Some(Answering { slot, stage: AnswerStage::SignatureNeeded });
            }
        }
        Ok(())
    }

    /// Takes back the answer being made to a device whose key the group state certificate held revokes
    /// meanwhile: nothing goes to that device while the revocation stands (format 6.7), and the answer
    /// is owed again for the time a later certificate lifts it. What the device encapsulated stays.
    fn take_back_answer_to_revoked(&mut self) {
        let Some(answering) = self.answering else { return };
        let peer = self.peer_table.get_mut(answering.slot).and_then(|entry| entry.peer.as_mut());
        let Some(peer) = peer.filter(|peer| peer.marks.key_revoked) else { return };
        peer.pipe.answer = Answer::Owed;
        peer.pipe.own_secret = false;
        self.answering = None;
        if let Some(group) = self.group
            && let Some(bytes) = peer_bytes(self.areas.peer_bytes, group.suite, answering.slot)
        {
            bytes.own_secret.zeroize();
        }
        self.drop_kept_answer(answering.slot);
        // The content lent for a signature asked outside the library is of this answer.
        if matches!(answering.stage, AnswerStage::SignatureRequested(_)) {
            self.areas.signature_content.zeroize();
        }
        self.step(SECTION_PIPES, here!());
    }

    /// Whether Encap of the suite held takes `session_key` (format 4.9): a trial encapsulation to
    /// it, whose secret is erased at once.
    pub(super) fn encapsulation_takes(&mut self, session_key: &[u8]) -> Result<bool, Failure> {
        self.require_stored_seed()?;
        let (suite, crypto) = self.group_crypto()?;
        let lengths = suite.lengths();
        let mut drawn = Zeroizing::new([0; MAX_DRAWN_BYTES]);
        let randomness =
            drawn.get_mut(..crypto.private_lengths().kem_encapsulation_randomness).ok_or_else(|| internal(here!()))?;
        self.random.fill(randomness).map_err(|not_ready| not_ready.failure(here!()))?;
        let mut secret = Zeroizing::new([0; MAX_SHARED_SECRET_LENGTH]);
        let mut encapsulation = [0; LONGEST_ENCAPSULATION];
        let shared = secret.get_mut(..lengths.shared_secret).ok_or_else(|| internal(here!()))?;
        let enc = encapsulation.get_mut(..lengths.encapsulation).ok_or_else(|| internal(here!()))?;
        Ok(crypto.kem_encap(session_key, randomness, shared, enc).is_ok())
    }

    /// Encapsulates a new secret to the session public key of the peer of slot `slot` (format 7.2): the
    /// secret and the encapsulation go into its bytes, the reference of the encapsulation into its
    /// pipe. A session public key that the provider refuses is no session: the peer is forgotten and
    /// false returned.
    fn encapsulate_to(&mut self, slot: usize) -> Result<bool, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let mut drawn = Zeroizing::new([0; MAX_DRAWN_BYTES]);
        let randomness =
            drawn.get_mut(..crypto.private_lengths().kem_encapsulation_randomness).ok_or_else(|| internal(here!()))?;
        self.random.fill(randomness).map_err(|not_ready| not_ready.failure(here!()))?;
        let bytes = peer_bytes(self.areas.peer_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        if crypto.kem_encap(bytes.session_key, randomness, bytes.own_secret, bytes.own_encapsulation).is_err() {
            let device = self.peer_device(slot);
            self.forget_peer(slot);
            self.log_discard(Discard::new(Rule::Malformed, c"format 4.9", here!()).of(device));
            return Ok(false);
        }
        let encapsulation = peer_part(self.areas.peer_bytes, suite, slot, PeerPart::OwnEncapsulation)
            .ok_or_else(|| internal(here!()))?;
        let reference = self.reference(label::ENCAPSULATION_REFERENCE, encapsulation)?;
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        peer.pipe.own_secret = true;
        peer.pipe.answer = Answer::Making;
        peer.pipe.own_encapsulation = [0; MAX_HASH_LENGTH];
        peer.pipe
            .own_encapsulation
            .get_mut(..reference.as_bytes().len())
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(reference.as_bytes());
        Ok(true)
    }

    /// The device of slot `slot`, or none.
    pub(super) fn peer_device(&self, slot: usize) -> KeyReference {
        self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).map_or(KeyReference::NONE, |peer| peer.device)
    }

    /// Writes the `SignatureContent` of the own addressed session announcement to slot `slot`
    /// (format 3.4, 7.2) into the area of content to sign; returns its length.
    pub(super) fn write_answer_content(&mut self, slot: usize) -> Result<usize, Failure> {
        let (suite, _) = self.group_crypto()?;
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        let served = self.served_epochs();
        let areas = &mut self.areas;
        let group = served
            .among(areas.group, areas.kept_updates, areas.hosted_groups, &self.config)
            .group(peer.epoch)?
            .ok_or_else(|| internal(here!()))?;
        let announcement = answer(
            suite,
            &AnswerFrom {
                group: &group,
                device: &device,
                boot_count: session.boot_count,
                session_key: areas.session_public,
            },
            peer,
            areas.peer_bytes,
            slot,
            &[],
        )
        .ok_or_else(|| internal(here!()))?;
        write_signature_content(
            suite,
            &group,
            &|sink| announcement.write_to_be_signed(suite, sink),
            areas.signature_content,
        )
    }

    /// The answer to slot `slot` is signed: it waits for the area of messages lent.
    fn answer_signed(&mut self, slot: usize) {
        self.answering = Some(Answering { slot, stage: AnswerStage::Signed });
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.answer = Answer::Made;
        }
        self.step(SECTION_PIPES, here!());
    }

    /// Takes the signature of the answer for request `request_id`, if that request is open;
    /// `None` if it is not.
    pub(super) fn take_answer_signature(&mut self, request_id: u32, signature: &[u8]) -> Option<Result<(), Failure>> {
        let answering =
            self.answering.filter(|answering| answering.stage == AnswerStage::SignatureRequested(request_id))?;
        Some(self.check_answer_signature(answering.slot, signature))
    }

    fn check_answer_signature(&mut self, slot: usize, signature: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, location);
        let (suite, crypto) = self.group_crypto()?;
        if signature.len() != suite.lengths().device_signature {
            return Err(invalid(here!()));
        }
        // Written again: the application might have written into the bytes it was lent.
        let content_length = self.write_answer_content(slot)?;
        let public = self.device_public_key().ok_or_else(|| internal(here!()))?;
        let content = self.areas.signature_content.get(..content_length).ok_or_else(|| internal(here!()))?;
        if crypto.verify(crate::crypto::Signer::Device, public, &[content], signature).is_err() {
            return Err(invalid(here!()).with_rule(Rule::Signature));
        }
        answer_signature(self.areas.answer_signatures, suite, slot)
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(signature);
        self.areas.signature_content.zeroize();
        self.answer_signed(slot);
        Ok(())
    }

    /// Drops the answer whose request `request_id` the application cancelled: no answer in this
    /// pipe (`api.md` 5.4). `None` if that request is not open.
    pub(super) fn drop_answer_request(&mut self, request_id: u32) -> Option<()> {
        let answering =
            self.answering.filter(|answering| answering.stage == AnswerStage::SignatureRequested(request_id))?;
        self.answering = None;
        self.erase_pipe_secrets(answering.slot);
        if let Some(peer) = self.peer_table.get_mut(answering.slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.answer = Answer::Cancelled;
        }
        self.areas.signature_content.zeroize();
        let failure = Failure::new(Status::SignatureCancelled, SECTION_SIGNATURES, here!());
        let mut record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
        record.device = self.peer_device(answering.slot);
        self.log.push(self.log_table, record);
        Some(())
    }

    /// Opens the signature request of the answer, if one needs it: its number and the length of
    /// its content.
    pub(super) fn next_answer_request(&mut self) -> Result<Option<(u32, usize)>, Failure> {
        let Some(answering) = self.answering.filter(|answering| answering.stage == AnswerStage::SignatureNeeded) else {
            return Ok(None);
        };
        let content_length = self.write_answer_content(answering.slot)?;
        self.last_request_id = self.last_request_id.wrapping_add(1);
        let request_id = self.last_request_id;
        self.answering = Some(Answering { stage: AnswerStage::SignatureRequested(request_id), ..answering });
        self.step(SECTION_SIGNATURES, here!());
        Ok(Some((request_id, content_length)))
    }

    /// Derives the keys of every pipe whose two secrets are held and whose own answer is signed,
    /// when the table of events has room to report it.
    pub(super) fn complete_pipes(&mut self) -> Result<(), Failure> {
        let host = self.group.is_some_and(|group| group.is_host());
        let own_unnamed = self.is_bootstrapped();
        for slot in 0..self.peer_table.len() {
            let ready = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).is_some_and(|peer| {
                peer.pipe.keys.is_none()
                    && peer.pipe.answer == Answer::Made
                    && peer.pipe.own_secret
                    && peer.pipe.their_secret
                    && !peer.marks.keep_away()
            });
            if !ready {
                continue;
            }
            if !self.events.has_room(self.event_table) {
                return Ok(());
            }
            let keys = self.derive_pipe_keys(slot)?;
            let device = self.peer_device(slot);
            if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
                peer.pipe.keys = Some(keys);
                // The own line goes to the other device once in the pipe (format 9.13); the host's
                // latest group state certificate, from the host (format 9.6).
                // A device no group state names yet sends no line and gets no certificate (format 9.4,
                // 9.13), but the host gives it its line.
                let named = !peer.is_bootstrapped() && !own_unnamed;
                peer.lines_owed = u8::from(!own_unnamed);
                peer.certificate_owed = false;
                if host && named {
                    peer.owe_certificate();
                }
                // The names a `HostLine` did not carry are asked of the host in the session the two
                // now exchange packets in (format 9.11).
                if named && peer.link.is_host && self.group.is_some_and(|group| !group.names) {
                    self.state_request_owed = true;
                }
            }
            // Both secrets are erased once the keys are derived (format 7.2, 10.2); the own
            // encapsulation stays with the signature of the answer until a packet of the pipe opens.
            self.erase_secrets(slot);
            self.report(Event::PeerSessionStarted { device })?;
            self.step(SECTION_KEYS, here!());
        }
        Ok(())
    }

    /// A later group state is held: every answer sent beside the own line in the one before goes once more
    /// beside the line in this one, as the device that holds this one may have discarded it (format 7.2,
    /// 7.5). The host takes an answer beside any line.
    pub(super) fn answer_again_in_new_state(&mut self) {
        for peer in self.peer_table.iter_mut().filter_map(|entry| entry.peer.as_mut()) {
            if !peer.link.is_host {
                peer.pipe.send_again();
            }
        }
    }

    /// Notes `announcement` of `device`, taken beside its line in the group state held: a
    /// `SessionAnnouncement` of the session held has the answer sent before go once more in this group
    /// state, as the device may have discarded it (format 7.2, 7.4, 7.5).
    pub(super) fn note_session_announced(
        &mut self,
        device: KeyReference,
        announcement: &Announcement<'_>,
    ) -> Result<(), Failure> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let Some(slot) = self.peer_slot(device.as_bytes()) else { return Ok(()) };
        let bytes = peer_bytes(self.areas.peer_bytes, held.suite, slot).ok_or_else(|| internal(here!()))?;
        // One with another session public key was taken as copied key evidence.
        if !matches!(announcement, Announcement::Session(_)) || *bytes.session_key != *announcement.session_key() {
            return Ok(());
        }
        let state = Some((held.state_epoch, held.group_state_number));
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
            && peer.pipe.kept_answer != KeptAnswer::Nothing
            && peer.pipe.repeated_in != state
        {
            peer.pipe.repeated_in = state;
            peer.pipe.send_again();
        }
        Ok(())
    }

    /// Erases the two secrets of slot `slot`.
    fn erase_secrets(&mut self, slot: usize) {
        if let Some(group) = self.group
            && let Some(bytes) = peer_bytes(self.areas.peer_bytes, group.suite, slot)
        {
            bytes.own_secret.zeroize();
            bytes.their_secret.zeroize();
        }
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.own_secret = false;
            peer.pipe.their_secret = false;
        }
    }

    /// The keys of the two directions of the pipe of slot `slot` (format 10.2).
    fn derive_pipe_keys(&self, slot: usize) -> Result<PipeKeys, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let lengths = suite.lengths();
        let hash = lengths.hash;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        let group = self.served_groups().group(peer.epoch)?.ok_or_else(|| internal(here!()))?;
        let area = &*self.areas.peer_bytes;
        let own_secret = peer_part(area, suite, slot, PeerPart::OwnSecret).ok_or_else(|| internal(here!()))?;
        let their_secret = peer_part(area, suite, slot, PeerPart::TheirSecret).ok_or_else(|| internal(here!()))?;
        let own_encapsulation = peer.pipe.own_encapsulation.get(..hash).ok_or_else(|| internal(here!()))?;
        let their_encapsulation = peer.pipe.their_encapsulation.get(..hash).ok_or_else(|| internal(here!()))?;
        let sending = KeyContext {
            exchange: Exchange::Pair,
            cipher_suite: suite,
            group,
            sender: own.as_bytes(),
            sender_session: session.reference.as_bytes(),
            sender_boot_count: session.boot_count,
            sender_encapsulation: own_encapsulation,
            receiver: peer.device.as_bytes(),
            receiver_session: peer.session.as_bytes(),
            receiver_boot_count: peer.boot_count,
            receiver_encapsulation: their_encapsulation,
        };
        let receiving = KeyContext {
            sender: peer.device.as_bytes(),
            sender_session: peer.session.as_bytes(),
            sender_boot_count: peer.boot_count,
            sender_encapsulation: their_encapsulation,
            receiver: own.as_bytes(),
            receiver_session: session.reference.as_bytes(),
            receiver_boot_count: session.boot_count,
            receiver_encapsulation: own_encapsulation,
            ..sending
        };
        let send = PacketKeys::derive(
            crypto,
            &PacketKeyInput {
                secret_of_sender: own_secret,
                secret_of_receiver: their_secret,
                third_secret: None,
                context: sending,
            },
        )
        .map_err(|_| internal(here!()))?;
        let receive = PacketKeys::derive(
            crypto,
            &PacketKeyInput {
                secret_of_sender: their_secret,
                secret_of_receiver: own_secret,
                third_secret: None,
                context: receiving,
            },
        )
        .map_err(|_| internal(here!()))?;
        Ok(PipeKeys {
            send,
            sealed: SealCounter::new(suite),
            receive: Some(ReceiveKey {
                keys: receive,
                failed: FailedOpenCounter::new(suite),
                taken: [None; ONCE_KINDS.len()],
            }),
        })
    }
}

/// What an addressed session announcement takes of the own session.
pub(super) struct AnswerFrom<'a> {
    /// The Group of the epoch of the pipe.
    pub(super) group: &'a crate::codec::Group<'a>,
    /// The own device.
    pub(super) device: &'a KeyReference,
    /// The own boot count.
    pub(super) boot_count: u32,
    /// The area of the own session public key.
    pub(super) session_key: &'a [u8],
}

/// The own addressed session announcement to `peer` of slot `slot` whose bytes are in
/// `peer_area`, with `signature`; `None` if an area is short, a defect.
pub(super) fn answer<'a>(
    suite: crate::codec::CipherSuite,
    from: &AnswerFrom<'a>,
    peer: &'a super::peers::Peer,
    peer_area: &'a [u8],
    slot: usize,
    signature: &'a [u8],
) -> Option<AddressedSessionAnnouncement<'a>> {
    Some(AddressedSessionAnnouncement {
        minor_version: OWN_MINOR_VERSION,
        epoch: from.group.epoch,
        device: from.device.as_bytes(),
        session_key: from.session_key.get(..suite.lengths().session_key)?,
        boot_count: from.boot_count,
        addressee: peer.device.as_bytes(),
        addressee_session: peer.session.as_bytes(),
        encapsulation: peer_part(peer_area, suite, slot, PeerPart::OwnEncapsulation)?,
        tail: &[],
        device_signature: signature,
    })
}

/// A defect of the core.
const fn internal(source_location: &'static CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_PIPES, source_location)
}
