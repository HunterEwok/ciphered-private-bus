// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The host's side of bootstrapping: its bootstrapping codes, its answers to new devices and its bootstrap
//! packet (format 8.1 to 8.4, 9.9; `api.md` 7.2; C.3, rows of the host). What it does with a short code is
//! in [`super::short_code_host`].
//!
//! | Step | What the host does |
//! | --- | --- |
//! | `cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code` | keeps the code open until its time |
//! | `NewDeviceAnnouncement` of an open code | encapsulates, signs and sends a `BootstrapHostAnnouncement` |
//! | `BootstrapDeviceAnnouncement` that answers it | derives the keys and sends the bootstrap packet |
//! | bootstrap acknowledgement | keeps the admission request (see [`super::bootstrap_admission`]) |
//!
//! The open codes are in volatile memory: they end with the core, and stay from one session to the
//! next. An exchange is of one session. A new device repeats a message until it is answered, so the
//! host answers a repeated message with the same bytes.

use zeroize::Zeroizing;

use super::bootstrap_checks::{
    AnsweredDevice, ExchangeSide, Refused, check_device_answer, check_new_device, check_new_device_signature,
};
use super::bootstrap_codes::{
    CODES_OF_A_SLOT, CodeCloseReason, CodeForm, CodeNames, CodeNote, CodeRefusal, CodeSecret, NewCode, OpenCodes,
    OpenSecret, ReadCode, code_number, code_refused, read_code, write_code,
};
use super::bootstrap_exchange::{
    AnnouncementHash, ExchangeSlot, OtherSide, OwnAnswer, OwnPacket, SECTION_BOOTSTRAPPING, exchange_view, internal,
};
use super::events::Event;
use super::failure::{Failure, SECTION_ARGUMENTS, here};
use super::host::{LONGEST_PATH, LinePath, proven_line_at};
use super::host_part::HostPart;
use super::log::KeyReference;
use super::names::Rule;
use super::packets::seal_into;
use super::receive::{Discard, Refusal};
use super::session::held_group;
use super::transmit::TransportAddress;
use super::{Core, Phase};
use crate::codec::{
    BootstrapDeviceAnnouncement, BootstrapPacketContent, CODE_SECRET_LENGTH, NewDeviceAnnouncement, Number,
    PacketContent, SliceWriter, label,
};
use crate::status::Status;

/// The section of the bootstrapping codes.
const SECTION_CODES: &core::ffi::CStr = c"format 8.1";
/// The section of the functions of the bootstrapping codes.
const SECTION_FUNCTIONS: &core::ffi::CStr = c"api 7.2";
/// The section of the new device announcement.
const SECTION_NEW_DEVICE: &core::ffi::CStr = c"format 8.2";
/// The section of the bootstrap device announcement.
const SECTION_DEVICE_ANSWER: &core::ffi::CStr = c"format 8.4";
/// The section of the admission requests.
pub(super) const SECTION_REQUESTS: &core::ffi::CStr = c"format 8.5";
/// The section of copied keys.
pub(super) const SECTION_COPIED: &core::ffi::CStr = c"format 7.3";

/// What a repeated or later announcement of the device of an exchange is to that exchange.
pub(super) enum Repeated {
    /// The announcement that is answered already.
    Same,
    /// One of a later session, which replaces it.
    Later,
}

/// The refusal of a message that a check of bootstrapping refuses.
pub(super) fn refusal(
    refused: Refused,
    section: &'static core::ffi::CStr,
    location: &'static core::ffi::CStr,
) -> Refusal {
    match refused {
        Refused::Rule(rule) => Discard::new(rule, section, location).into(),
        Refused::Failed(failure) => failure.into(),
    }
}

/// The failure of a code that is not opened.
pub(super) const fn code_failure(refused: CodeRefusal, location: &'static core::ffi::CStr) -> Failure {
    match refused {
        CodeRefusal::Full => Failure::new(Status::Capacity, SECTION_FUNCTIONS, location),
        CodeRefusal::Repeated => Failure::new(Status::InvalidArgument, SECTION_FUNCTIONS, location),
    }
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The bootstrapping codes (format 8.1, `api.md` 7.2).

    /// Refuses a function of a host on a core that is none, or no longer hosts a group that goes on
    /// (`api.md` 7).
    pub(super) fn check_bootstraps(&self) -> Result<HostPart, Failure> {
        let part = HostPart::required(here!())?;
        let refuse = |status, location| Failure::new(status, SECTION_FUNCTIONS, location);
        self.check_serves()?;
        match self.phase {
            Phase::Started => {}
            Phase::Stopped(_) => return Err(refuse(Status::Stopped, here!())),
            _ => return Err(refuse(Status::WrongState, here!())),
        }
        if self.group.is_none() || !self.is_group_host() {
            return Err(refuse(Status::NotHost, here!()));
        }
        if self.is_closed() {
            return Err(refuse(Status::GroupClosed, here!()));
        }
        // A host that does not hold the whole group state has nothing to show a new device.
        if self.hosted.is_none() {
            return Err(refuse(Status::Capacity, here!()));
        }
        Ok(part)
    }

    /// Makes a bootstrapping code for one new device, that of the key reference `new_device` if it is
    /// given, open for `valid_seconds` seconds, and writes it into `out`
    /// (`cpb_core_issue_bootstrapping_code`). Gives its length and its number.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_NOT_HOST`, `CPB_STATUS_GROUP_CLOSED`, `CPB_STATUS_STOPPED` or
    ///   `CPB_STATUS_WRONG_STATE` on a core that bootstraps no device.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for no time, or a reference that is not Nh bytes.
    /// - `CPB_STATUS_BUFFER_TOO_SMALL` if `out` is too short; the error gives no length: see
    ///   [`Self::issued_code_length`].
    /// - `CPB_STATUS_CAPACITY` with as many open codes as the configuration allows.
    pub fn issue_bootstrapping_code(
        &mut self,
        now: u64,
        valid_seconds: u32,
        new_device: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(usize, u32), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.make_code(valid_seconds, new_device, out);
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    fn make_code(
        &mut self,
        valid_seconds: u32,
        new_device: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(usize, u32), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, location);
        let part = self.check_bootstraps()?;
        self.close_passed_codes();
        let (suite, crypto) = self.group_crypto()?;
        if valid_seconds == 0 || new_device.is_some_and(|device| device.len() != suite.lengths().hash) {
            return Err(invalid(here!()));
        }
        if !OpenCodes::has_room(self.code_table) {
            return Err(code_failure(CodeRefusal::Full, here!()));
        }
        // The room is checked before a random byte is drawn: a call that only learns the length takes none.
        let length = self.issued_code_length(new_device.is_some()).ok_or_else(|| internal(here!()))?;
        let place =
            out.get_mut(..length).ok_or_else(|| Failure::new(Status::BufferTooSmall, SECTION_ARGUMENTS, here!()))?;
        self.ready_random()?;
        let mut drawn = Zeroizing::new([0; CODE_SECRET_LENGTH]);
        self.random.fill(&mut *drawn).map_err(|not_ready| not_ready.failure(here!()))?;
        let secret = CodeSecret::new(&*drawn).ok_or_else(|| internal(here!()))?;
        let host = self.device_reference().ok_or_else(|| internal(here!()))?;
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        let names = CodeNames::ByHost { group, host: host.as_bytes(), new_device };
        let form = names.form();
        write_code(suite, &secret, &names, &mut SliceWriter::new(place)).map_err(|_| internal(here!()))?;
        let number = code_number(crypto, secret.as_bytes()).map_err(|_| internal(here!()))?;
        let new_device = new_device.and_then(KeyReference::new).unwrap_or(KeyReference::NONE);
        let opened = self.codes.open(
            self.code_table,
            NewCode { form, new_device, number, secret: OpenSecret::Long(secret), part },
            self.time,
            valid_seconds,
        );
        match opened {
            Ok(code_id) => {
                self.step(SECTION_CODES, here!());
                Ok((length, code_id))
            }
            Err(refused) => {
                zeroize::Zeroize::zeroize(place);
                Err(code_failure(refused, here!()))
            }
        }
    }

    /// The length of a bootstrapping code this host issues, one that names the new device if
    /// `names_device`; `None` without a group, and in a build without the host part.
    #[must_use]
    pub fn issued_code_length(&self, names_device: bool) -> Option<usize> {
        HostPart::OF_THIS_BUILD?;
        let (suite, _) = self.group_crypto().ok()?;
        let hash = suite.lengths().hash;
        let host = self.device_reference()?;
        let group = held_group(self.areas.group, self.group_records.group, &self.config).ok()?;
        let new_device = names_device.then(|| host.as_bytes().get(..hash)).flatten();
        let names = CodeNames::ByHost { group, host: host.as_bytes(), new_device };
        let mut counter = crate::codec::Counter::new();
        write_code(suite, &CodeSecret::new(&[0; CODE_SECRET_LENGTH])?, &names, &mut counter).ok()?;
        Some(counter.total())
    }

    /// Keeps the bootstrapping code `code`, which a new device issued, open for `valid_seconds` seconds
    /// (`cpb_core_accept_bootstrapping_code`). Gives its number.
    ///
    /// # Errors
    ///
    /// As [`Self::issue_bootstrapping_code`]; `CPB_STATUS_INVALID_ARGUMENT` also for bytes that are no
    /// bootstrapping code of a new device in the cipher suite of the group, for a code open
    /// already, or for one whose code number an admission request held has; `CPB_STATUS_CAPACITY` also for a
    /// code of a later minor version whose tail is longer than any may be.
    pub fn accept_bootstrapping_code(&mut self, now: u64, valid_seconds: u32, code: &[u8]) -> Result<u32, Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.keep_code(valid_seconds, code);
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    fn keep_code(&mut self, valid_seconds: u32, code: &[u8]) -> Result<u32, Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, location);
        let part = self.check_bootstraps()?;
        self.close_passed_codes();
        let (suite, crypto) = self.group_crypto()?;
        if valid_seconds == 0 {
            return Err(invalid(here!()));
        }
        let read = read_code(code, suite).map_err(|rule| code_refused(rule, here!()))?;
        let CodeNames::ByDevice { new_device } = read.names else {
            return Err(invalid(here!()).with_rule(Rule::BootstrappingCode));
        };
        let number = code_number(crypto, read.secret).map_err(|_| internal(here!()))?;
        if self.holds_request_with_number(number.as_bytes()) {
            return Err(invalid(here!()).with_rule(Rule::Once));
        }
        let new = NewCode {
            form: CodeForm::ByDevice,
            new_device: KeyReference::new(new_device).ok_or_else(|| internal(here!()))?,
            number,
            secret: OpenSecret::Long(CodeSecret::new(read.secret).ok_or_else(|| internal(here!()))?),
            part,
        };
        let code_id = self
            .codes
            .open(self.code_table, new, self.time, valid_seconds)
            .map_err(|refused| code_failure(refused, here!()))?;
        self.step(SECTION_CODES, here!());
        Ok(code_id)
    }

    /// Closes the open code `code_id` at once (`cpb_core_revoke_bootstrapping_code`): a bootstrapping begun
    /// with it and not ended ends as failed.
    ///
    /// # Errors
    ///
    /// As [`Self::issue_bootstrapping_code`]; `CPB_STATUS_INVALID_ARGUMENT` for a code that is not open.
    pub fn revoke_bootstrapping_code(&mut self, now: u64, code_id: u32) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.check_bootstraps().and_then(|_| {
                core.close_passed_codes();
                let slot = OpenCodes::by_id(core.code_table, code_id)
                    .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, here!()))?;
                core.close_code(slot, CodeCloseReason::Revoked);
                Ok(())
            });
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    /// Keeps `note` with the open code `code_id`, in place of the one kept before (`cpb_core_set_code_note`): the
    /// admission request made with the code holds it from its first record on. The core does not read it.
    ///
    /// # Errors
    ///
    /// As [`Self::issue_bootstrapping_code`]; `CPB_STATUS_INVALID_ARGUMENT` for a code that is not open, also for
    /// one that was used, and for a note longer than [`MAX_CODE_NOTE_LENGTH`](super::bootstrap_codes::MAX_CODE_NOTE_LENGTH).
    pub fn set_code_note(&mut self, code_id: u32, note: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.check_bootstraps().and_then(|_| {
                let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, location);
                let note = CodeNote::new(note).ok_or_else(|| invalid(here!()))?;
                if OpenCodes::set_note(core.code_table, code_id, note) { Ok(()) } else { Err(invalid(here!())) }
            });
            core.finish(result)
        })
    }

    /// Closes the open code of slot `slot` for `reason`: its secret and its exchange are erased.
    pub(super) fn close_code(&mut self, slot: usize, reason: CodeCloseReason) {
        let device = self.exchange(slot).map_or(KeyReference::NONE, |exchange| exchange.device);
        if OpenCodes::close(self.code_table, slot, reason, device) {
            self.forget_unrequested_peer(slot);
            self.end_exchange(slot);
            self.step(SECTION_CODES, here!());
        }
    }

    /// Closes every code whose time has passed (C.3, `bootstrapping_code_end`).
    pub(super) fn close_passed_codes(&mut self) {
        for _ in 0..self.code_table.len() {
            let Some(slot) = OpenCodes::passed(self.code_table, self.time) else { return };
            self.close_code(slot, CodeCloseReason::TimePassed);
        }
    }

    /// Closes every open code that this host issued, at the owner key update made on it: each names the
    /// Group of the epoch that has ended (format 8.1; C.3, host, `cpb_core_update_owner_key`).
    pub(super) fn close_codes_of_ended_epoch(&mut self) {
        for _ in 0..self.code_table.len() {
            let Some(slot) = OpenCodes::issued_by_host(self.code_table) else { return };
            self.close_code(slot, CodeCloseReason::OwnerKeyUpdated);
        }
    }

    /// Closes every open code for `reason`.
    pub(super) fn close_every_code(&mut self, reason: CodeCloseReason) {
        for slot in 0..self.code_table.len() {
            self.close_code(slot, reason);
        }
    }

    /// Reports `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` of the codes that closed, as the table of events has
    /// room: of every one of them when it has room for all.
    pub(super) fn report_closed_codes(&mut self) -> Result<(), Failure> {
        for _ in 0..self.code_table.len().saturating_mul(CODES_OF_A_SLOT) {
            if !self.events.has_room(self.event_table) {
                return Ok(());
            }
            let Some(closed) = OpenCodes::take_closed(self.code_table) else { return Ok(()) };
            self.report(Event::BootstrappingCodeClosed {
                device: closed.device,
                code_number: closed.code_number,
                code_id: closed.code_id,
                reason: closed.reason,
            })?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The answers of the host (format 8.2 to 8.4).

    /// Takes a new device announcement from `from`, whose whole message is `message` (format 8.2, 8.5; C.3,
    /// host, `new_device_announcement`): the host answers it once its signature is made.
    pub(super) fn take_new_device_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &NewDeviceAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        self.close_passed_codes();
        let (_, crypto) = self.group_crypto()?;
        // 1. The code number, the binder and the key the code names.
        let slot = OpenCodes::by_number(self.code_table, announcement.code_number)
            .ok_or_else(|| discard(Rule::BootstrappingCode, SECTION_NEW_DEVICE, here!()))?;
        let device = {
            let host = self.device_reference().ok_or_else(|| internal(here!()))?;
            let code = self.open_code(slot, &host)?;
            check_new_device(crypto, &code, announcement)
                .map_err(|refused| refusal(refused, SECTION_NEW_DEVICE, here!()))?
        };
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        // 2. What only the host knows.
        self.check_takes_new_device(device, Some(slot), SECTION_NEW_DEVICE)?;
        // 3. A bootstrapping begun with the code: the same announcement again, or one of a later session
        // of the same device.
        let session = self.reference(label::SESSION_REFERENCE, announcement.session_key)?;
        let hash = AnnouncementHash::of(crypto, message)?;
        match self.repeated(slot, device, session, announcement.boot_count) {
            Err(rule) => return Err(discard(rule, SECTION_NEW_DEVICE, here!())),
            Ok(Some(Repeated::Same)) if self.is_answered(slot, &hash) => return self.answer_again(slot, from, device),
            Ok(Some(Repeated::Same)) => return Err(discard(Rule::Once, SECTION_NEW_DEVICE, here!())),
            Ok(Some(Repeated::Later) | None) => {}
        }
        // 4. The signature.
        {
            let host = self.device_reference().ok_or_else(|| internal(here!()))?;
            let code = self.open_code(slot, &host)?;
            check_new_device_signature(crypto, &code.names, announcement, message)
                .map_err(|refused| refusal(refused, SECTION_NEW_DEVICE, here!()))?;
        }
        self.forget_unrequested_peer(slot);
        self.end_abandoned_exchanges(slot);
        let other = OtherSide {
            device,
            device_key: announcement.device_key,
            session,
            session_key: announcement.session_key,
            boot_count: announcement.boot_count,
            code_number: KeyReference::new(announcement.code_number).ok_or_else(|| internal(here!()))?,
            address: *from,
        };
        if !self.begin_exchange(slot, &other)? {
            return Err(Self::session_key_refused(device));
        }
        self.exchange_mut(slot).ok_or_else(|| internal(here!()))?.announcement = Some(hash);
        self.step(SECTION_NEW_DEVICE, here!());
        Ok(())
    }

    /// Checks what only the host knows of the new device `device`, whose announcement `section` describes and
    /// whose exchange takes slot `taken` if that is known.
    ///
    /// # Errors
    ///
    /// - `CPB_CHECK_EPOCH` after an owner key update and before the first group state of the epoch: the host
    ///   has nothing to show a new device, since the group state of the epoch before is not signed over the
    ///   Group of its answer (format 9.9). The code stays open.
    /// - `CPB_CHECK_CAPACITY` if its admission requests, with those the exchanges that go on may lead to, are
    ///   as many as its build allows.
    /// - `CPB_CHECK_COPIED_KEY` if it keeps the key as copied.
    /// - `CPB_CHECK_BOOTSTRAPPING_CODE` if its group state names the key, whose device is no new one.
    pub(super) fn check_takes_new_device(
        &self,
        device: KeyReference,
        taken: Option<usize>,
        section: &'static core::ffi::CStr,
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        if self.group.is_some_and(|held| held.state_epoch != held.epoch) {
            return Err(discard(Rule::Epoch, section, here!()));
        }
        if !self.has_room_for_request(device, taken) {
            return Err(discard(Rule::Capacity, SECTION_REQUESTS, here!()));
        }
        if self.is_copied(device) {
            return Err(discard(Rule::CopiedKey, SECTION_COPIED, here!()));
        }
        if self.hosted_line_of(device.as_bytes()).is_some() {
            return Err(discard(Rule::BootstrappingCode, section, here!()));
        }
        Ok(())
    }

    /// The open code of slot `slot` as it was read or written; `host` is the own key reference.
    fn open_code<'c>(&'c self, slot: usize, host: &'c KeyReference) -> Result<ReadCode<'c>, Failure> {
        let code = OpenCodes::get(self.code_table, slot).ok_or_else(|| internal(here!()))?;
        let names = match (code.form(), code.new_device()) {
            (CodeForm::ByDevice, Some(new_device)) => CodeNames::ByDevice { new_device },
            (CodeForm::ByDevice, None) | (CodeForm::Short, _) => return Err(internal(here!())),
            (CodeForm::ByHost | CodeForm::ByHostNamed, new_device) => CodeNames::ByHost {
                group: held_group(self.areas.group, self.group_records.group, &self.config)?,
                host: host.as_bytes(),
                new_device,
            },
        };
        let secret = code.secret().ok_or_else(|| internal(here!()))?;
        Ok(ReadCode { secret: secret.as_bytes(), names })
    }

    /// What an announcement of `device` with `session` and `boot_count` is to the exchange of slot `slot`;
    /// `None` if there is none it belongs to and it may begin one.
    pub(super) fn repeated(
        &self,
        slot: usize,
        device: KeyReference,
        session: KeyReference,
        boot_count: Number,
    ) -> Result<Option<Repeated>, Rule> {
        let Some(exchange) = self.exchange(slot) else { return Ok(None) };
        if exchange.device != device {
            // A code is for one device: once one has shown with its answer that it is the device of the
            // exchange, no other takes its place.
            return if exchange.keys.is_some() { Err(Rule::BootstrappingCode) } else { Ok(None) };
        }
        match boot_count.cmp(&exchange.boot_count) {
            core::cmp::Ordering::Equal if exchange.session == session => Ok(Some(Repeated::Same)),
            core::cmp::Ordering::Greater => Ok(Some(Repeated::Later)),
            core::cmp::Ordering::Equal | core::cmp::Ordering::Less => Err(Rule::Session),
        }
    }

    /// Whether the exchange of slot `slot` answers the announcement whose hash is `hash`. The signature of
    /// that one was checked, and is not checked again: one with another signature is not the same.
    pub(super) fn is_answered(&self, slot: usize, hash: &AnnouncementHash) -> bool {
        self.exchange(slot).and_then(|exchange| exchange.announcement.as_ref()) == Some(hash)
    }

    /// Answers the announcement of slot `slot` that came again with the same bytes, as long as the new
    /// device did not answer.
    fn answer_again(&mut self, slot: usize, from: &TransportAddress, device: KeyReference) -> Result<(), Refusal> {
        let once = Discard::new(Rule::Once, SECTION_NEW_DEVICE, here!()).of(device);
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        if exchange.keys.is_some() || exchange.answer != (OwnAnswer::Signed { queued: false }) {
            return Err(once.into());
        }
        exchange.address = *from;
        exchange.answer = OwnAnswer::Signed { queued: true };
        self.step(SECTION_NEW_DEVICE, here!());
        Ok(())
    }

    /// Takes a bootstrap device announcement from `from`, whose whole message is `message` (format 8.4; C.3,
    /// host, `bootstrap_device_announcement`): the host derives the keys and owes the bootstrap packet.
    pub(super) fn take_bootstrap_device_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &BootstrapDeviceAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        self.close_passed_codes();
        let device = KeyReference::new(announcement.device).unwrap_or(KeyReference::NONE);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let (suite, crypto) = self.group_crypto()?;
        let slot = OpenCodes::by_number(self.code_table, announcement.code_number)
            .ok_or_else(|| discard(Rule::BootstrappingCode, SECTION_DEVICE_ANSWER, here!()))?;
        if self.is_copied(device) {
            return Err(discard(Rule::CopiedKey, SECTION_COPIED, here!()));
        }
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let exchange = self
            .exchange(slot)
            .filter(|exchange| matches!(exchange.answer, OwnAnswer::Signed { .. }))
            .ok_or_else(|| discard(Rule::BootstrappingCode, SECTION_DEVICE_ANSWER, here!()))?;
        // An answer was signed in a session, and the end of that session ended the exchange.
        let own_session = self.session.ok_or_else(|| internal(here!()))?;
        let bytes = exchange_view(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        let answered = AnsweredDevice {
            code_number: exchange.code_number.as_bytes(),
            device: exchange.device.as_bytes(),
            device_key: bytes.device_key,
            session_key: bytes.session_key,
            boot_count: exchange.boot_count,
        };
        let side = ExchangeSide {
            device: own.as_bytes(),
            session: own_session.reference.as_bytes(),
            boot_count: own_session.boot_count,
        };
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        check_device_answer(crypto, &group, &answered, &side, announcement, message)
            .map_err(|refused| refusal(refused, SECTION_DEVICE_ANSWER, here!()))?;
        // One for each announcement answered. The same one again tells that the bootstrap packet did not
        // come: it is sent once more.
        if exchange.keys.is_some() {
            let same = self.reference(label::ENCAPSULATION_REFERENCE, announcement.encapsulation)?
                == exchange.their_encapsulation;
            if let Some(exchange) = self.exchange_mut(slot).filter(|exchange| same && exchange.packet_taken.is_none()) {
                exchange.packet = OwnPacket::Owed;
                exchange.address = *from;
            }
            return Err(discard(Rule::Once, SECTION_DEVICE_ANSWER, here!()));
        }
        let secret = {
            let code = OpenCodes::get(self.code_table, slot).and_then(|code| code.secret());
            code.and_then(|secret| CodeSecret::new(secret.as_bytes())).ok_or_else(|| internal(here!()))?
        };
        if !self.take_encapsulation(slot, announcement.encapsulation)? {
            return Err(discard(Rule::Decapsulation, c"format 4.9", here!()));
        }
        self.derive_exchange_keys(slot, secret.as_bytes())?;
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        exchange.packet = OwnPacket::Owed;
        exchange.address = *from;
        self.step(SECTION_DEVICE_ANSWER, here!());
        Ok(())
    }

    /// Writes the bootstrap packet of the exchange of slot `slot` into the area of messages lent: the
    /// group state the host holds and its line (format 9.9). Gives its length; `None` if the key may
    /// seal no further packet.
    pub(super) fn write_bootstrap_packet(&mut self, slot: usize) -> Result<Option<usize>, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let hosted = self.hosted.ok_or_else(|| internal(here!()))?;
        let record = self.areas.full_group_state.get(..hosted.record_length).ok_or_else(|| internal(here!()))?;
        let (_, full, _) = super::host::decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
        let mut path: LinePath = [0; LONGEST_PATH];
        let own = proven_line_at(crypto, &full, held.host, &mut path)?;
        let content = PacketContent::Bootstrap(BootstrapPacketContent {
            group_state: full.group_state,
            host_line: own.line,
            host_line_proof: own.proof,
        });
        let keys =
            self.exchange_table.get_mut(slot).and_then(ExchangeSlot::keys_mut).ok_or_else(|| internal(here!()))?;
        seal_into(crypto, suite, keys, &content, self.areas.message_out)
            .map_err(|_| Failure::new(Status::Internal, SECTION_BOOTSTRAPPING, here!()))
    }
}
