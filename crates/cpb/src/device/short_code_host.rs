// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host does with a short bootstrapping code (format 8.6; `api.md` 7.3; C.3, rows of the host).
//!
//! | Step | SPAKE2+ | SESPAKE |
//! | --- | --- | --- |
//! | `cpb_core_enter_short_code` | keeps the digits until their time | the same |
//! | `ShortCodeAnnouncement` | makes its keys of the code and its share, signs and sends a `ShortCodeHostAnnouncement` | the same |
//! | `ShortCodeDeviceAnnouncement` | checks `confirmV`, derives the keys, sends `confirmP` and the bootstrap packet; a failed check is counted | raises both counts and sends `MAC_A` |
//! | `ShortCodeDeviceConfirmation` | discards it | checks the signature and `MAC_B`, lowers the counts, derives the keys and sends the bootstrap packet; a failed check stays counted |
//!
//! From the bootstrap acknowledgement on it goes as with any code (see [`super::bootstrap_host`]).
//!
//! A `ShortCodeAnnouncement` names no code, and any device can send one. So the host answers it with the
//! open short code that no other device is trying: that with the fewest failed attempts, then the first
//! typed. A device whose attempt failed so comes to the next code when it announces itself again. An
//! exchange holds its code as long as its new device goes on with it: another device takes it only once
//! nothing came for [`ABANDONED_AFTER`], the longest time after which a new device repeats a message. That
//! also bounds how often a stranger makes the host run PBKDF2.
//!
//! With SESPAKE the host may never learn how an attempt ended. The counts then stay raised, and a code whose
//! counts are at a limit so closes with the next `ShortCodeDeviceAnnouncement`, before another `MAC_A` is made
//! (RFC 8133, Section 4.3, Step 2).

use super::Core;
use super::bootstrap_checks::{ExchangeSide, key_reference};
use super::bootstrap_codes::{CodeCloseReason, CodeForm, NewCode, OpenCodes, OpenSecret, code_number};
use super::bootstrap_device::{FIRST_REPEAT_INTERVAL, LONGEST_REPEAT_INTERVAL};
use super::bootstrap_exchange::{AnnouncementHash, OtherSide, OwnAnswer, OwnPacket, exchange_view, internal};
use super::bootstrap_host::{Repeated, SECTION_REQUESTS, code_failure, refusal};
use super::failure::{Failure, SECTION_ARGUMENTS, here};
use super::log::KeyReference;
use super::names::Rule;
use super::receive::{Discard, Refusal};
use super::session::held_group;
use super::short_code_exchange::{
    AnnouncedDevice, Confirmation, ShortCodeExchange, ShortCodeStep, check_addressee, check_announcement_signature,
    check_device_announcement, check_signature,
};
use super::short_code_records::{ShortCodeDigits, ShortCodeFailures, counts_in_a_row};
use super::transmit::{Destination, Lending, TransportAddress};
use crate::codec::{
    AnyMessage, OWN_MINOR_VERSION, ShortCodeAnnouncement, ShortCodeConfirmation, ShortCodeContext,
    ShortCodeDeviceAnnouncement, ShortCodeDeviceConfirmation, SliceWriter, label,
};
use crate::crypto::CryptoError;
use crate::crypto::short_code::{ShortCodeKeys, ShortCodeTranscript};
use crate::status::Status;

/// The section of the short bootstrapping code.
pub(super) const SECTION_SHORT_CODE: &core::ffi::CStr = c"format 8.6";
/// The section of the functions of the short bootstrapping code.
pub(super) const SECTION_SHORT_CODE_FUNCTIONS: &core::ffi::CStr = c"api 7.3";
/// The section of copied keys.
const SECTION_COPIED: &core::ffi::CStr = c"format 7.3";
/// The section of encapsulation.
const SECTION_ENCAPSULATION: &core::ffi::CStr = c"format 4.9";

/// The time after which an exchange whose new device sent nothing more is no longer in progress, in
/// milliseconds: a new device that waits for an answer repeats its message at least that often.
pub(super) const ABANDONED_AFTER: u64 = LONGEST_REPEAT_INTERVAL;

/// How often a side draws the random bytes of its share anew when the share is the point at infinity, whose
/// probability is about 2^-256 each time.
pub(super) const SHARE_ATTEMPTS: usize = 2;

/// What the announcement of a new device is to the open short codes.
struct FoundCode {
    /// The slot of the code, and of its exchange.
    slot: usize,
    /// Whether it is of the session, the salt and the iterations of the announcement that is answered there
    /// already, which no device answered yet: only the same bytes are answered again.
    answered: bool,
    /// The slot of another code, with which an attempt of the device failed.
    failed: Option<usize>,
}

/// Whether a check of a short code failed, or a message that is none of the exchange came.
enum TagCheck {
    /// The tag verified.
    Verified,
    /// The attempt failed (format 8.6).
    Failed,
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The code a person types (`api.md` 7.3).

    /// Takes the digits `typed` of a short bootstrapping code that a person typed, for one bootstrapping
    /// within `valid_seconds` seconds (`cpb_core_enter_short_code`). Gives the number of the code, by which
    /// [`Self::revoke_bootstrapping_code`] closes it.
    ///
    /// # Errors
    ///
    /// - The errors of [`Self::issue_bootstrapping_code`] on a core that bootstraps no device or has no room.
    /// - `CPB_STATUS_NOT_IN_SUITE` in a suite without short codes.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for no time, digits that are no code of the suite, or a code open
    ///   already.
    pub fn enter_short_code(&mut self, now: u64, valid_seconds: u32, typed: &[u8]) -> Result<u32, Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.keep_short_code(valid_seconds, typed);
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    fn keep_short_code(&mut self, valid_seconds: u32, typed: &[u8]) -> Result<u32, Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, location);
        let part = self.check_bootstraps()?;
        self.close_passed_codes();
        let (suite, _) = self.group_crypto()?;
        let count = suite
            .lengths()
            .short_code_digits
            .ok_or_else(|| Failure::new(Status::NotInSuite, SECTION_SHORT_CODE_FUNCTIONS, here!()))?;
        if valid_seconds == 0 {
            return Err(invalid(here!()));
        }
        let digits = ShortCodeDigits::new(typed, count).ok_or_else(|| invalid(here!()).with_rule(Rule::ShortCode))?;
        let new = NewCode {
            form: CodeForm::Short,
            new_device: KeyReference::NONE,
            number: KeyReference::NONE,
            secret: OpenSecret::Short { digits, failures: ShortCodeFailures::default() },
            part,
        };
        let code_id = self
            .codes
            .open(self.code_table, new, self.time, valid_seconds)
            .map_err(|refused| code_failure(refused, here!()))?;
        self.step(SECTION_SHORT_CODE, here!());
        Ok(code_id)
    }

    // ---------------------------------------------------------------------------------------
    // The announcement of a new device (format 8.6).

    /// Takes a short code announcement from `from`, whose whole message is `message` (C.3, host,
    /// `short_code_announcement`): the host answers it once its signature is made.
    pub(super) fn take_short_code_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &ShortCodeAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        self.close_passed_codes();
        let (_, crypto) = self.group_crypto()?;
        if OpenCodes::short_codes(self.code_table).next().is_none() {
            return Err(Discard::new(Rule::BootstrappingCode, SECTION_SHORT_CODE, here!()).into());
        }
        let device = key_reference(crypto, announcement.device_key)?;
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SHORT_CODE, location).of(device));
        self.check_takes_new_device(device, None, SECTION_SHORT_CODE)?;
        let session = self.reference(label::SESSION_REFERENCE, announcement.session_key)?;
        let hash = AnnouncementHash::of(crypto, message)?;
        let found = self.find_short_code(device, session, announcement).map_err(|rule| discard(rule, here!()))?;
        if !self.has_room_for_request(device, Some(found.slot)) {
            return Err(Discard::new(Rule::Capacity, SECTION_REQUESTS, here!()).of(device).into());
        }
        if found.answered {
            if !self.is_answered(found.slot, &hash) {
                return Err(discard(Rule::Once, here!()));
            }
            return self.answer_short_code_again(found.slot, from, device);
        }
        check_announcement_signature(crypto, announcement, message)
            .map_err(|refused| refusal(refused, SECTION_SHORT_CODE, here!()))?;
        // The new device chooses the salt, and with it the code number: one that an admission request held
        // has would give the host two requests of one number.
        let number = code_number(crypto, announcement.pbkdf_salt).map_err(|_| internal(here!()))?;
        if self.holds_request_with_number(number.as_bytes()) {
            return Err(discard(Rule::Once, here!()));
        }
        // The exchange needs random values: nothing changes before one can be made (`api.md` 2.5).
        self.require_stored_seed()?;
        if let Some(failed) = found.failed {
            self.end_exchange(failed);
        }
        let other = OtherSide {
            device,
            device_key: announcement.device_key,
            session,
            session_key: announcement.session_key,
            boot_count: announcement.boot_count,
            code_number: number,
            address: *from,
        };
        let short = self.short_code_exchange_of(found.slot, device, announcement)?;
        self.forget_unrequested_peer(found.slot);
        self.end_abandoned_exchanges(found.slot);
        if !self.begin_exchange(found.slot, &other)? {
            return Err(Self::session_key_refused(device));
        }
        let exchange = self.exchange_mut(found.slot).ok_or_else(|| internal(here!()))?;
        exchange.announcement = Some(hash);
        exchange.short = Some(short);
        OpenCodes::set_short_number(self.code_table, found.slot, number);
        self.step(SECTION_SHORT_CODE, here!());
        Ok(())
    }

    /// The failed attempts with the short code of slot `slot`.
    fn short_code_failures(&self, slot: usize) -> ShortCodeFailures {
        OpenCodes::get(self.code_table, slot)
            .and_then(|code| code.short())
            .map(|(_, counts)| counts)
            .unwrap_or_default()
    }

    /// The code the host answers `announcement` of `device` and `session` with.
    ///
    /// # Errors
    ///
    /// `CPB_CHECK_SESSION` for an earlier session; `CPB_CHECK_ONCE` while an exchange that goes on takes no
    /// other announcement.
    fn find_short_code(
        &self,
        device: KeyReference,
        session: KeyReference,
        announcement: &ShortCodeAnnouncement<'_>,
    ) -> Result<FoundCode, Rule> {
        let quiet = |short: &ShortCodeExchange| self.time.saturating_sub(short.last_taken);
        let own = OpenCodes::short_codes(self.code_table)
            .find_map(|(slot, _, _)| self.exchange(slot).filter(|exchange| exchange.device == device).map(|_| slot));
        if let Some(slot) = own {
            let repeated = self.repeated(slot, device, session, announcement.boot_count)?;
            let short = self.exchange(slot).and_then(|exchange| exchange.short.as_ref()).ok_or(Rule::Once)?;
            let same_code = short.is_of(announcement.pbkdf_salt, announcement.pbkdf_iterations);
            let same_session = matches!(repeated, Some(Repeated::Same));
            if same_code && same_session && short.step == ShortCodeStep::Shares {
                return Ok(FoundCode { slot, answered: true, failed: None });
            }
            // A new device whose attempt failed announces itself again in the same session; one whose
            // attempt goes on repeats another message.
            let needed = match short.step {
                _ if !same_code => ABANDONED_AFTER,
                _ if !same_session => 0,
                ShortCodeStep::Verified => ABANDONED_AFTER,
                ShortCodeStep::Shares | ShortCodeStep::DeviceConfirmation => FIRST_REPEAT_INTERVAL,
            };
            if quiet(short) < needed {
                return Err(Rule::Once);
            }
            // The tag of the host did not verify at the new device: another code may be the right one.
            let failed = short.step == ShortCodeStep::DeviceConfirmation;
            let slot = if failed { self.free_short_code(Some(slot)).unwrap_or(slot) } else { slot };
            return Ok(FoundCode { slot, answered: false, failed: own.filter(|own| *own != slot) });
        }
        let slot = self.free_short_code(None).ok_or(Rule::Once)?;
        Ok(FoundCode { slot, answered: false, failed: None })
    }

    /// The slot of the short code to try next: of those that no device is trying, and that of slot `own`,
    /// the one with the fewest failed attempts, then the first typed.
    fn free_short_code(&self, own: Option<usize>) -> Option<usize> {
        let free = |slot: usize| self.exchange(slot).is_none() || self.is_abandoned(slot);
        OpenCodes::short_codes(self.code_table)
            .filter(|(slot, _, _)| own == Some(*slot) || free(*slot))
            .min_by_key(|(_, code, counts)| (counts.failures, code.code_id()))
            .map(|(slot, _, _)| slot)
    }

    /// Whether the exchange of slot `slot` is one with a short code whose new device has been silent for
    /// [`ABANDONED_AFTER`]. One that showed that it knows the code is the device of the code, however long it
    /// is silent.
    pub(super) fn is_abandoned(&self, slot: usize) -> bool {
        let exchange = self.exchange(slot).filter(|exchange| exchange.keys.is_none());
        exchange
            .and_then(|exchange| exchange.short.as_ref())
            .is_some_and(|short| self.time.saturating_sub(short.last_taken) >= ABANDONED_AFTER)
    }

    /// Answers the short code announcement of slot `slot` that came again with the same bytes.
    fn answer_short_code_again(
        &mut self,
        slot: usize,
        from: &TransportAddress,
        device: KeyReference,
    ) -> Result<(), Refusal> {
        let now = self.time;
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        if exchange.answer != (OwnAnswer::Signed { queued: false }) {
            return Err(Discard::new(Rule::Once, SECTION_SHORT_CODE, here!()).of(device).into());
        }
        exchange.address = *from;
        exchange.answer = OwnAnswer::Signed { queued: true };
        if let Some(short) = exchange.short.as_mut() {
            short.last_taken = now;
        }
        self.step(SECTION_SHORT_CODE, here!());
        Ok(())
    }

    /// The own share and what it is made from, for the exchange with `device` that begins in slot `slot`.
    /// What the code gives is taken over from the exchange before if that had the same salt: PBKDF2 runs
    /// once for a device and its salt.
    fn short_code_exchange_of(
        &mut self,
        slot: usize,
        device: KeyReference,
        announcement: &ShortCodeAnnouncement<'_>,
    ) -> Result<ShortCodeExchange, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let short_code = crypto.short_code().ok_or_else(|| internal(here!()))?;
        let share = suite.lengths().short_code_element.ok_or_else(|| internal(here!()))?;
        let (salt, iterations) = (announcement.pbkdf_salt, announcement.pbkdf_iterations);
        let mut short = ShortCodeExchange::new(salt, iterations, share, self.time).ok_or_else(|| internal(here!()))?;
        let lengths = short_code.lengths();
        let before = self
            .exchange(slot)
            .filter(|exchange| exchange.device == device)
            .and_then(|exchange| exchange.short.as_ref())
            .filter(|before| before.is_of(salt, iterations) && !before.code_keys.as_bytes().is_empty());
        if let Some(before) = before {
            short.code_keys.copy_from(&before.code_keys);
        } else {
            let (digits, _) =
                OpenCodes::get(self.code_table, slot).and_then(|code| code.short()).ok_or_else(|| internal(here!()))?;
            let iterations = core::num::NonZeroU32::new(iterations).ok_or_else(|| internal(here!()))?;
            let code_keys = short.code_keys.of_length(lengths.code_keys).ok_or_else(|| internal(here!()))?;
            short_code.code_keys(digits.as_bytes(), salt, iterations, code_keys).map_err(|_| internal(here!()))?;
        }
        for _ in 0..SHARE_ATTEMPTS {
            let share_secret = short.share_secret.of_length(lengths.share_secret).ok_or_else(|| internal(here!()))?;
            self.random.fill(share_secret).map_err(|not_ready| not_ready.failure(here!()))?;
            match short_code.host_share(short.code_keys.as_bytes(), share_secret, short.share_p.as_mut_bytes()) {
                Ok(()) => return Ok(short),
                Err(CryptoError::NotAKey) => {}
                Err(_) => return Err(internal(here!())),
            }
        }
        Err(internal(here!()))
    }

    // ---------------------------------------------------------------------------------------
    // The device's share and tag (format 8.6).

    /// Takes a short code device announcement from `from`, whose whole message is `message` (C.3, host,
    /// `short_code_device_announcement`).
    pub(super) fn take_short_code_device_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &ShortCodeDeviceAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        self.close_passed_codes();
        let device = KeyReference::new(announcement.device).unwrap_or(KeyReference::NONE);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let answers = |slot: &usize| {
            self.exchange(*slot).is_some_and(|exchange| {
                exchange.short.is_some()
                    && exchange.device == device
                    && matches!(exchange.answer, OwnAnswer::Signed { .. })
            })
        };
        let slot = self
            .exchange_slots()
            .find(answers)
            .ok_or_else(|| discard(Rule::BootstrappingCode, SECTION_SHORT_CODE, here!()))?;
        if self.is_copied(device) {
            return Err(discard(Rule::CopiedKey, SECTION_COPIED, here!()));
        }
        self.check_short_code_answer(slot, announcement, message)?;
        // One for each announcement answered. The same one again tells that the confirmation, or the
        // bootstrap packet after it, did not come.
        let step = self.short_code_step(slot).ok_or_else(|| internal(here!()))?;
        if step != ShortCodeStep::Shares {
            self.confirm_short_code_again(slot, from, announcement.encapsulation)?;
            return Err(discard(Rule::Once, SECTION_SHORT_CODE, here!()));
        }
        if !self.take_encapsulation(slot, announcement.encapsulation)? {
            return Err(discard(Rule::Decapsulation, SECTION_ENCAPSULATION, here!()));
        }
        // An attempt that raised the counts to a limit, and whose end the host did not see, was the last with
        // the code.
        if self.short_code_failures(slot).at_limit() {
            self.close_code(slot, CodeCloseReason::FailedChecks);
            return Err(discard(Rule::BootstrappingCode, SECTION_SHORT_CODE, here!()));
        }
        let (suite, _) = self.group_crypto()?;
        self.note_short_code_message(slot, from)?;
        let raises_first = counts_in_a_row(suite);
        if raises_first {
            self.count_short_code_failure(slot, suite);
        }
        let checked = self.check_share_of_device(slot, announcement)?;
        match checked {
            TagCheck::Verified => {
                let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
                let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
                short.confirmation = Confirmation::Owed;
                if raises_first {
                    short.step = ShortCodeStep::DeviceConfirmation;
                } else {
                    short.step = ShortCodeStep::Verified;
                    exchange.packet = OwnPacket::Owed;
                }
                self.step(SECTION_SHORT_CODE, here!());
                Ok(())
            }
            TagCheck::Failed => {
                if !raises_first {
                    self.count_short_code_failure(slot, suite);
                }
                self.end_failed_attempt(slot);
                Err(discard(Rule::ShortCode, SECTION_SHORT_CODE, here!()))
            }
        }
    }

    /// Checks the fields and the signature of `announcement`, whose whole message is `message`, for the
    /// exchange of slot `slot`.
    fn check_short_code_answer(
        &self,
        slot: usize,
        announcement: &ShortCodeDeviceAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        let (suite, crypto) = self.group_crypto()?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let own_session = self.session.ok_or_else(|| internal(here!()))?;
        let exchange = self.exchange(slot).ok_or_else(|| internal(here!()))?;
        let bytes = exchange_view(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        let announced = AnnouncedDevice {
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
        check_device_announcement(crypto, &group, &announced, &side, announcement, message)
            .map_err(|refused| refusal(refused, SECTION_SHORT_CODE, here!()))
    }

    /// How far the exchange with a short code of slot `slot` came.
    fn short_code_step(&self, slot: usize) -> Option<ShortCodeStep> {
        Some(self.exchange(slot)?.short.as_ref()?.step)
    }

    /// Notes a message that the new device of slot `slot` signed, from `from`: its exchange goes on.
    fn note_short_code_message(&mut self, slot: usize, from: &TransportAddress) -> Result<(), Failure> {
        let now = self.time;
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        exchange.address = *from;
        exchange.short.as_mut().ok_or_else(|| internal(here!()))?.last_taken = now;
        Ok(())
    }

    /// Sends the confirmation of slot `slot` again, and the bootstrap packet if it was sent, when its new
    /// device repeats the announcement with `encapsulation`.
    fn confirm_short_code_again(
        &mut self,
        slot: usize,
        from: &TransportAddress,
        encapsulation: &[u8],
    ) -> Result<(), Failure> {
        let same = self.reference(label::ENCAPSULATION_REFERENCE, encapsulation)?;
        let Some(exchange) = self
            .exchange(slot)
            .filter(|exchange| exchange.their_encapsulation == same && exchange.packet_taken.is_none())
        else {
            return Ok(());
        };
        let sent = exchange.packet == OwnPacket::Sent;
        self.note_short_code_message(slot, from)?;
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        // With SESPAKE the tag of the host goes once that of the new device verified.
        if let Some(short) = exchange.short.as_mut().filter(|short| short.keys.is_some()) {
            short.confirmation = Confirmation::Owed;
        }
        if sent {
            exchange.packet = OwnPacket::Owed;
        }
        Ok(())
    }

    /// Makes the tags and the shared key of the exchange of slot `slot` with the share of the new device,
    /// and with SPAKE2+ checks its tag, `confirmV`, and derives the keys (format 8.6, 10.2). A share that is
    /// refused is a failed attempt.
    fn check_share_of_device(
        &mut self,
        slot: usize,
        announcement: &ShortCodeDeviceAnnouncement<'_>,
    ) -> Result<TagCheck, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let short_code = crypto.short_code().ok_or_else(|| internal(here!()))?;
        let host = self.device_reference().ok_or_else(|| internal(here!()))?;
        let context_length = self.write_short_code_context()?;
        let context = self.areas.signature_content.get(..context_length).ok_or_else(|| internal(here!()))?;
        let exchange = self.exchange(slot).ok_or_else(|| internal(here!()))?;
        let short = exchange.short.as_ref().ok_or_else(|| internal(here!()))?;
        let transcript = ShortCodeTranscript {
            context,
            host: host.as_bytes(),
            new_device: exchange.device.as_bytes(),
            salt: short.salt.as_bytes(),
            share_p: short.share_p.as_bytes(),
        };
        let made = short_code.host_keys(
            short.code_keys.as_bytes(),
            short.share_secret.as_bytes(),
            &transcript,
            announcement.share_v,
        );
        let mut keys = match made {
            Ok(keys) => keys,
            Err(CryptoError::Encoding) => return Ok(TagCheck::Failed),
            Err(_) => return Err(internal(here!())),
        };
        let checked = if counts_in_a_row(suite) {
            TagCheck::Verified
        } else {
            self.take_tag_of_device(slot, &mut keys, announcement.confirm_v)?
        };
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
        short.share_secret.erase();
        short.keys = Some(keys);
        Ok(checked)
    }

    /// Checks the tag `tag` of the new device of slot `slot` and derives the keys of the exchange with the
    /// shared key if it verifies. That key and what the host made of the code are erased then.
    fn take_tag_of_device(&mut self, slot: usize, keys: &mut ShortCodeKeys, tag: &[u8]) -> Result<TagCheck, Failure> {
        let Ok(shared_key) = keys.check_new_device_tag(tag) else { return Ok(TagCheck::Failed) };
        self.derive_exchange_keys(slot, shared_key)?;
        keys.erase_shared_key();
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        exchange.short.as_mut().ok_or_else(|| internal(here!()))?.code_keys.erase();
        Ok(TagCheck::Verified)
    }

    /// Writes the `ShortCodeContext` of the Group of the exchange, the transcript context of SPAKE2+ and
    /// `ID_ALG` of SESPAKE (format 8.6), into the area of content to sign, which each request writes anew;
    /// returns its length.
    pub(super) fn write_short_code_context(&mut self) -> Result<usize, Failure> {
        let (cipher_suite, _) = self.group_crypto()?;
        let areas = &mut self.areas;
        let group = if self.group.is_some() {
            held_group(areas.group, self.group_records.group, &self.config)?
        } else {
            held_group(areas.next_group, self.group_records.next_group, &self.config)?
        };
        let mut writer = SliceWriter::new(areas.signature_content);
        ShortCodeContext { cipher_suite, group }.write(&mut writer).map_err(|_| internal(here!()))?;
        Ok(writer.written())
    }

    /// Counts a failed attempt with the short code of slot `slot`.
    fn count_short_code_failure(&mut self, slot: usize, suite: crate::codec::CipherSuite) {
        let raised = self.short_code_failures(slot).raised(suite);
        OpenCodes::set_failures(self.code_table, slot, raised);
    }

    /// Ends the exchange of slot `slot`, whose attempt failed and is counted: the code closes once it failed
    /// as often as it may.
    fn end_failed_attempt(&mut self, slot: usize) {
        if self.short_code_failures(slot).at_limit() {
            self.close_code(slot, CodeCloseReason::FailedChecks);
        } else {
            self.end_exchange(slot);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The device's confirmation of SESPAKE (format 8.6).

    /// Takes a short code device confirmation from `from`, whose whole message is `message` (C.3, host,
    /// `short_code_device_confirmation`). It names no device: it is of the exchange whose device signed it.
    /// A signature that none of these made is a failed check of the exchange whose device sends from the same
    /// address, and of no other: anyone can send such a message.
    pub(super) fn take_short_code_device_confirmation(
        &mut self,
        from: &TransportAddress,
        confirmation: &ShortCodeDeviceConfirmation<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        self.close_passed_codes();
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SHORT_CODE, location));
        let (suite, crypto) = self.group_crypto()?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        // A host whose session is not stored has none a confirmation could be for.
        let own_session = self.session.ok_or_else(|| discard(Rule::Addressee, here!()))?;
        let side = ExchangeSide {
            device: own.as_bytes(),
            session: own_session.reference.as_bytes(),
            boot_count: own_session.boot_count,
        };
        check_addressee(&side, confirmation.addressee, confirmation.addressee_session)
            .map_err(|refused| refusal(refused, SECTION_SHORT_CODE, here!()))?;
        let mut signer = None;
        for slot in self.exchange_slots() {
            if !matches!(self.short_code_step(slot), Some(ShortCodeStep::DeviceConfirmation | ShortCodeStep::Verified))
            {
                continue;
            }
            let bytes = exchange_view(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
            let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
            if check_signature(crypto, bytes.device_key, &group, message).is_ok() {
                signer = Some(slot);
                break;
            }
        }
        let Some(slot) = signer else {
            let waits = |slot: &usize| self.short_code_step(*slot) == Some(ShortCodeStep::DeviceConfirmation);
            let sent = |slot: &usize| self.exchange(*slot).is_some_and(|exchange| exchange.address == *from);
            if !self.exchange_slots().any(|slot| waits(&slot)) {
                return Err(discard(Rule::BootstrappingCode, here!()));
            }
            if let Some(failed) = self.exchange_slots().filter(waits).find(sent) {
                self.end_failed_attempt(failed);
            }
            return Err(discard(Rule::Signature, here!()));
        };
        let device = self.exchange(slot).map_or(KeyReference::NONE, |exchange| exchange.device);
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SHORT_CODE, location).of(device));
        if self.is_copied(device) {
            return Err(Discard::new(Rule::CopiedKey, SECTION_COPIED, here!()).of(device).into());
        }
        if self.short_code_step(slot) == Some(ShortCodeStep::Verified) {
            // The same one again tells that the bootstrap packet did not come.
            self.note_short_code_message(slot, from)?;
            if let Some(exchange) = self.exchange_mut(slot).filter(|exchange| exchange.packet_taken.is_none()) {
                exchange.packet = OwnPacket::Owed;
            }
            return Err(discard(Rule::Once, here!()));
        }
        self.note_short_code_message(slot, from)?;
        let short = self.exchange_mut(slot).and_then(|exchange| exchange.short.as_mut());
        let mut keys = short.and_then(|short| short.keys.take()).ok_or_else(|| internal(here!()))?;
        let TagCheck::Verified = self.take_tag_of_device(slot, &mut keys, confirmation.confirm_b)? else {
            self.end_failed_attempt(slot);
            return Err(discard(Rule::ShortCode, here!()));
        };
        let lowered = self.short_code_failures(slot).lowered();
        OpenCodes::set_failures(self.code_table, slot, lowered);
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        exchange.packet = OwnPacket::Owed;
        let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
        short.step = ShortCodeStep::Verified;
        short.confirmation = Confirmation::NotOwed;
        self.step(SECTION_SHORT_CODE, here!());
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The host's confirmation (format 8.6).

    /// The slot whose confirmation is to be sent, if one is.
    pub(super) fn owed_confirmation(&self) -> Option<usize> {
        self.exchange_slots().find(|slot| {
            let short = self.exchange(*slot).and_then(|exchange| exchange.short.as_ref());
            short.is_some_and(|short| short.confirmation == Confirmation::Owed)
        })
    }

    /// Writes the short code confirmation of slot `slot`, `confirmP` of SPAKE2+ or `MAC_A` of SESPAKE, into
    /// the area of messages lent, to the address of the message it answers.
    pub(super) fn write_short_code_confirmation(&mut self, slot: usize) -> Result<Lending, Failure> {
        let (suite, _) = self.group_crypto()?;
        let exchange = self.exchange_table.get_mut(slot).and_then(|entry| entry.exchange_mut());
        let exchange = exchange.ok_or_else(|| internal(here!()))?;
        let destination = Destination::Reply { address: exchange.address };
        let (addressee, addressee_session) = (exchange.device.as_bytes(), exchange.session.as_bytes());
        let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
        let message = AnyMessage::ShortCodeConfirmation(ShortCodeConfirmation {
            minor_version: OWN_MINOR_VERSION,
            addressee,
            addressee_session,
            confirm_p: short.keys.as_ref().ok_or_else(|| internal(here!()))?.host_tag(),
            tail: &[],
        });
        let mut writer = SliceWriter::new(self.areas.message_out);
        message.encode(suite, &mut writer).map_err(|_| internal(here!()))?;
        short.confirmation = Confirmation::NotOwed;
        let length = writer.written();
        self.step(SECTION_SHORT_CODE, here!());
        Ok(Lending::whole((destination, length)))
    }
}
