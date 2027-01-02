// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a new device does with its short bootstrapping code (format 8.6; `api.md` 7.3; C.3, rows of the new
//! device).
//!
//! | Step | What the new device does |
//! | --- | --- |
//! | `cpb_core_issue_short_code` | makes a code at random and stores its registration |
//! | `cpb_core_open_short_code_window` | begins a session and sends a `ShortCodeAnnouncement` |
//! | `ShortCodeHostAnnouncement` | raises the count of failed attempts; once that is stored, sends a `ShortCodeDeviceAnnouncement` |
//! | `ShortCodeConfirmation` | checks the tag of the host, lowers the count and derives the keys; with SESPAKE it then sends a `ShortCodeDeviceConfirmation` |
//! | bootstrap packet | as with any code (see `bootstrap_device.rs`); the window closes |
//!
//! | Held in volatile memory | Until | Secret |
//! | --- | --- | --- |
//! | the record of the registration | the device holds a group, or another code is issued | yes |
//! | the counts of failed attempts | the same | no |
//! | the window and its end | it closes, or the core ends | no |
//!
//! The digits are held only while the call that makes them runs.
//!
//! The counts go to nonvolatile memory under a version of their own: an attempt goes on once a record of the
//! version that counts it, or of a later one, is confirmed. The record of a lowered count is not waited for:
//! if the device restarts before it is stored, the attempt stays counted, as every attempt that a restart
//! ends.
//!
//! With SESPAKE the counts belong to the code, and neither record names the other. So the registration of a
//! new code is written only once nonvolatile memory holds no counts of the code before; and these are set back
//! only once the registration of that code is deleted, since a loss of power would give it its attempts back.
//! Each record waits for the confirmation of the one before it, whatever fails between them.

use zeroize::{Zeroize, Zeroizing};

use super::bootstrap_checks::ExchangeSide;
use super::bootstrap_codes::code_number;
use super::bootstrap_device::Bootstrapping;
use super::bootstrap_exchange::{OWN_EXCHANGE, OtherSide, OwnAnswer, internal};
use super::bootstrap_host::refusal;
use super::events::Event;
use super::failure::{Failure, SECTION_ARGUMENTS, SECTION_START, here};
use super::group::encode_group_record;
use super::log::{KeyReference, LogRecord};
use super::names::{LogLevel, RecordKind, Rule};
use super::receive::{Discard, Refusal};
use super::records::RecordRefusal;
use super::session::MILLISECONDS_PER_SECOND;
use super::short_code_exchange::{
    MAX_SALT, MAX_SHARE_SECRET, SecretValue, ShortCodeExchange, ShortCodeStep, check_addressee, check_host_announcement,
};
use super::short_code_host::{SECTION_SHORT_CODE, SECTION_SHORT_CODE_FUNCTIONS, SHARE_ATTEMPTS};
use super::short_code_records::{
    ShortCodeDigits, ShortCodeFailures, ShortCodeRegistration, counts_in_a_row, decode_short_code_failures,
    decode_short_code_registration, encode_short_code_failures, encode_short_code_registration, iterations_of,
};
use super::store::{OwedRecord, RecordPlace, StoreContent, StoreQueue};
use super::transmit::TransportAddress;
use super::{Core, RecordLength};
use crate::codec::{
    AnyMessage, CipherSuite, Element, MAX_DISPLAY_NAME_LENGTH, MAX_SHORT_CODE_WINDOW_SECONDS, MessageKind,
    OWN_MINOR_VERSION, ShortCodeAnnouncement, ShortCodeConfirmation, ShortCodeHostAnnouncement, SliceWriter, label,
};
use crate::crypto::CryptoError;
use crate::crypto::short_code::{ShortCodeKeys, ShortCodeTranscript};
use crate::status::Status;

/// The most bytes a registration has in any suite: `w0 || L` with P-384.
const MAX_REGISTRATION: usize = 145;
/// Bytes of the random number a code is taken from.
const NUMBER_LENGTH: usize = 8;
/// How often random bytes are drawn anew for a number or a salt that is not allowed. A number of 64 bits is
/// one with a probability below 2^-20, a salt of 16 bytes with one of 2^-128.
const DRAW_ATTEMPTS: usize = 8;

/// Why a window for a short bootstrapping code closed (`cpb_short_code_close_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowCloseReason {
    /// `CPB_SHORT_CODE_SUCCEEDED`: the device was bootstrapped.
    Succeeded,
    /// `CPB_SHORT_CODE_TIME_PASSED`: its time passed.
    TimePassed,
    /// `CPB_SHORT_CODE_FAILURES_IN_A_ROW`: too many attempts failed in a row; the code stays.
    FailuresInARow,
    /// `CPB_SHORT_CODE_SPENT`: as many attempts failed as may in all.
    Spent,
    /// `CPB_SHORT_CODE_CLOSED_EARLY`: the application closed it, or began something else.
    ClosedEarly,
}

impl WindowCloseReason {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 5] =
        [Self::Succeeded, Self::TimePassed, Self::FailuresInARow, Self::Spent, Self::ClosedEarly];

    /// Its value of `cpb_short_code_close_reason`.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Succeeded => 0,
            Self::TimePassed => 1,
            Self::FailuresInARow => 2,
            Self::Spent => 3,
            Self::ClosedEarly => 4,
        }
    }
}

/// The events the end of a window gives: `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`.
const WINDOW_END_REPORTS: usize = 1;
/// The events an attempt that fails gives: `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED`.
const FAILED_ATTEMPT_REPORTS: usize = 1;

/// The records of the short code in nonvolatile memory, which go once nothing takes the code any more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CodeRecords {
    /// Where `CPB_RECORD_SHORT_CODE_REGISTRATION` stands.
    pub(super) registration: RecordPlace,
    /// Whether it is that of a code which nothing takes any more: it is to be deleted.
    registration_over: bool,
    /// Where `CPB_RECORD_SHORT_CODE_FAILURES` stands.
    pub(super) failures: RecordPlace,
}

/// What a new device holds of its short bootstrapping code beside the exchange.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct OwnShortCode {
    /// The length of the record of the registration in its area, if it holds one.
    registration: Option<usize>,
    /// Whether that record is still to be written.
    registration_record: OwedRecord,
    pub(super) records: CodeRecords,
    /// How many codes it issued since it started: the number of the registration in the area.
    issued: u32,
    pub(super) failures: ShortCodeFailures,
    /// Whether the record of the counts was given back.
    failures_loaded: bool,
    /// The version of the counts.
    version: u32,
    /// Whether a record of that version is still to be written.
    failures_record: OwedRecord,
    /// The version of the counts in nonvolatile memory, as far as this startup wrote it.
    stored_version: u32,
    /// The counts before the attempt in progress: the device goes back to them if the record that counts the
    /// attempt cannot be written.
    before_attempt: ShortCodeFailures,
    /// The counts in the record of them that was lent last.
    lent: ShortCodeFailures,
    /// The counts in nonvolatile memory; `None` without a record of them.
    written: Option<ShortCodeFailures>,
    /// The time at which the open window closes, in milliseconds.
    window: Option<u64>,
    /// Whether an attempt is in progress: it is counted, and the bootstrap packet did not come yet, with
    /// which it succeeds (format 8.6).
    attempts: bool,
    /// The counts after a failed attempt that is still to be reported.
    failed: Option<ShortCodeFailures>,
    /// Why the last window closed and the counts then, while that is still to be reported.
    closed: Option<(WindowCloseReason, ShortCodeFailures)>,
}

impl OwnShortCode {
    /// Sets the counts, whose record is to be written.
    const fn set_failures(&mut self, failures: ShortCodeFailures) {
        self.failures = failures;
        self.version = self.version.wrapping_add(1);
        self.failures_record = OwedRecord::Owed;
    }

    /// Whether the registration held is in nonvolatile memory.
    fn is_stored(&self) -> bool {
        self.registration.is_some() && !self.registration_record.is_missing()
    }

    /// Holds the registration of a new code, of `length` bytes, which is still to be written, with counts of
    /// its own. A deletion of the registration before that failed is asked for again: the new one waits for it.
    fn take_new_code(&mut self, length: usize) {
        self.registration = Some(length);
        self.registration_record = OwedRecord::Owed;
        // The new record takes the place of one still to be deleted.
        self.records.registration_over = false;
        self.issued = self.issued.wrapping_add(1);
        self.failures = ShortCodeFailures::default();
        self.version = self.version.wrapping_add(1);
        self.failures_record = OwedRecord::None;
        self.records.registration.retry();
    }

    /// Whether nonvolatile memory may hold counts other than zero, with a record of them lent if `is_lent`.
    fn may_hold_failures(&self, is_lent: bool) -> bool {
        let none = ShortCodeFailures::default();
        self.written.is_some_and(|written| written != none) || (is_lent && self.lent != none)
    }

    /// Has each write and each deletion that failed asked for again.
    pub(super) fn retry_records(&mut self) {
        self.registration_record.retry();
        self.failures_record.retry();
        self.records.registration.retry();
        self.records.failures.retry();
    }

    /// Whether the code is spent in `suite`, and the count that says so is in nonvolatile memory. An attempt
    /// in progress is counted already and may still succeed.
    fn is_spent(&self, suite: CipherSuite) -> bool {
        self.is_stored() && self.failures.is_spent(suite) && self.stored_version == self.version && !self.attempts
    }

    /// How many events the end of the window reports if it closes now without the device being
    /// bootstrapped: none if no window is open.
    fn reports_of_an_end(&self) -> usize {
        match (self.window, self.attempts) {
            (None, _) => 0,
            (Some(_), false) => WINDOW_END_REPORTS,
            (Some(_), true) => WINDOW_END_REPORTS.saturating_add(FAILED_ATTEMPT_REPORTS),
        }
    }

    /// Closes the window for `reason`, if one is open: an attempt in progress fails with it unless the device
    /// is bootstrapped, and the counts stay as the attempt left them (format 8.6). Whether one was open.
    fn close(&mut self, reason: WindowCloseReason) -> bool {
        if self.window.take().is_none() {
            return false;
        }
        if core::mem::take(&mut self.attempts) && reason != WindowCloseReason::Succeeded {
            self.failed = Some(self.failures);
        }
        self.closed = Some((reason, self.failures));
        true
    }
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The code (`api.md` 7.3).

    /// Makes a short bootstrapping code at random with `iterations` iterations of PBKDF2, which SESPAKE
    /// fixes itself, and writes its digits into `out` (`cpb_core_issue_short_code`). Gives their number. The
    /// core keeps only the registration made from it, which takes the place of the one before.
    ///
    /// # Errors
    ///
    /// - The errors of [`Self::issue_device_bootstrapping_code`] on a device that is no new one, or without
    ///   random bytes.
    /// - `CPB_STATUS_NOT_IN_SUITE` in a suite without short codes.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for iterations that format 8.6 does not allow.
    /// - `CPB_STATUS_BUFFER_TOO_SMALL` if `out` has no room for the digits.
    /// - `CPB_STATUS_CAPACITY` if the table of records is full.
    pub fn issue_short_code(&mut self, iterations: u32, out: &mut [u8]) -> Result<usize, Status> {
        self.call(|core| {
            let result = core.make_short_code(iterations, out);
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    fn make_short_code(&mut self, iterations: u32, out: &mut [u8]) -> Result<usize, Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_ARGUMENTS, location);
        let (suite, _) = self.check_new_device_state()?;
        let count = short_code_digits(suite)?;
        let iterations = iterations_of(suite, iterations).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
        let place = out.get_mut(..count).ok_or_else(|| refuse(Status::BufferTooSmall, here!()))?;
        if !StoreQueue::has_room(self.store_table, 1) {
            return Err(refuse(Status::Capacity, here!()));
        }
        self.ready_random()?;
        let crypto = crate::crypto::suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let short_code = crypto.short_code().ok_or_else(|| internal(here!()))?;
        let digits = self.draw_short_code(count)?;
        let mut salt = [0; MAX_SALT];
        let salt = suite
            .lengths()
            .short_code_salt
            .and_then(|length| salt.get_mut(..length))
            .ok_or_else(|| internal(here!()))?;
        self.draw_salt(salt)?;
        let mut registration = SecretValue::<MAX_REGISTRATION>::new();
        let made = registration.of_length(short_code.lengths().registration).ok_or_else(|| internal(here!()))?;
        short_code.register(digits.as_bytes(), salt, iterations, made).map_err(|_| internal(here!()))?;
        // A window for the code before is one for a code that is no longer (`api.md` 7.3).
        self.close_window(self.reason_to_close());
        self.areas.own_short_code.zeroize();
        let record = ShortCodeRegistration { suite, salt, iterations, registration: registration.as_bytes() };
        let length =
            encode_short_code_registration(&record, self.areas.own_short_code).map_err(|_| internal(here!()))?;
        StoreQueue::unqueue(self.store_table, |content| is_registration(content) || is_failures(content));
        self.short_code.take_new_code(length);
        place.copy_from_slice(digits.as_bytes());
        self.step(SECTION_SHORT_CODE, here!());
        Ok(count)
    }

    /// The number of digits of a short code this device issues; `None` without a device key or in a suite
    /// without short codes.
    #[must_use]
    pub fn short_code_length(&self) -> Option<usize> {
        self.device_key?.suite.lengths().short_code_digits
    }

    /// A code of `count` digits, each allowed one with the same probability (format 8.6).
    fn draw_short_code(&mut self, count: usize) -> Result<ShortCodeDigits, Failure> {
        let numbers = ShortCodeDigits::numbers(count).ok_or_else(|| internal(here!()))?;
        // The numbers from here on would make the first ones likelier.
        let uneven = u64::MAX.checked_rem(numbers).and_then(|rest| u64::MAX.checked_sub(rest));
        let uneven = uneven.ok_or_else(|| internal(here!()))?;
        for _ in 0..DRAW_ATTEMPTS {
            let mut drawn = Zeroizing::new([0; NUMBER_LENGTH]);
            self.random.fill(&mut *drawn).map_err(|not_ready| not_ready.failure(here!()))?;
            let number = Zeroizing::new(u64::from_be_bytes(*drawn));
            if *number >= uneven {
                continue;
            }
            let number = Zeroizing::new(number.checked_rem(numbers).ok_or_else(|| internal(here!()))?);
            if let Some(digits) = ShortCodeDigits::of_number(*number, count) {
                return Ok(digits);
            }
        }
        Err(internal(here!()))
    }

    /// Fills `salt` with random bytes that are not all zero (format 8.6).
    fn draw_salt(&mut self, salt: &mut [u8]) -> Result<(), Failure> {
        for _ in 0..DRAW_ATTEMPTS {
            self.random.fill(salt).map_err(|not_ready| not_ready.failure(here!()))?;
            if salt.iter().any(|byte| *byte != 0) {
                return Ok(());
            }
        }
        Err(internal(here!()))
    }

    // ---------------------------------------------------------------------------------------
    // The window (`api.md` 7.3).

    /// Opens a window of `window_seconds` seconds for the short code of the device, proposing the display
    /// name `name`: a new session begins and is announced (`cpb_core_open_short_code_window`). A window open
    /// before closes, and a bootstrapping begun before ends.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` before the records of the device key and of the code are confirmed, or on a
    ///   device that holds a group; `CPB_STATUS_STOPPED` on a stopped core.
    /// - `CPB_STATUS_NOT_IN_SUITE` in a suite without short codes.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for no time or one above `CPB_MAX_SHORT_CODE_WINDOW_SECONDS`, or a
    ///   name of no or too many bytes.
    /// - `CPB_STATUS_SHORT_CODE_WINDOW_CLOSED` without a registration, or for a code that its failed
    ///   attempts have spent.
    /// - `CPB_STATUS_INVALID_RECORD` for a registration of another cipher suite than the device key.
    /// - `CPB_STATUS_CAPACITY` while the end of the window before waits for room in the table of events.
    /// - The errors of [`Self::start_session`].
    pub fn open_short_code_window(&mut self, now: u64, window_seconds: u32, name: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.begin_window(window_seconds, name);
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    fn begin_window(&mut self, window_seconds: u32, name: &[u8]) -> Result<(), Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_SHORT_CODE_FUNCTIONS, location);
        let (suite, _) = self.check_new_device_state()?;
        short_code_digits(suite)?;
        if !self.device_key.is_some_and(|key| key.stored) || self.management.has_change() {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        let allowed_time = window_seconds != 0 && window_seconds <= MAX_SHORT_CODE_WINDOW_SECONDS;
        if !allowed_time || name.is_empty() || name.len() > MAX_DISPLAY_NAME_LENGTH {
            return Err(Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, here!()));
        }
        if self.short_code.registration.is_none() {
            return Err(refuse(Status::ShortCodeWindowClosed, here!()));
        }
        if !self.short_code.is_stored() {
            return Err(refuse(Status::WrongState, here!()));
        }
        // Only a person who opens a new window sets the count back to zero; with SESPAKE only that of the
        // failed attempts in a row (format 8.6).
        let failures = if counts_in_a_row(suite) { self.short_code.failures.failures } else { 0 };
        let failures = ShortCodeFailures { failures, in_a_row: 0 };
        if failures.is_spent(suite) {
            return Err(refuse(Status::ShortCodeWindowClosed, here!()));
        }
        if self.short_code.closed.is_some() || self.short_code.failed.is_some() {
            return Err(refuse(Status::Capacity, here!()));
        }
        // A window that is open closes for the new one. What its end reports needs room now: the end of the
        // new window would take its place.
        if self.events.room(self.event_table) < self.short_code.reports_of_an_end() {
            return Err(refuse(Status::Capacity, here!()));
        }
        self.begin_session()?;
        self.report_short_code()?;
        self.areas.own_code.get_mut(..name.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(name);
        self.bootstrapping = Some(Bootstrapping::with_short_code(suite, name.len()));
        self.short_code.failures = failures;
        let time = u64::from(window_seconds).saturating_mul(MILLISECONDS_PER_SECOND);
        self.short_code.window = Some(self.time.saturating_add(time));
        self.step(SECTION_SHORT_CODE, here!());
        Ok(())
    }

    /// The registration the device holds.
    fn registration(&self) -> Result<ShortCodeRegistration<'_>, Failure> {
        let length = self.short_code.registration.ok_or_else(|| internal(here!()))?;
        let bytes = self.areas.own_short_code.get(..length).ok_or_else(|| internal(here!()))?;
        decode_short_code_registration(bytes, &self.config).map_err(|_| internal(here!()))
    }

    /// Closes the open window at once (`cpb_core_close_short_code_window`): an attempt in progress ends as
    /// failed, and the counts stay as they are.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_NOT_IN_SUITE` in a suite without short codes; `CPB_STATUS_SHORT_CODE_WINDOW_CLOSED` if no
    /// window is open; `CPB_STATUS_STOPPED` or `CPB_STATUS_WRONG_STATE` on a core that takes no step.
    pub fn close_short_code_window(&mut self, now: u64) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.check_going(SECTION_SHORT_CODE_FUNCTIONS).and_then(|()| {
                if let Some(key) = core.device_key {
                    short_code_digits(key.suite)?;
                }
                core.close_passed_window();
                if !core.window_is_open() {
                    return Err(Failure::new(Status::ShortCodeWindowClosed, SECTION_SHORT_CODE_FUNCTIONS, here!()));
                }
                core.close_window(WindowCloseReason::ClosedEarly);
                Ok(())
            });
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    /// Whether a window is open: it closes once the device takes the bootstrap packet (format 8.6), and
    /// opens again if what that shows cannot be written.
    fn window_is_open(&self) -> bool {
        self.short_code.window.is_some() && !self.bootstrapping.is_some_and(|bootstrapping| bootstrapping.is_shown())
    }

    /// The time at which the open window closes.
    pub(super) fn window_end(&self) -> Option<u64> {
        self.short_code.window.filter(|_| self.window_is_open())
    }

    /// Closes the window if its time has passed (C.3, `short_code_window_end`).
    pub(super) fn close_passed_window(&mut self) {
        if self.window_end().is_some_and(|end| end <= self.time) {
            self.close_window(WindowCloseReason::TimePassed);
        }
    }

    /// Closes the window for `reason`, if one is open: the attempt in progress and the own session end, and
    /// the counts stay (format 8.6).
    fn close_window(&mut self, reason: WindowCloseReason) {
        if self.short_code.close(reason) {
            self.end_own_session();
            self.step(SECTION_SHORT_CODE, here!());
        }
    }

    /// The bootstrapping with the short code ends because something else begins on the device.
    pub(super) fn end_window(&mut self) {
        self.short_code.close(self.reason_to_close());
    }

    /// Why a window that something else ends closes: its time may have passed before that began.
    fn reason_to_close(&self) -> WindowCloseReason {
        if self.window_end().is_some_and(|end| end <= self.time) {
            WindowCloseReason::TimePassed
        } else {
            WindowCloseReason::ClosedEarly
        }
    }

    /// The device is bootstrapped: the window closes, and the code is not needed any more.
    pub(super) fn end_short_code_with_group(&mut self) {
        self.short_code.close(WindowCloseReason::Succeeded);
        self.erase_registration();
    }

    /// Erases the registration of a code that nothing takes any more; its record is still to be deleted.
    fn erase_registration(&mut self) {
        self.short_code.registration = None;
        self.short_code.registration_record = OwedRecord::None;
        self.short_code.records.registration_over = true;
        self.note_progress();
        self.areas.own_short_code.zeroize();
        StoreQueue::unqueue(self.store_table, is_registration);
    }

    /// Has the records of a code that nothing takes any more deleted: both of a device that holds a group,
    /// however it came to it, and the registration of a new device whose code is spent (format 8.6). What
    /// makes the code useless is in nonvolatile memory by then.
    fn delete_short_code_records(&mut self) -> Result<(), Failure> {
        if !self.group_taken.taken {
            return Ok(());
        }
        let holds_group = self.group.is_some() || self.management.without_state.is_some();
        let is_spent = self.device_key.is_some_and(|key| self.short_code.is_spent(key.suite));
        if (holds_group || is_spent) && !self.short_code.records.registration_over {
            self.erase_registration();
        }
        if self.short_code.records.registration_over {
            self.delete_registration()?;
        }
        if holds_group {
            self.short_code.failures_record = OwedRecord::None;
            StoreQueue::unqueue(self.store_table, is_failures);
            if self.can_delete(self.short_code.records.failures, is_failures) {
                self.queue_record(StoreContent::DeleteShortCodeFailures)?;
                self.short_code.records.failures = RecordPlace::Deleting;
            }
        }
        Ok(())
    }

    /// Queues the deletion of the registration in nonvolatile memory, if there is one and it can be.
    fn delete_registration(&mut self) -> Result<(), Failure> {
        if self.can_delete(self.short_code.records.registration, is_registration) {
            self.queue_record(StoreContent::DeleteShortCodeRegistration)?;
            self.short_code.records.registration = RecordPlace::Deleting;
        }
        Ok(())
    }

    /// Queues the record of the registration of a new code once it can be written: with SESPAKE after the
    /// registration of the code before is deleted and its counts are set back, each confirmed.
    fn advance_registration_record(&mut self) -> Result<(), Failure> {
        if self.short_code.registration_record != OwedRecord::Owed {
            return Ok(());
        }
        let counts_stay = self.device_key.is_some_and(|key| counts_in_a_row(key.suite));
        if counts_stay && self.short_code.may_hold_failures(StoreQueue::holds(self.store_table, is_failures)) {
            if self.short_code.records.registration != RecordPlace::None {
                return self.delete_registration();
            }
            if !self.short_code.failures_record.is_missing() {
                self.short_code.set_failures(ShortCodeFailures::default());
            }
            return Ok(());
        }
        if StoreQueue::has_room(self.store_table, 1) {
            self.queue_record(StoreContent::ShortCodeRegistration { issued: self.short_code.issued })?;
            self.short_code.registration_record = OwedRecord::Writing;
        }
        Ok(())
    }

    /// Whether the deletion of a record that stands at `place` can be queued: none that `is_written` picks
    /// waits to be written, and the table of records has room.
    fn can_delete(&self, place: RecordPlace, is_written: fn(&StoreContent) -> bool) -> bool {
        place == RecordPlace::Held
            && !StoreQueue::holds(self.store_table, is_written)
            && StoreQueue::has_room(self.store_table, 1)
    }

    // ---------------------------------------------------------------------------------------
    // The announcement (format 8.6).

    /// Writes the own short code announcement, with its signature if `signed`; returns its length.
    fn write_short_code_announcement_part(&mut self, signed: bool) -> Result<usize, Failure> {
        let (suite, _) = self.group_crypto()?;
        let lengths = suite.lengths();
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let length = self.short_code.registration.ok_or_else(|| internal(here!()))?;
        let areas = &mut self.areas;
        let record = areas.own_short_code.get(..length).ok_or_else(|| internal(here!()))?;
        let registration = decode_short_code_registration(record, &self.config).map_err(|_| internal(here!()))?;
        let signature = areas.session_signature.get(..lengths.device_signature).ok_or_else(|| internal(here!()))?;
        let announcement = ShortCodeAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device_key: areas.device_public.get(..lengths.device_key).ok_or_else(|| internal(here!()))?,
            session_key: areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?,
            boot_count: session.boot_count,
            pbkdf_salt: registration.salt,
            pbkdf_iterations: registration.iterations.get(),
            tail: &[],
            device_signature: if signed { signature } else { &[] },
        };
        if signed {
            let mut writer = SliceWriter::new(areas.message_out);
            let message = AnyMessage::ShortCodeAnnouncement(announcement);
            message.encode(suite, &mut writer).map_err(|_| internal(here!()))?;
            return Ok(writer.written());
        }
        let mut writer = SliceWriter::new(areas.signature_content);
        crate::codec::NewDeviceContentUnnamed { code_kind: MessageKind::ShortCodeAnnouncement }
            .write(&mut writer)
            .map_err(|_| internal(here!()))?;
        announcement.write_to_be_signed(suite, &mut writer).map_err(|_| internal(here!()))?;
        Ok(writer.written())
    }

    /// Writes the content the device signs for its short code announcement into the area of content to sign;
    /// returns its length.
    pub(super) fn write_short_code_announcement_content(&mut self) -> Result<usize, Failure> {
        self.write_short_code_announcement_part(false)
    }

    /// Writes the signed short code announcement into the area of messages lent; returns its length.
    pub(super) fn write_short_code_announcement(&mut self) -> Result<usize, Failure> {
        self.write_short_code_announcement_part(true)
    }

    // ---------------------------------------------------------------------------------------
    // An attempt (format 8.6).

    /// Takes a short code host announcement from `from`, whose whole message is `message` (C.3, new device,
    /// `short_code_host_announcement`): the attempt is counted, and the device answers once that is stored.
    pub(super) fn take_short_code_host_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &ShortCodeHostAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SHORT_CODE, location));
        if !self.window_is_open() {
            return Err(discard(Rule::ShortCode, here!()));
        }
        let (suite, crypto) = self.group_crypto()?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let side = self.own_exchange_side(&own).ok_or_else(|| discard(Rule::ShortCode, here!()))?;
        // One attempt at a time, and one report of a failed one.
        if self.exchange(OWN_EXCHANGE).is_some() {
            return Err(discard(Rule::Once, here!()));
        }
        if self.short_code.failed.is_some() {
            return Err(discard(Rule::Capacity, here!()));
        }
        let host = check_host_announcement(crypto, &side, announcement, message)
            .map_err(|refused| refusal(refused, SECTION_SHORT_CODE, here!()))?;
        let host_session = self.reference(label::SESSION_REFERENCE, announcement.session_key)?;
        let registration = self.registration()?;
        let number = code_number(crypto, registration.salt).map_err(|_| internal(here!()))?;
        let share = announcement.share_p;
        let short = ShortCodeExchange::new(registration.salt, registration.iterations.get(), share.len(), self.time);
        let mut short = short.ok_or_else(|| internal(here!()))?;
        short.share_p.as_mut_bytes().copy_from_slice(share);
        let length = encode_group_record(
            RecordKind::Group,
            suite,
            &|sink| announcement.group.write(suite, sink),
            self.areas.next_group,
        )
        .map_err(|_| internal(here!()))?;
        self.group_records.next_group = RecordLength::new(length);
        let other = OtherSide {
            device: host,
            device_key: announcement.device_key,
            session: host_session,
            session_key: announcement.session_key,
            boot_count: announcement.boot_count,
            code_number: number,
            address: *from,
        };
        if !self.begin_exchange(OWN_EXCHANGE, &other)? {
            self.drop_next_group();
            return Err(Self::session_key_refused(host));
        }
        if !self.take_encapsulation(OWN_EXCHANGE, announcement.encapsulation)? {
            self.end_exchange(OWN_EXCHANGE);
            self.drop_next_group();
            return Err(Discard::new(Rule::Decapsulation, c"format 4.9", here!()).of(host).into());
        }
        let exchange = self.exchange_mut(OWN_EXCHANGE).ok_or_else(|| internal(here!()))?;
        exchange.short = Some(short);
        exchange.answer = OwnAnswer::Counted;
        self.short_code.attempts = true;
        self.short_code.before_attempt = self.short_code.failures;
        self.short_code.set_failures(self.short_code.failures.raised(suite));
        self.restart_repeats();
        self.step(SECTION_SHORT_CODE, here!());
        Ok(())
    }

    /// The own side of an exchange, whose key reference is `own`; `None` before the own session is
    /// announced.
    fn own_exchange_side<'k>(&'k self, own: &'k KeyReference) -> Option<ExchangeSide<'k>> {
        self.announced_session()?;
        let session = self.session.as_ref()?;
        Some(ExchangeSide {
            device: own.as_bytes(),
            session: session.reference.as_bytes(),
            boot_count: session.boot_count,
        })
    }

    /// Goes on with the short code of the device: writes the record of its counts, answers the host once the
    /// attempt is counted there, and reports what failed or closed.
    pub(super) fn advance_short_code(&mut self) -> Result<(), Failure> {
        self.delete_short_code_records()?;
        self.advance_registration_record()?;
        let queued = StoreQueue::queued(self.store_table, is_failures);
        if self.short_code.failures_record == OwedRecord::Owed && !queued && StoreQueue::has_room(self.store_table, 1) {
            self.queue_record(StoreContent::ShortCodeFailures { version: self.short_code.version })?;
            self.short_code.failures_record = OwedRecord::Writing;
        }
        let counted = self.short_code.stored_version == self.short_code.version;
        if counted && self.exchange(OWN_EXCHANGE).is_some_and(|exchange| exchange.answer == OwnAnswer::Counted) {
            self.make_short_code_answer()?;
        }
        self.report_short_code()
    }

    /// Reports the failed attempt and the end of the window that wait, as the table of events has room.
    fn report_short_code(&mut self) -> Result<(), Failure> {
        if self.events.has_room(self.event_table)
            && let Some(counts) = self.short_code.failed.take()
        {
            self.report(Event::ShortCodeAttemptFailed { counts })?;
        }
        if self.events.has_room(self.event_table)
            && self.short_code.failed.is_none()
            && let Some((reason, counts)) = self.short_code.closed.take()
        {
            self.report(Event::ShortCodeWindowClosed { counts, reason })?;
        }
        Ok(())
    }

    /// Makes the own share, the tags and the shared key of the attempt that is counted now, and with them
    /// the short code device announcement, which waits for its signature. A share of the host that is refused
    /// ends the attempt.
    fn make_short_code_answer(&mut self) -> Result<(), Failure> {
        let (_, crypto) = self.group_crypto()?;
        let short_code = crypto.short_code().ok_or_else(|| internal(here!()))?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let context_length = self.write_short_code_context()?;
        for _ in 0..SHARE_ATTEMPTS {
            let mut share_secret = SecretValue::<MAX_SHARE_SECRET>::new();
            let drawn = share_secret.of_length(short_code.lengths().share_secret).ok_or_else(|| internal(here!()))?;
            self.random.fill(drawn).map_err(|not_ready| not_ready.failure(here!()))?;
            let length = self.short_code.registration.ok_or_else(|| internal(here!()))?;
            let record = self.areas.own_short_code.get(..length).ok_or_else(|| internal(here!()))?;
            let registration = decode_short_code_registration(record, &self.config).map_err(|_| internal(here!()))?;
            let context = self.areas.signature_content.get(..context_length).ok_or_else(|| internal(here!()))?;
            let entry = self.exchange_table.get_mut(OWN_EXCHANGE).and_then(|entry| entry.exchange_mut());
            let exchange = entry.ok_or_else(|| internal(here!()))?;
            let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
            let transcript = ShortCodeTranscript {
                context,
                host: exchange.device.as_bytes(),
                new_device: own.as_bytes(),
                salt: short.salt.as_bytes(),
                share_p: short.share_p.as_bytes(),
            };
            let made = short_code.new_device_keys(
                registration.registration,
                share_secret.as_bytes(),
                &transcript,
                short.share_v.as_mut_bytes(),
            );
            match made {
                Ok(keys) => {
                    short.keys = Some(keys);
                    exchange.answer = OwnAnswer::Unsigned;
                    self.step(SECTION_SHORT_CODE, here!());
                    return self.sign_exchange_answers();
                }
                Err(CryptoError::NotAKey) => {}
                Err(CryptoError::Encoding) => {
                    self.log_failed_attempt(Status::Discarded, here!());
                    self.end_own_attempt();
                    return Ok(());
                }
                Err(_) => return Err(internal(here!())),
            }
        }
        Err(internal(here!()))
    }

    /// Logs why an attempt ended when no message being taken says it.
    fn log_failed_attempt(&mut self, status: Status, source_location: &'static core::ffi::CStr) {
        let failure = Failure::new(status, SECTION_SHORT_CODE, source_location).with_rule(Rule::ShortCode);
        let mut record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
        record.device = self.exchange(OWN_EXCHANGE).map_or(KeyReference::NONE, |exchange| exchange.device);
        self.log.push(self.log_table, record);
    }

    /// The attempt in progress failed and stays counted: the window closes at a limit of format 8.6, or the
    /// device announces itself again after the first interval.
    fn end_own_attempt(&mut self) {
        let failures = self.short_code.failures;
        self.end_exchange(OWN_EXCHANGE);
        self.drop_next_group();
        self.short_code.attempts = false;
        self.short_code.failed = Some(failures);
        if failures.is_at_total_limit() {
            self.close_window(WindowCloseReason::Spent);
        } else if failures.is_at_row_limit() {
            self.close_window(WindowCloseReason::FailuresInARow);
        } else {
            self.restart_repeats();
            self.own_message_written();
        }
        self.step(SECTION_SHORT_CODE, here!());
    }

    /// Takes a short code confirmation from `from` (C.3, new device, `short_code_confirmation`): a valid tag
    /// lowers the counts and gives the keys of the exchange; with SESPAKE the device then sends its own tag.
    pub(super) fn take_short_code_confirmation(
        &mut self,
        from: &TransportAddress,
        confirmation: &ShortCodeConfirmation<'_>,
    ) -> Result<(), Refusal> {
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SHORT_CODE, location));
        if !self.window_is_open() {
            return Err(discard(Rule::ShortCode, here!()));
        }
        let (suite, _) = self.group_crypto()?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let side = self.own_exchange_side(&own).ok_or_else(|| discard(Rule::ShortCode, here!()))?;
        check_addressee(&side, confirmation.addressee, confirmation.addressee_session)
            .map_err(|refused| refusal(refused, SECTION_SHORT_CODE, here!()))?;
        // One whose tag was taken comes again, also while the answer to it waits for a signature.
        if let Some(taken) = self.exchange(OWN_EXCHANGE).filter(|exchange| exchange.keys.is_some()) {
            return Err(Discard::new(Rule::Once, SECTION_SHORT_CODE, here!()).of(taken.device).into());
        }
        let exchange = self
            .exchange_mut(OWN_EXCHANGE)
            .filter(|exchange| matches!(exchange.answer, OwnAnswer::Signed { .. }))
            .ok_or_else(|| discard(Rule::ShortCode, here!()))?;
        let device = exchange.device;
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SHORT_CODE, location).of(device));
        let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
        let mut keys: ShortCodeKeys = short.keys.take().ok_or_else(|| internal(here!()))?;
        let Ok(shared_key) = keys.check_host_tag(confirmation.confirm_p) else {
            self.end_own_attempt();
            return Err(discard(Rule::ShortCode, here!()));
        };
        self.derive_exchange_keys(OWN_EXCHANGE, shared_key)?;
        keys.erase_shared_key();
        self.short_code.set_failures(self.short_code.failures.lowered());
        let exchange = self.exchange_mut(OWN_EXCHANGE).ok_or_else(|| internal(here!()))?;
        exchange.address = *from;
        if counts_in_a_row(suite) {
            exchange.answer = OwnAnswer::Unsigned;
        }
        let short = exchange.short.as_mut().ok_or_else(|| internal(here!()))?;
        short.step = ShortCodeStep::Verified;
        short.keys = Some(keys);
        self.restart_repeats();
        if !counts_in_a_row(suite) {
            // It repeats its announcement until the bootstrap packet comes.
            self.own_message_written();
        }
        self.step(SECTION_SHORT_CODE, here!());
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The records (`api.md` 5.2, A.3).

    /// Writes the record of `content`, one of the short code, into the area of records lent; returns the
    /// content as written and its length.
    pub(super) fn write_short_code_record(&mut self, content: StoreContent) -> Result<(StoreContent, usize), Status> {
        if matches!(content, StoreContent::ShortCodeFailures { .. }) {
            let length = encode_short_code_failures(self.short_code.failures, self.areas.record_out)?;
            self.short_code.failures_record = OwedRecord::Writing;
            self.short_code.lent = self.short_code.failures;
            return Ok((StoreContent::ShortCodeFailures { version: self.short_code.version }, length));
        }
        let length = self.short_code.registration.ok_or(Status::Internal)?;
        let out = self.areas.record_out.get_mut(..length).ok_or(Status::Internal)?;
        out.copy_from_slice(self.areas.own_short_code.get(..length).ok_or(Status::Internal)?);
        Ok((content, length))
    }

    /// Takes the confirmation of the record of the registration of the code numbered `issued`. The record of
    /// the counts of the code follows it. A person may have been shown the code already, so a
    /// registration that could not be written stays and is asked for again.
    pub(super) fn registration_stored(&mut self, issued: u32, written: bool) {
        // The application may hold also one whose write it reported failed (`api.md` 5.2).
        self.short_code.records.registration = RecordPlace::Held;
        if issued != self.short_code.issued || self.short_code.registration.is_none() {
            return;
        }
        self.short_code.registration_record.confirmed(written);
        if written {
            self.short_code.set_failures(ShortCodeFailures::default());
        }
    }

    /// Takes the confirmation of the record of the counts of `version`. An attempt that waits for a record
    /// that could not be written ends without an answer, and does not count. Any other counts stay as they
    /// are and are written later.
    pub(super) fn short_code_failures_stored(&mut self, version: u32, written: bool) {
        let is_latest = version == self.short_code.version;
        // The application may hold also one whose write it reported failed (`api.md` 5.2).
        self.short_code.records.failures = RecordPlace::Held;
        if written {
            self.short_code.stored_version = version;
            self.short_code.written = Some(self.short_code.lent);
        }
        if is_latest {
            self.short_code.failures_record.confirmed(written);
        }
        let waits = self.exchange(OWN_EXCHANGE).is_some_and(|exchange| exchange.answer == OwnAnswer::Counted);
        if written || !is_latest || !waits {
            return;
        }
        self.short_code.failures = self.short_code.before_attempt;
        if self.short_code.written.unwrap_or_default() == self.short_code.failures {
            self.short_code.failures_record = OwedRecord::None;
        }
        self.end_own_attempt();
    }

    /// Refuses a registration given back that was made for another cipher suite than `suite`, that of the
    /// device key: no exchange can use it.
    pub(super) fn check_registration_suite(&self, suite: CipherSuite) -> Result<(), RecordRefusal> {
        let Some(length) = self.short_code.registration else {
            return Ok(());
        };
        let bytes = self.areas.own_short_code.get(..length).ok_or(RecordRefusal::invalid("length"))?;
        let registration = decode_short_code_registration(bytes, &self.config)?;
        if registration.suite == suite { Ok(()) } else { Err(RecordRefusal::invalid("cipher_suite")) }
    }

    /// Whether a record of the short code of `kind` was given back already.
    pub(super) const fn short_code_record_loaded(&self, kind: RecordKind) -> bool {
        match kind {
            RecordKind::ShortCodeRegistration => self.short_code.registration.is_some(),
            _ => self.short_code.failures_loaded,
        }
    }

    /// Takes the record of `kind` of `length` bytes, one of the short code, from the area of records given
    /// back.
    pub(super) fn load_short_code_record(&mut self, kind: RecordKind, length: usize) -> Result<(), RecordRefusal> {
        let bytes = self.areas.record_in.get(..length).ok_or(RecordRefusal::invalid("length"))?;
        if kind == RecordKind::ShortCodeFailures {
            self.short_code.failures = decode_short_code_failures(bytes)?;
            self.short_code.failures_loaded = true;
            self.short_code.written = Some(self.short_code.failures);
            self.short_code.records.failures = RecordPlace::Held;
            return Ok(());
        }
        let record = decode_short_code_registration(bytes, &self.config)?;
        let exchange = crate::crypto::suite_crypto(record.suite).and_then(crate::crypto::SuiteCrypto::short_code);
        exchange
            .and_then(|exchange| exchange.check_registration(record.registration).ok())
            .ok_or(RecordRefusal::invalid("registration"))?;
        let place = self.areas.own_short_code.get_mut(..length).ok_or(RecordRefusal::invalid("length"))?;
        place.copy_from_slice(bytes);
        self.short_code.registration = Some(length);
        self.short_code.records.registration = RecordPlace::Held;
        Ok(())
    }
}

/// Whether `content` is the record of a registration.
const fn is_registration(content: &StoreContent) -> bool {
    matches!(content, StoreContent::ShortCodeRegistration { .. })
}

/// Whether `content` is a record of the counts of failed attempts.
const fn is_failures(content: &StoreContent) -> bool {
    matches!(content, StoreContent::ShortCodeFailures { .. })
}

/// The digits of a short code of `suite`.
fn short_code_digits(suite: CipherSuite) -> Result<usize, Failure> {
    suite
        .lengths()
        .short_code_digits
        .ok_or_else(|| Failure::new(Status::NotInSuite, SECTION_SHORT_CODE_FUNCTIONS, here!()))
}
