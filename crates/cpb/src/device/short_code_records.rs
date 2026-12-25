// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the core keeps of a short bootstrapping code (format 8.6; `api.md` 7.3, A.4): the digits as a
//! host holds them, the counts of failed attempts, and the two records of a new device.
//!
//! | Kind | Index | Form | Fields after `kind` (u16) and `form` (u16) | Length | Secret |
//! | --- | --- | --- | --- | --- | --- |
//! | `CPB_RECORD_SHORT_CODE_REGISTRATION` (27) | 0 | 1 | `cipher_suite` (u16); `pbkdf_salt`, Ncs bytes; `pbkdf_iterations` (u32), 2000 with SESPAKE; the registration, `w0 \|\| L` of SPAKE2+ or `Q_PW` of SESPAKE | 10 + Ncs + the registration | yes |
//! | `CPB_RECORD_SHORT_CODE_FAILURES` (28) | 0 | 1 | `failures` (u32), at most 20; `failures_in_a_row` (u32), at most 5 and at most `failures`, zero with SPAKE2+ | 12 | no |
//!
//! The registration is a secret: whoever holds it can test every code against it (RFC 9383, Section 7),
//! and with SESPAKE it stands for the code itself.

use core::fmt;
use core::num::NonZeroU32;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::config::Config;
use super::group::{close, encode_group_record, open, place, refused, with_header};
use super::names::RecordKind;
use super::records::{RECORD_HEADER_LENGTH, RecordRefusal};
use crate::codec::{
    CipherSuite, MAX_PBKDF_ITERATIONS, MAX_SHORT_CODE_FAILURES, MAX_SHORT_CODE_FAILURES_IN_A_ROW, MIN_PBKDF_ITERATIONS,
    Reader, SESPAKE_PBKDF_ITERATIONS, Sink, SliceWriter,
};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The form of `CPB_RECORD_SHORT_CODE_REGISTRATION` that this library writes.
pub(crate) const SHORT_CODE_REGISTRATION_FORM: u16 = 1;
/// The form of `CPB_RECORD_SHORT_CODE_FAILURES` that this library writes.
pub(crate) const SHORT_CODE_FAILURES_FORM: u16 = 1;

/// The name of the record of the registration in the places of its fields.
const REGISTRATION_RECORD: &str = "ShortCodeRegistrationRecord";
/// The name of the record of the failed attempts in the places of its fields.
const FAILURES_RECORD: &str = "ShortCodeFailuresRecord";

/// Bytes of `pbkdf_iterations`, and of each count.
const COUNT_LENGTH: usize = 4;
/// Bytes of the record of the failed attempts.
pub(crate) const SHORT_CODE_FAILURES_LENGTH: usize = RECORD_HEADER_LENGTH + COUNT_LENGTH + COUNT_LENGTH;

/// The most digits of a short bootstrapping code of any cipher suite (`CPB_MAX_SHORT_CODE_DIGITS`).
pub const MAX_SHORT_CODE_DIGITS: usize = 11;

/// The codes whose digits run up or down, which nobody may choose (format 8.6): each suite excludes those
/// of its own number of digits.
const RUNNING_CODES: [&[u8]; 4] = [b"12345678", b"87654321", b"12345678901", b"10987654321"];

/// The base of the digits.
const DECIMAL: u64 = 10;
/// The first digit.
const ZERO_DIGIT: u8 = b'0';

/// The digits of a short bootstrapping code. No `Copy` and no `Clone`; its `Debug` shows only its name.
pub(crate) struct ShortCodeDigits {
    digits: Zeroizing<[u8; MAX_SHORT_CODE_DIGITS]>,
    count: usize,
}

impl ShortCodeDigits {
    /// The code `typed` in a suite whose codes have `count` digits; `None` if it is none of them: another
    /// number of characters, one that is no digit, or a number that format 8.6 excludes.
    #[must_use]
    pub(crate) fn new(typed: &[u8], count: usize) -> Option<Self> {
        let mut code = Self { digits: Zeroizing::new([0; MAX_SHORT_CODE_DIGITS]), count };
        if typed.len() != count || !typed.iter().all(u8::is_ascii_digit) || !is_allowed(typed) {
            return None;
        }
        code.digits.get_mut(..count)?.copy_from_slice(typed);
        Some(code)
    }

    /// The code of `count` digits that is the number `number`; `None` if format 8.6 excludes it or it has
    /// more digits.
    #[must_use]
    pub(crate) fn of_number(number: u64, count: usize) -> Option<Self> {
        let mut code = Self { digits: Zeroizing::new([0; MAX_SHORT_CODE_DIGITS]), count };
        let mut rest = number;
        for digit in code.digits.get_mut(..count)?.iter_mut().rev() {
            let last = u8::try_from(rest.checked_rem(DECIMAL)?).ok()?;
            *digit = ZERO_DIGIT.checked_add(last)?;
            rest = rest.checked_div(DECIMAL)?;
        }
        (rest == 0 && is_allowed(code.as_bytes())).then_some(code)
    }

    /// How many numbers `count` digits write.
    #[must_use]
    pub(crate) fn numbers(count: usize) -> Option<u64> {
        DECIMAL.checked_pow(u32::try_from(count).ok()?)
    }

    /// Its digits in ASCII.
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.digits.get(..self.count).unwrap_or(&[])
    }
}

/// Whether format 8.6 allows the number whose digits are `digits`. It allows those from one to all nines
/// but one, so neither end of them, all zeros and all nines, which are among the codes of one digit
/// repeated; and none whose digits run.
fn is_allowed(digits: &[u8]) -> bool {
    let first = digits.first();
    let repeats = digits.iter().all(|digit| Some(digit) == first);
    !repeats && !RUNNING_CODES.contains(&digits)
}

impl fmt::Debug for ShortCodeDigits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShortCodeDigits")
    }
}

// Its digits erase themselves.
impl ZeroizeOnDrop for ShortCodeDigits {}

/// The counts of failed attempts with a short bootstrapping code, at either side (format 8.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShortCodeFailures {
    /// The failed attempts with this code; with SPAKE2+ at a new device, in this window.
    pub failures: u32,
    /// The failed attempts in a row, in the suite with SESPAKE alone.
    pub in_a_row: u32,
}

/// Whether `suite` checks a short code with SESPAKE, which counts the failed attempts in a row too.
#[must_use]
pub(crate) const fn counts_in_a_row(suite: CipherSuite) -> bool {
    suite.lengths().short_code_device_confirmation.is_some()
}

impl ShortCodeFailures {
    /// The counts with one more failed attempt in `suite`.
    #[must_use]
    pub(crate) const fn raised(self, suite: CipherSuite) -> Self {
        let in_a_row = if counts_in_a_row(suite) { self.in_a_row.saturating_add(1) } else { 0 };
        Self { failures: self.failures.saturating_add(1), in_a_row }
    }

    /// The counts once the attempt that raised them last verified.
    #[must_use]
    pub(crate) const fn lowered(self) -> Self {
        Self { failures: self.failures.saturating_sub(1), in_a_row: 0 }
    }

    /// Whether as many attempts failed as may in all: with the code, or with SPAKE2+ at a new device in one
    /// window.
    #[must_use]
    pub(crate) const fn is_at_total_limit(self) -> bool {
        self.failures >= MAX_SHORT_CODE_FAILURES
    }

    /// Whether the code of a new device is spent in `suite`: nothing takes it again. With SPAKE2+ no code is,
    /// since a new window sets the count back to zero.
    #[must_use]
    pub(crate) const fn is_spent(self, suite: CipherSuite) -> bool {
        counts_in_a_row(suite) && self.is_at_total_limit()
    }

    /// Whether it failed as often in a row as it may.
    #[must_use]
    pub(crate) const fn is_at_row_limit(self) -> bool {
        self.in_a_row >= MAX_SHORT_CODE_FAILURES_IN_A_ROW
    }

    /// Whether no further attempt is taken.
    #[must_use]
    pub(crate) const fn at_limit(self) -> bool {
        self.is_at_total_limit() || self.is_at_row_limit()
    }
}

/// The registration of a short bootstrapping code as its record holds it. It borrows a secret: its `Debug`
/// does not show it.
#[derive(Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ShortCodeRegistration<'a> {
    /// The cipher suite of the device key.
    pub(crate) suite: CipherSuite,
    /// `pbkdf_salt`, Ncs bytes.
    pub(crate) salt: &'a [u8],
    /// `pbkdf_iterations`.
    pub(crate) iterations: NonZeroU32,
    /// `w0 || L` of SPAKE2+, `Q_PW` of SESPAKE.
    pub(crate) registration: &'a [u8],
}

impl fmt::Debug for ShortCodeRegistration<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShortCodeRegistration")
            .field("suite", &self.suite)
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

/// The iterations of PBKDF2 that `suite` takes of `asked`: the fixed number of SESPAKE whatever is asked,
/// else one from `min_pbkdf_iterations` to `max_pbkdf_iterations`; `None` for another.
#[must_use]
pub(crate) fn iterations_of(suite: CipherSuite, asked: u32) -> Option<NonZeroU32> {
    let taken = if counts_in_a_row(suite) { SESPAKE_PBKDF_ITERATIONS } else { asked };
    NonZeroU32::new(taken).filter(|taken| (MIN_PBKDF_ITERATIONS..=MAX_PBKDF_ITERATIONS).contains(&taken.get()))
}

/// Bytes of the salt and of the registration in `suite`; `None` in a suite without short codes.
fn registration_lengths(suite: CipherSuite) -> Option<(usize, usize)> {
    let registration = suite_crypto(suite)?.short_code()?.lengths().registration;
    Some((suite.lengths().short_code_salt?, registration))
}

/// Bytes of the record of a registration in `suite`; 0 in a suite without short codes.
#[must_use]
pub(crate) fn short_code_registration_length(suite: CipherSuite) -> usize {
    registration_lengths(suite)
        .map_or(0, |(salt, registration)| with_header(salt.saturating_add(COUNT_LENGTH).saturating_add(registration)))
}

/// Reads the record of the registration of a short code whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a suite without short codes, iterations or a salt that format 8.6 does
/// not allow in the suite, or a length other than that of the fields.
#[doc(hidden)]
pub fn decode_short_code_registration<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<ShortCodeRegistration<'a>, RecordRefusal> {
    let record = REGISTRATION_RECORD;
    let (mut reader, suite) = open(bytes, record, config)?;
    let (salt_length, length) = registration_lengths(suite).ok_or(RecordRefusal::invalid("cipher_suite"))?;
    let salt = reader.bytes(salt_length, place(record, "pbkdf_salt")).map_err(refused)?;
    // The salt of SESPAKE is a number from 1 on (format 8.6).
    if counts_in_a_row(suite) && salt.iter().all(|byte| *byte == 0) {
        return Err(RecordRefusal::invalid("pbkdf_salt"));
    }
    let named = reader.u32(place(record, "pbkdf_iterations")).map_err(refused)?;
    let iterations = iterations_of(suite, named)
        .filter(|taken| taken.get() == named)
        .ok_or(RecordRefusal::invalid("pbkdf_iterations"))?;
    let registration = reader.bytes(length, place(record, "registration")).map_err(refused)?;
    close(&reader)?;
    Ok(ShortCodeRegistration { suite, salt, iterations, registration })
}

/// Writes the record of `registration` in its current form into the start of `out`, and returns its
/// length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short or a field has a wrong length, which the core never
/// gives.
pub(crate) fn encode_short_code_registration(
    registration: &ShortCodeRegistration<'_>,
    out: &mut [u8],
) -> Result<usize, Status> {
    let record = REGISTRATION_RECORD;
    let lengths = registration_lengths(registration.suite).ok_or(Status::Internal)?;
    if (registration.salt.len(), registration.registration.len()) != lengths {
        return Err(Status::Internal);
    }
    encode_group_record(
        RecordKind::ShortCodeRegistration,
        registration.suite,
        &|sink| {
            sink.put(registration.salt, place(record, "pbkdf_salt"))?;
            sink.put(&registration.iterations.get().to_be_bytes(), place(record, "pbkdf_iterations"))?;
            sink.put(registration.registration, place(record, "registration"))
        },
        out,
    )
}

/// Reads the record of the failed attempts whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD` for a count past its limit, more failed attempts in a row than in all, or
/// a length other than that of the fields.
#[doc(hidden)]
pub fn decode_short_code_failures(bytes: &[u8]) -> Result<ShortCodeFailures, RecordRefusal> {
    let record = FAILURES_RECORD;
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, place(record, "header")).map_err(refused)?;
    let failures = reader.u32(place(record, "failures")).map_err(refused)?;
    let in_a_row = reader.u32(place(record, "failures_in_a_row")).map_err(refused)?;
    close(&reader)?;
    if failures > MAX_SHORT_CODE_FAILURES {
        return Err(RecordRefusal::invalid("failures"));
    }
    if in_a_row > failures.min(MAX_SHORT_CODE_FAILURES_IN_A_ROW) {
        return Err(RecordRefusal::invalid("failures_in_a_row"));
    }
    Ok(ShortCodeFailures { failures, in_a_row })
}

/// Writes the record of `counts` in its current form into the start of `out`, and returns its length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, which the core never gives.
pub(crate) fn encode_short_code_failures(counts: ShortCodeFailures, out: &mut [u8]) -> Result<usize, Status> {
    let record = FAILURES_RECORD;
    let kind = u16::try_from(RecordKind::ShortCodeFailures.value()).map_err(|_| Status::Internal)?;
    let mut writer = SliceWriter::new(out);
    let parts: [(&[u8], &'static str); 4] = [
        (&kind.to_be_bytes(), "kind"),
        (&SHORT_CODE_FAILURES_FORM.to_be_bytes(), "form"),
        (&counts.failures.to_be_bytes(), "failures"),
        (&counts.in_a_row.to_be_bytes(), "failures_in_a_row"),
    ];
    for (bytes, field) in parts {
        writer.put(bytes, place(record, field)).map_err(|_| Status::Internal)?;
    }
    Ok(writer.written())
}
