// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A writer and a reader of the bodies of docs/spec/membership-request.md, written from its text.

use crate::messages::{ExchangeId, Reader, code};

/// Membership Request (membership-request.md 1.3).
pub const MEMBERSHIP_REQUEST: u16 = 0x0005;

/// The operations (membership-request.md 9.1).
pub mod operation {
    /// A group member conveys the code of a new device.
    pub const CONVEY_CODE: u8 = 0x01;
    /// A group member asks for a code for a new device.
    pub const ISSUE_CODE: u8 = 0x02;
    /// A group member asks what has become of a code.
    pub const CODE_STATE: u8 = 0x03;
    /// A group member says that it is leaving the group.
    pub const LEAVE: u8 = 0x04;
    /// The values that nobody assigned: the reserved one, the first after those assigned, and the last.
    pub const NOT_ASSIGNED: [u8; 3] = [0x00, 0x05, 0xFF];
}

/// The forms of a conveyed code (membership-request.md 9.2).
pub mod form {
    /// A whole `BootstrappingCodeFromDevice`.
    pub const DEVICE_CODE: u8 = 0x01;
    /// The digits of a short bootstrapping code.
    pub const SHORT_CODE: u8 = 0x02;
    /// The values that nobody assigned: the reserved one, the first after those assigned, and the last.
    pub const NOT_ASSIGNED: [u8; 3] = [0x00, 0x03, 0xFF];
}

/// What has become of a code (membership-request.md 9.3).
pub mod state {
    /// The host waits for a new device with the code.
    pub const OPEN: u8 = 0x01;
    /// The host holds the admission request of a new device.
    pub const AWAITING_DECISION: u8 = 0x02;
    /// The host has taken a group state that names the new device.
    pub const ADMITTED: u8 = 0x03;
    /// The group owner refused the new device.
    pub const REFUSED: u8 = 0x04;
    /// The time of the code passed.
    pub const EXPIRED: u8 = 0x05;
    /// The host closed the short code after failed checks.
    pub const CHECKS_FAILED: u8 = 0x06;
    /// The code was closed before its time.
    pub const REVOKED: u8 = 0x07;
    /// The host knows nothing of the code.
    pub const UNKNOWN: u8 = 0x08;
    /// The values that nobody assigned: the reserved one, the first after those assigned, and the last.
    pub const NOT_ASSIGNED: [u8; 3] = [0x00, 0x09, 0xFF];
}

/// The body of a request (membership-request.md 3.1 to 3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembershipBody {
    /// A group member conveys a code.
    Convey {
        /// One of the values of `form`.
        form: u8,
        /// The whole code.
        code: Vec<u8>,
    },
    /// A group member asks for a code.
    Issue,
    /// A group member asks about the code that this exchange brought.
    State(ExchangeId),
    /// A group member is leaving.
    Leave,
}

impl MembershipBody {
    /// The request that conveys the code of a new device.
    #[must_use]
    pub fn device_code(code: &[u8]) -> Self {
        Self::Convey { form: form::DEVICE_CODE, code: code.to_vec() }
    }

    /// The request that conveys the digits of a short code.
    #[must_use]
    pub fn short_code(digits: &str) -> Self {
        Self::Convey { form: form::SHORT_CODE, code: digits.as_bytes().to_vec() }
    }

    /// Its bytes.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        match self {
            Self::Convey { form, code } => [&[operation::CONVEY_CODE, *form], code.as_slice()].concat(),
            Self::Issue => vec![operation::ISSUE_CODE],
            Self::State(exchange) => [&[operation::CODE_STATE], exchange.write().as_slice()].concat(),
            Self::Leave => vec![operation::LEAVE],
        }
    }

    /// Reads the fields the document defines, in a cipher suite whose short codes have `digits` digits, or that has
    /// none. The bytes after the fields are skipped where a later version may add some (Section 3). Whether a code of
    /// the right form is one the host can open is not looked at here.
    ///
    /// # Errors
    ///
    /// The code of the error with which the host answers such a body.
    pub fn read(body: &[u8], digits: Option<usize>) -> Result<Self, u16> {
        let mut reader = Reader::new(body);
        // An operation or a form that is left out is as one that is not known (Section 3.5).
        let operation = reader.number_u8().map_err(|_| code::NOT_SUPPORTED)?;
        match operation {
            operation::CONVEY_CODE => {
                let form = reader.number_u8().map_err(|_| code::NOT_SUPPORTED)?;
                let conveyed = reader.rest();
                match (form, digits) {
                    (form::DEVICE_CODE, _) => {}
                    (form::SHORT_CODE, Some(digits)) => {
                        if conveyed.len() != digits || !conveyed.iter().all(u8::is_ascii_digit) {
                            return Err(code::MALFORMED_REQUEST);
                        }
                    }
                    _ => return Err(code::NOT_SUPPORTED),
                }
                Ok(Self::Convey { form, code: conveyed })
            }
            operation::ISSUE_CODE => Ok(Self::Issue),
            operation::CODE_STATE => {
                ExchangeId::read(&mut reader).map(Self::State).map_err(|_| code::MALFORMED_REQUEST)
            }
            operation::LEAVE => Ok(Self::Leave),
            _ => Err(code::NOT_SUPPORTED),
        }
    }
}

/// The value of a state that a requester reads: one that it does not know is `unknown` (Section 3.3).
#[must_use]
pub fn read_state(value: u8) -> u8 {
    if (state::OPEN..=state::UNKNOWN).contains(&value) { value } else { state::UNKNOWN }
}

/// Whether the digits are a short bootstrapping code of a cipher suite whose codes have as many: every digit the same,
/// and the digits in order from 1 up or down to 1 are none (format 8.6).
#[must_use]
pub fn is_short_code(digits: &str) -> bool {
    /// The digits in order from 1 on, as far as the longest code goes, where 0 follows 9.
    const RISING: &str = "12345678901";
    let falling = match digits.len() {
        8 => "87654321",
        _ => "10987654321",
    };
    let first = digits.chars().next();
    digits.chars().any(|digit| Some(digit) != first) && !RISING.starts_with(digits) && digits != falling
}

/// `digits` digits of which each follows the one before by `step`, where 0 follows 9 and 9 follows 0.
#[must_use]
pub fn digits_in_order(first: u8, step: u8, digits: usize) -> String {
    (0..digits)
        .scan(first, |next, _| {
            let digit = *next;
            *next = digit.wrapping_add(step) % 10;
            Some(char::from(digit.wrapping_add(b'0')))
        })
        .collect()
}

/// The numbers with as many digits that are no short codes, of those with equal digits two (format 8.6).
#[must_use]
pub fn numbers_that_are_no_codes(digits: Option<usize>) -> Vec<String> {
    let Some(digits) = digits else { return Vec::new() };
    let down_from = if digits == 8 { 8 } else { 1 };
    [(0, 0), (9, 0), (1, 1), (down_from, 9)].map(|(first, step)| digits_in_order(first, step, digits)).to_vec()
}

/// Numbers with `digits` digits that differ little from those the format leaves out.
#[must_use]
pub fn numbers_close_to_those_left_out(digits: usize) -> Vec<String> {
    let zeros = "0".repeat(digits.saturating_sub(1));
    let rising = digits_in_order(1, 1, digits);
    let all_but_one = rising.get(..digits.saturating_sub(1)).unwrap_or_default();
    vec![
        format!("{zeros}1"),
        format!("1{zeros}"),
        digits_in_order(0, 1, digits),
        digits_in_order(9, 9, digits),
        digits_in_order(2, 1, digits),
        format!("{all_but_one}0"),
    ]
}

/// The kinds of bootstrapping codes this protocol carries (format 8.1).
pub mod code_kind {
    /// A code that the host issues.
    pub const OF_THE_HOST: u8 = 0x0B;
    /// A code that a new device issues.
    pub const OF_A_NEW_DEVICE: u8 = 0x0D;
}

/// Whether the bytes have the form of a whole code of this kind, whose fields after the header are `known` bytes long: a code
/// of a later minor version may have more (format 3, 8.1). The fields are secrets and the references of keys, so that every
/// value of them may be a code.
#[must_use]
pub fn has_the_form_of_a_code(bytes: &[u8], kind: u8, known: usize) -> bool {
    /// The one major version there is.
    const MAJOR_VERSION: u8 = 1;
    let Some(([major, minor, read_kind], rest)) = bytes.split_first_chunk::<3>() else { return false };
    let Some((length, fields)) = rest.split_first_chunk::<4>() else { return false };
    let whole = u32::try_from(fields.len()) == Ok(u32::from_be_bytes(*length));
    let fits = if *minor == 0 { fields.len() == known } else { fields.len() >= known };
    (*major, *read_kind) == (MAJOR_VERSION, kind) && whole && fits
}
