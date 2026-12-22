// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping codes (format 8.1; `api.md` 7.2): the three forms a code can take, and the table of
//! the codes a host keeps open.
//!
//! The code secret is a secret of its own type, [`CodeSecret`], erased when dropped. A code carries no
//! expiry time: the host keeps the time at which it closes. A code is closed at that time itself, as
//! a session ends at the end of its lifetime.
//!
//! | Entry of the table | Meaning | Secret |
//! | --- | --- | --- |
//! | `code_id` | the number the application closes the code by, never 0 | no |
//! | `closes_at` | the time at which it closes, in milliseconds | no |
//! | `form` | who issued it, and whether it names the new device | no |
//! | `new_device` | the key reference it names, if it does | no |
//! | `number` | the code number, `RefHash("CPB code number", code_secret)` | no |
//! | `secret` | `code_secret` | yes |

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::Rule;
use super::receive::rule_of;
use super::session::MILLISECONDS_PER_SECOND;
use crate::codec::{
    AnyMessage, BootstrappingCode, BootstrappingCodeFromDevice, BootstrappingCodeNamedDevice, CODE_SECRET_LENGTH,
    CipherSuite, EncodeError, Group, MessageKind, OWN_MINOR_VERSION, RefHashInput, RefHashValue, Sink, label,
};
use crate::crypto::SuiteCrypto;
use crate::crypto::schedule::{ScheduleError, ref_hash};

/// The secret of a bootstrapping code. No `Copy` and no `Clone`; its `Debug` shows only its name.
pub struct CodeSecret([u8; CODE_SECRET_LENGTH]);

impl CodeSecret {
    /// The secret `bytes`, or `None` if they are not Ncode bytes.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut secret = Self([0; CODE_SECRET_LENGTH]);
        if bytes.len() != CODE_SECRET_LENGTH {
            return None;
        }
        secret.0.copy_from_slice(bytes);
        Some(secret)
    }

    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for CodeSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CodeSecret")
    }
}

impl Drop for CodeSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for CodeSecret {}

/// The form of a bootstrapping code (format 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeForm {
    /// `BootstrappingCode`: issued by the host, for any new device.
    ByHost,
    /// `BootstrappingCodeNamedDevice`: issued by the host, for the new device it names.
    ByHostNamed,
    /// `BootstrappingCodeFromDevice`: issued by the new device, which it names.
    ByDevice,
}

impl CodeForm {
    /// The kind of its message, which the signature of the new device covers (format 8.2).
    #[must_use]
    pub const fn message_kind(self) -> MessageKind {
        match self {
            Self::ByHost => MessageKind::BootstrappingCode,
            Self::ByHostNamed => MessageKind::BootstrappingCodeNamedDevice,
            Self::ByDevice => MessageKind::BootstrappingCodeFromDevice,
        }
    }
}

/// What a bootstrapping code names, without its secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeNames<'a> {
    /// A code issued by the host: its group and itself, and the new device if the code names one.
    ByHost {
        /// `group`, in the cipher suite the code was read in.
        group: Group<'a>,
        /// `host`, Nh bytes.
        host: &'a [u8],
        /// `new_device`, Nh bytes.
        new_device: Option<&'a [u8]>,
    },
    /// A code issued by the new device.
    ByDevice {
        /// `new_device`, Nh bytes.
        new_device: &'a [u8],
    },
}

impl<'a> CodeNames<'a> {
    /// The form of the code.
    #[must_use]
    pub const fn form(&self) -> CodeForm {
        match self {
            Self::ByHost { new_device: None, .. } => CodeForm::ByHost,
            Self::ByHost { new_device: Some(_), .. } => CodeForm::ByHostNamed,
            Self::ByDevice { .. } => CodeForm::ByDevice,
        }
    }

    /// The key reference of the new device the code names, if it names one.
    #[must_use]
    pub const fn new_device(&self) -> Option<&'a [u8]> {
        match self {
            Self::ByHost { new_device, .. } => *new_device,
            Self::ByDevice { new_device } => Some(new_device),
        }
    }
}

/// A bootstrapping code as read. It borrows the secret from the bytes read; its `Debug` does not show
/// it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReadCode<'a> {
    /// `code_secret`, Ncode bytes.
    pub secret: &'a [u8],
    /// What the code names.
    pub names: CodeNames<'a>,
}

impl fmt::Debug for ReadCode<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ReadCode").field("names", &self.names).finish_non_exhaustive()
    }
}

/// Reads the message `bytes` as a bootstrapping code in `suite`: at the new device the suite of its
/// own key, at the host that of its group (format 8.1, 8.2).
///
/// # Errors
///
/// The rule of format 3.5 the message breaks; `CPB_CHECK_UNKNOWN_KIND` for a message that is no
/// bootstrapping code.
pub fn read_code(bytes: &[u8], suite: CipherSuite) -> Result<ReadCode<'_>, Rule> {
    match AnyMessage::decode(bytes, suite).map_err(|error| rule_of(&error))? {
        AnyMessage::BootstrappingCode(code) => Ok(ReadCode {
            secret: code.code_secret,
            names: CodeNames::ByHost { group: code.group, host: code.host, new_device: None },
        }),
        AnyMessage::BootstrappingCodeNamedDevice(code) => Ok(ReadCode {
            secret: code.code_secret,
            names: CodeNames::ByHost { group: code.group, host: code.host, new_device: Some(code.new_device) },
        }),
        AnyMessage::BootstrappingCodeFromDevice(code) => {
            Ok(ReadCode { secret: code.code_secret, names: CodeNames::ByDevice { new_device: code.new_device } })
        }
        _ => Err(Rule::UnknownKind),
    }
}

/// Writes the bootstrapping code with `secret` that names `names`, in `suite`.
///
/// # Errors
///
/// A name has the wrong length for `suite`, or the sink is full.
pub fn write_code<S: Sink + ?Sized>(
    suite: CipherSuite,
    secret: &CodeSecret,
    names: &CodeNames<'_>,
    sink: &mut S,
) -> Result<(), EncodeError> {
    let (minor_version, code_secret, tail) = (OWN_MINOR_VERSION, secret.as_bytes(), &[][..]);
    match *names {
        CodeNames::ByHost { group, host, new_device: None } => {
            let code = BootstrappingCode { minor_version, code_secret, cipher_suite: suite, group, host, tail };
            AnyMessage::BootstrappingCode(code).encode(suite, sink)
        }
        CodeNames::ByHost { group, host, new_device: Some(new_device) } => {
            let code = BootstrappingCodeNamedDevice {
                minor_version,
                code_secret,
                cipher_suite: suite,
                group,
                host,
                new_device,
                tail,
            };
            AnyMessage::BootstrappingCodeNamedDevice(code).encode(suite, sink)
        }
        CodeNames::ByDevice { new_device } => {
            let code = BootstrappingCodeFromDevice { minor_version, code_secret, new_device, tail };
            AnyMessage::BootstrappingCodeFromDevice(code).encode(suite, sink)
        }
    }
}

/// The code number of `secret`: `RefHash("CPB code number", code_secret)` (format 8.2, 10.4).
///
/// # Errors
///
/// The provider fails, a defect.
pub fn code_number(crypto: &dyn SuiteCrypto, secret: &[u8]) -> Result<KeyReference, ScheduleError> {
    let mut hash = [0; MAX_HASH_LENGTH];
    let length = crypto.suite().lengths().hash;
    let number = hash.get_mut(..length).ok_or(crate::crypto::CryptoError::Length)?;
    ref_hash(crypto, &RefHashInput { label: label::CODE_NUMBER, value: RefHashValue::Bytes(secret) }, number)?;
    KeyReference::new(number).ok_or(crate::crypto::CryptoError::Length.into())
}

/// A bootstrapping code the host keeps open.
#[derive(Debug)]
pub struct OpenCode {
    /// The number the host gave it.
    code_id: u32,
    /// The time at which it closes, in milliseconds.
    closes_at: u64,
    /// Its form.
    form: CodeForm,
    /// The new device it names; none if it names none.
    new_device: KeyReference,
    /// Its code number.
    number: KeyReference,
    /// Its secret.
    secret: CodeSecret,
}

impl OpenCode {
    /// The number the host gave it.
    #[must_use]
    pub const fn code_id(&self) -> u32 {
        self.code_id
    }

    /// Its form.
    #[must_use]
    pub const fn form(&self) -> CodeForm {
        self.form
    }

    /// The key reference of the new device it names, if it names one.
    #[must_use]
    pub fn new_device(&self) -> Option<&[u8]> {
        (self.new_device != KeyReference::NONE).then(|| self.new_device.as_bytes())
    }

    /// Its code number.
    #[must_use]
    pub const fn number(&self) -> &KeyReference {
        &self.number
    }

    /// Its secret.
    #[must_use]
    pub const fn secret(&self) -> &CodeSecret {
        &self.secret
    }
}

/// One entry of the table of open codes.
#[derive(Debug, Default)]
pub struct CodeSlot {
    code: Option<OpenCode>,
}

/// A code to open.
#[derive(Debug)]
pub struct NewCode {
    /// Its form.
    pub form: CodeForm,
    /// The new device it names, or none.
    pub new_device: KeyReference,
    /// Its code number.
    pub number: KeyReference,
    /// Its secret.
    pub secret: CodeSecret,
}

/// Why a code is not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeRefusal {
    /// The table holds as many codes as `max_bootstrapping_codes` allows.
    Full,
    /// A code of the same number is open: one code serves one bootstrapping.
    Repeated,
}

/// The open codes over their table, `max_bootstrapping_codes` entries.
#[derive(Debug, Default)]
pub struct OpenCodes {
    last_code_id: u32,
}

impl OpenCodes {
    /// Codes whose last number was `last_code_id`: for tests of numbers that begin again.
    #[cfg(test)]
    pub(super) const fn numbering_from(last_code_id: u32) -> Self {
        Self { last_code_id }
    }

    /// Whether the table has room for one more code.
    #[must_use]
    pub fn has_room(table: &[CodeSlot]) -> bool {
        table.iter().any(|slot| slot.code.is_none())
    }

    /// Opens `code` at `now` for `valid_seconds` and gives its number.
    ///
    /// # Errors
    ///
    /// The table is full, or a code of the same code number is open.
    pub fn open(
        &mut self,
        table: &mut [CodeSlot],
        code: NewCode,
        now: u64,
        valid_seconds: u32,
    ) -> Result<u32, CodeRefusal> {
        if Self::by_number(table, code.number.as_bytes()).is_some() {
            return Err(CodeRefusal::Repeated);
        }
        let code_id = self.next_code_id(table);
        let slot = table.iter_mut().find(|slot| slot.code.is_none()).ok_or(CodeRefusal::Full)?;
        slot.code = Some(OpenCode {
            code_id,
            closes_at: now.saturating_add(u64::from(valid_seconds).saturating_mul(MILLISECONDS_PER_SECOND)),
            form: code.form,
            new_device: code.new_device,
            number: code.number,
            secret: code.secret,
        });
        self.last_code_id = code_id;
        Ok(code_id)
    }

    /// The number of the next code: above the last one, never 0, and not that of an open code, also
    /// after the numbers begin again.
    fn next_code_id(&self, table: &[CodeSlot]) -> u32 {
        let mut next = self.last_code_id;
        // Of one number more than there are entries, one at least is free; 0 takes one more.
        for _ in 0..=table.len().saturating_add(1) {
            next = next.wrapping_add(1);
            if next != 0 && Self::by_id(table, next).is_none() {
                break;
            }
        }
        next
    }

    /// The slot of the open code of `number`, a code number.
    #[must_use]
    pub fn by_number(table: &[CodeSlot], number: &[u8]) -> Option<usize> {
        table.iter().position(|slot| slot.code.as_ref().is_some_and(|code| code.number.as_bytes() == number))
    }

    /// The slot of the open code the host numbered `code_id`.
    #[must_use]
    pub fn by_id(table: &[CodeSlot], code_id: u32) -> Option<usize> {
        table.iter().position(|slot| slot.code.as_ref().is_some_and(|code| code.code_id == code_id))
    }

    /// The code of slot `slot`, if it is open.
    #[must_use]
    pub fn get(table: &[CodeSlot], slot: usize) -> Option<&OpenCode> {
        table.get(slot)?.code.as_ref()
    }

    /// The time at which the first open code closes.
    #[must_use]
    pub fn deadline(table: &[CodeSlot]) -> Option<u64> {
        table.iter().filter_map(|slot| slot.code.as_ref()).map(|code| code.closes_at).min()
    }

    /// The slot of the code whose time passed by `now` first, if any did.
    #[must_use]
    pub fn passed(table: &[CodeSlot], now: u64) -> Option<usize> {
        table
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| entry.code.as_ref().map(|code| (code.closes_at, slot)))
            .filter(|(closes_at, _)| *closes_at <= now)
            .min()
            .map(|(_, slot)| slot)
    }

    /// Closes the code of slot `slot` and erases its secret; gives its number.
    pub fn close(table: &mut [CodeSlot], slot: usize) -> Option<u32> {
        table.get_mut(slot)?.code.take().map(|code| code.code_id)
    }

    /// Closes every code and erases its secret, without a word to the application.
    pub fn erase(table: &mut [CodeSlot]) {
        for slot in table {
            slot.code = None;
        }
    }
}
