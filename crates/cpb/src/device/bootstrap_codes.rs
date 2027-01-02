// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping codes (format 8.1, 8.6; `api.md` 7.2, 7.3): the forms a code can take, and the table of
//! the codes a host keeps open, the short ones that a person typed included.
//!
//! The code secret is a secret of its own type, `CodeSecret`, erased when dropped. A code carries no
//! expiry time: the host keeps the time at which it closes. A code is closed at that time itself, as
//! a session ends at the end of its lifetime. A code that closed is kept, without its secret, until
//! the application is told of it; its entry is free for another code meanwhile, whatever closed it,
//! once no bootstrapping made with it goes on.
//!
//! | Entry of the table | Meaning | Secret |
//! | --- | --- | --- |
//! | `code_id` | the number the application closes the code by, never 0 | no |
//! | `closes_at` | the time at which it closes, in milliseconds | no |
//! | `form` | who issued it, and whether it names the new device | no |
//! | `new_device` | the key reference it names, if it does | no |
//! | `number` | the code number, `RefHash("CPB code number", code_secret)`; of a short code, that of the `pbkdf_salt` announced last, and none before | no |
//! | `secret` | `code_secret`, or the digits of a short code and its failed attempts | yes |
//! | `note` | the note the application keeps with it, for the admission request made with it | no |

use core::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::failure::{Failure, SECTION_ARGUMENTS, SECTION_LIMITS};
use super::host_part::HostPart;
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::Rule;
use super::receive::rule_of;
use super::session::MILLISECONDS_PER_SECOND;
use super::short_code_records::{ShortCodeDigits, ShortCodeFailures};
use crate::codec::{
    AnyMessage, BootstrappingCode, BootstrappingCodeFromDevice, BootstrappingCodeNamedDevice, CODE_SECRET_LENGTH,
    CipherSuite, EncodeError, Group, MessageKind, OWN_MINOR_VERSION, RefHashInput, RefHashValue, Sink, label,
};
use crate::crypto::schedule::{ScheduleError, ref_hash};
use crate::crypto::{SuiteCrypto, equal_in_constant_time};
use crate::status::Status;

/// The secret of a bootstrapping code. No `Copy` and no `Clone`; its `Debug` shows only its name.
pub(crate) struct CodeSecret(Zeroizing<[u8; CODE_SECRET_LENGTH]>);

impl CodeSecret {
    /// The secret `bytes`, or `None` if they are not Ncode bytes.
    #[must_use]
    pub(crate) fn new(bytes: &[u8]) -> Option<Self> {
        let mut secret = Self(Zeroizing::new([0; CODE_SECRET_LENGTH]));
        if bytes.len() != CODE_SECRET_LENGTH {
            return None;
        }
        secret.0.copy_from_slice(bytes);
        Some(secret)
    }

    /// Its bytes.
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &*self.0
    }
}

impl fmt::Debug for CodeSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CodeSecret")
    }
}

// Its bytes erase themselves.
impl ZeroizeOnDrop for CodeSecret {}

/// The form of a bootstrapping code (format 8.1, 8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeForm {
    /// `BootstrappingCode`: issued by the host, for any new device.
    ByHost,
    /// `BootstrappingCodeNamedDevice`: issued by the host, for the new device it names.
    ByHostNamed,
    /// `BootstrappingCodeFromDevice`: issued by the new device, which it names.
    ByDevice,
    /// A short bootstrapping code, which a person typed on the host; it names no device.
    Short,
}

impl CodeForm {
    /// The kind of its message, which the signature of the new device covers (format 8.2, 8.6).
    #[must_use]
    pub(crate) const fn message_kind(self) -> MessageKind {
        match self {
            Self::ByHost => MessageKind::BootstrappingCode,
            Self::ByHostNamed => MessageKind::BootstrappingCodeNamedDevice,
            Self::ByDevice => MessageKind::BootstrappingCodeFromDevice,
            Self::Short => MessageKind::ShortCodeAnnouncement,
        }
    }
}

/// What a bootstrapping code names, without its secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeNames<'a> {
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
    pub(crate) const fn form(&self) -> CodeForm {
        match self {
            Self::ByHost { new_device: None, .. } => CodeForm::ByHost,
            Self::ByHost { new_device: Some(_), .. } => CodeForm::ByHostNamed,
            Self::ByDevice { .. } => CodeForm::ByDevice,
        }
    }

    /// The key reference of the new device the code names, if it names one.
    #[must_use]
    pub(crate) const fn new_device(&self) -> Option<&'a [u8]> {
        match self {
            Self::ByHost { new_device, .. } => *new_device,
            Self::ByDevice { new_device } => Some(new_device),
        }
    }
}

/// A bootstrapping code as read. It borrows the secret from the bytes read; its `Debug` does not show
/// it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadCode<'a> {
    /// `code_secret`, Ncode bytes.
    pub(crate) secret: &'a [u8],
    /// What the code names.
    pub(crate) names: CodeNames<'a>,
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
pub(crate) fn read_code(bytes: &[u8], suite: CipherSuite) -> Result<ReadCode<'_>, Rule> {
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

/// The failure of a call that was given a code which breaks `rule` as it is read: a tail longer than
/// the core holds is beyond its limits (format 3.3), and anything else is no code.
pub(super) const fn code_refused(rule: Rule, location: &'static core::ffi::CStr) -> Failure {
    let (status, section) = match rule {
        Rule::Capacity => (Status::Capacity, SECTION_LIMITS),
        _ => (Status::InvalidArgument, SECTION_ARGUMENTS),
    };
    Failure::new(status, section, location).with_rule(rule)
}

/// Writes the bootstrapping code with `secret` that names `names`, in `suite`.
///
/// # Errors
///
/// A name has the wrong length for `suite`, or the sink is full.
pub(crate) fn write_code(
    suite: CipherSuite,
    secret: &CodeSecret,
    names: &CodeNames<'_>,
    sink: &mut dyn Sink,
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
pub(crate) fn code_number(crypto: &dyn SuiteCrypto, secret: &[u8]) -> Result<KeyReference, ScheduleError> {
    let mut hash = [0; MAX_HASH_LENGTH];
    let length = crypto.suite().lengths().hash;
    let number = hash.get_mut(..length).ok_or(crate::crypto::CryptoError::Length)?;
    ref_hash(crypto, &RefHashInput { label: label::CODE_NUMBER, value: RefHashValue::Bytes(secret) }, number)?;
    KeyReference::new(number).ok_or(crate::crypto::CryptoError::Length.into())
}

/// The most bytes of the note of a code (`CPB_MAX_CODE_NOTE_LENGTH`).
pub const MAX_CODE_NOTE_LENGTH: usize = 80;
/// The room for the note of a code in this build: only a host keeps one.
pub(crate) const CODE_NOTE_ROOM: usize = if HostPart::OF_THIS_BUILD.is_some() { MAX_CODE_NOTE_LENGTH } else { 0 };

/// The note the application keeps with a code: bytes that the core does not read and sends to nobody. They are
/// erased when dropped.
pub(crate) struct CodeNote {
    bytes: Zeroizing<[u8; CODE_NOTE_ROOM]>,
    length: u8,
}

impl CodeNote {
    /// No note.
    fn none() -> Self {
        Self { bytes: Zeroizing::new([0; CODE_NOTE_ROOM]), length: 0 }
    }

    /// The note `bytes`; `None` if they are too many.
    #[must_use]
    pub(crate) fn new(bytes: &[u8]) -> Option<Self> {
        let mut note = Self::none();
        note.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        note.length = u8::try_from(bytes.len()).ok()?;
        Some(note)
    }

    /// Its bytes; none if there is no note.
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.length)).unwrap_or_default()
    }
}

impl fmt::Debug for CodeNote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("CodeNote").field("length", &self.length).finish_non_exhaustive()
    }
}

/// The secret of a code the host keeps open.
#[derive(Debug)]
pub(crate) enum OpenSecret {
    /// `code_secret` (format 8.1).
    Long(CodeSecret),
    /// The digits a person typed, and the failed attempts with them (format 8.6).
    Short {
        /// The digits.
        digits: ShortCodeDigits,
        /// The failed attempts.
        failures: ShortCodeFailures,
    },
}

/// A bootstrapping code the host keeps open.
#[derive(Debug)]
pub(crate) struct OpenCode {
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
    secret: OpenSecret,
    /// The note the application keeps with it.
    note: CodeNote,
    /// Only a host keeps codes open.
    _part: HostPart,
}

impl OpenCode {
    /// The number the host gave it.
    #[must_use]
    pub(crate) const fn code_id(&self) -> u32 {
        self.code_id
    }

    /// Its form.
    #[must_use]
    pub(crate) const fn form(&self) -> CodeForm {
        self.form
    }

    /// The key reference of the new device it names, if it names one.
    #[must_use]
    pub(crate) fn new_device(&self) -> Option<&[u8]> {
        (self.new_device != KeyReference::NONE).then(|| self.new_device.as_bytes())
    }

    /// The bytes of the note the application keeps with it; none if it keeps no note.
    #[must_use]
    pub(crate) fn note(&self) -> &[u8] {
        self.note.as_bytes()
    }

    /// Its code secret; `None` for a short code.
    #[must_use]
    pub(crate) const fn secret(&self) -> Option<&CodeSecret> {
        match &self.secret {
            OpenSecret::Long(secret) => Some(secret),
            OpenSecret::Short { .. } => None,
        }
    }

    /// The digits of a short code, and the failed attempts with it; `None` for another code.
    #[must_use]
    pub(crate) const fn short(&self) -> Option<(&ShortCodeDigits, ShortCodeFailures)> {
        match &self.secret {
            OpenSecret::Long(_) => None,
            OpenSecret::Short { digits, failures } => Some((digits, *failures)),
        }
    }

    /// Whether `secret` is of the same code: of the same number, or of the same digits.
    fn is_same(&self, number: &KeyReference, secret: &OpenSecret) -> bool {
        match (&self.secret, secret) {
            (OpenSecret::Long(_), OpenSecret::Long(_)) => self.number == *number,
            (OpenSecret::Short { digits, .. }, OpenSecret::Short { digits: other, .. }) => {
                equal_in_constant_time(digits.as_bytes(), other.as_bytes())
            }
            _ => false,
        }
    }
}

/// Why a code closed (`cpb_code_close_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeCloseReason {
    /// `CPB_CODE_USED`: a new device was bootstrapped with it.
    Used,
    /// `CPB_CODE_TIME_PASSED`: its time passed.
    TimePassed,
    /// `CPB_CODE_FAILED_CHECKS`: a short code failed its checks (format 8.6).
    FailedChecks,
    /// `CPB_CODE_REVOKED`: the application closed it before its time.
    Revoked,
    /// `CPB_CODE_OWNER_KEY_UPDATED`: the owner key was updated on this host, which had issued it (format
    /// 8.1).
    OwnerKeyUpdated,
}

impl CodeCloseReason {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 5] = [Self::Used, Self::TimePassed, Self::FailedChecks, Self::Revoked, Self::OwnerKeyUpdated];

    /// Its value of `cpb_code_close_reason`.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Used => 0,
            Self::TimePassed => 1,
            Self::FailedChecks => 2,
            Self::Revoked => 3,
            Self::OwnerKeyUpdated => 4,
        }
    }
}

/// A code that closed, until the application is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClosedCode {
    /// The number the host gave it.
    pub(crate) code_id: u32,
    /// Its code number.
    pub(crate) code_number: KeyReference,
    /// The new device that was answered with it; none if none was.
    pub(crate) device: KeyReference,
    /// Why it closed.
    pub(crate) reason: CodeCloseReason,
    /// Whether the admission request made with it is reported first: it is told after that.
    waits_for_request: bool,
}

/// What an entry of the table of codes holds.
#[derive(Debug, Default)]
enum CodeEntry {
    /// Nothing.
    #[default]
    Free,
    /// An open code.
    Open(OpenCode),
    /// A code that closed, whose secret is erased.
    Closed(ClosedCode),
}

/// The codes one entry of the table holds at most: one open or closed, and one that closed before it.
pub(crate) const CODES_OF_A_SLOT: usize = 2;

/// One entry of the table of codes.
#[derive(Debug, Default)]
pub struct CodeSlot {
    entry: CodeEntry,
    /// A code that closed here, until the application is told: the entry itself is free for another
    /// code meanwhile.
    ended: Option<ClosedCode>,
}

impl CodeSlot {
    /// The code it holds, if that is open.
    const fn open(&self) -> Option<&OpenCode> {
        match &self.entry {
            CodeEntry::Open(code) => Some(code),
            CodeEntry::Free | CodeEntry::Closed(_) => None,
        }
    }

    /// Whether `code_id` is the number of a code it holds, open or closed.
    fn holds(&self, code_id: u32) -> bool {
        let held = match &self.entry {
            CodeEntry::Open(code) => Some(code.code_id),
            CodeEntry::Closed(code) => Some(code.code_id),
            CodeEntry::Free => None,
        };
        held == Some(code_id) || self.ended.is_some_and(|code| code.code_id == code_id)
    }

    /// Whether it has room for a code.
    pub(super) const fn is_free(&self) -> bool {
        matches!(self.entry, CodeEntry::Free)
    }

    /// Makes room for another code, if the code of the entry closed and waits for no admission request:
    /// it is kept beside the entry until the application is told. A code that closed here before it
    /// and is not told yet has that place, and then the entry stays taken.
    fn make_room(&mut self) {
        if let CodeEntry::Closed(code) = self.entry
            && !code.waits_for_request
            && self.ended.is_none()
        {
            self.ended = Some(code);
            self.entry = CodeEntry::Free;
        }
    }
}

/// A code to open.
#[derive(Debug)]
pub(crate) struct NewCode {
    /// Its form.
    pub(crate) form: CodeForm,
    /// The new device it names, or none.
    pub(crate) new_device: KeyReference,
    /// Its code number; none for a short code, whose salt is not known yet.
    pub(crate) number: KeyReference,
    /// Its secret.
    pub(crate) secret: OpenSecret,
    /// The part of the build that opens it.
    pub(crate) part: HostPart,
}

/// Why a code is not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeRefusal {
    /// The table holds as many codes as `max_bootstrapping_codes` allows. A code that closed counts
    /// while the admission request made with it is not reported, or while a code that closed in the same
    /// entry before it is not told.
    Full,
    /// The same code is open: one code serves one bootstrapping.
    Repeated,
}

/// The open codes over their table, `max_bootstrapping_codes` entries.
#[derive(Debug, Default)]
pub(crate) struct OpenCodes {
    pub(super) last_code_id: u32,
}

impl OpenCodes {
    /// Whether the table has room for one more code.
    #[must_use]
    pub(crate) fn has_room(table: &[CodeSlot]) -> bool {
        table.iter().any(CodeSlot::is_free)
    }

    /// Opens `code` at `now` for `valid_seconds` and gives its number.
    ///
    /// # Errors
    ///
    /// The table is full, or the same code is open.
    pub(crate) fn open(
        &mut self,
        table: &mut [CodeSlot],
        code: NewCode,
        now: u64,
        valid_seconds: u32,
    ) -> Result<u32, CodeRefusal> {
        if table.iter().filter_map(CodeSlot::open).any(|open| open.is_same(&code.number, &code.secret)) {
            return Err(CodeRefusal::Repeated);
        }
        let code_id = self.next_code_id(table);
        let slot = table.iter_mut().find(|slot| slot.is_free()).ok_or(CodeRefusal::Full)?;
        slot.entry = CodeEntry::Open(OpenCode {
            code_id,
            closes_at: now.saturating_add(u64::from(valid_seconds).saturating_mul(MILLISECONDS_PER_SECOND)),
            form: code.form,
            new_device: code.new_device,
            number: code.number,
            secret: code.secret,
            note: CodeNote::none(),
            _part: code.part,
        });
        self.last_code_id = code_id;
        Ok(code_id)
    }

    /// The number of the next code: above the last one, never 0, and not that of a code in the table,
    /// also after the numbers begin again.
    fn next_code_id(&self, table: &[CodeSlot]) -> u32 {
        let mut next = self.last_code_id;
        // Of one number more than the codes the entries hold, one at least is free; 0 takes one more.
        for _ in 0..=table.len().saturating_mul(CODES_OF_A_SLOT).saturating_add(1) {
            next = next.wrapping_add(1);
            if next != 0 && !table.iter().any(|slot| slot.holds(next)) {
                break;
            }
        }
        next
    }

    /// The slot of the open code of `number`, a code number of format 8.2; no message names a short code.
    #[must_use]
    pub(crate) fn by_number(table: &[CodeSlot], number: &[u8]) -> Option<usize> {
        table.iter().position(|slot| {
            slot.open().is_some_and(|code| code.form != CodeForm::Short && code.number.as_bytes() == number)
        })
    }

    /// The slot of each open short code with its failed attempts, in the order of the table.
    pub(crate) fn short_codes(table: &[CodeSlot]) -> impl Iterator<Item = (usize, &OpenCode, ShortCodeFailures)> {
        table.iter().enumerate().filter_map(|(slot, entry)| {
            let code = entry.open()?;
            Some((slot, code, code.short()?.1))
        })
    }

    /// Sets the failed attempts with the open short code of slot `slot`.
    pub(crate) fn set_failures(table: &mut [CodeSlot], slot: usize, counts: ShortCodeFailures) {
        if let Some(CodeEntry::Open(OpenCode { secret: OpenSecret::Short { failures, .. }, .. })) =
            table.get_mut(slot).map(|slot| &mut slot.entry)
        {
            *failures = counts;
        }
    }

    /// Sets the code number of the open short code of slot `slot`: that of the salt a new device announced.
    pub(crate) fn set_short_number(table: &mut [CodeSlot], slot: usize, number: KeyReference) {
        if let Some(CodeEntry::Open(code)) = table.get_mut(slot).map(|slot| &mut slot.entry)
            && code.form == CodeForm::Short
        {
            code.number = number;
        }
    }

    /// The slot of the open code the host numbered `code_id`.
    #[must_use]
    pub(crate) fn by_id(table: &[CodeSlot], code_id: u32) -> Option<usize> {
        table.iter().position(|slot| slot.open().is_some_and(|code| code.code_id == code_id))
    }

    /// Keeps `note` with the open code the host numbered `code_id`, in place of the one kept before; `false` if no
    /// code of that number is open.
    pub(crate) fn set_note(table: &mut [CodeSlot], code_id: u32, note: CodeNote) -> bool {
        let open = table.iter_mut().find_map(|slot| match &mut slot.entry {
            CodeEntry::Open(code) if code.code_id == code_id => Some(code),
            CodeEntry::Open(_) | CodeEntry::Free | CodeEntry::Closed(_) => None,
        });
        open.map(|code| code.note = note).is_some()
    }

    /// The code of slot `slot`, if it is open.
    #[must_use]
    pub(crate) fn get(table: &[CodeSlot], slot: usize) -> Option<&OpenCode> {
        table.get(slot)?.open()
    }

    /// The time at which the first open code closes.
    #[must_use]
    pub(crate) fn deadline(table: &[CodeSlot]) -> Option<u64> {
        table.iter().filter_map(CodeSlot::open).map(|code| code.closes_at).min()
    }

    /// The slot of the code whose time passed by `now` first, if any did.
    #[must_use]
    pub(crate) fn passed(table: &[CodeSlot], now: u64) -> Option<usize> {
        table
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| entry.open().map(|code| (code.closes_at, slot)))
            .filter(|(closes_at, _)| *closes_at <= now)
            .min()
            .map(|(_, slot)| slot)
    }

    /// The slot of an open code that the host itself issued, if any is open: it names the Group of the
    /// epoch it was issued in (format 8.1).
    #[must_use]
    pub(crate) fn issued_by_host(table: &[CodeSlot]) -> Option<usize> {
        table.iter().position(|slot| {
            slot.open().is_some_and(|code| matches!(code.form, CodeForm::ByHost | CodeForm::ByHostNamed))
        })
    }

    /// Closes the open code of slot `slot` for `reason` and erases its secret; the application is still
    /// to be told. `device` is the new device that was answered with it, or none. `false` if that code
    /// is not open. Its place is free at once, whatever the reason, unless the code was used, which keeps
    /// its place until the admission request made with it is reported, or a code that closed in the same
    /// entry before it is not told yet.
    pub(crate) fn close(table: &mut [CodeSlot], slot: usize, reason: CodeCloseReason, device: KeyReference) -> bool {
        let Some(entry) = table.get_mut(slot) else { return false };
        let Some((code_id, code_number)) = entry.open().map(|code| (code.code_id, code.number)) else { return false };
        // A code that was used is told after the admission request it brought (format 8.5).
        let waits_for_request = reason == CodeCloseReason::Used;
        entry.entry = CodeEntry::Closed(ClosedCode { code_id, code_number, device, reason, waits_for_request });
        entry.make_room();
        true
    }

    /// The admission request made with the closed code of slot `slot` is reported: the code is told
    /// next, and its place is free.
    pub(crate) fn request_reported(table: &mut [CodeSlot], slot: usize) {
        let Some(slot) = table.get_mut(slot) else { return };
        if let CodeEntry::Closed(code) = &mut slot.entry {
            code.waits_for_request = false;
        }
        slot.make_room();
    }

    /// Takes a closed code to tell the application of, if one is to be told now. Of one entry the code
    /// that closed first is told first, and the place of the later one is free then.
    pub(crate) fn take_closed(table: &mut [CodeSlot]) -> Option<ClosedCode> {
        table.iter_mut().find_map(|slot| {
            let told = slot.ended.take()?;
            slot.make_room();
            Some(told)
        })
    }

    /// Whether the application is still to be told of a code that closed.
    pub(crate) fn has_closed(table: &[CodeSlot]) -> bool {
        table.iter().any(|slot| slot.ended.is_some() || matches!(slot.entry, CodeEntry::Closed(_)))
    }

    /// Forgets every code and erases its secret, without a word to the application.
    pub(crate) fn erase(table: &mut [CodeSlot]) {
        for slot in table {
            *slot = CodeSlot::default();
        }
    }
}
