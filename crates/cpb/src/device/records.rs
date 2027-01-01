// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of the core and their forms (`api.md` 5.2 and Appendix A.4).
//!
//! The interface names each record and its meaning, and says that it begins with its kind and the
//! version of its form; the rest of its bytes is the library's own. Every number is unsigned and
//! in network byte order (format 2.1). A record holds nothing but its fields: no padding, no
//! bytes after the last field.
//!
//! | Kind | Index | Form | Fields after `kind` (u16) and `form` (u16) | Length | Secret |
//! | --- | --- | --- | --- | --- | --- |
//! | `CPB_RECORD_DEVICE_KEY` (1) | 0 | 1 | `cipher_suite` (u16); `location` (u8): 0 when the core holds the private key, 1 when a key store outside holds it; with 0, `candidate`, the bytes from which the key pair is made (FIPS 186-5, Appendix A.2.2; FIPS 204, Algorithm 6; RFC 7091, Section 6.1), as many as the suite's device signature takes; `public_key`, Nkd bytes | 7 + candidate + Nkd, or 7 + Nkd | with 0 only |
//! | `CPB_RECORD_BOOT_COUNT_AND_SEED` (2) | 0 | 1 | `boot_count` (u32); `value` and `key`, `V` and `Key` of `HMAC_DRBG` with SHA-256, 32 bytes each; `reseed_counter` (u64), from 1 to 2^48 + 1 (NIST SP 800-90A, Section 10.1.2) | 80 | yes |
//! | `CPB_RECORD_GROUP` (3) | 0 | 1 | `cipher_suite` (u16); `Group` (format 5) | 6 + Nko + 2 + Nh | no |
//! | `CPB_RECORD_GROUP_STATE` (4) | 0 or 1 | 1 | as [`super::group`] says: `cipher_suite` (u16); `generation` (u32); the group name if the core holds it; the `GroupState` (format 6.1) as it came, its tail included | see [`super::group`] | no |
//! | `CPB_RECORD_OWN_LINE` (5) | 0 or 1 | 1 | as [`super::group`] says: `cipher_suite` (u16); `generation` (u32); `ProvenLine` (format 6.2): the device's line and its proof; its display name if the core holds it | see [`super::group`] | no |
//! | `CPB_RECORD_HOST_LINE` (6) | 0 or 1 | 1 | `cipher_suite` (u16); `generation` (u32); `ProvenLine`: the host's line and its proof | 10 + the two | no |
//! | `CPB_RECORD_CERTIFICATE_NUMBER` (7) | 0 | 1 | `cipher_suite` (u16); `group_state_hash`, Nh bytes, `RefHash("CPB group state", to_be_signed)` of the group state certified; `host_number` (u32); `certificate_hash`, Nh bytes, `RefHash("CPB group state certificate", to_be_signed)` (format 6.7, 10.4) | 10 + 2 Nh | no |
//! | `CPB_RECORD_FULL_GROUP_STATE` (13) | 0 | 1 | `cipher_suite` (u16); the `FullGroupState` (format 6.4) as the host took it, its tails included | 6 + the full group state | no |
//! | `CPB_RECORD_GROUP_STATE_CERTIFICATE` (15) | 0 | 1 | `cipher_suite` (u16); the `GroupStateCertificate` (format 6.7) the host last issued, signed | 6 + the group state certificate | no |
//! | `CPB_RECORD_COPIED_KEY_EVIDENCE` (9), `CPB_RECORD_COPIED_KEY_REFERENCE` (10) | the slot | 1 | as [`super::copied`] says | see [`super::copied`] | no |
//! | `CPB_RECORD_UPDATE_UNAVAILABLE` (11) | 0 | 1 | none (format 9.8) | 4 | no |
//! | `CPB_RECORD_GROUP_CLOSURE` (12) | 0 | 1 | `cipher_suite` (u16); the `GroupClosure` (format 6.6) as it came, its tail included | 6 + the group closure | no |
//! | `CPB_RECORD_ADMISSION_REQUEST` (19) | the slot | 1 | as [`super::bootstrap_requests`] says | see [`super::bootstrap_requests`] | no |
//! | `CPB_RECORD_RECOVERY_KEY_PROOF` (31), `CPB_RECORD_APPROVED_CHANGE` (32) | 0 | 1 | as [`super::approved`] says | see [`super::approved`] | no |
//! | `CPB_RECORD_SHORT_CODE_REGISTRATION` (27), `CPB_RECORD_SHORT_CODE_FAILURES` (28) | 0 | 1 | as [`super::short_code_records`] says | see [`super::short_code_records`] | the first |
//! | `CPB_RECORD_REMOVED` (26) | 0 | 2 | `epoch` (u16) and `group_state_number` (u32) of the group state that removed the device (format 7.6, 9.7); form 1 has no `epoch` | 10; 8 in form 1 | no |
//!
//! `CPB_RECORD_GROUP_COPY` (33) has no kind and form before it: its bytes are the `GroupCopy` message of
//! format 11.5, which another device takes, and the core gives 0 as its version.
//!
//! A record the application gives back is untrusted input: the application must keep it, but
//! seals it only where it should (`api.md` 5.2), so its bytes may have been changed or cut. It is
//! read as strictly as a message: every field in its one encoding, its length exactly that of its
//! fields, its cipher suite one of the configuration, and a device key whose public key is the
//! one its candidate makes. A record of a kind this library writes no form of, or of another index,
//! is not one the core asked to store. The records of the group are checked together when the first
//! session starts (see [`super::group`]).

use zeroize::Zeroizing;

use crate::codec::{CipherSuite, Number, Place, Reader, Sink, SliceWriter};
use crate::crypto::drbg::{HmacDrbg, OUTPUT_LENGTH, RESEED_INTERVAL};
use crate::status::Status;

use super::config::{Config, device_candidate_length};
use super::ending::Removal;
use super::group;
use super::host;
use super::names::{KeyLocation, RecordKind};

/// Bytes of `kind` and `form`, which every record begins with.
#[doc(hidden)]
pub const RECORD_HEADER_LENGTH: usize = 4;

/// The form of `CPB_RECORD_DEVICE_KEY` that this library writes.
pub(crate) const DEVICE_KEY_FORM: u16 = 1;

/// The form of `CPB_RECORD_BOOT_COUNT_AND_SEED` that this library writes.
pub(crate) const BOOT_COUNT_AND_SEED_FORM: u16 = 1;

/// The form of `CPB_RECORD_REMOVED` that this library writes.
pub(crate) const REMOVED_FORM: u16 = 2;
/// The earlier form of `CPB_RECORD_REMOVED`, which does not hold the epoch of the group state.
pub(crate) const REMOVED_FORM_WITHOUT_EPOCH: u16 = 1;

/// The form of `CPB_RECORD_SHOWN_GROUP_STATE` that this library writes.
pub(crate) const SHOWN_GROUP_STATE_FORM: u16 = 1;

/// The index of a record of which the core keeps one.
pub(crate) const ONLY_INDEX: u32 = 0;

/// `location` of a device key whose private key the core holds.
pub(crate) const LOCATION_IN_LIBRARY: u8 = 0;

/// `location` of a device key held by a key store outside the library.
pub(crate) const LOCATION_EXTERNAL: u8 = 1;

/// Bytes of `cipher_suite` and `location` of the device key record.
const DEVICE_KEY_FIXED_FIELDS: usize = 3;

/// Bytes of `boot_count`.
const BOOT_COUNT_LENGTH: usize = 4;

/// Bytes of `reseed_counter`.
const RESEED_COUNTER_LENGTH: usize = 8;

/// Bytes of the record of the boot count and the random seed in its form 1.
pub(crate) const BOOT_COUNT_AND_SEED_LENGTH: usize =
    RECORD_HEADER_LENGTH + BOOT_COUNT_LENGTH + OUTPUT_LENGTH + OUTPUT_LENGTH + RESEED_COUNTER_LENGTH;

/// The least `reseed_counter` of a working state of `HMAC_DRBG` (SP 800-90A, Section 10.1.2.3).
const LEAST_RESEED_COUNTER: u64 = 1;

/// The greatest `reseed_counter` of a working state: the state after the last request the
/// generator serves (SP 800-90A, Section 10.1.2.5, step 1).
const GREATEST_RESEED_COUNTER: u64 = RESEED_INTERVAL + 1;

/// The name of the device key record in the places of its fields.
const DEVICE_KEY_RECORD: &str = "DeviceKeyRecord";

/// The name of the record of the boot count and the random seed in the places of its fields.
const BOOT_COUNT_AND_SEED_RECORD: &str = "BootCountAndSeedRecord";

/// The name of the record of the removal in the places of its fields.
const REMOVED_RECORD: &str = "RemovedRecord";
/// The name of the record of the group state a new device was shown in the places of its fields.
const SHOWN_GROUP_STATE_RECORD: &str = "ShownGroupStateRecord";

/// The section that states the records.
const RECORDS_SECTION: &str = "api 5.2";

/// Why a record is not read: the status, and the field of the form that is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct RecordRefusal {
    /// `CPB_STATUS_INVALID_RECORD`, `CPB_STATUS_RECORD_TOO_NEW` or
    /// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE`.
    pub(crate) status: Status,
    /// The field.
    pub(crate) field: &'static str,
}

impl RecordRefusal {
    /// `CPB_STATUS_INVALID_RECORD` at `field`.
    #[must_use]
    pub(crate) const fn invalid(field: &'static str) -> Self {
        Self { status: Status::InvalidRecord, field }
    }
}

/// The form of `kind` this library writes, or `None` for a kind it writes no record of yet.
#[must_use]
pub(crate) const fn current_form(kind: RecordKind) -> Option<u16> {
    match kind {
        RecordKind::DeviceKey => Some(DEVICE_KEY_FORM),
        RecordKind::BootCountAndSeed => Some(BOOT_COUNT_AND_SEED_FORM),
        RecordKind::Group => Some(group::GROUP_FORM),
        RecordKind::GroupState => Some(group::GROUP_STATE_FORM),
        RecordKind::OwnLine => Some(group::OWN_LINE_FORM),
        RecordKind::HostLine => Some(group::HOST_LINE_FORM),
        RecordKind::CertificateNumber => Some(group::CERTIFICATE_NUMBER_FORM),
        RecordKind::FullGroupState => Some(host::FULL_GROUP_STATE_FORM),
        RecordKind::GroupStateCertificate => Some(host::ISSUED_CERTIFICATE_FORM),
        RecordKind::ShownGroupState => Some(SHOWN_GROUP_STATE_FORM),
        RecordKind::Removed => Some(REMOVED_FORM),
        RecordKind::GroupClosure => Some(super::ending::GROUP_CLOSURE_FORM),
        RecordKind::OwnerKeyUpdate => Some(super::kept::OWNER_KEY_UPDATE_FORM),
        RecordKind::OldestKeptEpoch => Some(super::kept::OLDEST_KEPT_EPOCH_FORM),
        RecordKind::HostedGroup => Some(super::kept::HOSTED_GROUP_FORM),
        RecordKind::RecoveryKeyProof => Some(super::approved::RECOVERY_KEY_PROOF_FORM),
        RecordKind::ApprovedChange => Some(super::approved::APPROVED_CHANGE_FORM),
        RecordKind::CopiedKeyEvidence => Some(super::copied::EVIDENCE_FORM),
        RecordKind::CopiedKeyReference => Some(super::copied::REFERENCE_FORM),
        RecordKind::AdmissionRequest => Some(super::bootstrap_requests::ADMISSION_REQUEST_FORM),
        RecordKind::ShortCodeRegistration => Some(super::short_code_records::SHORT_CODE_REGISTRATION_FORM),
        RecordKind::ShortCodeFailures => Some(super::short_code_records::SHORT_CODE_FAILURES_FORM),
        // Its bytes are a message (format 11.5).
        RecordKind::GroupCopy => None,
    }
}

/// Whether the record of `kind` holds a private key or a random seed (`cpb_store.secret`).
#[must_use]
pub(crate) const fn device_key_is_secret(location: KeyLocation) -> bool {
    matches!(location, KeyLocation::InLibrary)
}

/// Bytes of the device key record of `suite` held at `location`, in its current form.
#[must_use]
pub(crate) fn device_key_length(suite: CipherSuite, location: KeyLocation) -> usize {
    let candidate = match location {
        KeyLocation::InLibrary => device_candidate_length(suite),
        KeyLocation::External => 0,
    };
    RECORD_HEADER_LENGTH
        .saturating_add(DEVICE_KEY_FIXED_FIELDS)
        .saturating_add(candidate)
        .saturating_add(suite.lengths().device_key)
}

/// The longest record of the current forms with `suite`.
#[must_use]
pub(crate) fn largest_record(suite: CipherSuite) -> usize {
    device_key_length(suite, KeyLocation::InLibrary)
        .max(BOOT_COUNT_AND_SEED_LENGTH)
        .max(group::longest_group_record(suite))
        .max(super::ending::longest_group_closure_record(suite))
        .max(super::short_code_records::short_code_registration_length(suite))
        .max(super::short_code_records::SHORT_CODE_FAILURES_LENGTH)
}

/// The kind and the form a record begins with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct RecordHeader {
    /// `kind`.
    pub kind: u16,
    /// `form`.
    pub(crate) form: u16,
}

impl RecordHeader {
    /// The header at the start of `bytes`, if it holds one.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let place = Place::new("Record", "header", RECORDS_SECTION);
        Some(Self { kind: reader.u16(place).ok()?, form: reader.u16(place).ok()? })
    }

    /// Checks the header of a record given as `kind`: the same kind, and a form this library
    /// reads.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_RECORD` for another kind, form 0, or a kind this library writes no
    /// form of; `CPB_STATUS_RECORD_TOO_NEW` for a later form than the current one.
    pub fn check(self, kind: RecordKind) -> Result<u16, RecordRefusal> {
        if u32::from(self.kind) != kind.value() {
            return Err(RecordRefusal::invalid("kind"));
        }
        let current = current_form(kind).ok_or(RecordRefusal::invalid("kind"))?;
        if self.form == 0 {
            return Err(RecordRefusal::invalid("form"));
        }
        if self.form > current {
            return Err(RecordRefusal { status: Status::RecordTooNew, field: "form" });
        }
        Ok(self.form)
    }
}

/// The device key record: its suite, where the private key is, the candidate the key pair is made
/// from when the core holds it, and the public key.
#[derive(Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct DeviceKeyRecord<'a> {
    /// `cipher_suite`.
    pub(crate) suite: CipherSuite,
    /// `location`.
    pub(crate) location: KeyLocation,
    /// `candidate`; empty for a key held outside.
    pub(crate) candidate: &'a [u8],
    /// `public_key`.
    pub(crate) public_key: &'a [u8],
}

impl core::fmt::Debug for DeviceKeyRecord<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeviceKeyRecord")
            .field("suite", &self.suite)
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

/// The place of a field of the device key record.
const fn device_key_place(field: &'static str) -> Place {
    Place::new(DEVICE_KEY_RECORD, field, RECORDS_SECTION)
}

/// The place of a field of the record of the boot count and the random seed.
const fn seed_place(field: &'static str) -> Place {
    Place::new(BOOT_COUNT_AND_SEED_RECORD, field, RECORDS_SECTION)
}

/// Reads a record of the removal whose header is checked: the group state that removed the device, without its
/// epoch if the record is of the form that does not hold it.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD` for a length other than that of the form.
#[doc(hidden)]
pub fn decode_removed(bytes: &[u8]) -> Result<Removal, RecordRefusal> {
    let place = |field| Place::new(REMOVED_RECORD, field, RECORDS_SECTION);
    let refused = |error: crate::codec::DecodeError| RecordRefusal::invalid(error.place.field);
    let form = RecordHeader::read(bytes).ok_or(RecordRefusal::invalid("header"))?.form;
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, place("header")).map_err(refused)?;
    let epoch =
        (form != REMOVED_FORM_WITHOUT_EPOCH).then(|| reader.u16(place("epoch")).map_err(refused)).transpose()?;
    let group_state_number = reader.number(place("group_state_number")).map_err(refused)?;
    if !reader.is_empty() {
        return Err(RecordRefusal::invalid("end"));
    }
    Ok(Removal { epoch, group_state_number })
}

/// Reads a record of the group state a new device was shown whose header is checked: its number.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD` for a length other than that of the form.
#[doc(hidden)]
pub fn decode_shown_group_state(bytes: &[u8]) -> Result<Number, RecordRefusal> {
    let place = |field| Place::new(SHOWN_GROUP_STATE_RECORD, field, RECORDS_SECTION);
    let refused = |error: crate::codec::DecodeError| RecordRefusal::invalid(error.place.field);
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, place("header")).map_err(refused)?;
    let number = reader.number(place("group_state_number")).map_err(refused)?;
    if !reader.is_empty() {
        return Err(RecordRefusal::invalid("end"));
    }
    Ok(number)
}

/// Writes a record of `removal` into the start of `out`, in its current form if it has the epoch, and returns
/// its length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, which the core never gives.
pub(crate) fn encode_removed(removal: Removal, out: &mut [u8]) -> Result<usize, Status> {
    let form = if removal.epoch.is_some() { REMOVED_FORM } else { REMOVED_FORM_WITHOUT_EPOCH };
    write_group_state_number(RecordKind::Removed, form, REMOVED_RECORD, removal, out)
}

/// Writes a record of the number `group_state_number` of the group state a new device was shown in
/// its current form into the start of `out`, and returns its length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, which the core never gives.
pub(crate) fn encode_shown_group_state(group_state_number: Number, out: &mut [u8]) -> Result<usize, Status> {
    let (kind, form) = (RecordKind::ShownGroupState, SHOWN_GROUP_STATE_FORM);
    let shown = Removal { epoch: None, group_state_number };
    write_group_state_number(kind, form, SHOWN_GROUP_STATE_RECORD, shown, out)
}

/// Writes the record `record` of `kind` in `form`, which holds the number of a group state, after its epoch if
/// it is given.
fn write_group_state_number(
    kind: RecordKind,
    form: u16,
    record: &'static str,
    Removal { epoch, group_state_number }: Removal,
    out: &mut [u8],
) -> Result<usize, Status> {
    let kind = u16::try_from(kind.value()).map_err(|_| Status::Internal)?;
    let mut writer = SliceWriter::new(out);
    let epoch = epoch.map(u16::to_be_bytes);
    let parts: [(&[u8], &'static str); 4] = [
        (&kind.to_be_bytes(), "kind"),
        (&form.to_be_bytes(), "form"),
        (epoch.as_ref().map_or(&[], |epoch| epoch.as_slice()), "epoch"),
        (&group_state_number.get().to_be_bytes(), "group_state_number"),
    ];
    for (bytes, field) in parts {
        writer.put(bytes, Place::new(record, field, RECORDS_SECTION)).map_err(|_| Status::Internal)?;
    }
    Ok(writer.written())
}

/// Reads a device key record whose header is checked, against `config`.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for any other field out of its range, a `location` other than that
/// of the configuration, or a length other than that of the fields.
#[doc(hidden)]
pub fn decode_device_key<'a>(bytes: &'a [u8], config: &Config) -> Result<DeviceKeyRecord<'a>, RecordRefusal> {
    let refused = |error: crate::codec::DecodeError| RecordRefusal::invalid(error.place.field);
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, device_key_place("header")).map_err(refused)?;
    let suite_value = reader.u16(device_key_place("cipher_suite")).map_err(refused)?;
    let suite = CipherSuite::from_value(suite_value).ok_or(RecordRefusal::invalid("cipher_suite"))?;
    if !config.supports(suite) {
        return Err(RecordRefusal { status: Status::UnsupportedCipherSuite, field: "cipher_suite" });
    }
    let location = match reader.u8(device_key_place("location")).map_err(refused)? {
        LOCATION_IN_LIBRARY => KeyLocation::InLibrary,
        LOCATION_EXTERNAL => KeyLocation::External,
        _ => return Err(RecordRefusal::invalid("location")),
    };
    if location != config.device_key_location() {
        return Err(RecordRefusal::invalid("location"));
    }
    let candidate_length = match location {
        KeyLocation::InLibrary => device_candidate_length(suite),
        KeyLocation::External => 0,
    };
    let candidate = reader.bytes(candidate_length, device_key_place("candidate")).map_err(refused)?;
    let public_key = reader.bytes(suite.lengths().device_key, device_key_place("public_key")).map_err(refused)?;
    if !reader.is_empty() {
        return Err(RecordRefusal::invalid("end"));
    }
    Ok(DeviceKeyRecord { suite, location, candidate, public_key })
}

/// Writes a device key record in its current form into the start of `out`, and returns its
/// length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short or a field has a length other than its suite's,
/// which the core never gives.
pub(crate) fn encode_device_key(record: &DeviceKeyRecord<'_>, out: &mut [u8]) -> Result<usize, Status> {
    let location = match record.location {
        KeyLocation::InLibrary => LOCATION_IN_LIBRARY,
        KeyLocation::External => LOCATION_EXTERNAL,
    };
    let expected = device_key_length(record.suite, record.location);
    let fields_fit = record.public_key.len() == record.suite.lengths().device_key
        && record.candidate.len().saturating_add(RECORD_HEADER_LENGTH).saturating_add(DEVICE_KEY_FIXED_FIELDS)
            == expected.saturating_sub(record.public_key.len());
    if !fields_fit {
        return Err(Status::Internal);
    }
    let kind = u16::try_from(RecordKind::DeviceKey.value()).map_err(|_| Status::Internal)?;
    let mut writer = SliceWriter::new(out);
    let parts: [(&[u8], &'static str); 6] = [
        (&kind.to_be_bytes(), "kind"),
        (&DEVICE_KEY_FORM.to_be_bytes(), "form"),
        (&record.suite.value().to_be_bytes(), "cipher_suite"),
        (&[location], "location"),
        (record.candidate, "candidate"),
        (record.public_key, "public_key"),
    ];
    for (bytes, field) in parts {
        writer.put(bytes, device_key_place(field)).map_err(|_| Status::Internal)?;
    }
    Ok(writer.written())
}

/// Reads a record of the boot count and the random seed whose header is checked: the boot count
/// (0 before the first session, whose record comes later: `None`) and the generator whose working state it
/// keeps.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD` for a length other than that of the form, or a reseed counter that
/// no working state has.
#[doc(hidden)]
pub fn decode_boot_count_and_seed(bytes: &[u8]) -> Result<(Option<Number>, HmacDrbg), RecordRefusal> {
    let refused = |error: crate::codec::DecodeError| RecordRefusal::invalid(error.place.field);
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, seed_place("header")).map_err(refused)?;
    let boot_count = Number::new(reader.u32(seed_place("boot_count")).map_err(refused)?);
    // The working state of the generator is a secret: its copies here are erased when dropped.
    let value = Zeroizing::new(reader.array::<OUTPUT_LENGTH>(seed_place("value")).map_err(refused)?);
    let key = Zeroizing::new(reader.array::<OUTPUT_LENGTH>(seed_place("key")).map_err(refused)?);
    let reseed_counter = reader.u64(seed_place("reseed_counter")).map_err(refused)?;
    let drbg = HmacDrbg::from_state(*value, *key, reseed_counter);
    if !reader.is_empty() {
        return Err(RecordRefusal::invalid("end"));
    }
    if !(LEAST_RESEED_COUNTER..=GREATEST_RESEED_COUNTER).contains(&reseed_counter) {
        return Err(RecordRefusal::invalid("reseed_counter"));
    }
    Ok((boot_count, drbg))
}

/// Writes a record of the boot count, `None` before the first session, and the random seed in its current
/// form into the start of `out`, and returns its length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, which the core never gives.
pub(crate) fn encode_boot_count_and_seed(
    boot_count: Option<Number>,
    drbg: &HmacDrbg,
    out: &mut [u8],
) -> Result<usize, Status> {
    let kind = u16::try_from(RecordKind::BootCountAndSeed.value()).map_err(|_| Status::Internal)?;
    let (value, key, reseed_counter) = drbg.state();
    let mut writer = SliceWriter::new(out);
    let parts: [(&[u8], &'static str); 6] = [
        (&kind.to_be_bytes(), "kind"),
        (&BOOT_COUNT_AND_SEED_FORM.to_be_bytes(), "form"),
        (&boot_count.map_or(0, Number::get).to_be_bytes(), "boot_count"),
        (value, "value"),
        (key, "key"),
        (&reseed_counter.to_be_bytes(), "reseed_counter"),
    ];
    for (bytes, field) in parts {
        writer.put(bytes, seed_place(field)).map_err(|_| Status::Internal)?;
    }
    Ok(writer.written())
}
