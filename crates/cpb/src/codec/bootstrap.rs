// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping messages (format 8): bootstrapping codes, the announcements of bootstrapping,
//! the admission request and the messages of a short bootstrapping code.

use super::common::{DisplayName, Group};
use super::error::{Check, DecodeError, EncodeError, EncodeProblem, Place};
use super::frame::{
    Extent, SignatureField, check_suite_for, read_frame, read_suite, read_tail, write_message, write_suite,
};
use super::kinds::MessageKind;
use super::list::Element;
use super::numbers::{CODE_SECRET_LENGTH, MAX_PBKDF_ITERATIONS, MIN_PBKDF_ITERATIONS, SESPAKE_PBKDF_ITERATIONS};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Sink, put_fixed, put_u32};

const CODE: Place = Place::new("BootstrappingCode", "header", "8.1");
const CODE_SECRET: Place = Place::new("BootstrappingCode", "code_secret", "8.1");
const CODE_HOST: Place = Place::new("BootstrappingCode", "host", "8.1");
const CODE_NEW_DEVICE: Place = Place::new("BootstrappingCode", "new_device", "8.1");

/// `BootstrappingCode` (format 8.1): a code issued by the host that names its group and itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrappingCode<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `code_secret`, Ncode bytes.
    pub code_secret: &'a [u8],
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `host`: the key reference of the host, Nh bytes.
    pub host: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl<'a> Element<'a> for BootstrappingCode<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::BootstrappingCode, CODE, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            code_secret: fields.bytes(CODE_SECRET_LENGTH, CODE_SECRET)?,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            host: fields.bytes(suite.lengths().hash, CODE_HOST)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        write_message(
            sink,
            MessageKind::BootstrappingCode,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                put_fixed(sink, self.code_secret, CODE_SECRET_LENGTH, CODE_SECRET)?;
                check_suite_for(self.cipher_suite, suite)?;
                write_suite(sink, self.cipher_suite)?;
                self.group.write(suite, sink)?;
                put_fixed(sink, self.host, suite.lengths().hash, CODE_HOST)
            },
        )
    }
}

/// `BootstrappingCodeNamedDevice` (format 8.1): a code issued by the host that also names the
/// new device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrappingCodeNamedDevice<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `code_secret`, Ncode bytes.
    pub code_secret: &'a [u8],
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `host`, Nh bytes.
    pub host: &'a [u8],
    /// `new_device`, Nh bytes.
    pub new_device: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl<'a> Element<'a> for BootstrappingCodeNamedDevice<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let hash = suite.lengths().hash;
        let frame = read_frame(reader, MessageKind::BootstrappingCodeNamedDevice, CODE, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            code_secret: fields.bytes(CODE_SECRET_LENGTH, CODE_SECRET)?,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            host: fields.bytes(hash, CODE_HOST)?,
            new_device: fields.bytes(hash, CODE_NEW_DEVICE)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let hash = suite.lengths().hash;
        write_message(
            sink,
            MessageKind::BootstrappingCodeNamedDevice,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                put_fixed(sink, self.code_secret, CODE_SECRET_LENGTH, CODE_SECRET)?;
                check_suite_for(self.cipher_suite, suite)?;
                write_suite(sink, self.cipher_suite)?;
                self.group.write(suite, sink)?;
                put_fixed(sink, self.host, hash, CODE_HOST)?;
                put_fixed(sink, self.new_device, hash, CODE_NEW_DEVICE)
            },
        )
    }
}

/// `BootstrappingCodeFromDevice` (format 8.1): a code issued by the new device, naming only it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrappingCodeFromDevice<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `code_secret`, Ncode bytes.
    pub code_secret: &'a [u8],
    /// `new_device`, Nh bytes.
    pub new_device: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl<'a> Element<'a> for BootstrappingCodeFromDevice<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::BootstrappingCodeFromDevice, CODE, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            code_secret: fields.bytes(CODE_SECRET_LENGTH, CODE_SECRET)?,
            new_device: fields.bytes(suite.lengths().hash, CODE_NEW_DEVICE)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        write_message(
            sink,
            MessageKind::BootstrappingCodeFromDevice,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                put_fixed(sink, self.code_secret, CODE_SECRET_LENGTH, CODE_SECRET)?;
                put_fixed(sink, self.new_device, suite.lengths().hash, CODE_NEW_DEVICE)
            },
        )
    }
}

const NEW_DEVICE: Place = Place::new("NewDeviceAnnouncement", "header", "8.2");
const NEW_DEVICE_KEY: Place = Place::new("NewDeviceAnnouncement", "device_key", "8.2");
const NEW_DEVICE_SESSION_KEY: Place = Place::new("NewDeviceAnnouncement", "session_key", "8.2");
const NEW_DEVICE_BOOT_COUNT: Place = Place::new("NewDeviceAnnouncement", "boot_count", "8.2");
const NEW_DEVICE_CODE_NUMBER: Place = Place::new("NewDeviceAnnouncement", "code_number", "8.2");
const NEW_DEVICE_BINDER: Place = Place::new("NewDeviceAnnouncement", "binder", "8.2");
const NEW_DEVICE_SIGNATURE: Place = Place::new("NewDeviceAnnouncement", "device_signature", "8.2");

/// `NewDeviceAnnouncement` (format 8.2): the first message of bootstrapping. Its signature
/// covers a `NewDeviceContentNamed` or `NewDeviceContentUnnamed`, not a `SignatureContent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewDeviceAnnouncement<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `device_key`: the whole public key, Nkd bytes.
    pub device_key: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
    /// `code_number`, Nh bytes.
    pub code_number: &'a [u8],
    /// `binder`, Nh bytes.
    pub binder: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl NewDeviceAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4, 8.2).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: NEW_DEVICE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::NewDeviceAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_fixed(sink, self.device_key, lengths.device_key, NEW_DEVICE_KEY)?;
                put_fixed(sink, self.session_key, lengths.session_key, NEW_DEVICE_SESSION_KEY)?;
                put_u32(sink, self.boot_count, NEW_DEVICE_BOOT_COUNT)?;
                put_fixed(sink, self.code_number, lengths.hash, NEW_DEVICE_CODE_NUMBER)?;
                put_fixed(sink, self.binder, lengths.hash, NEW_DEVICE_BINDER)
            },
        )
    }
}

impl<'a> Element<'a> for NewDeviceAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::NewDeviceAnnouncement, NEW_DEVICE, suite)?
            .signed(lengths.device_signature, NEW_DEVICE_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            device_key: fields.bytes(lengths.device_key, NEW_DEVICE_KEY)?,
            session_key: fields.bytes(lengths.session_key, NEW_DEVICE_SESSION_KEY)?,
            boot_count: fields.u32(NEW_DEVICE_BOOT_COUNT)?,
            code_number: fields.bytes(lengths.hash, NEW_DEVICE_CODE_NUMBER)?,
            binder: fields.bytes(lengths.hash, NEW_DEVICE_BINDER)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

const BOOTSTRAP_HOST: Place = Place::new("BootstrapHostAnnouncement", "header", "8.3");
const BOOTSTRAP_HOST_KEY: Place = Place::new("BootstrapHostAnnouncement", "device_key", "8.3");
const BOOTSTRAP_HOST_SESSION_KEY: Place = Place::new("BootstrapHostAnnouncement", "session_key", "8.3");
const BOOTSTRAP_HOST_BOOT_COUNT: Place = Place::new("BootstrapHostAnnouncement", "boot_count", "8.3");
const BOOTSTRAP_HOST_CODE_NUMBER: Place = Place::new("BootstrapHostAnnouncement", "code_number", "8.3");
const BOOTSTRAP_HOST_ADDRESSEE: Place = Place::new("BootstrapHostAnnouncement", "addressee", "8.3");
const BOOTSTRAP_HOST_ADDRESSEE_SESSION: Place = Place::new("BootstrapHostAnnouncement", "addressee_session", "8.3");
const BOOTSTRAP_HOST_ENCAPSULATION: Place = Place::new("BootstrapHostAnnouncement", "encapsulation", "8.3");
const BOOTSTRAP_HOST_SIGNATURE: Place = Place::new("BootstrapHostAnnouncement", "device_signature", "8.3");

/// `BootstrapHostAnnouncement` (format 8.3): the host's answer to a new device announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapHostAnnouncement<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `device_key`: the host's whole key, Nkd bytes.
    pub device_key: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
    /// `code_number`, Nh bytes.
    pub code_number: &'a [u8],
    /// `addressee`: the new device, Nh bytes.
    pub addressee: &'a [u8],
    /// `addressee_session`, Nh bytes.
    pub addressee_session: &'a [u8],
    /// `encapsulation`, Nenc bytes.
    pub encapsulation: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl BootstrapHostAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(&self, sink: &mut S, extent: Extent) -> Result<(), EncodeError> {
        let suite = self.cipher_suite;
        let lengths = suite.lengths();
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: BOOTSTRAP_HOST_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::BootstrapHostAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                put_fixed(sink, self.device_key, lengths.device_key, BOOTSTRAP_HOST_KEY)?;
                put_fixed(sink, self.session_key, lengths.session_key, BOOTSTRAP_HOST_SESSION_KEY)?;
                put_u32(sink, self.boot_count, BOOTSTRAP_HOST_BOOT_COUNT)?;
                put_fixed(sink, self.code_number, lengths.hash, BOOTSTRAP_HOST_CODE_NUMBER)?;
                put_fixed(sink, self.addressee, lengths.hash, BOOTSTRAP_HOST_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, BOOTSTRAP_HOST_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.encapsulation, lengths.encapsulation, BOOTSTRAP_HOST_ENCAPSULATION)
            },
        )
    }
}

impl<'a> Element<'a> for BootstrapHostAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::BootstrapHostAnnouncement, BOOTSTRAP_HOST, suite)?
            .signed(lengths.device_signature, BOOTSTRAP_HOST_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            device_key: fields.bytes(lengths.device_key, BOOTSTRAP_HOST_KEY)?,
            session_key: fields.bytes(lengths.session_key, BOOTSTRAP_HOST_SESSION_KEY)?,
            boot_count: fields.u32(BOOTSTRAP_HOST_BOOT_COUNT)?,
            code_number: fields.bytes(lengths.hash, BOOTSTRAP_HOST_CODE_NUMBER)?,
            addressee: fields.bytes(lengths.hash, BOOTSTRAP_HOST_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, BOOTSTRAP_HOST_ADDRESSEE_SESSION)?,
            encapsulation: fields.bytes(lengths.encapsulation, BOOTSTRAP_HOST_ENCAPSULATION)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const BOOTSTRAP_DEVICE: Place = Place::new("BootstrapDeviceAnnouncement", "header", "8.4");
const BOOTSTRAP_DEVICE_DEVICE: Place = Place::new("BootstrapDeviceAnnouncement", "device", "8.4");
const BOOTSTRAP_DEVICE_SESSION_KEY: Place = Place::new("BootstrapDeviceAnnouncement", "session_key", "8.4");
const BOOTSTRAP_DEVICE_BOOT_COUNT: Place = Place::new("BootstrapDeviceAnnouncement", "boot_count", "8.4");
const BOOTSTRAP_DEVICE_CODE_NUMBER: Place = Place::new("BootstrapDeviceAnnouncement", "code_number", "8.4");
const BOOTSTRAP_DEVICE_ADDRESSEE: Place = Place::new("BootstrapDeviceAnnouncement", "addressee", "8.4");
const BOOTSTRAP_DEVICE_ADDRESSEE_SESSION: Place = Place::new("BootstrapDeviceAnnouncement", "addressee_session", "8.4");
const BOOTSTRAP_DEVICE_ENCAPSULATION: Place = Place::new("BootstrapDeviceAnnouncement", "encapsulation", "8.4");
const BOOTSTRAP_DEVICE_SIGNATURE: Place = Place::new("BootstrapDeviceAnnouncement", "device_signature", "8.4");

/// `BootstrapDeviceAnnouncement` (format 8.4): the new device's answer to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapDeviceAnnouncement<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `device`: the new device, Nh bytes.
    pub device: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
    /// `code_number`, Nh bytes.
    pub code_number: &'a [u8],
    /// `addressee`: the host, Nh bytes.
    pub addressee: &'a [u8],
    /// `addressee_session`, Nh bytes.
    pub addressee_session: &'a [u8],
    /// `encapsulation`, Nenc bytes.
    pub encapsulation: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl BootstrapDeviceAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: BOOTSTRAP_DEVICE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::BootstrapDeviceAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_fixed(sink, self.device, lengths.hash, BOOTSTRAP_DEVICE_DEVICE)?;
                put_fixed(sink, self.session_key, lengths.session_key, BOOTSTRAP_DEVICE_SESSION_KEY)?;
                put_u32(sink, self.boot_count, BOOTSTRAP_DEVICE_BOOT_COUNT)?;
                put_fixed(sink, self.code_number, lengths.hash, BOOTSTRAP_DEVICE_CODE_NUMBER)?;
                put_fixed(sink, self.addressee, lengths.hash, BOOTSTRAP_DEVICE_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, BOOTSTRAP_DEVICE_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.encapsulation, lengths.encapsulation, BOOTSTRAP_DEVICE_ENCAPSULATION)
            },
        )
    }
}

impl<'a> Element<'a> for BootstrapDeviceAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::BootstrapDeviceAnnouncement, BOOTSTRAP_DEVICE, suite)?
            .signed(lengths.device_signature, BOOTSTRAP_DEVICE_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            device: fields.bytes(lengths.hash, BOOTSTRAP_DEVICE_DEVICE)?,
            session_key: fields.bytes(lengths.session_key, BOOTSTRAP_DEVICE_SESSION_KEY)?,
            boot_count: fields.u32(BOOTSTRAP_DEVICE_BOOT_COUNT)?,
            code_number: fields.bytes(lengths.hash, BOOTSTRAP_DEVICE_CODE_NUMBER)?,
            addressee: fields.bytes(lengths.hash, BOOTSTRAP_DEVICE_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, BOOTSTRAP_DEVICE_ADDRESSEE_SESSION)?,
            encapsulation: fields.bytes(lengths.encapsulation, BOOTSTRAP_DEVICE_ENCAPSULATION)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

const ADMISSION: Place = Place::new("AdmissionRequest", "header", "8.5");
const ADMISSION_HOST: Place = Place::new("AdmissionRequest", "host", "8.5");
const ADMISSION_CODE_NUMBER: Place = Place::new("AdmissionRequest", "code_number", "8.5");
const ADMISSION_NEW_DEVICE_KEY: Place = Place::new("AdmissionRequest", "new_device_key", "8.5");
const ADMISSION_SIGNATURE: Place = Place::new("AdmissionRequest", "host_signature", "8.5");

/// `AdmissionRequest` (format 8.5): a device the host has bootstrapped, for the group owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionRequest<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `host`, Nh bytes.
    pub host: &'a [u8],
    /// `code_number`, Nh bytes.
    pub code_number: &'a [u8],
    /// `new_device_key`, Nkd bytes.
    pub new_device_key: &'a [u8],
    /// `proposed_display_name`.
    pub proposed_display_name: DisplayName<'a>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `host_signature`, Nsd bytes.
    pub host_signature: &'a [u8],
}

impl AdmissionRequest<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(&self, sink: &mut S, extent: Extent) -> Result<(), EncodeError> {
        let suite = self.cipher_suite;
        let lengths = suite.lengths();
        let signature =
            SignatureField { bytes: self.host_signature, length: lengths.device_signature, place: ADMISSION_SIGNATURE };
        write_message(
            sink,
            MessageKind::AdmissionRequest,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                put_fixed(sink, self.host, lengths.hash, ADMISSION_HOST)?;
                put_fixed(sink, self.code_number, lengths.hash, ADMISSION_CODE_NUMBER)?;
                put_fixed(sink, self.new_device_key, lengths.device_key, ADMISSION_NEW_DEVICE_KEY)?;
                self.proposed_display_name.write(suite, sink)
            },
        )
    }
}

impl<'a> Element<'a> for AdmissionRequest<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::AdmissionRequest, ADMISSION, suite)?
            .signed(lengths.device_signature, ADMISSION_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            host: fields.bytes(lengths.hash, ADMISSION_HOST)?,
            code_number: fields.bytes(lengths.hash, ADMISSION_CODE_NUMBER)?,
            new_device_key: fields.bytes(lengths.device_key, ADMISSION_NEW_DEVICE_KEY)?,
            proposed_display_name: DisplayName::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            host_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const SHORT_CODE_LENGTH: Place = Place::new("ShortCode", "length of the suite", "4.2");

/// A length of the short bootstrapping code that the suite defines. A suite without it defines
/// none of the messages of the short bootstrapping code (format 4.2), so for its receiver they
/// are of a kind it does not know.
fn short_code_length(length: Option<usize>) -> Result<usize, DecodeError> {
    length.ok_or(DecodeError::new(Check::UnknownKind, SHORT_CODE_LENGTH))
}

fn short_code_length_for_writing(length: Option<usize>) -> Result<usize, EncodeError> {
    length.ok_or(EncodeError::new(EncodeProblem::ValueOutOfRange, SHORT_CODE_LENGTH))
}

const SHORT_ANNOUNCEMENT: Place = Place::new("ShortCodeAnnouncement", "header", "8.6");
const SHORT_ANNOUNCEMENT_KEY: Place = Place::new("ShortCodeAnnouncement", "device_key", "8.6");
const SHORT_ANNOUNCEMENT_SESSION_KEY: Place = Place::new("ShortCodeAnnouncement", "session_key", "8.6");
const SHORT_ANNOUNCEMENT_BOOT_COUNT: Place = Place::new("ShortCodeAnnouncement", "boot_count", "8.6");
const SHORT_ANNOUNCEMENT_SALT: Place = Place::new("ShortCodeAnnouncement", "pbkdf_salt", "8.6");
const SHORT_ANNOUNCEMENT_ITERATIONS: Place = Place::new("ShortCodeAnnouncement", "pbkdf_iterations", "8.6");
const SHORT_ANNOUNCEMENT_SIGNATURE: Place = Place::new("ShortCodeAnnouncement", "device_signature", "8.6");

/// `ShortCodeAnnouncement` (format 8.6): the new device announces itself for a short code. Its
/// signature covers a `NewDeviceContentUnnamed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeAnnouncement<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `device_key`, Nkd bytes.
    pub device_key: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
    /// `pbkdf_salt`, Ncs bytes.
    pub pbkdf_salt: &'a [u8],
    /// `pbkdf_iterations`.
    pub pbkdf_iterations: u32,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl ShortCodeAnnouncement<'_> {
    /// The values the fields allow: `pbkdf_iterations` from `min_pbkdf_iterations` to
    /// `max_pbkdf_iterations`, or 2000 in the suite with SESPAKE, whose salt is also not all
    /// zero (format 8.6, 13.1).
    fn check_values(&self, suite: CipherSuite) -> Result<(), Place> {
        if suite == CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 {
            if self.pbkdf_iterations != SESPAKE_PBKDF_ITERATIONS {
                return Err(SHORT_ANNOUNCEMENT_ITERATIONS);
            }
            if self.pbkdf_salt.iter().all(|byte| *byte == 0) {
                return Err(SHORT_ANNOUNCEMENT_SALT);
            }
        } else if !(MIN_PBKDF_ITERATIONS..=MAX_PBKDF_ITERATIONS).contains(&self.pbkdf_iterations) {
            return Err(SHORT_ANNOUNCEMENT_ITERATIONS);
        }
        Ok(())
    }

    /// Writes `to_be_signed` (format 3.4, 8.6).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let salt = short_code_length_for_writing(lengths.short_code_salt)?;
        self.check_values(suite).map_err(|place| EncodeError::new(EncodeProblem::ValueOutOfRange, place))?;
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: SHORT_ANNOUNCEMENT_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::ShortCodeAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_fixed(sink, self.device_key, lengths.device_key, SHORT_ANNOUNCEMENT_KEY)?;
                put_fixed(sink, self.session_key, lengths.session_key, SHORT_ANNOUNCEMENT_SESSION_KEY)?;
                put_u32(sink, self.boot_count, SHORT_ANNOUNCEMENT_BOOT_COUNT)?;
                put_fixed(sink, self.pbkdf_salt, salt, SHORT_ANNOUNCEMENT_SALT)?;
                put_u32(sink, self.pbkdf_iterations, SHORT_ANNOUNCEMENT_ITERATIONS)
            },
        )
    }
}

impl<'a> Element<'a> for ShortCodeAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let salt = short_code_length(lengths.short_code_salt)?;
        let frame = read_frame(reader, MessageKind::ShortCodeAnnouncement, SHORT_ANNOUNCEMENT, suite)?
            .signed(lengths.device_signature, SHORT_ANNOUNCEMENT_SIGNATURE)?;
        let mut fields = frame.fields;
        let message = Self {
            minor_version: frame.minor_version,
            device_key: fields.bytes(lengths.device_key, SHORT_ANNOUNCEMENT_KEY)?,
            session_key: fields.bytes(lengths.session_key, SHORT_ANNOUNCEMENT_SESSION_KEY)?,
            boot_count: fields.u32(SHORT_ANNOUNCEMENT_BOOT_COUNT)?,
            pbkdf_salt: fields.bytes(salt, SHORT_ANNOUNCEMENT_SALT)?,
            pbkdf_iterations: fields.u32(SHORT_ANNOUNCEMENT_ITERATIONS)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        };
        message.check_values(suite).map_err(DecodeError::malformed)?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

const SHORT_HOST: Place = Place::new("ShortCodeHostAnnouncement", "header", "8.6");
const SHORT_HOST_KEY: Place = Place::new("ShortCodeHostAnnouncement", "device_key", "8.6");
const SHORT_HOST_SESSION_KEY: Place = Place::new("ShortCodeHostAnnouncement", "session_key", "8.6");
const SHORT_HOST_BOOT_COUNT: Place = Place::new("ShortCodeHostAnnouncement", "boot_count", "8.6");
const SHORT_HOST_ADDRESSEE: Place = Place::new("ShortCodeHostAnnouncement", "addressee", "8.6");
const SHORT_HOST_ADDRESSEE_SESSION: Place = Place::new("ShortCodeHostAnnouncement", "addressee_session", "8.6");
const SHORT_HOST_ENCAPSULATION: Place = Place::new("ShortCodeHostAnnouncement", "encapsulation", "8.6");
const SHORT_HOST_SHARE: Place = Place::new("ShortCodeHostAnnouncement", "share_p", "8.6");
const SHORT_HOST_SIGNATURE: Place = Place::new("ShortCodeHostAnnouncement", "device_signature", "8.6");

/// `ShortCodeHostAnnouncement` (format 8.6): the host's answer, with shareP of SPAKE2+ or `u_1`
/// of SESPAKE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeHostAnnouncement<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `device_key`: the host's key, Nkd bytes.
    pub device_key: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
    /// `addressee`: the new device, Nh bytes.
    pub addressee: &'a [u8],
    /// `addressee_session`, Nh bytes.
    pub addressee_session: &'a [u8],
    /// `encapsulation`, Nenc bytes.
    pub encapsulation: &'a [u8],
    /// `share_p`, Npe bytes.
    pub share_p: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl ShortCodeHostAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(&self, sink: &mut S, extent: Extent) -> Result<(), EncodeError> {
        let suite = self.cipher_suite;
        let lengths = suite.lengths();
        let element = short_code_length_for_writing(lengths.short_code_element)?;
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: SHORT_HOST_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::ShortCodeHostAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                put_fixed(sink, self.device_key, lengths.device_key, SHORT_HOST_KEY)?;
                put_fixed(sink, self.session_key, lengths.session_key, SHORT_HOST_SESSION_KEY)?;
                put_u32(sink, self.boot_count, SHORT_HOST_BOOT_COUNT)?;
                put_fixed(sink, self.addressee, lengths.hash, SHORT_HOST_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, SHORT_HOST_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.encapsulation, lengths.encapsulation, SHORT_HOST_ENCAPSULATION)?;
                put_fixed(sink, self.share_p, element, SHORT_HOST_SHARE)
            },
        )
    }
}

impl<'a> Element<'a> for ShortCodeHostAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let element = short_code_length(lengths.short_code_element)?;
        let frame = read_frame(reader, MessageKind::ShortCodeHostAnnouncement, SHORT_HOST, suite)?
            .signed(lengths.device_signature, SHORT_HOST_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            device_key: fields.bytes(lengths.device_key, SHORT_HOST_KEY)?,
            session_key: fields.bytes(lengths.session_key, SHORT_HOST_SESSION_KEY)?,
            boot_count: fields.u32(SHORT_HOST_BOOT_COUNT)?,
            addressee: fields.bytes(lengths.hash, SHORT_HOST_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, SHORT_HOST_ADDRESSEE_SESSION)?,
            encapsulation: fields.bytes(lengths.encapsulation, SHORT_HOST_ENCAPSULATION)?,
            share_p: fields.bytes(element, SHORT_HOST_SHARE)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const SHORT_DEVICE: Place = Place::new("ShortCodeDeviceAnnouncement", "header", "8.6");
const SHORT_DEVICE_DEVICE: Place = Place::new("ShortCodeDeviceAnnouncement", "device", "8.6");
const SHORT_DEVICE_SESSION_KEY: Place = Place::new("ShortCodeDeviceAnnouncement", "session_key", "8.6");
const SHORT_DEVICE_BOOT_COUNT: Place = Place::new("ShortCodeDeviceAnnouncement", "boot_count", "8.6");
const SHORT_DEVICE_ADDRESSEE: Place = Place::new("ShortCodeDeviceAnnouncement", "addressee", "8.6");
const SHORT_DEVICE_ADDRESSEE_SESSION: Place = Place::new("ShortCodeDeviceAnnouncement", "addressee_session", "8.6");
const SHORT_DEVICE_ENCAPSULATION: Place = Place::new("ShortCodeDeviceAnnouncement", "encapsulation", "8.6");
const SHORT_DEVICE_SHARE: Place = Place::new("ShortCodeDeviceAnnouncement", "share_v", "8.6");
const SHORT_DEVICE_CONFIRM: Place = Place::new("ShortCodeDeviceAnnouncement", "confirm_v", "8.6");
const SHORT_DEVICE_SIGNATURE: Place = Place::new("ShortCodeDeviceAnnouncement", "device_signature", "8.6");

/// `ShortCodeDeviceAnnouncement` (format 8.6): the new device's answer, with shareV and
/// confirmV of SPAKE2+, or `u_2` of SESPAKE and an empty `confirm_v`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeDeviceAnnouncement<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `device`: the new device, Nh bytes.
    pub device: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
    /// `addressee`: the host, Nh bytes.
    pub addressee: &'a [u8],
    /// `addressee_session`, Nh bytes.
    pub addressee_session: &'a [u8],
    /// `encapsulation`, Nenc bytes.
    pub encapsulation: &'a [u8],
    /// `share_v`, Npe bytes.
    pub share_v: &'a [u8],
    /// `confirm_v`, Nvc bytes.
    pub confirm_v: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl ShortCodeDeviceAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let element = short_code_length_for_writing(lengths.short_code_element)?;
        let confirmation = short_code_length_for_writing(lengths.short_code_device_announcement_confirmation)?;
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: SHORT_DEVICE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::ShortCodeDeviceAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_fixed(sink, self.device, lengths.hash, SHORT_DEVICE_DEVICE)?;
                put_fixed(sink, self.session_key, lengths.session_key, SHORT_DEVICE_SESSION_KEY)?;
                put_u32(sink, self.boot_count, SHORT_DEVICE_BOOT_COUNT)?;
                put_fixed(sink, self.addressee, lengths.hash, SHORT_DEVICE_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, SHORT_DEVICE_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.encapsulation, lengths.encapsulation, SHORT_DEVICE_ENCAPSULATION)?;
                put_fixed(sink, self.share_v, element, SHORT_DEVICE_SHARE)?;
                put_fixed(sink, self.confirm_v, confirmation, SHORT_DEVICE_CONFIRM)
            },
        )
    }
}

impl<'a> Element<'a> for ShortCodeDeviceAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let element = short_code_length(lengths.short_code_element)?;
        let confirmation = short_code_length(lengths.short_code_device_announcement_confirmation)?;
        let frame = read_frame(reader, MessageKind::ShortCodeDeviceAnnouncement, SHORT_DEVICE, suite)?
            .signed(lengths.device_signature, SHORT_DEVICE_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            device: fields.bytes(lengths.hash, SHORT_DEVICE_DEVICE)?,
            session_key: fields.bytes(lengths.session_key, SHORT_DEVICE_SESSION_KEY)?,
            boot_count: fields.u32(SHORT_DEVICE_BOOT_COUNT)?,
            addressee: fields.bytes(lengths.hash, SHORT_DEVICE_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, SHORT_DEVICE_ADDRESSEE_SESSION)?,
            encapsulation: fields.bytes(lengths.encapsulation, SHORT_DEVICE_ENCAPSULATION)?,
            share_v: fields.bytes(element, SHORT_DEVICE_SHARE)?,
            confirm_v: fields.bytes(confirmation, SHORT_DEVICE_CONFIRM)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

const SHORT_CONFIRMATION: Place = Place::new("ShortCodeConfirmation", "header", "8.6");
const SHORT_CONFIRMATION_ADDRESSEE: Place = Place::new("ShortCodeConfirmation", "addressee", "8.6");
const SHORT_CONFIRMATION_ADDRESSEE_SESSION: Place = Place::new("ShortCodeConfirmation", "addressee_session", "8.6");
const SHORT_CONFIRMATION_CONFIRM: Place = Place::new("ShortCodeConfirmation", "confirm_p", "8.6");

/// `ShortCodeConfirmation` (format 8.6): confirmP of SPAKE2+ or `MAC_A` of SESPAKE; no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeConfirmation<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `addressee`: the new device, Nh bytes.
    pub addressee: &'a [u8],
    /// `addressee_session`, Nh bytes.
    pub addressee_session: &'a [u8],
    /// `confirm_p`, Npc bytes.
    pub confirm_p: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl<'a> Element<'a> for ShortCodeConfirmation<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let confirmation = short_code_length(lengths.short_code_host_confirmation)?;
        let frame = read_frame(reader, MessageKind::ShortCodeConfirmation, SHORT_CONFIRMATION, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            addressee: fields.bytes(lengths.hash, SHORT_CONFIRMATION_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, SHORT_CONFIRMATION_ADDRESSEE_SESSION)?,
            confirm_p: fields.bytes(confirmation, SHORT_CONFIRMATION_CONFIRM)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let confirmation = short_code_length_for_writing(lengths.short_code_host_confirmation)?;
        write_message(
            sink,
            MessageKind::ShortCodeConfirmation,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                put_fixed(sink, self.addressee, lengths.hash, SHORT_CONFIRMATION_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, SHORT_CONFIRMATION_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.confirm_p, confirmation, SHORT_CONFIRMATION_CONFIRM)
            },
        )
    }
}

const SHORT_DEVICE_CONFIRMATION: Place = Place::new("ShortCodeDeviceConfirmation", "header", "8.6");
const SHORT_DEVICE_CONFIRMATION_ADDRESSEE: Place = Place::new("ShortCodeDeviceConfirmation", "addressee", "8.6");
const SHORT_DEVICE_CONFIRMATION_ADDRESSEE_SESSION: Place =
    Place::new("ShortCodeDeviceConfirmation", "addressee_session", "8.6");
const SHORT_DEVICE_CONFIRMATION_CONFIRM: Place = Place::new("ShortCodeDeviceConfirmation", "confirm_b", "8.6");
const SHORT_DEVICE_CONFIRMATION_SIGNATURE: Place = Place::new("ShortCodeDeviceConfirmation", "device_signature", "8.6");

/// `ShortCodeDeviceConfirmation` (format 8.6): `MAC_B` of SESPAKE, signed by the new device; only
/// in the suite with SESPAKE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeDeviceConfirmation<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `addressee`: the host, Nh bytes.
    pub addressee: &'a [u8],
    /// `addressee_session`, Nh bytes.
    pub addressee_session: &'a [u8],
    /// `confirm_b`, Ndc bytes.
    pub confirm_b: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub device_signature: &'a [u8],
}

impl ShortCodeDeviceConfirmation<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let confirmation = short_code_length_for_writing(lengths.short_code_device_confirmation)?;
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: SHORT_DEVICE_CONFIRMATION_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::ShortCodeDeviceConfirmation,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_fixed(sink, self.addressee, lengths.hash, SHORT_DEVICE_CONFIRMATION_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, SHORT_DEVICE_CONFIRMATION_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.confirm_b, confirmation, SHORT_DEVICE_CONFIRMATION_CONFIRM)
            },
        )
    }
}

impl<'a> Element<'a> for ShortCodeDeviceConfirmation<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let confirmation = short_code_length(lengths.short_code_device_confirmation)?;
        let frame = read_frame(reader, MessageKind::ShortCodeDeviceConfirmation, SHORT_DEVICE_CONFIRMATION, suite)?
            .signed(lengths.device_signature, SHORT_DEVICE_CONFIRMATION_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            addressee: fields.bytes(lengths.hash, SHORT_DEVICE_CONFIRMATION_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, SHORT_DEVICE_CONFIRMATION_ADDRESSEE_SESSION)?,
            confirm_b: fields.bytes(confirmation, SHORT_DEVICE_CONFIRMATION_CONFIRM)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}
