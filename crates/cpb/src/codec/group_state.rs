// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Group state messages (format 6): the group state, display names, the full group state, the
//! owner key update, the group closure and the group state certificate.

use super::common::{Group, GroupStateLine, NextOwnerKey, SaltedName};
use super::error::{DecodeError, EncodeError, EncodeProblem, Place};
use super::frame::{
    Extent, SignatureField, check_suite_for, read_frame, read_suite, read_tail, write_message, write_suite,
};
use super::kinds::MessageKind;
use super::line_set::{LineSet, bitmap_indexes, bitmap_within, encode_line_set_of};
use super::list::{Element, LengthWidth, List};
use super::numbers::{MAX_MEMBER_LIST_ELEMENTS, MIN_SESSION_LIFETIME, OWN_MINOR_VERSION, is_group_state_number};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Counter, Sink, put_fixed, put_state_number, put_u16, put_u32};

const GROUP_STATE: Place = Place::new("GroupState", "header", "6.1");
const GROUP_STATE_NUMBER: Place = Place::new("GroupState", "group_state_number", "6.1");
const GROUP_STATE_HOST: Place = Place::new("GroupState", "host", "6.1");
const GROUP_STATE_LIFETIME: Place = Place::new("GroupState", "max_session_lifetime", "6.1");
const GROUP_STATE_NAME_HASH: Place = Place::new("GroupState", "group_name_hash", "6.1");
const GROUP_STATE_DATA_HASH: Place = Place::new("GroupState", "application_data_hash", "6.1");
const GROUP_STATE_LINE_COUNT: Place = Place::new("GroupState", "line_count", "6.1");
const GROUP_STATE_ROOT: Place = Place::new("GroupState", "root", "6.1");
const GROUP_STATE_KEY_ROOT: Place = Place::new("GroupState", "key_root", "6.1");
const GROUP_STATE_SIGNATURE: Place = Place::new("GroupState", "owner_signature", "6.1");

/// `GroupState` (format 6.1), signed by the group owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupState<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `group_state_number`, from `first_group_state_number`, below `closure_state_number`.
    pub group_state_number: u32,
    /// `host`: the line index of the host, below `line_count`.
    pub host: u16,
    /// `max_session_lifetime`, in seconds, at least `min_session_lifetime`.
    pub max_session_lifetime: u32,
    /// `group_name_hash`, Nh bytes.
    pub group_name_hash: &'a [u8],
    /// `application_data_hash`, Nh bytes, which the application gives; any value is valid.
    pub application_data_hash: &'a [u8],
    /// `line_count`, 1 to `max_members`.
    pub line_count: u16,
    /// `root` of the tree of lines, Nh bytes.
    pub root: &'a [u8],
    /// `key_root` of the key tree, Nh bytes.
    pub key_root: &'a [u8],
    /// Fields of a later minor version, kept so that the message is passed on unchanged.
    pub tail: &'a [u8],
    /// `owner_signature`, Nso bytes.
    pub owner_signature: &'a [u8],
}

impl GroupState<'_> {
    /// The values the fields allow (format 6.1): the number of a group state, at
    /// least one line, the host among them, a lifetime of at least `min_session_lifetime`.
    const fn check_values(&self) -> Result<(), Place> {
        if !is_group_state_number(self.group_state_number) {
            return Err(GROUP_STATE_NUMBER);
        }
        if self.line_count == 0 {
            return Err(GROUP_STATE_LINE_COUNT);
        }
        if self.host >= self.line_count {
            return Err(GROUP_STATE_HOST);
        }
        if self.max_session_lifetime < MIN_SESSION_LIFETIME {
            return Err(GROUP_STATE_LIFETIME);
        }
        Ok(())
    }

    /// Writes `to_be_signed`: the message from `major_version` up to the signature (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(&self, sink: &mut S, extent: Extent) -> Result<(), EncodeError> {
        self.check_values().map_err(|place| EncodeError::new(EncodeProblem::ValueOutOfRange, place))?;
        let lengths = self.cipher_suite.lengths();
        let signature = SignatureField {
            bytes: self.owner_signature,
            length: lengths.owner_signature,
            place: GROUP_STATE_SIGNATURE,
        };
        write_message(sink, MessageKind::GroupState, self.minor_version, self.tail, Some(signature), extent, &|sink| {
            write_suite(sink, self.cipher_suite)?;
            self.group.write(self.cipher_suite, sink)?;
            put_u32(sink, self.group_state_number, GROUP_STATE_NUMBER)?;
            put_u16(sink, self.host, GROUP_STATE_HOST)?;
            put_u32(sink, self.max_session_lifetime, GROUP_STATE_LIFETIME)?;
            put_fixed(sink, self.group_name_hash, lengths.hash, GROUP_STATE_NAME_HASH)?;
            put_fixed(sink, self.application_data_hash, lengths.hash, GROUP_STATE_DATA_HASH)?;
            put_u16(sink, self.line_count, GROUP_STATE_LINE_COUNT)?;
            put_fixed(sink, self.root, lengths.hash, GROUP_STATE_ROOT)?;
            put_fixed(sink, self.key_root, lengths.hash, GROUP_STATE_KEY_ROOT)
        })
    }
}

impl<'a> Element<'a> for GroupState<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::GroupState, GROUP_STATE, suite)?
            .signed(lengths.owner_signature, GROUP_STATE_SIGNATURE)?;
        let mut fields = frame.fields;
        let message = Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            group_state_number: fields.u32(GROUP_STATE_NUMBER)?,
            host: fields.u16(GROUP_STATE_HOST)?,
            max_session_lifetime: fields.u32(GROUP_STATE_LIFETIME)?,
            group_name_hash: fields.bytes(lengths.hash, GROUP_STATE_NAME_HASH)?,
            application_data_hash: fields.bytes(lengths.hash, GROUP_STATE_DATA_HASH)?,
            line_count: fields.u16(GROUP_STATE_LINE_COUNT)?,
            root: fields.bytes(lengths.hash, GROUP_STATE_ROOT)?,
            key_root: fields.bytes(lengths.hash, GROUP_STATE_KEY_ROOT)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            owner_signature: frame.signature,
        };
        message.check_values().map_err(DecodeError::malformed)?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const DISPLAY_NAMES: Place = Place::new("DisplayNames", "header", "6.3");
const DISPLAY_NAMES_MEMBERS: Place = Place::new("DisplayNames", "member_names", "6.3");

/// `DisplayNames` (format 6.3): the name of the group and one name per line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayNames<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `group_name`.
    pub group_name: SaltedName<'a>,
    /// `member_names`, one per line in order of line index.
    pub member_names: List<'a, SaltedName<'a>>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl DisplayNames<'_> {
    /// `member_names` has `line_count` entries (format 6.3), and a group state has at least one
    /// line (format 6.1), so an empty list is malformed even without the group state.
    fn check_values(&self) -> Result<(), DecodeError> {
        if self.member_names.is_empty() { Err(DecodeError::malformed(DISPLAY_NAMES_MEMBERS)) } else { Ok(()) }
    }
}

impl<'a> Element<'a> for DisplayNames<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::DisplayNames, DISPLAY_NAMES, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            group_name: SaltedName::read(&mut fields, suite)?,
            member_names: List::read(
                &mut fields,
                suite,
                LengthWidth::Four,
                MAX_MEMBER_LIST_ELEMENTS,
                DISPLAY_NAMES_MEMBERS,
            )?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        };
        message.check_values()?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.check_values().map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(sink, MessageKind::DisplayNames, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            self.group_name.write(suite, sink)?;
            self.member_names.write(sink, suite, LengthWidth::Four, MAX_MEMBER_LIST_ELEMENTS, DISPLAY_NAMES_MEMBERS)
        })
    }
}

const FULL_GROUP_STATE: Place = Place::new("FullGroupState", "header", "6.4");
const FULL_GROUP_STATE_LINES: Place = Place::new("FullGroupState", "lines", "6.4");
const FULL_GROUP_STATE_NAMES: Place = Place::new("FullGroupState", "display_names", "6.4");

/// `FullGroupState` (format 6.4): the group state with all its lines and display names. It has
/// no signature of its own; `lines` has `line_count` entries and `member_names` as many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FullGroupState<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `group_state`.
    pub group_state: GroupState<'a>,
    /// `lines`, in order of line index.
    pub lines: List<'a, GroupStateLine<'a>>,
    /// `display_names`.
    pub display_names: DisplayNames<'a>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl FullGroupState<'_> {
    /// `lines` and `member_names` each have `line_count` entries (format 6.3, 6.4), every
    /// permission set is a line set of that group state without its line's own index (format 5,
    /// 6.2), and the host's line has no permission (format 6.2).
    fn check_values(&self) -> Result<(), DecodeError> {
        let line_count = self.group_state.line_count;
        if self.lines.len() != usize::from(line_count) {
            return Err(DecodeError::malformed(FULL_GROUP_STATE_LINES));
        }
        if self.display_names.member_names.len() != usize::from(line_count) {
            return Err(DecodeError::malformed(FULL_GROUP_STATE_NAMES));
        }
        for (index, line) in (0..line_count).zip(&self.lines) {
            let line = line?;
            line.check_permissions(index, Some(line_count))?;
            if index == self.group_state.host {
                line.check_host_line()?;
            }
        }
        Ok(())
    }
}

/// Sorted keys are compared two at a time, each with the next.
const NEIGHBORING_ENTRIES: usize = 2;
const FULL_GROUP_STATE_REPEATED_KEY: Place = Place::new("FullGroupState", "lines", "6.2");

impl FullGroupState<'_> {
    /// No two lines have the same `member_key` (format 6.2). Reading the message does not check
    /// this, because it takes working memory: `order` gets one entry for each line, and the keys
    /// are sorted through it. Returns `None` when `order` has fewer entries than there are lines.
    ///
    /// The check takes O(n log n) comparisons of keys for n lines and no other memory.
    pub fn check_distinct_member_keys(&self, suite: CipherSuite, order: &mut [u32]) -> Option<Result<(), DecodeError>> {
        let encoded = self.lines.encoded();
        let key_length = suite.lengths().device_key;
        let order = order.get_mut(..self.lines.len())?;
        // Each entry is where the line starts in the encoded list: a line begins with its key.
        let mut reader = Reader::new(encoded);
        for entry in order.iter_mut() {
            let start = encoded.len().saturating_sub(reader.peek_rest().len());
            if let Err(error) = GroupStateLine::read(&mut reader, suite) {
                return Some(Err(error));
            }
            *entry = u32::try_from(start).ok()?;
        }
        let key = |start: u32| -> &[u8] {
            usize::try_from(start)
                .ok()
                .and_then(|start| encoded.get(start..start.saturating_add(key_length)))
                .unwrap_or_default()
        };
        order.sort_unstable_by(|first, second| key(*first).cmp(key(*second)));
        let repeated = order.windows(NEIGHBORING_ENTRIES).any(|pair| match pair {
            [first, second] => key(*first) == key(*second),
            _ => false,
        });
        Some(if repeated { Err(DecodeError::malformed(FULL_GROUP_STATE_REPEATED_KEY)) } else { Ok(()) })
    }
}

impl<'a> Element<'a> for FullGroupState<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::FullGroupState, FULL_GROUP_STATE, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            group_state: GroupState::read(&mut fields, suite)?,
            lines: List::read(&mut fields, suite, LengthWidth::Four, MAX_MEMBER_LIST_ELEMENTS, FULL_GROUP_STATE_LINES)?,
            display_names: DisplayNames::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        };
        message.check_values()?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.check_values().map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(sink, MessageKind::FullGroupState, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            self.group_state.write(suite, sink)?;
            self.lines.write(sink, suite, LengthWidth::Four, MAX_MEMBER_LIST_ELEMENTS, FULL_GROUP_STATE_LINES)?;
            self.display_names.write(suite, sink)
        })
    }
}

/// A line of a full group state that is being made, with the display name of its group member.
#[derive(Clone, Copy, Debug)]
pub struct NewLine<'a> {
    /// `member_key`, Nkd bytes.
    pub member_key: &'a [u8],
    /// The receivers of `permissions` as the bits of a bitmap (format 5).
    pub permissions: &'a [u8],
    /// The display name, whose hash the line gives.
    pub name: SaltedName<'a>,
}

/// Writes a `FullGroupState` of this minor version whose lines are not encoded yet: `line` gives each of
/// the `line_count` lines of `group_state`, the same each time it is called, and `name_hash` writes the
/// `display_name_hash` of a name (format 6.2, 6.3, 6.4).
///
/// # Errors
///
/// `line` has no line of an index, a field has no encoding, or the sink is full.
pub fn write_new_full_group_state<'a, S: Sink + ?Sized>(
    sink: &mut S,
    group_state: &GroupState<'_>,
    group_name: &SaltedName<'_>,
    line: &dyn Fn(u16) -> Option<NewLine<'a>>,
    name_hash: &dyn Fn(&SaltedName<'_>, &mut dyn Sink) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    let suite = group_state.cipher_suite;
    let line_count = group_state.line_count;
    let line = |index| line(index).ok_or(EncodeError::new(EncodeProblem::ValueOutOfRange, FULL_GROUP_STATE_LINES));
    let write_lines = |sink: &mut dyn Sink| -> Result<(), EncodeError> {
        for index in 0..line_count {
            let new = line(index)?;
            put_fixed(sink, new.member_key, suite.lengths().device_key, FULL_GROUP_STATE_LINES)?;
            encode_line_set_of(sink, || bitmap_indexes(new.permissions), line_count)?;
            name_hash(&new.name, sink)?;
        }
        Ok(())
    };
    let write_names = |sink: &mut dyn Sink| (0..line_count).try_for_each(|index| line(index)?.name.write(suite, sink));
    write_message(sink, MessageKind::FullGroupState, OWN_MINOR_VERSION, &[], None, Extent::Whole, &|sink| {
        group_state.write(suite, sink)?;
        write_counted(sink, FULL_GROUP_STATE_LINES, &write_lines)?;
        write_message(sink, MessageKind::DisplayNames, OWN_MINOR_VERSION, &[], None, Extent::Whole, &|sink| {
            group_name.write(suite, sink)?;
            write_counted(sink, DISPLAY_NAMES_MEMBERS, &write_names)
        })
    })
}

/// Writes the length of what `elements` writes, in four bytes, and then that.
fn write_counted(
    sink: &mut dyn Sink,
    place: Place,
    elements: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    let mut counter = Counter::new();
    elements(&mut counter)?;
    let length = u32::try_from(counter.total()).map_err(|_| EncodeError::new(EncodeProblem::TooLong, place))?;
    put_u32(sink, length, place)?;
    elements(sink)
}

const OWNER_KEY_UPDATE: Place = Place::new("OwnerKeyUpdate", "header", "6.5");
const OWNER_KEY_UPDATE_NEXT: Place = Place::new("OwnerKeyUpdate", "next_owner_key_hash", "6.5");
const OWNER_KEY_UPDATE_SIGNATURE: Place = Place::new("OwnerKeyUpdate", "owner_signature", "6.5");

/// `OwnerKeyUpdate` (format 6.5): the next owner key reveals itself, names the hash of the
/// owner key after it and signs the move to the next epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerKeyUpdate<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`: the Group of epoch w.
    pub group: Group<'a>,
    /// `new_owner_key`, named by `group.next_owner_key_hash`.
    pub new_owner_key: NextOwnerKey<'a>,
    /// `next_owner_key_hash`: names the owner key of epoch w + 2.
    pub next_owner_key_hash: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `owner_signature`, made with `new_owner_key`.
    pub owner_signature: &'a [u8],
}

impl OwnerKeyUpdate<'_> {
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
            bytes: self.owner_signature,
            length: lengths.owner_signature,
            place: OWNER_KEY_UPDATE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::OwnerKeyUpdate,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                self.new_owner_key.write(suite, sink)?;
                put_fixed(sink, self.next_owner_key_hash, lengths.hash, OWNER_KEY_UPDATE_NEXT)
            },
        )
    }
}

impl<'a> Element<'a> for OwnerKeyUpdate<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::OwnerKeyUpdate, OWNER_KEY_UPDATE, suite)?
            .signed(lengths.owner_signature, OWNER_KEY_UPDATE_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            new_owner_key: NextOwnerKey::read(&mut fields, suite)?,
            next_owner_key_hash: fields.bytes(lengths.hash, OWNER_KEY_UPDATE_NEXT)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            owner_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const GROUP_CLOSURE: Place = Place::new("GroupClosure", "header", "6.6");
const GROUP_CLOSURE_SIGNATURE: Place = Place::new("GroupClosure", "owner_signature", "6.6");

/// `GroupClosure` (format 6.6): the group state with number 2^32 - 1 of its epoch, signed with
/// the next owner key it reveals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupClosure<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`: the last epoch.
    pub group: Group<'a>,
    /// `closing_key`, named by `group.next_owner_key_hash`.
    pub closing_key: NextOwnerKey<'a>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `owner_signature`, made with `closing_key`.
    pub owner_signature: &'a [u8],
}

impl GroupClosure<'_> {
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
        let signature = SignatureField {
            bytes: self.owner_signature,
            length: suite.lengths().owner_signature,
            place: GROUP_CLOSURE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::GroupClosure,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                self.closing_key.write(suite, sink)
            },
        )
    }
}

impl<'a> Element<'a> for GroupClosure<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::GroupClosure, GROUP_CLOSURE, suite)?
            .signed(suite.lengths().owner_signature, GROUP_CLOSURE_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            closing_key: NextOwnerKey::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            owner_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const CERTIFICATE: Place = Place::new("GroupStateCertificate", "header", "6.7");
const CERTIFICATE_NUMBER: Place = Place::new("GroupStateCertificate", "group_state_number", "6.7");
const CERTIFICATE_HOST: Place = Place::new("GroupStateCertificate", "host", "6.7");
const CERTIFICATE_HOST_NUMBER: Place = Place::new("GroupStateCertificate", "host_number", "6.7");
const CERTIFICATE_SUSPENDED: Place = Place::new("GroupStateCertificate", "suspended", "6.7");
const CERTIFICATE_REVOKED: Place = Place::new("GroupStateCertificate", "revoked", "6.7");
const CERTIFICATE_SIGNATURE: Place = Place::new("GroupStateCertificate", "host_signature", "6.7");

/// `GroupStateCertificate` (format 6.7), signed by the host with its device key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupStateCertificate<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `group_state_number` of the group state certified.
    pub group_state_number: u32,
    /// `host`: the host's line index in that group state.
    pub host: u16,
    /// `host_number`.
    pub host_number: u32,
    /// `suspended`: never holds `host`.
    pub suspended: LineSet<'a>,
    /// `revoked`: never holds `host`.
    pub revoked: LineSet<'a>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `host_signature`, Nsd bytes.
    pub host_signature: &'a [u8],
}

impl GroupStateCertificate<'_> {
    /// The host suspends and revokes only other group members (format 6.7).
    fn check_values(&self) -> Result<(), Place> {
        if self.suspended.contains(self.host) {
            return Err(CERTIFICATE_SUSPENDED);
        }
        if self.revoked.contains(self.host) {
            return Err(CERTIFICATE_REVOKED);
        }
        Ok(())
    }

    /// Checks `host`, `suspended` and `revoked` against the group state of `line_count` lines
    /// it certifies, once the receiver holds that group state (format 5, 9.6).
    ///
    /// # Errors
    ///
    /// `host` is not a line of the group state, or a set is malformed there.
    pub fn check_against(&self, line_count: u16) -> Result<(), DecodeError> {
        if self.host >= line_count {
            return Err(DecodeError::malformed(CERTIFICATE_HOST));
        }
        self.suspended.shape(line_count)?;
        self.revoked.shape(line_count)?;
        Ok(())
    }

    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(sink, Extent::ToBeSigned)
    }

    /// Writes `to_be_signed` (format 3.4) with the sets whose indexes are the bits set in the
    /// bitmaps `suspended` and `revoked`, in the form they take in a group state of `line_count`
    /// lines (format 5), in place of `self.suspended` and `self.revoked`: so a host writes a new
    /// group state certificate from the sets it keeps.
    ///
    /// # Errors
    ///
    /// `host` is not below `line_count`, a set holds `host` or an index not below `line_count`,
    /// the message has no encoding, or the sink is full.
    pub fn write_to_be_signed_with_bitmaps<S: Sink + ?Sized>(
        &self,
        sink: &mut S,
        suspended: &[u8],
        revoked: &[u8],
        line_count: u16,
    ) -> Result<(), EncodeError> {
        if self.host >= line_count {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, CERTIFICATE_HOST));
        }
        if !bitmap_within(suspended, line_count) {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, CERTIFICATE_SUSPENDED));
        }
        if !bitmap_within(revoked, line_count) {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, CERTIFICATE_REVOKED));
        }
        if bitmap_indexes(suspended).any(|index| index == self.host) {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, CERTIFICATE_SUSPENDED));
        }
        if bitmap_indexes(revoked).any(|index| index == self.host) {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, CERTIFICATE_REVOKED));
        }
        let suite = self.cipher_suite;
        let signature = SignatureField {
            bytes: self.host_signature,
            length: suite.lengths().device_signature,
            place: CERTIFICATE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::GroupStateCertificate,
            self.minor_version,
            self.tail,
            Some(signature),
            Extent::ToBeSigned,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                put_state_number(sink, self.group_state_number, CERTIFICATE_NUMBER)?;
                put_u16(sink, self.host, CERTIFICATE_HOST)?;
                put_u32(sink, self.host_number, CERTIFICATE_HOST_NUMBER)?;
                encode_line_set_of(sink, || bitmap_indexes(suspended), line_count)?;
                encode_line_set_of(sink, || bitmap_indexes(revoked), line_count)
            },
        )
    }

    fn write_extent<S: Sink + ?Sized>(&self, sink: &mut S, extent: Extent) -> Result<(), EncodeError> {
        self.check_values().map_err(|place| EncodeError::new(EncodeProblem::ValueOutOfRange, place))?;
        let suite = self.cipher_suite;
        let signature = SignatureField {
            bytes: self.host_signature,
            length: suite.lengths().device_signature,
            place: CERTIFICATE_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::GroupStateCertificate,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)?;
                put_state_number(sink, self.group_state_number, CERTIFICATE_NUMBER)?;
                put_u16(sink, self.host, CERTIFICATE_HOST)?;
                put_u32(sink, self.host_number, CERTIFICATE_HOST_NUMBER)?;
                self.suspended.write(sink)?;
                self.revoked.write(sink)
            },
        )
    }
}

impl<'a> Element<'a> for GroupStateCertificate<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::GroupStateCertificate, CERTIFICATE, suite)?
            .signed(suite.lengths().device_signature, CERTIFICATE_SIGNATURE)?;
        let mut fields = frame.fields;
        let message = Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            group_state_number: fields.state_number(CERTIFICATE_NUMBER)?,
            host: fields.u16(CERTIFICATE_HOST)?,
            host_number: fields.u32(CERTIFICATE_HOST_NUMBER)?,
            suspended: LineSet::read(&mut fields)?,
            revoked: LineSet::read(&mut fields)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            host_signature: frame.signature,
        };
        message.check_values().map_err(DecodeError::malformed)?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}
