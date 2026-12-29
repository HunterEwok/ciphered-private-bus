// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group the host holds: the records `CPB_RECORD_FULL_GROUP_STATE` (13) and
//! `CPB_RECORD_GROUP_STATE_CERTIFICATE` (15), their lengths, the checks the core makes before it
//! takes them, and the index of the keys of its lines (`api.md` 7.1, A.4; format 6.4, 6.7, 6.8;
//! C.1, host).
//!
//! The host keeps the full group state it hosts: the signed group state, every line and every
//! display name. It keeps no record of its own line or of the group state apart from it: both are
//! in the full group state, which is written whole, so a restart finds them together. The core
//! makes from it, in memory, the group state and the own line with its proof that a group member
//! reads from its records, so that the rest of the core reads them in one way.
//!
//! The full group state is checked as a whole when the first session starts: the group state is of the Group the device holds and signed with
//! its owner key, the lines lead to `root`, their key references, sorted, to `key_root`, no two
//! lines hold one key, the names hash to the hashes the group state and the lines give, and the
//! device's own key is the key of the line the group state names as host (format 6.2, 6.3, 6.4,
//! 6.8). A group state certificate the host issued applies only to the group state it names; one
//! that names this group state is of this host, its sets fit the group state and its signature
//! verifies with the device's own key (format 6.7).
//!
//! The index of the keys holds the key reference of each line, in order of line index, and then
//! the line indexes sorted by key reference: the host finds the line of a key by binary search,
//! and the leaves of the key tree are the references in that order (format 6.8).

use crate::codec::{
    CipherSuite, Element, FullGroupState, GroupState, GroupStateCertificate, GroupStateLine, InclusionProof,
    MAX_MEMBERS, MAX_PATH_HASHES, MESSAGE_HEADER_LENGTH, NamedLine, ProvenLine, Reader, RefHashValue, bitmap_length,
    label, split_signature,
};
use crate::crypto::{CryptoError, Signer, SuiteCrypto, suite_crypto};
use crate::signed::{verify_group_state, verify_signed};
use crate::tree::{TreeHash, inclusion_path, leaf_hash, root_of};

use super::config::{Config, Limits};
use super::failure::{Failure, here};
use super::group::{
    EMPTY_LINE_SET, GROUP_STATE_TAILS, HeldGroup, LONGEST_SALTED_NAME, OWN_TAIL, close, encode_group_state_record,
    encode_own_line_record, group_state_length, internal, open, reference, refused, refused_set, with_header,
    with_tails,
};
use super::host_part::HostPart;
use super::log::MAX_HASH_LENGTH;
use super::messages::longest_certificate;
use super::names::Rule;
use super::records::RecordRefusal;
use super::take_certificate::CertificateRecord;

/// The form of `CPB_RECORD_FULL_GROUP_STATE` that this library writes.
pub(crate) const FULL_GROUP_STATE_FORM: u16 = 1;
/// The form of `CPB_RECORD_GROUP_STATE_CERTIFICATE` that this library writes.
pub(crate) const ISSUED_CERTIFICATE_FORM: u16 = 1;
/// The host number of the first group state certificate of a group state (format 6.7: it grows
/// with each one after).
pub(crate) const FIRST_HOST_NUMBER: u32 = 1;

/// Bytes of the length of `lines` and of `member_names` (format 6.3, 6.4: `<0..2^32-1>`).
const FOUR_BYTE_LENGTH: usize = 4;
/// Bytes of one line index in the sorted order of the index of keys.
const ORDER_ENTRY: usize = 2;
/// The bytes of a path of the longest inclusion proof: `max_path_hashes` hashes of the longest
/// hash.
pub(super) const LONGEST_PATH: usize = MAX_PATH_HASHES * MAX_HASH_LENGTH;
/// The two children of a node of the heap the index of keys is sorted with.
const HEAP_CHILDREN: usize = 2;
/// The two bitmaps a host keeps: of the suspended lines and of the revoked lines (format 6.7).
const MARK_BITMAPS: usize = 2;
/// Bits in a byte of a bitmap (format 5).
const BITS_PER_BYTE: usize = 8;
/// The bit of index 0 of a byte of a bitmap: its highest bit (format 5).
const FIRST_BIT_OF_BYTE: u8 = 0x80;

/// The tails of a `FullGroupState`: its own, those of its group state and that of its display names (format
/// 6.3, 6.4).
const FULL_GROUP_STATE_TAILS: usize = OWN_TAIL + GROUP_STATE_TAILS + OWN_TAIL;

/// The names of the records in the places of their fields.
const FULL_GROUP_STATE_RECORD: &str = "FullGroupStateRecord";
const ISSUED_CERTIFICATE_RECORD: &str = "GroupStateCertificateRecord";

/// The most lines of a group the core with `limits` can host: `max_hosted_members`, at most
/// `max_members`, the largest `u16`.
#[must_use]
pub(crate) fn hosted_members(limits: &Limits) -> u16 {
    u16::try_from(limits.max_hosted_members).unwrap_or(MAX_MEMBERS)
}

/// Bytes of the longest `FullGroupState` of `suite` with `members` lines, without a tail: each
/// line with the longest permissions a group of that size has, but the host's, which has none,
/// and each display name of the longest length (format 6.2, 6.3, 6.4, 13.3, 13.4). 0 for no line.
#[must_use]
pub(crate) fn longest_full_group_state(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    let lengths = suite.lengths();
    let count = usize::from(members);
    let line_without_permissions = lengths.device_key.saturating_add(EMPTY_LINE_SET).saturating_add(lengths.hash);
    let lines = line_without_permissions
        .saturating_mul(count)
        .saturating_add(bitmap_length(members).saturating_mul(count.saturating_sub(1)));
    let names = MESSAGE_HEADER_LENGTH
        .saturating_add(LONGEST_SALTED_NAME)
        .saturating_add(FOUR_BYTE_LENGTH)
        .saturating_add(LONGEST_SALTED_NAME.saturating_mul(count));
    [group_state_length(suite), FOUR_BYTE_LENGTH, lines, names]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `FullGroupState` of `suite` with `members` lines that a host takes, with every tail
/// of it; 0 for no line.
#[must_use]
pub(crate) fn longest_full_group_state_taken(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { with_tails(longest_full_group_state(suite, members), FULL_GROUP_STATE_TAILS) }
}

/// Bytes of the longest record of a full group state of `suite` that a host of `members` lines
/// keeps; 0 for a device that never hosts.
#[must_use]
pub(crate) fn longest_full_group_state_record(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    with_header(longest_full_group_state_taken(suite, members))
}

/// Bytes of the record of the last group state certificate a host of `suite` issued; 0 for a
/// device that never hosts.
#[must_use]
pub(crate) fn issued_certificate_record_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    with_header(longest_certificate(suite))
}

/// Bytes of the longest `SignatureContent` of a group state certificate a host of `suite` signs; 0
/// for a device that never hosts (format 3.4, 6.7).
#[must_use]
pub(crate) fn longest_certificate_signature_content(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    let to_be_signed = longest_certificate(suite).saturating_sub(suite.lengths().device_signature);
    super::session::signature_content_length(suite, to_be_signed)
}

/// Bytes of the bitmaps of the suspended and of the revoked lines of a group of `members` lines,
/// one after the other.
#[must_use]
pub(crate) fn hosted_marks_length(members: u16) -> usize {
    hosted_bitmap_length(members).saturating_mul(MARK_BITMAPS)
}

/// Bytes of one bitmap of the lines of a group of `members` lines.
#[must_use]
pub(crate) fn hosted_bitmap_length(members: u16) -> usize {
    bitmap_length(members)
}

/// The bitmaps of the suspended and of the revoked lines in `marks`, each of half its bytes.
pub(crate) fn split_marks(marks: &mut [u8]) -> Option<(&mut [u8], &mut [u8])> {
    let half = marks.len().checked_div(MARK_BITMAPS)?;
    marks.split_at_mut_checked(half)
}

/// The byte of `index` in a bitmap and the bit of it in that byte (format 5: bit 0 is the
/// highest bit of the first byte).
fn bit_place(index: u16) -> Option<(usize, u8)> {
    let shift = u32::try_from(usize::from(index).checked_rem(BITS_PER_BYTE)?).ok()?;
    Some((usize::from(index).checked_div(BITS_PER_BYTE)?, FIRST_BIT_OF_BYTE.checked_shr(shift)?))
}

/// Whether the bit of `index` is set in `bitmap`; a bitmap too short has none set there.
#[must_use]
pub(crate) fn bit_of(bitmap: &[u8], index: u16) -> bool {
    bit_place(index).and_then(|(byte, bit)| Some(bitmap.get(byte)? & bit != 0)).unwrap_or(false)
}

/// Sets the bit of `index` in `bitmap` to `value`; gives whether it changed, or `None` if the
/// bitmap has no such bit.
pub(crate) fn set_bit(bitmap: &mut [u8], index: u16, value: bool) -> Option<bool> {
    let (byte, bit) = bit_place(index)?;
    let byte = bitmap.get_mut(byte)?;
    let was = *byte & bit != 0;
    if value {
        *byte |= bit;
    } else {
        *byte &= !bit;
    }
    Some(was != value)
}

/// Bytes of the index of the keys of `members` lines of `suite`.
#[must_use]
pub(crate) fn hosted_keys_length(suite: CipherSuite, members: u16) -> usize {
    usize::from(members).saturating_mul(suite.lengths().hash.saturating_add(ORDER_ENTRY))
}

/// Reads the record of a full group state whose header is checked: the suite, the whole message,
/// the message read, and the bytes of the `GroupState` in it.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a full group state that is malformed, whose group state is longer
/// than the core holds, or followed by other bytes.
#[doc(hidden)]
pub fn decode_full_group_state<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, FullGroupState<'a>, &'a [u8]), RecordRefusal> {
    let (mut reader, suite) = open(bytes, FULL_GROUP_STATE_RECORD, config)?;
    let message = reader.take_rest();
    let mut fields = Reader::new(message);
    let full = FullGroupState::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    // The group state is the first field after the header of the full group state.
    let inner = message.get(MESSAGE_HEADER_LENGTH..).ok_or(RecordRefusal::invalid("group_state"))?;
    let mut state_reader = Reader::new(inner);
    GroupState::read(&mut state_reader, suite).map_err(refused)?;
    let state_length = inner.len().saturating_sub(state_reader.remaining());
    let state = inner.get(..state_length).ok_or(RecordRefusal::invalid("group_state"))?;
    Ok((suite, full, state))
}

/// Reads the record of the last group state certificate the host issued whose header is checked:
/// the suite, the whole message and the message read.
///
/// # Errors
///
/// As [`decode_full_group_state`].
#[doc(hidden)]
pub fn decode_issued_certificate<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, &'a [u8], GroupStateCertificate<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, ISSUED_CERTIFICATE_RECORD, config)?;
    let message = reader.take_rest();
    let mut fields = Reader::new(message);
    let certificate = GroupStateCertificate::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok((suite, message, certificate))
}

/// A group state certificate the host signed for the group state it hosts (format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IssuedCertificate {
    /// `host_number`.
    pub(crate) host_number: u32,
    /// Bytes of its record in the area of the record.
    pub(crate) record_length: usize,
}

/// A group state certificate the host signed, whose record is not confirmed: the host sends it, and acts
/// on its sets, only from then on (format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SignedCertificate {
    /// The certificate.
    pub(crate) certificate: IssuedCertificate,
    /// Where its record stands.
    pub(crate) record: CertificateRecord,
}

/// Where a group state certificate the host makes, and has not yet signed, stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signing {
    /// To be signed: in the library once its generator gives bytes, or asked of the application.
    Needed,
    /// The signature is asked of the application with this request.
    Requested(u32),
}

/// The group state certificate the host makes next: its number, with the sets the host keeps
/// now (format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Draft {
    /// `host_number`.
    pub(crate) host_number: u32,
    /// Where its signature stands.
    pub(crate) signing: Signing,
}

/// What the core keeps in its own structure of the group it hosts; the full group state and the
/// index of keys stay in their areas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hosted {
    /// Bytes of the record of the full group state in its area.
    pub(crate) record_length: usize,
    /// The last group state certificate issued for this group state, signed and stored, if any:
    /// the one the host sends and whose sets are in force.
    pub(crate) issued: Option<IssuedCertificate>,
    /// The group state certificate signed after it, until its record is confirmed: it then takes the
    /// place of `issued`. One whose record failed stays, and its record is asked for again.
    pub(crate) signed: Option<SignedCertificate>,
    /// The group state certificate being made, if any: it takes the place of `signed` once
    /// signed.
    pub(crate) draft: Option<Draft>,
    /// The highest host number drafted for this group state: a number is not used twice.
    pub(crate) last_drafted: Option<u32>,
    /// Another certificate was asked for while the first of this group state is still to be issued:
    /// it is drafted once that one is (format 6.7).
    pub(crate) next_owed: bool,
    /// This device was not the host before this group state: once it issues the first group state
    /// certificate of it, it tells every other group member that it is.
    pub(crate) became_host: bool,
    /// The line from which on the group members are still to be told so, each with a `HostLine`
    /// (format 7.4, 11.6); none before and after.
    pub(crate) untold_from: Option<u16>,
    /// The part of the build that hosts.
    pub(crate) part: HostPart,
}

impl Hosted {
    /// Whether the first group state certificate of the group state is still to be issued, and is being made
    /// or written.
    pub(crate) fn first_is_on_its_way(self) -> bool {
        self.issued.is_none() && (self.draft.is_some() || self.signed.is_some_and(|signed| !signed.has_failed()))
    }

    /// Asks for the record of the certificate signed again, if writing it failed. While the application signs
    /// the next one, which takes its place, that one waits for nothing being written.
    pub(super) fn retry_signed(&mut self) {
        let requested = self.draft.is_some_and(|draft| matches!(draft.signing, Signing::Requested(_)));
        if let Some(signed) = self.signed.as_mut().filter(|_| !requested) {
            signed.record.retry();
        }
    }
}

impl SignedCertificate {
    /// Whether writing its record failed.
    pub(crate) fn has_failed(self) -> bool {
        self.record == CertificateRecord::Failed
    }
}

/// The records of the group a host holds as given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostRecords<'a> {
    /// `CPB_RECORD_GROUP`.
    pub(crate) group: &'a [u8],
    /// `CPB_RECORD_FULL_GROUP_STATE`.
    pub(crate) full_group_state: &'a [u8],
    /// `CPB_RECORD_GROUP_STATE_CERTIFICATE`, if given.
    pub(crate) issued_certificate: Option<&'a [u8]>,
}

/// Where the core keeps what it makes of the group it hosts.
#[derive(Debug)]
pub(crate) struct HostAreas<'a> {
    /// The index of keys.
    pub(crate) keys: &'a mut [u8],
    /// The record of the group state, made from the full group state.
    pub(crate) group_state: &'a mut [u8],
    /// The record of the own line with its proof and display name, made from the full group state.
    pub(crate) own_line: &'a mut [u8],
    /// The bitmaps of the suspended and of the revoked lines, one after the other, each of half
    /// the area: set from the group state certificate issued for this group state, if any.
    pub(crate) marks: &'a mut [u8],
}

/// What a host takes of its records: the group it holds as a group member does, the lengths of the
/// records it made in memory, and what it keeps as host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TakenHostGroup {
    /// The group, as a group member holds it.
    pub(crate) held: HeldGroup,
    /// Bytes of the record of the group state made in memory.
    pub(crate) group_state_length: usize,
    /// Bytes of the record of the own line made in memory.
    pub(crate) own_line_length: usize,
    /// What it keeps as host.
    pub(crate) hosted: Hosted,
}

/// The leaves of the tree of lines read one after another from the encoded `lines` of a full
/// group state (format 6.2): the tree functions ask for them in increasing order.
struct LineLeaves<'a> {
    crypto: &'static dyn SuiteCrypto,
    reader: Reader<'a>,
    next: u64,
}

impl<'a> LineLeaves<'a> {
    fn new(crypto: &'static dyn SuiteCrypto, full: &FullGroupState<'a>) -> Self {
        Self { crypto, reader: Reader::new(full.lines.encoded()), next: 0 }
    }

    /// The hash of the leaf of line `index`, which is not before the last one asked for.
    fn leaf(&mut self, index: u64) -> Result<TreeHash, CryptoError> {
        let suite = self.crypto.suite();
        while self.next < index {
            GroupStateLine::read(&mut self.reader, suite).map_err(|_| CryptoError::Length)?;
            self.next = self.next.checked_add(1).ok_or(CryptoError::Length)?;
        }
        if self.next != index {
            return Err(CryptoError::Length);
        }
        let before = self.reader.peek_rest();
        GroupStateLine::read(&mut self.reader, suite).map_err(|_| CryptoError::Length)?;
        let encoded = before.get(..before.len().saturating_sub(self.reader.remaining())).ok_or(CryptoError::Length)?;
        self.next = self.next.checked_add(1).ok_or(CryptoError::Length)?;
        leaf_hash(self.crypto, encoded)
    }
}

/// The line of index `index` of `full`, if it has one.
#[must_use]
pub(crate) fn line_at<'a>(full: &FullGroupState<'a>, index: u16) -> Option<GroupStateLine<'a>> {
    full.lines.iter().nth(usize::from(index))?.ok()
}

/// The index of the keys of the lines of a hosted group state, in its area.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeyIndex<'a> {
    keys: &'a [u8],
    order: &'a [u8],
    hash: usize,
    count: usize,
}

impl<'a> KeyIndex<'a> {
    /// The index of `count` lines with hashes of `hash` bytes, in `area`.
    #[must_use]
    pub(crate) fn new(area: &'a [u8], hash: usize, count: u16) -> Option<Self> {
        let count = usize::from(count);
        let (keys, rest) = area.split_at_checked(count.checked_mul(hash)?)?;
        let order = rest.get(..count.checked_mul(ORDER_ENTRY)?)?;
        Some(Self { keys, order, hash, count })
    }

    /// The key reference of line `line`.
    #[must_use]
    pub(crate) fn key_of_line(&self, line: u16) -> Option<&'a [u8]> {
        let start = usize::from(line).checked_mul(self.hash)?;
        self.keys.get(start..start.checked_add(self.hash)?)
    }

    /// The line at `position` in the order of key references.
    #[must_use]
    pub(crate) fn line_at_position(&self, position: usize) -> Option<u16> {
        order_entry(self.order, position)
    }

    /// The key reference at `position` in the order of key references: the leaf at that position
    /// of the key tree (format 6.8).
    #[must_use]
    pub(crate) fn key_at_position(&self, position: usize) -> Option<&'a [u8]> {
        self.key_of_line(self.line_at_position(position)?)
    }

    /// The number of lines.
    #[must_use]
    pub(crate) const fn count(&self) -> usize {
        self.count
    }

    /// The line whose key reference is `reference`; otherwise the position at which it would stand
    /// in the order, the number of references below it.
    ///
    /// # Errors
    ///
    /// The position where `reference` would stand, if no line has it.
    pub(crate) fn find(&self, reference: &[u8]) -> Result<u16, usize> {
        let (mut low, mut high) = (0_usize, self.count);
        while low < high {
            let middle = low.saturating_add(high.saturating_sub(low) / HEAP_CHILDREN);
            let Some(key) = self.key_at_position(middle) else { return Err(low) };
            match key.cmp(reference) {
                core::cmp::Ordering::Less => low = middle.saturating_add(1),
                core::cmp::Ordering::Greater => high = middle,
                core::cmp::Ordering::Equal => return self.line_at_position(middle).ok_or(low),
            }
        }
        Err(low)
    }

    /// The root of the key tree: the tree of RFC 9162 over the sorted key references (format 6.8).
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if the suite's hash fails; [`CryptoError::Length`] for an empty index.
    pub(crate) fn root(&self, crypto: &dyn SuiteCrypto) -> Result<TreeHash, CryptoError> {
        let count = u64::try_from(self.count).map_err(|_| CryptoError::Length)?;
        root_of(crypto, count, |position| self.leaf(crypto, position))?.ok_or(CryptoError::Length)
    }

    /// The leaf at `position` of the key tree.
    fn leaf(&self, crypto: &dyn SuiteCrypto, position: u64) -> Result<TreeHash, CryptoError> {
        let position = usize::try_from(position).map_err(|_| CryptoError::Length)?;
        leaf_hash(crypto, self.key_at_position(position).ok_or(CryptoError::Length)?)
    }

    /// Writes the inclusion path of the leaf at `position` of the key tree into `out` and returns
    /// its length (format 6.8).
    ///
    /// # Errors
    ///
    /// As [`inclusion_path`].
    pub(crate) fn path(&self, crypto: &dyn SuiteCrypto, position: usize, out: &mut [u8]) -> Result<usize, CryptoError> {
        let count = u64::try_from(self.count).map_err(|_| CryptoError::Length)?;
        let position = u64::try_from(position).map_err(|_| CryptoError::Length)?;
        inclusion_path(crypto, position, count, |leaf| self.leaf(crypto, leaf), out)
    }
}

/// The line index at `position` of the sorted order.
fn order_entry(order: &[u8], position: usize) -> Option<u16> {
    let start = position.checked_mul(ORDER_ENTRY)?;
    let bytes = order.get(start..start.checked_add(ORDER_ENTRY)?)?;
    Some(u16::from_be_bytes(<[u8; ORDER_ENTRY]>::try_from(bytes).ok()?))
}

/// Sets the line index at `position` of the sorted order.
fn set_order_entry(order: &mut [u8], position: usize, line: u16) -> Option<()> {
    let start = position.checked_mul(ORDER_ENTRY)?;
    order.get_mut(start..start.checked_add(ORDER_ENTRY)?)?.copy_from_slice(&line.to_be_bytes());
    Some(())
}

/// Sorts `order`, `count` line indexes, by the key references in `keys`, with heapsort: no memory
/// beyond the two areas, at most O(n log n) comparisons whatever the order the lines come in.
fn sort_order(order: &mut [u8], keys: &[u8], hash: usize, count: usize) -> Option<()> {
    let key = |order: &[u8], position: usize| -> Option<&[u8]> {
        let start = usize::from(order_entry(order, position)?).checked_mul(hash)?;
        keys.get(start..start.checked_add(hash)?)
    };
    let swap = |order: &mut [u8], first: usize, second: usize| -> Option<()> {
        let (one, two) = (order_entry(order, first)?, order_entry(order, second)?);
        set_order_entry(order, first, two)?;
        set_order_entry(order, second, one)
    };
    let sift_down = |order: &mut [u8], mut root: usize, end: usize| -> Option<()> {
        loop {
            let mut child = root.checked_mul(HEAP_CHILDREN)?.checked_add(1)?;
            if child >= end {
                return Some(());
            }
            let right = child.checked_add(1)?;
            if right < end && key(order, child)? < key(order, right)? {
                child = right;
            }
            if key(order, root)? >= key(order, child)? {
                return Some(());
            }
            swap(order, root, child)?;
            root = child;
        }
    };
    for start in (0..count / HEAP_CHILDREN).rev() {
        sift_down(order, start, count)?;
    }
    for end in (1..count).rev() {
        swap(order, 0, end)?;
        sift_down(order, 0, end)?;
    }
    Some(())
}

/// Builds the index of keys of the lines of `full` in `area`: the key reference of each line, then
/// the lines sorted by it. Gives the root of the key tree, or `None` if two lines hold one key
/// (format 6.2, 6.8).
fn build_key_index(
    crypto: &'static dyn SuiteCrypto,
    full: &FullGroupState<'_>,
    area: &mut [u8],
) -> Result<Option<TreeHash>, Failure> {
    let suite = crypto.suite();
    let hash = suite.lengths().hash;
    let count = usize::from(full.group_state.line_count);
    let (keys, rest) = area
        .split_at_mut_checked(count.checked_mul(hash).ok_or_else(|| internal(here!()))?)
        .ok_or_else(|| internal(here!()))?;
    let order = rest
        .get_mut(..count.checked_mul(ORDER_ENTRY).ok_or_else(|| internal(here!()))?)
        .ok_or_else(|| internal(here!()))?;
    for (index, line) in full.lines.iter().enumerate() {
        let line = line.map_err(|_| internal(here!()))?;
        let mut key_reference = [0; MAX_HASH_LENGTH];
        reference(crypto, label::KEY_REFERENCE, RefHashValue::Bytes(line.member_key), &mut key_reference)?;
        let start = index.checked_mul(hash).ok_or_else(|| internal(here!()))?;
        keys.get_mut(start..start.saturating_add(hash))
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(key_reference.get(..hash).ok_or_else(|| internal(here!()))?);
        let line_index = u16::try_from(index).map_err(|_| internal(here!()))?;
        set_order_entry(order, index, line_index).ok_or_else(|| internal(here!()))?;
    }
    sort_order(order, keys, hash, count).ok_or_else(|| internal(here!()))?;
    let index = KeyIndex { keys, order, hash, count };
    for position in 1..count {
        if index.key_at_position(position.saturating_sub(1)) == index.key_at_position(position) {
            return Ok(None);
        }
    }
    index.root(crypto).map(Some).map_err(|_| internal(here!()))
}

/// The roots of the trees of lines and of keys of `full`, with the index of keys built in `area`;
/// `None` if it has no line or two lines hold one key.
pub(super) fn roots_of(
    crypto: &'static dyn SuiteCrypto,
    full: &FullGroupState<'_>,
    area: &mut [u8],
) -> Result<Option<(TreeHash, TreeHash)>, Failure> {
    let mut leaves = LineLeaves::new(crypto, full);
    let root = root_of(crypto, u64::from(full.group_state.line_count), |index| leaves.leaf(index))
        .map_err(|_| internal(here!()))?;
    let key_root = build_key_index(crypto, full, area)?;
    Ok(root.zip(key_root))
}

/// Checks the records of the group a host holds together and gives what the core keeps of it,
/// with the group state and the own line it makes in memory (format 6.4, 6.7).
///
/// The core holds the device key of `device_suite` whose public key is `device_public`.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD`, naming the rule broken, for a set that is not the group of its
/// host: a record of another suite, a group state of another Group or whose signature does not
/// verify, more lines than the core hosts, two lines with one key, lines or keys that do not lead
/// to the roots the group state signs, a name whose hash differs, a group state that does not name
/// this device as host, or a group state certificate of this group state that is malformed or not
/// signed with the device's key. `CPB_STATUS_INTERNAL` if the provider fails.
pub(crate) fn take_hosted_group(
    records: &HostRecords<'_>,
    config: &Config,
    device_suite: CipherSuite,
    device_public: &[u8],
    areas: &mut HostAreas<'_>,
) -> Result<TakenHostGroup, Failure> {
    let part = HostPart::required(here!())?;
    let refusal = |refusal: RecordRefusal| Failure::new(refusal.status, super::failure::SECTION_RECORDS, here!());
    let (suite, group) = super::group::decode_group(records.group, config).map_err(refusal)?;
    let (full_suite, full, state_bytes) = decode_full_group_state(records.full_group_state, config).map_err(refusal)?;
    if full_suite != suite || device_suite != suite {
        return Err(refused_set(Rule::CipherSuite, here!()));
    }
    let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
    let lengths = suite.lengths();
    let state = &full.group_state;

    // The group state: of the Group the device holds, or of an earlier one after an owner key update
    // until the group owner's next group state comes, signed with the owner key of its epoch (format
    // 3.4, 6.1, 6.5).
    super::group::check_follows_state(crypto, &state.group(), &group)?;
    let (to_be_signed, _) =
        split_signature(state_bytes, lengths.owner_signature).map_err(|_| refused_set(Rule::Length, here!()))?;
    verify_group_state(crypto, state, state_bytes).map_err(|_| refused_set(Rule::Signature, here!()))?;

    // No more lines than the core hosts, whatever the suite: the areas of the host are sized for
    // `max_hosted_members` lines, and it never stores a group state it cannot hold (format 6.7).
    if state.line_count > hosted_members(config.limits()) {
        return Err(refused_set(Rule::Capacity, here!()));
    }
    check_lines(crypto, &full, areas.keys)?;

    // The device holds the line the group state names as host (format 6.4: the host keeps it).
    let mut own_reference = [0; MAX_HASH_LENGTH];
    reference(crypto, label::KEY_REFERENCE, RefHashValue::Bytes(device_public), &mut own_reference)?;
    let index = KeyIndex::new(areas.keys, lengths.hash, state.line_count).ok_or_else(|| internal(here!()))?;
    let own_index = index
        .find(own_reference.get(..lengths.hash).ok_or_else(|| internal(here!()))?)
        .map_err(|_| refused_set(Rule::LineNotHeld, here!()))?;
    if own_index != state.host {
        return Err(refused_set(Rule::Host, here!()));
    }
    areas.marks.fill(0);
    let issued = match records.issued_certificate {
        Some(bytes) => issued_for(bytes, config, &full, device_public, areas.marks)?,
        None => None,
    };
    let (group_state_length, own_line_length) = make_member_records(crypto, &full, state_bytes, own_index, areas)?;

    let mut group_state_hash = [0; MAX_HASH_LENGTH];
    reference(crypto, label::GROUP_STATE, RefHashValue::Bytes(to_be_signed), &mut group_state_hash)?;
    let held = HeldGroup {
        suite,
        epoch: group.epoch,
        state_epoch: state.group().epoch,
        group_state_number: state.group_state_number,
        host: state.host,
        line_count: state.line_count,
        own_index,
        max_session_lifetime: state.max_session_lifetime,
        application_data_hash: super::group::held_data_hash(state)?,
        group_state_hash,
        // The host takes no group state certificate: it issues them (format 6.7).
        certificate: None,
        generation: HOSTED_GENERATION,
        names: true,
        own_name: true,
        hosts: Some(part),
    };
    Ok(TakenHostGroup {
        held,
        group_state_length,
        own_line_length,
        hosted: Hosted {
            record_length: records.full_group_state.len(),
            issued,
            signed: None,
            draft: None,
            last_drafted: None,
            next_owed: false,
            became_host: false,
            untold_from: None,
            part,
        },
    })
}

/// Checks the lines and names of `full` against its group state and builds the index of keys in
/// `keys`: the lines lead to `root`, their keys, sorted and each once, to `key_root`, and the names
/// hash to the hashes the group state and the lines give (format 6.2, 6.3, 6.8).
pub(super) fn check_lines(
    crypto: &'static dyn SuiteCrypto,
    full: &FullGroupState<'_>,
    keys: &mut [u8],
) -> Result<(), Failure> {
    let suite = crypto.suite();
    let hash = suite.lengths().hash;
    let state = &full.group_state;
    let mut leaves = LineLeaves::new(crypto, full);
    let root = root_of(crypto, u64::from(state.line_count), |index| leaves.leaf(index))
        .map_err(|_| internal(here!()))?
        .ok_or_else(|| refused_set(Rule::Malformed, here!()))?;
    if root.as_bytes() != state.root {
        return Err(refused_set(Rule::InclusionProof, here!()));
    }
    let key_root = build_key_index(crypto, full, keys)?.ok_or_else(|| refused_set(Rule::Malformed, here!()))?;
    if key_root.as_bytes() != state.key_root {
        return Err(refused_set(Rule::InclusionProof, here!()));
    }
    let names = &full.display_names;
    let mut name_hash = [0; MAX_HASH_LENGTH];
    let group_name = RefHashValue::Written(&|sink| names.group_name.write(suite, sink));
    reference(crypto, label::GROUP_NAME, group_name, &mut name_hash)?;
    if name_hash.get(..hash) != Some(state.group_name_hash) {
        return Err(refused_set(Rule::Malformed, here!()));
    }
    for (line, name) in full.lines.iter().zip(names.member_names.iter()) {
        let (line, name) = (line.map_err(|_| internal(here!()))?, name.map_err(|_| internal(here!()))?);
        reference(crypto, label::DISPLAY_NAME, RefHashValue::Written(&|sink| name.write(suite, sink)), &mut name_hash)?;
        if name_hash.get(..hash) != Some(line.display_name_hash) {
            return Err(refused_set(Rule::Malformed, here!()));
        }
    }
    Ok(())
}

/// The group state certificate the host issued, of the record `bytes`, if it certifies the group
/// state of `full`, with its sets written into the bitmaps of `marks`, which are empty before; a
/// record of another group state is left as it is (format 6.7).
fn issued_for(
    bytes: &[u8],
    config: &Config,
    full: &FullGroupState<'_>,
    device_public: &[u8],
    marks: &mut [u8],
) -> Result<Option<IssuedCertificate>, Failure> {
    let state = &full.group_state;
    let suite = state.cipher_suite();
    let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
    let (certificate_suite, message, certificate) = decode_issued_certificate(bytes, config)
        .map_err(|refusal| Failure::new(refusal.status, super::failure::SECTION_RECORDS, here!()))?;
    if certificate_suite != suite {
        return Err(refused_set(Rule::CipherSuite, here!()));
    }
    if certificate.group != state.group() || certificate.group_state_number != state.group_state_number {
        return Ok(None);
    }
    if certificate.host != state.host {
        return Err(refused_set(Rule::Host, here!()));
    }
    certificate.check_against(state.line_count).map_err(|_| refused_set(Rule::Malformed, here!()))?;
    let (certified, host_signature) =
        split_signature(message, suite.lengths().device_signature).map_err(|_| refused_set(Rule::Length, here!()))?;
    verify_signed(crypto, Signer::Device, device_public, &state.group(), certified, host_signature)
        .map_err(|_| refused_set(Rule::Signature, here!()))?;
    let (suspended, revoked) = split_marks(marks).ok_or_else(|| internal(here!()))?;
    for index in certificate.suspended.indexes() {
        set_bit(suspended, index, true).ok_or_else(|| internal(here!()))?;
    }
    for index in certificate.revoked.indexes() {
        set_bit(revoked, index, true).ok_or_else(|| internal(here!()))?;
    }
    Ok(Some(IssuedCertificate { host_number: certificate.host_number, record_length: bytes.len() }))
}

/// The generation of the records of the group state and the own line the host makes in memory from
/// its full group state: they are never written.
const HOSTED_GENERATION: u32 = 0;

/// Makes in `areas` the records of the group state and of the own line at `own_index`, with its
/// proof and display name, as a group member keeps them (format 6.1, 6.2); gives their lengths.
fn make_member_records(
    crypto: &'static dyn SuiteCrypto,
    full: &FullGroupState<'_>,
    state_bytes: &[u8],
    own_index: u16,
    areas: &mut HostAreas<'_>,
) -> Result<(usize, usize), Failure> {
    let suite = crypto.suite();
    let group_name = &full.display_names.group_name;
    let group_state_length =
        encode_group_state_record(suite, HOSTED_GENERATION, Some(group_name), state_bytes, areas.group_state)
            .map_err(|_| internal(here!()))?;
    let mut path = [0; LONGEST_PATH];
    let own = named_line_at(crypto, full, own_index, &mut path)?;
    let own_line_length = encode_own_line_record(suite, HOSTED_GENERATION, &own.line, Some(&own.name), areas.own_line)
        .map_err(|_| internal(here!()))?;
    Ok((group_state_length, own_line_length))
}

/// The bytes of the inclusion path of one line in the longest group state.
pub(super) type LinePath = [u8; LONGEST_PATH];

/// The line of index `index` of `full` with its inclusion proof, whose path is written into
/// `path` (format 6.2).
pub(super) fn proven_line_at<'p, 'a: 'p>(
    crypto: &'static dyn SuiteCrypto,
    full: &FullGroupState<'a>,
    index: u16,
    path: &'p mut LinePath,
) -> Result<ProvenLine<'p>, Failure> {
    let line = line_at(full, index).ok_or_else(|| internal(here!()))?;
    let mut leaves = LineLeaves::new(crypto, full);
    let line_count = u64::from(full.group_state.line_count);
    let path_length = inclusion_path(crypto, u64::from(index), line_count, |leaf| leaves.leaf(leaf), path)
        .map_err(|_| internal(here!()))?;
    let path = path.get(..path_length).ok_or_else(|| internal(here!()))?;
    Ok(ProvenLine { line, proof: InclusionProof { line_index: index, path } })
}

/// The line of index `index` of `full` with its inclusion proof and its display name (format 9.7).
pub(super) fn named_line_at<'p, 'a: 'p>(
    crypto: &'static dyn SuiteCrypto,
    full: &FullGroupState<'a>,
    index: u16,
    path: &'p mut LinePath,
) -> Result<NamedLine<'p>, Failure> {
    let name = full
        .display_names
        .member_names
        .iter()
        .nth(usize::from(index))
        .and_then(Result::ok)
        .ok_or_else(|| internal(here!()))?;
    Ok(NamedLine { line: proven_line_at(crypto, full, index, path)?, name })
}

impl super::Core<'_> {
    /// The full group state the core hosts, if it holds one.
    pub(super) fn hosted_full_group_state(&self) -> Result<Option<FullGroupState<'_>>, Failure> {
        let Some(hosted) = self.hosted else { return Ok(None) };
        let bytes = self.areas.full_group_state.get(..hosted.record_length).ok_or_else(|| internal(here!()))?;
        // Read and checked when the core took it.
        let (_, full, _) = decode_full_group_state(bytes, &self.config).map_err(|_| internal(here!()))?;
        Ok(Some(full))
    }

    /// The index of the keys of the group state the core hosts, if it hosts one.
    pub(super) fn hosted_key_index(&self) -> Option<KeyIndex<'_>> {
        self.hosted_key_index_in(self.group?)
    }

    /// The index of the keys of the group state of `held`, if the core hosts it: also before its first
    /// session, when it does not hold the group of its records yet.
    pub(super) fn hosted_key_index_in(&self, held: HeldGroup) -> Option<KeyIndex<'_>> {
        self.hosted?;
        KeyIndex::new(self.areas.hosted_keys, held.suite.lengths().hash, held.line_count)
    }

    /// The line of the group state the core hosts whose key reference is `device`, if one is.
    pub(super) fn hosted_line_of(&self, device: &[u8]) -> Option<u16> {
        self.hosted_key_index()?.find(device).ok()
    }
}
