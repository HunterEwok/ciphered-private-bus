// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group for the unit tests of the core, made as a host makes one: the confirming key and the owner key
//! of its epoch, one line per device key the test gives, the tree of lines, the signed group state with
//! its owner key confirmation, and the records a group member keeps of it.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::approved::{encode_recovery_key_proof, proof_place};
use super::ending::GROUP_CLOSURE_FORM;
use super::group::{self, CertificateNumber};
use super::kept::HOSTED_GROUP_FORM;
use super::names::RecordKind;
use crate::codec::{
    CipherSuite, DisplayNames, EncodeError, FullGroupState, Group, GroupClosure, GroupState, LineIndex, List,
    MAX_MEMBER_LIST_ELEMENTS, Number, OWN_MINOR_VERSION, OwnerKeyConfirmation, OwnerKeyUpdate, Place, Reader,
    RecoveryKey, RecoveryKeyProof, RefHashInput, RefHashValue, SALT_LENGTH, SaltedName, Sink, encode_line_set, label,
    split_signature,
};
use crate::crypto::schedule::ref_hash;
use crate::crypto::{Signer, SuiteCrypto, suite_crypto};
use crate::signed::tests::sign_signed;
use crate::tree::{TreeHash, leaf_hash, node_hash};

/// The epoch of the test group.
pub(super) const TEST_EPOCH: u16 = 2;
/// The step from an epoch to the next.
pub(super) const EPOCH_STEP: u16 = 1;
/// The bit flipped in a signature that then verifies no more.
const UNSIGNING_BIT: u8 = 1;
/// The number of its group state.
pub(super) const TEST_GROUP_STATE_NUMBER: Number = Number::of(6);
/// Its longest session lifetime, in seconds.
pub(super) const TEST_SESSION_LIFETIME: u32 = 3600;
/// The byte of the hashes the test group names but never checks: the recovery key.
const UNCHECKED_HASH_BYTE: u8 = 0x5A;
/// The byte of the salt of the name of the group.
const GROUP_NAME_SALT: u8 = 0x47;
/// The name of the group.
pub(super) const GROUP_NAME: &[u8] = b"test group";
/// Where a candidate of an owner key holds the epochs after [`TEST_EPOCH`]: past the first byte, so that no byte order
/// makes the candidates of one epoch larger than those of another by much.
const EPOCH_IN_CANDIDATE: core::ops::Range<usize> = 1..3;
/// A record of the group is written into a buffer this long, longer than any.
const RECORD_BUFFER: usize = 1 << 16;
/// The factor between the sizes of two levels of the tree.
const BRANCHES: usize = 2;

/// A sink into a vector.
#[derive(Default)]
pub(super) struct Bytes(pub(super) Vec<u8>);

impl Sink for Bytes {
    fn put(&mut self, bytes: &[u8], _place: Place) -> Result<(), EncodeError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// The generation of the records a test gives back first.
pub(super) const FIRST_GENERATION: u32 = 0;
/// The mark in a record that a name follows.
pub(super) const NAME_PRESENT_MARK: u8 = 1;
/// The mark in a record that no name follows.
pub(super) const NAME_ABSENT_MARK: u8 = 0;

/// A key pair of `signer`, from the first candidate that is a key: (private, public).
pub(super) fn key_pair(crypto: &dyn SuiteCrypto, signer: Signer) -> (Vec<u8>, Vec<u8>) {
    key_pair_from(crypto, signer, FIRST_CANDIDATE_BYTE)
}

/// The first byte of the candidates [`key_pair`] tries.
const FIRST_CANDIDATE_BYTE: u8 = 1;

/// A key pair made from the first candidate of bytes `first` or above that is a key: another
/// `first` gives another key.
pub(super) fn key_pair_from(crypto: &dyn SuiteCrypto, signer: Signer, first: u8) -> (Vec<u8>, Vec<u8>) {
    key_pair_with(crypto, signer, first, |_| ())
}

/// [`key_pair_from`] with each candidate changed by `change`.
fn key_pair_with(
    crypto: &dyn SuiteCrypto,
    signer: Signer,
    first: u8,
    change: impl Fn(&mut [u8]),
) -> (Vec<u8>, Vec<u8>) {
    let lengths = crypto.private_lengths().signature(signer);
    let mut private = vec![0; lengths.private_key];
    let public_length = match signer {
        Signer::Owner => crypto.suite().lengths().owner_key,
        Signer::Device => crypto.suite().lengths().device_key,
    };
    let mut public = vec![0; public_length];
    let made = (first..=u8::MAX).any(|byte| {
        let mut candidate = vec![byte; lengths.candidate];
        change(&mut candidate);
        crypto.signature_key_pair(signer, &candidate, &mut private, &mut public).is_ok()
    });
    assert!(made, "no candidate is a key");
    (private, public)
}

/// The first byte of the candidates of the owner keys of the epochs: apart from those of the confirming
/// keys and of the device keys of the tests.
const OWNER_CANDIDATE_BYTE: u8 = 0x30;

/// The confirming key pair of `epoch`, [`TEST_EPOCH`] or later: the recovery key that the epoch before it
/// names. Another one in every epoch.
pub(super) fn confirming_key_pair(crypto: &dyn SuiteCrypto, epoch: u16) -> (Vec<u8>, Vec<u8>) {
    epoch_key_pair(crypto, epoch, FIRST_CANDIDATE_BYTE)
}

/// The owner key pair of `epoch`, [`TEST_EPOCH`] or later, which signs the group states of that epoch.
/// Another one in every epoch, and none of them a confirming key.
pub(super) fn owner_key_pair(crypto: &dyn SuiteCrypto, epoch: u16) -> (Vec<u8>, Vec<u8>) {
    epoch_key_pair(crypto, epoch, OWNER_CANDIDATE_BYTE)
}

/// A key pair of the group owner for `epoch`, from the candidates of bytes `first` or above.
fn epoch_key_pair(crypto: &dyn SuiteCrypto, epoch: u16, first: u8) -> (Vec<u8>, Vec<u8>) {
    let after = epoch.checked_sub(TEST_EPOCH).unwrap();
    key_pair_with(crypto, Signer::Owner, first, |candidate| {
        for (byte, epoch_byte) in candidate[EPOCH_IN_CANDIDATE].iter_mut().zip(after.to_be_bytes()) {
            *byte ^= epoch_byte;
        }
    })
}

/// One line of the test group.
#[derive(Clone, Debug)]
pub(super) struct TestLine {
    /// `member_key`.
    pub(super) member_key: Vec<u8>,
    /// The indexes of its permissions.
    pub(super) permissions: Vec<LineIndex>,
    /// The salt of its display name.
    pub(super) salt: Vec<u8>,
    /// Its display name.
    pub(super) name: Vec<u8>,
}

/// A group of one epoch with one signed group state.
#[derive(Clone)]
pub(super) struct TestGroup {
    pub(super) suite: CipherSuite,
    /// The confirming key of the epoch, which its Group holds.
    pub(super) confirming_private: Vec<u8>,
    pub(super) confirming_public: Vec<u8>,
    /// The owner key of the epoch, which signs its group states.
    pub(super) owner_private: Vec<u8>,
    pub(super) owner_public: Vec<u8>,
    /// A signature in place of that of the owner key confirmation, to test its check.
    pub(super) confirming_signature_override: Option<Vec<u8>>,
    pub(super) recovery_key_hash: Vec<u8>,
    pub(super) epoch: u16,
    pub(super) host: LineIndex,
    pub(super) lines: Vec<TestLine>,
    /// `group_state_number` of the group state it signs.
    pub(super) group_state_number: Number,
    /// `application_data_hash` of the group state it signs.
    pub(super) application_data_hash: Vec<u8>,
    /// A `key_root` signed in place of the root of the key tree, to test its check.
    pub(super) key_root_override: Option<Vec<u8>>,
    /// A `line_count` signed in place of the number of the lines, to test the proofs against it.
    pub(super) line_count_override: Option<u16>,
    /// The fields of a later minor version at the end of the owner key confirmation it signs.
    pub(super) confirmation_tail: Vec<u8>,
    /// The signed `GroupState`, whole.
    pub(super) state: Vec<u8>,
}

/// The first byte of the application data hash of a [`TestGroup`].
pub(super) const FIRST_DATA_HASH_BYTE: u8 = 0xD0;

/// An application data hash of `suite` that begins with `first`, with another value in each byte.
pub(super) fn test_data_hash(suite: CipherSuite, first: u8) -> Vec<u8> {
    core::iter::successors(Some(first), |byte| Some(byte.wrapping_add(1))).take(suite.lengths().hash).collect()
}

impl TestGroup {
    /// A group with one line per key of `members`, in order, and the host at `host`. Each line but
    /// the host's may send to every other line; the host's has no permission (format 6.2).
    pub(super) fn new(suite: CipherSuite, members: &[Vec<u8>], host: LineIndex) -> Self {
        let crypto = suite_crypto(suite).unwrap();
        let (confirming_private, confirming_public) = confirming_key_pair(crypto, TEST_EPOCH);
        let (owner_private, owner_public) = owner_key_pair(crypto, TEST_EPOCH);
        let count = u16::try_from(members.len()).unwrap();
        let lines = members
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let index = LineIndex::at(index).unwrap();
                let permissions = if index == host {
                    Vec::new()
                } else {
                    LineIndex::all_of(count).filter(|other| *other != index).collect()
                };
                TestLine {
                    member_key: key.clone(),
                    permissions,
                    salt: vec![u8::try_from(usize::from(index) % 256).unwrap(); SALT_LENGTH],
                    name: format!("device {index:?}").into_bytes(),
                }
            })
            .collect();
        let mut group = Self {
            suite,
            confirming_private,
            confirming_public,
            owner_private,
            owner_public,
            confirming_signature_override: None,
            recovery_key_hash: vec![UNCHECKED_HASH_BYTE; suite.lengths().hash],
            application_data_hash: test_data_hash(suite, FIRST_DATA_HASH_BYTE),
            epoch: TEST_EPOCH,
            host,
            lines,
            group_state_number: TEST_GROUP_STATE_NUMBER,
            key_root_override: None,
            line_count_override: None,
            confirmation_tail: Vec::new(),
            state: Vec::new(),
        };
        group.sign();
        group
    }

    fn crypto(&self) -> &'static dyn SuiteCrypto {
        suite_crypto(self.suite).unwrap()
    }

    /// The same group, whose Group names the recovery key the tests use: the confirming key of the next
    /// epoch (format 6.5).
    pub(super) fn naming_recovery_key(mut self) -> Self {
        let next = self.epoch.checked_add(EPOCH_STEP).unwrap();
        self.recovery_key_hash = self.next_hash_of(&confirming_key_pair(self.crypto(), next).1);
        self.sign();
        self
    }

    /// The same group, whose Group names its own confirming key as its recovery key, which no device takes
    /// (format 6.5).
    pub(super) fn naming_confirming_key(mut self) -> Self {
        self.recovery_key_hash = self.next_hash_of(&self.confirming_public);
        self.sign();
        self
    }

    /// `RefHash("CPB recovery key", recovery_key)` of the key `public_key`.
    fn next_hash_of(&self, public_key: &[u8]) -> Vec<u8> {
        let mut encoded = Bytes::default();
        let next = RecoveryKey { cipher_suite: self.suite, public_key };
        crate::codec::Element::write(&next, self.suite, &mut encoded).unwrap();
        let mut hash = vec![0; self.suite.lengths().hash];
        let input = RefHashInput { label: label::RECOVERY_KEY, value: RefHashValue::Bytes(&encoded.0) };
        ref_hash(self.crypto(), &input, &mut hash).unwrap();
        hash
    }

    /// The group in the next epoch, which names the recovery key of the epoch after it, with the group
    /// state of the same lines under `group_state_number`, signed with the owner key of that epoch.
    pub(super) fn in_next_epoch(&self, group_state_number: Number) -> Self {
        let epoch = self.epoch.checked_add(EPOCH_STEP).unwrap();
        let (confirming_private, confirming_public) = confirming_key_pair(self.crypto(), epoch);
        let (owner_private, owner_public) = owner_key_pair(self.crypto(), epoch);
        let keys = Self { confirming_private, confirming_public, owner_private, owner_public, ..self.clone() };
        Self { epoch, group_state_number, ..keys }.naming_recovery_key()
    }

    /// The same group with another owner key of its epoch, confirmed by its confirming key, as a group
    /// owner who confirmed two owner keys in one epoch would sign it.
    pub(super) fn with_owner_key(mut self, owner_private: Vec<u8>, owner_public: Vec<u8>) -> Self {
        (self.owner_private, self.owner_public) = (owner_private, owner_public);
        self.sign();
        self
    }

    /// The same group whose owner key confirmation has a bit of its signature flipped, under a group state that
    /// the owner key signed over it: nobody confirmed that owner key (format 6.10).
    pub(super) fn with_unsigned_confirmation(mut self) -> Self {
        let state =
            <GroupState<'_> as crate::codec::Element<'_>>::read(&mut Reader::new(&self.state), self.suite).unwrap();
        let mut signature = state.owner_key_confirmation.confirming_signature.to_vec();
        *signature.last_mut().unwrap() ^= UNSIGNING_BIT;
        self.confirming_signature_override = Some(signature);
        self.sign();
        self
    }

    /// The owner key confirmation of the epoch: the confirming key signs the owner key (format 6.10).
    fn owner_key_confirmation<'a>(&'a self, signature: &'a mut Vec<u8>) -> OwnerKeyConfirmation<'a> {
        signature.resize(self.suite.lengths().owner_signature, 0);
        let placeholder = signature.clone();
        let later = OWN_MINOR_VERSION.checked_add(1).unwrap();
        let minor_version = if self.confirmation_tail.is_empty() { OWN_MINOR_VERSION } else { later };
        let unsigned = OwnerKeyConfirmation {
            minor_version,
            cipher_suite: self.suite,
            group: self.group(),
            owner_key: &self.owner_public,
            tail: &self.confirmation_tail,
            confirming_signature: &placeholder,
        };
        let mut whole = Bytes::default();
        crate::codec::Element::write(&unsigned, self.suite, &mut whole).unwrap();
        let (to_be_signed, _) = split_signature(&whole.0, placeholder.len()).unwrap();
        *signature = match &self.confirming_signature_override {
            Some(other) => other.clone(),
            None => self.owner_signature(&self.confirming_private, to_be_signed),
        };
        OwnerKeyConfirmation {
            minor_version,
            cipher_suite: self.suite,
            group: self.group(),
            owner_key: &self.owner_public,
            tail: &self.confirmation_tail,
            confirming_signature: signature,
        }
    }

    /// The owner key update from this epoch to that of `next`, signed with the confirming key of `next`.
    pub(super) fn owner_key_update(&self, next: &Self) -> Vec<u8> {
        self.owner_key_update_signed(&next.confirming_public, &next.recovery_key_hash, &next.confirming_private)
    }

    /// The owner key update from the Group of this epoch that reveals `confirming_public`, names
    /// `recovery_key_hash` and is signed with `confirming_private`.
    pub(super) fn owner_key_update_signed(
        &self,
        confirming_public: &[u8],
        recovery_key_hash: &[u8],
        confirming_private: &[u8],
    ) -> Vec<u8> {
        self.owner_key_update_of_version(
            confirming_public,
            recovery_key_hash,
            confirming_private,
            OWN_MINOR_VERSION,
            &[],
        )
    }

    /// As [`Self::owner_key_update_signed`], with `minor_version` and the tail `tail`.
    pub(super) fn owner_key_update_of_version(
        &self,
        confirming_public: &[u8],
        recovery_key_hash: &[u8],
        confirming_private: &[u8],
        minor_version: u8,
        tail: &[u8],
    ) -> Vec<u8> {
        let placeholder = vec![0; self.suite.lengths().owner_signature];
        let mut update = OwnerKeyUpdate {
            minor_version,
            cipher_suite: self.suite,
            group: self.group(),
            confirming_key: RecoveryKey { cipher_suite: self.suite, public_key: confirming_public },
            recovery_key_hash,
            tail,
            owner_signature: &placeholder,
        };
        let mut to_be_signed = Bytes::default();
        update.write_to_be_signed(&mut to_be_signed).unwrap();
        let signature = self.owner_signature(confirming_private, &to_be_signed.0);
        update.owner_signature = &signature;
        let mut whole = Bytes::default();
        crate::codec::Element::write(&update, self.suite, &mut whole).unwrap();
        whole.0
    }

    /// The signature of a group owner over `to_be_signed` in the Group of this epoch.
    pub(super) fn owner_signature(&self, private: &[u8], to_be_signed: &[u8]) -> Vec<u8> {
        let crypto = self.crypto();
        let randomness = vec![UNCHECKED_HASH_BYTE; crypto.private_lengths().signature(Signer::Owner).randomness];
        let mut signature = vec![0; self.suite.lengths().owner_signature];
        sign_signed(crypto, Signer::Owner, private, &self.group(), to_be_signed, &randomness, &mut signature).unwrap();
        signature
    }

    /// The group closure of this epoch, signed with the recovery key the tests use,
    /// which its Group names ([`Self::naming_recovery_key`]).
    pub(super) fn group_closure(&self) -> Vec<u8> {
        let (closing_private, closing_public) =
            confirming_key_pair(self.crypto(), self.epoch.checked_add(EPOCH_STEP).unwrap());
        self.group_closure_signed(&closing_public, &closing_private, OWN_MINOR_VERSION, &[])
    }

    /// The group closure of this epoch that reveals `closing_public`, signed with `closing_private`, of
    /// the minor version `minor_version` with `tail` after its fields.
    pub(super) fn group_closure_signed(
        &self,
        closing_public: &[u8],
        closing_private: &[u8],
        minor_version: u8,
        tail: &[u8],
    ) -> Vec<u8> {
        let placeholder = vec![0; self.suite.lengths().owner_signature];
        let mut closure = GroupClosure {
            minor_version,
            cipher_suite: self.suite,
            group: self.group(),
            closing_key: RecoveryKey { cipher_suite: self.suite, public_key: closing_public },
            tail,
            owner_signature: &placeholder,
        };
        let mut to_be_signed = Bytes::default();
        closure.write_to_be_signed(&mut to_be_signed).unwrap();
        let signature = self.owner_signature(closing_private, &to_be_signed.0);
        closure.owner_signature = &signature;
        let mut whole = Bytes::default();
        crate::codec::Element::write(&closure, self.suite, &mut whole).unwrap();
        whole.0
    }

    /// The recovery key proof of the Group of this epoch, signed with the recovery key the tests
    /// use, which the Group names ([`Self::naming_recovery_key`]).
    pub(super) fn recovery_key_proof(&self) -> Vec<u8> {
        let next = self.epoch.checked_add(EPOCH_STEP).unwrap();
        self.recovery_key_proof_signed(&confirming_key_pair(self.crypto(), next).0)
    }

    /// The recovery key proof of the Group of this epoch, signed with `recovery_private`.
    pub(super) fn recovery_key_proof_signed(&self, recovery_private: &[u8]) -> Vec<u8> {
        let placeholder = vec![0; self.suite.lengths().owner_signature];
        let mut proof = RecoveryKeyProof {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            tail: &[],
            owner_signature: &placeholder,
        };
        let mut unsigned = Bytes::default();
        crate::codec::Element::write(&proof, self.suite, &mut unsigned).unwrap();
        let (to_be_signed, _) = split_signature(&unsigned.0, placeholder.len()).unwrap();
        let signature = self.owner_signature(recovery_private, to_be_signed);
        proof.owner_signature = &signature;
        let mut whole = Bytes::default();
        crate::codec::Element::write(&proof, self.suite, &mut whole).unwrap();
        whole.0
    }

    /// `CPB_RECORD_RECOVERY_KEY_PROOF` of the Group of this epoch, asked for on the device.
    pub(super) fn recovery_key_proof_record(&self) -> Vec<u8> {
        let message = self.recovery_key_proof();
        let mut out = vec![0; RECORD_BUFFER];
        let write = |sink: &mut dyn Sink| sink.put(&message, proof_place());
        let length = encode_recovery_key_proof(self.suite, true, &write, &mut out).unwrap();
        out.truncate(length);
        out
    }

    /// The record of the group closure `message`.
    pub(super) fn group_closure_record(&self, message: &[u8]) -> Vec<u8> {
        let kind = u16::try_from(RecordKind::GroupClosure.value()).unwrap();
        [&kind.to_be_bytes()[..], &GROUP_CLOSURE_FORM.to_be_bytes(), &self.suite.value().to_be_bytes(), message]
            .concat()
    }

    /// The `Group` of the epoch.
    pub(super) fn group(&self) -> Group<'_> {
        Group { confirming_key: &self.confirming_public, epoch: self.epoch, recovery_key_hash: &self.recovery_key_hash }
    }

    pub(super) fn line_count(&self) -> u16 {
        u16::try_from(self.lines.len()).unwrap()
    }

    /// The encoded `SaltedName` of line `index`.
    pub(super) fn salted_name(&self, index: LineIndex) -> Vec<u8> {
        let line = &self.lines[usize::from(index)];
        let mut bytes = line.salt.clone();
        bytes.push(u8::try_from(line.name.len()).unwrap());
        bytes.extend_from_slice(&line.name);
        bytes
    }

    /// The encoded `GroupStateLine` of line `index`.
    pub(super) fn line(&self, index: LineIndex) -> Vec<u8> {
        let line = &self.lines[usize::from(index)];
        let mut bytes = Bytes(line.member_key.clone());
        encode_line_set(&mut bytes, &line.permissions, self.line_count()).unwrap();
        let mut name_hash = vec![0; self.suite.lengths().hash];
        let name = self.salted_name(index);
        let input = RefHashInput { label: label::DISPLAY_NAME, value: RefHashValue::Bytes(&name) };
        ref_hash(self.crypto(), &input, &mut name_hash).unwrap();
        bytes.0.extend_from_slice(&name_hash);
        bytes.0
    }

    /// The levels of the tree of lines, leaves first.
    fn levels(&self) -> Vec<Vec<TreeHash>> {
        let crypto = self.crypto();
        tree_levels(
            crypto,
            LineIndex::all_of(self.line_count()).map(|index| leaf_hash(crypto, &self.line(index)).unwrap()).collect(),
        )
    }

    /// The key references of the lines, sorted: the leaves of the key tree (format 6.8).
    pub(super) fn sorted_key_references(&self) -> Vec<Vec<u8>> {
        let mut references: Vec<Vec<u8>> = self.lines.iter().map(|line| self.key_reference(&line.member_key)).collect();
        references.sort();
        references
    }

    /// `RefHash("CPB key reference", key)`.
    pub(super) fn key_reference(&self, key: &[u8]) -> Vec<u8> {
        let mut reference = vec![0; self.suite.lengths().hash];
        let input = RefHashInput { label: label::KEY_REFERENCE, value: RefHashValue::Bytes(key) };
        ref_hash(self.crypto(), &input, &mut reference).unwrap();
        reference
    }

    /// The root of the key tree (format 6.8).
    pub(super) fn key_root(&self) -> Vec<u8> {
        let crypto = self.crypto();
        let leaves = self.sorted_key_references().iter().map(|key| leaf_hash(crypto, key).unwrap()).collect();
        tree_levels(crypto, leaves).last().unwrap()[0].as_bytes().to_vec()
    }

    /// The encoded `SaltedName` of the group.
    pub(super) fn group_name() -> Vec<u8> {
        let mut bytes = vec![GROUP_NAME_SALT; SALT_LENGTH];
        bytes.push(u8::try_from(GROUP_NAME.len()).unwrap());
        bytes.extend_from_slice(GROUP_NAME);
        bytes
    }

    /// The root of the tree of lines.
    pub(super) fn root(&self) -> Vec<u8> {
        self.levels().last().unwrap()[0].as_bytes().to_vec()
    }

    /// The path of the inclusion proof of line `index`, the hashes one after another.
    pub(super) fn path(&self, index: LineIndex) -> Vec<u8> {
        path_in(&self.levels(), index)
    }

    /// The levels of the key tree, leaves first (format 6.8).
    fn key_levels(&self) -> Vec<Vec<TreeHash>> {
        let crypto = self.crypto();
        tree_levels(crypto, self.sorted_key_references().iter().map(|key| leaf_hash(crypto, key).unwrap()).collect())
    }

    /// The encoded `KeyAbsenceProof` whose neighbors are the leaves of the key tree at `positions`,
    /// each with its inclusion proof.
    pub(super) fn absence_proof_at(&self, positions: &[LineIndex]) -> Vec<u8> {
        let keys = self.sorted_key_references();
        let levels = self.key_levels();
        let mut neighbors = Vec::new();
        for position in positions {
            let path = path_in(&levels, *position);
            neighbors.extend_from_slice(&keys[usize::from(*position)]);
            neighbors.extend_from_slice(&position.get().to_be_bytes());
            neighbors.extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
            neighbors.extend_from_slice(&path);
        }
        let mut bytes = u16::try_from(neighbors.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(&neighbors);
        bytes
    }

    /// The positions in the key tree of the neighbors that show the key `key` absent: the leaves
    /// below and above it, or the one leaf at the end it lies beyond (format 6.8).
    pub(super) fn absence_positions(&self, key: &[u8]) -> Vec<LineIndex> {
        let reference = self.key_reference(key);
        let keys = self.sorted_key_references();
        let above = keys.iter().filter(|leaf| **leaf < reference).count();
        let below = above.checked_sub(1).and_then(LineIndex::at);
        let above = LineIndex::at(above).filter(|above| above.is_below(self.line_count()));
        below.into_iter().chain(above).collect()
    }

    /// The encoded `ProvenLine` of line `index`.
    pub(super) fn proven_line(&self, index: LineIndex) -> Vec<u8> {
        let mut bytes = self.line(index);
        let path = self.path(index);
        bytes.extend_from_slice(&index.get().to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&path);
        bytes
    }

    /// Signs the group state of the current lines, with `tail` as the fields of a later minor
    /// version.
    pub(super) fn sign_with_tail(&mut self, minor_version: u8, tail: &[u8]) {
        let lengths = self.suite.lengths();
        let root = self.root();
        let key_root = self.key_root_override.clone().unwrap_or_else(|| self.key_root());
        let mut group_name_hash = vec![0; lengths.hash];
        let name = Self::group_name();
        let input = RefHashInput { label: label::GROUP_NAME, value: RefHashValue::Bytes(&name) };
        ref_hash(self.crypto(), &input, &mut group_name_hash).unwrap();
        let signature_placeholder = vec![0; lengths.owner_signature];
        let mut confirming_signature = Vec::new();
        let mut state = GroupState {
            minor_version,
            owner_key_confirmation: self.owner_key_confirmation(&mut confirming_signature),
            group_state_number: self.group_state_number,
            host: self.host,
            max_session_lifetime: TEST_SESSION_LIFETIME,
            group_name_hash: &group_name_hash,
            application_data_hash: &self.application_data_hash,
            line_count: self.line_count_override.unwrap_or_else(|| self.line_count()),
            root: &root,
            key_root: &key_root,
            tail,
            owner_signature: &signature_placeholder,
        };
        let mut to_be_signed = Bytes::default();
        state.write_to_be_signed(&mut to_be_signed).unwrap();
        let crypto = self.crypto();
        let randomness = vec![UNCHECKED_HASH_BYTE; crypto.private_lengths().signature(Signer::Owner).randomness];
        let mut signature = vec![0; lengths.owner_signature];
        sign_signed(
            crypto,
            Signer::Owner,
            &self.owner_private,
            &self.group(),
            &to_be_signed.0,
            &randomness,
            &mut signature,
        )
        .unwrap();
        state.owner_signature = &signature;
        let mut whole = Bytes::default();
        crate::codec::Element::write(&state, self.suite, &mut whole).unwrap();
        self.state = whole.0;
    }

    /// Signs the group state of the current lines.
    pub(super) fn sign(&mut self) {
        self.sign_with_tail(OWN_MINOR_VERSION, &[]);
    }

    /// The `to_be_signed` bytes of the group state.
    pub(super) fn state_to_be_signed(&self) -> &[u8] {
        &self.state[..self.state.len().checked_sub(self.suite.lengths().owner_signature).unwrap()]
    }

    /// The record of `kind` whose fields after the suite are `body`.
    pub(super) fn record(&self, kind: RecordKind, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0; RECORD_BUFFER];
        let place = Place::new("test", "body", "test");
        let length = group::encode_group_record(kind, self.suite, &|sink| sink.put(body, place), &mut out).unwrap();
        out.truncate(length);
        out
    }

    /// `CPB_RECORD_GROUP`.
    pub(super) fn group_record(&self) -> Vec<u8> {
        let mut body = Bytes::default();
        crate::codec::Element::write(&self.group(), self.suite, &mut body).unwrap();
        self.record(RecordKind::Group, &body.0)
    }

    /// `CPB_RECORD_GROUP_STATE` of the first generation, with the group's name.
    pub(super) fn group_state_record(&self) -> Vec<u8> {
        self.group_state_record_of(FIRST_GENERATION, true)
    }

    /// `CPB_RECORD_GROUP_STATE` of `generation`, with the group's name if `named`.
    pub(super) fn group_state_record_of(&self, generation: u32, named: bool) -> Vec<u8> {
        let name = Self::group_name();
        let mut reader = Reader::new(&name);
        let name = <SaltedName<'_> as crate::codec::Element<'_>>::read(&mut reader, self.suite).unwrap();
        let mut out = vec![0; RECORD_BUFFER];
        let length =
            group::encode_group_state_record(self.suite, generation, named.then_some(&name), &self.state, &mut out)
                .unwrap();
        out.truncate(length);
        out
    }

    /// `CPB_RECORD_OWN_LINE` of line `index`, of the first generation, with its name.
    pub(super) fn own_line_record(&self, index: LineIndex) -> Vec<u8> {
        self.own_line_record_of(index, FIRST_GENERATION, true)
    }

    /// `CPB_RECORD_OWN_LINE` of line `index` and `generation`, with its name if `named`.
    pub(super) fn own_line_record_of(&self, index: LineIndex, generation: u32, named: bool) -> Vec<u8> {
        let mut body = generation.to_be_bytes().to_vec();
        body.extend_from_slice(&self.proven_line(index));
        if named {
            body.push(NAME_PRESENT_MARK);
            body.extend_from_slice(&self.salted_name(index));
        } else {
            body.push(NAME_ABSENT_MARK);
        }
        self.record(RecordKind::OwnLine, &body)
    }

    /// `CPB_RECORD_HOST_LINE` of the first generation.
    pub(super) fn host_line_record(&self) -> Vec<u8> {
        self.host_line_record_of(self.host, FIRST_GENERATION)
    }

    /// `CPB_RECORD_HOST_LINE` holding line `index`, of `generation`.
    pub(super) fn host_line_record_of(&self, index: LineIndex, generation: u32) -> Vec<u8> {
        let mut body = generation.to_be_bytes().to_vec();
        body.extend_from_slice(&self.proven_line(index));
        self.record(RecordKind::HostLine, &body)
    }

    /// `CPB_RECORD_CERTIFICATE_NUMBER` of a group state certificate of the group state whose
    /// `to_be_signed` is `state_to_be_signed`.
    pub(super) fn certificate_number_record(
        &self,
        state_to_be_signed: &[u8],
        host_number: Number,
        certificate_hash: &[u8],
    ) -> Vec<u8> {
        let mut state_hash = vec![0; self.suite.lengths().hash];
        let input = RefHashInput { label: label::GROUP_STATE, value: RefHashValue::Bytes(state_to_be_signed) };
        ref_hash(self.crypto(), &input, &mut state_hash).unwrap();
        let number = CertificateNumber { group_state_hash: &state_hash, host_number, certificate_hash };
        let mut out = vec![0; RECORD_BUFFER];
        let length = group::encode_certificate_number(self.suite, &number, &mut out).unwrap();
        out.truncate(length);
        out
    }

    /// The encoded `FullGroupState` of the group state and its lines and names (format 6.4).
    pub(super) fn full_group_state(&self) -> Vec<u8> {
        let suite = self.suite;
        let state = crate::codec::Element::read(&mut Reader::new(&self.state), suite).unwrap();
        let lines: Vec<u8> = LineIndex::all_of(self.line_count()).flat_map(|index| self.line(index)).collect();
        let names: Vec<u8> = LineIndex::all_of(self.line_count()).flat_map(|index| self.salted_name(index)).collect();
        let group_name = Self::group_name();
        let place = Place::new("test", "list", "test");
        let full = FullGroupState {
            minor_version: OWN_MINOR_VERSION,
            group_state: state,
            lines: List::from_encoded(&lines, suite, MAX_MEMBER_LIST_ELEMENTS, place).unwrap(),
            display_names: DisplayNames {
                minor_version: OWN_MINOR_VERSION,
                group_name: crate::codec::Element::read(&mut Reader::new(&group_name), suite).unwrap(),
                member_names: List::from_encoded(&names, suite, MAX_MEMBER_LIST_ELEMENTS, place).unwrap(),
                tail: &[],
            },
            tail: &[],
        };
        let mut whole = Bytes::default();
        crate::codec::Element::write(&full, suite, &mut whole).unwrap();
        whole.0
    }

    /// `CPB_RECORD_FULL_GROUP_STATE`.
    pub(super) fn full_group_state_record(&self) -> Vec<u8> {
        self.record(RecordKind::FullGroupState, &self.full_group_state())
    }

    /// `CPB_RECORD_APPROVED_CHANGE` of a group owner who approved this group state.
    pub(super) fn approved_change_record(&self) -> Vec<u8> {
        self.record(RecordKind::ApprovedChange, &self.full_group_state())
    }

    /// `CPB_RECORD_HOSTED_GROUP`: the Group of an epoch in which the device is or was the host.
    pub(super) fn hosted_group_record(&self) -> Vec<u8> {
        let whole = self.group_record();
        let kind = u16::try_from(RecordKind::HostedGroup.value()).unwrap();
        let start = [kind.to_be_bytes(), HOSTED_GROUP_FORM.to_be_bytes()].concat();
        [&start[..], &whole[start.len()..]].concat()
    }

    /// The records the host keeps when it holds the full group state: its Group, that it is the host in
    /// its epoch, and the full group state.
    pub(super) fn host_records(&self) -> Vec<(RecordKind, Vec<u8>)> {
        vec![
            (RecordKind::Group, self.group_record()),
            (RecordKind::HostedGroup, self.hosted_group_record()),
            (RecordKind::FullGroupState, self.full_group_state_record()),
        ]
    }

    /// The records a group member at `index` keeps: its Group, the group state, its own line and,
    /// unless it is the host, the host's line.
    pub(super) fn member_records(&self, index: LineIndex) -> Vec<(RecordKind, Vec<u8>)> {
        let mut records = vec![
            (RecordKind::Group, self.group_record()),
            (RecordKind::GroupState, self.group_state_record()),
            (RecordKind::OwnLine, self.own_line_record(index)),
        ];
        if index != self.host {
            records.push((RecordKind::HostLine, self.host_line_record()));
        }
        records
    }
}

/// The path of the inclusion proof of leaf `index` in the tree of `levels`, the hashes one after
/// another (RFC 9162, Section 2.1.3.1).
fn path_in(levels: &[Vec<TreeHash>], index: LineIndex) -> Vec<u8> {
    let mut path = Vec::new();
    let mut position = usize::from(index);
    for level in levels.iter().take_while(|level| level.len() > 1) {
        if let Some(sibling) = level.get(position ^ 1) {
            path.extend_from_slice(sibling.as_bytes());
        }
        position /= BRANCHES;
    }
    path
}

/// The levels of the tree of RFC 9162, Section 2.1.1 over `leaves`, leaves first: a node without a
/// right sibling goes up as it is.
fn tree_levels(crypto: &dyn SuiteCrypto, leaves: Vec<TreeHash>) -> Vec<Vec<TreeHash>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap();
        let above = below
            .chunks(BRANCHES)
            .map(|pair| match pair {
                [left, right] => node_hash(crypto, left, right).unwrap(),
                _ => pair[0],
            })
            .collect();
        levels.push(above);
    }
    levels
}
