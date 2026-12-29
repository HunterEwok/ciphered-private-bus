// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group owner (goals, System Components), who holds its keys outside every device as bytes (api.md
//! 8.1). The confirming keys of a group stand in a row: the key at position n is the confirming key of
//! epoch n and, before that epoch, the recovery key of epoch n - 1. Beside them each epoch has an owner
//! key of its own, which signs its group states. The library makes each of them and signs with them,
//! with the functions that take no core.

use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_signing_key, cpb_status, cpb_suite_lengths};

use crate::interface::{SignatureRequest, UNWRITTEN, written_bytes};

/// The room given for an owner key or an owner signature: above the largest of any cipher suite
/// (format 4.2).
const KEY_AND_SIGNATURE_CAPACITY: usize = 65_536;
/// The functions that make an owner key pair.
const MAKE_FUNCTION: &str = "cpb_make_owner_key_pair";
const MAKE_FROM_SEED_FUNCTION: &str = "cpb_make_owner_key_pair_from_seed";

/// The signature of the two functions that make an owner key pair.
type MakePair = unsafe extern "C" fn(
    cpb_cipher_suite,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
    *mut u8,
    usize,
    *mut usize,
) -> cpb_status;

/// A key pair of the owner signature algorithm as bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerKeyPair {
    /// The private key, in the form of the library.
    pub private_key: Vec<u8>,
    /// The public key.
    pub public_key: Vec<u8>,
}

impl OwnerKeyPair {
    /// `cpb_make_owner_key_pair`.
    ///
    /// # Errors
    ///
    /// The call did not return `CPB_STATUS_OK`, or a length it gave does not fit its buffer.
    pub fn make(cipher_suite: cpb_cipher_suite, random: &[u8]) -> Result<Self, String> {
        let (status, pair) = Self::try_make(cipher_suite, random)?;
        pair.ok_or_else(|| format!("{MAKE_FUNCTION} returned {status:?}"))
    }

    /// `cpb_make_owner_key_pair`: its status, and the key pair if that is `CPB_STATUS_OK`.
    ///
    /// # Errors
    ///
    /// A length it gave does not fit its buffer.
    pub fn try_make(cipher_suite: cpb_cipher_suite, random: &[u8]) -> Result<(cpb_status, Option<Self>), String> {
        Self::made_by(MAKE_FUNCTION, cpb_sys::cpb_make_owner_key_pair, cipher_suite, random)
    }

    /// `cpb_make_owner_key_pair_from_seed`: its status, and the key pair if that is `CPB_STATUS_OK`.
    ///
    /// # Errors
    ///
    /// A length it gave does not fit its buffer.
    pub fn from_seed(cipher_suite: cpb_cipher_suite, seed: &[u8]) -> Result<(cpb_status, Option<Self>), String> {
        Self::made_by(MAKE_FROM_SEED_FUNCTION, cpb_sys::cpb_make_owner_key_pair_from_seed, cipher_suite, seed)
    }

    fn made_by(
        function: &'static str,
        make: MakePair,
        cipher_suite: cpb_cipher_suite,
        given: &[u8],
    ) -> Result<(cpb_status, Option<Self>), String> {
        let mut private_key = vec![UNWRITTEN; KEY_AND_SIGNATURE_CAPACITY];
        let mut public_key = vec![UNWRITTEN; KEY_AND_SIGNATURE_CAPACITY];
        let (mut private_length, mut public_length) = (0usize, 0usize);
        // SAFETY: each buffer holds the capacity given with it, and all of them outlive the call.
        let status = crate::times::of_library(|| unsafe {
            make(
                cipher_suite,
                given.as_ptr(),
                given.len(),
                private_key.as_mut_ptr(),
                private_key.len(),
                &raw mut private_length,
                public_key.as_mut_ptr(),
                public_key.len(),
                &raw mut public_length,
            )
        });
        if status != cpb_status::CPB_STATUS_OK {
            return Ok((status, None));
        }
        let taken = |buffer, length| written_bytes(function, buffer, length).map_err(|broken| broken.to_string());
        let pair =
            Self { private_key: taken(private_key, private_length)?, public_key: taken(public_key, public_length)? };
        Ok((status, Some(pair)))
    }

    /// `cpb_sign_with_owner_key`.
    ///
    /// # Errors
    ///
    /// The call did not return `CPB_STATUS_OK`, or the length it gave does not fit its buffer.
    pub fn sign(&self, cipher_suite: cpb_cipher_suite, random: &[u8], content: &[u8]) -> Result<Vec<u8>, String> {
        const FUNCTION: &str = "cpb_sign_with_owner_key";
        let mut signature = vec![UNWRITTEN; KEY_AND_SIGNATURE_CAPACITY];
        let mut length = 0usize;
        // SAFETY: the buffer holds the capacity given with it; everything outlives the call.
        let status = crate::times::of_library(|| unsafe {
            cpb_sys::cpb_sign_with_owner_key(
                cipher_suite,
                self.private_key.as_ptr(),
                self.private_key.len(),
                random.as_ptr(),
                random.len(),
                content.as_ptr(),
                content.len(),
                signature.as_mut_ptr(),
                signature.len(),
                &raw mut length,
            )
        });
        if status != cpb_status::CPB_STATUS_OK {
            return Err(format!("{FUNCTION} returned {status:?}"));
        }
        written_bytes(FUNCTION, signature, length).map_err(|broken| broken.to_string())
    }
}

/// The bytes of a `CipherSuite` and of an `epoch` (format 4.1, 5).
const TWO_BYTES: usize = 2;
/// The bytes of a message header (format 3.1).
const MESSAGE_HEADER_LENGTH: usize = 7;

/// The place of a group state among the group states of its group: they are ordered by epoch, then by
/// number (format 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupStateOrder {
    /// The epoch of its Group.
    pub epoch: u16,
    /// Its group state number.
    pub number: u32,
}

/// The order of the group state in the content of a request to sign it with the owner key: its Group
/// stands behind the cipher suite of the signature content, and its number behind the header and the
/// owner key confirmation of the group state (format 3.4, 6.1, 6.10). None for any other request.
pub(crate) fn group_state_to_sign(request: &SignatureRequest) -> Option<GroupStateOrder> {
    if request.message_kind != cpb_message_kind::CPB_MESSAGE_GROUP_STATE {
        return None;
    }
    let mut lengths = cpb_suite_lengths {
        struct_size: u32::try_from(size_of::<cpb_suite_lengths>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    // SAFETY: the structure is valid for writing during the call; the function keeps nothing.
    let status = unsafe { cpb_sys::cpb_get_suite_lengths(request.cipher_suite, &raw mut lengths) };
    if status != cpb_status::CPB_STATUS_OK {
        return None;
    }
    let owner_key = usize::try_from(lengths.owner_public_key).ok()?;
    let signature = usize::try_from(lengths.owner_signature).ok()?;
    let hash = usize::try_from(lengths.hash).ok()?;
    let epoch_at = TWO_BYTES.checked_add(owner_key)?;
    let suite_and_group = epoch_at.checked_add(TWO_BYTES)?.checked_add(hash)?;
    let confirmation =
        MESSAGE_HEADER_LENGTH.checked_add(suite_and_group)?.checked_add(owner_key)?.checked_add(signature)?;
    let number_at = suite_and_group.checked_add(MESSAGE_HEADER_LENGTH)?.checked_add(confirmation)?;
    let number = request.signed_content.get(number_at..number_at.checked_add(size_of::<u32>())?)?;
    let epoch = request.signed_content.get(epoch_at..epoch_at.checked_add(TWO_BYTES)?)?;
    Some(GroupStateOrder {
        epoch: u16::from_be_bytes(epoch.try_into().ok()?),
        number: u32::from_be_bytes(number.try_into().ok()?),
    })
}

/// How the group owner answers the signature requests for the keys it holds (api.md 5.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OwnerAnswer {
    /// It signs.
    #[default]
    Sign,
    /// It does not give the signature.
    Cancel,
    /// Not now: the request waits among the held ones of the world.
    Hold,
}

/// The owner of one group.
#[derive(Clone, Debug)]
pub struct GroupOwner {
    /// Its name in the trace.
    pub name: String,
    /// The transport address the messages it gives to devices come from.
    pub address: Vec<u8>,
    /// The cipher suite of the group.
    pub cipher_suite: cpb_cipher_suite,
    /// The confirming keys made so far, by the epoch each begins; the one of the next epoch is the
    /// recovery key.
    pub confirming_keys: Vec<OwnerKeyPair>,
    /// The owner keys made so far, by the epoch each signs the group states of.
    pub owner_keys: Vec<OwnerKeyPair>,
    /// How it answers.
    pub answer: OwnerAnswer,
    /// The epoch the group owner last moved the group to, as the test notes it.
    pub epoch: u16,
}

/// An owner key update that the group owner gave a device, whose core took it. The group owner is in the next epoch
/// once the core stored the update as the approved change (api.md 8.4): before that a loss of power takes the update
/// with it, and the group owner gives the same one again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GivenUpdate {
    /// The device.
    pub device: usize,
    /// Where in the history the device was given it.
    pub place: usize,
    /// The public key it names as the recovery key after the one it reveals.
    pub after: Vec<u8>,
}

impl GroupOwner {
    /// A group owner without keys.
    #[must_use]
    pub fn new(name: &str, address: &[u8], cipher_suite: cpb_cipher_suite) -> Self {
        Self {
            name: name.to_owned(),
            address: address.to_vec(),
            cipher_suite,
            confirming_keys: Vec::new(),
            owner_keys: Vec::new(),
            answer: OwnerAnswer::default(),
            epoch: 0,
        }
    }

    /// The key pair whose public key a signature request names, if it asks for a key this group
    /// owner holds.
    #[must_use]
    pub fn key_for(&self, request: &SignatureRequest) -> Option<&OwnerKeyPair> {
        if request.signing_key == cpb_signing_key::CPB_SIGNING_KEY_DEVICE {
            return None;
        }
        self.confirming_keys.iter().chain(&self.owner_keys).find(|pair| pair.public_key == request.public_key)
    }
}
