// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What an exchange with a short bootstrapping code holds beside that of any bootstrapping (format 8.6;
//! see [`super::bootstrap_exchange`]): the values of SPAKE2+ or SESPAKE, and the lengths and checks of its
//! messages.
//!
//! | Value | Side | Secret |
//! | --- | --- | --- |
//! | `pbkdf_salt`, `share_p`, `share_v` | both | no |
//! | what the host made of the code: `w0 \|\| w1`, or `Q_PW` | host | yes |
//! | the random bytes of the own share | host | yes |
//! | the confirmation tags and the shared key | both | yes |
//!
//! The secrets are erased with the exchange. The shared key is given only by the check of the tag of the
//! other side ([`ShortCodeKeys`]), and the keys of the bootstrap packets are derived with it then.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::bootstrap_checks::{ExchangeSide, Refused, key_reference, unnamed_content_start};
use super::epoch::names_its_confirming_key;
use super::group::group_length;
use super::log::KeyReference;
use super::names::Rule;
use crate::codec::{
    CipherSuite, Group, MESSAGE_HEADER_LENGTH, MessageKind, Number, ShortCodeAnnouncement, ShortCodeDeviceAnnouncement,
    ShortCodeHostAnnouncement, split_signature,
};
use crate::crypto::short_code::ShortCodeKeys;
use crate::crypto::{Signer, SuiteCrypto};
use crate::signed::verify_signed;

/// The longest `pbkdf_salt` of any suite, Ncs (format 4.2).
pub(super) const MAX_SALT: usize = 32;
/// The longest share of any suite, Npe (format 4.2).
pub(super) const MAX_SHARE: usize = 97;
/// The most bytes a host makes of a code in any suite.
pub(super) const MAX_CODE_KEYS: usize = 96;
/// The most random bytes a share is made from in any suite.
pub(super) const MAX_SHARE_SECRET: usize = 64;

/// Bytes of `boot_count`, and of `pbkdf_iterations`.
const FOUR_BYTES: usize = 4;
/// Bytes of a `CipherSuite`.
const SUITE_FIELD: usize = 2;
/// The hashes in each message after the first: `addressee` and `addressee_session` (format 8.6).
const ADDRESS_HASHES: usize = 2;

/// The sum of `fields`.
fn sum<const N: usize>(fields: [usize; N]) -> usize {
    fields.into_iter().fold(0, usize::saturating_add)
}

/// Bytes of a `ShortCodeAnnouncement` of `suite` (format 8.6); 0 in a suite without short codes.
#[must_use]
pub(crate) fn announcement_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths.short_code_salt.map_or(0, |salt| {
        let fields = [lengths.device_key, lengths.session_key, FOUR_BYTES, salt, FOUR_BYTES, lengths.device_signature];
        MESSAGE_HEADER_LENGTH.saturating_add(sum(fields))
    })
}

/// Bytes of a `ShortCodeHostAnnouncement` of `suite` (format 8.6); 0 in a suite without short codes.
#[must_use]
pub(crate) fn host_announcement_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths.short_code_element.map_or(0, |share| {
        sum([
            MESSAGE_HEADER_LENGTH,
            SUITE_FIELD,
            group_length(suite),
            lengths.device_key,
            lengths.session_key,
            FOUR_BYTES,
            lengths.hash.saturating_mul(ADDRESS_HASHES),
            lengths.encapsulation,
            share,
            lengths.device_signature,
        ])
    })
}

/// Bytes of the longer of the two messages a new device signs in the exchange in `suite` (format 8.6): the
/// `ShortCodeDeviceAnnouncement`, and the `ShortCodeDeviceConfirmation` of the suite that has one; 0 in a
/// suite without short codes.
#[must_use]
pub(crate) fn device_message_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    let addressed = lengths.hash.saturating_mul(ADDRESS_HASHES);
    let announcement = lengths.short_code_element.map_or(0, |share| {
        sum([
            MESSAGE_HEADER_LENGTH,
            lengths.hash,
            lengths.session_key,
            FOUR_BYTES,
            addressed,
            lengths.encapsulation,
            share,
            lengths.short_code_device_announcement_confirmation.unwrap_or(0),
            lengths.device_signature,
        ])
    });
    let confirmation = lengths
        .short_code_device_confirmation
        .map_or(0, |tag| sum([MESSAGE_HEADER_LENGTH, addressed, tag, lengths.device_signature]));
    announcement.max(confirmation)
}

/// Bytes of a `ShortCodeConfirmation` of `suite` (format 8.6); 0 in a suite without short codes.
#[must_use]
pub(crate) fn confirmation_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths
        .short_code_host_confirmation
        .map_or(0, |tag| sum([MESSAGE_HEADER_LENGTH, lengths.hash.saturating_mul(ADDRESS_HASHES), tag]))
}

/// The confirmation that a host owes a new device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Confirmation {
    /// Not to be sent yet, or sent.
    NotOwed,
    /// To be sent, also once more.
    Owed,
}

/// Which of its two signed messages a new device sends, and a host waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShortCodeStep {
    /// The shares are exchanged: `ShortCodeHostAnnouncement`, `ShortCodeDeviceAnnouncement`.
    Shares,
    /// SESPAKE: the host sent `MAC_A`, and the new device answers with `ShortCodeDeviceConfirmation`.
    DeviceConfirmation,
    /// The tag of the other side verified, and the keys of the exchange are derived.
    Verified,
}

/// A value of a length that depends on the suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Value<const N: usize> {
    bytes: [u8; N],
    length: usize,
}

impl<const N: usize> Value<N> {
    /// `length` zeros, to be written over.
    pub(super) const fn of_length(length: usize) -> Self {
        Self { bytes: [0; N], length }
    }

    /// A copy of `bytes`; `None` if there are more than `N`.
    pub(super) fn copy_of(bytes: &[u8]) -> Option<Self> {
        let mut copy = Self::of_length(bytes.len());
        copy.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(copy)
    }

    /// The bytes.
    pub(super) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }

    /// The bytes, to write.
    pub(super) fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.length).unwrap_or_default()
    }
}

/// A secret of a length that depends on the suite, erased when dropped. No `Copy` and no `Clone`; its
/// `Debug` shows only its name.
pub(crate) struct SecretValue<const N: usize> {
    bytes: Zeroizing<[u8; N]>,
    length: usize,
}

impl<const N: usize> SecretValue<N> {
    /// No bytes.
    pub(crate) fn new() -> Self {
        Self { bytes: Zeroizing::new([0; N]), length: 0 }
    }

    /// Its first `length` bytes, to write; `None` if it has fewer.
    pub(crate) fn of_length(&mut self, length: usize) -> Option<&mut [u8]> {
        let bytes = self.bytes.get_mut(..length)?;
        self.length = length;
        Some(bytes)
    }

    /// Takes the bytes of `other`.
    pub(super) fn copy_from(&mut self, other: &Self) {
        *self.bytes = *other.bytes;
        self.length = other.length;
    }

    /// The bytes.
    pub(super) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }

    /// Erases it before its time.
    pub(super) fn erase(&mut self) {
        self.bytes.zeroize();
        self.length = 0;
    }
}

impl<const N: usize> core::fmt::Debug for SecretValue<N> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SecretValue")
    }
}

// Its bytes erase themselves.
impl<const N: usize> ZeroizeOnDrop for SecretValue<N> {}

/// What an exchange with a short code holds of SPAKE2+ or SESPAKE. Its `Debug` shows no secret.
#[derive(Debug)]
pub(super) struct ShortCodeExchange {
    /// `pbkdf_salt`.
    pub(super) salt: Value<MAX_SALT>,
    /// `pbkdf_iterations`.
    pub(super) iterations: u32,
    /// The share of the host.
    pub(super) share_p: Value<MAX_SHARE>,
    /// The share of the new device, at that side; empty until it is made.
    pub(super) share_v: Value<MAX_SHARE>,
    /// Host: what it made of the code.
    pub(super) code_keys: SecretValue<MAX_CODE_KEYS>,
    /// Host: the random bytes of its share.
    pub(super) share_secret: SecretValue<MAX_SHARE_SECRET>,
    /// The tags and the shared key, once both shares are held.
    pub(super) keys: Option<ShortCodeKeys>,
    /// How far it came.
    pub(super) step: ShortCodeStep,
    /// Host: its confirmation.
    pub(super) confirmation: Confirmation,
    /// Host: when it last took a message of the new device in this exchange.
    pub(super) last_taken: u64,
}

impl ShortCodeExchange {
    /// The values of an exchange that begins at `now` with the salt and the iterations, whose shares have
    /// `share` bytes; `None` if the salt is too long, which no suite makes it.
    pub(super) fn new(salt: &[u8], iterations: u32, share: usize, now: u64) -> Option<Self> {
        Some(Self {
            salt: Value::copy_of(salt)?,
            iterations,
            share_p: Value::of_length(share),
            share_v: Value::of_length(share),
            code_keys: SecretValue::new(),
            share_secret: SecretValue::new(),
            keys: None,
            step: ShortCodeStep::Shares,
            confirmation: Confirmation::NotOwed,
            last_taken: now,
        })
    }

    /// Whether it is with the registration of this salt and these iterations.
    pub(super) fn is_of(&self, salt: &[u8], iterations: u32) -> bool {
        self.salt.as_bytes() == salt && self.iterations == iterations
    }
}

/// Requires `holds`, or names `rule`.
const fn require(holds: bool, rule: Rule) -> Result<(), Refused> {
    if holds { Ok(()) } else { Err(Refused::Rule(rule)) }
}

/// Checks the signature of the short code announcement `announcement`, whose whole message is `message`
/// (format 8.2, 8.6): it names no group, as that of a code of the new device.
///
/// # Errors
///
/// `CPB_CHECK_SIGNATURE` for a signature that does not verify.
pub(super) fn check_announcement_signature(
    crypto: &dyn SuiteCrypto,
    announcement: &ShortCodeAnnouncement<'_>,
    message: &[u8],
) -> Result<(), Refused> {
    let start = unnamed_content_start(MessageKind::ShortCodeAnnouncement);
    let (to_be_signed, signature) =
        split_signature(message, crypto.suite().lengths().device_signature).map_err(|_| Rule::Malformed)?;
    let verified = crypto.verify(Signer::Device, announcement.device_key, &[&start[..], to_be_signed], signature);
    require(verified.is_ok(), Rule::Signature)
}

/// Checks the short code host announcement, whose whole message is `message`, at the new device `own`
/// (format 8.6): its addressee and that session, its cipher suite, that the Group it names does not name
/// its own confirming key as its recovery key (format 6.5), then its signature over that Group. Gives the
/// key reference of the host.
///
/// # Errors
///
/// `CPB_CHECK_ADDRESSEE`, `CPB_CHECK_CIPHER_SUITE`, `CPB_CHECK_RECOVERY_KEY` or `CPB_CHECK_SIGNATURE`.
pub(super) fn check_host_announcement(
    crypto: &dyn SuiteCrypto,
    own: &ExchangeSide<'_>,
    announcement: &ShortCodeHostAnnouncement<'_>,
    message: &[u8],
) -> Result<KeyReference, Refused> {
    check_addressee(own, announcement.addressee, announcement.addressee_session)?;
    require(announcement.cipher_suite == crypto.suite(), Rule::CipherSuite)?;
    require(!names_its_confirming_key(crypto, &announcement.group)?, Rule::RecoveryKey)?;
    let host = key_reference(crypto, announcement.device_key)?;
    check_signature(crypto, announcement.device_key, &announcement.group, message)?;
    Ok(host)
}

/// The new device a host answered, as its next message must repeat it (format 8.6).
#[derive(Clone, Copy, Debug)]
pub(super) struct AnnouncedDevice<'a> {
    /// Its public key.
    pub(super) device_key: &'a [u8],
    /// Its session public key.
    pub(super) session_key: &'a [u8],
    /// Its boot count.
    pub(super) boot_count: Number,
}

/// Checks the short code device announcement, whose whole message is `message`, at the host `own` that
/// answered `announced` over `group` (format 8.6): the session public key and the boot count, the addressee
/// and that session, then its signature. The share and the tag in it are checked after that.
///
/// # Errors
///
/// `CPB_CHECK_SESSION`, `CPB_CHECK_ADDRESSEE` or `CPB_CHECK_SIGNATURE`.
pub(super) fn check_device_announcement(
    crypto: &dyn SuiteCrypto,
    group: &Group<'_>,
    announced: &AnnouncedDevice<'_>,
    own: &ExchangeSide<'_>,
    announcement: &ShortCodeDeviceAnnouncement<'_>,
    message: &[u8],
) -> Result<(), Refused> {
    let same_session =
        announcement.session_key == announced.session_key && announcement.boot_count == announced.boot_count;
    require(same_session, Rule::Session)?;
    check_addressee(own, announcement.addressee, announcement.addressee_session)?;
    check_signature(crypto, announced.device_key, group, message)
}

/// Requires that `addressee` and `addressee_session` are `own` (format 8.6).
pub(super) fn check_addressee(
    own: &ExchangeSide<'_>,
    addressee: &[u8],
    addressee_session: &[u8],
) -> Result<(), Refused> {
    require(addressee == own.device && addressee_session == own.session, Rule::Addressee)
}

/// Checks the signature at the end of `message` with `device_key` over `group` (format 3.4).
///
/// # Errors
///
/// `CPB_CHECK_SIGNATURE`.
pub(super) fn check_signature(
    crypto: &dyn SuiteCrypto,
    device_key: &[u8],
    group: &Group<'_>,
    message: &[u8],
) -> Result<(), Refused> {
    let (to_be_signed, signature) =
        split_signature(message, crypto.suite().lengths().device_signature).map_err(|_| Rule::Malformed)?;
    let verified = verify_signed(crypto, Signer::Device, device_key, group, to_be_signed, signature);
    require(verified.is_ok(), Rule::Signature)
}
