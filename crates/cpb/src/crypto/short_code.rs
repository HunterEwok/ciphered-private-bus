// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the core asks of the password-authenticated key exchange that checks a short bootstrapping
//! code (format 8.6): SPAKE2+ (RFC 9383) in the suites 0x0001 to 0x0004, SESPAKE (RFC 8133) in
//! suite 0x0005. Suite 0x0006 has none in this version.
//!
//! - The host knows the code: the Prover of SPAKE2+, subject A of SESPAKE.
//! - The new device keeps only the registration made from the code: the Verifier, subject B.
//!
//! The two exchanges have the same messages, so the core drives both through
//! [`ShortCodeCrypto`]: the host makes its share, the new device answers with its own and both
//! have [`ShortCodeKeys`]. Who shows its tag first is a matter of the messages: the new device with
//! SPAKE2+, the host with SESPAKE.

use core::num::NonZeroU32;

use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

use super::{CryptoError, equal_in_constant_time};

/// The longest key confirmation tag and shared key of a short bootstrapping code, Npc of suite
/// 0x0004 (format 4.2).
pub const MAX_SHORT_CODE_TAG: usize = 64;

/// The lengths of what the core keeps of a short bootstrapping code, which format 4.2 does not list
/// because they never travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeLengths {
    /// The registration that the new device keeps: `w0 || L` of SPAKE2+, `Q_PW` of SESPAKE.
    pub registration: usize,
    /// What the host makes from the code: `w0 || w1` of SPAKE2+, `Q_PW` of SESPAKE.
    pub code_keys: usize,
    /// The random bytes that `x` and `y` of SPAKE2+, `alpha` and `beta` of SESPAKE are reduced
    /// from.
    pub share_secret: usize,
}

/// What both sides put in the transcript (format 8.6).
#[derive(Clone, Copy, Debug)]
pub struct ShortCodeTranscript<'t> {
    /// The encoded `ShortCodeContext`: `Context` of SPAKE2+, `ID_ALG` of SESPAKE.
    pub context: &'t [u8],
    /// The key reference of the host: `idProver`, `ID_A`.
    pub host: &'t [u8],
    /// The key reference of the new device: `idVerifier`, `ID_B`.
    pub new_device: &'t [u8],
    /// `pbkdf_salt`, which only the transcript of SESPAKE names.
    pub salt: &'t [u8],
    /// `share_p` of the host: `shareP`, `u_1`.
    pub share_p: &'t [u8],
}

/// The keys of one exchange, before either tag has been checked: the shared key may be used only
/// once the tag of the other side has verified (format 10.2).
pub struct ShortCodeKeys {
    pub(super) host_tag: Zeroizing<[u8; MAX_SHORT_CODE_TAG]>,
    pub(super) new_device_tag: Zeroizing<[u8; MAX_SHORT_CODE_TAG]>,
    pub(super) shared_key: Zeroizing<[u8; MAX_SHORT_CODE_TAG]>,
    /// Npc: the bytes of each of the three that are in use.
    pub(super) length: usize,
    /// Whether this side quits whatever tag it is shown: `z = 1` of RFC 8133, Section 4.3, for a
    /// share that leaves a point of small order, or the shared key is erased.
    pub(super) quits: bool,
}

// Each of its secrets erases itself.
impl ZeroizeOnDrop for ShortCodeKeys {}

impl core::fmt::Debug for ShortCodeKeys {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ShortCodeKeys")
    }
}

impl ShortCodeKeys {
    #[cfg(any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005"
    ))]
    /// Keys of `length` bytes each, all zero until they are derived.
    pub(super) fn new(length: usize) -> Self {
        Self {
            host_tag: Zeroizing::new([0; MAX_SHORT_CODE_TAG]),
            new_device_tag: Zeroizing::new([0; MAX_SHORT_CODE_TAG]),
            shared_key: Zeroizing::new([0; MAX_SHORT_CODE_TAG]),
            length,
            quits: false,
        }
    }

    /// Keys whose every byte is `byte`.
    #[cfg(test)]
    pub(super) fn filled_for_tests(byte: u8) -> Self {
        Self {
            host_tag: Zeroizing::new([byte; MAX_SHORT_CODE_TAG]),
            new_device_tag: Zeroizing::new([byte; MAX_SHORT_CODE_TAG]),
            shared_key: Zeroizing::new([byte; MAX_SHORT_CODE_TAG]),
            length: MAX_SHORT_CODE_TAG,
            quits: false,
        }
    }

    /// The shared key whether or not a tag was checked, also of a side that quits.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005"
        )
    ))]
    pub(super) fn unchecked_shared_key(&self) -> &[u8] {
        self.in_use(&self.shared_key)
    }

    /// Erases the shared key once the keys of the exchange are derived with it: no tag gives it again. The
    /// tags stay, to be sent again.
    pub fn erase_shared_key(&mut self) {
        self.shared_key.zeroize();
        self.quits = true;
    }

    /// Whether any byte of the shared key is still held.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005"
        )
    ))]
    pub(crate) fn holds_shared_key(&self) -> bool {
        self.shared_key.iter().any(|byte| *byte != 0)
    }

    fn in_use<'k>(&self, bytes: &'k [u8; MAX_SHORT_CODE_TAG]) -> &'k [u8] {
        bytes.get(..self.length).unwrap_or(&[])
    }

    /// The tag that the host sends: `confirmP` of SPAKE2+, `MAC_A` of SESPAKE.
    #[must_use]
    pub fn host_tag(&self) -> &[u8] {
        self.in_use(&self.host_tag)
    }

    /// The tag that the new device sends: `confirmV` of SPAKE2+, `MAC_B` of SESPAKE.
    #[must_use]
    pub fn new_device_tag(&self) -> &[u8] {
        self.in_use(&self.new_device_tag)
    }

    /// Checks the tag that the host sent, on the side of the new device, and gives the shared key,
    /// `K_shared` of SPAKE2+ or `K` of SESPAKE: nothing else gives it, so no key is derived with it before
    /// the tag of the other side has verified (format 10.2).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Verify`] if it is another tag, or if this side quits (RFC 8133, Section 4.3,
    /// Steps 23 and 24).
    pub fn check_host_tag(&self, tag: &[u8]) -> Result<&[u8], CryptoError> {
        self.check(self.host_tag(), tag)
    }

    /// Checks the tag that the new device sent, on the side of the host, and gives the shared key as
    /// [`Self::check_host_tag`] does.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Verify`] if it is another tag, or if this side quits (RFC 8133, Section 4.3,
    /// Steps 28 and 29).
    pub fn check_new_device_tag(&self, tag: &[u8]) -> Result<&[u8], CryptoError> {
        self.check(self.new_device_tag(), tag)
    }

    fn check(&self, expected: &[u8], tag: &[u8]) -> Result<&[u8], CryptoError> {
        let same = !expected.is_empty() && equal_in_constant_time(expected, tag);
        if same && !self.quits { Ok(self.in_use(&self.shared_key)) } else { Err(CryptoError::Verify) }
    }
}

/// The key exchange of a short bootstrapping code in one cipher suite (format 8.6).
///
/// `code` is the decimal digits of the code in ASCII, `salt` the Ncs bytes of `pbkdf_salt`. A share
/// is Npe bytes.
pub trait ShortCodeCrypto: Sync {
    /// The lengths of the values that never travel.
    fn lengths(&self) -> ShortCodeLengths;

    /// Makes the registration that the new device keeps in place of the code.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length.
    fn register(
        &self,
        code: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        registration: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// Checks a `registration` that comes from nonvolatile memory: that [`Self::register`] can have made it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if it has the wrong length, [`CryptoError::Encoding`] if its point is not one
    /// of the curve or its scalar is not below the order of the group.
    fn check_registration(&self, registration: &[u8]) -> Result<(), CryptoError>;

    /// Makes what the host keeps of the code that a person typed.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length.
    fn code_keys(
        &self,
        code: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        code_keys: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// The share of the host, `shareP` or `u_1`, for its random `share_secret`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length, [`CryptoError::NotAKey`] if the
    /// share is the point at infinity, which happens with a probability of about `2^-256`.
    fn host_share(&self, code_keys: &[u8], share_secret: &[u8], share_p: &mut [u8]) -> Result<(), CryptoError>;

    /// The share of the new device, `shareV` or `u_2`, for its random `share_secret`, and the keys
    /// of the exchange.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length, [`CryptoError::Encoding`] if the
    /// share of the host is refused (RFC 9383, Section 6; RFC 8133, Section 4.3, Step 10),
    /// [`CryptoError::NotAKey`] as for [`Self::host_share`].
    fn new_device_keys(
        &self,
        registration: &[u8],
        share_secret: &[u8],
        transcript: &ShortCodeTranscript<'_>,
        share_v: &mut [u8],
    ) -> Result<ShortCodeKeys, CryptoError>;

    /// The keys of the exchange at the host, once it has the share of the new device.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length, [`CryptoError::Encoding`] if the
    /// share of the new device is refused (RFC 9383, Section 6; RFC 8133, Section 4.3, Step 15).
    fn host_keys(
        &self,
        code_keys: &[u8],
        share_secret: &[u8],
        transcript: &ShortCodeTranscript<'_>,
        share_v: &[u8],
    ) -> Result<ShortCodeKeys, CryptoError>;
}

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]
/// Zero bytes that hold a secret of `N` bytes and are erased when dropped.
pub(super) fn secret<const N: usize>() -> Zeroizing<[u8; N]> {
    Zeroizing::new([0; N])
}

#[cfg(test)]
mod tests;
