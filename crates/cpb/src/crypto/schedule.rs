// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The key derivation of the bus over the provider of a suite (format 10): expansion with a
//! label, packet keys, binder and references, with the nonce of a packet (format 9.2) and the key
//! of a host response (format 11.4).
//!
//! Every input is encoded by the writers of [`crate::codec`], so that the bytes that are derived
//! from are the bytes the format defines and the vectors show. Nothing here allocates: the one
//! input held whole, `KDFLabel`, has a buffer of a length computed from the lengths of every
//! registered suite; the inputs of the binder and of a reference are passed to the hash as they
//! are written.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::hpke::{HpkeContext, MAX_HASH_LENGTH, MAX_KEY_LENGTH, MAX_NONCE_LENGTH};
use super::{CryptoError, SuiteCrypto};
use crate::codec::{
    BinderInput, CipherSuite, EncodeError, Exchange, KEY_POINTER_LENGTH, KdfContext, KdfLabel, KeyContext, Label,
    Place, REGISTERED_SUITES, RefHashInput, Sink, SliceWriter, SuiteLengths, label,
};

/// Bytes of the `length` of `KDFLabel` and of the length of its `context` (format 10.1).
const KDF_LENGTH_BYTES: usize = 2;
/// Bytes of the length of `label` in `KDFLabel` (format 10.1).
const LABEL_LENGTH_BYTES: usize = 1;
/// Bytes of `exchange` in `KeyContext` (format 10.2).
const EXCHANGE_BYTES: usize = 1;
/// Bytes of `cipher_suite` (format 4.1).
const CIPHER_SUITE_BYTES: usize = 2;
/// Bytes of `epoch` in `Group` (format 5).
const EPOCH_BYTES: usize = 2;
/// Bytes of a boot count in `KeyContext` (format 10.2).
const BOOT_COUNT_BYTES: usize = 4;
/// References of Nh bytes in `KeyContext`: sender, sender session, sender encapsulation,
/// receiver, receiver session, receiver encapsulation (format 10.2), and the
/// `next_owner_key_hash` of its `Group` (format 5).
const KEY_CONTEXT_HASHES: usize = 7;
/// Boot counts in `KeyContext`: the sender's and the receiver's (format 10.2).
const KEY_CONTEXT_BOOT_COUNTS: usize = 2;
/// Bytes of a sequence number (format 9.1).
const SEQUENCE_NUMBER_BYTES: usize = 8;

/// `left + right`, or `None` on overflow, in a constant.
const fn add(left: Option<usize>, right: Option<usize>) -> Option<usize> {
    match (left, right) {
        (Some(left), Some(right)) => left.checked_add(right),
        _ => None,
    }
}

/// `count * length`, or `None` on overflow, in a constant.
const fn times(count: usize, length: usize) -> Option<usize> {
    count.checked_mul(length)
}

/// The larger of two lengths, `None` if either is.
const fn larger(left: Option<usize>, right: Option<usize>) -> Option<usize> {
    match (left, right) {
        (Some(left), Some(right)) => Some(if left > right { left } else { right }),
        _ => None,
    }
}

/// The bytes of `KeyContext` in a suite with `lengths` (format 10.2), `None` on overflow.
const fn key_context_length(lengths: &SuiteLengths) -> Option<usize> {
    let fixed = add(Some(EXCHANGE_BYTES), Some(CIPHER_SUITE_BYTES));
    let group = add(Some(lengths.owner_key), Some(EPOCH_BYTES));
    let hashes = times(KEY_CONTEXT_HASHES, lengths.hash);
    let boots = times(KEY_CONTEXT_BOOT_COUNTS, BOOT_COUNT_BYTES);
    add(add(fixed, group), add(hashes, boots))
}

/// The longest label of [`label::ALL`].
const fn longest_label() -> Option<usize> {
    let mut longest = Some(0);
    let mut rest = label::ALL;
    while let [first, tail @ ..] = rest {
        longest = larger(longest, Some(first.bytes().len()));
        rest = tail;
    }
    longest
}

/// The longest `KeyContext` of the registered suites.
const fn longest_key_context() -> Option<usize> {
    let mut longest = Some(0);
    let mut rest = REGISTERED_SUITES.as_slice();
    while let [first, tail @ ..] = rest {
        longest = larger(longest, key_context_length(first.lengths()));
        rest = tail;
    }
    longest
}

/// The longest `enc || response_nonce` of the registered suites: the salt of the host response
/// (format 11.4).
const fn longest_response_salt() -> Option<usize> {
    let mut longest = Some(0);
    let mut rest = REGISTERED_SUITES.as_slice();
    while let [first, tail @ ..] = rest {
        let lengths = first.lengths();
        longest = larger(longest, add(Some(lengths.encapsulation), Some(lengths.response_nonce)));
        rest = tail;
    }
    longest
}

/// A length computed above, or zero where it overflowed; the assertions below refuse zero at
/// build time.
const fn or_zero(length: Option<usize>) -> usize {
    match length {
        Some(length) => length,
        None => 0,
    }
}

/// The buffer of the salt of a host response.
const RESPONSE_SALT_CAPACITY: usize = or_zero(longest_response_salt());

/// The longest `KDFLabel` the core derives with: the longest label with the longest key context
/// of the registered suites (format 10.1, 10.2).
pub const KDF_LABEL_CAPACITY: usize = or_zero(add(
    add(Some(KDF_LENGTH_BYTES), Some(LABEL_LENGTH_BYTES)),
    add(add(longest_label(), Some(KDF_LENGTH_BYTES)), longest_key_context()),
));

const _: () = assert!(RESPONSE_SALT_CAPACITY > 0, "the salt of a host response has no length");
const _: () = assert!(KDF_LABEL_CAPACITY > 0, "KDFLabel has no length");

/// Why a derivation did not give its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    /// The provider of the suite refused.
    Crypto(CryptoError),
    /// An input could not be encoded: a field of the wrong length, or longer than its buffer.
    Encode(EncodeError),
    /// The inputs of a packet key do not match its exchange: a third secret in a pair exchange,
    /// or none in bootstrapping (format 10.2).
    ThirdSecret,
}

impl From<CryptoError> for ScheduleError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<EncodeError> for ScheduleError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

/// The first `length` bytes of `bytes`.
fn first<const N: usize>(bytes: &[u8; N], length: usize) -> Result<&[u8], CryptoError> {
    bytes.get(..length).ok_or(CryptoError::Length)
}

/// The first `length` bytes of `bytes`, to write.
fn first_mut<const N: usize>(bytes: &mut [u8; N], length: usize) -> Result<&mut [u8], CryptoError> {
    bytes.get_mut(..length).ok_or(CryptoError::Length)
}

/// `ExpandWithLabel(secret, label, context, L)` (format 10.1), L being the length of `out`.
///
/// # Errors
///
/// `out` is longer than `2^16-1` bytes or than the hash of the suite expands to, the encoded
/// `KDFLabel` is longer than [`KDF_LABEL_CAPACITY`] or has a field of the wrong length, or the
/// provider refuses `secret`.
pub fn expand_with_label(
    crypto: &dyn SuiteCrypto,
    secret: &[u8],
    label: Label,
    context: KdfContext<'_>,
    out: &mut [u8],
) -> Result<(), ScheduleError> {
    let length = u16::try_from(out.len()).map_err(|_| CryptoError::OutputTooLong)?;
    let mut buffer = [0; KDF_LABEL_CAPACITY];
    let mut writer = SliceWriter::new(&mut buffer);
    KdfLabel { length, label, context }.write(&mut writer)?;
    crypto.hkdf_expand(secret, &[writer.as_written()], out)?;
    Ok(())
}

/// Passes what the writers of the codec write on to the function of a [`Feed`](super::Feed).
struct FeedSink<'f> {
    feed: &'f mut dyn FnMut(&[u8]),
}

impl Sink for FeedSink<'_> {
    fn put(&mut self, bytes: &[u8], _place: Place) -> Result<(), EncodeError> {
        (self.feed)(bytes);
        Ok(())
    }
}

/// Clears `out` if `result` is an error, so that no hash of a part of an input is left behind.
fn cleared_on_error(result: Result<(), ScheduleError>, out: &mut [u8]) -> Result<(), ScheduleError> {
    if result.is_err() {
        out.fill(0);
    }
    result
}

/// `RefHash(label, value)` = `Hash(RefHashInput)` (format 10.4): writes Nh bytes into `out`.
///
/// # Errors
///
/// `out` is not Nh bytes, or the input cannot be encoded.
pub fn ref_hash(crypto: &dyn SuiteCrypto, input: &RefHashInput<'_>, out: &mut [u8]) -> Result<(), ScheduleError> {
    let mut encoded = Ok(());
    let hashed = crypto.hash_fed(
        &mut |feed| {
            encoded = input.write(&mut FeedSink { feed });
        },
        out,
    );
    cleared_on_error(hashed.map_err(ScheduleError::from).and(encoded.map_err(ScheduleError::from)), out)
}

/// `binder = HMAC(code_secret, BinderInput)` (format 10.3): writes Nh bytes into `out`.
///
/// # Errors
///
/// `out` is not Nh bytes, or a key of the input has the wrong length.
pub fn binder(
    crypto: &dyn SuiteCrypto,
    code_secret: &[u8],
    input: &BinderInput<'_>,
    out: &mut [u8],
) -> Result<(), ScheduleError> {
    let suite = crypto.suite();
    let mut encoded = Ok(());
    let computed = crypto.hmac_fed(
        code_secret,
        &mut |feed| {
            encoded = input.write(suite, &mut FeedSink { feed });
        },
        out,
    );
    cleared_on_error(computed.map_err(ScheduleError::from).and(encoded.map_err(ScheduleError::from)), out)
}

/// The secrets one direction of an exchange derives its keys from (format 10.2).
#[derive(Clone, Copy, Debug)]
pub struct PacketKeyInput<'a> {
    /// The secret that the sender encapsulated to the receiver's session, Nss bytes.
    pub secret_of_sender: &'a [u8],
    /// The secret that the receiver encapsulated to the sender's session, Nss bytes.
    pub secret_of_receiver: &'a [u8],
    /// `code_secret` in bootstrapping, `K_shared` in the short code exchange, none in a pair
    /// exchange.
    pub third_secret: Option<&'a [u8]>,
    /// The key context of the direction.
    pub context: KeyContext<'a>,
}

/// The key, IV and key pointer of one direction (format 10.2). It is a secret: no `Copy`, no
/// `Clone`, a `Debug` that shows only its name, erased when dropped.
pub struct PacketKeys {
    suite: CipherSuite,
    key: [u8; MAX_KEY_LENGTH],
    iv: [u8; MAX_NONCE_LENGTH],
    key_pointer: [u8; KEY_POINTER_LENGTH],
}

impl core::fmt::Debug for PacketKeys {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PacketKeys")
    }
}

impl Drop for PacketKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
        self.key_pointer.zeroize();
    }
}

impl ZeroizeOnDrop for PacketKeys {}

impl PacketKeys {
    /// Derives the keys of one direction (format 10.2):
    /// `prk = HKDF-Extract("", ikm)` and three expansions over the key context.
    ///
    /// # Errors
    ///
    /// A secret has the wrong length, the third secret does not match the exchange, the key
    /// context is of another suite or cannot be encoded, or the provider refuses.
    pub fn derive(crypto: &dyn SuiteCrypto, input: &PacketKeyInput<'_>) -> Result<Self, ScheduleError> {
        let suite = crypto.suite();
        let lengths = suite.lengths();
        if input.context.cipher_suite != suite {
            return Err(CryptoError::Length.into());
        }
        if input.secret_of_sender.len() != lengths.shared_secret
            || input.secret_of_receiver.len() != lengths.shared_secret
        {
            return Err(CryptoError::Length.into());
        }
        let third: &[u8] = match (input.context.exchange, input.third_secret) {
            (Exchange::Pair, None) => &[],
            (Exchange::Bootstrapping | Exchange::ShortCode, Some(third)) if !third.is_empty() => third,
            _ => return Err(ScheduleError::ThirdSecret),
        };
        let mut prk = Zeroizing::new([0; MAX_HASH_LENGTH]);
        let prk = first_mut(&mut prk, lengths.hash)?;
        crypto.hkdf_extract(&[], &[input.secret_of_sender, input.secret_of_receiver, third], prk)?;
        let mut keys =
            Self { suite, key: [0; MAX_KEY_LENGTH], iv: [0; MAX_NONCE_LENGTH], key_pointer: [0; KEY_POINTER_LENGTH] };
        let context = KdfContext::Key(input.context);
        expand_with_label(crypto, prk, label::PACKET_KEY, context, first_mut(&mut keys.key, lengths.aead_key)?)?;
        expand_with_label(crypto, prk, label::PACKET_IV, context, first_mut(&mut keys.iv, lengths.aead_nonce)?)?;
        expand_with_label(crypto, prk, label::KEY_POINTER, context, &mut keys.key_pointer)?;
        Ok(keys)
    }

    /// The key, Nk bytes.
    ///
    /// # Errors
    ///
    /// None for the suites this crate has; the length is checked rather than assumed.
    pub fn key(&self) -> Result<&[u8], CryptoError> {
        first(&self.key, self.suite.lengths().aead_key)
    }

    /// The IV, Nn bytes.
    ///
    /// # Errors
    ///
    /// As [`PacketKeys::key`].
    pub fn iv(&self) -> Result<&[u8], CryptoError> {
        first(&self.iv, self.suite.lengths().aead_nonce)
    }

    /// The key pointer, Nkp bytes (format 9.3).
    #[must_use]
    pub const fn key_pointer(&self) -> &[u8; KEY_POINTER_LENGTH] {
        &self.key_pointer
    }

    /// The keys with every byte `byte`: for the test of `Debug`.
    #[cfg(test)]
    pub(crate) const fn filled_for_tests(byte: u8) -> Self {
        Self {
            suite: CipherSuite::P256ChaCha20Poly1305Sha256,
            key: [byte; MAX_KEY_LENGTH],
            iv: [byte; MAX_NONCE_LENGTH],
            key_pointer: [byte; KEY_POINTER_LENGTH],
        }
    }
}

/// The nonce of a packet (format 9.2): the sequence number in network byte order, padded on the
/// left with zeros to the length of `iv`, and combined with `iv` by XOR; written into `out` of that
/// length.
///
/// # Errors
///
/// [`CryptoError::Length`] if `out` is not as long as `iv`, or `iv` is shorter than a sequence
/// number.
pub fn packet_nonce(iv: &[u8], sequence_number: u64, out: &mut [u8]) -> Result<(), CryptoError> {
    if out.len() != iv.len() {
        return Err(CryptoError::Length);
    }
    let start = iv.len().checked_sub(SEQUENCE_NUMBER_BYTES).ok_or(CryptoError::Length)?;
    out.copy_from_slice(iv);
    let tail = out.get_mut(start..).ok_or(CryptoError::Length)?;
    for (byte, sequence) in tail.iter_mut().zip(sequence_number.to_be_bytes()) {
        *byte ^= sequence;
    }
    Ok(())
}

/// The key and nonce that seal a host response (format 11.4). It is a secret, as
/// [`PacketKeys`].
pub struct HostResponseKeys {
    suite: CipherSuite,
    key: [u8; MAX_KEY_LENGTH],
    nonce: [u8; MAX_NONCE_LENGTH],
}

impl core::fmt::Debug for HostResponseKeys {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("HostResponseKeys")
    }
}

impl Drop for HostResponseKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

impl ZeroizeOnDrop for HostResponseKeys {}

/// The mask that clears the first bit of a byte.
const FIRST_BIT_CLEARED: u8 = 0x7F;

impl HostResponseKeys {
    /// Derives the key and nonce (format 11.4) from the context of the owner request:
    /// `secret = Export("CPB host response", max(Nn, Nk))`,
    /// `prk = HKDF-Extract(enc || response_nonce, secret)`, and two expansions with an empty
    /// context. In suite 0x0005 the first bit of the nonce is zero.
    ///
    /// # Errors
    ///
    /// `response_nonce` is not Nr bytes, or the provider refuses.
    pub fn derive(
        crypto: &dyn SuiteCrypto,
        context: &HpkeContext,
        enc: &[u8],
        response_nonce: &[u8],
    ) -> Result<Self, ScheduleError> {
        let lengths = crypto.suite().lengths();
        let mut secret = Zeroizing::new([0; MAX_HASH_LENGTH]);
        let secret = first_mut(&mut secret, lengths.response_nonce)?;
        context.export(crypto, label::HOST_RESPONSE.bytes(), secret)?;
        Self::from_secret(crypto, secret, enc, response_nonce)
    }

    /// As [`HostResponseKeys::derive`], from the exported `secret`.
    ///
    /// # Errors
    ///
    /// As [`HostResponseKeys::derive`].
    pub fn from_secret(
        crypto: &dyn SuiteCrypto,
        secret: &[u8],
        enc: &[u8],
        response_nonce: &[u8],
    ) -> Result<Self, ScheduleError> {
        let suite = crypto.suite();
        let lengths = suite.lengths();
        if secret.len() != lengths.response_nonce || response_nonce.len() != lengths.response_nonce {
            return Err(CryptoError::Length.into());
        }
        let mut prk = Zeroizing::new([0; MAX_HASH_LENGTH]);
        let prk = first_mut(&mut prk, lengths.hash)?;
        // HKDF-Extract(salt, IKM): the salt is enc || response_nonce, which the provider takes as
        // one slice; it is public, so it may be copied to the stack.
        if enc.len() != lengths.encapsulation {
            return Err(CryptoError::Length.into());
        }
        let mut salt = [0; RESPONSE_SALT_CAPACITY];
        let salt_length = enc.len().checked_add(response_nonce.len()).ok_or(CryptoError::Length)?;
        let salt = salt.get_mut(..salt_length).ok_or(CryptoError::Length)?;
        let (salt_enc, salt_nonce) = salt.split_at_mut(enc.len());
        salt_enc.copy_from_slice(enc);
        salt_nonce.copy_from_slice(response_nonce);
        crypto.hkdf_extract(salt, &[secret], prk)?;
        let mut keys = Self { suite, key: [0; MAX_KEY_LENGTH], nonce: [0; MAX_NONCE_LENGTH] };
        expand_with_label(
            crypto,
            prk,
            label::RESPONSE_KEY,
            KdfContext::Empty,
            first_mut(&mut keys.key, lengths.aead_key)?,
        )?;
        let nonce = first_mut(&mut keys.nonce, lengths.aead_nonce)?;
        expand_with_label(crypto, prk, label::RESPONSE_NONCE, KdfContext::Empty, nonce)?;
        if suite == CipherSuite::Gost256Gost512KuznyechikMgmStreebog256
            && let Some(byte) = nonce.first_mut()
        {
            *byte &= FIRST_BIT_CLEARED;
        }
        Ok(keys)
    }

    /// The key, Nk bytes.
    ///
    /// # Errors
    ///
    /// As [`PacketKeys::key`].
    pub fn key(&self) -> Result<&[u8], CryptoError> {
        first(&self.key, self.suite.lengths().aead_key)
    }

    /// The nonce, Nn bytes.
    ///
    /// # Errors
    ///
    /// As [`PacketKeys::key`].
    pub fn nonce(&self) -> Result<&[u8], CryptoError> {
        first(&self.nonce, self.suite.lengths().aead_nonce)
    }

    /// The keys with every byte `byte`: for the test of `Debug`.
    #[cfg(test)]
    pub(crate) const fn filled_for_tests(byte: u8) -> Self {
        Self {
            suite: CipherSuite::P256ChaCha20Poly1305Sha256,
            key: [byte; MAX_KEY_LENGTH],
            nonce: [byte; MAX_NONCE_LENGTH],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Counter, Group};

    /// The length of `KeyContext` that format 4.10 gives with both encapsulation references:
    /// 13 + Nko + 7 Nh.
    const KEY_CONTEXT_FIXED_BYTES: usize = 13;

    /// Every registered suite: its largest `KeyContext` is as long as computed, and its
    /// `KDFLabel` with the longest label fits the buffer.
    #[test]
    fn the_kdf_label_buffer_holds_the_largest_key_context_of_every_suite() {
        for suite in REGISTERED_SUITES {
            let lengths = suite.lengths();
            let owner_key = vec![0; lengths.owner_key];
            let hash = vec![0; lengths.hash];
            let context = KeyContext {
                exchange: Exchange::ShortCode,
                cipher_suite: suite,
                group: Group { owner_key: &owner_key, epoch: u16::MAX, next_owner_key_hash: &hash },
                sender: &hash,
                sender_session: &hash,
                sender_boot_count: u32::MAX,
                sender_encapsulation: &hash,
                receiver: &hash,
                receiver_session: &hash,
                receiver_boot_count: u32::MAX,
                receiver_encapsulation: &hash,
            };
            let mut counter = Counter::new();
            context.write(&mut counter).unwrap();
            assert_eq!(Some(counter.total()), key_context_length(lengths), "{suite:?}");
            assert_eq!(
                counter.total(),
                KEY_CONTEXT_FIXED_BYTES + lengths.owner_key + KEY_CONTEXT_HASHES * lengths.hash
            );
            for label in label::ALL {
                let mut buffer = [0; KDF_LABEL_CAPACITY];
                let kdf_label = KdfLabel { length: u16::MAX, label: *label, context: KdfContext::Key(context) };
                kdf_label.write(&mut SliceWriter::new(&mut buffer)).unwrap();
            }
        }
    }

    /// A sequence number of every byte: the nonce is the IV with the number combined by XOR into
    /// its last eight bytes, and an IV shorter than a sequence number is refused.
    #[test]
    fn packet_nonce_takes_the_sequence_number_into_the_end_of_the_iv() {
        const IV_LENGTH: usize = 12;
        const IV_BYTE: u8 = 0xF0;
        let iv = [IV_BYTE; IV_LENGTH];
        let mut nonce = [0; IV_LENGTH];
        packet_nonce(&iv, u64::MAX, &mut nonce).unwrap();
        assert_eq!(nonce[..IV_LENGTH - SEQUENCE_NUMBER_BYTES], iv[..IV_LENGTH - SEQUENCE_NUMBER_BYTES]);
        assert!(nonce[IV_LENGTH - SEQUENCE_NUMBER_BYTES..].iter().all(|byte| *byte == !IV_BYTE));
        let mut short = [0; SEQUENCE_NUMBER_BYTES - 1];
        assert_eq!(packet_nonce(&short.clone(), 0, &mut short), Err(CryptoError::Length));
        assert_eq!(packet_nonce(&iv, 0, &mut short), Err(CryptoError::Length));
    }
}
