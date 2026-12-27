// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for owner keys kept as bytes (`api.md` 8.1). They are of the part
//! `CPB_BUILD_FEATURE_KEY_IN_LIBRARY` (`api.md` 2.7).

use cpb::owner_key::{
    make_owner_key_pair, make_owner_key_pair_from_seed, owner_key_pair_lengths, owner_signature_length,
    sign_with_owner_key,
};
use cpb::status::Status;

use crate::core_api::given_bytes;
use crate::spans::{Span, outputs_overlap};

/// Refuses the call in a build without the part.
const fn check_built() -> Result<(), Status> {
    if cfg!(feature = "key-in-library") { Ok(()) } else { Err(Status::NotBuilt) }
}

/// A buffer the caller gives to be filled: where it is, how much it holds, and where its length
/// goes.
#[derive(Clone, Copy)]
pub(crate) struct Output {
    /// The buffer; null only with a capacity of 0.
    pub(crate) bytes: *mut u8,
    /// How many bytes it holds.
    pub(crate) capacity: usize,
    /// Where the length is written.
    pub(crate) length: *mut usize,
}

impl Output {
    /// Whether the pointers are ones the call takes.
    pub(crate) fn is_valid(self) -> bool {
        !self.length.is_null() && self.length.is_aligned() && (!self.bytes.is_null() || self.capacity == 0)
    }

    /// The memory it names: the buffer and the length.
    pub(crate) fn spans(self) -> [Span; 2] {
        [Span::bytes(self.bytes.cast_const(), self.capacity), Span::value(self.length.cast_const())]
    }

    /// Writes `length`, that of the output or the one it needs.
    ///
    /// # Safety
    ///
    /// The output is valid ([`Self::is_valid`]) and its length points to a `size_t` nothing else uses.
    #[allow(unsafe_code, reason = "writes a length the caller asks for")]
    pub(crate) unsafe fn give_length(self, length: usize) {
        // SAFETY: not null and aligned; the caller keeps the rest.
        unsafe { self.length.write(length) };
    }

    /// The first `length` bytes of the buffer; none if it holds fewer.
    ///
    /// # Safety
    ///
    /// The output is valid ([`Self::is_valid`]) and points to `capacity` writable bytes that nothing
    /// else reads or writes while the slice is used.
    #[allow(unsafe_code, reason = "makes a slice of the buffer the caller passes")]
    pub(crate) unsafe fn first<'a>(self, length: usize) -> Option<&'a mut [u8]> {
        if self.capacity < length || self.bytes.is_null() {
            return None;
        }
        // Their bytes may never have been written: they are written before a slice is made of them.
        // SAFETY: the buffer is not null and has at least `length` writable bytes.
        unsafe { self.bytes.write_bytes(0, length) };
        // SAFETY: as above, and the bytes are written now.
        Some(unsafe { core::slice::from_raw_parts_mut(self.bytes, length) })
    }
}

/// `cpb_make_owner_key_pair`. Thread-safe.
///
/// # Safety
///
/// `random_bytes` is null or points to `random_length` bytes; `private_key` and `public_key` are
/// null or point to as many writable bytes as their capacities say; the two lengths are null or
/// point to a `size_t` each. None of these overlap, and nothing else uses them during the call.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_make_owner_key_pair(
    cipher_suite: u32,
    random_bytes: *const u8,
    random_length: usize,
    private_key: *mut u8,
    private_key_capacity: usize,
    private_key_length: *mut usize,
    public_key: *mut u8,
    public_key_capacity: usize,
    public_key_length: *mut usize,
) -> u32 {
    let private = Output { bytes: private_key, capacity: private_key_capacity, length: private_key_length };
    let public = Output { bytes: public_key, capacity: public_key_capacity, length: public_key_length };
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { make(cipher_suite, (random_bytes, random_length), private, public, make_owner_key_pair) }
        .map_or_else(Status::value, |()| Status::Ok.value())
}

/// `cpb_make_owner_key_pair_from_seed`. Thread-safe.
///
/// # Safety
///
/// `seed` is null or points to `seed_length` bytes; `private_key` and `public_key` are null or point
/// to as many writable bytes as their capacities say; the two lengths are null or point to a `size_t`
/// each. None of these overlap, and nothing else uses them during the call.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_make_owner_key_pair_from_seed(
    cipher_suite: u32,
    seed: *const u8,
    seed_length: usize,
    private_key: *mut u8,
    private_key_capacity: usize,
    private_key_length: *mut usize,
    public_key: *mut u8,
    public_key_capacity: usize,
    public_key_length: *mut usize,
) -> u32 {
    let private = Output { bytes: private_key, capacity: private_key_capacity, length: private_key_length };
    let public = Output { bytes: public_key, capacity: public_key_capacity, length: public_key_length };
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { make(cipher_suite, (seed, seed_length), private, public, make_owner_key_pair_from_seed) }
        .map_or_else(Status::value, |()| Status::Ok.value())
}

/// What makes a key pair of a cipher suite from the bytes given, into the buffers of the two keys.
type Maker = fn(u32, &[u8], &mut [u8], &mut [u8]) -> Result<(), Status>;

/// The work of [`cpb_make_owner_key_pair`] and [`cpb_make_owner_key_pair_from_seed`]: `maker` makes the
/// key pair from the bytes `given`, random ones or a seed.
///
/// # Safety
///
/// As [`cpb_make_owner_key_pair`].
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn make(
    cipher_suite: u32,
    (given, given_length): (*const u8, usize),
    private: Output,
    public: Output,
    maker: Maker,
) -> Result<(), Status> {
    check_built()?;
    if !private.is_valid() || !public.is_valid() {
        return Err(Status::InvalidArgument);
    }
    let [private_key, private_length] = private.spans();
    let [public_key, public_length] = public.spans();
    let outputs = [private_key, private_length, public_key, public_length];
    if outputs_overlap(&outputs, &[Span::bytes(given, given_length)]) {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    let given = unsafe { given_bytes(Span::NONE, given, given_length) }?;
    let lengths = owner_key_pair_lengths(cipher_suite)?;
    // SAFETY: both are valid, and the caller keeps the contract of `# Safety`.
    unsafe {
        private.give_length(lengths.private_key);
        public.give_length(lengths.public_key);
    }
    if private.capacity < lengths.private_key || public.capacity < lengths.public_key {
        return Err(Status::BufferTooSmall);
    }
    // SAFETY: both are valid, and the caller keeps the contract of `# Safety`.
    let buffers = unsafe { (private.first(lengths.private_key), public.first(lengths.public_key)) };
    let (Some(private_key), Some(public_key)) = buffers else { return Err(Status::Internal) };
    maker(cipher_suite, given, private_key, public_key)
}

/// `cpb_sign_with_owner_key`. Thread-safe.
///
/// # Safety
///
/// `private_key`, `random_bytes` and `content` are null or point to as many bytes as their lengths
/// say; `signature` is null or points to `signature_capacity` writable bytes; `signature_length` is
/// null or points to a `size_t`. The two outputs overlap nothing else, and nothing else writes any of
/// these during the call.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_sign_with_owner_key(
    cipher_suite: u32,
    private_key: *const u8,
    private_key_length: usize,
    random_bytes: *const u8,
    random_length: usize,
    content: *const u8,
    content_length: usize,
    signature: *mut u8,
    signature_capacity: usize,
    signature_length: *mut usize,
) -> u32 {
    let output = Output { bytes: signature, capacity: signature_capacity, length: signature_length };
    let given = [(private_key, private_key_length), (random_bytes, random_length), (content, content_length)];
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { sign(cipher_suite, given, output) }.map_or_else(Status::value, |()| Status::Ok.value())
}

/// Bytes the caller gives: where they are and how many.
type Given = (*const u8, usize);

/// The work of [`cpb_sign_with_owner_key`], with the private key, the random bytes and the content.
///
/// # Safety
///
/// As [`cpb_sign_with_owner_key`].
#[allow(unsafe_code, reason = "writes the memory the caller passes")]
unsafe fn sign(cipher_suite: u32, given: [Given; 3], output: Output) -> Result<(), Status> {
    check_built()?;
    let [private_key, random, content] = given;
    // The signature is written nowhere that the call also reads, nor over its own length.
    let read = given.map(|(bytes, length)| Span::bytes(bytes, length));
    if !output.is_valid() || outputs_overlap(&output.spans(), &read) {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    let (private_key, random, content) = unsafe {
        (
            given_bytes(Span::NONE, private_key.0, private_key.1)?,
            given_bytes(Span::NONE, random.0, random.1)?,
            given_bytes(Span::NONE, content.0, content.1)?,
        )
    };
    let length = owner_signature_length(cipher_suite)?;
    // SAFETY: the output is valid, and the caller keeps the contract of `# Safety`.
    unsafe { output.give_length(length) };
    if output.capacity < length {
        return Err(Status::BufferTooSmall);
    }
    // SAFETY: the output is valid, and the caller keeps the contract of `# Safety`.
    let signature = unsafe { output.first(length) }.ok_or(Status::Internal)?;
    sign_with_owner_key(cipher_suite, private_key, random, content, signature)
}
