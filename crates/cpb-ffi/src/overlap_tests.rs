// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Calls whose output is given the memory of another pointer of the same call: each is refused, and
//! nothing is written.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use cpb::codec::{CipherSuite, REGISTERED_SUITES};
use cpb::crypto::suite_crypto;
use cpb::status::Status;

/// The byte that fills the memory of a test before a call.
pub(crate) const FILL: u8 = 0xA5;
/// The words of the memory of a test: more bytes than any key, signature or structure has.
const WORDS: usize = 4_096;
/// Where in the memory of a test a second thing lies, in words: past the first one, whatever it is.
pub(crate) const APART: usize = WORDS / 2;

/// Memory of a test that it gives a call more than once. It is made of words, so that a length or
/// a structure lies in it at its alignment.
pub(crate) struct Shared {
    words: Vec<u64>,
    before: Vec<u64>,
}

impl Shared {
    /// Memory filled with [`FILL`], with `start` in its first bytes.
    pub(crate) fn starting_with(start: &[u8]) -> Self {
        let mut words = vec![u64::from_ne_bytes([FILL; size_of::<u64>()]); WORDS];
        // SAFETY: the bytes of the words, written through the one pointer to them.
        unsafe { words.as_mut_ptr().cast::<u8>().copy_from_nonoverlapping(start.as_ptr(), start.len()) };
        Self { before: words.clone(), words }
    }

    /// Memory filled with [`FILL`].
    pub(crate) fn new() -> Self {
        Self::starting_with(&[])
    }

    /// Takes the memory as it is now for what it was made as: a test wrote into it what a call reads.
    pub(crate) fn keep(&mut self) {
        self.before.clone_from(&self.words);
    }

    /// The place of word `word`, for a value of any type that is aligned as a word is or less.
    pub(crate) fn at<T>(&mut self, word: usize) -> *mut T {
        const { assert!(align_of::<T>() <= align_of::<u64>(), "a word is aligned for the value") };
        assert!(word < self.words.len());
        // SAFETY: inside the memory.
        unsafe { self.words.as_mut_ptr().add(word).cast() }
    }

    /// The bytes from word `word` to the end.
    pub(crate) fn length_from(&self, word: usize) -> usize {
        self.words.len().checked_sub(word).unwrap().checked_mul(size_of::<u64>()).unwrap()
    }

    /// Whether every byte is as it was made.
    pub(crate) fn is_unchanged(&self) -> bool {
        self.words == self.before
    }
}

/// The first suite of this build.
pub(crate) fn suite() -> CipherSuite {
    REGISTERED_SUITES.into_iter().find(|suite| suite_crypto(*suite).is_some()).unwrap()
}

/// A status as the interface gives it.
#[track_caller]
pub(crate) fn status_of(value: u32) -> Status {
    Status::from_value(value).unwrap()
}

#[cfg(feature = "key-in-library")]
mod owner_keys {
    use cpb::device::random::MIN_ENTROPY_LENGTH;
    use cpb::status::Status;

    use super::{APART, Shared, status_of, suite};
    use crate::owner_key_api::{cpb_make_owner_key_pair, cpb_make_owner_key_pair_from_seed, cpb_sign_with_owner_key};
    use crate::{SuiteLengths, cpb_get_suite_lengths};

    /// The byte of a seed that is a private key in every suite.
    const SEED_BYTE: u8 = 0x21;
    /// Content to sign.
    const CONTENT: &[u8] = b"the content of a request";
    /// More bytes than any key or signature of the suites has.
    const ROOM: usize = 20_000;

    /// The number of the suite of the tests.
    fn number() -> u32 {
        u32::from(suite().value())
    }

    /// A seed of the suite of the tests.
    fn seed() -> Vec<u8> {
        let mut lengths =
            SuiteLengths { struct_size: u32::try_from(size_of::<SuiteLengths>()).unwrap(), ..Default::default() };
        // SAFETY: a structure of the test of the size it states.
        let status = unsafe { cpb_get_suite_lengths(number(), &raw mut lengths) };
        assert_eq!(status_of(status), Status::Ok);
        vec![SEED_BYTE; usize::try_from(lengths.owner_key_seed).unwrap()]
    }

    /// The private key of [`seed`].
    fn private_key() -> Vec<u8> {
        let seed = seed();
        let (mut private, mut public) = (vec![0; ROOM], vec![0; ROOM]);
        let mut lengths = [0_usize; 2];
        let [private_length, public_length] = &mut lengths;
        // SAFETY: every pointer is of memory of the test, as long as the lengths beside it say.
        let status = unsafe {
            cpb_make_owner_key_pair_from_seed(
                number(),
                seed.as_ptr(),
                seed.len(),
                private.as_mut_ptr(),
                ROOM,
                private_length,
                public.as_mut_ptr(),
                ROOM,
                public_length,
            )
        };
        assert_eq!(status_of(status), Status::Ok);
        private.truncate(lengths[0]);
        private
    }

    /// What a signature is made from, or what it goes to, that a test puts in memory given twice.
    #[derive(Clone, Copy, Debug)]
    enum Part {
        PrivateKey,
        Random,
        Content,
        Length,
    }

    #[test]
    fn a_signature_is_not_written_over_what_it_is_made_from_nor_over_its_length() {
        let private = private_key();
        let random = [SEED_BYTE; MIN_ENTROPY_LENGTH];
        for part in [Part::PrivateKey, Part::Random, Part::Content, Part::Length] {
            // The part lies in the memory given for the signature.
            let within: &[u8] = match part {
                Part::PrivateKey => &private,
                Part::Random => &random,
                Part::Content => CONTENT,
                Part::Length => &[],
            };
            let mut shared = Shared::starting_with(within);
            let mut length = usize::MAX;
            let start = shared.at::<u8>(0);
            let place = |own: &[u8], this: bool| if this { start.cast_const() } else { own.as_ptr() };
            let length_place = if matches!(part, Part::Length) { start.cast() } else { &raw mut length };
            // SAFETY: every pointer is of memory of the test, as long as the lengths beside it say.
            let status = unsafe {
                cpb_sign_with_owner_key(
                    number(),
                    place(&private, matches!(part, Part::PrivateKey)),
                    private.len(),
                    place(&random, matches!(part, Part::Random)),
                    random.len(),
                    place(CONTENT, matches!(part, Part::Content)),
                    CONTENT.len(),
                    start,
                    shared.length_from(0),
                    length_place,
                )
            };
            assert_eq!(status_of(status), Status::InvalidArgument, "{part:?}");
            assert!(shared.is_unchanged() && length == usize::MAX, "{part:?}");
        }
    }

    /// A function of the header that makes a key pair from bytes: random ones, or a seed.
    type Maker =
        unsafe extern "C" fn(u32, *const u8, usize, *mut u8, usize, *mut usize, *mut u8, usize, *mut usize) -> u32;

    /// The memory a call that makes a key pair is given twice.
    #[derive(Clone, Copy, Debug)]
    enum Twice {
        /// One buffer for both keys.
        BothKeys,
        /// The bytes the pair is made from, in the buffer of the private key or of the public key.
        GivenInPrivate,
        GivenInPublic,
        /// One length for both keys.
        BothLengths,
        /// The length of a key in the buffer of the other.
        LengthInPublic,
    }

    #[test]
    fn a_key_pair_is_not_written_where_another_pointer_of_the_call_points() {
        let random = [SEED_BYTE; MIN_ENTROPY_LENGTH];
        let seed = seed();
        let makers: [(Maker, &[u8]); 2] =
            [(cpb_make_owner_key_pair, &random), (cpb_make_owner_key_pair_from_seed, &seed)];
        for (maker, given) in makers {
            for twice in [
                Twice::BothKeys,
                Twice::GivenInPrivate,
                Twice::GivenInPublic,
                Twice::BothLengths,
                Twice::LengthInPublic,
            ] {
                let mut shared = Shared::starting_with(given);
                let mut lengths = [usize::MAX; 2];
                let [private_length, public_length] = &mut lengths;
                let (private_length, public_length) = (&raw mut *private_length, &raw mut *public_length);
                let (start, apart) = (shared.at::<u8>(0), shared.at::<usize>(APART));
                let room = shared.length_from(APART);
                let (mut private, mut public) = (vec![0; ROOM], vec![0; ROOM]);
                let own = (given.as_ptr(), private.as_mut_ptr(), ROOM, private_length, public.as_mut_ptr(), ROOM);
                let (from, private_key, private_room, private_length, public_key, public_room, public_length) =
                    match twice {
                        Twice::BothKeys => (own.0, start, room, own.3, start, room, public_length),
                        Twice::GivenInPrivate => (start.cast_const(), start, room, own.3, own.4, own.5, public_length),
                        Twice::GivenInPublic => (start.cast_const(), own.1, own.2, own.3, start, room, public_length),
                        Twice::BothLengths => (own.0, own.1, own.2, own.3, own.4, own.5, own.3),
                        Twice::LengthInPublic => {
                            (own.0, own.1, own.2, apart.cast(), start, shared.length_from(0), public_length)
                        }
                    };
                // SAFETY: every pointer is of memory of the test, as long as the lengths beside it say.
                let status = unsafe {
                    maker(
                        number(),
                        from,
                        given.len(),
                        private_key,
                        private_room,
                        private_length,
                        public_key,
                        public_room,
                        public_length,
                    )
                };
                assert_eq!(status_of(status), Status::InvalidArgument, "{twice:?}");
                assert!(shared.is_unchanged() && lengths == [usize::MAX; 2], "{twice:?}");
                assert!(private.iter().chain(&public).all(|byte| *byte == 0), "{twice:?}");
            }
        }
    }
}
