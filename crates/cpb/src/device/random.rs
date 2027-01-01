// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The random seed and the generator of each startup: an RBG1 construction of NIST SP 800-90C
//! (`api.md` 2.5, format 15).
//!
//! - The **persistent generator** is the `HMAC_DRBG` whose working state the record
//!   `CPB_RECORD_BOOT_COUNT_AND_SEED` keeps from one startup to the next. A core without that
//!   record makes it from the first [`MIN_ENTROPY_LENGTH`] bytes of the application, its entropy
//!   input (SP 800-90A, Section 10.1.2.3; the nonce is part of those bytes, SP 800-90A,
//!   Section 8.6.7).
//! - Until the seed of this startup is made, the bytes of the application wait in a pool: an
//!   `HMAC_DRBG` made from the first [`MIN_ENTROPY_LENGTH`] of them, which takes each later part as
//!   the additional input of a `Generate` that returns no bits; fewer bytes wait as they are. A
//!   core without a record takes the pool as its persistent generator; a core with one takes the
//!   bytes that wait, or [`MIN_ENTROPY_LENGTH`] bytes of the pool, as the additional input of the
//!   `Generate` that makes the seed of this startup. Every byte the application gives so goes into
//!   that seed.
//! - The **seed of this startup** is [`MIN_ENTROPY_LENGTH`] bytes of the persistent generator, the
//!   entropy input of the **generator of this startup**, from which the core takes every key and
//!   random value. Later bytes of the application go to it as the additional input of a
//!   `Generate` that returns no bits. Until its record is confirmed they wait in the pool too: if
//!   the record cannot be written, this generator is erased with all it took, and the next seed is
//!   made with those bytes.
//! - The core queues the new working state of the persistent generator as the record, and the
//!   generator of this startup gives nothing before the application confirms a record that holds
//!   it (SP 800-90C, Section 4.3.1, item 9): until then a value asked of it gives
//!   `CPB_STATUS_SEED_NOT_STORED`.

use core::ffi::CStr;

use zeroize::{Zeroize, Zeroizing};

use super::failure::{Failure, SECTION_RANDOMNESS};
use crate::crypto::CryptoError;
use crate::crypto::drbg::HmacDrbg;
use crate::status::Status;

/// `CPB_MIN_ENTROPY_LENGTH`: bytes of a random source from which a core without a random seed
/// makes its first one, 3s/2 for the security strength s of 256 bits (SP 800-90C, Section 2.6,
/// item 11).
pub const MIN_ENTROPY_LENGTH: usize = 48;

/// Where the application's bytes wait before the seed of this startup is made.
#[derive(Default)]
enum Pool {
    /// Fewer than [`MIN_ENTROPY_LENGTH`] bytes, as they came.
    #[default]
    Gathering,
    /// A generator made from the first [`MIN_ENTROPY_LENGTH`] bytes, with every later part taken in.
    Generator(HmacDrbg),
}

/// The state of the generator of this startup.
enum Startup {
    /// No seed of this startup yet.
    None,
    /// Made, with its number among the seeds of this object, and not yet stored.
    Made { generator: HmacDrbg, seed_number: u32 },
    /// Stored: it gives keys and random values.
    Stored(HmacDrbg),
}

/// What keeps a value from being made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotReady {
    /// No random seed and fewer than [`MIN_ENTROPY_LENGTH`] bytes of the application:
    /// `CPB_STATUS_NEEDS_ENTROPY`.
    NeedsEntropy,
    /// The seed of this startup is made but not yet stored: `CPB_STATUS_SEED_NOT_STORED`.
    SeedNotStored,
    /// No seed of this startup yet: the core makes it and queues its record first.
    NoStartupSeed,
    /// The persistent generator has served its last request (SP 800-90A, Section 9.3.1):
    /// `CPB_STATUS_NUMBER_EXHAUSTED`.
    Exhausted,
}

impl NotReady {
    /// The failure of a call that needed the value, found at `source_location`: its status is that of what
    /// keeps the value from being made (`api.md` 2.5). A call that finds no seed of this startup has made it
    /// and queued its record before, so the value waits for that record as for one made earlier.
    pub(crate) const fn failure(self, source_location: &'static CStr) -> Failure {
        let status = match self {
            Self::NeedsEntropy => Status::NeedsEntropy,
            Self::SeedNotStored | Self::NoStartupSeed => Status::SeedNotStored,
            Self::Exhausted => Status::NumberExhausted,
        };
        Failure::new(status, SECTION_RANDOMNESS, source_location)
    }
}

/// The random seed, the pool of the application's bytes, and the generator of this startup.
pub(crate) struct RandomSource {
    persistent: Option<HmacDrbg>,
    gathered: Zeroizing<[u8; MIN_ENTROPY_LENGTH]>,
    gathered_length: usize,
    pool: Pool,
    startup: Startup,
    made_seeds: u32,
}

impl core::fmt::Debug for RandomSource {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RandomSource")
    }
}

// Every field erases itself when dropped: the generators (`HmacDrbg`) and the waiting bytes
// (`Zeroizing`).
impl zeroize::ZeroizeOnDrop for RandomSource {}

impl Default for RandomSource {
    fn default() -> Self {
        Self::new()
    }
}

impl RandomSource {
    /// No random seed, no bytes of the application.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            persistent: None,
            gathered: Zeroizing::new([0; MIN_ENTROPY_LENGTH]),
            gathered_length: 0,
            pool: Pool::Gathering,
            startup: Startup::None,
            made_seeds: 0,
        }
    }

    /// Whether the seed of this startup is made, stored or not.
    #[must_use]
    pub(crate) const fn startup_seed_made(&self) -> bool {
        !matches!(self.startup, Startup::None)
    }

    /// Whether the seed of this startup is made or can be.
    ///
    /// # Errors
    ///
    /// [`NotReady::NeedsEntropy`], as [`Self::make_startup_seed`] would give.
    pub(crate) const fn check_startup_seed(&self) -> Result<(), NotReady> {
        if !self.startup_seed_made() && self.persistent.is_none() && matches!(self.pool, Pool::Gathering) {
            return Err(NotReady::NeedsEntropy);
        }
        Ok(())
    }

    /// The number of the latest seed of this startup made, 0 before the first: a record written
    /// now holds the working state after it.
    #[must_use]
    pub(crate) const fn latest_seed(&self) -> u32 {
        self.made_seeds
    }

    /// Takes the persistent generator of a loaded record.
    pub(crate) fn load(&mut self, persistent: HmacDrbg) {
        self.persistent = Some(persistent);
    }

    /// The persistent generator, to write its working state into a record.
    #[must_use]
    pub(crate) const fn persistent(&self) -> Option<&HmacDrbg> {
        self.persistent.as_ref()
    }

    /// Takes bytes of the application's random source (`cpb_core_add_entropy`).
    ///
    /// # Errors
    ///
    /// [`NotReady::Exhausted`] if a generator has served its last request.
    pub(crate) fn add_entropy(&mut self, bytes: &[u8]) -> Result<(), NotReady> {
        match &mut self.startup {
            Startup::Stored(generator) => return take_in(generator, bytes),
            // The bytes wait for the next seed too: this one is not stored yet, and may never be.
            Startup::Made { generator, .. } => take_in(generator, bytes)?,
            Startup::None => {}
        }
        if let Pool::Generator(pool) = &mut self.pool {
            return take_in(pool, bytes);
        }
        let room = MIN_ENTROPY_LENGTH.saturating_sub(self.gathered_length);
        let (first, rest) = bytes.split_at(room.min(bytes.len()));
        let end = self.gathered_length.saturating_add(first.len());
        if let Some(target) = self.gathered.get_mut(self.gathered_length..end) {
            target.copy_from_slice(first);
            self.gathered_length = end;
        }
        if self.gathered_length == MIN_ENTROPY_LENGTH {
            let mut pool = HmacDrbg::instantiate(self.gathered.as_slice(), &[], &[]);
            self.gathered.zeroize();
            self.gathered_length = 0;
            take_in(&mut pool, rest)?;
            self.pool = Pool::Generator(pool);
        }
        Ok(())
    }

    /// Makes the seed of this startup and the generator of this startup, and returns the number
    /// of that seed, which the record of the new working state carries.
    ///
    /// # Errors
    ///
    /// [`NotReady::NeedsEntropy`] without a random seed and with fewer than
    /// [`MIN_ENTROPY_LENGTH`] bytes; [`NotReady::Exhausted`] if the persistent generator has
    /// served its last request. Nothing changes then.
    pub(crate) fn make_startup_seed(&mut self) -> Result<u32, NotReady> {
        let seed_number = self.made_seeds.checked_add(1).ok_or(NotReady::Exhausted)?;
        let mut additional = Zeroizing::new([0; MIN_ENTROPY_LENGTH]);
        let additional_length = match (&mut self.persistent, &mut self.pool) {
            (None, Pool::Gathering) => return Err(NotReady::NeedsEntropy),
            (None, Pool::Generator(_)) => 0,
            (Some(_), Pool::Gathering) => {
                let waiting = self.gathered.get(..self.gathered_length).unwrap_or(&[]);
                additional.get_mut(..waiting.len()).ok_or(NotReady::Exhausted)?.copy_from_slice(waiting);
                waiting.len()
            }
            (Some(_), Pool::Generator(pool)) => {
                pool.generate(additional.as_mut_slice(), &[]).map_err(exhausted)?;
                MIN_ENTROPY_LENGTH
            }
        };
        if self.persistent.is_none()
            && let Pool::Generator(pool) = core::mem::take(&mut self.pool)
        {
            self.persistent = Some(pool);
        }
        let persistent = self.persistent.as_mut().ok_or(NotReady::NeedsEntropy)?;
        let mut seed = Zeroizing::new([0; MIN_ENTROPY_LENGTH]);
        persistent
            .generate(seed.as_mut_slice(), additional.get(..additional_length).unwrap_or(&[]))
            .map_err(exhausted)?;
        self.erase_waiting_bytes();
        self.startup = Startup::Made { generator: HmacDrbg::instantiate(seed.as_slice(), &[], &[]), seed_number };
        self.made_seeds = seed_number;
        Ok(seed_number)
    }

    /// The record that holds the working state after the seed numbered `seed_number` is stored:
    /// that generator of this startup gives values from now on. It took the bytes that wait too, and no
    /// other seed of this startup follows: they are erased.
    pub(crate) fn seed_stored(&mut self, seed_number: u32) {
        if matches!(&self.startup, Startup::Made { seed_number: made, .. } if *made == seed_number)
            && let Startup::Made { generator, .. } = core::mem::replace(&mut self.startup, Startup::None)
        {
            self.startup = Startup::Stored(generator);
            self.erase_waiting_bytes();
        }
    }

    /// Erases the bytes of the application that wait for a seed.
    fn erase_waiting_bytes(&mut self) {
        self.pool = Pool::Gathering;
        self.gathered.zeroize();
        self.gathered_length = 0;
    }

    /// The record of the seed numbered `seed_number` could not be written: if that seed is not yet
    /// stored, the generator made from it is erased and gives nothing, and the next need makes a
    /// new seed (`api.md` 5.2), with the bytes the application gave meanwhile.
    pub(crate) fn seed_not_stored(&mut self, seed_number: u32) {
        if matches!(&self.startup, Startup::Made { seed_number: made, .. } if *made == seed_number) {
            self.startup = Startup::None;
        }
    }

    /// Whether the generator of this startup gives bytes: its seed is stored.
    #[must_use]
    pub(crate) const fn can_fill(&self) -> bool {
        matches!(self.startup, Startup::Stored(_))
    }

    /// Fills `out` from the generator of this startup.
    ///
    /// # Errors
    ///
    /// [`NotReady::NoStartupSeed`] before the seed of this startup is made,
    /// [`NotReady::SeedNotStored`] before its record is confirmed, [`NotReady::Exhausted`] if the
    /// generator has served its last request.
    pub(crate) fn fill(&mut self, out: &mut [u8]) -> Result<(), NotReady> {
        match &mut self.startup {
            Startup::None => Err(NotReady::NoStartupSeed),
            Startup::Made { .. } => Err(NotReady::SeedNotStored),
            Startup::Stored(generator) => generator.generate(out, &[]).map_err(exhausted),
        }
    }

    /// Erases every generator and every byte that waits (`api.md` 3.4).
    pub(crate) fn erase(&mut self) {
        *self = Self::new();
    }

    /// Whether the source holds nothing: no generator, no byte of the application, no seed made.
    /// Only the tests of the core, which need a cipher suite, ask.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005",
            feature = "suite-0x0006"
        )
    ))]
    pub(super) fn holds_nothing(&self) -> bool {
        self.persistent.is_none()
            && self.gathered_length == 0
            && self.gathered.iter().all(|byte| *byte == 0)
            && matches!(self.pool, Pool::Gathering)
            && matches!(self.startup, Startup::None)
            && self.made_seeds == 0
    }

    /// Leaves the generator of this startup, whose seed is stored, `requests` requests before its last
    /// (SP 800-90A, Section 9.3.1). Only the tests of the core, which need a cipher suite, ask.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005",
            feature = "suite-0x0006"
        )
    ))]
    pub(super) fn leave_requests_for_tests(&mut self, requests: u64) {
        if let Startup::Stored(generator) = &mut self.startup {
            let (value, key, _) = generator.state();
            let served = crate::crypto::drbg::RESEED_INTERVAL.saturating_sub(requests).saturating_add(1);
            *generator = HmacDrbg::from_state(*value, *key, served);
        }
    }
}

/// Takes `bytes` into `generator` as the additional input of a `Generate` that returns no bits.
fn take_in(generator: &mut HmacDrbg, bytes: &[u8]) -> Result<(), NotReady> {
    if bytes.is_empty() {
        return Ok(());
    }
    generator.generate(&mut [], bytes).map_err(exhausted)
}

/// Every error of the generator here is the end of its requests: the requests are never longer
/// than the generator gives.
const fn exhausted(_error: CryptoError) -> NotReady {
    NotReady::Exhausted
}
