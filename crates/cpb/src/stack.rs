// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Erases the stack that a call used, so that no copy of a secret stays on it.
//!
//! The core keeps its secrets in its own memory and erases them there. The cryptography also works with them on
//! the stack: the compiler puts parts of a key, of the state of a generator or of a private number into the
//! frames of the functions it calls, where no code of the library can reach them afterwards. A call that works
//! with a secret therefore runs its work in a function of its own, and then overwrites with zeros as much of the
//! stack below itself as that work can have used.
//!
//! How much that is depends on the build. Each number here is the deepest stack that
//! `.github/scripts/measure_library.py` computes for such work in that build and a little more, and the same program
//! fails where the work of a call may use more than is erased after it. The erasing takes as much stack as it
//! erases, so each number is less than the stack that the application is told to give (`api.md` 2.7).
//!
//! The registers of the processor are overwritten before the stack, as far as code without assembly can do it:
//! later code would else write parts of secrets from them to the stack again.
//!
//! The erasing is as thorough as a library can make it, not more: it reaches neither what an interrupt or the
//! operating system saved of the registers and the stack, nor the stack above the call, which belongs to the
//! application. A build of another profile than `release` and `microcontroller`, such as one that compiles a crate
//! in several pieces (`codegen-units`), or for a processor that is not measured, may use more stack than the
//! numbers say, and keep what lies deeper.

use zeroize::zeroize_stack;

use crate::codec::{CipherSuite, REGISTERED_SUITES};

#[cfg(test)]
mod unit_depths;
#[cfg(test)]
pub(crate) mod unit_watch;

/// The deepest stack of some work in the builds of the library, in bytes: by the width of a pointer, and by whether
/// the code is made fast or small. Each number is the largest of the processors with that pointer that are measured.
struct Depth {
    narrow_fast: usize,
    narrow_small: usize,
    wide_fast: usize,
    wide_small: usize,
}

/// A [`Depth`] of the four numbers in the order of its fields.
const fn depth(narrow_fast: usize, narrow_small: usize, wide_fast: usize, wide_small: usize) -> Depth {
    Depth { narrow_fast, narrow_small, wide_fast, wide_small }
}

impl Depth {
    /// The number of this build.
    const fn here(&self) -> usize {
        match (size_of::<usize>() < size_of::<u64>(), cfg!(cpb_small_code)) {
            (true, false) => self.narrow_fast,
            (true, true) => self.narrow_small,
            (false, false) => self.wide_fast,
            (false, true) => self.wide_small,
        }
    }
}

/// The [`Depth`] of the work with a cipher suite.
struct Row {
    is_held: bool,
    suite: CipherSuite,
    depth: Depth,
}

/// A [`Row`] of these values; `is_held` tells whether the library holds what the work needs beside the cipher suite.
const fn row(is_held: bool, suite: CipherSuite, depth: Depth) -> Row {
    Row { is_held: is_held && suite.is_built(), suite, depth }
}

/// Whether the library holds the part of the host, and whether its ML-DSA is the one in Rust.
const HOST: bool = cfg!(feature = "host");
const MLDSA_IN_RUST: bool = cfg!(not(cpb_mldsa_backend = "mldsa_native"));

/// The work of a call: on a device that hosts no group, on a host, and with the ML-DSA in Rust, whose numbers also
/// hold for a host. The frames of the ML-DSA in Rust depend on how the compiler puts its functions together, which
/// differs where the whole program is optimized at once: small code takes the numbers of fast code, which are larger.
const CALLS: [Row; 15] = [
    row(true, CipherSuite::P256ChaCha20Poly1305Sha256, depth(19_456, 18_944, 26_112, 27_648)),
    row(true, CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256, depth(52_224, 77_824, 64_512, 82_432)),
    row(true, CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256, depth(51_200, 54_272, 64_512, 64_000)),
    row(true, CipherSuite::MlDsa87MlKem1024Aes256GcmSha384, depth(66_560, 74_240, 78_336, 82_944)),
    row(true, CipherSuite::Gost256Gost512KuznyechikMgmStreebog256, depth(26_112, 24_576, 29_184, 28_160)),
    row(true, CipherSuite::Sm2Sm4GcmSm3, depth(18_432, 18_944, 23_552, 27_136)),
    row(HOST, CipherSuite::P256ChaCha20Poly1305Sha256, depth(33_792, 43_520, 53_248, 64_000)),
    row(HOST, CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256, depth(52_224, 81_920, 66_048, 94_208)),
    row(HOST, CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256, depth(51_712, 57_344, 66_048, 67_072)),
    row(HOST, CipherSuite::MlDsa87MlKem1024Aes256GcmSha384, depth(67_072, 76_800, 79_872, 86_016)),
    row(HOST, CipherSuite::Gost256Gost512KuznyechikMgmStreebog256, depth(39_936, 48_128, 52_736, 59_904)),
    row(HOST, CipherSuite::Sm2Sm4GcmSm3, depth(35_328, 44_544, 49_664, 57_856)),
    row(
        MLDSA_IN_RUST,
        CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
        depth(213_504, 213_504, 218_624, 218_624),
    ),
    row(
        MLDSA_IN_RUST,
        CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
        depth(424_960, 424_960, 424_960, 424_960),
    ),
    row(MLDSA_IN_RUST, CipherSuite::MlDsa87MlKem1024Aes256GcmSha384, depth(433_664, 433_664, 435_712, 435_712)),
];

/// The sealing or the opening of a packet.
const PACKETS: [Row; 6] = [
    row(true, CipherSuite::P256ChaCha20Poly1305Sha256, depth(2_304, 2_304, 4_864, 7_936)),
    row(true, CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256, depth(2_304, 2_304, 4_864, 7_936)),
    row(true, CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256, depth(2_304, 2_304, 4_864, 7_936)),
    row(true, CipherSuite::MlDsa87MlKem1024Aes256GcmSha384, depth(5_888, 5_376, 11_008, 15_104)),
    row(true, CipherSuite::Gost256Gost512KuznyechikMgmStreebog256, depth(4_864, 5_120, 4_864, 5_376)),
    row(true, CipherSuite::Sm2Sm4GcmSm3, depth(2_816, 3_072, 3_072, 3_328)),
];

/// The lending of a part of a message or record that is written.
const LENDINGS: [Row; 6] = [
    row(true, CipherSuite::P256ChaCha20Poly1305Sha256, depth(3_072, 3_584, 5_120, 7_168)),
    row(true, CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256, depth(3_072, 3_584, 5_120, 7_168)),
    row(true, CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256, depth(3_072, 3_584, 5_120, 7_168)),
    row(true, CipherSuite::MlDsa87MlKem1024Aes256GcmSha384, depth(5_632, 5_120, 10_240, 14_336)),
    row(true, CipherSuite::Gost256Gost512KuznyechikMgmStreebog256, depth(3_328, 3_584, 5_120, 6_400)),
    row(true, CipherSuite::Sm2Sm4GcmSm3, depth(3_072, 3_584, 5_120, 6_400)),
];

/// The largest number of `rows` for this build, of those of `suite` if it is given.
const fn deepest(rows: &[Row], suite: Option<CipherSuite>) -> usize {
    let [row, others @ ..] = rows else { return 0 };
    let most = deepest(others, suite);
    let is_asked = match suite {
        Some(suite) => suite.value() == row.suite.value(),
        None => true,
    };
    if is_asked && row.is_held && row.depth.here() > most { row.depth.here() } else { most }
}

/// The work of a call in a library that holds several cipher suites, without the ML-DSA in Rust: the functions that
/// the cipher suites share have larger frames there.
const SEVERAL_SUITES: Depth = depth(68_096, 105_984, 83_968, 115_200);

/// Whether the library holds one of `suites` other than `suite`.
const fn holds_another(suites: &[CipherSuite], suite: CipherSuite) -> bool {
    let [one, others @ ..] = suites else { return false };
    (one.is_built() && one.value() != suite.value()) || holds_another(others, suite)
}

/// The largest number of `rows` for `suite`; for one that the library does not hold, which no call works with, that
/// of those it holds.
const fn deepest_with(rows: &[Row], suite: CipherSuite) -> usize {
    deepest(rows, if suite.is_built() { Some(suite) } else { None })
}

/// How much is erased after the work of a call with `suite`.
const fn erased_after_call(suite: CipherSuite) -> usize {
    let alone = deepest_with(&CALLS, suite);
    let is_beside_another = suite.is_built() && holds_another(&REGISTERED_SUITES, suite);
    if is_beside_another && SEVERAL_SUITES.here() > alone { SEVERAL_SUITES.here() } else { alone }
}

/// Gives `$value`, in which the constant `$one` is the cipher suite that `$suite` is.
macro_rules! of_suite {
    ($suite:expr, $one:ident => $value:expr, [$($name:ident),+]) => {
        match $suite {
            $(CipherSuite::$name => {
                const $one: CipherSuite = CipherSuite::$name;
                $value
            })+
        }
    };
    ($suite:expr, $one:ident => $value:expr) => {
        of_suite!($suite, $one => $value, [
            P256ChaCha20Poly1305Sha256,
            MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
            MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
            MlDsa87MlKem1024Aes256GcmSha384,
            Gost256Gost512KuznyechikMgmStreebog256,
            Sm2Sm4GcmSm3
        ])
    };
}

/// The one of `suites` whose calls use the most of the stack.
pub(crate) fn deepest_of(suites: impl Iterator<Item = CipherSuite>) -> Option<CipherSuite> {
    suites.max_by_key(|suite| of_suite!(*suite, SUITE => const { erased_after_call(SUITE) }))
}

/// What the work of a call left on the stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LeftOnStack {
    /// No secret, or none that it did not erase itself.
    #[default]
    NoSecret,
    /// Secrets may be there.
    Secrets,
}

/// Does `work` in a function of its own, whose stack lies whole below that of its caller.
#[inline(never)]
fn apart<T>(work: impl FnOnce() -> T) -> T {
    work()
}

/// Holds a number for each of some names at once, each in a register of its own as long as there are any. All are
/// `$zero`, which the compiler does not know.
macro_rules! hold_in_registers {
    ($zero:expr, $add:path) => {
        // Processors with 16 registers of a kind, and those with 32.
        #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm"))]
        hold_in_registers!($zero, $add, [
            north east south west spring summer autumn winter red orange yellow green blue violet white black
        ]);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm")))]
        hold_in_registers!($zero, $add, [
            north east south west spring summer autumn winter red orange yellow green blue violet white black one two
            three four five six seven eight nine ten eleven twelve iron copper silver gold
        ]);
    };
    ($zero:expr, $add:path, [$($name:ident)+]) => {{
        $(let mut $name = $zero;)+
        let mut sum = $zero;
        for _ in 0..core::hint::black_box(1_u8) {
            $(
                sum = $add($name, sum);
                $name = sum;
            )+
        }
        core::hint::black_box([$($name),+]);
    }};
}

/// Overwrites the registers that a function need not keep for its caller. The work before it left parts of its secrets
/// there, and later code may write them to the stack: where the value of some bytes does not matter, as in a part of a
/// value that its kind does not use, the compiler takes what a register holds. More numbers are held at once than there
/// are registers.
#[inline(never)]
fn overwrite_registers() {
    let word = core::hint::black_box(0_usize);
    hold_in_registers!(word, usize::wrapping_add);
    // A number read from memory clears the rest of its vector register. A microcontroller is left alone: a task there may be
    // forbidden to use the registers of such numbers, and the library holds no secret in them.
    #[cfg(any(target_feature = "sse2", target_feature = "neon"))]
    {
        let number = core::hint::black_box(0.0_f32);
        hold_in_registers!(number, core::ops::Add::add);
    }
}

/// Does `work` and erases all the stack that the work of a call with `suite` can have used.
#[inline]
pub(crate) fn with_all_erased<T>(suite: CipherSuite, work: impl FnOnce() -> T) -> T {
    let result = apart(work);
    overwrite_registers();
    of_suite!(suite, SUITE => zeroize_stack::<{ erased_after_call(SUITE) }>());
    result
}

/// As [`with_all_erased`], unless `work` says that it left no secret on the stack.
#[inline]
pub(crate) fn with_all_erased_after_secrets<T>(suite: CipherSuite, work: impl FnOnce() -> (T, LeftOnStack)) -> T {
    #[cfg(test)]
    unit_watch::begin();
    let (result, left) = apart(work);
    #[cfg(test)]
    unit_watch::check(left);
    if left == LeftOnStack::Secrets {
        overwrite_registers();
        of_suite!(suite, SUITE => zeroize_stack::<{ erased_after_call(SUITE) }>());
    }
    result
}

/// Does `work`, the sealing or the opening of a packet of `suite`, and erases the stack it can have used.
#[inline]
pub(crate) fn with_packet_work_erased<T>(suite: CipherSuite, work: impl FnOnce() -> T) -> T {
    #[cfg(test)]
    let worked_before = unit_watch::has_worked();
    let result = apart(work);
    overwrite_registers();
    of_suite!(suite, SUITE => zeroize_stack::<{ deepest_with(&PACKETS, SUITE) }>());
    #[cfg(test)]
    unit_watch::set(worked_before);
    result
}

/// Does `work`, the lending of a part of a message or record that is written, and erases the stack it can have used:
/// as much as with any cipher suite of the build, since it is the same code for all of them.
#[inline]
pub(crate) fn with_lending_erased<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(test)]
    let worked_before = unit_watch::has_worked();
    let result = apart(work);
    overwrite_registers();
    zeroize_stack::<{ deepest(&LENDINGS, None) }>();
    #[cfg(test)]
    unit_watch::set(worked_before);
    result
}
