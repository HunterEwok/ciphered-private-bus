// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A stack of the test for one call, and what the call left there.

#![allow(unsafe_code, reason = "runs each call on a stack of the test and reads the memory of the core of the call")]

use core::arch::asm;
use core::cell::RefCell;
use std::collections::HashSet;

use crate::core_api::{CoreHandle, memory_of};

/// Bytes of the stack of the test: more than any build uses.
const STACK_LENGTH: usize = 2 << 20;
/// The alignment of the stack at a call.
const STACK_ALIGNMENT: usize = 16;
/// What the stack holds before a call.
const UNUSED: u8 = 0xA5;
/// The most bytes that the erasing itself leaves below what it erased: a return address and saved registers.
const MOST_BELOW: usize = 128;
/// The bytes of a secret that are looked for at once.
const PIECE_LENGTH: usize = 12;
pub(super) type Piece = [u8; PIECE_LENGTH];
/// How many bytes of a piece differ from one another, at the least: fewer are found by chance.
const MIN_DISTINCT: usize = 10;
/// A piece that holds so many bytes of something public is public.
const PUBLIC_LENGTH: usize = 8;

/// A part of the stack, aligned as a call wants it.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Aligned([u8; STACK_ALIGNMENT]);

/// What a call left on the stack.
#[derive(Debug)]
pub(super) struct Left {
    /// The longest run of zeros.
    pub(super) zeros: Zeros,
    /// The pieces that are not found by chance.
    pieces: HashSet<Piece>,
}

/// The longest run of zeros in what a call used: how many bytes the call used above it, its length, and how many it
/// used below it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Zeros {
    above: usize,
    length: usize,
    below: usize,
}

impl Zeros {
    /// The longest run in `used`, which goes from the lowest byte up to the top of the stack.
    fn longest_in(used: &[u8]) -> Self {
        let (mut longest, mut below) = (Self::default(), 0_usize);
        for run in used.chunk_by(|byte, next| (*byte == 0) == (*next == 0)) {
            let end = below.saturating_add(run.len());
            if run.first() == Some(&0) && run.len() > longest.length {
                longest = Self { above: used.len().saturating_sub(end), length: run.len(), below };
            }
            below = end;
        }
        longest
    }
}

impl Left {
    /// What a call left that used `used`.
    fn of_used(used: &[u8]) -> Self {
        let pieces = used.array_windows().filter(|piece| is_telling(piece)).copied().collect();
        Self { zeros: Zeros::longest_in(used), pieces }
    }

    /// Whether the work of the call left nothing but zeros: they reach as deep as the call went, and above them
    /// are only the functions between the application and the work.
    pub(super) fn is_erased(&self) -> bool {
        self.zeros.below <= MOST_BELOW && self.zeros.above < self.zeros.length
    }

    /// Keeps the pieces that `held`, memory of a core, holds too.
    fn keep_held(&mut self, held: &[&[u8]]) {
        if !self.pieces.is_empty() {
            let held = held.iter().flat_map(|held| held.array_windows());
            self.pieces = held.filter(|piece| !piece.contains(&0) && self.pieces.contains(*piece)).copied().collect();
        }
    }

    /// The pieces of what the core held that the call left.
    pub(super) fn held_pieces(&self) -> impl Iterator<Item = Piece> {
        self.pieces.iter().copied()
    }
}

/// The `pieces` with nothing `public` in them.
pub(super) fn secrets(pieces: &HashSet<Piece>, public: &[Vec<u8>]) -> Vec<Piece> {
    let public: HashSet<&[u8]> = public.iter().flat_map(|bytes| bytes.windows(PUBLIC_LENGTH)).collect();
    let is_public = |piece: &&Piece| piece.windows(PUBLIC_LENGTH).any(|part| public.contains(part));
    pieces.iter().filter(|piece| !is_public(piece)).copied().collect()
}

/// Whether the bytes of `piece` are not found by chance, as those of a number, a length or an address are: these all
/// hold zeros.
fn is_telling(piece: &Piece) -> bool {
    !piece.contains(&0) && piece.iter().collect::<HashSet<_>>().len() >= MIN_DISTINCT
}

/// What a test saw while it watched.
#[derive(Debug, Default)]
pub(super) struct Seen {
    /// What each call into a core left.
    pub(super) left: Vec<Left>,
    /// What the devices sent, and the records that hold no secret.
    pub(super) public: Vec<Vec<u8>>,
}

std::thread_local! {
    /// What the test has seen since it began to watch; `None` while it does not.
    static SEEN: RefCell<Option<Seen>> = const { RefCell::new(None) };
}

/// Names `bytes` public: a device sent them, or they are of a record that holds no secret. `offset` is their place in
/// the message or record; where it is not 0, they follow the bytes named last.
pub(crate) fn make_public(offset: u64, bytes: &[u8]) {
    SEEN.with_borrow_mut(|seen| {
        let Some(Seen { public, .. }) = seen else { return };
        match public.last_mut() {
            Some(begun) if offset > 0 => begun.extend_from_slice(bytes),
            _ => public.push(bytes.to_vec()),
        }
    });
}

/// Calls `work` on the stack of the test.
extern "C" fn enter<W: FnMut()>(work: *mut W) {
    // SAFETY: `enter_on` gives a live closure, which nothing else uses.
    unsafe { (*work)() };
}

/// Calls `work` with the stack pointer at the end of `stack`.
fn enter_on<W: FnMut()>(stack: &mut [Aligned], work: &mut W) {
    let top = stack.as_mut_ptr_range().end;
    let function: extern "C" fn(*mut W) = enter::<W>;
    // SAFETY: the function gets its argument in `rdi` and runs on the memory of `stack`, which is aligned, long enough
    // and used by nothing else. The stack pointer is as before after it: every function preserves `r12`. A panic in
    // the function ends the process.
    unsafe {
        asm!(
            "mov r12, rsp",
            "mov rsp, {top}",
            "call {function}",
            "mov rsp, r12",
            top = in(reg) top,
            function = in(reg) function,
            in("rdi") core::ptr::from_mut(work),
            out("r12") _,
            clobber_abi("C"),
        );
    }
}

/// Does `work` on a stack of the test; what it left there.
pub(super) fn on_own_stack<T>(work: impl FnOnce() -> T) -> (T, Left) {
    let mut stack = vec![Aligned([UNUSED; STACK_ALIGNMENT]); STACK_LENGTH / STACK_ALIGNMENT];
    let (mut work, mut answer) = (Some(work), None);
    enter_on(&mut stack, &mut || answer = work.take().map(|work| work()));
    let unused = stack.iter().take_while(|part| part.0 == [UNUSED; STACK_ALIGNMENT]).count();
    let used: Vec<u8> = stack[unused..].iter().flat_map(|part| part.0).skip_while(|byte| *byte == UNUSED).collect();
    (answer.unwrap(), Left::of_used(&used))
}

/// A copy of the memory of `core`.
fn memory(core: *const CoreHandle) -> Vec<u8> {
    // SAFETY: a live core of the test, which wrote all of its memory before it gave it.
    unsafe { core::slice::from_raw_parts(core.cast::<u8>(), memory_of(core).length).to_vec() }
}

/// Does `work`, a call into `core`, on a stack of the test while it watches, and keeps what it left.
pub(crate) fn watched<T>(core: *const CoreHandle, work: impl FnOnce() -> T) -> T {
    if !SEEN.with_borrow(Option::is_some) {
        return work();
    }
    let before = memory(core);
    let (answer, mut left) = on_own_stack(work);
    left.keep_held(&[&before, &memory(core)]);
    SEEN.with_borrow_mut(|seen| seen.as_mut().unwrap().left.push(left));
    answer
}

/// Does `work`; what was seen meanwhile.
pub(super) fn watch<T>(work: impl FnOnce() -> T) -> (T, Seen) {
    SEEN.set(Some(Seen::default()));
    let answer = work();
    (answer, SEEN.take().unwrap())
}

#[test]
fn a_copy_on_the_stack_is_seen_and_an_erased_one_is_not() {
    let secret: [u8; 32] = core::array::from_fn(|place| u8::try_from(place).unwrap() ^ UNUSED);
    let pieces = |erases: bool| -> HashSet<Piece> {
        let ((), mut left) = on_own_stack(|| {
            let mut copy = core::hint::black_box(secret);
            if erases {
                cpb::device::erase(&mut copy);
            }
            core::hint::black_box(&copy);
        });
        left.keep_held(&[&secret]);
        left.held_pieces().collect()
    };
    assert!(!secrets(&pieces(false), &[]).is_empty());
    assert!(secrets(&pieces(false), &[secret.to_vec()]).is_empty());
    assert!(pieces(true).is_empty());
}
