// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The set of line indexes of one group state, in the one of its three forms the set takes
//! (format 5, "Line set").

use super::error::{DecodeError, EncodeError, EncodeProblem, Place};
#[cfg(test)]
use super::list::Element;
use super::list::{LengthWidth, read_opaque_list, write_opaque_list};
use super::numbers::{LineIndex, MAX_LINE_LIST_ENTRIES, MAX_LINE_RUNS, MAX_MEMBERS};
use super::reader::Reader;
#[cfg(test)]
use super::suite::CipherSuite;
use super::writer::{CountingSink, Sink, put_u16};

const LIST_PLACE: Place = Place::new("LineSet", "list", "5");
const RUNS_PLACE: Place = Place::new("LineSet", "runs", "5");
const BITMAP_PLACE: Place = Place::new("LineSet", "bitmap", "5");
const FORM_PLACE: Place = Place::new("LineSet", "form", "5");

/// Bytes of one `LineIndex`.
const LINE_INDEX_BYTES: usize = 2;
/// Bytes of one `LineRun`: `first` and `count`.
const LINE_RUN_BYTES: usize = 4;
/// The fields of a line set: `list`, `runs` and `bitmap` (format 5).
const LINE_SET_FIELDS: usize = 3;
/// Bytes of the length of each field of a line set.
const TWO_BYTE_LENGTH: usize = 2;
/// Bits in a byte of the bitmap.
const BITS_PER_BYTE: usize = 8;
/// The bit of line 0 in the first byte: the most significant bit comes first (format 5).
const FIRST_BIT_OF_BYTE: u8 = 0x80;
/// The longest bitmap: `ceil(max_members / 8)` bytes (format 13.1).
pub(crate) const MAX_BITMAP_BYTES: usize = 8192;
/// Each form costs this many bytes for each index in `list` (format 5: `2k`).
const LIST_BYTES_PER_INDEX: usize = 2;
/// Each form costs this many bytes for each run in `runs` (format 5: `4r`).
const RUNS_BYTES_PER_RUN: usize = 4;

/// `LineRun` (format 5): a run of consecutive line indexes in the `runs` form of a line set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub(crate) struct LineRun {
    /// `first`: the first index of the run.
    pub(crate) first: u16,
    /// `count`: the number of indexes; a line set holds no run of zero.
    pub(crate) count: u16,
}

#[cfg(test)]
const RUN_FIRST_PLACE: Place = Place::new("LineRun", "first", "5");
#[cfg(test)]
const RUN_COUNT_PLACE: Place = Place::new("LineRun", "count", "5");

#[cfg(test)]
impl<'a> Element<'a> for LineRun {
    fn read(reader: &mut Reader<'a>, _suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { first: reader.u16(RUN_FIRST_PLACE)?, count: reader.u16(RUN_COUNT_PLACE)? })
    }

    fn write(&self, _suite: CipherSuite, sink: &mut dyn Sink) -> Result<(), EncodeError> {
        put_u16(sink, self.first, RUN_FIRST_PLACE)?;
        put_u16(sink, self.count, RUN_COUNT_PLACE)
    }
}

/// The form in which a line set is written (format 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineSetForm {
    /// `list`: the indexes in increasing order. Also the form of the empty set.
    List,
    /// `runs`: each run as its first index and its number of indexes.
    Runs,
    /// `bitmap`: one bit per line.
    Bitmap,
}

/// The size of a line set: how many indexes and how many runs it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LineSetShape {
    /// `k`: the number of indexes.
    pub(crate) indexes: usize,
    /// `r`: the number of runs, the longest sequences of consecutive indexes.
    pub(crate) runs: usize,
}

impl LineSetShape {
    /// The form the set takes in a group state of `line_count` lines (format 5).
    #[must_use]
    pub(crate) fn form(self, line_count: u16) -> LineSetForm {
        let bitmap_bytes = bitmap_length(line_count);
        let list_cost = self.indexes.saturating_mul(LIST_BYTES_PER_INDEX);
        let runs_cost = self.runs.saturating_mul(RUNS_BYTES_PER_RUN);
        if list_cost <= runs_cost && list_cost <= bitmap_bytes {
            LineSetForm::List
        } else if runs_cost < bitmap_bytes {
            LineSetForm::Runs
        } else {
            LineSetForm::Bitmap
        }
    }
}

/// The bit of a bitmap after that of the last line index: no group state has a line there (format 2.4, 5).
const BIT_AFTER_LAST_LINE: u16 = MAX_MEMBERS;

/// The number of indexes and of runs of consecutive indexes among `indexes`, given in increasing
/// order.
fn runs_of(indexes: impl Iterator<Item = LineIndex>) -> LineSetShape {
    let mut shape = LineSetShape { indexes: 0, runs: 0 };
    let mut previous: Option<LineIndex> = None;
    for index in indexes {
        if previous.and_then(LineIndex::next) != Some(index) {
            shape.runs = shape.runs.saturating_add(1);
        }
        shape.indexes = shape.indexes.saturating_add(1);
        previous = Some(index);
    }
    shape
}

/// `b = ceil(line_count / 8)`: the length of the bitmap of a group state.
#[must_use]
pub(crate) fn bitmap_length(line_count: u16) -> usize {
    usize::from(line_count).div_ceil(BITS_PER_BYTE)
}

/// A line set as read: the bytes of the one of its three fields that is not empty.
///
/// Reading checks what does not depend on the group state: whole elements, the maxima, at most
/// one field not empty, indexes in increasing order without repetition, and runs that are in
/// increasing order, not empty and not adjacent. [`LineSet::shape`] checks the rest against
/// the `line_count` of the group state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LineSet<'a> {
    /// The field that holds the set; `list` for the empty set.
    form: LineSetForm,
    /// The bytes of that field.
    bytes: &'a [u8],
}

impl<'a> LineSet<'a> {
    /// The empty set: all three fields empty.
    pub(crate) const EMPTY: LineSet<'static> = LineSet { form: LineSetForm::List, bytes: &[] };

    /// Reads a line set.
    ///
    /// # Errors
    ///
    /// The set breaks a rule of format 5 that does not depend on the group state.
    pub(crate) fn read(reader: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let list = read_opaque_list(
            reader,
            LengthWidth::Two,
            0,
            MAX_LINE_LIST_ENTRIES.saturating_mul(LINE_INDEX_BYTES),
            LIST_PLACE,
        )?;
        let runs =
            read_opaque_list(reader, LengthWidth::Two, 0, MAX_LINE_RUNS.saturating_mul(LINE_RUN_BYTES), RUNS_PLACE)?;
        let bitmap = read_opaque_list(reader, LengthWidth::Two, 0, MAX_BITMAP_BYTES, BITMAP_PLACE)?;
        // At most one of the three fields holds the set (format 5).
        let set = match (list, runs, bitmap) {
            (bytes, [], []) => Self { form: LineSetForm::List, bytes },
            ([], bytes, []) => Self { form: LineSetForm::Runs, bytes },
            ([], [], bytes) => Self { form: LineSetForm::Bitmap, bytes },
            _ => return Err(DecodeError::malformed(FORM_PLACE)),
        };
        set.check_structure()?;
        Ok(set)
    }

    /// The field `form`: empty unless it holds the set.
    const fn field(&self, form: LineSetForm) -> &'a [u8] {
        match (self.form, form) {
            (LineSetForm::List, LineSetForm::List)
            | (LineSetForm::Runs, LineSetForm::Runs)
            | (LineSetForm::Bitmap, LineSetForm::Bitmap) => self.bytes,
            _ => &[],
        }
    }

    const fn list(&self) -> &'a [u8] {
        self.field(LineSetForm::List)
    }

    const fn runs(&self) -> &'a [u8] {
        self.field(LineSetForm::Runs)
    }

    const fn bitmap(&self) -> &'a [u8] {
        self.field(LineSetForm::Bitmap)
    }

    /// The elements of the field that holds the set, and that it is the field for that set (format 5).
    fn check_structure(&self) -> Result<(), DecodeError> {
        if !self.list().len().is_multiple_of(LINE_INDEX_BYTES) {
            return Err(DecodeError::malformed(LIST_PLACE));
        }
        let mut previous: Option<LineIndex> = None;
        for index in self.list_indexes() {
            if previous.is_some_and(|before| index <= before) {
                return Err(DecodeError::malformed(LIST_PLACE));
            }
            previous = Some(index);
        }
        if !self.runs().len().is_multiple_of(LINE_RUN_BYTES) {
            return Err(DecodeError::malformed(RUNS_PLACE));
        }
        let mut end_of_previous: Option<u32> = None;
        for (first, count) in self.run_pairs() {
            if count == 0 {
                return Err(DecodeError::malformed(RUNS_PLACE));
            }
            let end = u32::from(first).saturating_add(u32::from(count));
            if end > u32::from(MAX_MEMBERS) {
                return Err(DecodeError::malformed(RUNS_PLACE));
            }
            // The index after a run is outside the set, so the next run starts after a gap.
            if end_of_previous.is_some_and(|before| u32::from(first) <= before) {
                return Err(DecodeError::malformed(RUNS_PLACE));
            }
            end_of_previous = Some(end);
        }
        self.check_form_of_some_group_state()
    }

    /// The rules of format 5 that hold whatever the `line_count` of the group state, from 1 to
    /// `max_members`: no index 65535, which no group state has; no empty set in a non-empty form;
    /// and a form that some `line_count` chooses for the `k` indexes and `r` runs of the set.
    fn check_form_of_some_group_state(&self) -> Result<(), DecodeError> {
        let (place, shape) = if !self.list().is_empty() {
            if self.list_indexes().count() != self.list().len() / LINE_INDEX_BYTES {
                return Err(DecodeError::malformed(LIST_PLACE));
            }
            (LIST_PLACE, runs_of(self.list_indexes()))
        } else if !self.runs().is_empty() {
            let indexes = self.run_pairs().map(|(_, count)| usize::from(count)).sum();
            (RUNS_PLACE, LineSetShape { indexes, runs: self.run_pairs().count() })
        } else if !self.bitmap().is_empty() {
            if bitmap_bit(self.bitmap(), usize::from(BIT_AFTER_LAST_LINE)) {
                return Err(DecodeError::malformed(BITMAP_PLACE));
            }
            (BITMAP_PLACE, runs_of(bitmap_indexes(self.bitmap())))
        } else {
            return Ok(());
        };
        let list_cost = shape.indexes.saturating_mul(LIST_BYTES_PER_INDEX);
        let runs_cost = shape.runs.saturating_mul(RUNS_BYTES_PER_RUN);
        let bitmap_bytes = self.bitmap().len();
        // The empty set in a bitmap is the list form: no group state writes it so.
        let chosen_by_some = if !self.list().is_empty() {
            list_cost <= runs_cost
        } else if !self.runs().is_empty() {
            list_cost > runs_cost
        } else {
            runs_cost >= bitmap_bytes && !(list_cost <= runs_cost && list_cost <= bitmap_bytes)
        };
        if chosen_by_some { Ok(()) } else { Err(DecodeError::malformed(place)) }
    }

    /// The line indexes of `list`: a number that is none is left out, and makes the set malformed.
    fn list_indexes(&self) -> impl Iterator<Item = LineIndex> + 'a {
        self.list()
            .chunks_exact(LINE_INDEX_BYTES)
            .filter_map(|pair| LineIndex::new(u16::from_be_bytes(<[u8; LINE_INDEX_BYTES]>::try_from(pair).ok()?)))
    }

    fn run_pairs(&self) -> impl Iterator<Item = (u16, u16)> + 'a {
        self.runs().chunks_exact(LINE_RUN_BYTES).filter_map(|run| {
            let [first_high, first_low, count_high, count_low] = <[u8; LINE_RUN_BYTES]>::try_from(run).ok()?;
            Some((u16::from_be_bytes([first_high, first_low]), u16::from_be_bytes([count_high, count_low])))
        })
    }

    /// The indexes of `list`, as written.
    #[cfg(test)]
    pub(crate) fn written_list(&self) -> impl Iterator<Item = LineIndex> + 'a {
        self.list_indexes()
    }

    /// The runs of `runs`, as written.
    #[cfg(test)]
    pub(crate) fn written_runs(&self) -> impl Iterator<Item = LineRun> + 'a {
        self.run_pairs().map(|(first, count)| LineRun { first, count })
    }

    /// The bytes of `bitmap`, as written.
    #[must_use]
    #[cfg(test)]
    pub(crate) const fn written_bitmap(&self) -> &'a [u8] {
        self.bitmap()
    }

    /// Whether the set is empty, all three fields empty.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Whether the set holds `index`.
    #[must_use]
    pub(crate) fn contains(&self, index: LineIndex) -> bool {
        if !self.list().is_empty() {
            return self.list_indexes().any(|held| held == index);
        }
        if !self.runs().is_empty() {
            return self.run_pairs().any(|(first, count)| {
                index.get() >= first && u32::from(index.get()) < u32::from(first).saturating_add(u32::from(count))
            });
        }
        bitmap_bit(self.bitmap(), usize::from(index))
    }

    /// Checks the set against a group state of `line_count` lines: every index below it, the
    /// bitmap of its length with no bit at or above it, and the form the set takes (format 5).
    ///
    /// # Errors
    ///
    /// The set is malformed in that group state.
    pub(crate) fn shape(&self, line_count: u16) -> Result<LineSetShape, DecodeError> {
        let lines = usize::from(line_count);
        let (shape, form) = if !self.runs().is_empty() {
            let mut indexes: usize = 0;
            let mut runs: usize = 0;
            for (first, count) in self.run_pairs() {
                let end = usize::from(first).saturating_add(usize::from(count));
                if end > lines {
                    return Err(DecodeError::malformed(RUNS_PLACE));
                }
                indexes = indexes.saturating_add(usize::from(count));
                runs = runs.saturating_add(1);
            }
            (LineSetShape { indexes, runs }, LineSetForm::Runs)
        } else if !self.bitmap().is_empty() {
            if self.bitmap().len() != bitmap_length(line_count) {
                return Err(DecodeError::malformed(BITMAP_PLACE));
            }
            let mut indexes: usize = 0;
            let mut runs: usize = 0;
            let mut previous_set = false;
            for bit in 0..self.bitmap().len().saturating_mul(BITS_PER_BYTE) {
                let set = bitmap_bit(self.bitmap(), bit);
                if set && bit >= lines {
                    return Err(DecodeError::malformed(BITMAP_PLACE));
                }
                if set {
                    indexes = indexes.saturating_add(1);
                    if !previous_set {
                        runs = runs.saturating_add(1);
                    }
                }
                previous_set = set;
            }
            (LineSetShape { indexes, runs }, LineSetForm::Bitmap)
        } else {
            let mut indexes: usize = 0;
            let mut runs: usize = 0;
            let mut previous: Option<LineIndex> = None;
            for index in self.list_indexes() {
                if usize::from(index) >= lines {
                    return Err(DecodeError::malformed(LIST_PLACE));
                }
                let continues = previous.and_then(LineIndex::next) == Some(index);
                if !continues {
                    runs = runs.saturating_add(1);
                }
                indexes = indexes.saturating_add(1);
                previous = Some(index);
            }
            (LineSetShape { indexes, runs }, LineSetForm::List)
        };
        if shape.form(line_count) != form {
            return Err(DecodeError::malformed(FORM_PLACE));
        }
        Ok(shape)
    }

    /// The indexes of the set, in increasing order.
    pub(crate) fn indexes(&self) -> impl Iterator<Item = LineIndex> + 'a {
        let list = self.list_indexes();
        let runs = self
            .run_pairs()
            .flat_map(|(first, count)| (0..count).filter_map(move |offset| LineIndex::new(first.checked_add(offset)?)));
        list.chain(runs).chain(bitmap_indexes(self.bitmap()))
    }

    /// Writes the set as it was read.
    ///
    /// # Errors
    ///
    /// The sink is full.
    pub(crate) fn write(&self, sink: &mut dyn Sink) -> Result<(), EncodeError> {
        write_opaque_list(sink, self.list(), LengthWidth::Two, 0, usize::MAX, LIST_PLACE)?;
        write_opaque_list(sink, self.runs(), LengthWidth::Two, 0, usize::MAX, RUNS_PLACE)?;
        write_opaque_list(sink, self.bitmap(), LengthWidth::Two, 0, usize::MAX, BITMAP_PLACE)
    }
}

fn bitmap_bit(bitmap: &[u8], bit: usize) -> bool {
    let byte = bitmap.get(bit / BITS_PER_BYTE).copied().unwrap_or(0);
    let shift = u32::try_from(bit % BITS_PER_BYTE).unwrap_or(0);
    byte & (FIRST_BIT_OF_BYTE >> shift) != 0
}

/// Writes the set of `indexes`, given in increasing order without repetition, in the form it
/// takes in a group state of `line_count` lines (format 5).
///
/// # Errors
///
/// The indexes are not increasing, one is not below `line_count`, or the sink is full.
#[cfg(test)]
pub(crate) fn encode_line_set(sink: &mut dyn Sink, indexes: &[LineIndex], line_count: u16) -> Result<(), EncodeError> {
    encode_line_set_of(sink, || indexes.iter().copied(), line_count)
}

/// Whether every bit set in `bitmap` names a line of a group state of `line_count` lines: none
/// at an index of `line_count` or above (format 5: bit 0 is the highest bit of the first byte).
#[must_use]
pub(super) fn bitmap_within(bitmap: &[u8], line_count: u16) -> bool {
    !(usize::from(line_count)..bitmap.len().saturating_mul(BITS_PER_BYTE)).any(|bit| bitmap_bit(bitmap, bit))
}

/// The indexes whose bits are set in `bitmap`, in increasing order (format 5: bit 0 is the
/// highest bit of the first byte). Only the bits of line indexes give one: a caller that may
/// hold more checks the rest with `bitmap_within` first.
pub(crate) fn bitmap_indexes(bitmap: &[u8]) -> impl Iterator<Item = LineIndex> + '_ {
    (0..bitmap.len().saturating_mul(BITS_PER_BYTE))
        .filter(move |bit| bitmap_bit(bitmap, *bit))
        .filter_map(LineIndex::at)
}

/// Writes the set of the indexes `indexes` gives, in increasing order without repetition, in the
/// form it takes in a group state of `line_count` lines (format 5). `indexes` gives the same
/// sequence each time it is called: the form is chosen from a first pass.
///
/// # Errors
///
/// As [`encode_line_set`].
pub(crate) fn encode_line_set_of<I>(
    sink: &mut dyn Sink,
    indexes: impl Fn() -> I,
    line_count: u16,
) -> Result<(), EncodeError>
where
    I: Iterator<Item = LineIndex>,
{
    let out_of_range = EncodeError::new(EncodeProblem::ValueOutOfRange, FORM_PLACE);
    let mut runs: usize = 0;
    let mut count: usize = 0;
    let mut previous: Option<LineIndex> = None;
    for index in indexes() {
        if !index.is_below(line_count) || previous.is_some_and(|before| index <= before) {
            return Err(out_of_range);
        }
        if previous.and_then(LineIndex::next) != Some(index) {
            runs = runs.saturating_add(1);
        }
        previous = Some(index);
        count = count.saturating_add(1);
    }
    let shape = LineSetShape { indexes: count, runs };
    let form = shape.form(line_count);
    // The second pass is checked against the first: a function that gives other indexes the
    // second time would leave lengths that do not match the set, or a set the form refuses.
    let mut sink = CountingSink::new(sink);
    let mut again = SecondPass { indexes: indexes(), line_count, previous: None, given: 0, broken: false };
    write_line_set_form(&mut sink, &mut again, form, count, runs, line_count)?;
    let expected = form_length(form, count, runs, line_count);
    if again.broken || again.given != count || sink.total() != expected {
        return Err(EncodeError::new(EncodeProblem::FieldLength, FORM_PLACE));
    }
    Ok(())
}

/// The bytes of a line set of `count` indexes in `runs` runs written in `form` in a group state
/// of `line_count` lines (format 5): three lengths of two bytes and the one field the form fills.
fn form_length(form: LineSetForm, count: usize, runs: usize, line_count: u16) -> usize {
    let field = match form {
        LineSetForm::List => count.saturating_mul(LINE_INDEX_BYTES),
        LineSetForm::Runs => runs.saturating_mul(LINE_RUN_BYTES),
        LineSetForm::Bitmap => bitmap_length(line_count),
    };
    field.saturating_add(LINE_SET_FIELDS.saturating_mul(TWO_BYTE_LENGTH))
}

/// The indexes of the second pass of [`encode_line_set_of`]: it stops at the first that is not
/// above the one before or not below `line_count`, and counts what it gave.
struct SecondPass<I> {
    indexes: I,
    line_count: u16,
    previous: Option<LineIndex>,
    given: usize,
    broken: bool,
}

impl<I: Iterator<Item = LineIndex>> Iterator for SecondPass<I> {
    type Item = LineIndex;

    fn next(&mut self) -> Option<LineIndex> {
        if self.broken {
            return None;
        }
        let index = self.indexes.next()?;
        if !index.is_below(self.line_count) || self.previous.is_some_and(|before| index <= before) {
            self.broken = true;
            return None;
        }
        self.previous = Some(index);
        self.given = self.given.saturating_add(1);
        Some(index)
    }
}

/// Writes the set `indexes` gives in `form` (format 5).
fn write_line_set_form(
    sink: &mut dyn Sink,
    indexes: &mut impl Iterator<Item = LineIndex>,
    form: LineSetForm,
    count: usize,
    runs: usize,
    line_count: u16,
) -> Result<(), EncodeError> {
    let empty_field = |sink: &mut dyn Sink, place| LengthWidth::Two.write(sink, 0, place);
    match form {
        LineSetForm::List => {
            let length = count.saturating_mul(LINE_INDEX_BYTES);
            LengthWidth::Two.write(sink, length, LIST_PLACE)?;
            for index in indexes.by_ref() {
                put_u16(sink, index.get(), LIST_PLACE)?;
            }
            empty_field(sink, RUNS_PLACE)?;
            empty_field(sink, BITMAP_PLACE)
        }
        LineSetForm::Runs => {
            empty_field(sink, LIST_PLACE)?;
            LengthWidth::Two.write(sink, runs.saturating_mul(LINE_RUN_BYTES), RUNS_PLACE)?;
            let mut run_start: Option<(u16, u16)> = None;
            for index in indexes.by_ref() {
                run_start = match run_start {
                    Some((first, count)) if first.checked_add(count) == Some(index.get()) => {
                        Some((first, count.saturating_add(1)))
                    }
                    Some((first, count)) => {
                        put_u16(sink, first, RUNS_PLACE)?;
                        put_u16(sink, count, RUNS_PLACE)?;
                        Some((index.get(), 1))
                    }
                    None => Some((index.get(), 1)),
                };
            }
            if let Some((first, count)) = run_start {
                put_u16(sink, first, RUNS_PLACE)?;
                put_u16(sink, count, RUNS_PLACE)?;
            }
            empty_field(sink, BITMAP_PLACE)
        }
        LineSetForm::Bitmap => {
            empty_field(sink, LIST_PLACE)?;
            empty_field(sink, RUNS_PLACE)?;
            let bytes = bitmap_length(line_count);
            LengthWidth::Two.write(sink, bytes, BITMAP_PLACE)?;
            let mut pending = indexes.peekable();
            for byte_index in 0..bytes {
                let mut byte: u8 = 0;
                while let Some(&index) = pending.peek() {
                    if usize::from(index) / BITS_PER_BYTE != byte_index {
                        break;
                    }
                    let shift = u32::try_from(usize::from(index) % BITS_PER_BYTE).unwrap_or(0);
                    byte |= FIRST_BIT_OF_BYTE >> shift;
                    pending.next();
                }
                sink.put(&[byte], BITMAP_PLACE)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
