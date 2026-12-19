// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The set of line indexes of one group state, in the one of its three forms the set takes
//! (format 5, "Line set").

use super::error::{DecodeError, EncodeError, EncodeProblem, Place};
use super::list::{Element, LengthWidth, read_opaque_list, write_opaque_list};
use super::numbers::{MAX_LINE_LIST_ENTRIES, MAX_LINE_RUNS, MAX_MEMBERS};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Sink, put_u16};

const LIST_PLACE: Place = Place::new("LineSet", "list", "5");
const RUNS_PLACE: Place = Place::new("LineSet", "runs", "5");
const BITMAP_PLACE: Place = Place::new("LineSet", "bitmap", "5");
const FORM_PLACE: Place = Place::new("LineSet", "form", "5");
/// The most of the three fields that hold a set: one, or none for the empty set (format 5).
const MAX_WRITTEN_FORMS: usize = 1;

/// Bytes of one `LineIndex`.
const LINE_INDEX_BYTES: usize = 2;
/// Bytes of one `LineRun`: `first` and `count`.
const LINE_RUN_BYTES: usize = 4;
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
pub struct LineRun {
    /// `first`: the first index of the run.
    pub first: u16,
    /// `count`: the number of indexes; a line set holds no run of zero.
    pub count: u16,
}

const RUN_FIRST_PLACE: Place = Place::new("LineRun", "first", "5");
const RUN_COUNT_PLACE: Place = Place::new("LineRun", "count", "5");

impl<'a> Element<'a> for LineRun {
    fn read(reader: &mut Reader<'a>, _suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { first: reader.u16(RUN_FIRST_PLACE)?, count: reader.u16(RUN_COUNT_PLACE)? })
    }

    fn write<S: Sink + ?Sized>(&self, _suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        put_u16(sink, self.first, RUN_FIRST_PLACE)?;
        put_u16(sink, self.count, RUN_COUNT_PLACE)
    }
}

/// The form in which a line set is written (format 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineSetForm {
    /// `list`: the indexes in increasing order. Also the form of the empty set.
    List,
    /// `runs`: each run as its first index and its number of indexes.
    Runs,
    /// `bitmap`: one bit per line.
    Bitmap,
}

/// The size of a line set: how many indexes and how many runs it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineSetShape {
    /// `k`: the number of indexes.
    pub indexes: usize,
    /// `r`: the number of runs, the longest sequences of consecutive indexes.
    pub runs: usize,
}

impl LineSetShape {
    /// The form the set takes in a group state of `line_count` lines (format 5).
    #[must_use]
    pub fn form(self, line_count: u16) -> LineSetForm {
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

/// `b = ceil(line_count / 8)`: the length of the bitmap of a group state.
#[must_use]
pub fn bitmap_length(line_count: u16) -> usize {
    usize::from(line_count).div_ceil(BITS_PER_BYTE)
}

/// A line set as read: the three fields, at most one of them not empty.
///
/// Reading checks what does not depend on the group state: whole elements, the maxima, at most
/// one field not empty, indexes in increasing order without repetition, and runs that are in
/// increasing order, not empty and not adjacent. [`LineSet::shape`] checks the rest against
/// the `line_count` of the group state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineSet<'a> {
    list: &'a [u8],
    runs: &'a [u8],
    bitmap: &'a [u8],
}

impl<'a> LineSet<'a> {
    /// The empty set: all three fields empty.
    pub const EMPTY: LineSet<'static> = LineSet { list: &[], runs: &[], bitmap: &[] };

    /// Reads a line set.
    ///
    /// # Errors
    ///
    /// The set breaks a rule of format 5 that does not depend on the group state.
    pub fn read(reader: &mut Reader<'a>) -> Result<Self, DecodeError> {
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
        let set = Self { list, runs, bitmap };
        set.check_structure()?;
        Ok(set)
    }

    /// At most one of the three fields holds the set (format 5).
    fn check_structure(&self) -> Result<(), DecodeError> {
        let non_empty = [self.list, self.runs, self.bitmap].iter().filter(|f| !f.is_empty()).count();
        if non_empty > MAX_WRITTEN_FORMS {
            return Err(DecodeError::malformed(FORM_PLACE));
        }
        if !self.list.len().is_multiple_of(LINE_INDEX_BYTES) {
            return Err(DecodeError::malformed(LIST_PLACE));
        }
        let mut previous: Option<u16> = None;
        for index in self.list_indexes() {
            if previous.is_some_and(|before| index <= before) {
                return Err(DecodeError::malformed(LIST_PLACE));
            }
            previous = Some(index);
        }
        if !self.runs.len().is_multiple_of(LINE_RUN_BYTES) {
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
        Ok(())
    }

    fn list_indexes(&self) -> impl Iterator<Item = u16> + 'a {
        self.list
            .chunks_exact(LINE_INDEX_BYTES)
            .filter_map(|pair| <[u8; LINE_INDEX_BYTES]>::try_from(pair).ok().map(u16::from_be_bytes))
    }

    fn run_pairs(&self) -> impl Iterator<Item = (u16, u16)> + 'a {
        self.runs.chunks_exact(LINE_RUN_BYTES).filter_map(|run| {
            let [first_high, first_low, count_high, count_low] = <[u8; LINE_RUN_BYTES]>::try_from(run).ok()?;
            Some((u16::from_be_bytes([first_high, first_low]), u16::from_be_bytes([count_high, count_low])))
        })
    }

    /// The indexes of `list`, as written.
    pub fn written_list(&self) -> impl Iterator<Item = u16> + 'a {
        self.list_indexes()
    }

    /// The runs of `runs`, as written.
    pub fn written_runs(&self) -> impl Iterator<Item = LineRun> + 'a {
        self.run_pairs().map(|(first, count)| LineRun { first, count })
    }

    /// The bytes of `bitmap`, as written.
    #[must_use]
    pub const fn written_bitmap(&self) -> &'a [u8] {
        self.bitmap
    }

    /// Whether the set is empty, all three fields empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.list.is_empty() && self.runs.is_empty() && self.bitmap.is_empty()
    }

    /// Whether the set holds `index`.
    #[must_use]
    pub fn contains(&self, index: u16) -> bool {
        if !self.list.is_empty() {
            return self.list_indexes().any(|held| held == index);
        }
        if !self.runs.is_empty() {
            return self.run_pairs().any(|(first, count)| {
                index >= first && u32::from(index) < u32::from(first).saturating_add(u32::from(count))
            });
        }
        bitmap_bit(self.bitmap, usize::from(index))
    }

    /// Checks the set against a group state of `line_count` lines: every index below it, the
    /// bitmap of its length with no bit at or above it, and the form the set takes (format 5).
    ///
    /// # Errors
    ///
    /// The set is malformed in that group state.
    pub fn shape(&self, line_count: u16) -> Result<LineSetShape, DecodeError> {
        let lines = usize::from(line_count);
        let (shape, form) = if !self.runs.is_empty() {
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
        } else if !self.bitmap.is_empty() {
            if self.bitmap.len() != bitmap_length(line_count) {
                return Err(DecodeError::malformed(BITMAP_PLACE));
            }
            let mut indexes: usize = 0;
            let mut runs: usize = 0;
            let mut previous_set = false;
            for bit in 0..self.bitmap.len().saturating_mul(BITS_PER_BYTE) {
                let set = bitmap_bit(self.bitmap, bit);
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
            let mut previous: Option<u16> = None;
            for index in self.list_indexes() {
                if usize::from(index) >= lines {
                    return Err(DecodeError::malformed(LIST_PLACE));
                }
                let continues = previous.and_then(|before| before.checked_add(1)) == Some(index);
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
    pub fn indexes(&self) -> impl Iterator<Item = u16> + 'a {
        let list = self.list_indexes();
        let runs =
            self.run_pairs().flat_map(|(first, count)| (0..count).filter_map(move |offset| first.checked_add(offset)));
        list.chain(runs).chain(bitmap_indexes(self.bitmap))
    }

    /// Writes the set as it was read.
    ///
    /// # Errors
    ///
    /// The sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        write_opaque_list(sink, self.list, LengthWidth::Two, 0, usize::MAX, LIST_PLACE)?;
        write_opaque_list(sink, self.runs, LengthWidth::Two, 0, usize::MAX, RUNS_PLACE)?;
        write_opaque_list(sink, self.bitmap, LengthWidth::Two, 0, usize::MAX, BITMAP_PLACE)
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
pub fn encode_line_set<S: Sink + ?Sized>(sink: &mut S, indexes: &[u16], line_count: u16) -> Result<(), EncodeError> {
    encode_line_set_of(sink, || indexes.iter().copied(), line_count)
}

/// The indexes whose bits are set in `bitmap`, in increasing order (format 5: bit 0 is the
/// highest bit of the first byte).
pub fn bitmap_indexes(bitmap: &[u8]) -> impl Iterator<Item = u16> + '_ {
    (0..bitmap.len().saturating_mul(BITS_PER_BYTE))
        .filter(move |bit| bitmap_bit(bitmap, *bit))
        .filter_map(|bit| u16::try_from(bit).ok())
}

/// Writes the set of the indexes `indexes` gives, in increasing order without repetition, in the
/// form it takes in a group state of `line_count` lines (format 5). `indexes` gives the same
/// sequence each time it is called: the form is chosen from a first pass.
///
/// # Errors
///
/// As [`encode_line_set`].
pub fn encode_line_set_of<S, I>(sink: &mut S, indexes: impl Fn() -> I, line_count: u16) -> Result<(), EncodeError>
where
    S: Sink + ?Sized,
    I: Iterator<Item = u16>,
{
    let out_of_range = EncodeError::new(EncodeProblem::ValueOutOfRange, FORM_PLACE);
    let mut runs: usize = 0;
    let mut count: usize = 0;
    let mut previous: Option<u16> = None;
    for index in indexes() {
        if index >= line_count || previous.is_some_and(|before| index <= before) {
            return Err(out_of_range);
        }
        if previous.and_then(|before| before.checked_add(1)) != Some(index) {
            runs = runs.saturating_add(1);
        }
        previous = Some(index);
        count = count.saturating_add(1);
    }
    let shape = LineSetShape { indexes: count, runs };
    let empty_field = |sink: &mut S, place| LengthWidth::Two.write(sink, 0, place);
    match shape.form(line_count) {
        LineSetForm::List => {
            let length = count.saturating_mul(LINE_INDEX_BYTES);
            LengthWidth::Two.write(sink, length, LIST_PLACE)?;
            for index in indexes() {
                put_u16(sink, index, LIST_PLACE)?;
            }
            empty_field(sink, RUNS_PLACE)?;
            empty_field(sink, BITMAP_PLACE)
        }
        LineSetForm::Runs => {
            empty_field(sink, LIST_PLACE)?;
            LengthWidth::Two.write(sink, runs.saturating_mul(LINE_RUN_BYTES), RUNS_PLACE)?;
            let mut run_start: Option<(u16, u16)> = None;
            for index in indexes() {
                run_start = match run_start {
                    Some((first, count)) if first.checked_add(count) == Some(index) => {
                        Some((first, count.saturating_add(1)))
                    }
                    Some((first, count)) => {
                        put_u16(sink, first, RUNS_PLACE)?;
                        put_u16(sink, count, RUNS_PLACE)?;
                        Some((index, 1))
                    }
                    None => Some((index, 1)),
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
            let mut pending = indexes().peekable();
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
mod tests {
    use super::super::writer::SliceWriter;
    use super::*;

    fn round_trip(indexes: &[u16], line_count: u16) -> (LineSetForm, Vec<u16>) {
        let mut buffer = [0_u8; 16_384];
        let mut writer = SliceWriter::new(&mut buffer);
        encode_line_set(&mut writer, indexes, line_count).unwrap();
        let written = writer.as_written().to_vec();
        let mut reader = Reader::new(&written);
        let set = LineSet::read(&mut reader).unwrap();
        assert!(reader.is_empty());
        let shape = set.shape(line_count).unwrap();
        assert_eq!(shape.indexes, indexes.len());
        for index in indexes {
            assert!(set.contains(*index));
        }
        (shape.form(line_count), set.indexes().collect())
    }

    #[test]
    fn empty_set_is_three_empty_fields() {
        let (form, read) = round_trip(&[], 10);
        assert_eq!(form, LineSetForm::List);
        assert!(read.is_empty());
    }

    /// Format 5: the set of every line is one run; every line but one is at most two.
    #[test]
    fn every_line_is_one_run() {
        let all: Vec<u16> = (0..1000).collect();
        let (form, read) = round_trip(&all, 1000);
        assert_eq!(form, LineSetForm::Runs);
        assert_eq!(read, all);
        let all_but_one: Vec<u16> = (0..1000).filter(|i| *i != 500).collect();
        let (form, read) = round_trip(&all_but_one, 1000);
        assert_eq!(form, LineSetForm::Runs);
        assert_eq!(read, all_but_one);
    }

    #[test]
    fn scattered_set_in_a_small_group_is_a_bitmap() {
        let scattered: Vec<u16> = (0..64).filter(|i| i % 2 == 0).collect();
        let (form, read) = round_trip(&scattered, 64);
        assert_eq!(form, LineSetForm::Bitmap);
        assert_eq!(read, scattered);
    }

    #[test]
    fn a_few_indexes_are_a_list() {
        let (form, read) = round_trip(&[3, 9, 70], 200);
        assert_eq!(form, LineSetForm::List);
        assert_eq!(read, vec![3, 9, 70]);
    }

    #[test]
    fn another_form_than_the_shortest_is_malformed() {
        // {0, 1, 2} in 200 lines: 2k = 6 > 4r = 4, and 4r = 4 < b = 25, so its form is runs.
        // Written as a list it must be refused.
        let bytes = [0, 6, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0];
        let set = LineSet::read(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(set.shape(200), Err(DecodeError::malformed(FORM_PLACE)));
    }

    #[test]
    fn two_fields_or_disorder_are_malformed() {
        let two_fields = [0, 2, 0, 1, 0, 4, 0, 3, 0, 1, 0, 0];
        assert_eq!(LineSet::read(&mut Reader::new(&two_fields)), Err(DecodeError::malformed(FORM_PLACE)));
        let descending = [0, 4, 0, 2, 0, 1, 0, 0, 0, 0];
        assert_eq!(LineSet::read(&mut Reader::new(&descending)), Err(DecodeError::malformed(LIST_PLACE)));
        let adjacent_runs = [0, 0, 0, 8, 0, 0, 0, 2, 0, 2, 0, 1, 0, 0];
        assert_eq!(LineSet::read(&mut Reader::new(&adjacent_runs)), Err(DecodeError::malformed(RUNS_PLACE)));
        let empty_run = [0, 0, 0, 4, 0, 5, 0, 0, 0, 0];
        assert_eq!(LineSet::read(&mut Reader::new(&empty_run)), Err(DecodeError::malformed(RUNS_PLACE)));
    }

    #[test]
    fn bits_at_or_above_line_count_are_malformed() {
        // line_count 9: b = 2; bit 9 is set.
        let bytes = [0, 0, 0, 0, 0, 2, 0xAA, 0x40];
        let set = LineSet::read(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(set.shape(9), Err(DecodeError::malformed(BITMAP_PLACE)));
    }
}
