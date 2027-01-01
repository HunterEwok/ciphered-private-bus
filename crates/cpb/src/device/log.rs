// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Log records and their description for people (`api.md` 5.5, 9.2 and 9.3).
//!
//! A log record is a set of fields, never a formatted string. It holds no key, no payload and no
//! display name. The queue keeps `max_log_records` of them; when it is full the oldest is dropped,
//! and the next record polled says how many were dropped before it.

use core::ffi::CStr;

use super::failure::Failure;
use super::names::{DiagnosticsMode, LogLevel, Rule};
use crate::codec::Number;
use crate::status::Status;

/// `CPB_MAX_HASH_LENGTH`: the longest key reference the interface carries.
pub const MAX_HASH_LENGTH: usize = 64;

/// A key reference as a log record or an event carries it (`cpb_key_reference`): Nh bytes, or none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyReference {
    length: u8,
    bytes: [u8; MAX_HASH_LENGTH],
}

impl Default for KeyReference {
    fn default() -> Self {
        Self::NONE
    }
}

impl core::fmt::Debug for KeyReference {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyReference(")?;
        for byte in self.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

impl KeyReference {
    /// No device.
    pub const NONE: Self = Self { length: 0, bytes: [0; MAX_HASH_LENGTH] };

    /// The reference whose hash is `hash`, or `None` if it is longer than the interface carries.
    #[must_use]
    pub fn new(hash: &[u8]) -> Option<Self> {
        let mut reference = Self::NONE;
        reference.bytes.get_mut(..hash.len())?.copy_from_slice(hash);
        reference.length = u8::try_from(hash.len()).ok()?;
        Some(reference)
    }

    /// The hash; empty for no device.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.length)).unwrap_or(&[])
    }

    /// `length` of the interface.
    #[must_use]
    pub const fn length(&self) -> u8 {
        self.length
    }

    /// `bytes` of the interface, zeros after the hash.
    #[must_use]
    pub const fn padded_bytes(&self) -> &[u8; MAX_HASH_LENGTH] {
        &self.bytes
    }
}

/// One log record (`cpb_log_record`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogRecord {
    /// The weight of the record.
    pub level: LogLevel,
    /// The status the call returned, or `CPB_STATUS_DISCARDED`; `CPB_STATUS_OK` for a step.
    pub status: Status,
    /// The rule of the specification involved.
    pub rule: Rule,
    /// The document and section of the rule.
    pub section: &'static CStr,
    /// The kind of the message involved, or 0.
    pub message_kind: u32,
    /// The kind of the packet involved, or 0.
    pub packet_kind: u32,
    /// The device involved.
    pub device: KeyReference,
    /// The transfer number involved, if any.
    pub transfer_number: Option<Number>,
    /// The packet number involved, if any.
    pub packet_number: Option<Number>,
    /// The code of the failure underneath; 0 if none.
    pub underlying_code: i32,
    /// The place in the source of the library that made the record.
    pub source_location: &'static CStr,
    /// Log records dropped since the one polled before, because the queue was full.
    pub dropped_before: u32,
    /// The time of the call, in milliseconds of the application's monotonic clock.
    pub time: u64,
    /// The mode in force when the record was made: release or debug.
    pub diagnostics: DiagnosticsMode,
}

impl Default for LogRecord {
    fn default() -> Self {
        Self {
            level: LogLevel::Debug,
            status: Status::Ok,
            rule: Rule::None,
            section: c"",
            message_kind: 0,
            packet_kind: 0,
            device: KeyReference::NONE,
            transfer_number: None,
            packet_number: None,
            underlying_code: 0,
            source_location: c"",
            dropped_before: 0,
            time: 0,
            diagnostics: DiagnosticsMode::Release,
        }
    }
}

/// What a command of the application names, for the log record of its refusal (`api.md` 9.2).
#[derive(Clone, Copy, Debug)]
pub(super) struct CommandSubject {
    /// The other device; [`KeyReference::NONE`] if the command names none.
    pub(super) device: KeyReference,
    /// The transfer.
    pub(super) transfer_number: Option<Number>,
    /// The packet.
    pub(super) packet_number: Option<Number>,
}

impl CommandSubject {
    /// Nothing named.
    pub(super) const NONE: Self = Self { device: KeyReference::NONE, transfer_number: None, packet_number: None };
}

impl LogRecord {
    /// The record of `failure`, at `level`, made at `time` in `diagnostics` mode.
    #[must_use]
    pub fn of_failure(failure: &Failure, level: LogLevel, time: u64, diagnostics: DiagnosticsMode) -> Self {
        Self {
            level,
            status: failure.status,
            rule: failure.rule,
            section: failure.section,
            underlying_code: failure.underlying_code,
            source_location: failure.source_location,
            time,
            diagnostics,
            ..Self::default()
        }
    }

    /// Writes the description of the record for people into `out` (`cpb_describe_log_record`):
    /// in release mode the short message of the status; in debug mode the message and under it
    /// the cause.
    ///
    /// # Errors
    ///
    /// Whatever `out` returns.
    pub fn describe(&self, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        out.write_str(self.status.text().to_str().unwrap_or(""))?;
        if self.diagnostics != DiagnosticsMode::Debug {
            return Ok(());
        }
        write!(
            out,
            "\n{} ({}), check {} ({}), {}",
            self.status.name(),
            self.status.value(),
            self.rule.name(),
            self.rule.value(),
            self.section.to_str().unwrap_or("")
        )?;
        write!(out, "; message kind {}, packet kind {}", self.message_kind, self.packet_kind)?;
        if !self.device.as_bytes().is_empty() {
            out.write_str(", device ")?;
            for byte in self.device.as_bytes() {
                write!(out, "{byte:02x}")?;
            }
        }
        write!(
            out,
            "; transfer {}, packet {}, code {}; time {}; at {}",
            self.transfer_number.map_or(0, Number::get),
            self.packet_number.map_or(0, Number::get),
            self.underlying_code,
            self.time,
            self.source_location.to_str().unwrap_or("")
        )
    }
}

/// Counts the bytes of a description without keeping them.
#[derive(Debug, Default)]
pub struct TextLength(pub usize);

impl core::fmt::Write for TextLength {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        self.0 = self.0.checked_add(text.len()).ok_or(core::fmt::Error)?;
        Ok(())
    }
}

/// Writes a description into a buffer and refuses what does not fit.
#[derive(Debug)]
pub struct TextBuffer<'b> {
    buffer: &'b mut [u8],
    used: usize,
}

impl<'b> TextBuffer<'b> {
    /// A writer that fills `buffer` from its start.
    pub const fn new(buffer: &'b mut [u8]) -> Self {
        Self { buffer, used: 0 }
    }

    /// The bytes written.
    #[must_use]
    pub const fn written(&self) -> usize {
        self.used
    }
}

impl core::fmt::Write for TextBuffer<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.used.checked_add(text.len()).ok_or(core::fmt::Error)?;
        self.buffer.get_mut(self.used..end).ok_or(core::fmt::Error)?.copy_from_slice(text.as_bytes());
        self.used = end;
        Ok(())
    }
}

/// The queue of log records over its table: the oldest first, the oldest dropped when full.
#[derive(Debug, Default)]
pub(crate) struct LogQueue {
    first: usize,
    length: usize,
    dropped: u32,
}

impl LogQueue {
    /// Queues `record` in `table`, dropping the oldest if the table is full.
    pub(crate) fn push(&mut self, table: &mut [LogRecord], record: LogRecord) {
        let capacity = table.len();
        if capacity == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        if self.length == capacity {
            self.first = next_index(self.first, capacity);
            self.length = self.length.saturating_sub(1);
            self.dropped = self.dropped.saturating_add(1);
        }
        let slot = self.first.checked_add(self.length).map_or(0, |end| end.checked_rem(capacity).unwrap_or(0));
        if let Some(entry) = table.get_mut(slot) {
            *entry = record;
            self.length = self.length.saturating_add(1);
        }
    }

    /// The oldest record, with the number dropped before it.
    pub(crate) fn pop(&mut self, table: &mut [LogRecord]) -> Option<LogRecord> {
        if self.length == 0 {
            return None;
        }
        let entry = table.get_mut(self.first)?;
        let mut record = core::mem::take(entry);
        record.dropped_before = core::mem::take(&mut self.dropped);
        self.first = next_index(self.first, table.len());
        self.length = self.length.saturating_sub(1);
        Some(record)
    }
}

/// The index after `index` in a ring of `capacity` entries.
fn next_index(index: usize, capacity: usize) -> usize {
    index.checked_add(1).and_then(|next| next.checked_rem(capacity)).unwrap_or(0)
}
