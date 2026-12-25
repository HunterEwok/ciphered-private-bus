// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The log of the program: a file only its owner reads, with a limited length.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use core::time::Duration;

use crate::files::append_private;

/// Bytes after which the log begins again; the full file is kept as the one before.
const LONGEST_LOG: u64 = 4 * 1024 * 1024;
/// What is added to the name of the log for the full file before it.
const EARLIER_LOG_EXTENSION: &str = "old";
/// What stands before each further line of one entry.
const CONTINUATION: &str = "\n    ";
/// The most entries of one kind that others can cause, in one [`QUOTA_TIME`].
const MOST_FREQUENT_ENTRIES: u32 = 100;
/// The time for which [`MOST_FREQUENT_ENTRIES`] are counted.
const QUOTA_TIME: Duration = Duration::from_secs(60);

/// The open log.
#[derive(Debug)]
pub(crate) struct LogFile {
    path: PathBuf,
    file: File,
    length: u64,
    /// The length at which it begins again.
    longest: u64,
}

impl LogFile {
    /// Opens the log at `path`, or makes it.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Self::open_with(path, LONGEST_LOG)
    }

    fn open_with(path: &Path, longest: u64) -> io::Result<Self> {
        let file = append_private(path)?;
        let length = file.metadata()?.len();
        Ok(Self { path: path.to_owned(), file, length, longest })
    }

    /// Adds `entry` with the time.
    pub(crate) fn write(&mut self, entry: &str) -> io::Result<()> {
        if self.length >= self.longest
            && let Err(error) = self.begin_again()
        {
            // The log goes on in the file it has, and tries again after as many bytes.
            self.length = 0;
            self.add(&format!("the log could not begin again: {error}"))?;
        }
        self.add(entry)
    }

    fn begin_again(&mut self) -> io::Result<()> {
        std::fs::rename(&self.path, self.path.with_extension(EARLIER_LOG_EXTENSION))?;
        self.file = append_private(&self.path)?;
        self.length = 0;
        Ok(())
    }

    fn add(&mut self, entry: &str) -> io::Result<()> {
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let line = format!("{}.{:03} {}\n", time.as_secs(), time.subsec_millis(), harmless(entry));
        self.file.write_all(line.as_bytes())?;
        self.length = self.length.saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}

/// `entry` with its further lines set in, and every other control character written as an escape, so
/// that no entry imitates another one or moves the cursor of whoever reads the log.
fn harmless(entry: &str) -> String {
    entry.chars().fold(String::with_capacity(entry.len()), |mut text, character| {
        match character {
            '\n' => text.push_str(CONTINUATION),
            control if control.is_control() => text.extend(control.escape_default()),
            other => text.push(other),
        }
        text
    })
}

/// How many entries of one kind the log still takes: whoever reaches the port can cause them, and
/// without a limit they would push everything else out of the log.
#[derive(Debug, Default)]
pub(crate) struct Quota {
    began: Option<Instant>,
    taken: u32,
    left_out: u32,
}

/// What becomes of an entry that others can cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// It goes into the log, after a line that says how many were left out before it.
    Taken { left_out_before: u32 },
    /// It is left out.
    LeftOut,
}

impl Quota {
    /// Counts one entry at `now`.
    pub(crate) fn count(&mut self, now: Instant) -> Place {
        let ended = self.began.is_none_or(|began| now.saturating_duration_since(began) >= QUOTA_TIME);
        let left_out_before = if ended { self.left_out } else { 0 };
        if ended {
            *self = Self { began: Some(now), taken: 0, left_out: 0 };
        }
        if self.taken >= MOST_FREQUENT_ENTRIES {
            self.left_out = self.left_out.saturating_add(1);
            return Place::LeftOut;
        }
        self.taken = self.taken.saturating_add(1);
        Place::Taken { left_out_before }
    }
}

#[cfg(test)]
#[path = "unit_log_file.rs"]
mod unit_log_file;
