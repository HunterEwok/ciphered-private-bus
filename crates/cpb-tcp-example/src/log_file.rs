// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The log of the program: a file only its owner reads, with a limited length.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::files::append_private;

/// Bytes after which the log begins again; the full file is kept as the one before.
const LONGEST_LOG: u64 = 4 * 1024 * 1024;
/// What is added to the name of the log for the full file before it.
const EARLIER_LOG_EXTENSION: &str = "earlier";
/// What stands before each further line of one entry.
const CONTINUATION: &str = "\n    ";

/// The open log.
#[derive(Debug)]
pub(crate) struct LogFile {
    path: PathBuf,
    file: File,
    length: u64,
}

impl LogFile {
    /// Opens the log at `path`, or makes it.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = append_private(path)?;
        let length = file.metadata()?.len();
        Ok(Self { path: path.to_owned(), file, length })
    }

    /// Adds `entry` with the time.
    pub(crate) fn write(&mut self, entry: &str) -> io::Result<()> {
        if self.length >= LONGEST_LOG {
            std::fs::rename(&self.path, self.path.with_extension(EARLIER_LOG_EXTENSION))?;
            self.file = append_private(&self.path)?;
            self.length = 0;
        }
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let entry = entry.replace('\n', CONTINUATION);
        let line = format!("{}.{:03} {entry}\n", time.as_secs(), time.subsec_millis());
        self.file.write_all(line.as_bytes())?;
        self.length = self.length.saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}
