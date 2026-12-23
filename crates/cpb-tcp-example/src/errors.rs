// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How errors are shown: always a short phrase, and under it the cause if the program shows details.
//! Every error that is shown goes into the log with its cause.

use std::io::{self, Write};
use std::path::Path;

use crate::failure::Failure;
use crate::log_file::LogFile;

/// Whether the cause stands under the phrase on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Details {
    /// Yes: the default of a debug build, and of any build with `--error-details`.
    Shown,
    /// No, the cause is in the log only: the default of a release build.
    InLogOnly,
}

impl Details {
    /// What this build does, `asked` being whether the person gave `--error-details`.
    pub(crate) const fn of_build(debug_build: bool, asked: bool) -> Self {
        if debug_build || asked { Self::Shown } else { Self::InLogOnly }
    }
}

/// Shows errors and keeps the log.
#[derive(Debug)]
pub(crate) struct Errors {
    details: Details,
    log: Option<LogFile>,
}

impl Errors {
    /// Shows errors with `details`; there is no log yet.
    pub(crate) const fn new(details: Details) -> Self {
        Self { details, log: None }
    }

    /// Whether the cause is shown.
    pub(crate) const fn details(&self) -> Details {
        self.details
    }

    /// Writes the log to the file at `path` from now on.
    pub(crate) fn open_log(&mut self, path: &Path) -> Result<(), Failure> {
        let log = LogFile::open(path).map_err(|error| {
            Failure::system("The log of the program cannot be opened.", format!("open {}", path.display()), error)
        })?;
        self.log = Some(log);
        Ok(())
    }

    /// Puts `entry` into the log only.
    pub(crate) fn note(&mut self, entry: &str) {
        // A log that cannot be written is told with the next error that is shown.
        let _ = self.write_log(entry);
    }

    fn write_log(&mut self, entry: &str) -> io::Result<()> {
        self.log.as_mut().map_or_else(|| Err(io::Error::other("there is no log yet")), |log| log.write(entry))
    }

    /// Shows `failure` on the standard error output.
    pub(crate) fn show(&mut self, failure: &Failure) {
        // There is no place left to tell that the standard error output is closed; the log has it.
        let _ = self.show_on(failure, &mut io::stderr().lock());
    }

    /// Shows `failure` on `screen` and logs it. If the log does not take it, the cause is shown in
    /// every build, since it would be lost.
    pub(crate) fn show_on(&mut self, failure: &Failure, screen: &mut dyn Write) -> io::Result<()> {
        let logged = self.write_log(&format!("error: {}\n{}", failure.phrase, failure.cause));
        writeln!(screen, "error: {}", failure.phrase)?;
        if self.details == Details::Shown || logged.is_err() {
            for line in failure.cause.to_string().lines() {
                writeln!(screen, "  {line}")?;
            }
        }
        if let (Err(error), Some(_)) = (logged, &self.log) {
            writeln!(screen, "  the log cannot be written: {error}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "unit_errors.rs"]
mod unit_errors;
