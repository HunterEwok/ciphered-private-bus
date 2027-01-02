// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How errors are shown: always a short phrase, and under it the cause if the program shows details.
//! Every error that is shown goes into the log with its cause.

use std::io::{self, Write};
use std::path::Path;
use std::time::Instant;

use crate::failure::Failure;
use crate::log_file::{LogFile, Place, Quota};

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
    log: Option<Box<LogFile>>,
    quotas: Box<Quotas>,
}

/// How much of what others can cause the log still takes.
#[derive(Debug, Default)]
struct Quotas {
    discarded: Quota,
    connections: Quota,
}

/// What others can cause as often as they like, so that the log takes only so many of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Frequent {
    /// A message that the logical device discarded.
    DiscardedMessage,
    /// A connection that began or ended.
    Connection,
}

impl Errors {
    /// Shows errors with `details`; there is no log yet.
    pub(crate) fn new(details: Details) -> Self {
        Self { details, log: None, quotas: Box::default() }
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
        self.log = Some(Box::new(log));
        Ok(())
    }

    /// Puts `entry` into the log only.
    pub(crate) fn note(&mut self, entry: &str) {
        // A log that cannot be written is told with the next error that is shown.
        let _ = self.write_log(entry);
    }

    /// The same for what others can cause; `false` if there were too many of them and `entry` is left
    /// out.
    pub(crate) fn note_frequent(&mut self, what: Frequent, entry: &str) -> bool {
        let quota = match what {
            Frequent::DiscardedMessage => &mut self.quotas.discarded,
            Frequent::Connection => &mut self.quotas.connections,
        };
        let Place::Taken { left_out_before } = quota.count(Instant::now()) else { return false };
        if left_out_before > 0 {
            self.note(&format!("{left_out_before} entries of this kind were left out: {what:?}"));
        }
        self.note(entry);
        true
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
        self.put_on(failure, ERROR_MARK, ERROR_MARK, screen)
    }

    /// Tells on the standard error output what the program waits for, which is no error yet: the
    /// phrase of `failure` says it, and its cause says why.
    pub(crate) fn tell_wait(&mut self, failure: &Failure) {
        // As in `show`.
        let _ = self.tell_wait_on(failure, &mut io::stderr().lock());
    }

    /// The same on `screen`. The phrase stands there without a mark; the log and the cause are those
    /// of an error.
    pub(crate) fn tell_wait_on(&mut self, failure: &Failure, screen: &mut dyn Write) -> io::Result<()> {
        self.put_on(failure, "", WAIT_MARK, screen)
    }

    fn put_on(
        &mut self,
        failure: &Failure,
        mark_on_screen: &str,
        mark_in_log: &str,
        screen: &mut dyn Write,
    ) -> io::Result<()> {
        let logged = self.write_log(&format!("{mark_in_log}{}\n{}", failure.phrase, failure.cause));
        writeln!(screen, "{mark_on_screen}{}", failure.phrase)?;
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

/// What stands before the phrase of an error, on the screen and in the log.
const ERROR_MARK: &str = "error: ";

/// What stands in the log before the phrase of something the program waits for.
const WAIT_MARK: &str = "waiting: ";

#[cfg(test)]
#[path = "unit_errors.rs"]
mod unit_errors;
