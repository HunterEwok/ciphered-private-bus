// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of the logical device: one file for each, in the directory of the device.

use std::io;
use std::path::{Path, PathBuf};

use crate::failure::Failure;
use crate::files::{Earlier, PrivateDirectory, SecretBytes, Unsuitable, UnsuitablePath, read_secret};

/// The directory of the records in that of the device.
const RECORDS_DIRECTORY: &str = "records";
/// The ending of the file of a record.
const RECORD_ENDING: &str = ".record";
/// What stands between the kind and the index of a record in the name of its file.
const NAME_SEPARATOR: char = '-';
/// The name of the log in the directory of the device.
const LOG_FILE: &str = "log.txt";

/// Which record of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordName {
    pub(crate) kind: u32,
    pub(crate) index: u32,
}

impl RecordName {
    fn file(self) -> String {
        format!("{}{NAME_SEPARATOR}{}{RECORD_ENDING}", self.kind, self.index)
    }

    /// The record of a file. Its kind may be one that this version of the logical device does not know:
    /// the logical device says so when it is given the record (`api.md` 5.2).
    fn of_file(name: &str) -> Option<Self> {
        let (kind, index) = name.strip_suffix(RECORD_ENDING)?.split_once(NAME_SEPARATOR)?;
        Some(Self { kind: kind.parse().ok()?, index: index.parse().ok()? })
    }
}

/// The directory of one device.
#[derive(Debug)]
pub(crate) struct Storage {
    /// Held for its lock.
    _device: PrivateDirectory,
    records: PrivateDirectory,
    log: PathBuf,
}

/// Opens a directory of the program, with the phrase that tells the person what to do.
pub(crate) fn open_directory(path: &Path, create: bool) -> Result<PrivateDirectory, Failure> {
    PrivateDirectory::open(path, create).map_err(|error| {
        let shown = path.display();
        let phrase = unsuitable_phrase(&error).unwrap_or_else(|| match error.kind() {
            io::ErrorKind::ResourceBusy => format!("Another program uses the directory {shown} now."),
            io::ErrorKind::PermissionDenied => {
                format!("This computer does not let you use the directory {shown}. It may belong to another user.")
            }
            io::ErrorKind::NotFound => format!("There is no directory {shown}."),
            _ => format!("The directory {shown} cannot be used."),
        });
        Failure::system(phrase, format!("open {shown}"), error)
    })
}

/// What the person can do about a file or a directory that the program does not use, if that is the
/// error.
fn unsuitable_phrase(error: &io::Error) -> Option<String> {
    let UnsuitablePath { path, why } = UnsuitablePath::of(error)?;
    let path = path.display();
    Some(match why {
        Unsuitable::DirectoryOpenToOthers => {
            format!("The directory {path} must be open to you alone. This command does it: chmod 700 '{path}'")
        }
        Unsuitable::FileOpenToOthers => {
            format!("The file {path} must be open to you alone. This command does it: chmod 600 '{path}'")
        }
        Unsuitable::NoFile => format!("{path} must be a file of its own, and it is a link or a directory."),
    })
}

impl Storage {
    /// Opens the directory of a device; with `create` makes it if there is none.
    pub(crate) fn open(path: &Path, create: bool) -> Result<Self, Failure> {
        let device = open_directory(path, create)?;
        // The first program that was stopped at the wrong moment may have left only the outer one.
        let records = open_directory(&device.file(RECORDS_DIRECTORY), true)?;
        let log = device.file(LOG_FILE);
        Ok(Self { _device: device, records, log })
    }

    /// The path of the log.
    pub(crate) fn log_path(&self) -> &Path {
        &self.log
    }

    /// Every record that is held.
    pub(crate) fn load(&self) -> Result<Vec<(RecordName, SecretBytes)>, Failure> {
        let failed =
            |action: String| move |error| Failure::system("The files of this device cannot be read.", action, error);
        let names = self.records.names().map_err(failed("list the records".to_owned()))?;
        let mut records = Vec::new();
        for file in names {
            let Some(name) = RecordName::of_file(&file) else { continue };
            let path = self.records.file(&file);
            let bytes = read_secret(&path).map_err(failed(format!("read {}", path.display())))?;
            records.push((name, bytes));
        }
        Ok(records)
    }

    /// Stores a record so that it stays after a loss of power. Gives the file it replaced.
    pub(crate) fn write(&self, name: RecordName, bytes: &[u8]) -> io::Result<Earlier> {
        self.records.write(&name.file(), bytes)
    }

    /// Deletes a record in the same way.
    pub(crate) fn delete(&self, name: RecordName) -> io::Result<Earlier> {
        self.records.remove(&name.file())
    }
}

#[cfg(test)]
#[path = "unit_storage.rs"]
mod unit_storage;
