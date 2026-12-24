// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Files that only their owner reads, written so that a loss of power leaves either the old file or
//! the new one whole.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The permissions of a file: its owner reads and writes it.
const OWNER_FILE: u32 = 0o600;
/// The permissions of a directory: its owner lists and changes it.
const OWNER_DIRECTORY: u32 = 0o700;
/// The permissions of everyone else.
const EVERYONE_ELSE: u32 = 0o077;
/// The file whose lock says that a program uses the directory.
const LOCK_FILE: &str = "lock";
/// The directory that holds a directory.
const PARENT: &str = "..";
/// The ending of a file that is not written whole yet.
const UNFINISHED_ENDING: &str = ".unfinished";

/// Bytes that are erased when they are dropped.
pub(crate) struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// `length` zero bytes, to be filled in place.
    pub(crate) fn zeroed(length: usize) -> Self {
        Self(vec![0; length])
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        cpb::device::erase(&mut self.0);
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "SecretBytes({} bytes)", self.0.len())
    }
}

/// Writes the names that the directory at `path` holds to the disk.
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Opens a file for its owner alone, to add to its end.
pub(crate) fn append_private(path: &Path) -> io::Result<File> {
    OpenOptions::new().append(true).create(true).mode(OWNER_FILE).open(path)
}

/// Reads a whole file of secret bytes.
pub(crate) fn read_secret(path: &Path) -> io::Result<SecretBytes> {
    let mut file = File::open(path)?;
    let length = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    let mut bytes = SecretBytes::zeroed(length);
    file.read_exact(bytes.as_mut_slice())?;
    Ok(bytes)
}

/// The file that another one replaced, or that was deleted: it has no name any more, and
/// [`Self::erase`] writes over what it held.
#[derive(Debug)]
#[must_use = "a file that held a secret is to be erased"]
pub(crate) struct Earlier(Option<File>);

impl Earlier {
    /// Writes zeros over the bytes of the file. A file system that writes to a new place each time
    /// keeps the old bytes all the same (README.md).
    pub(crate) fn erase(self) -> io::Result<()> {
        let Some(mut file) = self.0 else { return Ok(()) };
        let length = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;
        io::copy(&mut io::repeat(0).take(length), &mut file)?;
        file.sync_all()
    }
}

/// A directory of this program that no other program uses at the same time.
#[derive(Debug)]
pub(crate) struct PrivateDirectory {
    path: PathBuf,
    /// Holds the lock until it is closed.
    _lock: File,
}

impl PrivateDirectory {
    /// Opens the directory at `path`; with `create` makes it if there is none.
    ///
    /// # Errors
    ///
    /// Also `PermissionDenied` if other users can reach the directory, and `ResourceBusy` if another
    /// program uses it.
    pub(crate) fn open(path: &Path, create: bool) -> io::Result<Self> {
        if create {
            DirBuilder::new().recursive(true).mode(OWNER_DIRECTORY).create(path)?;
            sync_directory(&path.join(PARENT))?;
        }
        if fs::metadata(path)?.permissions().mode() & EVERYONE_ELSE != 0 {
            let text = "other users of this computer can reach the directory; chmod 700 closes it to them";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, text));
        }
        let lock = append_private(&path.join(LOCK_FILE))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::ResourceBusy, "another program holds the lock of the directory")
            }
            TryLockError::Error(error) => error,
        })?;
        let directory = Self { path: path.to_owned(), _lock: lock };
        directory.remove_unfinished()?;
        Ok(directory)
    }

    /// The path of the file `name`.
    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The names of the files.
    pub(crate) fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            // Every file of this program has a name in ASCII.
            names.extend(entry?.file_name().into_string());
        }
        names.sort();
        Ok(names)
    }

    /// Writes the file `name` in place of the one before. Once this returns, the new file stays after
    /// a loss of power.
    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> io::Result<Earlier> {
        let unfinished = self.file(&format!("{name}{UNFINISHED_ENDING}"));
        let mut file = OpenOptions::new().write(true).create_new(true).mode(OWNER_FILE).open(&unfinished)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let earlier = self.open_earlier(name)?;
        fs::rename(&unfinished, self.file(name))?;
        self.sync()?;
        Ok(earlier)
    }

    /// Deletes the file `name`, if there is one, so that it stays deleted after a loss of power.
    pub(crate) fn remove(&self, name: &str) -> io::Result<Earlier> {
        let earlier = self.open_earlier(name)?;
        if earlier.0.is_some() {
            fs::remove_file(self.file(name))?;
            self.sync()?;
        }
        Ok(earlier)
    }

    fn open_earlier(&self, name: &str) -> io::Result<Earlier> {
        match OpenOptions::new().write(true).open(self.file(name)) {
            Ok(file) => Ok(Earlier(Some(file))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Earlier(None)),
            Err(error) => Err(error),
        }
    }

    /// Writes the names of the directory to the disk.
    fn sync(&self) -> io::Result<()> {
        sync_directory(&self.path)
    }

    /// Deletes what a program that was stopped in the middle of a write left behind.
    fn remove_unfinished(&self) -> io::Result<()> {
        for name in self.names()?.iter().filter(|name| name.ends_with(UNFINISHED_ENDING)) {
            self.remove(name)?.erase()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "unit_files.rs"]
mod unit_files;
