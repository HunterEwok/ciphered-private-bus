// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Files that only their owner reads, written so that a loss of power leaves either the old file or
//! the new one whole.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The permissions of a file: its owner reads and writes it.
const OWNER_FILE: u32 = 0o600;
/// The permissions of a directory: its owner lists and changes it.
const OWNER_DIRECTORY: u32 = 0o700;
/// The permissions of everyone else.
const EVERYONE_ELSE: u32 = 0o077;
/// The file whose lock says that a program uses the directory.
const LOCK_FILE: &str = "lock";
/// The directory from which a path without a beginning goes on.
const CURRENT: &str = ".";
/// What the name of a file begins with that the system and other programs keep for themselves, such as
/// the notes of the macOS Finder.
const HIDDEN_BEGINNING: char = '.';
/// The ending of a file that is not written whole yet.
const UNFINISHED_ENDING: &str = ".unfinished";
/// The ending of a file that was replaced or deleted and whose bytes are not erased yet.
const EARLIER_ENDING: &str = ".earlier";

/// Why the program does not use a file or a directory that is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unsuitable {
    /// Other users can reach the directory.
    DirectoryOpenToOthers,
    /// Other users can reach the file.
    FileOpenToOthers,
    /// It is a link, a directory or a device, and not a file.
    NoFile,
}

/// The error for a file or a directory that the program does not use, inside an [`io::Error`].
#[derive(Debug)]
pub(crate) struct UnsuitablePath {
    pub(crate) path: PathBuf,
    pub(crate) why: Unsuitable,
}

impl UnsuitablePath {
    fn error(path: &Path, why: Unsuitable) -> io::Error {
        let kind = match why {
            Unsuitable::DirectoryOpenToOthers | Unsuitable::FileOpenToOthers => io::ErrorKind::PermissionDenied,
            Unsuitable::NoFile => io::ErrorKind::InvalidInput,
        };
        io::Error::new(kind, Self { path: path.to_owned(), why })
    }

    /// The one that `error` carries, if it does.
    pub(crate) fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl core::fmt::Display for UnsuitablePath {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let why = match self.why {
            Unsuitable::DirectoryOpenToOthers => "other users of this computer can reach the directory",
            Unsuitable::FileOpenToOthers => "other users of this computer can reach the file",
            Unsuitable::NoFile => "this is a link or a directory and not a file",
        };
        write!(formatter, "{why}: {}", self.path.display())
    }
}

impl core::error::Error for UnsuitablePath {}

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

/// Makes the directory at `path` with every missing one above it, each for its owner alone, and
/// writes the name of each to the disk.
fn make_directories(path: &Path) -> io::Result<()> {
    let missing = path.ancestors().take_while(|path| !path.as_os_str().is_empty() && !path.exists());
    for directory in missing.collect::<Vec<_>>().into_iter().rev() {
        DirBuilder::new().recursive(true).mode(OWNER_DIRECTORY).create(directory)?;
        let above = directory.parent().filter(|above| !above.as_os_str().is_empty());
        sync_directory(above.unwrap_or_else(|| Path::new(CURRENT)))?;
    }
    Ok(())
}

/// Refuses what is no file, and a file that other users can reach.
fn check_file(path: &Path, metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(UnsuitablePath::error(path, Unsuitable::NoFile));
    }
    if metadata.mode() & EVERYONE_ELSE != 0 {
        return Err(UnsuitablePath::error(path, Unsuitable::FileOpenToOthers));
    }
    Ok(())
}

/// Opens the file at `path` as `options` say, and never what a link there leads to.
fn open_file(path: &Path, options: &OpenOptions) -> io::Result<File> {
    let named = fs::symlink_metadata(path)?;
    check_file(path, &named)?;
    let file = options.open(path)?;
    let opened = file.metadata()?;
    // The name was given to something else in between.
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(UnsuitablePath::error(path, Unsuitable::NoFile));
    }
    Ok(file)
}

/// The same; `None` if there is no file.
fn open_file_if_any(path: &Path, options: &OpenOptions) -> io::Result<Option<File>> {
    match open_file(path, options) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Opens a file for its owner alone, to add to its end.
pub(crate) fn append_private(path: &Path) -> io::Result<File> {
    if let Some(file) = open_file_if_any(path, OpenOptions::new().append(true))? {
        return Ok(file);
    }
    // A link that leads nowhere counts as something that is there.
    OpenOptions::new().append(true).create_new(true).mode(OWNER_FILE).open(path)
}

/// Reads a whole file of secret bytes.
pub(crate) fn read_secret(path: &Path) -> io::Result<SecretBytes> {
    let mut file = open_file(path, OpenOptions::new().read(true))?;
    let length = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    let mut bytes = SecretBytes::zeroed(length);
    file.read_exact(bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Writes zeros over the bytes of `file`. A file system that writes to a new place each time keeps
/// the old bytes all the same (README.md).
fn write_zeros(file: &mut File) -> io::Result<()> {
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    io::copy(&mut io::repeat(0).take(length), file)?;
    file.sync_all()
}

/// The file that another one replaced, or that was deleted: [`Self::erase`] writes over what it held.
/// Until then it has a name of its own, by which the program finds it again after a loss of power.
#[derive(Debug)]
#[must_use = "a file that held a secret is to be erased"]
pub(crate) struct Earlier(Option<EarlierFile>);

#[derive(Debug)]
struct EarlierFile {
    file: File,
    /// Its name; none on a file system that gives no file two names.
    path: Option<PathBuf>,
}

impl Earlier {
    /// Writes zeros over the bytes of the file and deletes it.
    pub(crate) fn erase(self) -> io::Result<()> {
        let Some(EarlierFile { mut file, path }) = self.0 else { return Ok(()) };
        write_zeros(&mut file)?;
        path.map_or(Ok(()), fs::remove_file)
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
    /// Also [`UnsuitablePath`] if other users can reach the directory or a file in it, or if a link stands
    /// in place of a file, and `ResourceBusy` if another program uses the directory.
    pub(crate) fn open(path: &Path, create: bool) -> io::Result<Self> {
        if create {
            make_directories(path)?;
        }
        if fs::metadata(path)?.mode() & EVERYONE_ELSE != 0 {
            return Err(UnsuitablePath::error(path, Unsuitable::DirectoryOpenToOthers));
        }
        let lock = append_private(&path.join(LOCK_FILE))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::ResourceBusy, "another program holds the lock of the directory")
            }
            TryLockError::Error(error) => error,
        })?;
        let directory = Self { path: path.to_owned(), _lock: lock };
        directory.check_files()?;
        directory.finish_interrupted()?;
        Ok(directory)
    }

    /// The path of the file `name`.
    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The names of what the program holds here.
    pub(crate) fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            // Every file of this program has a name in ASCII.
            names.extend(entry?.file_name().into_string());
        }
        names.retain(|name| name != LOCK_FILE && !name.starts_with(HIDDEN_BEGINNING));
        names.sort();
        Ok(names)
    }

    /// Refuses a link and a file that other users can reach, also one that the program needs only later.
    fn check_files(&self) -> io::Result<()> {
        for name in self.names()? {
            let path = self.file(&name);
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_dir() {
                check_file(&path, &metadata)?;
            }
        }
        Ok(())
    }

    /// Writes the file `name` in place of the one before. Once this returns, the new file stays after
    /// a loss of power. A failure leaves the file before.
    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> io::Result<Earlier> {
        let unfinished = self.file(&format!("{name}{UNFINISHED_ENDING}"));
        let mut file = OpenOptions::new().write(true).create_new(true).mode(OWNER_FILE).open(&unfinished)?;
        let written = file.write_all(bytes).and_then(|()| file.sync_all()).and_then(|()| {
            let earlier = self.keep_earlier(name)?;
            fs::rename(&unfinished, self.file(name))?;
            Ok(earlier)
        });
        match written {
            Ok(earlier) => {
                self.sync()?;
                Ok(earlier)
            }
            Err(error) => {
                // The first error is the one to tell; what stays is erased when the directory is opened
                // again.
                let _ = write_zeros(&mut file).and_then(|()| fs::remove_file(&unfinished));
                Err(error)
            }
        }
    }

    /// Deletes the file `name`, if there is one, so that it stays deleted after a loss of power.
    pub(crate) fn remove(&self, name: &str) -> io::Result<Earlier> {
        let earlier = self.keep_earlier(name)?;
        if earlier.0.is_some() {
            fs::remove_file(self.file(name))?;
            self.sync()?;
        }
        Ok(earlier)
    }

    /// Gives the file `name`, if there is one, its second name.
    fn keep_earlier(&self, name: &str) -> io::Result<Earlier> {
        let Some(file) = open_file_if_any(&self.file(name), OpenOptions::new().write(true))? else {
            return Ok(Earlier(None));
        };
        let second = self.file(&format!("{name}{EARLIER_ENDING}"));
        self.finish_earlier(name)?;
        // Without it the file can still be erased, only not after a loss of power (README.md).
        let path = fs::hard_link(self.file(name), &second).ok().map(|()| second);
        Ok(Earlier(Some(EarlierFile { file, path })))
    }

    /// Writes the names of the directory to the disk.
    fn sync(&self) -> io::Result<()> {
        sync_directory(&self.path)
    }

    /// Finishes what a program that was stopped in the middle of a write left behind.
    fn finish_interrupted(&self) -> io::Result<()> {
        for name in self.names()? {
            if let Some(name) = name.strip_suffix(EARLIER_ENDING) {
                self.finish_earlier(name)?;
            } else if name.ends_with(UNFINISHED_ENDING) {
                self.erase_file(&self.file(&name))?;
            }
        }
        Ok(())
    }

    /// Erases the file that `name` stood for before, if it is still there.
    fn finish_earlier(&self, name: &str) -> io::Result<()> {
        let second = self.file(&format!("{name}{EARLIER_ENDING}"));
        let place = |path: &Path| fs::symlink_metadata(path).map(|metadata| (metadata.dev(), metadata.ino()));
        match place(&second) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            // The program was stopped before the new file took the name: this is the file in use.
            Ok(earlier) if place(&self.file(name)).is_ok_and(|used| used == earlier) => fs::remove_file(second),
            Ok(_) => self.erase_file(&second),
        }
    }

    fn erase_file(&self, path: &Path) -> io::Result<()> {
        write_zeros(&mut open_file(path, OpenOptions::new().write(true))?)?;
        fs::remove_file(path)?;
        self.sync()
    }
}

#[cfg(test)]
#[path = "unit_files.rs"]
mod unit_files;
