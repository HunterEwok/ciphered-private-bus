// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the unit tests share.

use std::path::{Path, PathBuf};

use crate::device::{Device, OwnProtocols};
use crate::errors::{Details, Errors};
use crate::owner::OwnerPaths;
use crate::session::open_device;

/// A directory of one test, deleted with all it holds at the end.
pub(crate) struct TestDirectory(PathBuf);

impl TestDirectory {
    pub(crate) fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("cpb-tcp-example-{}-{name}", std::process::id()));
        let made = std::fs::create_dir(&path);
        assert!(made.is_ok(), "{}: {made:?}", path.display());
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The directories of a host and of its group owner in a test.
pub(crate) struct HostPlace {
    directory: TestDirectory,
}

impl HostPlace {
    pub(crate) fn new(name: &str) -> Self {
        Self { directory: TestDirectory::new(name) }
    }

    pub(crate) fn data(&self) -> PathBuf {
        self.directory.path().join("host")
    }

    pub(crate) fn owner(&self) -> PathBuf {
        self.directory.path().join("owner")
    }

    fn next_owner(&self) -> PathBuf {
        self.directory.path().join("next-owner")
    }

    /// The device of the host with both directories of the group owner, as `init-host` opens it.
    pub(crate) fn open(&self) -> Device {
        let (owner, next_owner) = (self.owner(), self.next_owner());
        let paths = OwnerPaths { owner: &owner, next_owner: Some(&next_owner) };
        let errors = Errors::new(Details::Shown);
        let opened = open_device(&self.data(), Some(paths), true, OwnProtocols::None, errors);
        opened.map_err(|(failure, _)| failure).unwrap()
    }

    pub(crate) fn log(&self) -> String {
        std::fs::read_to_string(self.data().join("log.txt")).unwrap()
    }
}
