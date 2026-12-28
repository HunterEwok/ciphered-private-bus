// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The place in the source that a failure names: the name of the file and the line, the same text
//! wherever the library is built.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::failure::{copy_of, here, without_folders};

/// The folders whose files name places: the sources of this crate and of the C interface.
const SOURCE_FOLDERS: [&str; 2] =
    [concat!(env!("CARGO_MANIFEST_DIR"), "/src"), concat!(env!("CARGO_MANIFEST_DIR"), "/../cpb-ffi/src")];
/// How a file names a place.
const NAMES_A_PLACE: &str = concat!("here", "!()");
/// The extension of a source file.
const SOURCE_EXTENSION: &str = "rs";
/// The name of this file.
const THIS_FILE: &str = "unit_failure.rs";

/// The source files under `folder`, in its folders too.
fn source_files(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(next) = folders.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == SOURCE_EXTENSION) {
                files.push(path);
            }
        }
    }
    files
}

#[test]
fn a_place_is_the_name_of_its_file_and_its_line() {
    let (place, line) = (here!(), line!());
    assert_eq!(place.to_str().unwrap(), format!("{THIS_FILE}:{line}"));
}

#[test]
fn the_folders_of_a_path_are_left_out_with_either_separator() {
    let cases = [
        ("crates/cpb/src/device/mod.rs:12", "mod.rs:12"),
        ("crates/cpb/src\\device\\mod.rs:12", "mod.rs:12"),
        ("D:\\registry\\src\\device\\host.rs:7", "host.rs:7"),
        ("/registry/src/device/host.rs:7", "host.rs:7"),
        ("mod.rs:12", "mod.rs:12"),
        ("folder/", ""),
        ("", ""),
    ];
    for (path, name) in cases {
        assert_eq!(without_folders(path.as_bytes()), name.as_bytes(), "{path}");
    }
}

#[test]
fn a_copy_has_the_bytes_and_zeros_after_them() {
    const TEXT: &[u8] = b"mod.rs:12";
    const SHORTER: usize = 3;
    const LONGER: usize = 12;
    const NONE: usize = 0;
    assert_eq!(copy_of::<{ TEXT.len() }>(TEXT), TEXT);
    assert_eq!(copy_of::<SHORTER>(TEXT), TEXT[..SHORTER]);
    let longer = copy_of::<LONGER>(TEXT);
    assert_eq!(longer[..TEXT.len()], *TEXT);
    assert!(longer[TEXT.len()..].iter().all(|byte| *byte == 0));
    assert_eq!(copy_of::<NONE>(TEXT), [0_u8; NONE]);
}

#[test]
fn no_two_files_that_name_a_place_have_the_same_name() {
    let mut named: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for folder in SOURCE_FOLDERS {
        for file in source_files(Path::new(folder)) {
            if std::fs::read_to_string(&file).unwrap().contains(NAMES_A_PLACE) {
                let name = file.file_name().unwrap().to_str().unwrap().to_owned();
                named.entry(name).or_default().push(file);
            }
        }
    }
    // This file and the others of the crate that name places are found.
    assert!(named.contains_key(THIS_FILE) && named.len() > SOURCE_FOLDERS.len());
    let repeated: Vec<_> = named.values().filter(|files| files.len() > 1).collect();
    assert!(repeated.is_empty(), "{repeated:?}");
}
