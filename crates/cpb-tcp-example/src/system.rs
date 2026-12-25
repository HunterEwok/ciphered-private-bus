// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What this program says of the computer it runs on in a device description, and how it names what
//! another device says of itself (`application-protocols.md` 5.1).

use core::num::NonZeroU16;

use std::fs;
use std::io;

use cpb_application_protocols::DeviceKind;

use crate::failure::Failure;

/// The values of the registry Appearance Values of Bluetooth that this program knows. The six low bits
/// of a value are a subcategory, and a value without them is the whole category.
const APPEARANCES: [(u16, &str); 5] =
    [(PHONE, "phone"), (COMPUTER, "computer"), (LAPTOP, "laptop"), (WATCH, "watch"), (SENSOR, "sensor")];
const PHONE: u16 = 0x0040;
const COMPUTER: u16 = 0x0080;
const LAPTOP: u16 = 0x0083;
const WATCH: u16 = 0x00C0;
const SENSOR: u16 = 0x0540;
/// The bits of an appearance that are its category.
const CATEGORY_BITS: u16 = 0xFFC0;

/// The name of the kind of device that another device states: that of its category if this program does
/// not know the subcategory, and `None` if it does not know the category either.
pub(crate) fn appearance_name(appearance: NonZeroU16) -> Option<&'static str> {
    let name_of = |value| APPEARANCES.iter().find(|(known, _)| *known == value).map(|(_, name)| *name);
    name_of(appearance.get()).or_else(|| name_of(appearance.get() & CATEGORY_BITS))
}

/// The files in which a system says what it is, the first that exists (os-release).
const RELEASE_FILES: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];
/// The file in which macOS says it.
const MACOS_VERSION_FILE: &str = "/System/Library/CoreServices/SystemVersion.plist";

/// The operating system under this program. A text that is empty is not known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OperatingSystem {
    name: String,
    version: String,
}

impl OperatingSystem {
    pub(crate) fn new(name: &str, version: &str) -> Self {
        Self { name: name.to_owned(), version: version.to_owned() }
    }

    /// The name that the program was built for, which is written as in os-release: `linux` or `macos`.
    fn built_for(version: &str) -> Self {
        Self::new(std::env::consts::OS, version)
    }

    /// The system of this computer, and why no more than its name is known if its file cannot be read.
    pub(crate) fn of_this_computer() -> (Self, Option<Failure>) {
        let read = if cfg!(target_os = "macos") {
            read_first(&[MACOS_VERSION_FILE]).map(|text| Self::built_for(product_version(&text).unwrap_or_default()))
        } else {
            read_first(&RELEASE_FILES).map(|text| Self::of_release_file(&text))
        };
        match read {
            Ok(system) => (system, None),
            Err(failure) => (Self::built_for(""), Some(failure)),
        }
    }

    /// The system that a file os-release describes. A distribution of Linux has a name of its own there.
    fn of_release_file(text: &str) -> Self {
        let version = release_value(text, "VERSION_ID").unwrap_or_default();
        release_value(text, "ID").map_or_else(|| Self::built_for(version), |name| Self::new(name, version))
    }

    /// What the device description says with it. The program cannot tell a laptop from another computer,
    /// so it states the category alone.
    pub(crate) fn kind(self) -> DeviceKind<'static> {
        // The one logical device lives as long as the program.
        DeviceKind { os_name: self.name.leak(), os_version: self.version.leak(), ..computer() }
    }
}

/// The kind of this device without its operating system.
pub(crate) fn computer() -> DeviceKind<'static> {
    DeviceKind { appearance: NonZeroU16::new(COMPUTER), ..DeviceKind::default() }
}

/// The text of the first of `paths` that exists.
fn read_first(paths: &[&str]) -> Result<String, Failure> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for path in paths {
        match fs::read_to_string(path) {
            Ok(text) => return Ok(text),
            Err(error) => last = error,
        }
        if last.kind() != io::ErrorKind::NotFound {
            break;
        }
    }
    let action = format!("read {}", paths.join(" or "));
    Err(Failure::system("The version of the operating system is not known.", action, last))
}

/// The value of a variable in a file os-release, without its quotation marks; `None` if it is not set
/// or empty. The last of several assignments counts, as in a shell.
fn release_value<'t>(text: &'t str, variable: &str) -> Option<&'t str> {
    let mut assigned = text.lines().filter_map(|line| line.trim().split_once('='));
    let (_, value) = assigned.rfind(|(name, _)| *name == variable)?;
    let unquoted = ['"', '\''].iter().find_map(|mark| value.strip_prefix(*mark)?.strip_suffix(*mark));
    Some(unquoted.unwrap_or(value)).filter(|value| !value.is_empty())
}

/// The version of macOS in its file, a property list in XML: the string after the key.
fn product_version(text: &str) -> Option<&str> {
    let (_, after_key) = text.split_once("<key>ProductVersion</key>")?;
    let (version, _) = after_key.trim_start().strip_prefix("<string>")?.split_once("</string>")?;
    Some(version)
}

#[cfg(test)]
#[path = "unit_system.rs"]
mod unit_system;
