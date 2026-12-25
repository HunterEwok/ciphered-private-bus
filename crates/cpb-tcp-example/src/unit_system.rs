// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

#[test]
fn a_release_file_is_read_as_a_shell_would() {
    for (text, name, version) in [
        ("PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n", "ubuntu", "24.04"),
        ("ID='opensuse-leap'\nVERSION_ID='15.6'\n", "opensuse-leap", "15.6"),
        ("# ID=other\nID=arch\nBUILD_ID=rolling\n", "arch", ""),
        ("ID=first\nID=second\n", "second", ""),
    ] {
        assert_eq!(OperatingSystem::of_release_file(text), OperatingSystem::new(name, version), "{text}");
    }
    // A file that does not name the system leaves it the name that every system of its kind has.
    for text in ["", "ID=\nVERSION_ID=1\n", "ID=\"\"\nVERSION_ID=1\n"] {
        assert_eq!(OperatingSystem::of_release_file(text).name, std::env::consts::OS, "{text}");
    }
}

#[test]
fn the_version_of_macos_is_the_string_after_its_key() {
    let file = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\
        \t<key>ProductBuildVersion</key>\n\t<string>25C56</string>\n\
        \t<key>ProductVersion</key>\n\t<string>26.2</string>\n</dict>\n</plist>\n";
    assert_eq!(product_version(file), Some("26.2"));
    assert_eq!(product_version("<key>ProductVersion</key><integer>26</integer>"), None);
    assert_eq!(product_version(""), None);
}

#[test]
fn this_computer_states_a_name_that_the_protocol_permits() {
    let (this, failure) = OperatingSystem::of_this_computer();
    assert!(!this.name.is_empty(), "{failure:?}");
    let kind = this.kind();
    assert_eq!(kind.appearance.map(NonZeroU16::get), Some(COMPUTER));
    let permitted = |character: u8| matches!(character, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-');
    assert!(kind.os_name.bytes().all(permitted), "{kind:?}");
}

#[test]
fn a_file_that_is_not_there_gives_way_to_the_next() {
    let missing = "/nonexistent/os-release";
    assert!(read_first(&[missing, "/dev/null"]).unwrap().is_empty());
    let cause = read_first(&[missing]).unwrap_err().cause.to_string();
    assert!(cause.contains("NotFound") && cause.contains(missing), "{cause}");
    // One that is there and cannot be read does not.
    assert!(read_first(&["/", "/dev/null"]).is_err());
}

#[test]
fn an_appearance_that_is_not_known_is_named_by_its_category() {
    const TABLET_COMPUTER: u16 = 0x0087;
    const CLOCK: u16 = 0x0100;
    for (value, name) in [
        (LAPTOP, Some("laptop")),
        (COMPUTER, Some("computer")),
        (TABLET_COMPUTER, Some("computer")),
        (CLOCK, None),
        (u16::MAX, None),
    ] {
        assert_eq!(appearance_name(NonZeroU16::new(value).unwrap()), name, "{value:#06x}");
    }
}
