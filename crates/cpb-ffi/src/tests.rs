// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the interface against the header and the description they are built from.

use super::*;
use cpb::codec::REGISTERED_SUITES;
use cpb::device::bootstrap_codes::CodeCloseReason;

pub(crate) const HEADER: &str = include_str!("../../../include/cpb.h");
const DESCRIPTION: &str = include_str!("../../../docs/spec/api.toml");
const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");
const OWN_MANIFEST: &str = include_str!("../Cargo.toml");
const MLDSA_NATIVE_MANIFEST: &str = include_str!("../../cpb-mldsa-native/Cargo.toml");

/// The value of `#define NAME valueu` in the header.
fn defined(name: &str) -> u32 {
    let prefix = format!("#define {name} ");
    let line = HEADER.lines().find(|line| line.starts_with(&prefix)).unwrap();
    line[prefix.len()..].trim().trim_end_matches('u').parse().unwrap()
}

/// The value of an enumeration value `NAME = value,` in the header.
fn enumerated(name: &str) -> u32 {
    let prefix = format!("{name} = ");
    let line = HEADER.lines().map(str::trim).find(|line| line.starts_with(&prefix)).unwrap();
    line[prefix.len()..].trim_end_matches(',').parse().unwrap()
}

/// Calls `cpb_get_suite_lengths` as a C program would, with a pointer that is null, misaligned,
/// or to a structure of at least the size it states.
#[allow(unsafe_code, reason = "calls the exported function with the pointers each test makes")]
fn get_lengths(cipher_suite: u32, lengths: *mut SuiteLengths) -> u32 {
    // SAFETY: every test passes null, a misaligned pointer, or a pointer to a structure of its own
    // whose `struct_size` is at most the bytes behind it.
    unsafe { cpb_get_suite_lengths(cipher_suite, lengths) }
}

/// `UnsupportedCipherSuite` as `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE`.
fn status_name(status: Status) -> String {
    let mut name = String::from("CPB_STATUS");
    for character in format!("{status:?}").chars() {
        if character.is_ascii_uppercase() {
            name.push('_');
        }
        name.push(character.to_ascii_uppercase());
    }
    name
}

#[test]
fn version_is_that_of_the_header() {
    assert_eq!(
        cpb_api_version(),
        defined("CPB_API_VERSION_MAJOR") << defined("CPB_API_VERSION_MAJOR_SHIFT")
            | defined("CPB_API_VERSION_MINOR") << defined("CPB_API_VERSION_MINOR_SHIFT")
            | defined("CPB_API_VERSION_PATCH")
    );
    assert_eq!(API_VERSION_MAJOR, defined("CPB_API_VERSION_MAJOR"));
    assert_eq!(API_VERSION_MINOR, defined("CPB_API_VERSION_MINOR"));
    assert_eq!(API_VERSION_PATCH, defined("CPB_API_VERSION_PATCH"));
}

#[test]
fn build_features_are_the_bits_of_the_header() {
    assert_eq!(BUILD_FEATURE_HOST, enumerated("CPB_BUILD_FEATURE_HOST"));
    assert_eq!(BUILD_FEATURE_KEY_IN_LIBRARY, enumerated("CPB_BUILD_FEATURE_KEY_IN_LIBRARY"));
    // The parts this build was made with, by the values of the header.
    let part = |built: bool, name: &str| if built { enumerated(name) } else { 0 };
    let expected = part(cfg!(feature = "host"), "CPB_BUILD_FEATURE_HOST")
        | part(cfg!(feature = "key-in-library"), "CPB_BUILD_FEATURE_KEY_IN_LIBRARY");
    assert_eq!(cpb_build_features(), expected);
}

#[test]
fn statuses_and_classes_are_those_of_the_description() {
    let mut described = 0;
    for line in DESCRIPTION.lines().filter(|line| line.trim_start().starts_with("{ name = \"CPB_STATUS_")) {
        let field = |key: &str| {
            let pattern = format!("{key} = ");
            let start = line.find(&pattern).unwrap() + pattern.len();
            line[start..].split([',', ' ']).next().unwrap().trim_matches('"').to_string()
        };
        let value: u32 = field("value").parse().unwrap();
        let status = Status::from_value(value).unwrap();
        assert_eq!(status_name(status), field("name"));
        assert_eq!(status.name(), field("name"));
        assert_eq!(enumerated(&field("name")), value);
        let class = enumerated(&field("class"));
        assert_eq!(cpb_status_class(value), class, "{}", field("name"));
        described += 1;
    }
    assert_eq!(described, Status::ALL.len());
    for (class, name) in [
        (ErrorClass::None, "CPB_ERROR_CLASS_NONE"),
        (ErrorClass::Expected, "CPB_ERROR_CLASS_EXPECTED"),
        (ErrorClass::RetryLater, "CPB_ERROR_CLASS_RETRY_LATER"),
        (ErrorClass::NeedsPerson, "CPB_ERROR_CLASS_NEEDS_PERSON"),
        (ErrorClass::Unrecoverable, "CPB_ERROR_CLASS_UNRECOVERABLE"),
    ] {
        assert_eq!(enumerated(name), class.value(), "{name}");
    }
}

#[test]
fn every_status_has_a_text() {
    for status in Status::ALL {
        let text = cpb_status_text(status.value());
        assert!(!text.is_null());
        // SAFETY: the library returns static NUL-terminated text.
        #[allow(unsafe_code, reason = "reads the text the library returns")]
        let text = unsafe { core::ffi::CStr::from_ptr(text) };
        assert!(!text.is_empty());
    }
    let greatest = Status::ALL.into_iter().map(Status::value).max().unwrap();
    for unknown in (0..=greatest + 1).filter(|value| Status::from_value(*value).is_none()) {
        assert_eq!(cpb_status_class(unknown), ErrorClass::Unrecoverable.value());
        assert!(!cpb_status_text(unknown).is_null());
    }
}

/// Whether this build carries the provider of `suite`.
fn built(suite: CipherSuite) -> bool {
    cpb::crypto::suite_crypto(suite).is_some()
}

#[test]
fn suite_lengths_are_copied_for_every_suite_of_the_build() {
    for suite in REGISTERED_SUITES {
        let value = u32::from(suite.value());
        let mut lengths =
            SuiteLengths { struct_size: u32::try_from(SUITE_LENGTHS_SIZE).unwrap(), ..Default::default() };
        if !built(suite) {
            assert_eq!(get_lengths(value, &raw mut lengths), Status::UnsupportedCipherSuite.value(), "{suite:?}");
            assert_eq!(lengths.device_public_key, 0, "nothing is written for a suite the build lacks");
            continue;
        }
        assert_eq!(get_lengths(value, &raw mut lengths), Status::Ok.value());
        let expected = suite.lengths();
        assert_eq!(usize::try_from(lengths.device_public_key).unwrap(), expected.device_key);
        assert_eq!(usize::try_from(lengths.device_signature).unwrap(), expected.device_signature);
        assert_eq!(usize::try_from(lengths.owner_public_key).unwrap(), expected.owner_key);
        assert_eq!(usize::try_from(lengths.owner_signature).unwrap(), expected.owner_signature);
        assert_eq!(usize::try_from(lengths.hash).unwrap(), expected.hash);
        assert_eq!(usize::try_from(lengths.short_code_digits).unwrap(), expected.short_code_digits.unwrap_or(0));
        let seed = cpb::owner_key::owner_key_seed_length(u32::from(suite.value())).unwrap();
        assert_eq!(usize::try_from(lengths.owner_key_seed).unwrap(), seed);
        assert_eq!(usize::try_from(lengths.struct_size).unwrap(), SUITE_LENGTHS_SIZE);
    }
}

#[test]
fn suite_lengths_refuse_what_the_header_refuses() {
    /// Values of a cipher suite that no suite has: reserved, unassigned, private use, and wider
    /// than the 16 bits of the field (format 4.1).
    const RESERVED: u32 = 0;
    const FIRST_UNASSIGNED: u32 = 7;
    const FIRST_PRIVATE_USE: u32 = 0xF000;
    const LAST_PRIVATE_USE: u32 = 0xFFFF;
    const WIDER_THAN_THE_FIELD: u32 = 0x1_0001;
    /// Words of a structure of a later minor version, the bytes it adds, and what the test fills
    /// it with so that a write to it shows.
    const LARGER_WORDS: usize = 10;
    const LARGER_EXTRA_BYTES: u32 = 8;
    const UNTOUCHED: u32 = 0x7F7F_7F7F;
    /// Words of the structure of this version, after which the larger one is left alone.
    const THIS_VERSION_WORDS: usize = 8;
    let size = u32::try_from(SUITE_LENGTHS_SIZE).unwrap();
    // Null and misaligned pointers and a small structure are refused before the suite is looked
    // at, so the first registered suite serves whether or not the build carries it.
    let any_suite = u32::from(REGISTERED_SUITES[0].value());
    assert_eq!(get_lengths(any_suite, core::ptr::null_mut()), Status::InvalidArgument.value());
    let mut small = SuiteLengths { struct_size: size - 1, ..Default::default() };
    assert_eq!(get_lengths(any_suite, &raw mut small), Status::InvalidArgument.value());
    assert_eq!(small, SuiteLengths { struct_size: size - 1, ..Default::default() });
    let mut bytes = [0_u32; LARGER_WORDS];
    #[allow(clippy::cast_ptr_alignment, reason = "the test makes a misaligned pointer on purpose")]
    let misaligned = bytes.as_mut_ptr().cast::<u8>().wrapping_add(1).cast::<SuiteLengths>();
    assert_eq!(get_lengths(any_suite, misaligned), Status::InvalidArgument.value());
    for unsupported in [RESERVED, FIRST_UNASSIGNED, FIRST_PRIVATE_USE, LAST_PRIVATE_USE, WIDER_THAN_THE_FIELD, u32::MAX]
    {
        let mut lengths = SuiteLengths { struct_size: size, ..Default::default() };
        assert_eq!(get_lengths(unsupported, &raw mut lengths), Status::UnsupportedCipherSuite.value());
    }
    // A later minor version's larger structure: the fields of this version are written, the rest
    // is left as it was.
    let Some(suite) = REGISTERED_SUITES.into_iter().find(|suite| built(*suite)) else { return };
    let mut larger = [UNTOUCHED; LARGER_WORDS];
    larger[0] = size + LARGER_EXTRA_BYTES;
    assert_eq!(get_lengths(u32::from(suite.value()), larger.as_mut_ptr().cast()), Status::Ok.value());
    assert_eq!(larger[0], size + LARGER_EXTRA_BYTES);
    assert_eq!(&larger[THIS_VERSION_WORDS..], &[UNTOUCHED; LARGER_WORDS - THIS_VERSION_WORDS]);
}

#[test]
fn suite_lengths_structure_has_the_fields_of_the_header() {
    let start = HEADER.find("typedef struct cpb_suite_lengths {").unwrap();
    let end = start + HEADER[start..].find("} cpb_suite_lengths;").unwrap();
    let fields: Vec<&str> = HEADER[start..end]
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("uint32_t "))
        .map(|line| line.trim_start_matches("uint32_t ").trim_end_matches(';'))
        .collect();
    assert_eq!(
        fields,
        [
            "struct_size",
            "device_public_key",
            "device_signature",
            "owner_public_key",
            "owner_signature",
            "hash",
            "short_code_digits",
            "owner_key_seed"
        ]
    );
    assert_eq!(SUITE_LENGTHS_SIZE, fields.len() * size_of::<u32>());
}

#[test]
fn cipher_suite_values_are_those_of_the_header() {
    let names = [
        "CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256",
        "CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING",
        "CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING",
        "CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384",
        "CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM",
        "CPB_CIPHER_SUITE_SM2_SM4GCM_SM3",
    ];
    for (suite, name) in REGISTERED_SUITES.into_iter().zip(names) {
        assert_eq!(u32::from(suite.value()), enumerated(name));
    }
}

#[test]
fn reasons_why_a_code_closed_are_those_of_the_header() {
    let names = [
        "CPB_CODE_USED",
        "CPB_CODE_TIME_PASSED",
        "CPB_CODE_FAILED_CHECKS",
        "CPB_CODE_REVOKED",
        "CPB_CODE_OWNER_KEY_UPDATED",
    ];
    assert_eq!(names.len(), CodeCloseReason::ALL.len());
    for (reason, name) in CodeCloseReason::ALL.into_iter().zip(names) {
        assert_eq!(reason.value(), enumerated(name), "{name}");
    }
}

/// The lint tables of the two crates that touch C are the workspace's, but for unsafe code.
#[test]
fn lints_are_those_of_the_workspace_but_unsafe_code() {
    let entries = |manifest: &str, rust: &str, clippy: &str| -> Vec<String> {
        let mut entries = Vec::new();
        let mut inside = false;
        for line in manifest.lines() {
            if line.starts_with('[') {
                inside = line == rust || line == clippy;
                continue;
            }
            if inside && !line.trim().is_empty() && !line.starts_with('#') && !line.starts_with("unsafe_code") {
                entries.push(line.to_string());
            }
        }
        entries
    };
    let workspace = entries(WORKSPACE_MANIFEST, "[workspace.lints.rust]", "[workspace.lints.clippy]");
    assert!(!workspace.is_empty());
    assert!(WORKSPACE_MANIFEST.contains("unsafe_code = \"forbid\""));
    for manifest in [OWN_MANIFEST, MLDSA_NATIVE_MANIFEST] {
        assert_eq!(entries(manifest, "[lints.rust]", "[lints.clippy]"), workspace);
        assert!(manifest.contains("unsafe_code = \"deny\""));
    }
}

#[test]
fn constants_of_the_core_are_those_of_the_header() {
    assert_eq!(core_api::MEMORY_ALIGNMENT, usize::try_from(defined("CPB_MEMORY_ALIGNMENT")).unwrap());
    assert_eq!(cpb::device::log::MAX_HASH_LENGTH, usize::try_from(defined("CPB_MAX_HASH_LENGTH")).unwrap());
    assert_eq!(
        core_api::MAX_TRANSPORT_ADDRESS_LENGTH,
        usize::try_from(defined("CPB_MAX_TRANSPORT_ADDRESS_LENGTH")).unwrap()
    );
    assert_eq!(
        cpb::device::bootstrap_codes::MAX_CODE_NOTE_LENGTH,
        usize::try_from(defined("CPB_MAX_CODE_NOTE_LENGTH")).unwrap()
    );
    assert_eq!(cpb::device::random::MIN_ENTROPY_LENGTH, usize::try_from(defined("CPB_MIN_ENTROPY_LENGTH")).unwrap());
}

#[test]
fn event_kinds_of_the_core_are_those_of_the_header() {
    use cpb::device::events as kinds;
    let cases = [
        (kinds::EVENT_KIND_SESSION_STARTED, "CPB_EVENT_SESSION_STARTED"),
        (kinds::EVENT_KIND_READY, "CPB_EVENT_READY"),
        (kinds::EVENT_KIND_GROUP_STATE_ACCEPTED, "CPB_EVENT_GROUP_STATE_ACCEPTED"),
        (kinds::EVENT_KIND_EPOCH_CHANGED, "CPB_EVENT_EPOCH_CHANGED"),
        (kinds::EVENT_KIND_PEER_SESSION_STARTED, "CPB_EVENT_PEER_SESSION_STARTED"),
        (kinds::EVENT_KIND_PEER_DISPLAY_NAME, "CPB_EVENT_PEER_DISPLAY_NAME"),
        (kinds::EVENT_KIND_TRANSFER_OPENED, "CPB_EVENT_TRANSFER_OPENED"),
        (kinds::EVENT_KIND_PACKET_ACCEPTED, "CPB_EVENT_PACKET_ACCEPTED"),
        (kinds::EVENT_KIND_TRANSFER_ENDED, "CPB_EVENT_TRANSFER_ENDED"),
        (kinds::EVENT_KIND_SUSPENSION_CHANGED, "CPB_EVENT_SUSPENSION_CHANGED"),
        (kinds::EVENT_KIND_COPIED_KEY_EVIDENCE, "CPB_EVENT_COPIED_KEY_EVIDENCE"),
        (kinds::EVENT_KIND_BOOTSTRAPPED, "CPB_EVENT_BOOTSTRAPPED"),
        (kinds::EVENT_KIND_ADMISSION_REQUEST_HELD, "CPB_EVENT_ADMISSION_REQUEST_HELD"),
        (kinds::EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED, "CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED"),
        (kinds::EVENT_KIND_STOPPED, "CPB_EVENT_STOPPED"),
        (kinds::EVENT_KIND_HOST_LOST, "CPB_EVENT_HOST_LOST"),
        (kinds::EVENT_KIND_GROUP_CLOSED, "CPB_EVENT_GROUP_CLOSED"),
        (kinds::EVENT_KIND_KEY_DROPPED, "CPB_EVENT_KEY_DROPPED"),
        (kinds::EVENT_KIND_TRANSFER_WRITABLE, "CPB_EVENT_TRANSFER_WRITABLE"),
        (kinds::EVENT_KIND_KEY_REVOCATION_CHANGED, "CPB_EVENT_KEY_REVOCATION_CHANGED"),
        (kinds::EVENT_KIND_SHORT_CODE_ATTEMPT_FAILED, "CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED"),
        (kinds::EVENT_KIND_SHORT_CODE_WINDOW_CLOSED, "CPB_EVENT_SHORT_CODE_WINDOW_CLOSED"),
        (kinds::EVENT_KIND_UPDATE_UNAVAILABLE, "CPB_EVENT_UPDATE_UNAVAILABLE"),
        (kinds::EVENT_KIND_GROUP_DISPLAY_NAMES, "CPB_EVENT_GROUP_DISPLAY_NAMES"),
        (kinds::EVENT_KIND_CONFLICTING_GROUP_STATE, "CPB_EVENT_CONFLICTING_GROUP_STATE"),
    ];
    for (kind, name) in cases {
        assert_eq!(kind, enumerated(name), "{name}");
    }
    // Every kind of the header is among them: each has a number, which the last value of the
    // enumeration, the one that gives it its width, has not.
    let in_header = HEADER.lines().map(str::trim).filter(|line| {
        line.strip_prefix("CPB_EVENT_")
            .and_then(|rest| rest.split_once(" = "))
            .is_some_and(|(_, value)| value.trim_end_matches(',').parse::<u32>().is_ok())
    });
    assert_eq!(in_header.count(), cases.len());
}
