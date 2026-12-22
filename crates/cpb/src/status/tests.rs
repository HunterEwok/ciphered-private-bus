// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `status`.

use super::*;

/// The values no status has any more; they are never given to another.
const VALUES_NOT_USED: [u32; 2] = [26, 32];

#[test]
fn values_rise_and_only_those_not_used_any_more_are_missing() {
    let last = Status::ALL.last().unwrap().value();
    let named: Vec<u32> = Status::ALL.into_iter().map(Status::value).collect();
    let expected: Vec<u32> = (0..=last).filter(|value| !VALUES_NOT_USED.contains(value)).collect();
    assert_eq!(named, expected);
    for status in Status::ALL {
        assert_eq!(Status::from_value(status.value()), Some(status));
        assert!(!status.text().is_empty());
    }
    for value in VALUES_NOT_USED.into_iter().chain([last + 1]) {
        assert_eq!(Status::from_value(value), None);
    }
}

/// The interface description, which names each status, its value and its class.
const DESCRIPTION: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/api.toml"));

/// The value of `key` in one line of an enumeration of the description.
fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let pattern = format!("{key} = ");
    let (_, after) = line.split_once(&pattern).unwrap();
    after.split([',', ' ']).next().unwrap().trim_matches('"')
}

#[test]
fn every_status_has_the_name_and_the_class_of_the_description() {
    let class_value = |name: &str| -> u32 {
        let line = DESCRIPTION.lines().find(|line| line.contains(&format!("{{ name = \"{name}\""))).unwrap();
        field(line, "value").parse().unwrap()
    };
    let mut described = 0;
    for line in DESCRIPTION.lines().filter(|line| line.trim_start().starts_with("{ name = \"CPB_STATUS_")) {
        let status = Status::from_value(field(line, "value").parse().unwrap()).unwrap();
        assert_eq!(status.name(), field(line, "name"));
        assert_eq!(status.class().value(), class_value(field(line, "class")), "{}", status.name());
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
        assert_eq!(class.value(), class_value(name), "{name}");
    }
}
