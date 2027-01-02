// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The files of `vectors/application-protocols/` and the fields of their vectors.

use std::path::PathBuf;

use cpb_conformance::Failure;
use cpb_conformance::json::{self, Value};

/// A file of the folder.
///
/// # Errors
///
/// It cannot be read or is not JSON.
pub fn vector_file(name: &str) -> Result<Value, Failure> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/application-protocols");
    let content = std::fs::read_to_string(folder.join(name)).map_err(|error| error.to_string())?;
    json::parse(&content).map_err(|error| Failure::from(format!("{error:?}")))
}

/// A text of a vector.
///
/// # Errors
///
/// It has none of this name.
pub fn text(value: &Value, name: &str) -> Result<String, Failure> {
    let found = value.get(name).and_then(Value::as_text);
    found.map(str::to_owned).ok_or_else(|| Failure::from(format!("no text {name:?} in a vector")))
}

/// A number of a vector.
///
/// # Errors
///
/// It has none of this name, or one that does not fit.
pub fn number<Number: TryFrom<i128>>(value: &Value, name: &str) -> Result<Number, Failure> {
    let found = value.get(name).and_then(Value::as_number).and_then(|number| Number::try_from(number).ok());
    found.ok_or_else(|| Failure::from(format!("no number {name:?} in a vector")))
}

/// A list of a vector.
///
/// # Errors
///
/// It has none of this name.
pub fn list<'a>(value: &'a Value, name: &str) -> Result<&'a [Value], Failure> {
    value.get(name).and_then(Value::as_array).ok_or_else(|| Failure::from(format!("no list {name:?} in a vector")))
}
