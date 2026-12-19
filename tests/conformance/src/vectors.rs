// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The message vectors of `vectors/format/`, one file for each cipher suite (tests/README.md,
//! Message Vectors).

use std::path::PathBuf;

use cpb_sys::{cpb_check, cpb_cipher_suite};

use crate::json::{self, Value};

/// How a receiver comes to read the bytes of a vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadAs {
    /// Bytes from the transport: the kind in the header says what they are.
    Message,
    /// The plaintext of a packet.
    PacketContent,
    /// A structure the implementation builds itself.
    Structure,
}

/// What the receiver does with the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It takes them.
    Accept,
    /// It discards them, with the check of api.md Appendix A.6 the format names, or none where the
    /// format names none.
    Discard {
        /// The name of the check, such as `CPB_CHECK_LENGTH`.
        check: Option<String>,
    },
}

/// One vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vector {
    /// Its identifier in the file.
    pub id: String,
    /// The type it is read as, or none where its kind names none.
    pub type_name: Option<String>,
    /// How it is read.
    pub read_as: ReadAs,
    /// Its bytes, the repeated bytes of `then_repeated` included.
    pub bytes: Vec<u8>,
    /// What the receiver does.
    pub outcome: Outcome,
    /// The section of the format that says so.
    pub section: String,
    /// The rows of `tests/requirements.toml` it shows.
    pub requirements: Vec<String>,
    /// What it is, in words.
    pub description: String,
}

/// The check of api.md Appendix A.6 a vector names, by its name such as `CPB_CHECK_LENGTH`; none
/// for a name the header does not have.
#[must_use]
pub fn check_named(name: &str) -> Option<cpb_check> {
    (cpb_check::CPB_CHECK_NONE.0..=cpb_check::CPB_CHECK_CAPACITY.0)
        .map(cpb_check)
        .find(|check| check.name() == Some(name))
}

/// The radix of the hexadecimal digits of the files.
const HEXADECIMAL: u32 = 16;
/// Hexadecimal digits in a byte.
const DIGITS_PER_BYTE: usize = 2;

/// The file of a suite: `vectors/format/0x0001.json` for suite 1.
#[must_use]
pub fn file_of(suite: cpb_cipher_suite) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/format").join(format!("0x{:04X}.json", suite.0))
}

/// The bytes of a string of hexadecimal digits.
///
/// # Errors
///
/// The text is not pairs of hexadecimal digits.
pub fn hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % DIGITS_PER_BYTE != 0 {
        return Err(format!("an odd number of hexadecimal digits: {}", text.len()));
    }
    (0..text.len())
        .step_by(DIGITS_PER_BYTE)
        .map(|start| {
            let pair = text.get(start..start + DIGITS_PER_BYTE).unwrap_or_default();
            u8::from_str_radix(pair, HEXADECIMAL).map_err(|error| format!("{pair:?}: {error}"))
        })
        .collect()
}

fn text_of<'a>(vector: &'a Value, name: &str) -> Result<&'a str, String> {
    vector.get(name).and_then(Value::as_text).ok_or_else(|| format!("a vector without the text {name}"))
}

fn vector(value: &Value) -> Result<Vector, String> {
    let id = text_of(value, "id")?.to_owned();
    let read_as = match text_of(value, "read_as")? {
        "message" => ReadAs::Message,
        "packet_content" => ReadAs::PacketContent,
        "structure" => ReadAs::Structure,
        other => return Err(format!("{id}: read_as {other}")),
    };
    let outcome = match text_of(value, "outcome")? {
        "accept" => Outcome::Accept,
        "discard" => Outcome::Discard { check: value.get("check").and_then(Value::as_text).map(str::to_owned) },
        other => return Err(format!("{id}: outcome {other}")),
    };
    let requirements = value
        .get("requirements")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_text)
        .map(str::to_owned)
        .collect();
    let mut bytes = hex(text_of(value, "bytes")?).map_err(|error| format!("{id}: {error}"))?;
    if let Some(repeated) = value.get("then_repeated") {
        let byte = hex(text_of(repeated, "byte")?).map_err(|error| format!("{id}: {error}"))?;
        let count = repeated
            .get("count")
            .and_then(Value::as_number)
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(|| format!("{id}: then_repeated without a count"))?;
        let [byte] = byte.as_slice() else {
            return Err(format!("{id}: then_repeated.byte is not one byte"));
        };
        bytes.resize(bytes.len().saturating_add(count), *byte);
    }
    Ok(Vector {
        type_name: value.get("type").and_then(Value::as_text).map(str::to_owned),
        read_as,
        bytes,
        outcome,
        section: text_of(value, "section").unwrap_or_default().to_owned(),
        requirements,
        description: text_of(value, "description").unwrap_or_default().to_owned(),
        id,
    })
}

/// Every vector of a suite.
///
/// # Errors
///
/// The file cannot be read or is not a vector file.
pub fn load(suite: cpb_cipher_suite) -> Result<Vec<Vector>, String> {
    let path = file_of(suite);
    let text = std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let file = json::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    file.get("vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{}: no vectors", path.display()))?
        .iter()
        .map(vector)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Outcome, ReadAs, load};
    use cpb_sys::cpb_cipher_suite;

    #[test]
    fn every_suite_file_loads() {
        for suite in crate::SUITES {
            let vectors = load(suite);
            assert!(vectors.as_ref().is_ok_and(|vectors| !vectors.is_empty()), "{suite:?}: {vectors:?}");
        }
    }

    #[test]
    fn checks_are_found_by_their_names() {
        assert_eq!(super::check_named("CPB_CHECK_MALFORMED"), Some(cpb_sys::cpb_check::CPB_CHECK_MALFORMED));
        assert_eq!(super::check_named("CPB_CHECK_CAPACITY"), Some(cpb_sys::cpb_check::CPB_CHECK_CAPACITY));
        assert_eq!(super::check_named("CPB_CHECK_NOTHING"), None);
    }

    #[test]
    fn major_version_vector_is_a_discarded_message() {
        let vectors = load(cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256).unwrap_or_default();
        let vector = vectors.iter().find(|vector| vector.id == "GroupState/major-version-0");
        assert!(vector.is_some_and(|vector| vector.read_as == ReadAs::Message
            && vector.outcome == Outcome::Discard { check: Some("CPB_CHECK_MAJOR_VERSION".into()) }
            && vector.bytes.first() == Some(&0)));
    }
}
