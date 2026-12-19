// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A reader of JSON (RFC 8259) for the vector files, enough for what they hold: objects, arrays,
//! strings, whole numbers, `true`, `false` and `null`. The suite has no dependency outside its own
//! crates, so it reads the files itself.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A whole number; the vector files hold no other kind.
    Number(i128),
    /// A string.
    Text(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, its members by name.
    Object(BTreeMap<String, Value>),
}

impl Value {
    /// The member `name` of an object.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members.get(name),
            _ => None,
        }
    }

    /// The text of a string.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The items of an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The value of a whole number.
    #[must_use]
    pub fn as_number(&self) -> Option<i128> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }
}

impl Value {
    /// The value written as JSON text, on one line.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        self.write_to(&mut text);
        text
    }

    fn write_to(&self, text: &mut String) {
        match self {
            Self::Null => text.push_str("null"),
            Self::Bool(value) => text.push_str(if *value { "true" } else { "false" }),
            Self::Number(number) => text.push_str(&number.to_string()),
            Self::Text(value) => write_text(value, text),
            Self::Array(items) => {
                text.push('[');
                for (position, item) in items.iter().enumerate() {
                    if position > 0 {
                        text.push(',');
                    }
                    item.write_to(text);
                }
                text.push(']');
            }
            Self::Object(members) => {
                text.push('{');
                for (position, (name, item)) in members.iter().enumerate() {
                    if position > 0 {
                        text.push(',');
                    }
                    write_text(name, text);
                    text.push(':');
                    item.write_to(text);
                }
                text.push('}');
            }
        }
    }
}

/// The first code point that JSON lets a string hold without an escape (RFC 8259, Section 7).
const FIRST_PLAIN_CHARACTER: char = ' ';

fn write_text(value: &str, text: &mut String) {
    text.push('"');
    for character in value.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            plain if plain >= FIRST_PLAIN_CHARACTER => text.push(plain),
            control => {
                let _ = write!(text, "\\u{:04x}", u32::from(control));
            }
        }
    }
    text.push('"');
}

/// An object of the members given.
#[must_use]
pub fn object<'a>(members: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
}

/// Bytes as the captured devices take them: a string of hexadecimal digits.
#[must_use]
pub fn hex(bytes: &[u8]) -> Value {
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    Value::Text(text)
}

/// Where the text stopped being JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// The byte offset.
    pub offset: usize,
    /// What was wrong.
    pub detail: &'static str,
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "not JSON at byte {}: {}", self.offset, self.detail)
    }
}

/// The deepest nesting the reader follows.
const MAX_DEPTH: usize = 64;
/// The digits of a `\u` escape.
const ESCAPE_DIGITS: usize = 4;
/// The radix of a `\u` escape.
const HEXADECIMAL: u32 = 16;

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Reader<'_> {
    fn error(&self, detail: &'static str) -> JsonError {
        JsonError { offset: self.offset, detail }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.offset += 1;
        }
    }

    fn expect(&mut self, byte: u8, detail: &'static str) -> Result<(), JsonError> {
        self.skip_space();
        if self.peek() == Some(byte) {
            self.offset += 1;
            Ok(())
        } else {
            Err(self.error(detail))
        }
    }

    fn literal(&mut self, word: &[u8], value: Value) -> Result<Value, JsonError> {
        let end = self.offset.saturating_add(word.len());
        if self.bytes.get(self.offset..end) == Some(word) {
            self.offset = end;
            Ok(value)
        } else {
            Err(self.error("unknown literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.error("nested too deep"));
        }
        self.skip_space();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.text().map(Value::Text),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.error("expected a value")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.offset += 1;
        let mut members = BTreeMap::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.offset += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_space();
            let name = self.text()?;
            self.expect(b':', "expected a colon")?;
            let value = self.value(depth + 1)?;
            if members.insert(name, value).is_some() {
                return Err(self.error("a member name repeats"));
            }
            self.skip_space();
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.error("expected a comma or the end of the object")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.offset += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.offset += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b']') => {
                    self.offset += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.error("expected a comma or the end of the array")),
            }
        }
    }

    fn text(&mut self) -> Result<String, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.error("expected a string"));
        }
        self.offset += 1;
        let mut text = String::new();
        loop {
            let start = self.offset;
            while !matches!(self.peek(), Some(b'"' | b'\\') | None) {
                self.offset += 1;
            }
            let run = self.bytes.get(start..self.offset).unwrap_or_default();
            text.push_str(std::str::from_utf8(run).map_err(|_| self.error("not UTF-8"))?);
            match self.peek() {
                Some(b'"') => {
                    self.offset += 1;
                    return Ok(text);
                }
                Some(b'\\') => {
                    self.offset += 1;
                    let escaped = self.peek().ok_or_else(|| self.error("an escape at the end"))?;
                    self.offset += 1;
                    let character = match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape()?,
                        _ => return Err(self.error("unknown escape")),
                    };
                    text.push(character);
                }
                _ => return Err(self.error("a string without its end")),
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<char, JsonError> {
        let end = self.offset.saturating_add(ESCAPE_DIGITS);
        let digits = self.bytes.get(self.offset..end).ok_or_else(|| self.error("a short \\u escape"))?;
        let digits = std::str::from_utf8(digits).map_err(|_| self.error("a \\u escape that is not hexadecimal"))?;
        let code =
            u32::from_str_radix(digits, HEXADECIMAL).map_err(|_| self.error("a \\u escape that is not hexadecimal"))?;
        self.offset = end;
        // The vector files hold no surrogate pairs; one is refused rather than misread.
        char::from_u32(code).ok_or_else(|| self.error("a \\u escape that is half of a surrogate pair"))
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.offset;
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.offset += 1;
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.error("a number that is not whole"));
        }
        let digits = std::str::from_utf8(self.bytes.get(start..self.offset).unwrap_or_default())
            .map_err(|_| self.error("not UTF-8"))?;
        digits.parse().map(Value::Number).map_err(|_| self.error("a number out of range"))
    }
}

/// Reads one JSON text.
///
/// # Errors
///
/// The text is not JSON, or holds what the vector files never hold: a number that is not whole, or
/// a surrogate pair.
pub fn parse(text: &str) -> Result<Value, JsonError> {
    let mut reader = Reader { bytes: text.as_bytes(), offset: 0 };
    let value = reader.value(0)?;
    reader.skip_space();
    if reader.offset != reader.bytes.len() {
        return Err(reader.error("text after the value"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{Value, parse};

    #[test]
    fn reads_what_vector_files_hold() {
        let value = parse(r#"{"a": [1, -2, true, null], "b": "x\"\u0041\n"}"#).unwrap_or(Value::Null);
        assert_eq!(value.get("b").and_then(Value::as_text), Some("x\"A\n"));
        let items = value.get("a").and_then(Value::as_array).unwrap_or_default();
        assert_eq!(items, [Value::Number(1), Value::Number(-2), Value::Bool(true), Value::Null]);
    }

    #[test]
    fn refuses_what_is_not_json() {
        for text in ["{", "[1,]", r#"{"a":1,"a":2}"#, "1.5", "nil", "[] x"] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
