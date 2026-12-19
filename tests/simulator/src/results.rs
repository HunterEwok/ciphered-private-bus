// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a test of the bus found, as the results file shows it: the test, the requirement and the
//! section of the text it checks, what the text expects and what the library did at the interface
//! (a status, an event, a message), and the seed that repeats the run. Nothing of the source of
//! the test goes into it. Each test appends one line of JSON to the file named by
//! `CPB_RESULTS_LOG`; `tools/write_results.py` makes the results file from those lines.

use std::fmt::Write as _;
use std::io::Write as _;

/// The environment variable that names the file of result lines.
pub const RESULTS_LOG: &str = "CPB_RESULTS_LOG";

/// How a check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The library did what the text requires.
    Passed,
    /// The library did not do what a MUST, MUST NOT or a stated check of the text requires.
    Failed,
    /// The library did not do what a SHOULD or SHOULD NOT of the text recommends: a deviation,
    /// listed on its own, not a failure.
    Deviation,
    /// The library did not do what one reading of the text expects, and the text does not yet
    /// settle which reading holds: listed on its own with the question, not a failure.
    Open,
    /// The build of the library leaves out what the check needs, such as a cipher suite: nothing
    /// was checked, and the reason is listed on its own.
    Skipped,
}

impl Outcome {
    const fn name(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Deviation => "deviation",
            Self::Open => "open",
            Self::Skipped => "skipped",
        }
    }
}

/// One check of one test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    /// The test, as `path::function`.
    pub test: String,
    /// The rows of `tests/requirements.toml` it checks.
    pub requirements: Vec<String>,
    /// The section of the text, such as `format 7.4` or `api.md 5.2`.
    pub section: String,
    /// What the text expects, at the interface.
    pub expected: String,
    /// What the library did, at the interface.
    pub observed: String,
    /// The seed that repeats the run.
    pub seed: u64,
    /// How it ended.
    pub outcome: Outcome,
}

fn json_text(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len().saturating_add(2));
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            control if control.is_control() => {
                let _ = write!(quoted, "\\u{:04x}", u32::from(control));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

impl CheckResult {
    /// The result as one line of JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let requirements: Vec<String> = self.requirements.iter().map(|requirement| json_text(requirement)).collect();
        format!(
            "{{\"test\":{},\"requirements\":[{}],\"section\":{},\"expected\":{},\"observed\":{},\"seed\":{},\"outcome\":{}}}",
            json_text(&self.test),
            requirements.join(","),
            json_text(&self.section),
            json_text(&self.expected),
            json_text(&self.observed),
            self.seed,
            json_text(self.outcome.name()),
        )
    }

    /// Appends the result to the file `CPB_RESULTS_LOG` names, if it names one.
    ///
    /// # Errors
    ///
    /// The file cannot be opened or written.
    pub fn log(&self) -> std::io::Result<()> {
        let Ok(path) = std::env::var(RESULTS_LOG) else {
            return Ok(());
        };
        let mut line = self.to_json();
        line.push('\n');
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        // One write of the whole line: tests run in parallel and append to the same file.
        file.write_all(line.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{CheckResult, Outcome};

    #[test]
    fn a_result_is_one_line_of_json() {
        let result = CheckResult {
            test: "tests/bus::start".into(),
            requirements: vec!["A-001".into()],
            section: "api.md 3.1".into(),
            expected: "CPB_STATUS_OK".into(),
            observed: "a \"quoted\"\nline".into(),
            seed: 7,
            outcome: Outcome::Failed,
        };
        let line = result.to_json();
        assert!(!line.contains('\n'));
        assert!(line.contains("\\\"quoted\\\"\\nline"));
        assert!(line.ends_with("\"outcome\":\"failed\"}"));
    }
}
