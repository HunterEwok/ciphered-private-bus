// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How much a core gives before it is quiet. An application polls until each poll function gives
//! `CPB_STATUS_EMPTY` (api.md 3.2), so a core that never does would fill the memory of the run: past the limits
//! here the run ends with a broken rule of the interface instead, which tells what the core gave.

use std::collections::BTreeMap;

use crate::interface::{LogRecord, Violation};

/// More outputs than any input of a test gives rise to: the queues of a core hold a few hundred.
pub const MOST_OUTPUTS_BEFORE_QUIET: usize = 65_536;
/// More bytes of messages and records than any input of a test gives rise to.
pub const MOST_BYTES_BEFORE_QUIET: usize = 256 * 1024 * 1024;
/// How many of the first log records the broken rule tells.
const LOG_RECORDS_TOLD: usize = 5;

/// What a core gave since it was last quiet.
#[derive(Clone, Debug, Default)]
pub(crate) struct Flow {
    /// How many outputs, the parts of a message or a record one by one, each poll function gave.
    outputs: BTreeMap<&'static str, usize>,
    /// The bytes of the messages and records among them.
    bytes: usize,
    first_logs: Vec<String>,
}

impl Flow {
    /// Counts an output of `function` with `bytes` bytes of a message or a record.
    ///
    /// # Errors
    ///
    /// The core gave more than the limits since it was last quiet.
    pub(crate) fn count(&mut self, function: &'static str, bytes: usize) -> Result<(), Violation> {
        let count = self.outputs.entry(function).or_default();
        *count = count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
        let all = self.outputs.values().fold(0_usize, |sum, count| sum.saturating_add(*count));
        if all <= MOST_OUTPUTS_BEFORE_QUIET && self.bytes <= MOST_BYTES_BEFORE_QUIET {
            return Ok(());
        }
        let detail = format!(
            "the core is not quiet after {all} outputs with {} bytes of messages and records: {:?}; its first log \
             records since it was: [{}]",
            self.bytes,
            self.outputs,
            self.first_logs.join("; ")
        );
        Err(Violation { function, detail })
    }

    /// Keeps the first log records, to tell them if the core is never quiet.
    pub(crate) fn note(&mut self, record: &LogRecord) {
        if self.first_logs.len() < LOG_RECORDS_TOLD {
            let LogRecord { status, check, section, message_kind, packet_kind, .. } = record;
            self.first_logs.push(format!("{status:?}, {check:?}, {section}, {message_kind:?}, {packet_kind:?}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Flow, MOST_BYTES_BEFORE_QUIET, MOST_OUTPUTS_BEFORE_QUIET};

    const POLL_LOG: &str = "cpb_core_poll_log";
    const POLL_STORE: &str = "cpb_core_poll_store";

    #[test]
    fn a_core_that_is_never_quiet_breaks_a_rule() {
        let mut flow = Flow::default();
        assert!((0..MOST_OUTPUTS_BEFORE_QUIET).all(|_| flow.count(POLL_LOG, 0).is_ok()));
        let broken = flow.count(POLL_LOG, 0);
        assert!(broken.is_err_and(|violation| violation.function == POLL_LOG && violation.detail.contains("65537")));
    }

    #[test]
    fn the_bytes_of_messages_and_records_are_bounded() {
        let mut flow = Flow::default();
        assert!(flow.count(POLL_STORE, MOST_BYTES_BEFORE_QUIET).is_ok());
        assert!(flow.count(POLL_LOG, 0).is_ok());
        assert!(flow.count(POLL_STORE, 1).is_err());
    }
}
