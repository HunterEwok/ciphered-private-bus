// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Where the time of a test goes: in the library, in the captured devices, or in the simulator and the test
//! itself, for each cipher suite. A test process appends its times as lines of JSON to the file that
//! `CPB_TIMES_LOG` names, one line each time a world ends or a device of another cipher suite is made;
//! `tools/run_tests.py` adds them up and names the longest tests. Without the variable nothing is measured.

use std::io::Write as _;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cpb_sys::cpb_cipher_suite;

/// The environment variable that names the file of the times.
pub const TIMES_LOG: &str = "CPB_TIMES_LOG";

/// Who a test waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Worker {
    /// The library under test: a call of its interface.
    Library,
    /// The captured devices, a second implementation of the format in a process of its own.
    CapturedDevices,
}

/// The time since the last line.
#[derive(Debug)]
struct Times {
    suite: Option<cpb_cipher_suite>,
    since: Instant,
    library: Duration,
    captured_devices: Duration,
}

impl Times {
    const fn new(suite: Option<cpb_cipher_suite>, since: Instant) -> Self {
        Self { suite, since, library: Duration::ZERO, captured_devices: Duration::ZERO }
    }

    const fn add(&mut self, worker: Worker, time: Duration) {
        let sum = match worker {
            Worker::Library => &mut self.library,
            Worker::CapturedDevices => &mut self.captured_devices,
        };
        *sum = sum.saturating_add(time);
    }

    /// The line of these times, up to `now`.
    fn line(&self, now: Instant) -> String {
        let suite = self.suite.map_or_else(|| "null".to_owned(), |suite| format!("\"0x{:04X}\"", suite.0));
        format!(
            "{{\"suite\": {suite}, \"all\": {:.6}, \"library\": {:.6}, \"captured_devices\": {:.6}}}\n",
            now.saturating_duration_since(self.since).as_secs_f64(),
            self.library.as_secs_f64(),
            self.captured_devices.as_secs_f64()
        )
    }
}

/// The file of the times, if the environment names one, and the times of this process.
static LOG: LazyLock<Option<(std::ffi::OsString, Mutex<Times>)>> = LazyLock::new(|| {
    let path = std::env::var_os(TIMES_LOG).filter(|path| !path.is_empty())?;
    Some((path, Mutex::new(Times::new(None, Instant::now()))))
});

/// Does `work`, whose time is that of `worker`.
pub fn of<T>(worker: Worker, work: impl FnOnce() -> T) -> T {
    let Some((_, times)) = LOG.as_ref() else {
        return work();
    };
    let begin = Instant::now();
    let done = work();
    times.lock().unwrap_or_else(PoisonError::into_inner).add(worker, begin.elapsed());
    done
}

/// Calls the library: the time of `work` is its time.
pub fn of_library<T>(work: impl FnOnce() -> T) -> T {
    of(Worker::Library, work)
}

/// Writes the times since the last line; the next ones are those of `suite`.
fn tell(suite_after: impl FnOnce(Option<cpb_cipher_suite>) -> Option<cpb_cipher_suite>) {
    let Some((path, times)) = LOG.as_ref() else {
        return;
    };
    let mut times = times.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let line = times.line(now);
    let suite = suite_after(times.suite);
    *times = Times::new(suite, now);
    // The times are no part of what a test checks: one that cannot be written is missing from the table.
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(line.as_bytes()));
}

/// A device of `suite` is made: the time from now on is that of this cipher suite.
pub fn suite_begins(suite: cpb_cipher_suite) {
    let is_another = LOG
        .as_ref()
        .is_some_and(|(_, times)| times.lock().unwrap_or_else(PoisonError::into_inner).suite != Some(suite));
    if is_another {
        tell(|_| Some(suite));
    }
}

/// A world ends.
pub fn world_ends() {
    tell(|suite| suite);
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Times, Worker};
    use cpb_sys::cpb_cipher_suite;

    const HALF_A_SECOND: Duration = Duration::from_millis(500);
    const TWO_SECONDS: Duration = Duration::from_secs(2);

    #[test]
    fn a_line_says_who_the_test_waited_for() {
        let begin = Instant::now();
        let mut times = Times::new(Some(cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256), begin);
        times.add(Worker::Library, HALF_A_SECOND);
        times.add(Worker::Library, HALF_A_SECOND);
        times.add(Worker::CapturedDevices, HALF_A_SECOND);
        let line = times.line(begin.checked_add(TWO_SECONDS).unwrap_or(begin));
        let expected =
            "{\"suite\": \"0x0001\", \"all\": 2.000000, \"library\": 1.000000, \"captured_devices\": 0.500000}\n";
        assert_eq!(line, expected);
        assert!(Times::new(None, begin).line(begin).starts_with("{\"suite\": null, \"all\": 0.000000"));
    }
}
