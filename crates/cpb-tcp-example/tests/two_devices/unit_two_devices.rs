// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Two devices as two processes on one computer, over TCP: a group is made, the second device
//! joins, both exchange what the application protocols offer, and either process is killed and
//! started again.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::Instant;

use core::time::Duration;

const PROGRAM: &str = env!("CARGO_BIN_EXE_cpb-tcp-example");
/// An address of this computer whose port the system chooses.
const ANY_PORT: &str = "127.0.0.1:0";
/// How long a test waits for a line; far more than any line takes.
const PATIENCE: Duration = Duration::from_secs(60);
/// The shortest line that is taken for a bootstrapping code.
const SHORTEST_CODE: usize = 200;

/// The directories of one test.
struct Place(PathBuf);

impl Place {
    fn new(test: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn start(&self, arguments: &[&str]) -> Program {
        let mut child = Command::new(PROGRAM)
            .args(arguments)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sender, lines) = channel();
        send_lines(child.stdout.take().unwrap(), sender.clone());
        send_lines(child.stderr.take().unwrap(), sender);
        let input = child.stdin.take();
        Program { child, input, lines, seen: Vec::new() }
    }

    /// Makes a group whose host is the device in `host`.
    fn make_group(&self) {
        let made = self.start(&["init-host", "--data", "host", "--owner", "owner", "--name", "Server"]);
        assert!(made.end().0.success());
    }

    fn log(&self, device: &str) -> String {
        std::fs::read_to_string(self.0.join(device).join("log.txt")).unwrap()
    }
}

fn send_lines(from: impl Read + Send + 'static, to: Sender<String>) {
    thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            if to.send(line).is_err() {
                return;
            }
        }
    });
}

/// One process.
struct Program {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Program {
    /// The next line that `wanted` accepts.
    fn wait_for(&mut self, what: &str, wanted: impl Fn(&str) -> bool) -> String {
        let end = Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            match self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if wanted(&line) {
                        return line;
                    }
                }
                Err(error) => panic!("{error} while waiting for {what:?}; seen: {:#?}", self.seen),
            }
        }
    }

    fn hear(&mut self, text: &str) -> String {
        self.wait_for(text, |line| line.contains(text))
    }

    fn type_line(&mut self, line: &str) {
        writeln!(self.input.as_mut().unwrap(), "{line}").unwrap();
    }

    /// The address at which the program listens.
    fn address(&mut self) -> String {
        const BEFORE: &str = "Listening at ";
        let line = self.hear(BEFORE);
        line.strip_prefix(BEFORE).unwrap().trim_end_matches('.').to_owned()
    }

    fn code(&mut self) -> String {
        let is_digit = |character: char| character.is_ascii_hexdigit();
        self.wait_for("the code", |line| line.len() > SHORTEST_CODE && line.chars().all(is_digit))
    }

    /// Stops the process at once, as a loss of power would stop the device.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Waits for the end of the process. Gives its exit status and all it printed.
    fn end(mut self) -> (ExitStatus, Vec<String>) {
        let end = Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            match self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(line) => self.seen.push(line),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!("the program does not end; seen: {:#?}", self.seen),
            }
        }
        (self.child.wait().unwrap(), core::mem::take(&mut self.seen))
    }

    fn quit(mut self) -> Vec<String> {
        self.type_line("quit");
        let (status, seen) = self.end();
        assert!(status.success(), "{seen:#?}");
        seen
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        // A test that failed leaves no process behind; one that ended already needs no kill.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const RUN_HOST: [&str; 3] = ["run", "--data", "host"];
const RUN_PHONE: [&str; 3] = ["run", "--data", "phone"];

fn listen(place: &Place, address: &str) -> Program {
    place.start(&[&RUN_HOST[..], &["--listen", address]].concat())
}

fn connect(place: &Place, address: &str) -> Program {
    place.start(&[&RUN_PHONE[..], &["--peer", address]].concat())
}

/// Makes a group of the devices in `host` and `phone`.
fn two_devices(place: &Place) {
    place.make_group();
    let mut host = place.start(&["issue-code", "--data", "host", "--owner", "owner", "--listen", ANY_PORT]);
    let address = host.address();
    let code = host.code();
    let mut phone = place.start(&["join", "--data", "phone", "--name", "Phone", "--peer", &address]);
    phone.type_line(&code);
    host.hear("It calls itself \"Phone\".");
    host.type_line("yes");
    phone.hear("This device is in the group.");
    assert!(host.end().0.success());
    assert!(phone.end().0.success());
}

#[test]
fn two_devices_exchange_messages_and_go_on_after_either_is_killed() {
    let place = Place::new("exchange");
    two_devices(&place);
    let mut host = listen(&place, ANY_PORT);
    let address = host.address();
    let mut phone = connect(&place, &address);
    host.hear("Connected on the bus: \"Phone\".");
    phone.hear("Connected on the bus: \"Server\".");

    phone.type_line("echo");
    phone.hear("\"Server\": the bytes came back after ");
    host.type_line("echo");
    host.hear("\"Phone\": the bytes came back after ");
    phone.type_line("describe");
    phone.hear("\"Server\": the device says of itself:");
    phone.hear("model \"TCP example\"");
    phone.type_line("request Good evening");
    host.hear("Note 1 of \"Phone\": \"Good evening\"");
    phone.hear("\"Server\": the note is shown; it is number 1 there");
    phone.type_line("receipt");
    phone.hear("No text was sent to this device yet.");
    phone.type_line("send a text");
    host.hear("\"Phone\" sent a text: \"a text\"");
    phone.type_line("receipt");
    phone.hear("\"Server\": the last text arrived whole");

    // The host stops in the middle of the session. An echo that is asked meanwhile is repeated and
    // answered in the next session of the host.
    host.kill();
    phone.hear("TCP connection with");
    phone.type_line("echo");
    let mut host = listen(&place, &address);
    phone.hear("Connected on the bus: \"Server\".");
    phone.hear("\"Server\": the bytes came back; it was asked more than once");
    phone.type_line("request again");
    phone.hear("\"Server\": the note is shown; it is number 1 there");
    host.hear("Note 1 of \"Phone\": \"again\"");

    // The other device stops, and comes back with the records it had stored.
    phone.kill();
    host.hear("closed.");
    let mut phone = connect(&place, &address);
    host.hear("Connected on the bus: \"Phone\".");
    host.type_line("request back");
    phone.hear("Note 1 of \"Server\": \"back\"");
    host.hear("\"Phone\": the note is shown; it is number 1 there");
    phone.quit();
    host.quit();
}

/// A new device and its host are killed before the group owner has answered; the host, started
/// again, asks again, and the group owner adds the device, which is not running. Gives the host, its
/// address, and the arguments with which the device goes on.
fn added_while_not_running(place: &Place) -> (Program, String, [&'static str; 6]) {
    place.make_group();
    let mut host = place.start(&["issue-code", "--data", "host", "--owner", "owner", "--listen", ANY_PORT]);
    let address = host.address();
    let code = host.code();
    let join = ["join", "--data", "phone", "--name", "Phone", "--peer"];
    let mut phone = place.start(&[&join[..], &[&address]].concat());
    phone.type_line(&code);
    phone.hear("The host knows this device.");
    host.hear("It calls itself \"Phone\".");
    phone.kill();
    host.kill();
    let mut host = place.start(&["issue-code", "--data", "host", "--owner", "owner", "--listen", &address]);
    host.hear("It calls itself \"Phone\".");
    host.type_line("perhaps");
    host.hear("Please type yes or no.");
    host.type_line("yes");
    host.hear("Waiting for the new device");
    (host, address, join)
}

#[test]
fn a_new_device_that_was_killed_before_the_decision_still_joins() {
    let place = Place::new("late");
    let (mut host, address, join) = added_while_not_running(&place);
    host.hear("The new device is not connected now.");
    assert!(host.end().0.success());
    let host = listen(&place, &address);
    let mut phone = place.start(&[&join[..], &[&address]].concat());
    phone.hear("This device is in the group.");
    assert!(phone.end().0.success());
    host.quit();
}

#[test]
fn a_new_device_that_comes_after_the_decision_joins_at_once() {
    let place = Place::new("waiting");
    let (host, address, join) = added_while_not_running(&place);
    let mut phone = place.start(&[&join[..], &[&address]].concat());
    phone.hear("This device is in the group.");
    assert!(phone.end().0.success());
    let (status, seen) = host.end();
    assert!(status.success());
    assert!(!seen.iter().any(|line| line.contains("not connected")), "{seen:#?}");
}

#[test]
fn a_new_device_that_the_group_owner_refuses_is_not_added() {
    let place = Place::new("refused");
    place.make_group();
    let mut host = place.start(&["issue-code", "--data", "host", "--owner", "owner", "--listen", ANY_PORT]);
    let address = host.address();
    let code = host.code();
    let mut phone = place.start(&["join", "--data", "phone", "--name", "Phone", "--peer", &address]);
    phone.type_line(&code);
    host.hear("It calls itself \"Phone\".");
    host.type_line("no");
    host.hear("The device is not added.");
    assert!(host.end().0.success());
    phone.kill();
}

#[test]
fn a_third_device_joins_while_another_one_is_connected() {
    let place = Place::new("third");
    two_devices(&place);
    let mut host = place.start(&["issue-code", "--data", "host", "--owner", "owner", "--listen", ANY_PORT]);
    let address = host.address();
    let code = host.code();
    let mut phone = connect(&place, &address);
    phone.hear("Connected on the bus: \"Server\".");
    let mut tablet = place.start(&["join", "--data", "tablet", "--name", "Tablet", "--peer", &address]);
    tablet.type_line(&code);
    host.hear("It calls itself \"Tablet\".");
    host.type_line("yes");
    tablet.hear("This device is in the group.");
    assert!(host.end().0.success());
    assert!(tablet.end().0.success());

    let mut host = listen(&place, &address);
    let mut tablet = place.start(&["run", "--data", "tablet", "--peer", &address]);
    tablet.hear("Connected on the bus: \"Server\".");
    phone.hear("The group changed.");
    host.hear("Connected on the bus: ");
    host.hear("Connected on the bus: ");
    host.type_line("echo");
    host.hear("Several devices are connected.");
    host.type_line("peers");
    let line = host.hear("\"Tablet\"");
    host.type_line(&format!("use {}", line.split('.').next().unwrap()));
    host.hear("The commands go to \"Tablet\".");
    host.type_line("request for the tablet");
    tablet.hear("Note 1 of \"Server\": \"for the tablet\"");
    host.hear("\"Tablet\": the note is shown");
    phone.quit();
    tablet.quit();
    host.quit();
}

/// An error that ends the program: the phrase, and whether the cause stands under it.
fn check_error(place: &Place, arguments: &[&str], phrase: &str, cause: &str, details: bool) {
    let (status, seen) = place.start(arguments).end();
    assert!(!status.success());
    let place_of_phrase =
        seen.iter().position(|line| line == &format!("error: {phrase}")).expect("the phrase is shown");
    let shown = seen[place_of_phrase..].iter().any(|line| line.contains(cause));
    assert_eq!(shown, details, "{seen:#?}");
}

#[test]
fn an_error_shows_its_cause_as_the_build_and_the_option_say() {
    const PHRASE: &str = "This directory holds a device already. Please choose an empty one.";
    const CAUSE: &str = "the directory holds the record of a device key";
    let place = Place::new("errors");
    place.make_group();
    let again = ["init-host", "--data", "host", "--owner", "owner", "--name", "Server"];
    check_error(&place, &again, PHRASE, CAUSE, cfg!(debug_assertions));
    assert!(place.log("host").contains(CAUSE));
    check_error(&place, &[&again[..], &["--error-details"]].concat(), PHRASE, CAUSE, true);
    // Nothing takes the cause but the screen while there is no log.
    let nowhere = ["run", "--data", "nowhere", "--peer", ANY_PORT];
    check_error(&place, &nowhere, "There is no directory nowhere.", "kind NotFound", true);
}

#[test]
fn a_refusal_of_the_logical_device_stands_with_its_cause_in_the_log_of_every_build() {
    const PHRASE: &str = "This code cannot be used. Please copy the whole code of the host.";
    /// The logical device names the place in its source only with details: the file and the line.
    const CAUSE: &str = "; at bootstrap_device.rs:";
    let place = Place::new("wrong-code");
    let mut device = place.start(&["join", "--data", "phone", "--name", "Phone", "--peer", ANY_PORT]);
    device.type_line("00");
    let (status, seen) = device.end();
    assert!(!status.success());
    assert!(seen.contains(&format!("error: {PHRASE}")), "{seen:#?}");
    assert_eq!(seen.iter().any(|line| line.contains(CAUSE)), cfg!(debug_assertions), "{seen:#?}");
    let log = place.log("phone");
    let entry = &log[log.find(PHRASE).expect("the phrase is in the log")..];
    assert!(entry.contains("CPB_STATUS_") && entry.contains(CAUSE), "{entry}");
}

#[test]
fn a_program_that_uses_a_directory_keeps_others_out() {
    let place = Place::new("in-use");
    place.make_group();
    let mut host = listen(&place, ANY_PORT);
    host.address();
    let second = [&RUN_HOST[..], &["--listen", ANY_PORT]].concat();
    check_error(&place, &second, "Another program uses the directory host now.", "kind ResourceBusy", true);
    host.quit();
}
