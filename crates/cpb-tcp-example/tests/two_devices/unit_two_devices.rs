// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Two devices as two processes on one computer, over TCP: a group is made, the second device
//! joins, both exchange what the application protocols offer, and either process is killed and
//! started again.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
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
/// The directory of the recovery key.
const RECOVERY: &str = "recovery";

/// Where the program printed a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    Output,
    Error,
}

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
        send_lines(child.stdout.take().unwrap(), Stream::Output, sender.clone());
        send_lines(child.stderr.take().unwrap(), Stream::Error, sender);
        let input = child.stdin.take();
        Program { child, input, lines, seen: Vec::new() }
    }

    /// Makes a group whose host is the device in `host`. The recovery key is not there from then on, as
    /// if the group owner had put it into a safe.
    fn make_group(&self) {
        assert!(self.start(&INIT_HOST).end().status.success());
        let recovery = self.0.join(RECOVERY);
        assert!(recovery.join("recovery.private-key").exists());
        assert!(!self.0.join("owner").join("recovery.private-key").exists());
        std::fs::remove_dir_all(recovery).unwrap();
    }

    fn log(&self, device: &str) -> String {
        std::fs::read_to_string(self.0.join(device).join("log.txt")).unwrap()
    }
}

const INIT_HOST: [&str; 9] =
    ["init-host", "--data", "host", "--owner", "owner", "--recovery", RECOVERY, "--name", "Server"];
const ISSUE_CODE: [&str; 7] = ["issue-code", "--data", "host", "--owner", "owner", "--listen", ANY_PORT];

fn send_lines(from: impl Read + Send + 'static, stream: Stream, to: Sender<(Stream, String)>) {
    thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            if to.send((stream, line)).is_err() {
                return;
            }
        }
    });
}

/// One process.
struct Program {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<(Stream, String)>,
    seen: Vec<(Stream, String)>,
}

/// What an ended process left.
struct End {
    status: ExitStatus,
    seen: Vec<(Stream, String)>,
}

impl End {
    /// The lines of one stream.
    fn lines(&self, wanted: Stream) -> Vec<&str> {
        self.seen.iter().filter(|(stream, _)| *stream == wanted).map(|(_, line)| line.as_str()).collect()
    }
}

impl Program {
    /// The next line that `wanted` accepts.
    fn wait_for(&mut self, what: &str, from: Stream, wanted: impl Fn(&str) -> bool) -> String {
        let end = Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            match self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok((stream, line)) => {
                    self.seen.push((stream, line.clone()));
                    if stream == from && wanted(&line) {
                        return line;
                    }
                }
                Err(error) => panic!("{error} while waiting for {what:?}; seen: {:#?}", self.seen),
            }
        }
    }

    fn hear(&mut self, text: &str) -> String {
        self.wait_for(text, Stream::Output, |line| line.contains(text))
    }

    fn hear_error(&mut self, phrase: &str) {
        self.wait_for(phrase, Stream::Error, |line| line.starts_with("error: ") && line.contains(phrase));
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
        self.wait_for("the code", Stream::Output, |line| line.len() > SHORTEST_CODE && line.chars().all(is_digit))
    }

    /// Stops the process at once, as a loss of power would stop the device.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Waits for the end of the process.
    fn end(mut self) -> End {
        let end = Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            match self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(line) => self.seen.push(line),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!("the program does not end; seen: {:#?}", self.seen),
            }
        }
        End { status: self.child.wait().unwrap(), seen: core::mem::take(&mut self.seen) }
    }

    fn quit(mut self) {
        self.type_line("quit");
        let End { status, seen } = self.end();
        assert!(status.success(), "{seen:#?}");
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
    let mut host = place.start(&ISSUE_CODE);
    let address = host.address();
    let code = host.code();
    let mut phone = place.start(&["join", "--data", "phone", "--name", "Phone", "--peer", &address]);
    phone.type_line(&code);
    host.hear("It calls itself \"Phone\".");
    host.type_line("yes");
    phone.hear("This device is in the group.");
    assert!(host.end().status.success());
    assert!(phone.end().status.success());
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
    phone.hear("kind of device computer");
    phone.hear("operating system \"");
    host.type_line("members");
    host.hear("The group \"Example group\" has 2 devices:");
    host.hear(", the host");
    host.hear("\"Phone\", key ");
    phone.type_line("members");
    phone.hear_error("Only the host of the group knows all its devices.");
    phone.type_line("request Good evening");
    host.hear("Note 1 of \"Phone\": \"Good evening\"");
    phone.hear("\"Server\": the note is shown; it is number 1 there");
    phone.type_line("receipt");
    phone.hear_error("No text was sent to this device yet.");
    phone.type_line("send a text");
    host.hear("\"Phone\" sent a text: \"a text\"");
    phone.type_line("receipt");
    phone.hear("\"Server\": the text \"a text\" arrived whole");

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
    let mut host = place.start(&ISSUE_CODE);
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
    assert!(host.end().status.success());
    let host = listen(&place, &address);
    let mut phone = place.start(&[&join[..], &[&address]].concat());
    phone.hear("This device is in the group.");
    assert!(phone.end().status.success());
    host.quit();
}

#[test]
fn a_new_device_that_comes_after_the_decision_joins_at_once() {
    let place = Place::new("waiting");
    let (host, address, join) = added_while_not_running(&place);
    let mut phone = place.start(&[&join[..], &[&address]].concat());
    phone.hear("This device is in the group.");
    assert!(phone.end().status.success());
    let end = host.end();
    assert!(end.status.success());
    assert!(!end.lines(Stream::Output).iter().any(|line| line.contains("not connected")), "{:#?}", end.seen);
}

#[test]
fn a_new_device_that_the_group_owner_refuses_is_not_added() {
    let place = Place::new("refused");
    place.make_group();
    let mut host = place.start(&ISSUE_CODE);
    let address = host.address();
    let code = host.code();
    let mut phone = place.start(&["join", "--data", "phone", "--name", "Phone", "--peer", &address]);
    phone.type_line(&code);
    host.hear("It calls itself \"Phone\".");
    host.type_line("no");
    host.hear("The device is not added.");
    assert!(host.end().status.success());
    phone.kill();
    // The request is gone: the host has a code for another device and no question about this one.
    let mut host = place.start(&ISSUE_CODE);
    host.code();
    assert!(!host.seen.iter().any(|(_, line)| line.contains("asks to join")), "{:#?}", host.seen);
}

#[test]
fn a_new_device_that_left_before_the_answer_is_waited_for() {
    let place = Place::new("left");
    place.make_group();
    let mut host = place.start(&ISSUE_CODE);
    let address = host.address();
    let code = host.code();
    let mut phone = place.start(&["join", "--data", "phone", "--name", "Phone", "--peer", &address]);
    phone.type_line(&code);
    phone.hear("The host knows this device.");
    host.hear("It calls itself \"Phone\".");
    phone.kill();
    host.hear("closed.");
    host.type_line("yes");
    host.hear("Waiting for the new device");
    host.hear("The new device is not connected now.");
    assert!(host.end().status.success());
}

#[test]
fn an_input_that_ends_before_the_answer_ends_the_command() {
    let place = Place::new("no-input");
    place.make_group();
    let mut host = place.start(&ISSUE_CODE);
    host.code();
    host.input = None;
    host.hear_error("The device is not added, because nobody answered.");
    assert!(!host.end().status.success());
}

#[test]
fn a_full_group_gives_no_code_for_one_more_device() {
    const OTHER_DEVICES: usize = 7;
    let place = Place::new("full");
    place.make_group();
    for number in 1..=OTHER_DEVICES {
        let mut host = place.start(&ISSUE_CODE);
        let address = host.address();
        let code = host.code();
        let (data, name) = (format!("lamp{number}"), format!("Lamp {number}"));
        let mut lamp = place.start(&["join", "--data", &data, "--name", &name, "--peer", &address]);
        lamp.type_line(&code);
        host.hear("Type yes or no.");
        host.type_line("yes");
        lamp.hear("This device is in the group.");
        assert!(host.end().status.success());
        assert!(lamp.end().status.success());
    }
    let mut host = place.start(&ISSUE_CODE);
    host.hear_error("The group has 8 devices already, which is the most this program takes.");
    let end = host.end();
    assert!(!end.status.success());
    assert!(end.lines(Stream::Output).is_empty(), "{:#?}", end.seen);
}

#[test]
fn a_device_whose_directory_was_copied_is_told_to_the_others() {
    let place = Place::new("copied");
    two_devices(&place);
    let copy = place.0.join("copy");
    std::fs::create_dir_all(copy.join("records")).unwrap();
    for directory in ["", "records"] {
        for file in std::fs::read_dir(place.0.join("phone").join(directory)).unwrap().map(Result::unwrap) {
            if file.path().is_file() {
                std::fs::copy(file.path(), copy.join(directory).join(file.file_name())).unwrap();
            }
        }
        close_to_others(&copy.join(directory));
    }
    let mut host = listen(&place, ANY_PORT);
    let address = host.address();
    let phone = connect(&place, &address);
    host.hear("Connected on the bus: \"Phone\".");
    let copy = place.start(&["run", "--data", "copy", "--peer", &address]);
    host.hear("Another device uses the key of ");
    drop((phone, copy));
    host.quit();
}

fn close_to_others(directory: &Path) {
    use std::os::unix::fs::PermissionsExt;

    const OWNER_DIRECTORY: u32 = 0o700;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(OWNER_DIRECTORY)).unwrap();
}

#[test]
fn strangers_neither_push_a_device_out_nor_fill_the_log() {
    const STRANGERS: usize = 12;
    /// A length and one byte of a message that no device sends.
    const GARBAGE: [u8; 5] = [0, 0, 0, 1, 0xff];
    const MANY: usize = 500;
    /// The most lines of the log that the messages of strangers may take.
    const MOST_LINES: usize = 200;
    let place = Place::new("strangers");
    two_devices(&place);
    let mut host = listen(&place, ANY_PORT);
    let address = host.address();
    let mut phone = connect(&place, &address);
    phone.hear("Connected on the bus: \"Server\".");
    phone.type_line("echo");
    phone.hear("the bytes came back");
    let mut strangers: Vec<_> = (0..STRANGERS).map(|_| TcpStream::connect(&address).unwrap()).collect();
    for _ in 0..MANY {
        for stranger in &mut strangers {
            // The host closes the connections that are too many.
            let _ = stranger.write_all(&GARBAGE);
        }
    }
    phone.type_line("echo");
    phone.hear("the bytes came back");
    assert!(!phone.seen.iter().any(|(_, line)| line.contains("closed")), "{:#?}", phone.seen);
    host.type_line("echo");
    host.hear("the bytes came back");
    drop(strangers);
    host.quit();
    phone.kill();
    let discarded = place.log("host").matches("CPB_STATUS_DISCARDED").count();
    assert!((1..=MOST_LINES).contains(&discarded), "{discarded}");
}

#[test]
fn a_name_that_cannot_be_used_leaves_no_directory() {
    let place = Place::new("long-name");
    let name = "n".repeat(300);
    let end = place.start(&[&INIT_HOST[..8], &[&name]].concat()).end();
    assert!(!end.status.success());
    assert!(end.lines(Stream::Error)[0].contains("must have 1 to 255 bytes"), "{:#?}", end.seen);
    assert_eq!(std::fs::read_dir(&place.0).unwrap().count(), 0);
}

/// A file of the system that takes no byte.
#[cfg(target_os = "linux")]
#[test]
fn help_that_cannot_be_printed_is_an_error() {
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
    let output = Command::new(PROGRAM).arg("help").stdout(full).stderr(Stdio::piped()).output().unwrap();
    assert!(!output.status.success());
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.starts_with("error: The program can no longer print and stops."), "{errors}");
}

#[test]
fn a_third_device_joins_while_another_one_is_connected() {
    let place = Place::new("third");
    two_devices(&place);
    let mut host = place.start(&ISSUE_CODE);
    let address = host.address();
    let code = host.code();
    let mut phone = connect(&place, &address);
    phone.hear("Connected on the bus: \"Server\".");
    // The command that lets a device in serves no notes and no texts, and does not say that it does.
    phone.type_line("describe");
    phone.hear("Transfer Receipt");
    phone.type_line("echo");
    phone.hear("the bytes came back");
    assert!(!phone.seen.iter().any(|(_, line)| line.contains("com.example")), "{:#?}", phone.seen);
    let mut tablet = place.start(&["join", "--data", "tablet", "--name", "Tablet", "--peer", &address]);
    tablet.type_line(&code);
    host.hear("It calls itself \"Tablet\".");
    host.type_line("yes");
    tablet.hear("This device is in the group.");
    assert!(host.end().status.success());
    assert!(tablet.end().status.success());

    let mut host = listen(&place, &address);
    let mut tablet = place.start(&["run", "--data", "tablet", "--peer", &address]);
    tablet.hear("Connected on the bus: \"Server\".");
    phone.hear("The group changed.");
    host.hear("Connected on the bus: ");
    host.hear("Connected on the bus: ");
    host.type_line("echo");
    host.hear_error("Several devices are connected.");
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
    let end = place.start(arguments).end();
    assert!(!end.status.success());
    let seen = end.lines(Stream::Error);
    let place_of_phrase =
        seen.iter().position(|line| *line == format!("error: {phrase}")).expect("the phrase is shown");
    let shown = seen[place_of_phrase..].iter().any(|line| line.contains(cause));
    assert_eq!(shown, details, "{seen:#?}");
}

#[test]
fn an_error_shows_its_cause_as_the_build_and_the_option_say() {
    const PHRASE: &str = "This directory holds a device already. Please choose an empty one.";
    const CAUSE: &str = "the directory holds the records of a group";
    let place = Place::new("errors");
    place.make_group();
    check_error(&place, &INIT_HOST, PHRASE, CAUSE, cfg!(debug_assertions));
    assert!(place.log("host").contains(CAUSE));
    check_error(&place, &[&INIT_HOST[..], &["--error-details"]].concat(), PHRASE, CAUSE, true);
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
    let end = device.end();
    assert!(!end.status.success());
    let seen = end.lines(Stream::Error);
    assert!(seen.contains(&format!("error: {PHRASE}").as_str()), "{seen:#?}");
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
