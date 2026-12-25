// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

fn read(line: &str) -> Result<Command, String> {
    read_command_line(line.split_whitespace().map(OsString::from)).command
}

#[test]
fn every_command_reads_its_options() {
    assert_eq!(read(""), Ok(Command::Help));
    assert_eq!(read("help"), Ok(Command::Help));
    let (data, owner) = (PathBuf::from("d"), PathBuf::from("o"));
    assert_eq!(
        read("init-host --name Lamp --data d --owner o --next-owner n"),
        Ok(Command::InitHost {
            data: data.clone(),
            owner: owner.clone(),
            next_owner: "n".into(),
            name: "Lamp".to_owned(),
            group: DEFAULT_GROUP_NAME.to_owned()
        })
    );
    assert_eq!(
        read("init-host --name Lamp --data d --owner o --next-owner n --group Home"),
        Ok(Command::InitHost {
            data: data.clone(),
            owner: owner.clone(),
            next_owner: "n".into(),
            name: "Lamp".to_owned(),
            group: "Home".to_owned()
        })
    );
    assert_eq!(
        read("issue-code --data d --owner o --listen a:1"),
        Ok(Command::IssueCode { data: data.clone(), owner: owner.clone(), listen: "a:1".to_owned() })
    );
    assert_eq!(
        read("join --data d --name Phone --peer a:1"),
        Ok(Command::Join { data: data.clone(), name: "Phone".to_owned(), peer: "a:1".to_owned() })
    );
    assert_eq!(
        read("run --data d --peer a:1 --peer b:2"),
        Ok(Command::Run { data, owner: None, listen: None, peers: vec!["a:1".to_owned(), "b:2".to_owned()] })
    );
}

#[test]
fn a_wrong_command_line_says_what_is_wrong() {
    for (line, phrase) in [
        ("start", "There is no command start."),
        ("run --data d", "The command run needs --listen or --peer."),
        ("run --peer a:1", "The option --data is missing."),
        ("run --data", "The option --data needs a value."),
        ("run --data d --data e --peer a:1", "The option --data stands twice."),
        ("run --data d --peer a:1 --speed 9", "There is no option --speed."),
        ("join --data d --name n --peer a:1 --listen b:2", "The command join does not take --listen."),
        ("join --data d --name n --peer a:1 --peer b:2", "The command join takes one --peer."),
        ("help --data d", "The command help does not take --data."),
    ] {
        assert_eq!(read(line), Err(phrase.to_owned()), "{line}");
    }
}

#[test]
fn the_details_option_is_not_taken_out_of_the_value_of_another_option() {
    let read = |line: &str| read_command_line(line.split_whitespace().map(OsString::from));
    let named = read("join --data d --name --error-details --peer a:1");
    let join = Command::Join { data: "d".into(), name: "--error-details".to_owned(), peer: "a:1".to_owned() };
    assert_eq!(named, CommandLine { error_details: false, command: Ok(join.clone()) });
    for line in [
        "--error-details join --data d --name Phone --peer a:1",
        "join --data d --error-details --name Phone --peer a:1",
    ] {
        let join = Command::Join { data: "d".into(), name: "Phone".to_owned(), peer: "a:1".to_owned() };
        assert_eq!(read(line), CommandLine { error_details: true, command: Ok(join) }, "{line}");
    }
    assert!(read("start --error-details").error_details);
}

#[test]
fn a_name_that_the_bus_cannot_carry_is_refused_before_anything_is_made() {
    let long = "n".repeat(MAX_DISPLAY_NAME_LENGTH + 1);
    for line in [
        format!("join --data d --peer a:1 --name {long}"),
        format!("init-host --data d --owner o --next-owner n --name {long}"),
        format!("init-host --data d --owner o --next-owner n --name Lamp --group {long}"),
    ] {
        assert!(read(&line).unwrap_err().contains("must have 1 to 255 bytes"));
    }
    let longest = "n".repeat(MAX_DISPLAY_NAME_LENGTH);
    assert!(read(&format!("join --data d --peer a:1 --name {longest}")).is_ok());
}

#[test]
fn the_help_names_every_option() {
    for option in ["--data", "--owner", "--next-owner", "--name", "--group", "--listen", "--peer", ERROR_DETAILS] {
        assert!(HELP.contains(option), "{option}");
    }
    let run = HELP.split("  run ").nth(1).unwrap();
    assert!(run.lines().next().unwrap().contains("--owner"));
}

#[test]
fn a_word_that_is_not_text_is_named() {
    use std::os::unix::ffi::OsStringExt;

    let word = OsString::from_vec(vec![b'a', 0xff]);
    let phrase = read_command_line([word]).command.unwrap_err();
    assert!(phrase.ends_with("is not text in UTF-8."), "{phrase}");
}
