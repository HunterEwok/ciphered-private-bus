// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

fn read(line: &str) -> Result<Command, String> {
    read_arguments(line.split_whitespace().map(str::to_owned))
}

#[test]
fn every_command_reads_its_options() {
    assert_eq!(read(""), Ok(Command::Help));
    assert_eq!(read("help"), Ok(Command::Help));
    let (data, owner) = (PathBuf::from("d"), PathBuf::from("o"));
    assert_eq!(
        read("init-host --name Lamp --data d --owner o"),
        Ok(Command::InitHost {
            data: data.clone(),
            owner: owner.clone(),
            name: "Lamp".to_owned(),
            group: DEFAULT_GROUP_NAME.to_owned()
        })
    );
    assert_eq!(
        read("init-host --name Lamp --data d --owner o --group Home"),
        Ok(Command::InitHost {
            data: data.clone(),
            owner: owner.clone(),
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
