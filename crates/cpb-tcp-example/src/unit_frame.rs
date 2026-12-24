// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

fn framed(messages: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for message in messages {
        write_message(&mut bytes, message).unwrap();
    }
    bytes
}

/// Gives one byte at a time, as a slow connection may.
struct Slow<'a>(&'a [u8]);

impl Read for Slow<'_> {
    fn read(&mut self, place: &mut [u8]) -> io::Result<usize> {
        let one = place.len().min(1);
        self.0.read(&mut place[..one])
    }
}

#[test]
fn the_length_stands_before_each_message() {
    let longest = vec![7; LONGEST_MESSAGE];
    let bytes = framed(&[b"abc", &longest]);
    assert_eq!(bytes[..7], [0, 0, 0, 3, b'a', b'b', b'c']);
    let mut connection = Slow(&bytes);
    assert_eq!(read_message(&mut connection).unwrap().unwrap(), b"abc");
    assert_eq!(read_message(&mut connection).unwrap().unwrap(), longest);
    assert_eq!(read_message(&mut connection).unwrap(), None);
}

#[test]
fn a_length_that_no_message_has_is_refused_before_its_bytes_are_read() {
    let too_long = u32::try_from(LONGEST_MESSAGE).unwrap() + 1;
    for length in [0, too_long, u32::MAX] {
        let refused = read_message(&mut length.to_be_bytes().as_slice());
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidData, "{length}");
    }
}

#[test]
fn a_connection_that_ends_within_a_message_is_an_error() {
    let bytes = framed(&[b"abc"]);
    for end in 1..bytes.len() {
        let cut = read_message(&mut &bytes[..end]);
        assert_eq!(cut.unwrap_err().kind(), io::ErrorKind::UnexpectedEof, "{end} bytes");
    }
}

/// Gives the errors first, then the bytes, as a system call does that a signal interrupted.
struct Interrupted<'a>(Vec<io::ErrorKind>, &'a [u8]);

impl Read for Interrupted<'_> {
    fn read(&mut self, place: &mut [u8]) -> io::Result<usize> {
        self.0.pop().map_or_else(|| self.1.read(place), |kind| Err(kind.into()))
    }
}

#[test]
fn an_interrupted_read_goes_on_and_another_error_ends_it() {
    let bytes = framed(&[b"abc"]);
    let interrupted = io::ErrorKind::Interrupted;
    assert_eq!(read_message(&mut Interrupted(vec![interrupted; 2], &bytes)).unwrap().unwrap(), b"abc");
    let broken = read_message(&mut Interrupted(vec![io::ErrorKind::ConnectionReset, interrupted], &bytes));
    assert_eq!(broken.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
}
