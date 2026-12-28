// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

fn device(number: u8) -> KeyReference {
    KeyReference::new(&[number; 32]).unwrap()
}

fn told(news: &News) -> Option<String> {
    change_phrase(news, &device(1), |_| "Lamp".to_owned())
}

#[test]
fn every_change_of_trust_and_of_the_group_is_told() {
    let (own, other) = (device(1), device(2));
    let changes = [
        News::KeyCopied(other),
        News::UpdateUnavailable,
        News::HostLost,
        News::GroupClosed,
        News::SuspensionChanged { device: own, suspended: true },
        News::SuspensionChanged { device: own, suspended: false },
        News::SuspensionChanged { device: other, suspended: true },
        News::SuspensionChanged { device: other, suspended: false },
        News::KeyRevocationChanged { device: other, revoked: true },
        News::KeyRevocationChanged { device: other, revoked: false },
    ];
    let mut phrases: Vec<_> = changes.iter().map(|news| told(news).unwrap()).collect();
    assert!(phrases[0].contains("Lamp") && phrases[4].contains("this device") && phrases[6].contains("Lamp"));
    phrases.sort();
    phrases.dedup();
    assert_eq!(phrases.len(), changes.len());
}

#[test]
fn news_for_one_command_is_left_to_it() {
    assert_eq!(told(&News::GroupStateAccepted), None);
    assert_eq!(told(&News::GroupNamed), None);
    assert_eq!(told(&News::PeerConnected(device(2))), None);
}
