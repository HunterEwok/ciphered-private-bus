// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The program as a person runs it, two processes at a time.

#![cfg(unix)]

#[cfg(test)]
#[path = "two_devices/unit_two_devices.rs"]
mod unit_two_devices;
