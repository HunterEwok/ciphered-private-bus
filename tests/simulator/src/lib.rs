// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group simulator of the conformance suite (api.md 11.3).
//!
//! It runs many cores and tools of one library in one program, each only through `include/cpb.h`,
//! and controls everything around them from one seed: the network, which may deliver, delay,
//! repeat, reorder, drop, change or add messages; the time; the random bytes of the platform; the
//! key store outside the library; and the nonvolatile memory, whose power may fail between a
//! store request and its confirmation, after which it gives back the old record or the new one.

pub mod captured;
pub mod commands;
pub mod device;
pub mod interface;
pub mod memory;
pub mod network;
pub mod random;
pub mod results;
pub mod storage;
pub mod tool;
pub mod world;

pub use captured::{CapturedDevices, CapturedOutputs, CapturedSlot};
pub use commands::{GroupBinding, IssuedCode};
pub use device::{Call, Device, DeviceConfig, Outputs};
pub use network::{Envelope, Network, Participant};
pub use random::Random;
pub use world::{Answer, Faults, Heard, QuietDelivery, RecordOrder, Start, StorePolicy, World};
