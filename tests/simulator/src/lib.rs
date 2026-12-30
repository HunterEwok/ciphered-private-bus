// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group simulator of the conformance suite (api.md 11.3).
//!
//! It runs many cores of one library in one program, each only through `include/cpb.h`,
//! and controls everything around them from one seed: the network, which may deliver, delay,
//! repeat, reorder, drop, change or add messages; the time; the random bytes of the platform; the
//! key stores outside the library, those of the group owners among them; and the nonvolatile memory, whose power may fail between a
//! store request and its confirmation, after which it gives back the old record or the new one.

pub mod captured;
pub mod commands;
pub mod device;
pub mod flow;
pub mod interface;
pub mod memory;
pub mod network;
pub mod owner;
pub mod random;
pub mod results;
pub mod storage;
pub mod times;
pub mod world;

pub use captured::{CapturedDevices, CapturedOutputs, CapturedSlot};
pub use commands::{AdmissionRequest, IssuedCode, ShownGroupState, ShownLine};
pub use device::{Call, Device, DeviceConfig, Layer, Outputs};
pub use network::{Envelope, Network, Participant};
pub use owner::{GroupOwner, OwnerAnswer, OwnerKeyPair};
pub use random::{Choices, Random};
pub use world::{Answer, Faults, Heard, NamePackets, QuietDelivery, RecordOrder, Start, StorePolicy, World};
