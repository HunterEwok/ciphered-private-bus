// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of docs/spec/application-protocols.md, docs/spec/object-transfer.md and
//! docs/spec/membership-request.md share: a second writer and reader of their messages, and the protocols
//! of a device behind `include/cpb_application_protocols.h`.

pub mod library;
pub mod membership;
pub mod membership_calls;
pub mod membership_scenes;
pub mod messages;
pub mod object_calls;
pub mod object_scenes;
pub mod objects;
pub mod protocols;
pub mod scenes;
pub mod stand;
pub mod vector_files;
pub mod wire;
