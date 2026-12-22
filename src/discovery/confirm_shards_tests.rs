//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C7 A5: the sharded confirmation is the serial one, attribution for
//! attribution and charge for charge, at every ceiling.

use super::*;
use crate::discovery::caller_registry::ExeIdentity;
use crate::discovery::identity::PinnedObjects;
use crate::discovery::identity::{ExaminedObject, PinnedObjectId};
use crate::discovery::overlay_witness::{SweepWitness, WitnessFailure, WitnessVerdict};
use crate::discovery::scan::CollectionWork;
use scopekit_identity::file::keys::StatFileId;
use scopekit_identity::file::mapped::MappedFile;
include!("confirm_shards_tests/part_001.rs");
include!("confirm_shards_tests/part_002.rs");
include!("confirm_shards_tests/part_003.rs");
