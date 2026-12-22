//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H7 adapters tail: wire the read-protocol core to object storage.
//!
//! Entry-fill runs after the ABI record (dispatch on the frozen descriptor
//! via `object_capture`, write verdicts into the side row, advance ENTRY to
//! READY, fault plus abandon on refusal). Return-fill runs after the
//! required=1 ready query (return-phase reads, write side fields, advance
//! READY to RETURNING, fault plus drain on refusal). No tail is constructed:
//! production publication stays gated for slice D. These tests pin the
//! adapter call sites, ordering and ELF presence; the existing
//! `object_producer_compiled_frames_are_bounded` test enforces the 512-byte
//! root call-chain budget over the new levels.

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/object_adapter.rs"]
mod adapter;

#[path = "support/object_owner_fixture.rs"]
mod owner_fixture;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("object_producer_adapters/part_001.rs");
include!("object_producer_adapters/part_002.rs");
