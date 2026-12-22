//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/nest.rs

extern crate std;
use super::{
    nest_entry_keeps_start, nest_match_slot, nest_on_return, nest_ret_sp, nest_sp_deeper,
    NestEntryVerdict, NestFrame, NestReturnVerdict, NestState, NEST_CREDIT_SHIFT, NEST_DEPTH,
    NEST_DRAINED, NEST_FOLDED, NEST_KIND_MASK, NEST_KIND_SHIFT, NEST_NO_TARGET, NEST_POISONED,
    NEST_SILENT, NEST_SKIP_MASK, NEST_SKIP_ONE, NEST_SUPPRESSED, NEST_TAIL, NEST_UNSETTLED_TRIP,
    SLOT_OBJECT_TAIL, SLOT_OBJECT_UNKNOWN,
};
use std::vec::Vec;

include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
