//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! DR-C5-EDGE: production `edge_observed` records through the real
//! per-pass emitter and the terminal sweep in `finish_output` — only on
//! class changes, capped per pass with a counted deferred carry, a digest
//! per edge bounded by the edge limit, and a replay equal to the snapshot.

use super::*;
include!("edge_stream_tests/part_001.rs");
include!("edge_stream_tests/part_002.rs");
include!("edge_stream_tests/part_003.rs");
include!("edge_stream_tests/part_004.rs");
