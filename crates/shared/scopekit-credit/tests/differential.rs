//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: the ported crate against the in-tree logic.
//!
//! Each `dN_*` test replays a recorded corpus (`tests/corpus/*.txt`,
//! produced from the transcriptions in `support/harness.rs` by running
//! with `SCOPEKIT_RECORD=1`) against both the transcription and the
//! ported crate, then runs a live generated stream against both. The
//! case each test pins is named in `CALLERS.md`.

#[path = "support/harness.rs"]
mod harness;
#[path = "support/vectors.rs"]
mod vectors;

#[path = "support/cases_credit.rs"]
mod cases_credit;
#[path = "support/cases_more.rs"]
mod cases_more;
#[path = "support/cases_stride.rs"]
mod cases_stride;
#[path = "support/cases_time.rs"]
mod cases_time;
