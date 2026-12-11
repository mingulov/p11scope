//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: the ported crate against the in-tree logic.
//!
//! Each `dN_*` test replays a recorded corpus (`tests/corpus/*.txt`)
//! against both the transcription (`support/harness.rs`) and the ported
//! crate, then runs a live generated stream against both. The case each
//! test pins is named in `CALLERS.md`.
//!
//! Corpus provenance: 17 corpora are oracle-backed — their outcomes were
//! produced by executing the real base implementations (see `ORACLE.md`)
//! and merged with `scripts/merge_oracle.py`; 4 pattern corpora
//! (`retained`, `cadence`, `intake`, `work`) are transcription-verified
//! single-expression truth tables. `SCOPEKIT_RECORD=1` only regenerates
//! inputs and transcription scaffolding: it is NOT sufficient to create
//! accepted outcomes, which always require an oracle re-run and merge.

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
