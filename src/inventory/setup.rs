//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[path = "setup/diagnostics_log.rs"]
mod diagnostics_log;
pub(crate) use diagnostics_log::*;
#[path = "setup/output_safety.rs"]
mod output_safety;
pub(in crate::inventory) use output_safety::*;
#[path = "setup/selection.rs"]
mod selection;
pub(in crate::inventory) use selection::*;
#[path = "setup/driver_state.rs"]
mod driver_state;
pub(crate) use driver_state::*;
#[path = "setup/semantic_lane.rs"]
mod semantic_lane;
pub(crate) use semantic_lane::*;
#[path = "setup/native_lane.rs"]
mod native_lane;
pub(in crate::inventory) use native_lane::*;

pub(super) const DOC_ID: &str = "p11scope/inventory/v1";

/// Rescan interval inside a `--duration` observation window.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Running-hook Joint budget: actions and wall bound for one service
/// hook on a live Joint lane. A saturated quantum (collect plus
/// extends), its ~40 ms seal and its phases fit one hook, so the
/// EVENTS ring drains faster than the fastest paced rate instead of
/// fragmenting cycles across hooks: a ring-full dirties the birth
/// marker and ends key attribution for the run. An engineering
/// limit: it may be raised, never lowered. Finish/stop hooks keep
/// the §8.3 1,024-action / 10 ms budget.
pub(crate) const RUNNING_HOOK_ACTIONS: usize = 8192;
pub(crate) const RUNNING_HOOK_DEADLINE: Duration = Duration::from_millis(120);

/// Maximum wait for staged semantic evidence without current receipts.
/// Receipt-bearing batches publish during the tick that stages them.
pub(super) const STAGED_SEMANTIC_MAX_AGE: Duration = Duration::from_secs(1);

// Promotion-cancel native cleanup reaps across ticks (§8.6): the
// winding lane polls its detach once per hook instead of driving it
// against a deadline, and its whole owner is retained for process
// exit on a genuine failure, never waited out indefinitely.

/// Selected preparation quantum (DR37 resolver): bounds the bootstrap
/// queries plus one joined fallback settle for a single original.
/// Generous over healthy preparation (sub-second queries, a
/// seconds-long settle); BPF loads run outside this window like the
/// manifest lane. Expiry fails closed through the existing
/// preparation checks, never a hang.
pub(super) const SELECTED_PREPARATION_WINDOW: Duration = Duration::from_secs(30);

/// One scheduled pre-view baseline acquisition's read window (DR37
/// scheduler): the single-target query shares the service tick, like
/// a metadata observation quantum (JOB_BUDGET). Expiry fails the one
/// attempt, which retries only for a new frame/pair.
pub(super) const PROMOTION_BASELINE_WINDOW: Duration = Duration::from_millis(25);

/// Wall bound on a continuously pending Joint commit inside the
/// retained drain: a healthy commit publishes in milliseconds, so a
/// commit still Pending past this is stuck and the drain holds the
/// lane (named gap, Partial summary) so the report still writes.
/// Sixty seconds aligns with the normal-stop figure; it is a
/// backstop, not a pacing target.
pub(super) const RETAINED_JOINT_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(60);
