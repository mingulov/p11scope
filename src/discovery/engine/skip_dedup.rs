//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// The single dedup key for object skips: the subject plus the reason
/// shape. Enrolled deferral families (see [`deferral_shape`]) key by
/// their count-free shape, so repeated filings of one cause with
/// varying magnitudes merge into one record — which keeps the newest
/// filed count text, never stripped. Every other reason keys by its
/// exact text, so per-object gaps stay distinct.
pub(crate) fn skipped_dedup_key(subject: &str, reason: &str) -> (String, String) {
    (
        subject.to_string(),
        deferral_shape(reason).unwrap_or_else(|| reason.to_string()),
    )
}

/// Records `skip` into `skips` under the dedup key, returning whether
/// anything changed. An exact hit changes nothing; an enrolled-shape
/// hit replaces the kept record's reason with the newest filed text,
/// so the row always carries the latest count and no later magnitude
/// is lost; a miss pushes. The exact hit comes first, so the common
/// case costs what the old exact `contains` cost.
pub(crate) fn object_skips_upsert(skips: &mut Vec<Skipped>, skip: Skipped) -> bool {
    if skips.contains(&skip) {
        return false;
    }
    let key = skipped_dedup_key(&skip.subject, &skip.reason);
    // Only enrolled shapes can collide without an exact hit.
    if key.1 != skip.reason
        && let Some(kept) = skips
            .iter_mut()
            .find(|kept| skipped_dedup_key(&kept.subject, &kept.reason) == key)
    {
        kept.reason.clone_from(&skip.reason);
        return true;
    }
    skips.push(skip);
    true
}

/// The count-free shape of an enrolled deferral reason, or `None` when
/// the reason belongs to no enrolled family. Enrollment is by exact
/// whole-template match after digit runs fold to `#` and the families'
/// singular/plural pairs fold together; distinct tails stay distinct
/// shapes. The enrolled families are the aggregate tick/scope
/// deferrals that refile every tick or sweep with only their counts
/// varying:
/// - newcomer isolation (`engine/retire.rs`): pending/admitted/limit.
/// - reconciliation sweep (`engine/scan_orch.rs`): read/enumerated/
///   revalidated/left, per tail (plain, wall clock, quantum).
/// - maps-sweep unavailable (`engine/scan_orch.rs`): unavailable/
///   attempted.
/// - scan-cap selection (`engine.rs::scan_cap_reason` plus the
///   deferred form in `engine/scan_orch.rs`): total/selected/limit,
///   per live/initial/deferred form.
/// - cooling rotation (`engine/scan_orch.rs`): cooling count.
/// - invisible cgroup members (`engine.rs` scope walk): invisible
///   count.
fn deferral_shape(reason: &str) -> Option<String> {
    let folded = digit_normalize(reason)
        .replace("processes", "process")
        .replace("candidates", "candidate")
        .replace("process are", "process is")
        .replace("members are", "member is");
    const SHAPES: &[&str] = &[
        "# new process pending; tick admitted # for deep scanning (tick limit #)",
        "reconciliation sweep covered # of # observed process and revalidated # retained generations; # deferred to the next sweep",
        "reconciliation sweep covered # of # observed process and revalidated # retained generations; wall clock unavailable, # deferred to the next sweep",
        "reconciliation sweep covered # of # observed process and revalidated # retained generations; wall-time quantum exhausted, # deferred to the next sweep",
        "maps snapshots unavailable for # of # attempted process; provider presence remains unknown",
        "# process in scope; discovery selected # for deep scanning by provider rarity (limit #); unselected process may contain undiscovered providers",
        "# process in scope; live discovery selected # new candidate for deep scanning by provider rarity (limit #)",
        "# process in scope; live discovery deferred # unscanned process to the periodic reconciliation sweep (limit #)",
        "# unscanned process is cooling down after exploratory rotation",
        "# member is listed as # in cgroup.procs: outside this observer's PID namespace, so none of them was scanned; a provider only they map is never discovered",
    ];
    SHAPES.contains(&folded.as_str()).then_some(folded)
}

/// Fold every run of ASCII digits to a single `#`.
fn digit_normalize(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    let mut in_digits = false;
    for ch in reason.chars() {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('#');
                in_digits = true;
            }
        } else {
            in_digits = false;
            out.push(ch);
        }
    }
    out
}
