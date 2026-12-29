//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What is only less certain, and what the chosen scope leaves out: said once
//! below the coverage line, in the same words in every command that has it.

use crate::metrics::SlotReport;
use crate::render::Evidence;

use super::unattributed_provider_line;

/// The note lines of a report, without line ends. A cause that made the
/// report partial is in the coverage line and gets no note; only the line
/// that names the provider files without a manifest stays beside it.
pub(crate) fn coverage_notes(ev: &Evidence, verbose: bool, reports: &[SlotReport]) -> Vec<String> {
    let partial_for = |cause: &str| ev.gap_classes.attribution.causes.contains(&cause);
    let count = |n: u64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut notes = Vec::new();
    let unattributed = unattributed_provider_line(ev, verbose, reports);
    if !unattributed.is_empty() {
        notes.push(unattributed.trim_end().to_string());
    } else if ev.semantic_unverified_slots > 0 && !partial_for("semantic_unverified_slots") {
        notes.push(format!(
            "note: {} not confirmed from a second source (standard PKCS#11 table).",
            count(
                ev.semantic_unverified_slots as u64,
                "function name is",
                "function names are"
            )
        ));
    }
    if !ev.aliased.is_empty() && !partial_for("aliased") {
        notes.push(format!(
            "note: {} another name's address; none of these was called.",
            count(
                ev.aliased.len() as u64,
                "function shares",
                "functions share"
            )
        ));
    }
    if ev.discovery.module_ambiguous > 0 && !partial_for("module_ambiguous") {
        notes.push(format!(
            "note: {} claimed by two provider files; none of these was called.",
            count(
                ev.discovery.module_ambiguous,
                "function is",
                "functions are"
            )
        ));
    }
    notes.extend(
        ev.child_programs_not_included
            .map(crate::child_programs::note),
    );
    notes
}
