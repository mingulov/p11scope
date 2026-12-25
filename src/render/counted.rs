//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Up to when a report counted, as the text views say it.

/// The end of a coverage line that says up to when the counts go, as a time
/// after `from_ns`. A text view is short, so the line has it only when leaving
/// it out would mislead: the counting ended at least a second before the end
/// the report shows, `end_ns`. With `-v` it is always there.
pub(crate) fn counted_note(
    counted_until_ns: Option<u64>,
    from_ns: Option<u64>,
    end_ns: Option<u64>,
    verbose: bool,
    since: &str,
) -> String {
    let (Some(until), Some(from)) = (counted_until_ns, from_ns) else {
        return String::new();
    };
    let early = end_ns.is_some_and(|end| end.saturating_sub(until) >= 1_000_000_000);
    if !early && !verbose {
        return String::new();
    }
    // Cut to tenths, so the line never says more than was counted.
    let span = until.saturating_sub(from);
    format!(
        "; counted up to {}.{} s {since}",
        span / 1_000_000_000,
        span % 1_000_000_000 / 100_000_000
    )
}
