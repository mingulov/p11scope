//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared info-return refusal checks: block-shape matching plus
//! the live-slot release pins (the pop mirrors the row delete).

/// The direct code statements of the `{...}` block the condition
/// at `lines[start]` opens, plus the closing line's index:
/// brace-matched to the `}` at the condition's own indent,
/// comments and blanks stripped, nested lines excluded. `None`
/// when the block never closes. Refusal pins match the whole block
/// so a disabled condition or a dead nested branch fails them.
pub(crate) fn refusal_block_statements<'a>(
    lines: &[&'a str],
    start: usize,
) -> Option<(Vec<&'a str>, usize)> {
    let base = lines[start].len() - lines[start].trim_start().len();
    let mut depth = 0i32;
    let mut statements = Vec::new();
    for (offset, line) in lines[start..].iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if depth == 1 && indent == base + 4 {
            statements.push(trimmed);
        }
        depth += trimmed.chars().filter(|c| *c == '{').count() as i32
            - trimmed.chars().filter(|c| *c == '}').count() as i32;
        if depth == 0 {
            return Some((statements, start + offset));
        }
        if depth < 0 {
            return None;
        }
    }
    None
}

/// The info-return refusal sequence: delete the row, release the
/// live slot, return early — in order, as direct statements.
pub(crate) const REFUSAL_STATEMENTS: [&str; 3] = [
    "let _ = INFO_START.remove(&key);",
    "live_pop(pid_tgid, endpoint);",
    "return 0;",
];

/// The refusal releases its live slot exactly when its direct
/// statements are the pinned sequence.
pub(crate) fn refusal_releases_live_slot(statements: &[&str]) -> bool {
    statements == REFUSAL_STATEMENTS
}

/// The live-slot release statement, for removal mutants.
pub(crate) const LIVE_POP_STMT: &str = "live_pop(pid_tgid, endpoint);";

/// `head` plus `after` with the live-slot release removed: a
/// delete-without-release mutant every refusal pin must reject.
pub(crate) fn pop_removed_tail(after: &str, head: &str) -> String {
    let tail = after.replacen(LIVE_POP_STMT, "REMOVED;", 1);
    format!("{head}{tail}")
}

/// A delete without the live-slot release must fail: the pop
/// mirrors the row deletion.
pub(crate) fn assert_pop_mirrors_delete(
    contract: &dyn Fn(&str) -> bool,
    head: &str,
    after: &str,
    what: &str,
) {
    assert!(!contract(&pop_removed_tail(after, head)), "{what}");
}
