//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Finite discovery counter-bank staging and growth refusal summaries.

use super::counter_bank_refusal_core_text;
use crate::attach::counter_banks::BankPublication;

/// Finite counter staging refusal text: the shared refusal core behind
/// the staging prefix.
pub(crate) fn counter_staging_refusal_text(
    publication: &BankPublication,
    check: Option<&str>,
) -> String {
    format!(
        "counter bank staging refused: {}",
        counter_bank_refusal_core_text(publication, check)
    )
}

/// Finite counter growth refusal text: the shared refusal core.
pub(crate) fn counter_growth_refusal_text(
    publication: &BankPublication,
    check: Option<&str>,
) -> String {
    counter_bank_refusal_core_text(publication, check)
}
