//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render/verdict.rs

use super::*;

/// Convert an untyped internal discovery loss into the finite public capture
/// record. Detailed paths, process identities, and error chains remain in
/// diagnostics; capture output keeps only the categorical loss needed to make
/// completeness honest. Recognition and rendering both live in the closed
/// reason vocabulary; anything it does not name keeps the generic redaction.
pub fn capture_skipped_out(s: &Skipped) -> SkippedOut {
    match crate::report_reasons::ReportReason::from_internal_row(&s.subject, &s.reason) {
        Some(reason) => reason.emit(&s.subject, &s.reason),
        None => SkippedOut {
            name: DISCOVERY_SUBJECT.into(),
            reason: crate::report_reasons::DISCOVERY_UNAVAILABLE.into(),
        },
    }
}
