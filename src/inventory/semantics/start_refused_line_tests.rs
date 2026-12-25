//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs
use super::*;

/// Collected lines queue in order and never reach stderr; the
/// collection ends with the call (a nested collection keeps its
/// own lines, the outer one resumes afterwards).
#[test]
fn collected_start_refusal_lines_queue_in_order() {
    let ((), outer) = collect_start_refused_lines(|| {
        emit_start_refused_line("a".into());
        let ((), inner) = collect_start_refused_lines(|| emit_start_refused_line("b".into()));
        assert_eq!(inner, vec!["b".to_string()]);
        emit_start_refused_line("c".into());
    });
    assert_eq!(outer, vec!["a".to_string(), "c".to_string()]);
    START_REFUSED_COLLECT.with(|collect| assert!(collect.borrow().is_none(), "ended"));
    let unwound = std::panic::catch_unwind(|| {
        collect_start_refused_lines(|| panic!("start unwinds"));
    });
    assert!(unwound.is_err());
    START_REFUSED_COLLECT.with(|collect| {
        assert!(collect.borrow().is_none(), "restored after an unwind");
    });
}

/// Exact wording per lane: a journal start is key tracking; the
/// ordinary lane never claims key tracking.
#[test]
fn start_refused_line_names_the_lane_that_refused() {
    let refusal =
        SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::SessionFactory);
    let error = crate::attach::StartAttestedError::SessionFactory(anyhow::Error::new(
        crate::attach::PinnedProviderChanged,
    ));
    assert_eq!(
        start_refused_line(true, &refusal, &error),
        "p11scope: key tracking start refused (semantic_attachment_refused:session_factory): \
             session factory refused: a pinned provider object changed before attach; refusing \
             to observe changed bytes"
    );
    assert_eq!(
        start_refused_line(false, &refusal, &error),
        "p11scope: semantic lane start refused (semantic_attachment_refused:session_factory): \
             session factory refused: a pinned provider object changed before attach; refusing \
             to observe changed bytes"
    );
    // A cause carrying a control character (a provider path with an
    // escape sequence) is printed escaped, never raw.
    let hostile = crate::attach::StartAttestedError::ObjectDecode(anyhow::anyhow!(
        "/tmp/evil\u{1b}[2J.so: unreadable"
    ));
    let line = start_refused_line(true, &refusal, &hostile);
    assert!(!line.contains('\u{1b}'), "{line:?}");
    assert_eq!(
        line,
        crate::render::escape_controls(
            "p11scope: key tracking start refused \
                 (semantic_attachment_refused:session_factory): object decode refused: \
                 /tmp/evil\u{1b}[2J.so: unreadable"
        )
    );
}
