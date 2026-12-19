//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_reader.rs
//!
//! Nesting-evidence seam contract for the counter reader. Lives
//! outside the parent ratchet row; included via `mod`.

/// The counter-mode kernel-evidence reader pins the nesting cells
/// by field and index, like the detailed readers, and every
/// production constructor seam feds the session-retained
/// publication failures into the derivation: dropping the retained
/// argument at either constructor, zeroing the derivation argument
/// in the kernel read, or reintroducing a default-zero field must
/// redden this contract. The domain is production text only, so
/// this test module's own literals cannot satisfy it.
#[test]
fn counter_kernel_evidence_reads_both_nesting_cells() {
    fn contract(text: &str) -> bool {
        text.contains("nest_suppressed: read(EVIDENCE_NEST_SUPPRESSED)?,")
            && text.contains("nest_untracked: derive_nest_untracked(")
            && text.contains("self.publication_failures,")
            && text.matches("session.slot_object_failures()").count() == 2
            && !text.contains(".publication_failures =")
            && !text.contains("publication_failures: 0")
    }
    let production =
        crate::test_support::split_sources::production("src/metrics/counter_reader.rs");
    assert!(
        contract(production),
        "counter reader derives nest_untracked with retained failures at both seams"
    );
    // Each production seam is a named body, not only whole-file text:
    // both constructors must pass the retained failures themselves.
    for item in ["fn read", "fn read_bound"] {
        let body =
            crate::test_support::split_sources::item_body("src/metrics/counter_reader.rs", item);
        assert!(
            body.contains("session.slot_object_failures()"),
            "{item} forwards the retained publication failures"
        );
        let mutated = body.replace("session.slot_object_failures()", "0");
        assert_ne!(mutated, body, "the negative control mutates {item}");
        assert!(
            !mutated.contains("session.slot_object_failures()"),
            "a zeroed retained argument in {item} must not satisfy it"
        );
    }
    for marker in [
        "nest_suppressed: read(EVIDENCE_NEST_SUPPRESSED)?,",
        "nest_untracked: derive_nest_untracked(",
        "self.publication_failures,",
        "session.slot_object_failures()",
    ] {
        let mutated = production.replace(marker, "REMOVED");
        assert_ne!(
            mutated, production,
            "the negative control mutates the production text"
        );
        assert!(
            !contract(&mutated),
            "removed production marker {marker} must not satisfy the contract"
        );
    }
    let injected = format!("{production}\n        source.publication_failures = 0;");
    assert!(
        !contract(&injected),
        "a post-construction retained-failure assignment must not satisfy the contract"
    );
}

/// Whitespace-insensitive production text: the exact-wiring pins
/// below compare token sequences, so a reflow cannot redden them but
/// any changed token does.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The exact counter-seam wiring of `nest_untracked` (Devin fix9
/// F2): the derive call reads the kernel cell and the retained
/// failures (not only their presence somewhere in the file),
/// `NativeSource::new` forwards its parameter into `with_bounds`, and
/// `with_bounds` stores its parameter. The semantic mutants that
/// survived the presence contract — the kernel read zeroed (A), the
/// constructor forwarding zeroed (B), the store zeroed (C) — each
/// redden it.
#[test]
fn counter_nest_untracked_wiring_is_pinned_exactly() {
    const DERIVE: &str = "nest_untracked: derive_nest_untracked( \
        read(EVIDENCE_NEST_UNTRACKED)?, self.publication_failures, ),";
    const FORWARD: &str = "NATIVE_SLOTS as u32, None, publication_failures, )";
    const STORE: &str =
        ".map_err(|_| ReadStage::Shape(ReaderShapeCause::RootView))?, publication_failures, })";
    fn wired(production: &str, new_body: &str, with_bounds: &str) -> bool {
        squash(production).contains(DERIVE)
            && squash(new_body).contains(FORWARD)
            && squash(with_bounds).contains("publication_failures: u64, )")
            && squash(with_bounds).contains(STORE)
    }
    const PATH: &str = "src/metrics/counter_reader.rs";
    let production = crate::test_support::split_sources::production(PATH);
    let new_body = crate::test_support::split_sources::item_body(PATH, "NativeSource::new");
    let with_bounds =
        crate::test_support::split_sources::item_body(PATH, "NativeSource::with_bounds");
    assert!(
        wired(production, new_body, with_bounds),
        "counter seam wires the kernel cell and the retained failures exactly"
    );
    // Semantic mutants, each applied to the real production text.
    let mutant_a = production.replace("read(EVIDENCE_NEST_UNTRACKED)?,", "0,");
    assert_ne!(mutant_a, production);
    assert!(
        !wired(&mutant_a, new_body, with_bounds),
        "A: a zeroed kernel-cell read must redden"
    );
    let mutant_b = squash(new_body).replace("None, publication_failures, )", "None, 0, )");
    assert_ne!(mutant_b, squash(new_body));
    assert!(
        !wired(production, &mutant_b, with_bounds),
        "B: a zeroed constructor forwarding must redden"
    );
    let mutant_c = squash(with_bounds).replace(
        "RootView))?, publication_failures, })",
        "RootView))?, publication_failures: 0, })",
    );
    assert_ne!(mutant_c, squash(with_bounds));
    assert!(
        !wired(production, new_body, &mutant_c),
        "C: a zeroed store must redden"
    );
}
