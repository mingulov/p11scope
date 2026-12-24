//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/tests.rs
//!
//! Nesting SLOT_OBJECT publication/clear contract tests. Lives outside the
//! parent ratchet row; included via `mod`.

use super::CollectedSessionCell;

/// Retire clears the nesting cell: `clear_slot_objects` writes the
/// `SLOT_OBJECT` map back to unknown with a read-back, so a
/// recycled slot index never inherits its previous provider
/// object. The map name and the unknown value are pinned here: a
/// typo in either fails open silently (no map, no write), which a
/// behavioral test cannot distinguish from a missing map.
#[test]
fn retire_clears_slot_objects_to_unknown_with_read_back() {
    fn contract(text: &str) -> bool {
        text.contains("\"SLOT_OBJECT\"")
            && text.contains("SLOT_OBJECT_UNKNOWN")
            && text.contains(".set(")
            && text.contains("cells.get(")
    }
    let body =
        crate::test_support::split_sources::item_body("src/attach.rs", "fn clear_slot_objects");
    assert!(contract(body), "the clear writes unknown with a read-back");
    for marker in [
        "\"SLOT_OBJECT\"",
        "SLOT_OBJECT_UNKNOWN",
        ".set(",
        "cells.get(",
    ] {
        let mutated = body.replace(marker, "REMOVED");
        assert_ne!(mutated, body, "the negative control mutates the item");
        assert!(!contract(&mutated), "removed {marker}");
    }
}

/// Attach publishes before links go live: `attach_targets` records
/// every target's provider object before either the multi-group or
/// the singles attach runs, so the first entry already nests
/// correctly. Every slot-counting attach path funnels through
/// here; the dynamic-export and inventory probes never read
/// `SLOT_OBJECT` (discovery plane and entry-only usage), so they
/// publish nothing by design.
#[test]
fn attach_targets_publishes_slot_objects_before_links_go_live() {
    fn contract(text: &str) -> bool {
        match (
            text.find("write_slot_objects("),
            text.find("attach_targets_multi("),
            text.find("prog.attach([point], path, scope)"),
        ) {
            (Some(write), Some(multi), Some(singles)) => write < multi && write < singles,
            _ => false,
        }
    }
    let body =
        crate::test_support::split_sources::item_body("src/attach.rs", "Session::attach_targets");
    assert!(contract(body), "publication precedes both link attaches");
    let mutated = body.replacen("write_slot_objects(", "REMOVED(", 1);
    assert_ne!(mutated, body, "the negative control mutates the item");
    assert!(
        !contract(&mutated),
        "a missing publication must not satisfy the order"
    );
}

/// Publication failures surface as typed evidence, not stderr-only:
/// `write_slot_objects` returns its failed-slot count and the
/// attach funnel retains it userspace-side on the Session, so a
/// capture that lost suppression seals PARTIAL with the named gap
/// at the evidence-read derivation. The kernel-owned evidence cell
/// is never written from userspace: publication touches only
/// `SLOT_OBJECT`, and the derivation sum lives in `metrics`. The
/// stderr note stays for the operator.
#[test]
fn write_slot_objects_counts_failures_in_nest_untracked() {
    fn publish_contract(text: &str) -> bool {
        text.contains("pub(super) fn write_slot_objects(")
            && text.contains("-> u64")
            && text.contains("eprintln!")
            && text.contains("failures = failures.saturating_add(1)")
            && text.contains("\n    failures\n}")
            && !text.contains("\"EVIDENCE\"")
            && !text.contains("EVIDENCE_NEST_UNTRACKED")
    }
    fn funnel_contract(text: &str) -> bool {
        text.contains("write_slot_objects(&mut self.ebpf, targets, objects)")
            && text.contains("add_slot_object_failures(failures)")
    }
    let publish =
        crate::test_support::split_sources::item_body("src/attach.rs", "fn write_slot_objects");
    assert!(
        publish_contract(publish),
        "publication returns its failures without touching kernel evidence"
    );
    let funnel =
        crate::test_support::split_sources::item_body("src/attach.rs", "Session::attach_targets");
    assert!(
        funnel_contract(funnel),
        "the attach funnel retains failures userspace-side"
    );
    let mutated = publish.replacen("-> u64", "", 1);
    assert_ne!(mutated, publish, "the negative control mutates the item");
    assert!(
        !publish_contract(&mutated),
        "an uncounted publication must not satisfy the contract"
    );
    let mutated = publish.replacen(
        "failures = failures.saturating_add(1)",
        "failures = failures",
        1,
    );
    assert_ne!(mutated, publish, "the negative control mutates the item");
    assert!(
        !publish_contract(&mutated),
        "a publication that drops the failure increment must not satisfy the contract"
    );
    let mutated = publish.replacen("\n    failures\n}", "\n    0\n}", 1);
    assert_ne!(mutated, publish, "the negative control mutates the item");
    assert!(
        !publish_contract(&mutated),
        "a publication returning zero must not satisfy the contract"
    );
    let injected =
        format!("{publish}\n        let _ = evidence.set(EVIDENCE_NEST_UNTRACKED, values, 0);");
    assert!(
        !publish_contract(&injected),
        "a kernel-evidence write must not satisfy the contract"
    );
    let owner = crate::test_support::split_sources::item_body(
        "src/attach.rs",
        "AttachFailures::add_slot_object_failures",
    );
    assert!(
        owner.contains("self.slot_object_failures.saturating_add(failures)"),
        "the owner of the count adds the failures to it"
    );
    let mutated = funnel.replacen(
        "add_slot_object_failures(failures)",
        "add_slot_object_failures(0)",
        1,
    );
    assert_ne!(mutated, funnel, "the negative control mutates the item");
    assert!(
        !funnel_contract(&mutated),
        "a funnel that drops the count must not satisfy the contract"
    );
}

/// Retire clears post-success on both exits:
/// `detach_slots_with_ended` clears exactly the requested slots
/// after a successful plain detach and after a successful group
/// rebuild, each guarded by its outcome. Clearing on failure
/// would zero a still-linked slot's live cell; clearing survivors
/// would break the rebuild reattach below, which reuses their
/// intact cells without republishing.
#[test]
fn detach_slots_with_ended_clears_requested_cells_post_success() {
    fn contract(text: &str) -> bool {
        text.matches("clear_slot_objects(").count() == 2
            && text.matches("if outcome.is_ok() {").count() == 2
            && match (
                text.find("detach_links_with_ended("),
                text.find("rebuild_affected_groups("),
            ) {
                (Some(detach), Some(rebuild)) => {
                    let mut clears = text.match_indices("clear_slot_objects(");
                    match (clears.next(), clears.next()) {
                        (Some((first, _)), Some((second, _))) => {
                            detach < first && first < rebuild && rebuild < second
                        }
                        _ => false,
                    }
                }
                _ => false,
            }
    }
    let body = crate::test_support::split_sources::item_body(
        "src/attach.rs",
        "Session::detach_slots_with_ended",
    );
    assert!(contract(body), "both exits clear post-success");
    let mutated = body.replacen("clear_slot_objects(", "REMOVED(", 1);
    assert_ne!(mutated, body, "the negative control mutates the item");
    assert!(
        !contract(&mutated),
        "one surviving clear must not satisfy the contract"
    );
}

/// Rebuild reattach preserves survivor cells: the group rebuild
/// reattaches surviving members through the raw link path without
/// touching `SLOT_OBJECT`, reusing the intact cells of slots that
/// were never retired. Cell ownership stays single-sited: the
/// attach funnel publishes, the retire funnel clears requested
/// slots only, and this path does neither.
#[test]
fn rebuild_reattach_preserves_survivor_cells() {
    fn contract(text: &str) -> bool {
        !text.contains("write_slot_objects") && !text.contains("clear_slot_objects")
    }
    let body = crate::test_support::split_sources::item_body(
        "src/attach.rs",
        "Session::rebuild_affected_groups",
    );
    assert!(contract(body), "rebuild touches no nesting cells");
    let mutated = format!("{body}\n// clear_slot_objects\n");
    assert!(
        !contract(&mutated),
        "an injected cell touch must not satisfy the contract"
    );
}

/// Loader parity: the capture loader resizes the nesting
/// object-id array beside STATS, so a sized Detailed session
/// and the object publication agree on the slot universe. The
/// loader is located by item identity, not by a positional cut
/// over concatenated split sources: only the named function body
/// is checked and mutated.
#[test]
fn capture_loader_resizes_slot_object_with_stats() {
    fn contract(text: &str) -> bool {
        match (
            text.find("loader.map_max_entries(\"STATS\", slots);"),
            text.find("loader.map_max_entries(\"SLOT_OBJECT\", slots);"),
        ) {
            (Some(stats), Some(object)) => stats < object,
            _ => false,
        }
    }
    let body = crate::test_support::split_sources::item_body(
        "src/attach.rs",
        "fn load_capture_object_bytes_with_images",
    );
    assert!(
        contract(body),
        "the capture loader must resize SLOT_OBJECT beside STATS"
    );
    let mutated = body.replacen(
        "loader.map_max_entries(\"SLOT_OBJECT\", slots);",
        "loader.map_max_entries(\"SLOT_OBJECT\", 1);",
        1,
    );
    assert_ne!(mutated, body, "the negative control mutates the item");
    assert!(
        !contract(&mutated),
        "a fixed object-array size must not satisfy the STATS parity"
    );
}

/// The nesting object-id mapping reserves 0 for unknown: every
/// pinned id shifts up by one, and `u32::MAX` wraps to unknown
/// (fail-open legacy) instead of colliding with id 0's cell; the
/// tail-jump mark rides the top bit beside the id.
#[test]
fn slot_object_cell_shifts_ids_and_wraps_max_to_unknown() {
    use crate::discovery::identity::PinnedObjectId;
    assert_eq!(crate::attach::slot_object_cell(PinnedObjectId(0), false), 1);
    assert_eq!(crate::attach::slot_object_cell(PinnedObjectId(7), false), 8);
    assert_eq!(
        crate::attach::slot_object_cell(PinnedObjectId(u32::MAX), false),
        0
    );
    assert_eq!(
        crate::attach::slot_object_cell(PinnedObjectId(0), true),
        1 | p11scope_ebpf_common::nest::SLOT_OBJECT_TAIL
    );
    assert_eq!(
        crate::attach::slot_object_cell(PinnedObjectId(0), true)
            & p11scope_ebpf_common::nest::SLOT_OBJECT_ID_MASK,
        1,
        "the id survives beside the tail bit"
    );
}

/// Stale-slot RED control on a live Multi session: the attach
/// funnel publishes the slot's provider object, a live detach
/// clears the cell back to unknown, and a same-index recycle
/// republishes the same value. Without the retire clear the
/// middle read stays stale and this test fails red; without the
/// funnel publish the first and last reads disagree.
#[ignore = "privileged: real Detailed Session nesting-cell lifecycle"]
#[test]
fn retire_clears_the_slot_object_cell_on_a_live_session() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = crate::attach::Session::start(
        &plan,
        &crate::attach::Scope::Pid(cell.child.id()),
        &pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        crate::attach::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let read_cell = |session: &mut crate::attach::Session| -> anyhow::Result<u32> {
        let cells: aya::maps::Array<_, u32> = aya::maps::Array::try_from(
            session
                .ebpf
                .map_mut_for_test("SLOT_OBJECT")
                .context("SLOT_OBJECT map")?,
        )?;
        Ok(cells.get(&0, 0)?)
    };
    let published = read_cell(&mut session)?;
    anyhow::ensure!(
        published != p11scope_ebpf_common::nest::SLOT_OBJECT_UNKNOWN,
        "attach publishes the provider object, got unknown"
    );
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the live detach closed it");
    anyhow::ensure!(
        read_cell(&mut session)? == p11scope_ebpf_common::nest::SLOT_OBJECT_UNKNOWN,
        "retire clears the cell (RED without the clear)"
    );
    session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(session.has_slot_link(0), "the recycle re-attached it");
    anyhow::ensure!(
        read_cell(&mut session)? == published,
        "the recycle republishes the same object"
    );
    Ok(())
}
