// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

#[test]
fn unfinished_rescan_of_verified_table_keeps_semantics_without_replace() {
    // Desktop-Firefox churn (v070-ff-churn, observed live): a
    // metadata-only loader scan restores the retained tables onto a
    // fresh module shell with `tables_scan_finished=false`, and the
    // complete-scan replacement rebuilds the plan from the same
    // verified table. The exports still confirm every entry, so no
    // slot is replaced by a count-only one (which detaches static
    // probes and reattaches exact pairs).
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut rescanned = sole_complete_module();
    rescanned.scanned.tables_scan_finished = false;
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&rescanned),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the exports confirm the table without a finished scan"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "the same verified table keeps its basis across the unfinished rescan"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the unfinished rescan"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        68,
        "the slots keep their standard-layout basis"
    );
    // The next finished scan re-grants in place: still no replace.
    let finished = sole_complete_module();
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&finished),
        &[],
        &PinnedObjects::empty(),
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.is_empty() && delta.retire.is_empty() && delta.replace.is_empty(),
        "the confirming finished scan changes nothing"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the confirming scan"
    );
}
