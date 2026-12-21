
/// A refused growth whose strongest table is a new heuristic one holding
/// none of the endpoints the provider had: that table's endpoints are all
/// in the omission record, so it is not also counted as spill (G-03).
#[test]
fn a_refused_growths_strongest_heuristic_table_is_counted_once() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let (mut plan, mut grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 0);
    let key = scanned_key(existing);
    // Equal heuristic evidence keeps discovery order, so the new table,
    // decoded first, is the strongest one.
    grown.scanned.tables.insert(
        0,
        ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: (0..2u64)
                .map(|index| ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: "/proc/self/fd/10".into(),
                    file_offset: 0x10000 + index * 8,
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x6000,
            file_offset: Some(0x9000),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        },
    );
    grown.entry_objects.insert(0, vec![existing; 2]);
    grown.forward_verified.insert(0, vec![false; 2]);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the refused table is reported once, in the omission record"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
}

/// G-03 for a whole-decided family (whole-branch review finding 1): the
/// refused growth's new table sorts first and repeats one kept endpoint.
/// Five heuristic tables are a closure array, so the complete union is
/// refused at the ceiling and the kept-only retry must keep every kept
/// endpoint — the newcomer must not spill the old fourth table and retire
/// its previously attached endpoint.
#[test]
fn a_refused_growths_new_table_does_not_spill_a_kept_heuristic_table() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Four kept endpoints, one per heuristic table, plus filler to one
    // slot short of the ceiling.
    let mut slots: Vec<Slot> = (0..4u32)
        .map(|index| exact_slot(index, existing, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    slots.extend((0..MAX_SLOTS - 5).map(|index| {
        exact_slot(
            4 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // The regrown scan: a new heuristic table decoded first — equal
    // evidence keeps discovery order, so it sorts first — repeating kept
    // offset 0 and adding two endpoints, then the four old tables with
    // their kept endpoints.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x9000, 0x9000, &[0, 0x10000, 0x10008]),
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[8]),
        table(0x7200, 0x2000, &[16]),
        table(0x7300, 0x3000, &[24]),
    ];
    grown.entry_objects = vec![
        vec![existing; 3],
        vec![existing],
        vec![existing],
        vec![existing],
        vec![existing],
    ];
    grown.forward_verified = vec![
        vec![false; 3],
        vec![false],
        vec![false],
        vec![false],
        vec![false],
    ];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 5).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("2 endpoints not attached; kept its 4 attached endpoints"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "kept tables are admitted, never spilled"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8, 16, 24], "every kept endpoint stays slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G1 (G-03 hole): growth on a NON-leading table must not spill kept
/// endpoints silently. T1 holds one kept endpoint and T2 one kept
/// endpoint plus two new ones, with one slot free. T2's budget failure
/// used to spill the whole table — its kept endpoint vanished from the
/// snapshot and retired — with no growth-omission record. It must route
/// to the refused-growth retry like the leading table: the kept
/// endpoint stays, the two new ones are refused with an explicit
/// omission, and nothing is double-counted as spill.
#[test]
fn a_non_leading_tables_growth_refuses_explicitly_and_keeps_its_kept_endpoint() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus filler to one slot short of the ceiling.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // The regrown scan: equal heuristic evidence keeps discovery order,
    // so T1 (one kept endpoint) sorts first and T2 (one kept endpoint
    // plus two new ones) is the non-leading table whose growth does not
    // fit the one free slot.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[8, 0x10000, 0x10008]),
    ];
    grown.entry_objects = vec![vec![existing], vec![existing; 3]];
    grown.forward_verified = vec![vec![false], vec![false; 3]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(
        rebuilt.modules_skipped[0].subject, "/proc/self/fd/10",
        "the omission names the grown module"
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("2 endpoints not attached; kept its 2 attached endpoints"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the refused growth is omitted, never also spilled"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G-03 spill accounting (re-review): the kept-only retry must not
/// recount the first pass's spill. A leading empty table — entries all
/// unpinned during reconciliation — spills before the G1 refusal; the
/// retry sees it empty again and must count the one table exactly once,
/// alongside the growth omission, never twice.
#[test]
fn a_refused_growth_counts_a_leading_empty_table_once() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus filler to one slot short of the ceiling.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order: the empty table
    // sorts first and spills, then T1 admits, then T2's growth refuses
    // like G1's.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x6f00, 0x0f00, &[]),
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[8, 0x10000, 0x10008]),
    ];
    grown.entry_objects = vec![vec![existing; 0], vec![existing], vec![existing; 3]];
    grown.forward_verified = vec![vec![false; 0], vec![false], vec![false; 3]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 1,
        "the one empty table spills exactly once, not once per admission pass"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G-03 spill accounting (#2): an earlier all-growth table's budget
/// spill sets `spent`, and a later kept-holding table then reaches the
/// skip branch. It must route to the refused-growth retry like a direct
/// budget failure — the kept endpoints stay, the growth is omitted
/// explicitly — and the earlier spill is counted exactly once.
#[test]
fn a_spent_budget_routes_a_later_kept_table_to_the_refused_growth_retry() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus filler to one slot short of the ceiling.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order: the leading kept
    // table admits (its demand is zero, so the leading-table check
    // passes), the all-fresh table's two endpoints then do not fit the
    // one free slot, so it spills and spends the budget, and the kept
    // table reaches the skip branch instead of the budget check.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[0x10000, 0x10008]),
        table(0x7200, 0x2000, &[8, 0x10010]),
    ];
    grown.entry_objects = vec![vec![existing], vec![existing; 2], vec![existing; 2]];
    grown.forward_verified = vec![vec![false], vec![false; 2], vec![false; 2]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 1 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("1 endpoint not attached; kept its 2 attached endpoints"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 1,
        "the earlier all-growth spill counts exactly once"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G-03 spill accounting (#3): a kept-holding table past the remaining
/// budget must route to the refused-growth retry, not spill silently. The
/// kept endpoint stays, the table's fresh endpoint is omitted explicitly,
/// and the three other tables spill counted exactly once each. (A fifth
/// heuristic table would make the object a closure array, decided whole;
/// the budget, not the cap, is the frontier here.)
#[test]
fn a_kept_table_past_the_budget_routes_to_the_refused_growth_retry() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // One kept endpoint plus filler to two slots short of the ceiling:
    // the first two new tables fit, the kept-holding third does not.
    let mut slots = vec![exact_slot(0, existing, 0, 0, vec![ModuleId(0)])];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            1 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order: the first two new
    // tables admit, and the third — holding the kept endpoint — reaches
    // the budget branch with nothing left to spend.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x7000, 0x0000, &[0x10000]),
        table(0x7100, 0x1000, &[0x10008]),
        table(0x7200, 0x2000, &[0, 0x10020]),
        table(0x7300, 0x3000, &[0x10010]),
    ];
    grown.entry_objects = vec![
        vec![existing],
        vec![existing],
        vec![existing; 2],
        vec![existing],
    ];
    grown.forward_verified = vec![vec![false], vec![false], vec![false; 2], vec![false]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(
        MAX_TABLES_PER_OBJECT, 4,
        "this test fills exactly the per-object cap"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 1 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("1 endpoint not attached; kept its 1 attached endpoint"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 3,
        "the three other tables spill exactly once each"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0], "the kept endpoint stays slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 2);
}

/// C1: an unchanged provider whose five heuristic tables share the same
/// attached endpoints must not record a growth refusal. Five tables are
/// a closure array, decided whole: with zero fresh demand the union fits,
/// no omission is recorded, every endpoint stays attached, and the
/// snapshot stays COMPLETE (`modules_skipped` empty).
#[test]
fn an_unchanged_provider_past_the_heuristic_cap_records_no_refusal() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus a little filler: every endpoint is already
    // attached, so the refresh carries zero fresh demand and budget can
    // never refuse.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..10u32).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order; all five tables
    // list the same two attached endpoints, so the whole union carries
    // zero fresh demand and admits.
    let table = |address: u64, file_offset: u64| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: [0, 8]
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut unchanged = scanned_with(key, "/proc/self/fd/10", []);
    unchanged.scanned.tables = vec![
        table(0x7000, 0x0000),
        table(0x7100, 0x1000),
        table(0x7200, 0x2000),
        table(0x7300, 0x3000),
        table(0x7400, 0x4000),
    ];
    unchanged.entry_objects = vec![vec![existing; 2]; 5];
    unchanged.forward_verified = vec![vec![false; 2]; 5];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..10u32).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt =
        plan.rebuild_from_sources(&[unchanged, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(
        MAX_TABLES_PER_OBJECT, 4,
        "this test overflows the per-object cap by exactly one table"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "no refused demand, so no refusal: {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the whole union admits, it does not spill"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), 12);
}

/// D1: a zero-demand kept table in a whole-decided family must be
/// preserved without a refusal. The provider owns four attached
/// endpoints; the refresh adds an earlier alias table, so five distinct
/// single-endpoint heuristic tables ([0], [0], [8], [16], [24]) are a
/// closure array, decided whole. The fifth holds kept 24 with zero fresh
/// demand: the whole union fits, so nothing spills — and with empty
/// total demand no omission is recorded (COMPLETE intact).
#[test]
fn a_zero_demand_kept_table_past_the_cap_is_preserved_without_a_refusal() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Four kept endpoints plus a little filler: every endpoint is
    // already attached, so the refresh carries zero fresh demand and
    // budget can never refuse — only the per-object cap can bite.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
        exact_slot(2, existing, 16, 0, vec![ModuleId(0)]),
        exact_slot(3, existing, 24, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..10u32).map(|index| {
        exact_slot(
            4 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order; every table holds
    // only kept endpoints, so the whole union carries zero fresh demand
    // and admits.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut refreshed = scanned_with(key, "/proc/self/fd/10", []);
    refreshed.scanned.tables = vec![
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[0]),
        table(0x7200, 0x2000, &[8]),
        table(0x7300, 0x3000, &[16]),
        table(0x7400, 0x4000, &[24]),
    ];
    refreshed.entry_objects = vec![vec![existing]; 5];
    refreshed.forward_verified = vec![vec![false]; 5];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..10u32).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt =
        plan.rebuild_from_sources(&[refreshed, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(
        MAX_TABLES_PER_OBJECT, 4,
        "this test overflows the per-object cap by exactly one table"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "empty total demand, so no refusal: {:?}",
        rebuilt.modules_skipped
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8, 16, 24], "every kept endpoint stays slotted");
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the whole union admits, nothing spills"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), 14);
}
