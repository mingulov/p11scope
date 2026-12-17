//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! RED controls for the counter-map pins: mutants of the real tree, in
//! Rust and native C, each refused with exact typed reasons.

use std::collections::{BTreeMap, BTreeSet};

use super::counter_pins::*;
use super::counter_pins_scan::*;

fn real_sources() -> BTreeMap<String, String> {
    super::scope::all_bpf_sources(&super::repo_root())
}

fn render(refusals: &[Refusal]) -> String {
    refusals
        .iter()
        .map(Refusal::display)
        .collect::<Vec<_>>()
        .join("\n  ")
}

#[test]
fn counter_map_accesses_are_pinned() {
    let table = load_table();
    let files = real_sources();
    let refusals = check(&files, &table);
    assert!(
        refusals.is_empty(),
        "counter-map pin refusals:\n  {}",
        render(&refusals)
    );
    // Non-vacuity: every kind and unit is exercised on the real tree,
    // and every counter map the lane fixed is pinned atomic.
    let kinds: BTreeSet<String> = table
        .pins
        .iter()
        .map(|row| format!("{:?}", row.kind))
        .collect();
    let units: BTreeSet<Unit> = table.pins.iter().map(|row| row.unit).collect();
    assert_eq!(kinds.len(), 5, "all five kinds in use: {kinds:?}");
    assert_eq!(units.len(), 3, "all three units in use: {units:?}");
    for map in [
        "CALLER_EVIDENCE",
        "USAGE_EVIDENCE",
        "INFO_EVIDENCE",
        "EVIDENCE",
        "COUNTERS",
        "PRODUCED",
        "STATS",
        "INTERNAL",
        "RV_COUNTS",
    ] {
        assert!(
            table
                .pins
                .iter()
                .any(|row| row.map == map && row.kind == Kind::Atomic),
            "{map} has no atomic pin"
        );
    }
    let found = mentions(&files, &table).len();
    assert!(found >= table.pins.len(), "{found} mentions");
}

/// The reasons of a refusal list, as a sorted multiset.
fn reasons(refusals: &[Refusal]) -> Vec<Reason> {
    let mut out: Vec<Reason> = refusals.iter().map(|refusal| refusal.reason).collect();
    out.sort();
    out
}

/// Replace exactly one occurrence of `from` in the real `file`.
fn mutate(file: &str, from: &str, to: &str) -> BTreeMap<String, String> {
    let mut files = real_sources();
    let key = format!("{SRC_PREFIX}{file}");
    let text = files
        .get_mut(&key)
        .unwrap_or_else(|| panic!("{key} in scope"));
    assert_eq!(text.matches(from).count(), 1, "{file}: one {from:?}");
    *text = text.replacen(from, to, 1);
    files
}

/// The careless table update: re-pin every stale row to the text of the
/// unpinned unit at the same place, as a developer copying the failure
/// message into the table would. Kind faults must survive it.
fn repin(files: &BTreeMap<String, String>, table: &Table) -> Table {
    let refusals = check(files, table);
    // Only the mentions the check left unpinned are re-pin candidates.
    let found: Vec<Mention> = mentions(files, table)
        .into_iter()
        .filter(|mention| {
            refusals.iter().any(|r| {
                r.reason == Reason::UnpinnedUnit
                    && r.file == mention.file
                    && r.line == mention.line
                    && r.map == mention.map
            })
        })
        .collect();
    let pins_before = table.pins.clone();
    let mut table = table.clone();
    for refusal in refusals.iter().filter(|r| r.reason == Reason::StalePin) {
        let row = table
            .pins
            .iter_mut()
            .find(|row| {
                row.map == refusal.map
                    && row.file == refusal.file
                    && row.func == refusal.func
                    && row.text == refusal.detail
            })
            .expect("stale row");
        let (map, file, func, kind) = (
            row.map.clone(),
            row.file.clone(),
            row.func.clone(),
            row.unit,
        );
        let pinned = |text: &str| {
            pins_before.iter().any(|other: &PinRow| {
                other.map == map
                    && other.file == file
                    && other.func == func
                    && other.unit == kind
                    && other.text == text
            })
        };
        let unit = found.iter().find_map(|mention| {
            let mention_func = if kind == Unit::Item {
                ""
            } else {
                mention.func.as_str()
            };
            (mention.map == map && mention.file == file && mention_func == func)
                .then(|| {
                    mention
                        .units
                        .iter()
                        .find(|unit| unit.0 == kind && !pinned(&unit.2))
                })
                .flatten()
                .map(|unit| unit.2.clone())
        });
        row.text = unit.unwrap_or_else(|| panic!("no unit to re-pin {}", row.text));
    }
    table
}

/// A mutant must refuse exactly `stale` (pin drift) under the real table
/// and exactly `kind` (kind faults) after a careless re-pin.
fn assert_red(files: &BTreeMap<String, String>, stale: &[Reason], kind: &[Reason]) {
    let table = load_table();
    let drift = check(files, &table);
    assert_eq!(reasons(&drift), stale, "drift:\n  {}", render(&drift));
    let repinned = repin(files, &table);
    let faults = check(files, &repinned);
    assert_eq!(
        reasons(&faults),
        kind,
        "after re-pin:\n  {}",
        render(&faults)
    );
}

const DRIFT: &[Reason] = &[Reason::UnpinnedUnit, Reason::StalePin];

/// The exact pre-fix spelling of the lost-update bug (base 7c26b49bd).
const ORIGINAL_RMW: &str = "unsafe { *value = (*value).saturating_add(1) };";

#[test]
fn red_original_caller_evidence_rmw() {
    let files = mutate(
        "inventory_callers.rs",
        "counter_add(value, 1);",
        ORIGINAL_RMW,
    );
    assert_red(
        &files,
        DRIFT,
        &[
            Reason::PlainAssign,
            Reason::UnlistedCall,
            Reason::NoAtomicOp,
        ],
    );
    // Relabelling the re-pinned access as a declaration does not help.
    let mut table = repin(&files, &load_table());
    table
        .pins
        .iter_mut()
        .find(|row| row.map == "CALLER_EVIDENCE" && row.func == "bump_evidence")
        .expect("bump_evidence pin")
        .kind = Kind::Decl;
    let refusals = check(&files, &table);
    assert_eq!(
        reasons(&refusals),
        [Reason::BadDecl],
        "{}",
        render(&refusals)
    );
}

/// The same bug on every other atomic counter site: one mutant per map
/// and spelling, each refused under the table and after a re-pin.
#[test]
fn red_plain_rmw_on_every_counter_map() {
    let rmw_kind = &[Reason::CompoundAssign, Reason::NoAtomicOp];
    let cases: &[(&str, &str, &str)] = &[
        (
            "inventory.rs",
            "counter_add(value, 1);",
            "unsafe { *value += 1 };",
        ),
        (
            "inventory_info.rs",
            "counter_add(value, 1);",
            "unsafe { *value += 1 };",
        ),
        (
            "main.rs",
            "    if let Some(value) = EVIDENCE.get_ptr_mut(index) {\n        counter_add(value, 1);",
            "    if let Some(value) = EVIDENCE.get_ptr_mut(index) {\n        unsafe { *value += 1 };",
        ),
        (
            "main.rs",
            "    if let Some(value) = COUNTERS.get_ptr_mut(index) {\n        counter_add(value, 1);",
            "    if let Some(value) = COUNTERS.get_ptr_mut(index) {\n        unsafe { *value += 1 };",
        ),
        (
            "main.rs",
            "    if let Some(value) = PRODUCED.get_ptr_mut(index) {\n        counter_add(value, 1);",
            "    if let Some(value) = PRODUCED.get_ptr_mut(index) {\n        unsafe { *value += 1 };",
        ),
        (
            "main.rs",
            "counter_add(unsafe { core::ptr::addr_of_mut!((*stats).entered) }, 1);",
            "unsafe { (*stats).entered += 1 };",
        ),
        (
            "main.rs",
            "    if let Some(cell) = RV_COUNTS.get_ptr_mut(key) {\n        counter_add(cell, 1);",
            "    if let Some(cell) = RV_COUNTS.get_ptr_mut(key) {\n        unsafe { *cell += 1 };",
        ),
    ];
    for (file, from, to) in cases {
        assert_red(&mutate(file, from, to), DRIFT, rmw_kind);
    }
    // A plain RMW beside the atomic adds in one unit: the op stays, the
    // store still refuses.
    let files = mutate(
        "main.rs",
        "counter_add(core::ptr::addr_of_mut!((*stats).errors), 1);",
        "(*stats).errors = (*stats).errors + 1;",
    );
    assert_red(&files, DRIFT, &[Reason::PlainAssign]);
    // The non-counter field exemption is not a read-modify-write licence.
    let files = mutate(
        "main.rs",
        "(*stats).max_ns = delta;",
        "(*stats).max_ns = (*stats).max_ns + delta;",
    );
    assert_red(&files, DRIFT, &[Reason::PlainAssign]);
    // ... and covers only the named field: a counter field stored plainly
    // refuses even when the right side does not read the pointer.
    let files = mutate(
        "main.rs",
        "counter_add(core::ptr::addr_of_mut!((*stats).errors), 1);",
        "(*stats).errors = delta;",
    );
    assert_red(&files, DRIFT, &[Reason::PlainAssign]);
    // Atomic-state maps pinned at fn and item granularity.
    let files = mutate(
        "main.rs",
        "        core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(\n            cell,\n            u64::MAX,\n        )",
        "        *cell -= 1",
    );
    assert_red(&files, DRIFT, &[Reason::CompoundAssign, Reason::NoAtomicOp]);
    let files = mutate(
        "inventory_callers.rs",
        "core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(\n                core::ptr::addr_of_mut!((*row).entry_count),\n                1,\n            )",
        "(*row).entry_count += 1",
    );
    // Both CALLER_USE mentions sit in the one pinned impl item.
    assert_red(
        &files,
        &[Reason::UnpinnedUnit, Reason::UnpinnedUnit, Reason::StalePin],
        &[Reason::CompoundAssign, Reason::NoAtomicOp],
    );
    // A flag map written with a count.
    let files = mutate(
        "main.rs",
        "            if let Some(value) = COUNTER_HEALTH.get_ptr_mut(index) {\n                // Every writer stores the same sticky one; no read clears it.\n                unsafe { value.write_volatile(1) };",
        "            if let Some(value) = COUNTER_HEALTH.get_ptr_mut(index) {\n                unsafe { *value += 1 };",
    );
    let table = load_table();
    let drift = check(&files, &table);
    // counter_add holds this statement: its op pin drifts, and its body
    // now stores plainly.
    assert_eq!(
        reasons(&drift),
        [
            Reason::UnpinnedUnit,
            Reason::StalePin,
            Reason::OpChanged,
            Reason::OpChanged
        ],
        "{}",
        render(&drift)
    );
}

#[test]
fn red_plain_store_at_the_other_counter_sites() {
    // USAGE: the one CAS transition becomes a plain store (fn unit).
    let files = mutate(
        "inventory.rs",
        "            core::intrinsics::atomic_cxchg::<\n                u64,\n                { core::intrinsics::AtomicOrdering::Relaxed },\n                { core::intrinsics::AtomicOrdering::Relaxed },\n            >(cell, 0, 1)\n            .0",
        "{ *cell = 1; 0 }",
    );
    assert_red(&files, DRIFT, &[Reason::PlainAssign, Reason::NoAtomicOp]);
    // PAUSE_PIDS: the arm-to-request CAS becomes a read and a plain store.
    let files = mutate(
        "main.rs",
        "                    core::intrinsics::atomic_cxchg::<\n                        u64,\n                        { core::intrinsics::AtomicOrdering::AcqRel },\n                        { core::intrinsics::AtomicOrdering::Acquire },\n                    >(value, PAUSE_ARMED, PAUSE_REQUESTED)",
        "{ *value = PAUSE_REQUESTED; (PAUSE_ARMED, true) }",
    );
    assert_red(&files, DRIFT, &[Reason::PlainAssign, Reason::NoAtomicOp]);
    // STOP_GATE enter: one plain add beside a surviving CAS still refuses.
    let files = mutate(
        "main.rs",
        "            let _ = core::intrinsics::atomic_xadd::<\n                u64,\n                u64,\n                { core::intrinsics::AtomicOrdering::AcqRel },\n            >(cell, delta as u64);",
        "*cell += delta as u64;",
    );
    assert_red(&files, DRIFT, &[Reason::CompoundAssign]);
    // RV_COUNTS: the lost-race fallback bump, a separate pinned statement.
    let files = mutate(
        "main.rs",
        "        Some(cell) => {\n            counter_add(cell, 1);",
        "        Some(cell) => {\n            unsafe { *cell += 1 };",
    );
    assert_red(&files, DRIFT, &[Reason::CompoundAssign, Reason::NoAtomicOp]);
    // STATS: one field of several, beside atomic siblings.
    let files = mutate(
        "main.rs",
        "counter_add(core::ptr::addr_of_mut!((*stats).total_ns), delta);",
        "(*stats).total_ns += delta;",
    );
    assert_red(&files, DRIFT, &[Reason::CompoundAssign]);
}

#[test]
fn red_changed_operand() {
    let files = mutate(
        "inventory_callers.rs",
        "counter_add(value, 1);",
        "counter_add(value, 2);",
    );
    let table = load_table();
    assert_eq!(reasons(&check(&files, &table)), DRIFT);
    // A reviewed re-pin of an operand change is legitimate.
    assert!(check(&files, &repin(&files, &table)).is_empty());
}

#[test]
fn red_statement_moved_to_another_fn() {
    let from = "    if let Some(value) = CALLER_EVIDENCE.get_ptr_mut(kind.counter_index()) {";
    let files = mutate(
        "inventory_callers.rs",
        "pub(super) fn bump_evidence(kind: CallerEvidence) {\n",
        "pub(super) fn bump_evidence(kind: CallerEvidence) {\n    moved(kind)\n}\n\n#[inline(always)]\nfn moved(kind: CallerEvidence) {\n",
    );
    let key = format!("{SRC_PREFIX}inventory_callers.rs");
    assert!(files[&key].contains(from));
    let table = load_table();
    let refusals = check(&files, &table);
    assert_eq!(reasons(&refusals), DRIFT, "{}", render(&refusals));
    assert_eq!(refusals[0].func, "moved");
}

#[test]
fn red_statement_moved_to_another_file() {
    // Same map, fn name, unit and text, in another file: main.rs also has
    // a `bump_evidence`. The pin names its file, so the move is refused.
    let stmt = "    if let Some(value) = CALLER_EVIDENCE.get_ptr_mut(kind.counter_index()) {\n        // Atomic: uprobes are preemptible, so a plain load/store increment\n        // loses a preempting program's increment on this CPU.\n        counter_add(value, 1);\n    }\n";
    let mut files = mutate("inventory_callers.rs", stmt, "");
    let key = format!("{SRC_PREFIX}main.rs");
    let main = files.get_mut(&key).expect("main.rs in scope");
    let anchor = "fn bump_evidence(index: u32) {\n";
    assert_eq!(main.matches(anchor).count(), 1);
    *main = main.replacen(anchor, &format!("{anchor}{stmt}"), 1);
    let refusals = check(&files, &load_table());
    assert_eq!(reasons(&refusals), DRIFT, "{}", render(&refusals));
    assert_eq!(refusals[0].file, "main.rs");
}

#[test]
fn red_new_mention() {
    let files = mutate(
        "main.rs",
        "fn bump_produced(index: u32) {\n",
        "fn bump_produced(index: u32) {\n    let _ = EVIDENCE.get(0);\n",
    );
    let table = load_table();
    let refusals = check(&files, &table);
    assert_eq!(
        reasons(&refusals),
        [Reason::UnpinnedUnit],
        "{}",
        render(&refusals)
    );
    // Re-pinning it cannot help: a read has no kind.
    let mut table = table;
    table.pins.push(PinRow {
        map: "EVIDENCE".into(),
        file: "main.rs".into(),
        func: "bump_produced".into(),
        unit: Unit::Stmt,
        kind: Kind::Atomic,
        count: 1,
        calls: Vec::new(),
        text: refusals[0].detail.clone(),
    });
    let refusals = check(&files, &table);
    assert_eq!(
        reasons(&refusals),
        [Reason::LetEscape, Reason::UnlistedCall, Reason::NoAtomicOp],
        "{}",
        render(&refusals)
    );
}

#[test]
fn red_raw_ident_new_mention() {
    let files = mutate(
        "main.rs",
        "fn bump_produced(index: u32) {\n",
        "fn bump_produced(index: u32) {\n    r#EVIDENCE;\n",
    );
    assert_eq!(
        reasons(&check(&files, &load_table())),
        [Reason::UnpinnedUnit]
    );
}

#[test]
fn green_comments_do_not_churn_pins() {
    let files = mutate(
        "inventory_callers.rs",
        "counter_add(value, 1);",
        "counter_add(value, 1); // EVIDENCE CALLER_EVIDENCE.get_ptr_mut",
    );
    assert!(check(&files, &load_table()).is_empty());
}

#[test]
fn red_stale_row() {
    let files = real_sources();
    let mut table = load_table();
    let mut row = table.pins[0].clone();
    row.func = "gone".into();
    table.pins.push(row);
    assert_eq!(reasons(&check(&files, &table)), [Reason::StalePin]);
    // A map row whose static is gone.
    let mut table = load_table();
    let mut map = table.maps[0].clone();
    map.name = "GONE".into();
    table.maps.push(map);
    assert_eq!(reasons(&check(&files, &table)), [Reason::StaleMap]);
}

#[test]
fn red_duplicated_statement() {
    let stmt = "    if let Some(value) = CALLER_EVIDENCE.get_ptr_mut(kind.counter_index()) {\n        // Atomic: uprobes are preemptible, so a plain load/store increment\n        // loses a preempting program's increment on this CPU.\n        counter_add(value, 1);\n    }\n";
    let files = mutate("inventory_callers.rs", stmt, &format!("{stmt}{stmt}"));
    assert_eq!(
        reasons(&check(&files, &load_table())),
        [Reason::CountMismatch]
    );
}

#[test]
fn red_let_escape() {
    let files = mutate(
        "inventory_callers.rs",
        "    if let Some(value) = CALLER_EVIDENCE.get_ptr_mut(kind.counter_index()) {\n",
        "    let Some(value) = CALLER_EVIDENCE.get_ptr_mut(kind.counter_index()) else { return };\n    {\n",
    );
    assert_red(&files, DRIFT, &[Reason::LetEscape, Reason::NoAtomicOp]);
}

#[test]
fn red_pointer_passed_to_helper() {
    let files = mutate(
        "inventory_callers.rs",
        "counter_add(value, 1);",
        "plain_bump(value);",
    );
    assert_red(&files, DRIFT, &[Reason::UnlistedCall, Reason::NoAtomicOp]);
}

#[test]
fn red_flag_write_of_a_count() {
    let from = "                // Every writer stores the same sticky one; no read clears it.\n                unsafe { value.write_volatile(1) };";
    let to = from.replacen("write_volatile(1)", "write_volatile(2)", 1);
    let files = mutate("main.rs", from, &to);
    let table = load_table();
    let mut repinned = repin(&files, &table);
    // counter_add holds this statement: re-pin its op text too.
    let op_text = scan_file(
        "main.rs",
        &files[&format!("{SRC_PREFIX}main.rs")],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )
    .op_defs
    .into_iter()
    .find(|(name, _)| name == "counter_add")
    .expect("counter_add defined")
    .1;
    repinned
        .ops
        .iter_mut()
        .find(|op| op.name == "counter_add")
        .expect("op row")
        .text = op_text;
    assert_eq!(reasons(&check(&files, &repinned)), [Reason::BadFlagWrite]);
}

#[test]
fn red_flag_kind_on_a_counter_map() {
    let mut table = load_table();
    let row = table
        .pins
        .iter_mut()
        .find(|row| row.map == "EVIDENCE" && row.kind == Kind::Atomic)
        .expect("EVIDENCE pin");
    row.kind = Kind::Flag;
    assert_eq!(
        reasons(&check(&real_sources(), &table)),
        [Reason::UnlistedCall, Reason::BadFlagWrite]
    );
}

#[test]
fn red_init_without_noexist() {
    let files = mutate(
        "main.rs",
        ".insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)",
        ".insert(key, &one, aya_ebpf::bindings::BPF_ANY as u64)",
    );
    assert_red(&files, DRIFT, &[Reason::NoNoexist]);
}

#[test]
fn red_op_definition_changed() {
    let from = "        let _ = unsafe {\n            core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(\n                cell, delta,\n            )\n        };";
    let files = mutate("main.rs", from, "        unsafe { *cell += delta };");
    // Text drift and the plain store, each refused.
    let mut table = load_table();
    assert_eq!(
        reasons(&check(&files, &table)),
        [Reason::OpChanged, Reason::OpChanged]
    );
    // A careless re-pin of the op text leaves the store refused.
    let text = scan_file(
        "main.rs",
        &files[&format!("{SRC_PREFIX}main.rs")],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )
    .op_defs
    .into_iter()
    .find(|(name, _)| name == "counter_add")
    .expect("counter_add defined")
    .1;
    table
        .ops
        .iter_mut()
        .find(|op| op.name == "counter_add")
        .expect("op row")
        .text = text;
    let refusals = check(&files, &table);
    assert_eq!(
        reasons(&refusals),
        [Reason::OpChanged],
        "{}",
        render(&refusals)
    );
    assert_eq!(refusals[0].detail, "op stores plainly");
}

#[test]
fn red_op_shadowed_by_a_second_definition() {
    let files = mutate(
        "inventory.rs",
        "#[uprobe]\npub fn p11_usage_entry_lp64",
        "fn counter_add(cell: *mut u64, delta: u64) {\n    let _ = (cell, delta);\n}\n\n#[uprobe]\npub fn p11_usage_entry_lp64",
    );
    assert_eq!(reasons(&check(&files, &load_table())), [Reason::OpChanged]);
    // The same after the pinned definition, in the pinned file.
    let files = mutate(
        "main.rs",
        "#[cfg(all(feature = \"counter-broad\", not(feature = \"counter-counts\")))]\n#[inline(always)]\nfn counter_max(",
        "fn counter_add(cell: *mut u64, delta: u64) {\n    let _ = (cell, delta);\n}\n\n#[cfg(all(feature = \"counter-broad\", not(feature = \"counter-counts\")))]\n#[inline(always)]\nfn counter_max(",
    );
    assert_eq!(reasons(&check(&files, &load_table())), [Reason::OpChanged]);
}

#[test]
fn red_op_spelling_and_renames() {
    let cases: &[(&str, Reason)] = &[
        ("use crate::plain as counter_add;\n", Reason::Shadowed),
        (
            "fn f(c: *mut u64) { let _ = atomic_xadd(c, 1); }\n",
            Reason::OpSpelling,
        ),
        (
            "const F: fn(*mut u64, u64) = counter_add;\n",
            Reason::OpSpelling,
        ),
        (
            "macro_rules! addr_of_mut { ($e:expr) => { $e }; }\n",
            Reason::Shadowed,
        ),
        ("fn write_volatile() {}\n", Reason::Shadowed),
        ("use foo::bar as Some;\n", Reason::Shadowed),
    ];
    for (line, reason) in cases {
        let files = mutate(
            "inventory.rs",
            "#[uprobe]\npub fn p11_usage_entry_lp64",
            &format!("{line}\n#[uprobe]\npub fn p11_usage_entry_lp64"),
        );
        assert_eq!(reasons(&check(&files, &load_table())), [*reason], "{line}");
    }
}

#[test]
fn red_thread_state_is_closed_and_pins_the_whole_item() {
    let table = load_table();
    let names = table
        .maps
        .iter()
        .filter(|row| row.class == Class::ThreadState)
        .map(|row| row.name.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(names, BTreeSet::from(["EVIDENCE_START", "NEST"]));
    for (file, before, after) in [
        (
            "main.rs",
            "state.drain_tripped(slot, ret_sp);",
            "state.drain_tripped(slot, 0);",
        ),
        (
            "journal_roots.rs",
            "let mut pending = unsafe { *row };",
            "let mut pending = EvidenceStart::default();",
        ),
        (
            "main.rs",
            "fn nest_count_suppressed(slot: u32) {",
            "fn nest_count_suppressed(slot: u32) { let _ = &NEST;",
        ),
    ] {
        let files = mutate(file, before, after);
        assert_eq!(
            reasons(&check(&files, &table)),
            [Reason::UnpinnedUnit],
            "{before}"
        );
    }

    let files = mutate(
        "main.rs",
        "static NEST: HashMap",
        "static NEST: PerCpuHashMap",
    );
    let faults = check(&files, &table);
    assert_eq!(
        reasons(&faults),
        [Reason::ClassViolation, Reason::UnpinnedUnit]
    );
    let mut stale = table.clone();
    let row = stale.maps.iter_mut().find(|r| r.name == "NEST").unwrap();
    row.state_items.push(row.state_items[0].clone());
    assert_eq!(
        reasons(&check(&real_sources(), &stale)),
        [Reason::UnpinnedUnit]
    );
}

#[test]
fn red_thread_state_requires_one_unambiguous_classification() {
    let table = load_table();
    let files = real_sources();
    for name in ["NEST", "EVIDENCE_START"] {
        let mut duplicate = table.clone();
        let mut shadow = table
            .maps
            .iter()
            .find(|row| row.name == name)
            .unwrap()
            .clone();
        shadow.state_items.clear();
        duplicate.maps.insert(0, shadow);
        assert_eq!(
            reasons(&check(&files, &duplicate)),
            [Reason::ClassViolation],
            "{name}: an unpinned first row cannot hide behind the last row"
        );
    }

    let mut stale = table.clone();
    let row = stale
        .maps
        .iter_mut()
        .find(|r| r.name == "INTERNAL")
        .unwrap();
    row.state_items.push("stale".into());
    assert_eq!(reasons(&check(&files, &stale)), [Reason::StalePin]);

    let mut unrelated = table;
    let row = unrelated
        .maps
        .iter_mut()
        .find(|r| r.name == "PID_FILTER")
        .unwrap();
    row.class = Class::ThreadState;
    assert_eq!(
        reasons(&check(&files, &unrelated)),
        [Reason::ClassViolation, Reason::UnpinnedUnit]
    );
}

#[test]
fn red_internal_requires_both_widths_and_an_atomic_increment() {
    let table = load_table();
    for width in ["MAX_SLOTS", "8192"] {
        let declaration = format!(
            "static INTERNAL: PerCpuArray<u64> = PerCpuArray::with_max_entries({width}, 0);"
        );
        let files = mutate("main.rs", &declaration, &declaration.replace(width, "1"));
        assert_eq!(
            reasons(&check(&files, &table)),
            [Reason::UnpinnedUnit, Reason::StalePin],
            "{width}"
        );
    }
    let files = mutate(
        "main.rs",
        "INTERNAL.get_ptr_mut(slot) {\n        counter_add(cell, 1);",
        "INTERNAL.get_ptr_mut(slot) {\n        unsafe { *cell += 1; }",
    );
    let refusals = check(&files, &repin(&files, &table));
    assert!(
        refusals
            .iter()
            .any(|r| r.reason == Reason::NoAtomicOp && r.map == "INTERNAL"),
        "{}",
        render(&refusals)
    );
}

#[test]
fn red_unknown_map_and_other_class() {
    let files = mutate(
        "inventory.rs",
        "#[uprobe]\npub fn p11_usage_entry_lp64",
        "#[map]\nstatic NEW_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);\n\n#[uprobe]\npub fn p11_usage_entry_lp64",
    );
    assert_eq!(reasons(&check(&files, &load_table())), [Reason::UnknownMap]);
    // Classed `other` with no access at all: the per-CPU type alone refuses.
    let mut table = load_table();
    table.maps.push(MapRow {
        name: "NEW_COUNTS".into(),
        file: "inventory.rs".into(),
        class: Class::Other,
        plain_fields: Vec::new(),
        state_items: Vec::new(),
    });
    let refusals = check(&files, &table);
    assert_eq!(
        reasons(&refusals),
        [Reason::ClassViolation],
        "{}",
        render(&refusals)
    );
    let files = mutate(
        "inventory.rs",
        "fn mark_usage(endpoint: u32) -> bool {\n",
        "fn mark_usage(endpoint: u32) -> bool {\n    let _ = USAGE_CONFIG.get_ptr_mut(0);\n",
    );
    let refusals = check(&files, &load_table());
    // The fn-granular USAGE pin drifts with the edit as well.
    assert_eq!(
        reasons(&refusals),
        [
            Reason::ClassViolation,
            Reason::UnpinnedUnit,
            Reason::StalePin
        ],
        "{}",
        render(&refusals)
    );
    let mut table = load_table();
    table
        .maps
        .iter_mut()
        .find(|map| map.name == "EVIDENCE")
        .expect("EVIDENCE row")
        .class = Class::Other;
    table.pins.retain(|row| row.map != "EVIDENCE");
    let refusals = check(&real_sources(), &table);
    assert!(
        reasons(&refusals)
            .iter()
            .all(|reason| *reason == Reason::ClassViolation)
            && !refusals.is_empty(),
        "{}",
        render(&refusals)
    );
}

#[test]
fn red_import_rename() {
    let files = mutate(
        "main.rs",
        "use counter_bank_proof::RV_COUNTS;",
        "use counter_bank_proof::RV_COUNTS as RV;",
    );
    assert_red(&files, DRIFT, &[Reason::BadImport]);
    // The local name stays RV_COUNTS but now binds another static.
    let files = mutate(
        "main.rs",
        "use counter_bank_proof::RV_COUNTS;",
        "use counter_bank_proof::RV_SPARE as RV_COUNTS;",
    );
    assert_red(&files, DRIFT, &[Reason::BadImport]);
}

#[test]
fn red_parse_error() {
    let files = mutate(
        "inventory.rs",
        "#[uprobe]\npub fn p11_usage_entry_lp64",
        "fn (",
    );
    let refusals = check(&files, &load_table());
    // The unparsed file's rows go stale with it; the cause is typed first.
    assert_eq!(
        refusals[0].reason,
        Reason::ParseError,
        "{}",
        render(&refusals)
    );
    assert!(
        refusals[1..]
            .iter()
            .all(|r| matches!(r.reason, Reason::StaleMap | Reason::StalePin)),
        "{}",
        render(&refusals)
    );
}

// ---------------------------------------------------------------------------
// Native C: the same bug on the C side of the counter maps, against the
// real C site table (the scanner and table live in c_entry/allow).
// ---------------------------------------------------------------------------

/// The C scan of the real native inputs with one file mutated: every
/// unclassified write as `(file, function)`.
fn c_violations(file: &str, from: &str, to: &str) -> Vec<(String, String)> {
    let (mut files, headers) = super::c_entry::load_native_inputs();
    let text = &mut files
        .iter_mut()
        .find(|(name, _)| name == file)
        .unwrap_or_else(|| panic!("{file} in native inputs"))
        .1;
    assert_eq!(text.matches(from).count(), 1, "{file}: one {from:?}");
    *text = text.replacen(from, to, 1);
    let mut allow = super::allow::Allowlist::load_lang("c");
    let output = super::c_entry::scan_c_sources(&files, &headers, &mut allow);
    output
        .scan
        .violations
        .iter()
        .map(|violation| (violation.file.clone(), violation.function.clone()))
        .collect()
}

#[test]
fn red_native_plain_rmw_on_counter_maps() {
    let evidence = "    if (cell && *(volatile u64 *)cell != ~0ULL)\n        __sync_fetch_and_add(cell, 1);\n}\n\nstatic INLINE void unhealthy";
    let evidence_rmw = "    if (cell && *(volatile u64 *)cell != ~0ULL)\n        *cell += 1;\n}\n\nstatic INLINE void unhealthy";
    let rv = "    if (cell) {\n        increment(cell);\n        return;\n    }";
    let rv_rmw = "    if (cell) {\n        *cell = *cell + 1;\n        return;\n    }";
    let health = "        *(volatile u64 *)cell = 1;";
    let health_rmw = "        *(volatile u64 *)cell += 1;";
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "counter_bank_timing.c",
            evidence,
            evidence_rmw,
            "bump_evidence",
        ),
        (
            "counter_bank_proof.c",
            evidence,
            evidence_rmw,
            "bump_evidence",
        ),
        (
            "object_journal.c",
            "    if (cell && *(volatile u64 *)cell != ~0ULL)\n        __sync_fetch_and_add(cell, 1);\n}\n\nstatic __always_inline u64 producer_u64",
            "    if (cell && *(volatile u64 *)cell != ~0ULL)\n        *cell = *cell + 1;\n}\n\nstatic __always_inline u64 producer_u64",
            "producer_loss",
        ),
        ("counter_bank_timing.c", rv, rv_rmw, "completed_rv"),
        ("counter_bank_proof.c", rv, rv_rmw, "completed_rv"),
        ("counter_bank_timing.c", health, health_rmw, "unhealthy"),
        ("counter_bank_proof.c", health, health_rmw, "unhealthy"),
    ];
    for (file, from, to, function) in cases {
        let violations = c_violations(file, from, to);
        assert_eq!(
            violations,
            [(file.to_string(), function.to_string())],
            "{file}:{function}"
        );
    }
}
