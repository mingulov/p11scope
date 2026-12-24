
/// Sticky-stop twin: maps B hits its entry ceiling (a truncated
/// snapshot, never a budget reason) and the generation proof's
/// first spend then trips the work ceiling, setting the sticky
/// stop. A sticky-stop keep would publish here; the
/// every-failing-half rule clears.
#[test]
fn maps_entry_ceiling_with_a_starved_generation_proof_still_drops_modules() {
    // The entry ceiling alone clears and sets no stop.
    let mut control = BracketFixture::new(8, true);
    control
        .maps_b
        .push_str(&"d000-e000 r--p 0 0:0 0\n".repeat(MAX_MAP_ENTRIES + 1));
    let mut unstopped = CaptureWorkBudget::default();
    let control_outcome = control.run(&mut unstopped).unwrap();
    assert!(
        control_outcome.modules().is_empty(),
        "the entry ceiling alone clears: {control_outcome:?}"
    );
    assert_eq!(
        unstopped.stopped_reason(),
        None,
        "the maps entry ceiling sets no stop: {control_outcome:?}"
    );
    let mut f = BracketFixture::new(8, true);
    f.maps_b
        .push_str(&"d000-e000 r--p 0 0:0 0\n".repeat(MAX_MAP_ENTRIES + 1));
    f.final_generation_spend = u64::MAX;
    let mut budget = CaptureWorkBudget::default();
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(
        budget.stopped_reason(),
        Some(WORK_CEILING_REASON),
        "the proof's spend trips the work ceiling: {outcome:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "a truncated maps snapshot clears even under a sticky budget stop: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(MAPS_ENTRY_CEILING_REASON)),
        "the truncated snapshot stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("process generation changed during acquisition")),
        "the starved proof stays named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// The counted gap does not need a starved bracket: with a healthy
/// work budget the refused file is still counted beside the decoded
/// one, and the passing bracket validates the decoded module.
#[test]
fn table_ceiling_counts_refused_files_when_the_bracket_passes() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES - 1);
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    let decoded: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|module| !module.tables.is_empty())
        .collect();
    assert_eq!(decoded.len(), 1, "{outcome:?}");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "table decode"
                && skip.reason == "1 provider file was not decoded: table decode ceiling reached"),
        "singular counted gap for the refused file: {:?}",
        outcome.skipped()
    );
    let refused = hints[1].display().to_string();
    assert!(
        outcome.skipped().iter().any(|skip| skip.subject == refused
            && skip.reason == "provider file was not decoded: table decode ceiling reached"),
        "plain per-file ceiling row for the refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for a refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.mapping_scan_completed(),
        "a passing bracket still completes: {outcome:?}"
    );
}

/// Regression test: multi-provider bracket fixtures must assign
/// `provider.so` and subsequent providers strictly ascending
/// `ObjectKey`s even after directory churn frees lower inodes, so
/// `candidate_groups` (`BTreeMap<ObjectKey, _>`) visits `hints[0]`
/// before `hints[1]`.
#[test]
fn bracket_fixture_orders_provider_object_keys_ascending() {
    for _ in 0..16 {
        let churn = tempfile::tempdir().unwrap();
        let mut scratch = Vec::new();
        for i in 0..6 {
            let p = churn.path().join(format!("churn-{i}"));
            std::fs::write(&p, b"churn").unwrap();
            scratch.push(p);
        }
        for p in scratch.into_iter().step_by(2) {
            std::fs::remove_file(p).unwrap();
        }
        let f = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
        let hints = f.provider_paths();
        let keys: Vec<_> = hints
            .iter()
            .map(|path| {
                let file = File::open(path).unwrap();
                crate::discovery::identity::retained_object_key(
                    &f.view,
                    &file,
                    &mut CaptureWorkBudget::default(),
                )
                .unwrap()
            })
            .collect();
        assert!(
            keys.windows(2).all(|w| w[0] < w[1]),
            "fixture provider ObjectKeys must stay ascending: {keys:?}"
        );
    }
}

/// The stop-break site carries the same plain row while the
/// work-starved bracket drops the module: with the table ceiling
/// fully saturated and the work budget sized to stop inside the
/// first provider's tables scan, the refused module breaks the
/// loop with its plain ceiling row (never the no-table remedy),
/// the second provider is never visited, the counted gap says one,
/// and the starved bracket publishes nothing. Ceilings are probed,
/// not computed: work accounting is deterministic, and the first
/// ceiling with the break shape wins.
#[test]
fn refused_file_stopped_mid_scan_keeps_its_plain_ceiling_row() {
    fn break_shape(delta: u64) -> Option<ScanOutcome> {
        let mut probe = BracketFixture::with_providers(8, true, &["provider2.so"]);
        let mut budget = CaptureWorkBudget::default();
        saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
        budget.set_work_ceiling_for_test(budget.work_units_count() + delta);
        let hints = probe.provider_paths();
        let outcome = probe.run_with_hints(&hints, &mut budget).unwrap();
        let refused = hints[0].display().to_string();
        (outcome.modules().is_empty()
            && outcome.skipped().iter().any(|skip| {
                skip.subject == "table decode"
                    && skip.reason
                        == "1 provider file was not decoded: table decode ceiling reached"
            })
            && outcome.skipped().iter().any(|skip| {
                skip.subject == refused
                    && skip.reason == "provider file was not decoded: table decode ceiling reached"
            }))
        .then_some(outcome)
    }
    let delta = [350u64, 450, 550, 650, 800, 1000]
        .into_iter()
        .find(|delta| break_shape(*delta).is_some())
        .expect("a probe ceiling stops inside the first refused scan");

    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
    budget.set_work_ceiling_for_test(budget.work_units_count() + delta);
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(budget.stopped_reason(), Some(WORK_CEILING_REASON));
    assert!(
        outcome.modules().is_empty(),
        "the work-starved bracket publishes nothing: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == hints[0].display().to_string()
                && skip.reason == "provider file was not decoded: table decode ceiling reached"),
        "plain per-file ceiling row on the stop-break path: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for the refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.mapping_scan_completed(),
        "a stopped scan never claims a completed mapping scan"
    );
}

/// The IO-exhausted twin of the counted gap: with the table ceiling
/// fully saturated and the capture I/O total sized to exhaust inside
/// the refused module's tables scan, the refused file is still counted
/// AND keeps its plain per-file ceiling row (data-always), alongside
/// its IO-ceiling row. Totals are probed, not computed: IO accounting
/// is deterministic, and the first total with the exhaust-inside shape
/// wins. No scan stop is set (DetailedLegacy IO exhaustion never
/// stops), so the row comes from the normal path, not the break path.
#[test]
fn io_exhausted_refused_file_keeps_its_plain_ceiling_row() {
    fn scan(total: u64) -> (String, CaptureWorkBudget, Option<ScanOutcome>) {
        let mut probe = BracketFixture::new(8, true);
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: total,
        });
        saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
        let hints = probe.provider_paths();
        let outcome = probe.run_with_hints(&hints, &mut budget).ok();
        (hints[0].display().to_string(), budget, outcome)
    }
    // The scan also reads the machine's mount table, so the total at which
    // the mapping reads run dry is found from what a whole scan reads.
    let (_, whole, _) = scan(u64::MAX);
    let (provider, budget, outcome) = (1..=whole.attempted_io_bytes().div_ceil(64))
        .rev()
        .map(|steps| scan(steps * 64))
        .filter_map(|(provider, budget, outcome)| Some((provider, budget, outcome?)))
        .find(|(provider, _, outcome)| {
            let gap = outcome.skipped().iter().any(|skip| {
                skip.subject == "table decode"
                    && skip.reason
                        == "1 provider file was not decoded: table decode ceiling reached"
            });
            let io = outcome
                .skipped()
                .iter()
                .any(|skip| skip.subject == *provider && skip.reason == IO_CEILING_REASON);
            gap && io
        })
        .expect("a total exhausts inside the refused scan");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "table decode"
                && skip.reason == "1 provider file was not decoded: table decode ceiling reached"),
        "the refused file is counted: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == provider && skip.reason == IO_CEILING_REASON),
        "mapping reads exhausted inside this module: {:?}",
        outcome.skipped()
    );
    assert_eq!(
        budget.stopped_reason(),
        None,
        "no stop: the row below comes from the normal path: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip.subject == provider
            && skip.reason == "provider file was not decoded: table decode ceiling reached"),
        "the counted file keeps its plain row past IO exhaustion: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for the refused file: {:?}",
        outcome.skipped()
    );
}

/// The discovery-window cause noun: an Inventory budget whose window
/// table allowance refuses a decode stops with the window reason, and
/// both the per-file row and the counted gap name the window — never
/// the retained budget. The pre-stop assertion pins the transition:
/// the same budget names the retained budget before the window stops.
#[test]
fn undecoded_cause_names_the_window_allowance_after_a_window_stop() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(4096, 64, 1, 68, 4, 4));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.admit_decoded_table(68));
    assert_eq!(
        undecoded_cause(&budget),
        "retained table-key budget reached",
        "before the window stops, the retained budget is named"
    );
    assert!(!budget.admit_decoded_table(68));
    assert_eq!(budget.stopped_reason(), Some(TABLE_WINDOW_CEILING_REASON));
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: discovery window table decode allowance reached"
    );
    assert_eq!(
        undecoded_files_reason(2, &budget),
        "2 provider files were not decoded: discovery window table decode allowance reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a window-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// C1 twin (two providers): the check proves the first provider's
/// mapping changed (`Ok(false)`), then the second provider's
/// validation spend starves the work ceiling. The proven-changed
/// module is dropped without a per-module row; the bracket failure
/// names the occurrence. The work-starved bracket drops the later,
/// never-validated module too — a work-starved bracket never publishes.
#[test]
fn work_starved_bracket_drops_both_modules_with_named_rows() {
    fn changed_first() -> BracketFixture {
        let mut fixture = BracketFixture::with_providers(8, true, &["provider2.so"]);
        fixture.maps_b = fixture
            .maps_b
            .replacen("4000-6000 rw-p", "4000-4810 rw-p", 1);
        fixture
    }
    // Healthy control: no stop, the changed module drops with its row.
    let mut control = changed_first();
    let hints = control.provider_paths();
    let changed_path = hints[0].display().to_string();
    let mut measured = CaptureWorkBudget::default();
    let control_outcome = control.run_with_hints(&hints, &mut measured).unwrap();
    assert!(
        control_outcome
            .modules()
            .iter()
            .all(|m| m.path != changed_path),
        "healthy control drops the changed module: {control_outcome:?}"
    );
    assert!(
        control_outcome
            .skipped()
            .iter()
            .any(|s| s.subject == changed_path && s.reason == MAPPING_CHANGED_REASON),
        "healthy control names the change: {control_outcome:?}"
    );
    assert_eq!(control_outcome.modules().len(), 1);
    assert!(control_outcome.mapping_scan_completed());
    // One work unit short of the healthy total starves the last spend
    // of the second validation — after the first returned `Ok(false)`.
    let mut f = changed_first();
    let hints = f.provider_paths();
    let changed_path = hints[0].display().to_string();
    let kept_path = hints[1].display().to_string();
    let before_b = control.before_b.expect("maps B was opened").1;
    f.work_from_b = Some(measured.work_units_count() - before_b - 1);
    let mut budget = CaptureWorkBudget::default();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(budget.stopped_reason(), Some(WORK_CEILING_REASON));
    assert!(
        outcome.modules().iter().all(|m| m.path != changed_path),
        "a proven-changed module is dropped, never published: {outcome:?}"
    );
    assert!(
        !outcome
            .skipped()
            .iter()
            .any(|s| s.subject == changed_path && s.reason == MAPPING_CHANGED_REASON),
        "a work-starved clear files no per-module row; the bracket failure names the occurrence: {outcome:?}"
    );
    assert!(
        outcome.modules().iter().all(|m| m.path != kept_path),
        "the work-starved bracket drops the later unproven module too: {outcome:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "a work-starved bracket publishes nothing: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// C1 twin (generation stop): the check passes — one validation proves
/// a mapping change — then `final_generation` spends the last work
/// unit (production proves the filesystem there). The `(Ok, Err)` arm
/// drops the proven-changed module with no per-module row; the
/// generation proof names the occurrence and drops the unproven
/// module too.
#[test]
fn generation_stop_after_a_passed_check_still_drops_a_proven_changed_module() {
    for changed in [false, true] {
        let mut control = BracketFixture::new(8, true);
        if changed {
            control.maps_b = control.maps_b.replace("4000-6000", "4000-4810");
        }
        let control_outcome = control.run(&mut CaptureWorkBudget::default()).unwrap();
        let control_path = control.path.display().to_string();
        if changed {
            assert!(
                control_outcome
                    .modules()
                    .iter()
                    .all(|m| m.path != control_path),
                "healthy control drops the changed module: {control_outcome:?}"
            );
        } else {
            assert_eq!(control_outcome.modules().len(), 1);
        }
        // Every validation passes; the generation proof alone asks for
        // more work than is allowed.
        let mut f = BracketFixture::new(8, true);
        if changed {
            f.maps_b = f.maps_b.replace("4000-6000", "4000-4810");
        }
        let path = f.path.display().to_string();
        f.final_generation_spend = u64::MAX;
        let mut budget = CaptureWorkBudget::default();
        let outcome = f.run(&mut budget).unwrap();
        assert_eq!(budget.stopped_reason(), Some(WORK_CEILING_REASON));
        assert!(
            outcome.skipped().iter().any(|skip| skip
                .reason
                .contains("process generation changed during acquisition")),
            "the starved generation proof stays named: {:?}",
            outcome.skipped()
        );
        if changed {
            assert!(
                outcome.modules().is_empty(),
                "a proven-changed module is dropped, never published: {outcome:?}"
            );
            assert!(
                !outcome
                    .skipped()
                    .iter()
                    .any(|s| s.subject == path && s.reason == MAPPING_CHANGED_REASON),
                "a work-starved clear files no per-module row; the generation proof names the occurrence: {outcome:?}"
            );
        } else {
            assert!(
                outcome.modules().is_empty(),
                "a work-starved generation proof publishes nothing: {outcome:?}"
            );
        }
        assert!(!outcome.mapping_scan_completed());
    }
}

/// I2 (window stop): an Inventory window table-decode refusal stops
/// the scan, and the bracket fails on the sticky stop. The keep must
/// publish the decoded module beside the counted gap — the window
/// noun ("1 provider file was not decoded") is true only when the
/// other file WAS decoded.
#[test]
fn window_stop_keeps_decoded_modules_with_a_true_undecoded_count() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget =
        CaptureWorkBudget::for_inventory(inventory_limits(1 << 26, 1 << 24, 1, 4096, 64, 64));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let hints = f.provider_paths();
    let result = f.run_with_hints(&hints, &mut budget);
    let stop = budget.stopped_reason();
    let _ = budget.finish_scan(scan);
    let _ = budget.finish_window(token);
    let outcome = result.unwrap();
    assert_eq!(stop, Some(TABLE_WINDOW_CEILING_REASON));
    assert_eq!(
        outcome.modules().len(),
        2,
        "both visited providers keep: {outcome:?}"
    );
    let decoded: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|m| !m.tables.is_empty())
        .collect();
    assert_eq!(
        decoded.len(),
        1,
        "the decoded file publishes beside the gap: {outcome:?}"
    );
    assert!(
            outcome.skipped().iter().any(|skip| skip.subject == "table decode"
                && skip.reason
                    == "1 provider file was not decoded: discovery window table decode allowance reached"),
            "one named, counted window gap: {:?}",
            outcome.skipped()
        );
    let refused = hints[1].display().to_string();
    assert!(
            outcome.skipped().iter().any(|skip| skip.subject == refused
                && skip.reason
                    == "provider file was not decoded: discovery window table decode allowance reached"),
            "the refused file keeps its plain row: {:?}",
            outcome.skipped()
        );
    assert!(
        outcome.modules().iter().all(|m| !m.tables_scan_finished),
        "kept modules never claim a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (interface-window stop): the window interface allowance refuses
/// the second provider's interface triple and stops the scan. Both
/// decoded tables keep with the bracket failure named.
#[test]
fn interface_window_stop_keeps_decoded_tables() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget =
        CaptureWorkBudget::for_inventory(inventory_limits(1 << 26, 1 << 24, 64, 4096, 1, 64));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let hints = f.provider_paths();
    let result = f.run_with_hints(&hints, &mut budget);
    let stop = budget.stopped_reason();
    let _ = budget.finish_scan(scan);
    let _ = budget.finish_window(token);
    let outcome = result.unwrap();
    assert_eq!(stop, Some(INTERFACE_WINDOW_CEILING_REASON));
    assert_eq!(
        outcome.modules().len(),
        2,
        "both decoded providers keep: {outcome:?}"
    );
    assert!(
        outcome.modules().iter().all(|m| m.tables.len() == 1),
        "both tables decoded: {outcome:?}"
    );
    assert!(
        outcome.modules().iter().all(|m| !m.tables_scan_finished),
        "kept modules never claim a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (collection stop) with C1 safety: two providers, the first
/// changed; the shared collection allowance fails exactly at the
/// bracket's closing poll (the last collection checkpoint of the
/// identical control run). The proven-changed module drops with its
/// row; the validated later module keeps, unfinished.
#[test]
fn collection_stop_in_the_check_keeps_validated_modules() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    fn changed_first() -> BracketFixture {
        let mut fixture = BracketFixture::with_providers(8, true, &["provider2.so"]);
        fixture.maps_b = fixture
            .maps_b
            .replacen("4000-6000 rw-p", "4000-4810 rw-p", 1);
        fixture
    }
    // Control: count the collection checkpoints of the identical shape.
    let mut control = changed_first();
    let control_hints = control.provider_paths();
    let calls = Arc::new(AtomicU64::new(0));
    let counted = calls.clone();
    let mut control_budget = CaptureWorkBudget::default();
    control_budget.set_collection_work(CollectionWork::new(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        true
    }));
    let control_outcome = control
        .run_with_hints(&control_hints, &mut control_budget)
        .unwrap();
    assert!(control_outcome.mapping_scan_completed());
    let total = calls.load(Ordering::SeqCst);
    assert!(total > 0, "the control must checkpoint collection work");
    // Fail exactly the last checkpoint: the closing poll after both
    // validations ran (the first proved its change).
    let mut f = changed_first();
    let hints = f.provider_paths();
    let changed_path = hints[0].display().to_string();
    let kept_path = hints[1].display().to_string();
    let fired = Arc::new(AtomicU64::new(0));
    let gate = fired.clone();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(CollectionWork::new(move |_| {
        gate.fetch_add(1, Ordering::SeqCst) + 1 < total
    }));
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(
        budget.stopped_reason(),
        Some("cgroup collection stopped or shared work allowance exhausted")
    );
    assert!(
        outcome.modules().iter().all(|m| m.path != changed_path),
        "a proven-changed module is dropped, never published: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|s| s.subject == changed_path && s.reason == MAPPING_CHANGED_REASON),
        "the proven change stays named: {outcome:?}"
    );
    let kept: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|m| m.path == kept_path)
        .collect();
    assert_eq!(kept.len(), 1, "the validated module keeps: {outcome:?}");
    assert_eq!(kept[0].tables.len(), 1);
    assert!(
        !kept[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("final mapping validation unavailable")
            && skip.reason.contains("cgroup collection stopped")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (clock failure): monotonic-clock reads fail during the maps-B
/// snapshot, so the bracket meets `SCAN_CLOCK_REASON`. The decoded
/// module keeps with the failure named, unfinished.
#[test]
fn clock_failure_in_the_check_keeps_decoded_modules() {
    let mut f = BracketFixture::new(8, true);
    f.fail_clock_at_b = true;
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(u64::MAX));
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(budget.stopped_reason(), Some(SCAN_CLOCK_REASON));
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (Inventory IO stop): the window IO allowance exhausts inside
/// the maps-B snapshot — after a complete decode — so the bracket
/// fails on the sticky IO stop. The decoded module keeps, unfinished.
#[test]
fn inventory_io_stop_in_the_check_keeps_decoded_modules() {
    // Control: the identical shape with a generous window; its IO
    // total sizes the test window to exhaust mid-B-snapshot.
    let mut control = BracketFixture::new(8, true);
    // The mount table counts as IO; both runs must read the same one.
    let _mounts = pin_compact_mountinfo(&[&control.path]);
    let mut control_budget =
        CaptureWorkBudget::for_inventory(inventory_limits(1 << 26, 1 << 24, 64, 4096, 64, 64));
    let token = control_budget
        .begin_window(WindowId::new(1), u64::MAX)
        .unwrap();
    let scan = control_budget.checkpoint(token.clone()).unwrap();
    let control_hints = control.provider_paths();
    let control_outcome = control
        .run_with_hints(&control_hints, &mut control_budget)
        .unwrap();
    assert!(control_outcome.mapping_scan_completed());
    let total_io = control_budget.attempted_io_bytes();
    let maps_b_len = control.maps_b.len() as u64;
    control_budget.finish_scan(scan).unwrap();
    control_budget.finish_window(token).unwrap();

    let mut f = BracketFixture::new(8, true);
    assert_eq!(f.maps_b.len() as u64, maps_b_len);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        total_io - maps_b_len / 2,
        1 << 24,
        64,
        4096,
        64,
        64,
    ));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let hints = f.provider_paths();
    let result = f.run_with_hints(&hints, &mut budget);
    let stop = budget.stopped_reason();
    let _ = budget.finish_scan(scan);
    let _ = budget.finish_window(token);
    let outcome = result.unwrap();
    assert_eq!(stop, Some(IO_CEILING_REASON));
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// M1: every counted undecoded file carries its per-file row, for
/// every work ceiling (sweeps the stop position through the scan —
/// tables loop, interface loop, and between modules). Gaps parse by
/// reason shape alone: only the counted summary starts with a number
/// (per-file rows start with "provider"), and the summary subject is
/// pinned by the named-gap tests, not here.
#[test]
fn refused_rows_match_the_counted_gap_at_every_stop_position() {
    let mut mismatches = Vec::new();
    let mut shapes = std::collections::BTreeMap::new();
    for delta in 1u64..=3000 {
        let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
        let mut budget = CaptureWorkBudget {
            table_candidates: MAX_TABLE_CANDIDATES,
            ..Default::default()
        };
        budget.set_work_ceiling_for_test(budget.work_units_count() + delta);
        let hints = f.provider_paths();
        let Ok(outcome) = f.run_with_hints(&hints, &mut budget) else {
            continue;
        };
        let counted: usize = outcome
            .skipped()
            .iter()
            .filter_map(|s| {
                let (n, rest) = s.reason.split_once(' ')?;
                if rest.starts_with("provider file was not decoded")
                    || rest.starts_with("provider files were not decoded")
                {
                    n.parse::<usize>().ok()
                } else {
                    None
                }
            })
            .sum();
        let rows = outcome
            .skipped()
            .iter()
            .filter(|s| s.reason.starts_with("provider file was not decoded: "))
            .count();
        *shapes
            .entry((counted, rows, outcome.modules().len()))
            .or_insert(0u32) += 1;
        if counted != rows {
            if mismatches.len() < 2 {
                eprintln!(
                    "MISMATCH delta {delta}: counted {counted} rows {rows} modules {} stop {:?} skipped {:?}",
                    outcome.modules().len(),
                    budget.stopped_reason(),
                    outcome
                        .skipped()
                        .iter()
                        .map(|s| (s.subject.as_str(), s.reason.as_str()))
                        .collect::<Vec<_>>()
                );
            }
            mismatches.push((delta, counted, rows));
        }
    }
    eprintln!("shapes (counted, rows, modules) -> runs: {shapes:?}");
    assert!(
        mismatches.is_empty(),
        "{} mismatches, first: {:?}",
        mismatches.len(),
        &mismatches[..mismatches.len().min(5)]
    );
}

/// The retained file-key cause noun: an Inventory budget with only its
/// file-key budget exhausted names the table-key budget, with no scan
/// stop set. The runtime budget stays generous, so a runtime noun
/// here would be a misattribution.
#[test]
fn undecoded_cause_names_retained_file_keys_when_only_they_are_exhausted() {
    let window = InventoryWindowLimits::new(1 << 20, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(1, 8, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.note_table_admitted(table_identity(1)));
    assert!(
        !budget.note_table_admitted(table_identity(2)),
        "the second file key is refused"
    );
    assert_eq!(budget.stopped_reason(), None);
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: retained table-key budget reached"
    );
    assert_eq!(
        undecoded_files_reason(3, &budget),
        "3 provider files were not decoded: retained table-key budget reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a retained-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// The retained runtime-key cause noun: an Inventory budget with only
/// its runtime-key budget exhausted must name the runtime keys — never
/// the table keys. The file-key budget stays generous, so a table-key
/// noun here would be a misattribution.
#[test]
fn undecoded_cause_names_retained_runtime_keys_not_table_keys() {
    let window = InventoryWindowLimits::new(1 << 20, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(8, 1, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let runtime = |view| RuntimeTableIdentity {
        view: ProcessViewId::for_test(view),
        address: 0x1000,
        version_word: 0x2802,
        usable: 68,
        content: u64::from(view),
    };
    assert!(budget.note_runtime_table_admitted(runtime(1)));
    assert!(
        !budget.note_runtime_table_admitted(runtime(2)),
        "the second runtime key is refused"
    );
    assert_eq!(budget.stopped_reason(), None);
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: retained runtime-key budget reached"
    );
    assert_eq!(
        undecoded_files_reason(3, &budget),
        "3 provider files were not decoded: retained runtime-key budget reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a retained-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}
