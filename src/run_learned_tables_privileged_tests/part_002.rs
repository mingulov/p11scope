
#[cfg(test)]
mod exact_accounting_tests {
    use super::{ORDINALS, WorkerGroundTruth, check_exact_accounting};

    const PROVIDER: &str = "/tmp/tableprov/libtableprov.so";
    const DEV: (u64, u64) = (0, 41);
    const INO: u64 = 137905;
    const SHA: &str = "1bcecfc265afb465e2955b23c6d869dbf4a9fa2c34687062bca0859553a35074";
    /// The disclosed table window closes here in every synthetic
    /// report below.
    const WINDOW_END: u64 = 1000;

    fn worker(index: usize, start_ns: u64, end_ns: u64) -> WorkerGroundTruth {
        let (ordinal, name) = ORDINALS[index];
        WorkerGroundTruth {
            index,
            ordinal,
            name,
            calls: 10,
            burst_start_ns: start_ns,
            burst_end_ns: end_ns,
        }
    }

    fn function_row(name: &str, calls: u64) -> serde_json::Value {
        serde_json::json!({
            "calls": calls,
            "module": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "names": [name],
        })
    }

    /// Three workers, per-worker observed counts (`None` = no row,
    /// the base-run shape for an unattached slot).
    fn report(observed: [Option<u64>; 3]) -> serde_json::Value {
        let functions: Vec<serde_json::Value> = observed
            .iter()
            .enumerate()
            .filter_map(|(index, calls)| calls.map(|calls| function_row(ORDINALS[index].1, calls)))
            .collect();
        serde_json::json!({
            "functions": functions,
            "mechanisms": [],
            "evidence": {
                "event_loss": 0,
                "slots": 92,
                "semantic_unverified_slots": 3,
                "unregistered_mechanisms": 0,
                "unregistered_standard_layout_mechanisms": 0,
                "gap_classes": {"attribution": {"status": "withheld", "causes": ["semantic_unverified_slots"]}},
                "discovery": [{
                    "path": PROVIDER,
                    "dev": [DEV.0, DEV.1],
                    "ino": INO,
                    "sha256": SHA,
                    "unobserved_windows": [
                        {"start_ns": 100, "end_ns": 500, "reason": "late_discovery"},
                        {"start_ns": 100, "end_ns": WINDOW_END, "reason": "mapped_unattached"},
                    ],
                }],
            },
        })
    }

    fn ledgers() -> Vec<WorkerGroundTruth> {
        vec![
            worker(0, 100, 200),
            worker(1, 300, 400),
            worker(2, 1100, 1200),
        ]
    }

    #[test]
    fn exact_accounting_accepts_a_clean_prefix_run() {
        // Worker 0 missed inside the disclosed window, workers 1-2
        // fully observed: the honest tip shape.
        let report = report([Some(0), Some(10), Some(10)]);
        check_exact_accounting(&report, PROVIDER, &ledgers()).expect("a clean prefix run passes");
    }

    #[test]
    fn exact_accounting_accepts_absent_rows_for_pre_attach_workers() {
        // No row at all for the pre-attach worker (its slot never
        // attached): still a disclosed pre-attach miss.
        let report = report([None, Some(10), Some(10)]);
        check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect("an absent pre-attach row passes");
    }

    #[test]
    fn exact_accounting_accepts_a_boundary_partial() {
        // Worker 1 partially observed with its burst starting
        // before the disclosed window closed: the attach landed in
        // its burst, the only honest partial position.
        let report = report([Some(0), Some(4), Some(10)]);
        check_exact_accounting(&report, PROVIDER, &ledgers()).expect("a boundary partial passes");
    }

    #[test]
    fn exact_accounting_rejects_a_mid_capture_hole() {
        // Worker 1 missed while workers 0 and 2 are observed: a
        // post-attach loss, never a pre-first-attach window.
        let report = report([Some(10), Some(0), Some(10)]);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a mid-capture hole must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_zero_after_a_partial() {
        // Worker 0 partially observed, worker 1 missed, worker 2
        // full: the zero sits after an attach boundary, a
        // post-attach loss, never a run prefix.
        let report = report([Some(4), Some(0), Some(10)]);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a zero after a partial must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_hole_between_two_windows() {
        // Two disclosed table windows with a gap between them; the
        // missed burst sits in the gap (before the latest end): the
        // miss is inside no single disclosed window.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 100, "end_ns": 200, "reason": "mapped_unattached"},
            {"start_ns": 500, "end_ns": 1000, "reason": "mapped_unattached"},
        ]);
        let workers = vec![
            worker(0, 300, 400),
            worker(1, 1100, 1200),
            worker(2, 1300, 1400),
        ];
        let error = check_exact_accounting(&report, PROVIDER, &workers)
            .expect_err("a miss between two windows must fail");
        assert!(
            format!("{error:#}").contains("window"),
            "the failure names the window: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_accepts_a_miss_before_its_own_endpoint_attach() {
        // The missed burst sits past every disclosed window but ends
        // before its own endpoint's first attach began: the attach
        // point discloses the miss.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 100, "end_ns": 150, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 500, "attached_ns": 520},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        let workers = vec![
            worker(0, 300, 400),
            worker(1, 1100, 1200),
            worker(2, 1300, 1400),
        ];
        check_exact_accounting(&report, PROVIDER, &workers)
            .expect("a miss before its own endpoint attach passes");
    }

    #[test]
    fn exact_accounting_accepts_a_partial_straddling_its_own_endpoint_attach() {
        // The partial's burst starts past every disclosed window but
        // its own endpoint's first attach began mid-burst: the attach
        // landed inside the burst.
        let mut report = report([Some(0), Some(4), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 100, "end_ns": 150, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1010, "began_ns": 420, "attached_ns": 430},
        ]);
        report["functions"][1]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1010,
        });
        let workers = vec![
            worker(0, 100, 120),
            worker(1, 400, 450),
            worker(2, 1300, 1400),
        ];
        check_exact_accounting(&report, PROVIDER, &workers)
            .expect("a partial straddling its own endpoint attach passes");
    }

    #[test]
    fn exact_accounting_accepts_a_leading_partial() {
        // No zero prefix at all: the first worker straddles the
        // attach boundary and everything after is fully observed.
        let report = report([Some(4), Some(10), Some(10)]);
        check_exact_accounting(&report, PROVIDER, &ledgers()).expect("a leading partial passes");
    }

    #[test]
    fn exact_accounting_rejects_a_late_partial() {
        // Worker 2 partially observed although its burst ran fully
        // after the disclosed window closed: post-attach loss.
        let report = report([Some(0), Some(10), Some(4)]);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a late partial must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_an_unobserved_run() {
        // Nothing observed at all (the base shape): the positive
        // control — learning must have attached something.
        let report = report([None, None, None]);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("an unobserved run must fail");
        assert!(
            format!("{error:#}").contains("no worker"),
            "the failure names the missing positive: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_overcount() {
        // More observed than the ground truth (alias fan-out or
        // double count): exact means bounded above too.
        let report = report([Some(0), Some(10), Some(11)]);
        check_exact_accounting(&report, PROVIDER, &ledgers()).expect_err("overcount must fail");
    }

    #[test]
    fn exact_accounting_rejects_alias_fanout_rows() {
        // One function spread over two rows: the checker must not
        // silently sum (or pick) an ambiguous attribution.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["functions"]
            .as_array_mut()
            .expect("functions array")
            .push(function_row(ORDINALS[2].1, 0));
        check_exact_accounting(&report, PROVIDER, &ledgers()).expect_err("alias fan-out must fail");
    }

    #[test]
    fn exact_accounting_rejects_misses_outside_the_window() {
        // Worker 0 missed although its burst ended after the
        // disclosed window closed: the miss is undisclosed.
        let report = report([Some(0), Some(10), Some(10)]);
        let workers = vec![
            worker(0, 1100, 1200),
            worker(1, 1300, 1400),
            worker(2, 1500, 1600),
        ];
        let error = check_exact_accounting(&report, PROVIDER, &workers)
            .expect_err("an undisclosed miss must fail");
        assert!(
            format!("{error:#}").contains("window"),
            "the failure names the window: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_missing_table_window() {
        // No mapped_unattached window disclosed: misses cannot be
        // pinned to a window, so any miss fails.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["discovery"][0]
            .as_object_mut()
            .expect("module record")
            .remove("unobserved_windows");
        check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a missing window must fail");
    }

    #[test]
    fn exact_accounting_rejects_event_loss() {
        // BPF event loss makes every count a lower bound: exact
        // accounting cannot pass with loss on the record.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["event_loss"] = serde_json::json!(3);
        check_exact_accounting(&report, PROVIDER, &ledgers()).expect_err("event loss must fail");
    }

    #[test]
    fn exact_accounting_ignores_wrong_module_rows() {
        // A same-named row from another module (another cgroup) must
        // not count toward this provider's workers.
        let mut report = report([None, Some(10), Some(10)]);
        report["functions"]
            .as_array_mut()
            .expect("functions array")
            .push(serde_json::json!({
                "calls": 10,
                "module": {"dev": [0, 42], "ino": 999, "sha256": "other"},
                "names": [ORDINALS[0].1],
            }));
        check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect("a wrong-module row must not disturb the accounting");
    }

    #[test]
    fn exact_accounting_rejects_an_unregistered_mechanism_surprise() {
        // The learned-slot probe shape: a mechanism argument read through
        // a learned slot counts as unregistered while `mechanisms[]` stays
        // empty. A `mechanisms.is_empty()`-only check passes this silently;
        // the positive assertion must fail it by name.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["unregistered_mechanisms"] = serde_json::json!(10);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("an unregistered mechanism count must fail");
        assert!(
            format!("{error:#}").contains("unregistered"),
            "the failure names the unregistered count: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_gated_standard_layout_mechanism() {
        // Same surprise through the standard-layout gate: a value outside
        // the registered CKM_* registry observed through a
        // standard-layout-only slot counts in
        // `unregistered_standard_layout_mechanisms`, never publishes.
        // THIS cell's 12 ordinals carry no mechanism argument, so any such
        // count fails.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["unregistered_standard_layout_mechanisms"] = serde_json::json!(2);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a gated standard-layout mechanism count must fail");
        assert!(
            format!("{error:#}").contains("unregistered"),
            "the failure names the unregistered count: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_published_mechanism_for_this_non_mechanism_workload() {
        // THIS cell's 12 ordinals (C_Initialize .. C_OpenSession per
        // ORDINALS) carry no mechanism argument (kinds::descriptor), so a
        // published `mechanisms[]` row means the workload changed and the
        // cell's expectation must be revisited, never silently passed.
        // Guard: green both before and after the positive assertion.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["mechanisms"] = serde_json::json!([{
            "mechanism": 0x40,
            "calls": 1,
            "errors": 0,
        }]);
        check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a published mechanism row must fail for this workload");
    }

    /// The table was read before the getters were hooked, so they are proven too.
    #[test]
    fn exact_accounting_accepts_proven_getters_only_without_the_withheld_cause() {
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["semantic_unverified_slots"] = serde_json::json!(0);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a cause without a slot must fail");
        assert!(format!("{error:#}").contains("attribution gap"), "{error:#}");
        report["evidence"]["gap_classes"] = serde_json::json!({});
        check_exact_accounting(&report, PROVIDER, &ledgers()).unwrap();
    }

    #[test]
    fn exact_accounting_rejects_more_unproven_slots_than_getters() {
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["semantic_unverified_slots"] = serde_json::json!(4);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("a table function without proof must fail");
        assert!(format!("{error:#}").contains("unproven"), "{error:#}");
    }

    #[test]
    fn exact_accounting_rejects_fully_unverified_slots() {
        // Learned table slots are authorized (decode-allowed), not
        // count-only: `slots` must exceed `semantic_unverified_slots`.
        // All-unverified means no learned slot carries authority.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["slots"] = serde_json::json!(3);
        report["evidence"]["semantic_unverified_slots"] = serde_json::json!(3);
        let error = check_exact_accounting(&report, PROVIDER, &ledgers())
            .expect_err("fully unverified slots must fail");
        assert!(
            format!("{error:#}").contains("authorized"),
            "the failure names the missing authorized slot: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_post_attach_miss_inside_a_module_wide_window() {
        // Per-endpoint attach order: C_Initialize attaches at t=100,
        // C_Finalize at t=1000. Worker 0 bursts [140,160] on
        // C_Initialize — after its own endpoint attached — and is
        // missed; worker 1 bursts [170,190] on C_Finalize, honestly
        // pre-attach; worker 2 is fully observed. Observed [0,0,10]
        // satisfies the prefix rule and both misses sit inside the
        // module-wide [10,1000] window, but worker 0's miss is a
        // post-attach loss its own endpoint's first attach discloses.
        let mut report = report([Some(0), Some(0), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 10, "end_ns": 1000, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 100, "attached_ns": 110},
            {"file_offset": 0x1010, "began_ns": 990, "attached_ns": 1000},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        report["functions"][1]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1010,
        });
        let workers = vec![
            worker(0, 140, 160),
            worker(1, 170, 190),
            worker(2, 1100, 1200),
        ];
        let error = check_exact_accounting(&report, PROVIDER, &workers)
            .expect_err("a post-attach miss inside a module-wide window must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_accepts_a_full_miss_inside_a_later_window() {
        // A re-attach gap after the endpoint's first attach: worker 0
        // bursts [140,160] fully past its own endpoint's attach
        // (began=100) but inside the later [130,170] window, while
        // the pre-attach [10,90] window cannot disclose it. The
        // later window honestly discloses the post-attach miss.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 10, "end_ns": 90, "reason": "mapped_unattached"},
            {"start_ns": 130, "end_ns": 170, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 100, "attached_ns": 110},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        let workers = vec![
            worker(0, 140, 160),
            worker(1, 1300, 1400),
            worker(2, 1500, 1600),
        ];
        check_exact_accounting(&report, PROVIDER, &workers)
            .expect("a full miss inside a later window passes");
    }

    #[test]
    fn exact_accounting_accepts_a_partial_starting_inside_a_later_window() {
        // Worker 0 missed honestly pre-attach ([50,60] ends before
        // began=100); worker 1 is partially observed with its burst
        // [140,200] starting inside the later [130,170] re-attach
        // window, fully past its own endpoint's first attach
        // (began=100); worker 2 is fully observed. The later window
        // honestly discloses the partial's unobserved head.
        let mut report = report([Some(0), Some(4), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 10, "end_ns": 90, "reason": "mapped_unattached"},
            {"start_ns": 130, "end_ns": 170, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 100, "attached_ns": 110},
            {"file_offset": 0x1010, "began_ns": 100, "attached_ns": 110},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        report["functions"][1]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1010,
        });
        let workers = vec![
            worker(0, 50, 60),
            worker(1, 140, 200),
            worker(2, 1100, 1200),
        ];
        check_exact_accounting(&report, PROVIDER, &workers)
            .expect("a partial starting inside a later window passes");
    }

    #[test]
    fn exact_accounting_rejects_a_full_miss_in_a_window_starting_at_attach() {
        // The containing window starts exactly when the endpoint's
        // attach began: it claims the table was unattached at the
        // attach instant, so it is no honest re-attach gap and the
        // post-attach miss stays undisclosed.
        let mut report = report([Some(0), Some(10), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 10, "end_ns": 90, "reason": "mapped_unattached"},
            {"start_ns": 100, "end_ns": 170, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 100, "attached_ns": 110},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        let workers = vec![
            worker(0, 140, 160),
            worker(1, 1300, 1400),
            worker(2, 1500, 1600),
        ];
        let error = check_exact_accounting(&report, PROVIDER, &workers)
            .expect_err("a miss in a window starting at attach must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_partial_in_a_window_starting_at_attach() {
        // Worker 0 missed honestly pre-attach ([50,60] ends before
        // began=100); worker 1 is partially observed with its burst
        // [140,200] starting inside the [100,170] window — but that
        // window starts exactly when the endpoint's attach began, so
        // it is no honest re-attach gap and the partial stays
        // undisclosed.
        let mut report = report([Some(0), Some(4), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 10, "end_ns": 90, "reason": "mapped_unattached"},
            {"start_ns": 100, "end_ns": 170, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 100, "attached_ns": 110},
            {"file_offset": 0x1010, "began_ns": 100, "attached_ns": 110},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        report["functions"][1]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1010,
        });
        let workers = vec![
            worker(0, 50, 60),
            worker(1, 140, 200),
            worker(2, 1100, 1200),
        ];
        let error = check_exact_accounting(&report, PROVIDER, &workers)
            .expect_err("a partial in a window starting at attach must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }

    #[test]
    fn exact_accounting_rejects_a_post_attach_partial_inside_a_module_wide_window() {
        // Worker 0 missed honestly pre-attach ([50,60] ends before
        // began=100); worker 1 is partially observed with its burst
        // [140,160] fully past its own endpoint's first attach
        // (began=100) but starting inside the module-wide [10,1000]
        // window; worker 2 is fully observed. The window cannot
        // disclose a per-endpoint post-attach loss.
        let mut report = report([Some(0), Some(4), Some(10)]);
        report["evidence"]["discovery"][0]["unobserved_windows"] = serde_json::json!([
            {"start_ns": 10, "end_ns": 1000, "reason": "mapped_unattached"},
        ]);
        report["evidence"]["discovery"][0]["first_attach_points"] = serde_json::json!([
            {"file_offset": 0x1000, "began_ns": 100, "attached_ns": 110},
            {"file_offset": 0x1010, "began_ns": 100, "attached_ns": 110},
        ]);
        report["functions"][0]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1000,
        });
        report["functions"][1]["target"] = serde_json::json!({
            "object": {"dev": [DEV.0, DEV.1], "ino": INO, "sha256": SHA},
            "file_offset": 0x1010,
        });
        let workers = vec![
            worker(0, 50, 60),
            worker(1, 140, 160),
            worker(2, 1100, 1200),
        ];
        let error = check_exact_accounting(&report, PROVIDER, &workers)
            .expect_err("a post-attach partial inside a module-wide window must fail");
        assert!(
            format!("{error:#}").contains("mid-capture"),
            "the failure names the mid-capture loss: {error:#}"
        );
    }
}
