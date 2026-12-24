
#[test]
fn refused_shared_candidate_keeps_existing_counts_but_removes_attribution() {
    let target = crate::discovery::identity::PinnedObjectId(10);
    let mut current = slot(0, "C_Sign");
    current.object = target;
    let descriptor = current.descriptor_index;
    let mut plan = exact_plan(vec![current]);

    let mut shared = slot(0, "C_Sign");
    shared.object = target;
    shared.descriptor_index = 0;
    shared.semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    shared.semantic_ambiguous = true;
    shared.module_ids = vec![ModuleId(0), ModuleId(1)];
    let mut rebuilt = AttachPlan::from_slots(vec![shared]);
    rebuilt.modules = vec![module(0), module(1)];
    rebuilt.modules[0].object = crate::plan::TEST_PINNED_OBJECT;
    rebuilt.modules[0].key = crate::plan::TEST_OBJECT;
    let mut candidate = plan.clone();
    assert_eq!(candidate.extend_exact(rebuilt).unwrap().replace.len(), 1);

    assert!(plan.latch_ambiguity_from(&candidate));
    let report = slot_report(
        &plan,
        &plan.slots[0],
        SlotStats {
            returned: 7,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );

    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert_eq!(report.calls, 7);
    assert_eq!(report.module, None);
    assert!(report.module_ambiguous);

    plan.extend_exact(candidate).unwrap();
    assert_eq!(plan.module_of_slot(0), None);
}

fn gate_control() -> LoaderGateControl {
    LoaderGateControl {
        limit: 256,
        cutover: 1,
        admitted: 11,
        refusals: 2,
        retired: 7,
        reclaims: 5,
        retained: 6,
        retained_peak: 9,
        update_losses: 1,
        corrupt: 3,
        undecided: 4,
        format: 2,
    }
}

fn bank_select() -> ImageBankSelect {
    ImageBankSelect {
        bank: 0,
        prepared: [1, 0],
        cuts: 1,
        refusals: 2,
        incarnation: [0, 0],
        folded: [0, 0],
        folds: 0,
        folded_issued: 100,
        update_losses: 0,
    }
}

fn bank_control(next_ticket: u64) -> ImageIdentityControl {
    ImageIdentityControl {
        limit: IMAGE_IDENTITY_TICKET_LIMIT,
        next_ticket,
        unavailable: 0,
        create_failures: 0,
        retry_exhausted: 0,
    }
}

fn json_keys(value: &serde_json::Value) -> std::collections::BTreeSet<&str> {
    value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn loader_transitions_link_present_control_and_refuse_absence() {
    assert_eq!(LoaderTransitions::from_control(None), None);
    assert_eq!(
        LoaderTransitions::from_control(Some(gate_control())),
        Some(LoaderTransitions {
            arms: 11,
            reclaims: 5,
            retained_peak: 9,
            refusals: 2,
            update_losses: 1,
            corrupt: 3,
            undecided: 4,
        })
    );
}

#[test]
fn loader_transitions_absent_is_never_zero() {
    // Absence is None, never a zero-filled struct: without the
    // producer there is nothing to report, not a quiet capture.
    assert_eq!(LoaderTransitions::from_control(None), None);
    assert_ne!(
        LoaderTransitions::from_control(None),
        Some(LoaderTransitions::default())
    );
}

#[test]
fn loader_transitions_publish_exactly_seven_u64_cells() {
    let expected = std::collections::BTreeSet::from([
        "arms",
        "corrupt",
        "reclaims",
        "refusals",
        "retained_peak",
        "undecided",
        "update_losses",
    ]);
    let default_json = serde_json::to_value(LoaderTransitions::default()).unwrap();
    assert_eq!(json_keys(&default_json), expected);
    let linked = LoaderTransitions::from_control(Some(gate_control())).unwrap();
    let json = serde_json::to_value(&linked).unwrap();
    assert_eq!(json_keys(&json), expected);
    assert_eq!(json["arms"], 11);
    assert_eq!(json["reclaims"], 5);
    assert_eq!(json["retained_peak"], 9);
    assert_eq!(json["refusals"], 2);
    assert_eq!(json["update_losses"], 1);
    assert_eq!(json["corrupt"], 3);
    assert_eq!(json["undecided"], 4);
    for key in expected {
        assert!(json[key].is_u64(), "{key} must be a u64, not a bool");
    }
}

#[test]
fn loader_transitions_hide_private_gate_words() {
    let control = LoaderGateControl {
        limit: 256,
        cutover: 9001,
        retired: 7001,
        retained: 3001,
        format: 2,
        ..gate_control()
    };
    let linked = LoaderTransitions::from_control(Some(control)).unwrap();
    let text = serde_json::to_value(&linked).unwrap().to_string();
    for private in ["256", "9001", "7001", "3001"] {
        assert!(!text.contains(private), "{private} leaked: {text}");
    }
}

#[test]
fn loader_transitions_refuse_malformed_control() {
    for limit in [0, 1, 255, 257, 512, u64::MAX] {
        let control = LoaderGateControl {
            limit,
            ..gate_control()
        };
        assert_eq!(
            LoaderTransitions::from_control(Some(control)),
            None,
            "limit={limit} is malformed and must refuse"
        );
    }
    for format in [0, 1, 3, u64::MAX] {
        let control = LoaderGateControl {
            format,
            ..gate_control()
        };
        assert_eq!(
            LoaderTransitions::from_control(Some(control)),
            None,
            "format={format} is malformed and must refuse"
        );
    }
}

#[test]
fn loader_transitions_links_published_initial_control() {
    use p11scope_ebpf_common::{
        LOADER_GATE_SLOTS, LoaderGateControl, loader_gate::LOADER_GATE_ROW_FORMAT,
    };
    // The loader-published image (limit 256, format 2, zero
    // counters) links to zero totals; absence or a malformed
    // cell refuses instead of publishing zeros.
    let published = LoaderGateControl {
        limit: u64::from(LOADER_GATE_SLOTS),
        format: LOADER_GATE_ROW_FORMAT,
        ..Default::default()
    };
    assert_eq!(
        LoaderTransitions::from_control(Some(published)),
        Some(LoaderTransitions::default())
    );
    assert_eq!(LoaderTransitions::from_control(None), None);
    let mut wrong_limit = published;
    wrong_limit.limit = 0;
    assert_eq!(LoaderTransitions::from_control(Some(wrong_limit)), None);
    let mut wrong_format = published;
    wrong_format.format = 1;
    assert_eq!(LoaderTransitions::from_control(Some(wrong_format)), None);
    let mut counted = published;
    counted.admitted = 3;
    counted.refusals = 1;
    let linked = LoaderTransitions::from_control(Some(counted)).expect("counted cell links");
    assert_eq!(linked.arms, 3);
    assert_eq!(linked.refusals, 1);
    assert_eq!(linked.reclaims, 0);
}

#[test]
fn image_transitions_derive_issuance_and_refuse_absence() {
    assert_eq!(ImageTransitions::from_cells(None, None, None), None);
    // folded_issued plus both live watermarks, saturating.
    let linked = ImageTransitions::from_cells(
        Some(bank_select()),
        Some(bank_control(10)),
        Some(bank_control(20)),
    )
    .unwrap();
    assert_eq!(
        linked,
        ImageTransitions {
            tickets_issued: 130,
            bank_cuts: 1,
            bank_refusals: 2,
            update_losses: 0,
        }
    );
    // A retired-pending bank contributes through folded_issued, so
    // its still-intact watermark is excluded, never double counted.
    let folding = ImageBankSelect {
        folded: [1, 0],
        folded_issued: 100,
        ..bank_select()
    };
    let linked = ImageTransitions::from_cells(
        Some(folding),
        Some(bank_control(10)),
        Some(bank_control(20)),
    )
    .unwrap();
    assert_eq!(linked.tickets_issued, 120);
    // Saturation at the ceiling, never a wrap to a small count.
    let full = ImageBankSelect {
        folded_issued: u64::MAX,
        ..bank_select()
    };
    let linked =
        ImageTransitions::from_cells(Some(full), Some(bank_control(10)), Some(bank_control(20)))
            .unwrap();
    assert_eq!(linked.tickets_issued, u64::MAX);
}

#[test]
fn image_transitions_absent_is_never_zero() {
    assert_eq!(ImageTransitions::from_cells(None, None, None), None);
    assert_ne!(
        ImageTransitions::from_cells(None, None, None),
        Some(ImageTransitions::default())
    );
    // Any missing input refuses the whole field, never a partial sum.
    let select = Some(bank_select());
    let control = Some(bank_control(10));
    assert_eq!(ImageTransitions::from_cells(None, control, control), None);
    assert_eq!(ImageTransitions::from_cells(select, None, control), None);
    assert_eq!(ImageTransitions::from_cells(select, control, None), None);
}

#[test]
fn image_transitions_publish_exactly_four_u64_cells() {
    let expected = std::collections::BTreeSet::from([
        "bank_cuts",
        "bank_refusals",
        "tickets_issued",
        "update_losses",
    ]);
    let default_json = serde_json::to_value(ImageTransitions::default()).unwrap();
    assert_eq!(json_keys(&default_json), expected);
    let linked = ImageTransitions::from_cells(
        Some(bank_select()),
        Some(bank_control(10)),
        Some(bank_control(20)),
    )
    .unwrap();
    let json = serde_json::to_value(&linked).unwrap();
    assert_eq!(json_keys(&json), expected);
    assert_eq!(json["tickets_issued"], 130);
    assert_eq!(json["bank_cuts"], 1);
    assert_eq!(json["bank_refusals"], 2);
    assert_eq!(json["update_losses"], 0);
    for key in expected {
        assert!(json[key].is_u64(), "{key} must be a u64, not a bool");
    }
}

#[test]
fn image_transitions_hide_private_bank_words() {
    let select = ImageBankSelect {
        bank: 1,
        prepared: [0, 1],
        incarnation: [6001, 6002],
        folded: [0, 1],
        folds: 6003,
        ..bank_select()
    };
    let linked =
        ImageTransitions::from_cells(Some(select), Some(bank_control(10)), Some(bank_control(20)))
            .unwrap();
    let text = serde_json::to_value(&linked).unwrap().to_string();
    for private in ["6001", "6002", "6003"] {
        assert!(!text.contains(private), "{private} leaked: {text}");
    }
}

#[test]
fn image_transitions_refuse_invalid_controls() {
    let select = Some(bank_select());
    let good = Some(bank_control(10));
    // A watermark past the budget or a wrong limit fails closed.
    for bad in [
        bank_control(IMAGE_IDENTITY_TICKET_LIMIT + 1),
        bank_control(u64::MAX),
        ImageIdentityControl {
            limit: 0,
            ..bank_control(10)
        },
        ImageIdentityControl {
            limit: u64::MAX,
            ..bank_control(10)
        },
    ] {
        assert_eq!(
            ImageTransitions::from_cells(select, Some(bad), good),
            None,
            "bank A {bad:?} must refuse"
        );
        assert_eq!(
            ImageTransitions::from_cells(select, good, Some(bad)),
            None,
            "bank B {bad:?} must refuse"
        );
    }
}

#[test]
fn production_build_selects_loader_gate_behind_env_switch() {
    // Runtime read, not `include_str!` (round-7 depcheck rule:
    // data-includes of Rust-shaped files refuse as ambiguous).
    let source =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs"))
            .expect("read build script source");
    // Unset/0 = inactive default, 1 = production wiring, else refuse.
    assert!(
        source.contains("P11SCOPE_LOADER_GATE"),
        "build.rs selects no loader gate switch"
    );
    assert!(
        source.contains("cargo:rerun-if-env-changed=P11SCOPE_LOADER_GATE"),
        "the gate switch must invalidate the build cache"
    );
    assert!(
        source.contains("P11SCOPE_LOADER_GATE_ENABLED"),
        "the gate selection must be an emitted contract"
    );
}

#[test]
fn production_flavors_compile_gate_unit_with_define() {
    // Runtime read, not `include_str!` (round-7 depcheck rule).
    let source =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs"))
            .expect("read build script source");
    assert!(
        source.contains("\"loader_gate\""),
        "no flavor compiles the gate unit"
    );
    assert_eq!(
        source.matches("-DP11SCOPE_LOADER_GATE").count(),
        1,
        "exactly one production gate define"
    );
    assert!(
        source.contains("--cfg=p11scope_loader_gate"),
        "the Rust gate maps need their cfg"
    );
    // Quote-terminated: LOADER_GATE must not match LOADER_GATE_CTL.
    assert_eq!(
        source.matches("link-arg=--export=LOADER_GATE\"").count(),
        1,
        "the rows map must survive the native link"
    );
    assert_eq!(
        source
            .matches("link-arg=--export=LOADER_GATE_CTL\"")
            .count(),
        1,
        "the control map must survive the native link"
    );
    assert_eq!(
        source
            .matches("link-arg=--export=LOADER_GATE_ACK\"")
            .count(),
        1,
        "the acknowledgement map must survive the native link"
    );
    for unit in ["loader_gate.c", "loader_gate.h"] {
        assert!(
            source.contains(&format!("cargo:rerun-if-changed=crates/ebpf/native/{unit}")),
            "native {unit} edits must invalidate the build cache"
        );
    }
}

#[test]
fn legacy_slot_failure_reports_zero_with_gap_and_rest_exact() {
    // One STATS slot read fails; that slot reports zero as unknown with
    // a gap count, while the readable slot stays exact.
    let plan = exact_plan(vec![slot(0, "C_Sign"), slot(1, "C_Verify")]);
    let good = SlotStats {
        entered: 3,
        returned: 5,
        errors: 1,
        total_ns: 50,
        max_ns: 20,
        buckets: [0; LATENCY_BUCKETS],
    };
    let (reports, gaps) = collect_legacy_reports(
        &plan,
        |index| {
            if index == 0 { Err(()) } else { Ok(vec![good]) }
        },
        vec![(
            RvKey {
                slot: 1,
                _pad: 0,
                rv: 0,
            },
            5,
        )],
        |_| Ok(0),
    );
    assert_eq!(reports.len(), 2);
    assert_eq!((reports[0].calls, reports[0].errors), (0, 0));
    assert!(reports[0].rv_counts.is_empty());
    assert_eq!((reports[1].calls, reports[1].errors), (5, 1));
    assert_eq!(reports[1].rv_counts.get(&0), Some(&5));
    assert_eq!(gaps.unread_stats, 1);
    assert!(!gaps.rv_failed);
}

#[test]
fn legacy_rv_failure_keeps_readable_entries_with_gap() {
    // One RV entry read fails; readable RVs stay exact with an RV gap.
    let plan = exact_plan(vec![slot(0, "C_Sign")]);
    let stats = SlotStats {
        entered: 3,
        returned: 5,
        errors: 1,
        ..SlotStats::ZERO
    };
    let entries: Vec<Result<(RvKey, u64), ()>> = vec![
        Ok((
            RvKey {
                slot: 0,
                _pad: 0,
                rv: 0,
            },
            3,
        )),
        Err(()),
        Ok((
            RvKey {
                slot: 0,
                _pad: 0,
                rv: 1,
            },
            2,
        )),
    ];
    let (mut map, rv_failed) = collect_legacy_rvs(entries.clone());
    assert!(rv_failed);
    assert_eq!(map.get(&0).unwrap().get(&0), Some(&3));
    assert_eq!(map.get(&0).unwrap().get(&1), Some(&2));
    let (reports, gaps) = collect_legacy_reports(
        &plan,
        |_| Ok(vec![stats]),
        map.remove(&0)
            .unwrap()
            .into_iter()
            .map(|(rv, total)| {
                (
                    RvKey {
                        slot: 0,
                        _pad: 0,
                        rv,
                    },
                    total,
                )
            })
            .collect(),
        |_| Ok(0),
    );
    assert_eq!(reports[0].calls, 5);
    // The RV gap rides the composed collection gaps, not the STATS path.
    let (composed, composed_gaps) =
        compose_legacy_read(&plan, |_| Ok(vec![stats]), entries, |_| Ok(0));
    assert_eq!(composed[0].calls, 5);
    assert_eq!(composed[0].rv_counts.get(&0), Some(&3));
    assert_eq!(composed[0].rv_counts.get(&1), Some(&2));
    assert_eq!(composed_gaps.unread_stats, 0);
    assert!(
        composed_gaps.rv_failed,
        "the composed gaps must carry the RV failure"
    );
    assert_eq!(
        gaps,
        LegacySlotGaps {
            unread_stats: 0,
            rv_failed: false,
            unread_internal: 0,
            internal_absent: false,
        }
    );
}

#[test]
fn compose_legacy_read_combines_unread_stats_and_rv_failure() {
    // An unread STATS slot and a failed RV entry in one read ride the
    // same composed gaps: zero as unknown for the unread slot, exact
    // readable entries, and both gap facts set together.
    let plan = exact_plan(vec![slot(0, "C_Sign"), slot(1, "C_Verify")]);
    let stats = SlotStats {
        entered: 3,
        returned: 5,
        errors: 1,
        ..SlotStats::ZERO
    };
    let entries: Vec<Result<(RvKey, u64), ()>> = vec![
        Ok((
            RvKey {
                slot: 0,
                _pad: 0,
                rv: 0,
            },
            5,
        )),
        Err(()),
    ];
    let (reports, gaps) = compose_legacy_read(
        &plan,
        |index| {
            if index == 0 { Ok(vec![stats]) } else { Err(()) }
        },
        entries,
        |_| Ok(0),
    );
    assert_eq!(reports.len(), 2);
    assert_eq!((reports[0].calls, reports[0].errors), (5, 1));
    assert_eq!(reports[0].rv_counts.get(&0), Some(&5));
    assert_eq!(
        (reports[1].calls, reports[1].errors),
        (0, 0),
        "unread slot reports zero as unknown"
    );
    assert!(reports[1].rv_counts.is_empty());
    assert_eq!(gaps.unread_stats, 1);
    assert!(
        gaps.rv_failed,
        "the composed gaps must carry the RV failure"
    );
}

/// One library loaded, gone and loaded again (the owned program executed
/// another one) leaves the plan with two counter cells for one function.
/// The report lists the function once; unread cells are still counted each.
#[test]
fn legacy_read_lists_a_function_armed_twice_once() {
    let mut plan = exact_plan(vec![slot(0, "C_Sign")]);
    let again = plan.clone();
    plan.extend_exact(AttachPlan::from_slots(vec![])).unwrap();
    plan.extend_exact(again).unwrap();
    assert_eq!(plan.slots.len(), 2, "the retired cell and the fresh one");
    assert!(!plan.is_active(0) && plan.is_active(1));

    let cell = |calls: u64| SlotStats {
        entered: calls,
        returned: calls,
        ..SlotStats::ZERO
    };
    let entries: Vec<Result<(RvKey, u64), ()>> = [(0, 3), (1, 5)]
        .into_iter()
        .map(|(slot, total)| {
            Ok((
                RvKey {
                    slot,
                    _pad: 0,
                    rv: 0,
                },
                total,
            ))
        })
        .collect();
    let (reports, gaps) = compose_legacy_read(
        &plan,
        |index| Ok(vec![cell(if index == 0 { 3 } else { 5 })]),
        entries.clone(),
        |_| Ok(1),
    );
    assert_eq!(reports.len(), 1, "one function, one row: {reports:?}");
    assert_eq!(reports[0].names, ["C_Sign"]);
    assert_eq!(reports[0].calls, 8);
    assert_eq!(reports[0].rv_counts.get(&0), Some(&8));
    assert_eq!(reports[0].internal_calls, 2);
    assert_eq!(gaps, LegacySlotGaps::default());

    let (reports, gaps) =
        compose_legacy_read(&plan, |_| Err(()), entries, |_| Err(()));
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].calls, 0, "both cells unread");
    assert_eq!((gaps.unread_stats, gaps.unread_internal), (2, 2));
}

#[test]
fn compose_legacy_controls_marks_each_failed_cell_with_its_bit() {
    // Each failed control read sets exactly its own unknown bit and
    // contributes nothing; readable cells flow through, and a missing
    // map (Inventory flavors) contributes nothing without a gap bit.
    let owner = ThreadOwnerControl {
        poison: 4,
        admission_failures: 7,
        ..Default::default()
    };
    let cookie = ImageIdentityControl {
        unavailable: 3,
        ..Default::default()
    };
    let root = RootAffiliationControl {
        failure_flags: 9,
        ..Default::default()
    };
    let (control, unknown) =
        compose_legacy_controls(Ok(Some(owner)), Ok(Some(cookie)), Ok(Some(root)));
    assert_eq!(unknown, 0);
    assert_eq!(
        (
            control.owner_poison,
            control.owner_admission_failures,
            control.identity_unavailable,
            control.root_failures
        ),
        (4, 7, 3, 9),
        "readable control values flow through"
    );
    let (_, unknown) = compose_legacy_controls(Ok(None), Ok(None), Ok(None));
    assert_eq!(unknown, 0, "missing maps contribute no gap bit");
    for (name, owner, cookie, root, bit) in [
        (
            "owner",
            Err(()),
            Ok(Some(cookie)),
            Ok(Some(root)),
            LEGACY_UNKNOWN_OWNER,
        ),
        (
            "cookie",
            Ok(Some(owner)),
            Err(()),
            Ok(Some(root)),
            LEGACY_UNKNOWN_COOKIE,
        ),
        (
            "root",
            Ok(Some(owner)),
            Ok(Some(cookie)),
            Err(()),
            LEGACY_UNKNOWN_ROOT,
        ),
    ] {
        let (control, unknown) = compose_legacy_controls(owner, cookie, root);
        assert_eq!(unknown, bit, "{name} failure sets exactly its bit");
        assert_eq!(
            (
                control.owner_poison,
                control.owner_admission_failures,
                control.identity_unavailable,
                control.root_failures
            ),
            match name {
                "owner" => (0, 0, 3, 9),
                "cookie" => (4, 7, 0, 9),
                _ => (4, 7, 3, 0),
            },
            "{name} failure contributes nothing else"
        );
    }
    let (_, unknown) = compose_legacy_controls(Err(()), Err(()), Err(()));
    assert_eq!(
        unknown,
        LEGACY_UNKNOWN_OWNER | LEGACY_UNKNOWN_COOKIE | LEGACY_UNKNOWN_ROOT
    );
}

#[test]
fn legacy_slot_success_reports_exact_with_no_gap() {
    let plan = exact_plan(vec![slot(0, "C_Sign"), slot(1, "C_Verify")]);
    let stats = SlotStats {
        entered: 3,
        returned: 5,
        errors: 1,
        total_ns: 50,
        max_ns: 20,
        buckets: [0; LATENCY_BUCKETS],
    };
    let (reports, gaps) = collect_legacy_reports(
        &plan,
        |_| Ok(vec![stats]),
        vec![
            (
                RvKey {
                    slot: 0,
                    _pad: 0,
                    rv: 0,
                },
                5,
            ),
            (
                RvKey {
                    slot: 1,
                    _pad: 0,
                    rv: 0,
                },
                5,
            ),
        ],
        |index| Ok(u64::from(index) + 1),
    );
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert_eq!((report.calls, report.errors), (5, 1));
        assert_eq!(report.rv_counts.get(&0), Some(&5));
    }
    assert_eq!(reports[0].internal_calls, 1);
    assert_eq!(reports[1].internal_calls, 2);
    assert_eq!(
        gaps,
        LegacySlotGaps {
            unread_stats: 0,
            rv_failed: false,
            unread_internal: 0,
            internal_absent: false,
        }
    );
}

/// A failed per-slot INTERNAL read reports zero as unknown with a
/// typed gap, never as an exact zero: the readable slot stays
/// exact while the failed slot's row still carries its STATS.
#[test]
fn legacy_internal_failure_reports_zero_with_gap_and_rest_exact() {
    let plan = exact_plan(vec![slot(0, "C_Sign"), slot(1, "C_Verify")]);
    let stats = SlotStats {
        entered: 3,
        returned: 5,
        errors: 1,
        ..SlotStats::ZERO
    };
    let (reports, gaps) = collect_legacy_reports(
        &plan,
        |_| Ok(vec![stats]),
        Vec::new(),
        |index| {
            if index == 0 { Ok(7) } else { Err(()) }
        },
    );
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].internal_calls, 7, "readable slot stays exact");
    assert_eq!(reports[0].calls, 5);
    assert_eq!(reports[1].internal_calls, 0, "unknown reads zero");
    assert_eq!(reports[1].calls, 5, "STATS row still carried");
    assert_eq!(gaps.unread_internal, 1);
    assert_eq!(gaps.unread_stats, 0);
}

#[test]
fn legacy_rv_success_reports_exact_with_no_gap() {
    let entries: Vec<Result<(RvKey, u64), ()>> = vec![
        Ok((
            RvKey {
                slot: 0,
                _pad: 0,
                rv: 0,
            },
            3,
        )),
        Ok((
            RvKey {
                slot: 0,
                _pad: 0,
                rv: 1,
            },
            2,
        )),
    ];
    let (map, rv_failed) = collect_legacy_rvs(entries);
    assert!(!rv_failed);
    assert_eq!(map.get(&0).unwrap().get(&0), Some(&3));
    assert_eq!(map.get(&0).unwrap().get(&1), Some(&2));
}

#[test]
fn legacy_evidence_cell_failure_reports_unknown_with_gap() {
    // Every EVIDENCE and control cell reports 0 as unknown with its bit
    // when its read fails, while readable cells stay exact.
    for (cell, bit) in LEGACY_UNKNOWN_CELLS {
        let (value, unknown) = read_legacy_evidence_cell(Err(()), *bit);
        assert_eq!((value, unknown), (0, *bit), "{cell} must read unknown");
        let (value, unknown) = read_legacy_evidence_cell(Ok(7), *bit);
        assert_eq!((value, unknown), (7, 0), "{cell} readable stays exact");
    }
}

#[test]
fn ring_loss_projection_fails_only_on_an_unread_ring_cell() {
    // One row per cell: an unread unrelated cell leaves the exact ring
    // loss intact, while an unread ring cell fails with the typed bits
    // even when a stale value sits beside them.
    for (cell, bit) in LEGACY_UNKNOWN_CELLS {
        let evidence = KernelEvidence {
            ring_loss: 7,
            unknown_cells: *bit,
            ..KernelEvidence::default()
        };
        if *bit == LEGACY_UNKNOWN_RING_LOSS {
            assert_eq!(
                ring_loss_from_evidence(&evidence),
                Err(*bit),
                "{cell} unread must fail with its typed bits"
            );
        } else {
            assert_eq!(
                ring_loss_from_evidence(&evidence),
                Ok(7),
                "{cell} unread must leave exact loss intact"
            );
        }
    }
    assert_eq!(
        ring_loss_from_evidence(&KernelEvidence {
            ring_loss: 7,
            ..KernelEvidence::default()
        }),
        Ok(7)
    );
    assert_eq!(
        ring_loss_from_evidence(&KernelEvidence::default()),
        Ok(0),
        "a clean zero read stays exact zero"
    );
    assert_eq!(
        ring_loss_from_evidence(&KernelEvidence {
            unknown_cells: LEGACY_UNKNOWN_ALL,
            ..KernelEvidence::default()
        }),
        Err(LEGACY_UNKNOWN_ALL),
        "every cell unknown fails with every bit"
    );
}

fn assert_lost_events_gaps_routing(source: &str) -> Result<(), String> {
    let body = source
        .split_once("pub fn lost_events(session: &Session) -> Result<u64> {")
        .ok_or("missing lost_events")?
        .1
        .split_once("\n}\n")
        .ok_or("missing lost_events end")?
        .0;
    if body.contains("kernel_evidence(session)?.ring_loss") {
        return Err("lost_events must not take the strict ring projection".into());
    }
    for marker in [
        "kernel_evidence_with_gaps(session)?",
        "ring_loss_from_evidence(&evidence)",
    ] {
        if !body.contains(marker) {
            return Err(format!("lost_events must route through {marker}"));
        }
    }
    Ok(())
}

#[test]
fn lost_events_reads_through_the_gaps_variant() {
    // Wiring pin with mutation controls: the loss count must come from
    // the per-cell gaps read, never the strict abort-on-any-cell read.
    // (A live Session cannot fail one map cell on demand, so behavior
    // below this routing is pinned through the pure projection above
    // and the injectable loss report in run.rs.)
    let source = crate::test_support::split_sources::read("src/metrics.rs");
    assert_lost_events_gaps_routing(source).unwrap();
    for (original, replacement, role) in [
        (
            "kernel_evidence_with_gaps(session)?",
            "kernel_evidence(session)?",
            "kernel_evidence_with_gaps(session)?",
        ),
        (
            "ring_loss_from_evidence(&evidence)",
            "Ok(evidence.ring_loss)",
            "ring_loss_from_evidence(&evidence)",
        ),
        (
            "ring_loss_from_evidence(&evidence)",
            "kernel_evidence(session)?.ring_loss",
            "strict ring projection",
        ),
        (
            "kernel_evidence_with_gaps(session)?",
            "kernel_evidence_with_gaps(session).unwrap_or_default()",
            "kernel_evidence_with_gaps(session)?",
        ),
    ] {
        let mutant = source.replacen(original, replacement, 1);
        assert_ne!(mutant, source, "{role} mutation changes production source");
        let error = assert_lost_events_gaps_routing(&mutant).unwrap_err();
        assert!(error.contains(role), "{role}: {error}");
    }
}
