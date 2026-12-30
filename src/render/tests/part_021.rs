// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// Every gap cause and every published skip reason.

/// A capture with nothing wrong names no cause; with every gate tripped,
/// each counter files its own cause in its own class.
#[test]
fn every_gap_counter_files_its_cause_in_its_class() {
    for include_selection in [false, true] {
        let mut ev = evidence();
        ev.facts.counts_only = !include_selection;
        let classes = ev.gap_classes();
        assert!(classes.observation.causes.is_empty(), "{classes:?}");
        assert!(classes.attribution.causes.is_empty(), "{classes:?}");
        assert!(classes.semantics.causes.is_empty(), "{classes:?}");
        assert_eq!(classes.observation.status, "exact");
        assert_eq!(classes.attribution.status, "attested");
        assert_eq!(classes.semantics.status, "complete");
    }

    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.slots = 0;
    ev.discovery.scan_unavailable = Some("boom".into());
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "m".into(),
        reason: "r".into(),
    });
    ev.attach_failures.push("f".into());
    ev.kept_hooks.push("k".into());
    ev.skipped.push(SkippedOut {
        name: "d".into(),
        reason: "not null".into(),
    });
    ev.in_flight_at_end = 1;
    ev.surfaces.push(crate::plan::SurfaceSummary {
        source: "s".into(),
        walk: "partial".into(),
        acquisition: "ok".into(),
        functions: 1,
    });
    ev.vendor_interfaces = 1;
    ev.interface_list = "error: boom".into();
    ev.event_loss = 1;
    ev.coverage_retired_slots = 1;
    ev.start_insert_failures = 1;
    ev.unmatched_returns = 1;
    ev.rv_update_failures = 1;
    ev.cgroup_scope_failures = 1;
    ev.abi_refusals = 1;
    ev.malformed_records = 1;
    ev.provider_changed = true;
    ev.kernel_control.capture_halted = true;
    ev.pid_namespace = crate::pidns::PidNamespaceEvidence {
        observer: "nested",
        kernel_pids: "initial",
        proc_pids: "foreign",
    };
    ev.unprotected_live_windows = 1;
    ev.discovery_ring_loss = 1;
    for ring in [
        &mut ev.ring_accounting.discovery,
        &mut ev.ring_accounting.events,
    ] {
        *ring = Some(RingAccountEvidence {
            produced: 0,
            consumed: 0,
            dropped: 0,
            still_queued: None,
            unexplained: Some(1),
        });
    }
    ev.discovery_state_failures = 1;
    ev.discovery_read_failures = 1;
    ev.discovery_truncated = 1;
    ev.task_uprobe_link_losses = 1;
    ev.pause_partial = 1;
    ev.pause_unavailable = 1;
    ev.loader_discovery.state_read_failures = 1;
    ev.scheduling.terminal_drain_truncated = true;
    ev.stdout_data_sink = true;
    ev.scheduling.sink_dropped_bytes = 1;
    ev.trace_truncated = true;
    ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 1);
    ev.interface_selection.selection_truncated = true;
    ev.multi_rebuild_gaps = 1;
    ev.semantic_unverified_slots = 5;
    ev.aliased.push(vec!["x".into()]);
    ev.discovery.module_ambiguous = 1;
    ev.module_unresolved_slots = 1;
    ev.unregistered_mechanisms = 1;
    ev.unpublished_mechanisms = 1;
    ev.discovery.conflicts = 1;
    ev.discovery.uncorroborated = 1;
    ev.interface_selection.tuples.push(selection_tuple(
        0,
        false,
        SelectionAuthority::SelectionCountOnly,
    ));
    ev.semantic_capture_failures = 1;
    ev.template_tail_failures = 1;
    ev.process_tracking_failures = 1;
    ev.process_tracking_evictions = 1;
    ev.state_reconciliations = 1;
    ev.session_cancel_ambiguities = 1;
    ev.session_cancel_unknown_flags = 1;
    ev.operation_state_imports = 1;
    ev.auth_state_ambiguities = 1;
    ev.async_target_failures = 1;
    ev.async_orphans = 1;
    ev.async_duplicates = 1;
    ev.async_evictions = 1;
    ev.fork_state_ambiguities = 1;
    ev.semantic_state_drops = 1;
    ev.mechanism_id_overflow = 1;
    ev.semantic_history_drops = 1;
    ev.pending_at_end = 1;
    ev.templates_truncated = true;
    ev.shape_decode_total_failures = 1;

    let classes = ev.gap_classes();
    assert_eq!(
        classes.observation.causes,
        [
            "discovery",
            "slots",
            "scan_unavailable",
            "modules_skipped",
            "attach_failures",
            "kept_hooks",
            "skipped",
            "in_flight_at_end",
            "surfaces",
            "vendor_interfaces",
            "interface_list",
            "event_loss",
            "coverage_retired_slots",
            "start_insert_failures",
            "unmatched_returns",
            "rv_update_failures",
            "cgroup_scope_failures",
            "abi_refusals",
            "malformed_records",
            "provider_changed",
            "kernel_control",
            "pid_namespace",
            "proc_namespace_mismatch",
            "unprotected_live_windows",
            "discovery_ring_loss",
            "discovery_ring_unexplained",
            "events_ring_unexplained",
            "discovery_state_failures",
            "discovery_read_failures",
            "discovery_truncated",
            "task_uprobe_link_losses",
            "pause_partial",
            "pause_unavailable",
            "loader_discovery",
            "scheduling.terminal_drain_truncated",
            "scheduling.sink_dropped_bytes",
            "trace_truncated",
            "pid_descendant_gaps",
            "interface_selection",
            "multi_rebuild_gaps",
        ]
    );
    assert_eq!(
        classes.attribution.causes,
        [
            "semantic_unverified_slots",
            "aliased",
            "module_ambiguous",
            "module_unresolved_slots",
            "unregistered_mechanisms",
            "unpublished_mechanisms",
            "discovery_conflicts",
            "discovery_uncorroborated",
            "interface_selection.selection_count_only",
        ]
    );
    assert_eq!(
        classes.semantics.causes,
        [
            "semantic_capture_failures",
            "template_tail_failures",
            "process_tracking_failures",
            "process_tracking_evictions",
            "state_reconciliations",
            "session_cancel_ambiguities",
            "session_cancel_unknown_flags",
            "operation_state_imports",
            "auth_state_ambiguities",
            "async_target_failures",
            "async_orphans",
            "async_duplicates",
            "async_evictions",
            "fork_state_ambiguities",
            "semantic_state_drops",
            "mechanism_id_overflow",
            "semantic_history_drops",
            "pending_at_end",
            "templates_truncated",
            "shape_decode_total_failures",
        ]
    );
    assert_eq!(classes.observation.status, "lossy");
    assert_eq!(classes.attribution.status, "withheld");
    assert_eq!(classes.semantics.status, "degraded");
    assert_eq!(classes.open_calls, 1);
}

/// Every internal skip publishes the reason named here, only a function row
/// keeps a caller-supplied name, and what these rows and the handoff seals
/// publish is the v3 schema's closed enum, no more and no less.
#[test]
fn every_internal_skip_publishes_a_documented_reason() {
    use crate::discovery::engine::{WORK_INTERVAL_GAP_REASON, WORK_INTERVAL_GAP_SUBJECT};
    use crate::discovery::exit_rescan::{EXIT_RESCAN_REASON, EXIT_RESCAN_UNPROVEN_REASON};
    use crate::discovery::loader::{LOADER_CAPACITY_EXHAUSTED_REASON, LOADER_CHILD_RESERVE_REASON};
    use crate::discovery::scan::WORK_CEILING_REASON;

    const PRIVATE: &str = "/opt/secret/provider.so";
    const TICK: &str = "tick deep-scan quantum exhausted; the tick's remaining views were deferred \
                        to the next tick";

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/schema/observed-profile-v3.schema.json"
    );
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let names = |pointer: &str| -> Vec<String> {
        schema
            .pointer(pointer)
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| panic!("the schema lacks {pointer}"))
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect()
    };
    let allowed = names("/properties/evidence/properties/skipped/items/properties/reason/enum");
    assert_eq!(
        names("/properties/evidence/properties/verdict_detail/enum"),
        [
            VERDICT_CLEAN_PROVEN,
            VERDICT_CLEAN_BUT_UNPROVEN,
            VERDICT_ATTRIBUTION_ONLY,
            VERDICT_CONCRETE_GAP,
        ]
    );

    let mut rows: Vec<(&str, String, &str)> = Vec::new();
    let mut row = |subject, reason: &str, public| rows.push((subject, reason.to_owned(), public));

    // Product limits.
    for limit in ["512", "0"] {
        row(
            "process view",
            &format!(
                "capture process-view capacity {limit} was exhausted; remaining generations were \
                 not scanned"
            ),
            PROCESS_VIEW_CAPACITY_EXHAUSTED,
        );
    }
    for subject in ["live loader arming", "owned initial-set discovery"] {
        row(
            subject,
            LOADER_CAPACITY_EXHAUSTED_REASON,
            LOADER_CONTEXT_CAPACITY_EXHAUSTED,
        );
    }
    row(
        "live loader arming",
        LOADER_CHILD_RESERVE_REASON,
        LOADER_CONTEXT_CHILD_RESERVE,
    );
    row(
        "live loader memory discovery",
        LOADER_SCAN_LEDGER_EXCEEDED,
        LOADER_SCAN_LEDGER_EXCEEDED,
    );
    row(
        "post-arm provider discovery",
        LOADER_ARM_LEDGER_FULL,
        LOADER_ARM_LEDGER_FULL,
    );
    row(
        WORK_INTERVAL_GAP_SUBJECT,
        WORK_INTERVAL_GAP_REASON,
        DISCOVERY_WORK_CEILING_DEFERRED,
    );
    for (subject, reason) in [
        (
            "system",
            "8 processes in scope; discovery selected 3 for deep scanning by provider rarity \
             (limit 2); unselected processes may contain undiscovered providers",
        ),
        (
            "pid 9",
            "8 processes in scope; live discovery selected 1 new candidate for deep scanning by \
             provider rarity (limit 2)",
        ),
        (
            "pid 9",
            "8 processes in scope; live discovery selected 2 new candidates for deep scanning by \
             provider rarity (limit 2)",
        ),
        (
            "system",
            "8 processes in scope; live discovery deferred 5 unscanned processes to the periodic \
             reconciliation sweep (limit 2)",
        ),
    ] {
        row(subject, reason, DEEP_SCAN_SELECTION_CAPPED);
    }
    for reason in [
        "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
        "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick",
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "1 new process pending; tick admitted 0 for deep scanning (tick limit 64)",
    ] {
        row("live discovery tick", reason, TICK);
    }
    // Only digit counts normalize out: anything else around the newcomer
    // sentence is not that limit.
    for reason in [
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64) ",
        " 3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "three new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "3 new processes pending; tick admitted two for deep scanning (tick limit 64)",
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit many)",
        "3 new processes pending; tick admitted 2 for deep scanning",
    ] {
        row("live discovery tick", reason, DISCOVERY_UNAVAILABLE);
    }
    row(
        "live discovery tick",
        "new processes pending beyond the tick admission limit; deferred to the next tick",
        "tick admission window exhausted; pending new processes were deferred to the next tick",
    );

    // Dropped passes and held-back processes.
    for reason in [
        "pass 4 dropped: physical identity is ambiguous for object 9",
        "pass 5 dropped: no function table was found in its file-backed data",
    ] {
        row("live inventory pass", reason, DISCOVERY_UNAVAILABLE);
    }
    row(
        "live process admission",
        "a process whose data broke the inventory pass is held back from admission and retried \
         later",
        DISCOVERY_UNAVAILABLE,
    );

    // Processes that exited or changed while they were read.
    for (subject, reason) in [
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links \
             were unchanged",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory \
             preflight",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement \
             preflight",
        ),
        (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement \
             deferred",
        ),
        (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
        ),
        (
            "process view",
            "a process in scope could not be retained or scanned before it changed; a provider \
             only that generation mapped was never discovered",
        ),
    ] {
        row(subject, reason, MID_FLIGHT_REASON);
    }
    row(
        "/proc/4242/mem",
        &format!("{EXIT_RESCAN_REASON}; 3 calls, 1 unscanned"),
        EXIT_RESCAN_PUBLIC_REASON,
    );
    row(
        "/proc/4242/mem",
        EXIT_RESCAN_UNPROVEN_REASON,
        EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
    );

    // Text matches, whatever subject filed them.
    row("scope", WORK_CEILING_REASON, SCAN_BUDGET_REASON);
    row(
        "scope",
        &format!("refused for pid 9: {WORK_CEILING_REASON}"),
        SCAN_BUDGET_REASON,
    );
    row(
        "live export hook",
        "a refreshed provider had no unique attached loader context",
        LOADER_CONTEXT_REASON,
    );
    row(
        "live manifest getter hook",
        "a manifest getter's process had no unique attached loader context",
        LOADER_CONTEXT_REASON,
    );
    row(
        "physical static probe gap",
        "an actual static detach opened a physical coverage interval whose final exact pairs or \
         clock remain incomplete",
        STATIC_GAP_INCOMPLETE,
    );
    row(
        "physical static probe gap",
        "static probes detached and final exact pairs reattached; the physical coverage interval \
         remains in history",
        STATIC_GAP_RECOVERED,
    );
    for (reason, public) in [
        (
            crate::discovery::identity::NO_ANSWER,
            SHARED_OVERLAY_UNCERTAINTY,
        ),
        (
            "physical identity is ambiguous for object 9",
            PHYSICAL_IDENTITY_AMBIGUITY,
        ),
        (
            "no function table was found in its file-backed data",
            TABLE_UNAVAILABLE,
        ),
        (
            crate::discovery::scan::MAPPINGS_KEPT_CHANGING_REASON,
            MAPPINGS_KEPT_CHANGING,
        ),
        (LOADER_HOOK_UNSET_REASON, LOADER_HOOK_UNSET_REASON),
        (LOADER_ON_OVERLAY_REASON, LOADER_ON_OVERLAY_REASON),
        (crate::discovery::scan::MAPPING_CHANGED_REASON, DISCOVERY_UNAVAILABLE),
        (
            "manifest object unavailable: cannot open the file now (os error 13)",
            MANIFEST_OBJECT_UNAVAILABLE,
        ),
        (
            "prearm object unavailable: the pre-arm file locator no longer resolves",
            PREARM_OBJECT_UNAVAILABLE,
        ),
        (
            "discovery transport unavailable: dequeue failed after 2 records",
            DISCOVERY_TRANSPORT_UNAVAILABLE,
        ),
        (
            "some unclassified failure (os error 5)",
            DISCOVERY_UNAVAILABLE,
        ),
        ("", DISCOVERY_UNAVAILABLE),
    ] {
        row(PRIVATE, reason, public);
    }
    row(
        "live discovery transport",
        "a transport failure lost 3 records",
        DISCOVERY_TRANSPORT_UNAVAILABLE,
    );

    // Subjects with their own closed vocabulary: each reason passes
    // through, anything else under the subject is the generic reason.
    for (subject, reasons) in [
        (
            RUN_TREE_SUBJECT,
            &[
                RUN_TREE_SURVIVORS,
                RUN_TREE_DEGRADED,
                RUN_TREE_MEMBERSHIP_UNKNOWN,
            ][..],
        ),
        (
            COVERAGE_RETIRED_SUBJECT,
            &[
                COVERAGE_RETIRED_REASON,
                REWRITTEN_FILE_REASON,
                REWRITTEN_FILE_PAUSE_REASON,
                REWRITTEN_FILE_LEFT_REASON,
                UNREAD_FILE_REASON,
                SECOND_COPY_REASON,
            ],
        ),
        (
            PAUSE_SKIP_SUBJECT,
            &[
                PAUSE_ARM_FAILED_REASON,
                PAUSE_RELEASE_UNPROVEN_REASON,
                PAUSE_STOP_DOUBT_SEEN_REASON,
                PAUSE_STOP_DOUBT_UNREAD_REASON,
                PAUSE_STOP_DOUBT_HOOKS_REASON,
                PAUSE_STOP_DOUBT_REMOVAL_REASON,
                PAUSE_STOP_DOUBT_KEY_REASON,
                PAUSE_STOP_DOUBT_ARM_REASON,
            ],
        ),
        (MEMBER_STOP_SKIP_SUBJECT, &[MEMBER_STOP_UNAVAILABLE_REASON]),
        (
            LEARNED_SKIP_SUBJECT,
            &[
                LEARNED_FIRST_RUN_REASON,
                LEARNED_OVERFLOW_REASON,
                LEARNED_CAP_REASON,
                LEARNED_TABLE_CAP_REASON,
                LEARNED_TABLE_UNBOUND_REASON,
                LEARNED_TABLE_LATE_REASON,
                LEARNED_TABLE_FILE_ONLY_REASON,
                LEARNED_TABLE_SEARCH_ENDED_REASON,
                LEARNED_TABLE_TOO_MANY_REASON,
                LEARNED_TABLE_CUT_SHORT_REASON,
                LEARNED_UNAVAILABLE_REASON,
                LEARNED_REPLACED_DELETED_REASON,
                LEARNED_UNNAMED_FILE_REASON,
                LEARNED_DISABLED_REASON,
                LEARNED_MOUNT_NAMESPACE_REASON,
                LEARNED_UNMARKED_REASON,
                LEARNED_UNJOINED_REASON,
                LEARNED_NOTE_AMBIGUOUS_REASON,
                LEARNED_NOTE_UNPINNED_REASON,
                LEARNED_PROOF_PAST_RETENTION_REASON,
                LEARNED_PROOF_SCATTERED_REASON,
                LEARNED_PROOF_WITNESS_REASON,
                LEARNED_PROOF_REFUSED_REASON,
                LEARNED_PROOF_BUDGET_REASON,
            ],
        ),
        (METRICS_SHORT_LIVED_SUBJECT, &[METRICS_SHORT_LIVED_REASON]),
        (CAPTURE_START_SUBJECT, &[STOPPED_BEFORE_ATTACH_REASON]),
    ] {
        for reason in reasons {
            row(subject, reason, reason);
        }
        row(
            subject,
            "anything else: /opt/secret/provider.so (os error 13)",
            DISCOVERY_UNAVAILABLE,
        );
    }

    // Another file under a known number: the row says why, without its path.
    use p11scope_providers::FileRefusal;
    for refusal in [
        FileRefusal::NotProven,
        FileRefusal::OtherFile,
        FileRefusal::ThirdFile,
        FileRefusal::Forged,
        FileRefusal::OpenForWriting,
        FileRefusal::StillChanging,
    ] {
        row(PRIVATE, refusal.text(), refusal.text());
        row("pid 9", &format!("{PRIVATE}: {}", refusal.text()), refusal.text());
    }

    // Function rows keep the function name and nothing else.
    row("C_Sign", "null pointer", NULL_POINTER_REASON);
    row(
        "C_Sign",
        "cannot open /opt/secret (os error 13)",
        ENTRY_UNAVAILABLE,
    );
    row(
        crate::plan::UNKNOWN_FUNCTION_NAME,
        "null pointer",
        NULL_POINTER_REASON,
    );

    // The run files these itself, as they are.
    let mut published: std::collections::BTreeSet<String> = crate::run::HANDOFF_REASONS
        .iter()
        .chain([&LIST_NOT_SEEN_REASON])
        .map(|reason| (*reason).to_owned())
        .collect();
    for (subject, reason, public) in rows {
        let out = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.clone(),
        });
        assert_eq!(out.reason, public, "({subject:?}, {reason:?})");
        published.insert(out.reason.clone());
        assert!(
            !out.name.contains("/opt/") && !out.name.contains("/proc/"),
            "({subject:?}, {reason:?}) published the name {:?}",
            out.name
        );
    }
    // The programs without a hook on the loader: the row keeps the number, and
    // the report writes it beside a reason of the list.
    for (subject, reason) in p11scope_unseen::last_look_rows(2, 3, 4) {
        let out = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.clone(),
        });
        assert_eq!(out.reason, reason);
        let written = serde_json::to_value(&out).unwrap();
        assert!(written["programs"].as_u64() > Some(1), "{written}");
        published.insert(written["reason"].as_str().unwrap().to_owned());
    }
    let allowed: std::collections::BTreeSet<String> = allowed.into_iter().collect();
    let unnamed: Vec<_> = published.difference(&allowed).collect();
    assert!(
        unnamed.is_empty(),
        "published, not in the schema: {unnamed:?}"
    );
    let unproduced: Vec<_> = allowed.difference(&published).collect();
    assert!(
        unproduced.is_empty(),
        "in the schema, never published: {unproduced:?}"
    );
}
