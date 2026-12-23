
/// Item 1: exited callers WITH attributed calls fold into the exact
/// per-module departed aggregate instead of holding caller slots: 5000
/// lifetime callers (past the 4096 budget) retire with zero refusals,
/// exact totals, a flat retained census, and gaps that keep naming the
/// folded callers.
#[test]
fn demotion_retirement_round5_lifetime_callers_with_calls_fold_past_the_budget() {
    // The metadata worker slot is process-global: serialize with the
    // stop twins so neither side observes an unavailable lane.
    let _serial = crate::caller_metadata::runtime::job::test_support::worker_lock();
    const LIFETIME: usize = 5000;
    const BATCH: usize = 16;
    const ENTRIES: [u64; 4] = [0, 1, 5, 100];
    let mut scene = Scene::placed();
    scene
        .native
        .scene
        .coordinator
        .enable_caller_metadata(1)
        .unwrap();
    let live_caller = scene.caller;
    let live_edges = scene.native.scene.coordinator.registry.edge_count();
    let charges_before = scene
        .native
        .scene
        .coordinator
        .registry
        .semantic_resource_snapshot();
    let mut expected_entries = 0u64;
    let mut expected_with_calls = 0u64;
    let mut rounds = 0u64;
    for base in (0..LIFETIME).step_by(BATCH) {
        // Small clocks like the other multi-round scenes: rows,
        // anchors and catalogs stay mutually fresh.
        let at = 2000 + rounds * 10;
        rounds += 1;
        let width = BATCH.min(LIFETIME - base);
        let mut members = Vec::new();
        let mut ids = Vec::new();
        for offset in 0..width {
            let index = base + offset;
            let pid = 50_000 + index as u32;
            // Match the catalog generation the members catalog claims
            // for every member (like pid 7's own spawn).
            let start = 500;
            let ticket = 100_000 + index as u64;
            let entries = ENTRIES[index % ENTRIES.len()];
            expected_entries = expected_entries.saturating_add(entries);
            if entries > 0 {
                expected_with_calls += 1;
            }
            scene.native.scene.source.spawn(pid, start);
            let id = scene
                .native
                .scene
                .coordinator
                .adapter
                .admit(pid, ImageAuthority::ScanPinned, at)
                .expect("a churn caller is never refused while folds recycle slots");
            ids.push(id);
            scene.native.scene.project_paths(pid, &[&scene.a], at);
            scene.native.scene.coordinator.commit_batch(false).unwrap();
            scene.native.answer(pid, start, ticket);
            // Rows must postdate admission (like round-2's t0=100 past
            // admit 80): a row predating admission never binds.
            let mut row = scene.native.row(ticket, 1, pid, at + 1, 0);
            row.entry_count = entries;
            scene.native.witness(vec![row]);
            members.push((pid, id, ticket));
            scene.native.scene.coordinator.registry.record_gap(
                crate::discovery::caller_registry::RegistryGap {
                    caller: Some(id),
                    module: None,
                    pid: Some(pid),
                    subject: "test fold gap".into(),
                    reason: "names a caller the fold retires".into(),
                    budget: None,
                    units: None,
                },
            );
        }
        scene.apply(members_catalog(&scene, &members, true, at + 2), at + 2);
        // Recovery arming needs repeated reconciliation (bounded
        // service per round); mirror the round-2 quiet pattern.
        round2_quiet_ownership(&mut scene);
        for (k, &(_, id, _)) in members.iter().enumerate() {
            assert!(
                scene
                    .native
                    .scene
                    .coordinator
                    .registry
                    .edges_of(id)
                    .next()
                    .is_some(),
                "batch caller {id:?} holds a mapping edge before it exits"
            );
            assert_eq!(
                edge_count(&scene.native, id, "a.so"),
                ENTRIES[(base + k) % ENTRIES.len()],
                "batch caller {id:?} places its staged absolute"
            );
        }
        scene
            .native
            .scene
            .coordinator
            .synchronize_caller_metadata(at + 3);
        let frame = scene.native.scene.coordinator.metadata_frame();
        for id in &ids {
            assert!(
                frame.contains(*id),
                "live batch caller {id:?} has a metadata row"
            );
        }
        assert_eq!(
            frame.summary.budget_refusals, 0,
            "no batch caller is refused metadata storage"
        );
        for (pid, _, _) in &members {
            scene.native.scene.source.kill(*pid);
        }
        scene.native.scene.coordinator.observe_empty_pass(
            &mut UnavailableImageGuard,
            &mut scene.native.cookies,
            "test batch exit",
            at + 4,
        );
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        scene.native.scene.coordinator.note_rendered_callers(&ids);
        assert_eq!(
            scene
                .native
                .scene
                .coordinator
                .retire_rendered_callers(at + 5, None)
                .retired,
            width as u64,
            "every proven-exited batch caller retires"
        );
        // The retained census plateaus: only the never-exiting scene
        // caller and its edges stay; churn leaves no slot behind.
        assert_eq!(
            scene.native.scene.coordinator.adapter().len(),
            1,
            "only the live scene caller stays admitted"
        );
        assert_eq!(
            scene.native.scene.coordinator.registry.edge_count(),
            live_edges,
            "only the live scene caller's edges stay"
        );
        let frame = scene.native.scene.coordinator.metadata_frame();
        for id in &ids {
            assert!(
                scene.native.scene.coordinator.adapter.record(*id).is_none(),
                "folded caller {id:?} holds no adapter row"
            );
            assert!(
                !frame.contains(*id),
                "folded caller {id:?} holds no metadata row"
            );
        }
    }
    let coordinator = &scene.native.scene.coordinator;
    assert_eq!(
        coordinator.retired_callers(),
        LIFETIME as u64,
        "every lifetime caller folded exactly once"
    );
    assert_eq!(
        coordinator.adapter().admit_refused() + coordinator.registry.callers_refused(),
        0,
        "no lifetime caller was refused a caller slot"
    );
    assert_eq!(
        coordinator.metadata_frame().summary.budget_refusals,
        0,
        "no lifetime caller was refused metadata storage"
    );
    // Four setup gaps exist beside the batch gaps (the placed row
    // predating admission, the empty-pass notice, two early ambiguous
    // endpoints); the batch gaps are counted by subject.
    assert_eq!(
        coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "test fold gap")
            .count(),
        LIFETIME,
        "every batch gap is retained"
    );
    // Gaps keep naming the folded callers by label; the rows are gone
    // but the evidence still resolves through the stream and the
    // departed aggregate.
    for gap in coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "test fold gap")
    {
        assert!(
            gap.caller
                .is_some_and(|caller| coordinator.adapter.record(caller).is_none()),
            "a retained gap names its folded caller"
        );
    }
    let charges_after = coordinator.registry.semantic_resource_snapshot();
    assert_eq!(
        charges_after.charged_bytes, charges_before.charged_bytes,
        "folds without semantic state charge nothing"
    );
    assert!(
        charges_after.peak_charged_bytes < charges_before.charged_bytes + 65_536,
        "peak stays transient (per-batch staging, never per-lifetime growth)"
    );
    let document = crate::inventory::render_json(coordinator, "test", 0, rounds * 10_000, rounds);
    assert_eq!(
        document["budgets"]["callers"]["retired"], LIFETIME as u64,
        "the report counts every folded caller"
    );
    assert_eq!(
        document["budgets"]["callers"]["retired_with_calls"], expected_with_calls,
        "the report counts the folded callers that carried calls"
    );
    // Two edges per caller (the counted a.so edge plus the watched
    // b.so catalog edge): both fold.
    assert_eq!(
        document["budgets"]["edges"]["folded"],
        2 * LIFETIME as u64,
        "the report counts every folded edge"
    );
    assert_eq!(
        document["budgets"]["edges"]["folded_entries"], expected_entries,
        "the report counts every folded entry"
    );
    // The logical total is folded entries plus the live scene
    // caller's own edge (the only row left in `edges[]`).
    let live_entries: u64 = document["edges"]
        .as_array()
        .expect("edges array")
        .iter()
        .map(|edge| edge["entries"]["count"].as_u64().expect("count"))
        .sum();
    assert_eq!(live_entries, 5, "the live scene caller keeps its 5");
    assert_eq!(
        document["layer_totals"]["logical_entries"]
            .as_u64()
            .expect("total"),
        expected_entries + live_entries,
        "folded entries stay in the logical total"
    );
    assert_eq!(
        document["layer_totals"]["forwarding_entries"], 0,
        "no forwarding layer observed these calls"
    );
    // Past the 4096-per-module identity bound the aggregate saturates
    // honestly: first rows named, the rest counted as dropped.
    for leaf in ["a.so", "b.so"] {
        let module = document["modules"]
            .as_array()
            .expect("modules array")
            .iter()
            .find(|module| {
                module["paths"].as_array().is_some_and(|paths| {
                    paths
                        .iter()
                        .any(|path| path.as_str().is_some_and(|path| path.ends_with(leaf)))
                })
            })
            .unwrap_or_else(|| panic!("the {leaf} module renders"));
        assert_eq!(module["departed_use"]["callers"], LIFETIME as u64);
        assert_eq!(module["departed_use"]["edges"], LIFETIME as u64);
        assert_eq!(
            module["departed_use"]["identities"]
                .as_array()
                .expect("identity rows")
                .len(),
            4096
        );
        assert_eq!(module["departed_use"]["identities_saturated"], true);
        assert_eq!(
            module["departed_use"]["identities_dropped"],
            LIFETIME as u64 - 4096
        );
    }
    assert_eq!(
        document["budgets"]["departed_use"]["identities_dropped"],
        2 * (LIFETIME as u64 - 4096)
    );
    // The never-exiting scene caller keeps its live row and edge: the
    // fold only retires proven-ended callers.
    let live = coordinator
        .adapter
        .record(live_caller)
        .expect("the live scene caller stays admitted");
    assert_eq!(live.lifecycle, CallerLifecycle::Mapped);
    assert!(
        coordinator.registry.edges_of(live_caller).next().is_some(),
        "the live scene caller keeps its edge"
    );
}

/// Item 1: a folded edge's counts, function/rv breakdown and identity
/// survive in the departed aggregate row-for-row: the module's
/// `departed_use` carries exactly what the edge showed before the fold.
#[test]
fn demotion_retirement_round5_folded_edge_semantics_stay_exact() {
    use crate::semantics_edge::SemanticCall;
    use p11scope_ebpf_common::capture;
    use pkcs11_types::CkRv;
    const MECH_SIGN: u64 = 0x0d;
    const MECH_DIGEST: u64 = 0x250;
    fn init(function: &str, session: u64, mechanism: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            session,
            mechanism,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }
    fn op(function: &str, session: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            session,
            capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let coordinator = &mut scene.native.scene.coordinator;
    let module_key = {
        let edge = coordinator
            .registry
            .edges_of(caller)
            .next()
            .expect("the shared scene stages one edge");
        coordinator
            .registry
            .module(edge.module)
            .expect("the edge module is retained")
            .key
            .clone()
    };
    // One completed sign, one failed digest, one still-live operation.
    coordinator.registry_mut().observe_semantic(
        caller,
        &module_key,
        init("C_SignInit", 7, MECH_SIGN, 300),
    );
    coordinator
        .registry_mut()
        .observe_semantic(caller, &module_key, op("C_Sign", 7, 310));
    coordinator.registry_mut().observe_semantic(
        caller,
        &module_key,
        init("C_DigestInit", 9, MECH_DIGEST, 320),
    );
    let mut failing = op("C_Digest", 9, 330);
    failing.rv = CkRv::GENERAL_ERROR.0;
    coordinator
        .registry_mut()
        .observe_semantic(caller, &module_key, failing);
    coordinator.registry_mut().observe_semantic(
        caller,
        &module_key,
        init("C_EncryptInit", 11, MECH_SIGN, 340),
    );
    coordinator.commit_batch(false).unwrap();
    // The fold input: the retired edge row, rendered after the exit.
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test s1 exit",
        1000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    let coordinator = &scene.native.scene.coordinator;
    let retired = crate::inventory::render_json(coordinator, "test", 0, 1000, 1);
    let edge = retired["edges"]
        .as_array()
        .expect("edges array")
        .iter()
        .find(|edge| edge["caller"] == caller.label())
        .expect("the retired edge still renders before the fold")
        .clone();
    let caller_row = retired["callers"]
        .as_array()
        .expect("callers array")
        .iter()
        .find(|row| row["id"] == caller.label())
        .expect("the retired caller still renders before the fold")
        .clone();
    assert_eq!(edge["semantics"], "observed");
    assert_eq!(
        edge["mechanisms"].as_array().expect("mechanism rows").len(),
        2,
        "both mechanisms are claimed before the fold"
    );
    assert_eq!(caller_row["retired"], true);
    assert_eq!(caller_row["lifecycle"], "exited");
    let pre_entries = edge["entries"]["count"].as_u64().expect("entry count");
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1001, None)
            .retired,
        1,
        "the proven-exited caller with calls retires"
    );
    // The suspended pair drops with its staged absolute into the
    // existing Dropped machinery (revival intact); its held read and
    // stalled recovery leave with it instead of pinning the caller.
    // Past the grace the staged absolute reaches the counted totals.
    assert!(
        scene.native.scene.coordinator.pairs.pair_counts.is_empty(),
        "no held read survives the fold"
    );
    assert!(
        scene.native.scene.coordinator.recovery.recoveries.is_empty(),
        "no stalled recovery survives the fold"
    );
    scene
        .native
        .scene
        .coordinator
        .prune_departed_native_state(1_000_000_000_000);
    assert_eq!(
        scene.native.scene.coordinator.pruned_pair_totals(),
        (1, 7),
        "the staged absolute reaches the counted totals"
    );
    assert!(
        scene.native.scene.coordinator.pairs.pair_targets.is_empty(),
        "the dropped pair prunes on schedule"
    );
    let coordinator = &scene.native.scene.coordinator;
    assert!(
        coordinator.adapter.record(caller).is_none(),
        "the folded caller holds no adapter row"
    );
    assert!(
        coordinator.registry.edges_of(caller).next().is_none(),
        "the folded edge leaves the registry"
    );
    assert_eq!(
        coordinator.registry.semantic_occupied(),
        0,
        "the fold releases the edge's semantic occupancy"
    );
    // The fold refunds the edge's semantic charges exactly: a control
    // scene folded without any S1 claims ends on the identical charge.
    // (More would leak; less would refund foreign charges.)
    let mut control = Scene::shared();
    let control_caller = control.caller;
    control.native.scene.source.kill(7);
    control.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut control.native.cookies,
        "test control exit",
        1000,
    );
    control
        .native
        .scene
        .coordinator
        .commit_batch(false)
        .unwrap();
    control
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[control_caller]);
    assert_eq!(
        control
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1001, None)
            .retired,
        1,
        "the control caller retires"
    );
    let charges_after = coordinator.registry.semantic_resource_snapshot();
    let charges_control = control
        .native
        .scene
        .coordinator
        .registry
        .semantic_resource_snapshot();
    assert_eq!(
        charges_after.charged_bytes, charges_control.charged_bytes,
        "the fold refunds the edge's semantic charges"
    );
    let folded = crate::inventory::render_json(coordinator, "test", 0, 1001, 2);
    assert!(
        folded["edges"].as_array().expect("edges array").is_empty(),
        "no edge row survives the fold"
    );
    assert!(
        folded["callers"]
            .as_array()
            .expect("callers array")
            .is_empty(),
        "no caller row survives the fold"
    );
    assert_eq!(folded["budgets"]["callers"]["retired"], 1);
    assert_eq!(folded["budgets"]["callers"]["retired_with_calls"], 1);
    // Two edges: the counted a.so edge and the watched b.so edge.
    assert_eq!(folded["budgets"]["edges"]["folded"], 2);
    assert_eq!(folded["budgets"]["edges"]["folded_entries"], pre_entries);
    assert_eq!(folded["layer_totals"]["logical_entries"], pre_entries);
    let module = folded["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| path.ends_with("a.so")))
            })
        })
        .expect("the provider module renders")
        .clone();
    // One folded edge: every distribution holds exactly the edge row's
    // own values, so the aggregate row reads identically in meaning.
    let departed = &module["departed_use"];
    assert_eq!(departed["callers"], 1);
    assert_eq!(departed["edges"], 1);
    assert_eq!(departed["entries"]["count"], pre_entries);
    assert_eq!(
        departed["entries"]["saturated"],
        u64::from(edge["entries"]["saturated"].as_bool().expect("saturated")),
    );
    assert_eq!(
        departed["entries"]["first_min_ns"],
        edge["entries"]["first_seen_ns"],
    );
    assert_eq!(
        departed["entries"]["last_max_ns"],
        edge["entries"]["last_seen_ns"]
    );
    assert_eq!(departed["entries"]["in_flight"], 0);
    assert_eq!(departed["entries"]["logical"], pre_entries);
    assert_eq!(departed["entries"]["forwarding"], 0);
    let observation = edge["entries"]["observation"]
        .as_str()
        .expect("observation");
    assert_eq!(departed["entries"]["observation"][observation], 1);
    let coverage = &edge["entries"]["coverage"];
    let state = coverage["state"].as_str().expect("coverage state");
    for (key, want) in [
        ("counted", u64::from(state == "counted")),
        ("witnessed", u64::from(state == "witnessed")),
        ("watched_no_use", u64::from(state == "watched_no_use")),
    ] {
        assert_eq!(departed["entries"]["coverage"][key], want, "coverage {key}");
    }
    assert_eq!(
        departed["entries"]["coverage"]["since_min_ns"],
        coverage["since_ns"],
    );
    // The row said nothing while the counting ran; its caller has ended now.
    let until = &departed["entries"]["coverage"]["until_max_ns"];
    assert_eq!(&departed["entries"]["coverage"]["until_min_ns"], until);
    if state == "counted" {
        assert!(until.as_u64() >= coverage["since_ns"].as_u64(), "{until}");
    } else {
        assert_eq!(until, &coverage["until_ns"]);
    }
    assert_eq!(
        departed["entries"]["coverage"]["first_min_ns"],
        coverage["first_ns"],
    );
    let mapping = &edge["mapping"];
    for (key, want) in [
        ("mapped", u64::from(mapping["state"] == "mapped")),
        ("ended", u64::from(mapping["state"] == "ended")),
        ("uncertain", u64::from(mapping["state"] == "uncertain")),
    ] {
        assert_eq!(departed["mapping"]["state"][key], want, "mapping {key}");
    }
    let evidence = mapping["evidence"].as_str().expect("mapping evidence");
    assert_eq!(departed["mapping"]["evidence"][evidence], 1);
    assert_eq!(
        departed["mapping"]["interruptions"],
        mapping["interruptions"]
    );
    assert_eq!(
        departed["mapping"]["first_min_ns"],
        mapping["first_seen_ns"]
    );
    assert_eq!(departed["mapping"]["last_max_ns"], mapping["last_seen_ns"]);
    assert_eq!(departed["mapping"]["reasons_overflow"], 0);
    if let Some(reason) = mapping["reason"].as_str() {
        assert_eq!(departed["mapping"]["reasons"][reason], 1);
    }
    let label = edge["semantics"].as_str().expect("semantic label");
    assert_eq!(departed["semantics"]["labels"][label], 1);
    assert_eq!(
        departed["mechanisms"], edge["mechanisms"],
        "every mechanism row survives with its function/rv breakdown"
    );
    assert_eq!(departed["mechanisms_overflow"]["mechs"], 0);
    assert_eq!(departed["mechanisms_overflow"]["calls"], 0);
    assert_eq!(departed["mechanisms_overflow"]["errors"], 0);
    let operations = &edge["operations"];
    for key in [
        "calls",
        "started",
        "completed",
        "cancelled",
        "failed",
        "unknown",
        "orphans",
        "dropped",
        "last_seen_ns",
    ] {
        assert_eq!(
            departed["operations"][key], operations[key],
            "operations {key}"
        );
    }
    assert_eq!(departed["operations"]["evidence"], operations["evidence"]);
    assert!(
        departed["operations"]["active"]
            .as_array()
            .expect("active array")
            .is_empty(),
        "no live machine survives the fold"
    );
    // The exit retired the edge before the fold, so its live operation
    // already ended unknown there: the fold itself settles nothing.
    assert_eq!(departed["operations"]["settled_machines"], 0);
    assert_eq!(departed["operations"]["settled_pending"], 0);
    assert_eq!(departed["operations"]["settled_detached"], 0);
    assert_eq!(departed["operations"]["settled_open"], 0);
    assert!(
        departed["operations"]["settled_active"]
            .as_array()
            .expect("settled array")
            .is_empty()
    );
    assert_eq!(departed["operations"]["settled_active_overflow"], 0);
    assert_eq!(departed["instances"]["folded"], 0);
    let identities = departed["identities"].as_array().expect("identity rows");
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0]["caller"], caller_row["id"]);
    assert_eq!(identities[0]["pid"], caller_row["pid"]);
    assert_eq!(identities[0]["start_time"], caller_row["start_time"]);
    assert_eq!(identities[0]["incarnation"], caller_row["incarnation"]);
    assert_eq!(identities[0]["exe"], caller_row["image"]["exe"]);
    assert_eq!(identities[0]["authority"], caller_row["image"]["authority"]);
    assert_eq!(identities[0]["lifecycle"], caller_row["lifecycle"]);
    assert_eq!(
        identities[0]["lifecycle_reason"],
        caller_row["lifecycle_reason"]
    );
    assert_eq!(
        identities[0]["exec_observed"],
        caller_row["image"]["exec_observed"]
    );
    assert_eq!(departed["identities_saturated"], false);
    assert_eq!(departed["identities_dropped"], 0);
    // The watched b.so edge folds into its own module row with zero
    // entries; the caller is named under both modules it touched.
    let other = folded["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| path.ends_with("b.so")))
            })
        })
        .expect("the b.so module renders");
    assert_eq!(other["departed_use"]["callers"], 1);
    assert_eq!(other["departed_use"]["edges"], 1);
    assert_eq!(other["departed_use"]["entries"]["count"], 0);
}
