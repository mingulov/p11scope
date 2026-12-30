
// ---------------------------------------------------------------------------
// C1b: callers past the deep-scan cap, through the coordinator.
// ---------------------------------------------------------------------------

mod c1b {
    use super::*;
    use crate::inspect_system::{
        AdmissionRecord, AdmissionSummary, Catalog, CatalogObject, MemberGeneration, MemberStatus,
        Observation, ObservationEvidence, PidGap, ProcessRecord,
    };
    use crate::process::ProcessViewId;
    use scopekit_procfs::maps::{Device, ObjectKey};
    use std::collections::BTreeMap;

    const REP: u32 = 10_000;
    const CALLERS: u32 = 300;
    const IDLE: u32 = 148;

    fn start(pid: u32) -> u64 {
        1_000 + u64::from(pid)
    }

    fn driver() -> ExeIdentity {
        ExeIdentity {
            dev: 1,
            ino: 100,
            mtime_secs: 10,
            mtime_nanos: 0,
            path: Some("/bin/driver".into()),
        }
    }

    fn generation(pid: u32) -> Option<MemberGeneration> {
        Some(MemberGeneration {
            start_time: Some(start(pid)),
            exe: Some(driver()),
        })
    }

    fn observation(pid: u32, evidence: ObservationEvidence) -> Observation {
        Observation {
            pid,
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
            walks: Vec::new(),
            double_loaded: false,
            evidence,
        }
    }

    /// The catalog `inspect_system::collect` assembles for 448 processes
    /// over a 256 cap: one deep-scanned SoftHSM2 caller, 299 identical
    /// callers attributed by maps identity, 148 idle processes. `drop`
    /// lists callers whose catalog no longer shows the provider.
    fn catalog(drop: &[u32], generations: &[(u32, Option<MemberGeneration>)]) -> Catalog {
        let callers: Vec<u32> = (REP..REP + CALLERS)
            .filter(|pid| !drop.contains(pid))
            .collect();
        let object = CatalogObject {
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            key: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 4_242,
            },
            identity: Some(
                crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 4_242),
            ),
            reported: true,
            sha256: Some("sha-softhsm2".into()),
            build_id: None,
            identity_source: Some("mountinfo"),
            note: None,
            pre_copy_up: false,
            mappings: callers
                .iter()
                .map(|pid| (*pid, (*pid == REP).then_some(ProcessViewId::for_test(0))))
                .collect(),
            observations: callers
                .iter()
                .map(|pid| {
                    observation(
                        *pid,
                        if *pid == REP {
                            ObservationEvidence::DeepScan
                        } else {
                            ObservationEvidence::MapsMatch
                        },
                    )
                })
                .collect(),
            admission: AdmissionRecord::Admitted {
                class: "heuristic",
                endpoints: 68,
            },
        };
        let mut processes: Vec<ProcessRecord> = (REP..REP + CALLERS)
            .map(|pid| ProcessRecord {
                application: crate::inspect_identity::InspectApplicationResult::Unknown(
                    crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                ),
                complete_scan: None,
                hints_examined: pid == REP,
                pid,
                status: if pid == REP {
                    MemberStatus::Scanned
                } else {
                    MemberStatus::MapsMatched
                },
                work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                own_work: 0,
                objects: if drop.contains(&pid) {
                    Vec::new()
                } else {
                    vec![0]
                },
                generation: generations
                    .iter()
                    .find(|(known, _)| *known == pid)
                    .map_or_else(|| generation(pid), |(_, scripted)| scripted.clone()),
            })
            .collect();
        processes.extend((20_000..20_000 + IDLE).map(|pid| ProcessRecord {
            application: crate::inspect_identity::InspectApplicationResult::Unknown(
                crate::inspect_identity::InspectIdentityUnknown::NotExamined,
            ),
            complete_scan: None,
            hints_examined: false,
            pid,
            status: MemberStatus::NotSelected { loss: None },
            work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            objects: Vec::new(),
            generation: None,
        }));
        Catalog {
            collection_start_ns: None,
            collection_end_ns: None,
            scan_status: "complete",
            lowering: None,
            enumerated: (CALLERS + IDLE) as usize,
            selected: 2,
            scanned: 2,
            maps_matched: (CALLERS - 1) as usize,
            unexamined: 0,
            unexamined_objects: 0,
            snapshots_unavailable: 0,
            attribution_losses: BTreeMap::new(),
            cap: 256,
            scan_ms: 0,
            wall_ms: None,
            processes,
            objects: vec![object],
            relationships: Vec::new(),
            admission: AdmissionSummary {
                uncorroborated_candidates: 0,
                module_ambiguous: 0,
                admitted: 1,
                partial: 0,
                refused: 0,
                unresolved: 0,
            },
            admission_scope: crate::plan::AdmissionScope::Shared,
            skipped: Vec::new(),
            notes: Vec::new(),
            explanation: None,
            excluded: Vec::new(),
            exclude_inputs: Vec::new(),
            stage_timings: crate::timing::StageTimings::new(),
            read_ns: Default::default(),
            sweep_digests: std::collections::BTreeMap::new(),
            seen: Default::default(),
            unchanged: std::collections::BTreeSet::new(),
            stopped: false,
        }
    }

    fn spawned() -> Harness {
        let mut harness = harness();
        for pid in (REP..REP + CALLERS).chain(20_000..20_000 + IDLE) {
            harness.source().spawn(pid, start(pid));
        }
        harness.advance(1);
        harness
    }

    fn edge_of(document: &serde_json::Value, pid: u32) -> Option<serde_json::Value> {
        let caller = document["callers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|caller| caller["pid"] == pid && caller["retired"] == false)?["id"]
            .clone();
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|edge| edge["caller"] == caller)
            .cloned()
    }

    #[test]
    fn every_identical_caller_past_the_cap_registers_with_an_edge() {
        let mut harness = spawned();
        let report = harness.apply_catalog(catalog(&[], &[]));
        assert_eq!(report.scanned, CALLERS as usize);
        assert_eq!(report.maps_matched, (CALLERS - 1) as usize);
        let document = harness.render();
        assert_eq!(
            document["callers"].as_array().unwrap().len(),
            CALLERS as usize
        );
        assert_eq!(document["modules"].as_array().unwrap().len(), 1);
        let edges = document["edges"].as_array().unwrap();
        assert_eq!(edges.len(), CALLERS as usize);
        assert!(
            edges
                .iter()
                .all(|edge| edge["mapping"]["state"] == "mapped")
        );
        let evidence = |label: &str| {
            edges
                .iter()
                .filter(|edge| edge["mapping"]["evidence"] == label)
                .count()
        };
        assert_eq!(evidence("deep_scan"), 1);
        assert_eq!(evidence("maps_match"), (CALLERS - 1) as usize);
        // The usage coverage shape stays the nine keys.
        let coverage = edges[0]["entries"]["coverage"].as_object().unwrap();
        assert_eq!(coverage.len(), 9);
    }

    /// The rescan where REP and REP + 5 no longer show the provider. An
    /// unhinted producer whose deep scan of REP ran to completion mints
    /// REP's complete-scan receipt (`inspect_system`); `receipt: false`
    /// models a receipt-less scan (a `--module` hint, or a gap).
    fn absence_rescan(harness: &Harness, receipt: bool) -> Catalog {
        let mut rescan = catalog(&[REP, REP + 5], &[]);
        if receipt {
            let started = harness.now_ns();
            let rep = rescan
                .processes
                .iter_mut()
                .find(|process| process.pid == REP)
                .unwrap();
            rep.complete_scan = Some(crate::inspect_system::CompleteMemberScan::scripted(
                generation(REP).unwrap(),
                started,
                started + 1,
            ));
        }
        rescan
    }

    #[test]
    fn a_receipt_less_deep_scan_absence_stays_uncertain() {
        let mut harness = spawned();
        harness.apply_catalog(catalog(&[], &[]));
        harness.advance(1);
        let rescan = absence_rescan(&harness, false);
        harness.apply_catalog(rescan);
        let document = harness.render();
        let edge = edge_of(&document, REP).unwrap();
        assert_eq!(edge["mapping"]["state"], "uncertain", "{edge}");
        assert!(
            edge["mapping"]["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("incomplete scan")),
            "{edge}"
        );
    }

    #[test]
    fn a_maps_match_absence_is_uncertain_while_a_deep_scan_absence_ends() {
        let mut harness = spawned();
        harness.apply_catalog(catalog(&[], &[]));
        harness.advance(1);
        let rescan = absence_rescan(&harness, true);
        harness.apply_catalog(rescan);
        let document = harness.render();
        assert_eq!(
            edge_of(&document, REP).unwrap()["mapping"]["state"],
            "ended",
            "a complete deep scan proves the absence"
        );
        assert_eq!(
            edge_of(&document, REP + 5).unwrap()["mapping"]["state"],
            "uncertain",
            "a maps match decoded nothing: its absence is never authoritative"
        );
        assert_eq!(
            edge_of(&document, REP + 6).unwrap()["mapping"]["state"],
            "mapped"
        );
    }

    /// Sweep digests for every process row: the scripted stand-in for
    /// the per-pid digests a collection pairs with each swept pid.
    fn with_digests(mut catalog: Catalog) -> Catalog {
        catalog.sweep_digests = catalog
            .processes
            .iter()
            .map(|process| {
                (
                    process.pid,
                    (
                        Some(start(process.pid)),
                        0x9E37_79B9_7F4A_7C15u64.wrapping_add(u64::from(process.pid)),
                    ),
                )
            })
            .collect();
        catalog
    }

    /// The transient empty pass: the provider representative's rescan
    /// failed, so the pass bound no provider key — no objects, every
    /// caller unselected — while no member's maps changed (the first
    /// pass's digests carried over). Carries the production capped-loss
    /// and per-pid maps gaps for that shape.
    fn transient_pass(digests: &BTreeMap<u32, (Option<u64>, u64)>) -> Catalog {
        let mut pass = catalog(&[], &[]);
        pass.objects.clear();
        pass.admission.admitted = 0;
        pass.maps_matched = 0;
        pass.unexamined = CALLERS as usize;
        pass.unexamined_objects = 6;
        for process in &mut pass.processes {
            if process.pid < 20_000 {
                process.status = MemberStatus::NotSelected { loss: None };
                process.objects.clear();
                process.generation = None;
                process.hints_examined = false;
            }
        }
        pass.sweep_digests = digests.clone();
        pass.skipped = vec![PidGap {
            pid: None,
            subject: "discovery capped".into(),
            reason: "448 processes in scope; 2 deep-scanned by provider rarity (limit 64); 0 \
                 attributed to pinned provider objects by exact maps identity; 300 processes map 6 \
                 shared objects no deep scan examined and may use undiscovered providers"
                .into(),
            generic: false,
            repeats: 1,
        }];
        for pid in REP..REP + CALLERS {
            pass.skipped.push(PidGap {
                pid: Some(pid),
                subject: "maps attribution".into(),
                reason: "maps 1 shared object no deep scan examined this pass; it may be an \
                     undiscovered provider"
                    .into(),
                generic: false,
                repeats: 1,
            });
        }
        pass
    }

    fn edge_states(document: &serde_json::Value, state: &str) -> usize {
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|edge| edge["mapping"]["state"] == state)
            .count()
    }

    /// One transient pass that binds no provider key must not discard
    /// established edges: members whose maps are byte-identical to the
    /// prior applied pass keep their mappings.
    #[test]
    fn a_transient_pass_binding_no_provider_key_keeps_established_edges() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        let report = harness.apply_catalog(transient_pass(&digests));
        assert_eq!(report.maps_matched, 0);
        let document = harness.render();
        assert_eq!(
            document["edges"].as_array().unwrap().len(),
            CALLERS as usize
        );
        assert_eq!(
            edge_states(&document, "mapped"),
            CALLERS as usize,
            "established edges survive a transient no-bind pass"
        );
        let edges = document["edges"].as_array().unwrap();
        let evidence = |label: &str| {
            edges
                .iter()
                .filter(|edge| edge["mapping"]["evidence"] == label)
                .count()
        };
        assert_eq!(evidence("deep_scan"), 1);
        assert_eq!(evidence("maps_match"), (CALLERS - 1) as usize);
    }

    /// The transient pass is one named gap: its vacuous capped loss and
    /// per-pid unexamined gaps (every member was examined last pass and
    /// has not changed) are not forwarded as new unknowns.
    #[test]
    fn a_transient_pass_binding_no_provider_key_is_one_named_gap() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        harness.apply_catalog(transient_pass(&digests));
        let document = harness.render();
        let gaps = document["gaps"].as_array().unwrap();
        let kept = gaps
            .iter()
            .find(|gap| gap["subject"] == "transient pass retained established edges")
            .expect("one named gap for the transient pass");
        let reason = kept["reason"].as_str().unwrap();
        assert!(
            reason.contains("300"),
            "the gap counts the retained callers: {reason}"
        );
        assert!(
            gaps.iter().all(|gap| gap["subject"] != "discovery capped"
                || gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("attribution complete")),
            "the vacuous capped loss is not forwarded: {gaps:?}"
        );
        assert!(
            gaps.iter().all(|gap| !(gap["subject"] == "maps attribution"
                && gap["pid"].as_u64().is_some_and(|pid| {
                    pid >= u64::from(REP) && pid < u64::from(REP + CALLERS)
                }))),
            "vacuous per-pid unexamined gaps are not forwarded: {gaps:?}"
        );
    }

    /// The retention is keyed on unchanged identity: a no-bind pass with
    /// remapped members still marks their edges uncertain and still
    /// forwards its capped loss.
    #[test]
    fn a_no_bind_pass_with_changed_maps_still_marks_edges_uncertain() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        let mut second = transient_pass(&digests);
        for prior in second.sweep_digests.values_mut() {
            prior.1 ^= 0xFFFF_FFFF_FFFF_FFFF;
        }
        harness.apply_catalog(second);
        let document = harness.render();
        assert_eq!(
            edge_states(&document, "uncertain"),
            CALLERS as usize,
            "remapped members are not retained"
        );
        let gaps = document["gaps"].as_array().unwrap();
        assert!(
            gaps.iter().any(|gap| gap["subject"] == "discovery capped"
                && !gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("attribution complete")),
            "a real loss still forwards its capped gap: {gaps:?}"
        );
        assert!(
            gaps.iter()
                .all(|gap| gap["subject"] != "transient pass retained established edges"),
            "nothing was retained, so no retention gap: {gaps:?}"
        );
    }

    /// An exited member is not retained: a no-bind pass whose members
    /// exited after the sweep still marks their edges uncertain and still
    /// forwards its capped loss. A `Mapped` edge claims neither endpoint
    /// has ended, so it would be live-looking for a dead caller; exits
    /// retire through the adapter's reconcile, not the scan status.
    #[test]
    fn a_no_bind_pass_with_exited_members_still_marks_edges_uncertain() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        let mut second = transient_pass(&digests);
        for process in &mut second.processes {
            if process.pid < 20_000 {
                process.status = MemberStatus::Exited;
            }
        }
        harness.apply_catalog(second);
        let document = harness.render();
        assert_eq!(
            edge_states(&document, "uncertain"),
            CALLERS as usize,
            "exited members are not retained"
        );
        let gaps = document["gaps"].as_array().unwrap();
        assert!(
            gaps.iter().any(|gap| gap["subject"] == "discovery capped"
                && !gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("attribution complete")),
            "a real loss still forwards its capped gap: {gaps:?}"
        );
        assert!(
            gaps.iter()
                .all(|gap| gap["subject"] != "transient pass retained established edges"),
            "nothing was retained, so no retention gap: {gaps:?}"
        );
    }

    /// A real provider change still updates: a pass binding a new
    /// provider key moves established edges onto the new module.
    #[test]
    fn a_new_provider_key_still_moves_established_edges() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        harness.apply_catalog(first);
        harness.advance(1);
        let mut second = with_digests(catalog(&[], &[]));
        second.objects[0].key.inode = 9_090;
        second.objects[0].sha256 = Some("sha-softhsm2-new".into());
        for prior in second.sweep_digests.values_mut() {
            prior.1 ^= 0xFFFF_FFFF_FFFF_FFFF;
        }
        harness.apply_catalog(second);
        let document = harness.render();
        let modules = document["modules"].as_array().unwrap();
        assert_eq!(modules.len(), 2);
        let edges = document["edges"].as_array().unwrap();
        let mapped: Vec<&serde_json::Value> = edges
            .iter()
            .filter(|edge| edge["mapping"]["state"] == "mapped")
            .collect();
        assert_eq!(mapped.len(), CALLERS as usize);
        let targets: std::collections::BTreeSet<&str> = mapped
            .iter()
            .map(|edge| edge["module"].as_str().unwrap())
            .collect();
        let module_id = |sha256: &str| {
            modules
                .iter()
                .find(|module| module["identity"]["sha256"] == sha256)
                .unwrap_or_else(|| panic!("the {sha256} key renders its own module"))["id"]
                .as_str()
                .unwrap()
        };
        let old_id = module_id("sha-softhsm2");
        let new_id = module_id("sha-softhsm2-new");
        assert_ne!(old_id, new_id, "the new key is a distinct module");
        assert_eq!(
            targets,
            std::collections::BTreeSet::from([new_id]),
            "every mapped edge moved to the NEW module"
        );
    }

    #[test]
    fn a_generation_or_image_the_caller_is_not_never_projects() {
        let mut harness = spawned();
        let mut exec = driver();
        exec.ino = 101;
        let reused = Some(MemberGeneration {
            start_time: Some(start(REP + 1) + 1),
            exe: Some(driver()),
        });
        let execed = Some(MemberGeneration {
            start_time: Some(start(REP + 2)),
            exe: Some(exec),
        });
        let blind = Some(MemberGeneration {
            start_time: Some(start(REP + 3)),
            exe: None,
        });
        let deep_reused = Some(MemberGeneration {
            start_time: Some(start(REP) + 7),
            exe: None,
        });
        harness.apply_catalog(catalog(
            &[],
            &[
                (REP + 1, reused),
                (REP + 2, execed),
                (REP + 3, blind),
                (REP, deep_reused),
            ],
        ));
        let document = harness.render();
        for pid in [REP, REP + 1, REP + 2, REP + 3] {
            assert!(
                edge_of(&document, pid).is_none(),
                "pid {pid} must not project"
            );
        }
        assert_eq!(
            document["edges"].as_array().unwrap().len(),
            (CALLERS - 4) as usize
        );
        let gap = document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gap| gap["subject"] == "caller generation join refused")
            .expect("the refused joins are one counted gap");
        let reason = gap["reason"].as_str().unwrap();
        assert!(reason.contains("2 generation_changed"), "{reason}");
        assert!(reason.contains("1 exec_changed"), "{reason}");
        assert!(reason.contains("1 confirm_unreadable"), "{reason}");
        // The same pass keeps every refusal per caller, with the full
        // generation both sides saw.
        let refusals = harness.coordinator().join_refusals_for_test();
        assert_eq!(refusals.len(), 4, "every refusal is recorded: {refusals:?}");
        let mut kinds: Vec<AttributionLoss> = refusals.iter().map(|pose| pose.loss).collect();
        kinds.sort();
        assert_eq!(
            kinds,
            [
                AttributionLoss::GenerationChanged,
                AttributionLoss::GenerationChanged,
                AttributionLoss::ExecChanged,
                AttributionLoss::ConfirmUnreadable,
            ],
            "recorded kinds match the aggregate row"
        );
        let callers: BTreeSet<_> = refusals.iter().map(|pose| pose.caller).collect();
        assert_eq!(callers.len(), 4, "refusals are per-caller: {refusals:?}");
        for (pid, collected_start_time, loss) in [
            (
                REP + 1,
                Some(start(REP + 1) + 1),
                AttributionLoss::GenerationChanged,
            ),
            (REP + 2, Some(start(REP + 2)), AttributionLoss::ExecChanged),
            (
                REP + 3,
                Some(start(REP + 3)),
                AttributionLoss::ConfirmUnreadable,
            ),
            (
                REP,
                Some(start(REP) + 7),
                AttributionLoss::GenerationChanged,
            ),
        ] {
            let caller = harness
                .coordinator()
                .adapter()
                .live_id(pid)
                .expect("the refused pid stays live-admitted");
            let pose = refusals
                .iter()
                .find(|pose| pose.caller == caller)
                .expect("one pose per refused caller");
            assert_eq!(
                *pose,
                JoinRefusalPose {
                    caller,
                    pid,
                    admitted_start_time: Some(start(pid)),
                    collected_start_time,
                    incarnation: Some(0),
                    loss,
                },
                "the producer pose carries the full generation"
            );
        }
    }

    fn join_refusal_reason(document: &serde_json::Value) -> String {
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gap| gap["subject"] == "caller generation join refused")
            .expect("the refused join is one counted gap")["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The deep-scan lane refuses an image other than the admitted one
    /// when both were read, exactly as the maps lane does.
    #[test]
    fn the_deep_scan_lane_refuses_an_exec_both_sides_read() {
        let mut harness = spawned();
        let mut exec = driver();
        exec.ino = 101;
        harness.apply_catalog(catalog(
            &[],
            &[(
                REP,
                Some(MemberGeneration {
                    start_time: Some(start(REP)),
                    exe: Some(exec),
                }),
            )],
        ));
        let document = harness.render();
        assert!(
            edge_of(&document, REP).is_none(),
            "the deep scan must not project"
        );
        assert!(edge_of(&document, REP + 1).is_some());
        let reason = join_refusal_reason(&document);
        assert!(reason.contains("1 exec_changed"), "{reason}");
    }

    /// A start time neither the collection nor the admission could read
    /// joins nothing, in the deep-scan lane too: `None == None` is no
    /// proof of one generation.
    #[test]
    fn the_deep_scan_lane_refuses_a_start_time_neither_side_read() {
        let mut harness = spawned();
        harness.source().blind(REP);
        harness.apply_catalog(catalog(
            &[],
            &[(
                REP,
                Some(MemberGeneration {
                    start_time: None,
                    exe: None,
                }),
            )],
        ));
        let document = harness.render();
        assert!(
            edge_of(&document, REP).is_none(),
            "the deep scan must not project"
        );
        assert!(edge_of(&document, REP + 1).is_some());
        let reason = join_refusal_reason(&document);
        assert!(reason.contains("1 generation_changed"), "{reason}");
    }

    #[test]
    fn identical_budget_refusal_aggregates_across_passes_into_one_repeated_gap() {
        let limits = RegistryLimits::new(100, 4096, 32768, 1024, 1_048_576, 32768).unwrap();
        let mut harness = Harness::new(limits).unwrap();
        for pid in (REP..REP + CALLERS).chain(20_000..20_000 + IDLE) {
            harness.source().spawn(pid, start(pid));
        }
        harness.apply_catalog(catalog(&[], &[]));
        harness.advance(1);
        harness.apply_catalog(catalog(&[], &[]));
        let document = harness.render();
        assert_eq!(document["callers"].as_array().unwrap().len(), 100);
        let refusals: Vec<&serde_json::Value> = document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|gap| gap["subject"] == "caller admission failed")
            .collect();
        // Two passes publish the identical aggregate: one gap, repeated.
        assert_eq!(
            refusals.len(),
            1,
            "one per distinct aggregate, not per pid or pass: {refusals:?}"
        );
        assert_eq!(refusals[0]["repeats"], 2, "{refusals:?}");
        for gap in refusals {
            assert!(
                gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("200 admissions refused this pass"),
                "{gap}"
            );
            assert_eq!(gap["budget"]["resource"], "callers");
            assert_eq!(gap["budget"]["limit"], 100);
        }
    }

    /// An unadmitted loss-carrier gets a named per-pid gap: a pass-0
    /// `NotSelected` member with a maps-attribution loss was never
    /// admitted (no caller row), so the projection must still file its
    /// pid-keyed gap instead of skipping it silently (the v7.3.1-n34
    /// silence: pid 264 had no caller row, no edge and no gap). The
    /// projection files the caller-None pid gap and this test finds it.
    #[test]
    fn an_unadmitted_loss_carrier_gets_a_named_per_pid_gap() {
        const REFUSED: u32 = REP + 1;
        let mut harness = spawned();
        let mut pass = catalog(&[], &[]);
        for process in &mut pass.processes {
            if process.pid == REFUSED {
                process.status = MemberStatus::NotSelected {
                    loss: Some("overlay_kernel_unavailable: test refusal".into()),
                };
                process.objects.clear();
                process.generation = None;
                process.hints_examined = false;
            }
        }
        for object in &mut pass.objects {
            object.mappings.retain(|(pid, _)| *pid != REFUSED);
            object
                .observations
                .retain(|observation| observation.pid != REFUSED);
        }
        harness.apply_catalog(pass);
        let document = harness.render();
        let gaps = document["gaps"].as_array().unwrap();
        let named = gaps.iter().find(|gap| {
            gap["pid"].as_u64() == Some(u64::from(REFUSED)) && gap["subject"] == "maps attribution"
        });
        assert!(
            named.is_some(),
            "a refused never-admitted pid must keep its named gap: {gaps:?}"
        );
        let named = named.unwrap();
        assert!(
            named["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("overlay_kernel_unavailable")),
            "the gap names the loss: {named}"
        );
        assert!(
            named["caller"].is_null(),
            "an unadmitted member has no caller endpoint: {named}"
        );
    }

    /// A loss-carrier the sweep already gapped keeps exactly its sweep
    /// gap: the unadmitted arm must not file a second per-pid row for
    /// the same member (twin of the filing test above).
    #[test]
    fn an_already_gapped_carrier_keeps_exactly_its_sweep_gap() {
        const REFUSED: u32 = REP + 1;
        let mut harness = spawned();
        let mut pass = catalog(&[], &[]);
        for process in &mut pass.processes {
            if process.pid == REFUSED {
                process.status = MemberStatus::NotSelected {
                    loss: Some("overlay_kernel_unavailable: test refusal".into()),
                };
                process.objects.clear();
                process.generation = None;
                process.hints_examined = false;
            }
        }
        for object in &mut pass.objects {
            object.mappings.retain(|(pid, _)| *pid != REFUSED);
            object
                .observations
                .retain(|observation| observation.pid != REFUSED);
        }
        pass.skipped.push(PidGap {
            pid: Some(REFUSED),
            subject: "maps attribution".into(),
            reason: "maps 1 shared object no deep scan examined this pass".into(),
            generic: false,
            repeats: 1,
        });
        harness.apply_catalog(pass);
        let document = harness.render();
        let gaps = document["gaps"].as_array().unwrap();
        let named: Vec<_> = gaps
            .iter()
            .filter(|gap| {
                gap["pid"].as_u64() == Some(u64::from(REFUSED))
                    && gap["subject"] == "maps attribution"
            })
            .collect();
        assert_eq!(
            named.len(),
            1,
            "one gap per refused pid, never a duplicate: {gaps:?}"
        );
    }
}

#[test]
fn fd_census_quiescence_retries_until_two_attempts_agree() {
    fn resource(tag: u64) -> FdResource {
        FdResource {
            link: std::path::PathBuf::from(format!("/dev/null#{tag}")),
            dev: 1,
            ino: tag,
            mode: 0o20000,
            rdev: 0,
            pidfd_target: None,
        }
    }
    fn census(entries: &[(i32, u64)]) -> std::collections::BTreeMap<i32, FdResource> {
        entries
            .iter()
            .map(|(fd, tag)| (*fd, resource(*tag)))
            .collect()
    }
    // Churn then settle: disagreeing attempts retry, agreement returns.
    let mut calls = 0;
    let map = quiesce_census(|| -> std::io::Result<_> {
        calls += 1;
        Ok(match calls {
            1 => census(&[(3, 1), (4, 1)]),
            _ => census(&[(3, 1)]),
        })
    })
    .expect("agreeing attempts return");
    assert_eq!(calls, 3, "one churned attempt plus the agreeing pair");
    assert_eq!(map, census(&[(3, 1)]));
    // A hard error resets the streak instead of poisoning it.
    let mut calls = 0;
    let map = quiesce_census(|| -> std::io::Result<_> {
        calls += 1;
        if calls == 1 {
            return Err(std::io::Error::other("boom"));
        }
        Ok(census(&[(3, 1)]))
    })
    .expect("error then agreement returns");
    assert_eq!(calls, 3, "error plus the agreeing pair");
    assert_eq!(map.len(), 1);
    // Sustained disagreement exhausts the bound and reports honestly.
    let mut calls = 0;
    let error = quiesce_census(|| -> std::io::Result<_> {
        calls += 1;
        Ok(census(&[(3, calls as u64)]))
    })
    .expect_err("eternal churn must not return a torn census");
    assert_eq!(calls, FD_CENSUS_QUIESCE_ATTEMPTS as usize);
    assert_eq!(error.to_string(), "FD census never quiesced");
}
