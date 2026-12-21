
#[test]
fn pid_continuity_replace_partial_cleanup_and_fallback_invalidate() {
    use pid_continuity::{AttachBaseline, AttachRound, NativeAttempt, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let targets = [target.clone(), sibling.clone()];
    let slot = target.slot.clone();
    let mut pairs = PairBook::default();
    let mut links = pid_continuity::tests::pair(&mut pairs);
    let mut retained = BTreeMap::from([(0, target.clone())]);
    pairs.seal(
        &[AttachRound {
            slots: vec![0],
            started_ns: Some(10),
            last_call_ns: Some(20),
        }],
        Some(AttachBaseline { loss: 5, fault: 0 }),
        Some(0),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(30),
    );
    let old_generation = pairs.recorded_generation(0).unwrap();
    drop(extract_selected_links(&mut links, &mut pairs, |_| true));
    assert!(pairs.recorded_generation(0).is_none());
    prune_linkless_retained(&mut retained, &links);
    let attach_targets = targets
        .iter()
        .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
        .collect();
    let groups = group_static_slots(
        &[slot.clone(), sibling.slot.clone()],
        CapturePolicy::AggregateOnly,
        false,
        &attach_targets,
    );
    let (bundles, outcome) = attach_target_groups_observed_with(
        &groups,
        |_| Some(55),
        |_, _, sites, is_return| {
            NativeAttempt::run(
                || Some(40),
                || {
                    if !is_return
                        && sites
                            .iter()
                            .any(|(offset, _)| *offset == sibling.slot.file_offset)
                    {
                        return Err(io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    Ok(File::open("/dev/null")?.into())
                },
            )
        },
    )
    .unwrap();
    publish_kept_multi_bundles(&mut links, &mut retained, bundles, &targets, &mut pairs);
    pairs.seal(
        &outcome.continuity_rounds,
        Some(AttachBaseline { loss: 5, fault: 1 }),
        Some(1),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(60),
    );
    assert!(pairs.recorded_generation(0).unwrap() > old_generation);
    assert!(
        pairs.recorded_generation(1).is_none(),
        "the failed replacement entry has no pair authority"
    );
    let affected = plan_group_rebuild(&links, &BTreeSet::from([1])).unwrap();
    assert_eq!(
        affected,
        BTreeSet::from([0, 1]),
        "partial replacement cleanup includes its successful sibling"
    );
    let survivor = retained[&0].clone();
    pairs.invalidate(&affected);
    drop(extract_selected_links(&mut links, &mut pairs, |link| {
        link.slots().iter().any(|slot| affected.contains(slot))
    }));
    assert!(pairs.recorded_generation(0).is_none());
    prune_linkless_retained(&mut retained, &links);
    let targets = BTreeMap::from([(0, (survivor.path.clone(), survivor.abi))]);
    let groups = group_static_slots(
        std::slice::from_ref(&slot),
        CapturePolicy::AggregateOnly,
        false,
        &targets,
    );
    let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
        &groups,
        |_| Some(75),
        |_, _, _, _| NativeAttempt::run(|| Some(70), || Ok(File::open("/dev/null")?.into())),
        drop,
    );
    publish_kept_multi_bundles(&mut links, &mut retained, bundles, &[survivor], &mut pairs);
    pairs.seal(
        &outcome.continuity_rounds,
        Some(AttachBaseline { loss: 5, fault: 1 }),
        Some(1),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(80),
    );
    assert!(
        pairs
            .stamp_for(
                &slot,
                &pins,
                &links,
                &current_static_sides_from(&links),
                &retained
            )
            .unwrap()
            .generation
            > old_generation
    );
    let domain = events::DiscoveryDomain::test_standin(801);
    let tap = PidLifecycleTap::test_for(7, domain.clone());
    tap.begin_read(Some(90));
    tap.observe_empty(Some(90), 0, 0);
    invalidate_pid_session(&mut pairs, Some(&tap)); // shared by producer detach and Drop, even with no links
    assert_eq!(tap.facts(), Err(PidContinuityRefusal::Terminal));
    assert!(pairs.recorded_generation(0).is_none());
    drop(extract_selected_links(&mut links, &mut pairs, |_| true));
    let fallback_domain = events::DiscoveryDomain::test_standin(801);
    assert!(!domain.same_allocation(&fallback_domain));
    let fallback_tap = PidLifecycleTap::test_for(7, fallback_domain.clone());
    assert!(!tap.matches_domain(&fallback_domain));
    assert_eq!(
        fallback_tap.facts().unwrap(),
        pid_continuity::LifecycleFacts::default()
    );
    let fallback = PairBook::default();
    assert!(
        fallback
            .stamp_for(
                &slot,
                &pins,
                &links,
                &current_static_sides_from(&links),
                &retained
            )
            .is_none()
    );
}

#[test]
fn pid_continuity_multi_publishes_only_final_kept_round_and_targets() {
    use pid_continuity::{AttachBaseline, NativeAttempt, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let (_later_dir, _later_pins, mut later) = pid_continuity::tests::fixture();
    later.slot.index = 3;
    let survivors: Vec<_> = (0..3)
        .map(|index| {
            let mut target = target.clone();
            target.slot.index = index;
            target.slot.file_offset += u64::from(index) * 8;
            target
        })
        .chain([later.clone()])
        .collect();
    let slots: Vec<_> = survivors.iter().map(|target| target.slot.clone()).collect();
    let targets = survivors
        .iter()
        .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
        .collect();
    let mut groups = group_static_slots(&slots, CapturePolicy::AggregateOnly, false, &targets);
    groups.sort_by_key(|group| group.members[0].slot.index);
    let poison = slots[1].file_offset;
    for error in [libc::EMFILE, libc::ENOTSUP] {
        let times = std::cell::Cell::new(100);
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &groups,
            |_| Some(190),
            |_, path, sites, is_return| {
                NativeAttempt::run(
                    || {
                        let now = times.get();
                        times.set(now + 1);
                        Some(now)
                    },
                    || {
                        if path == later.path {
                            return Err(io::Error::from_raw_os_error(error));
                        }
                        if !is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                            return Err(io::Error::from_raw_os_error(libc::EINVAL));
                        }
                        Ok(File::open("/dev/null")?.into())
                    },
                )
            },
            drop,
        );
        assert_eq!(outcome.exhausted, error == libc::EMFILE);
        assert_eq!(outcome.completed, [(0, Some(190)), (2, Some(190))]);
        assert_eq!(outcome.continuity_rounds.len(), 1);
        let round = &outcome.continuity_rounds[0];
        assert_eq!(round.slots, [0, 2]);
        assert_eq!(
            (round.started_ns, round.last_call_ns),
            (Some(106), Some(107)),
            "the discarded wide round cannot lend its timing to final kept links"
        );
        let mut pairs = PairBook::default();
        let mut links = Vec::new();
        let mut retained = BTreeMap::new();
        publish_kept_multi_bundles(&mut links, &mut retained, bundles, &survivors, &mut pairs);
        assert_eq!(
            retained.keys().copied().collect::<Vec<_>>(),
            [0, 2],
            "the actual kept survivor registry publication must restore its exact target"
        );
        pairs.seal(
            &outcome.continuity_rounds,
            Some(AttachBaseline { loss: 7, fault: 0 }),
            Some(0),
            &links,
            &current_static_sides_from(&links),
            &retained,
            || Some(200),
        );
        let first = pairs
            .stamp_for(
                &slots[0],
                &pins,
                &links,
                &current_static_sides_from(&links),
                &retained,
            )
            .unwrap();
        let generation = first.generation;
        assert_eq!((first.started_ns, first.completed_ns), (106, 200));
        assert_eq!(
            pairs
                .stamp_for(
                    &slots[2],
                    &pins,
                    &links,
                    &current_static_sides_from(&links),
                    &retained
                )
                .unwrap()
                .generation,
            generation
        );
        let second_survivor = retained[&2].clone();
        let affected = plan_group_rebuild(&links, &BTreeSet::from([0])).unwrap();
        assert_eq!(affected, BTreeSet::from([0, 2]));
        pairs.invalidate(&affected);
        drop(extract_selected_links(&mut links, &mut pairs, |link| {
            link.slots().iter().any(|slot| affected.contains(slot))
        }));
        prune_linkless_retained(&mut retained, &links);
        assert!(retained.is_empty());
        let targets = BTreeMap::from([(2, (second_survivor.path.clone(), second_survivor.abi))]);
        let rebuilt = group_static_slots(
            std::slice::from_ref(&second_survivor.slot),
            CapturePolicy::AggregateOnly,
            false,
            &targets,
        );
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &rebuilt,
            |_| Some(209),
            |_, _, _, _| {
                NativeAttempt::run(
                    || {
                        let now = times.get();
                        times.set(now + 1);
                        Some(now)
                    },
                    || Ok(File::open("/dev/null")?.into()),
                )
            },
            drop,
        );
        publish_kept_multi_bundles(
            &mut links,
            &mut retained,
            bundles,
            &[second_survivor],
            &mut pairs,
        );
        pairs.seal(
            &outcome.continuity_rounds,
            Some(AttachBaseline { loss: 7, fault: 0 }),
            Some(0),
            &links,
            &current_static_sides_from(&links),
            &retained,
            || Some(210),
        );
        assert!(
            pairs
                .stamp_for(
                    &slots[2],
                    &pins,
                    &links,
                    &current_static_sides_from(&links),
                    &retained
                )
                .unwrap()
                .generation
                > generation,
            "restored held facts remain usable for the next survivor rebuild"
        );
        assert!(!retained.contains_key(&0));
    }
}

#[test]
fn retention_keeps_exact_facts_for_linked_slots_only() {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 1, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/a.so", ElfAbi::Lp64),
    ]);
    let successful = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
    let mut retained = BTreeMap::new();
    retain_from_successful(&mut retained, &slots, &targets, &successful);
    assert_eq!(retained.keys().copied().collect::<Vec<_>>(), vec![0]);
    let kept = retained.get(&0).unwrap();
    assert_eq!(kept.slot, slots[0]);
    assert_eq!(kept.path, PathBuf::from("/a.so"));
    assert_eq!(kept.abi, ElfAbi::Lp64);
}

#[test]
fn retention_overwrites_stale_descriptors_on_reattach() {
    let slots = vec![group_slot(0, 1, SlotSemantics::COUNT_ONLY)];
    let targets = group_targets(&[(0, "/a.so", ElfAbi::Lp64)]);
    let mut retained = BTreeMap::from([(0, retained_target(0, "/a.so"))]);
    retained.get_mut(&0).unwrap().slot.descriptor_index = 5;
    let successful = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
    retain_from_successful(&mut retained, &slots, &targets, &successful);
    assert_eq!(
        retained.get(&0).unwrap().slot.descriptor_index,
        slots[0].descriptor_index,
        "reattach replaces the frozen descriptor it superseded"
    );
}

#[test]
fn prune_drops_facts_for_linkless_slots() {
    let mut retained = BTreeMap::from([
        (0, retained_target(0, "/a.so")),
        (1, retained_target(1, "/a.so")),
        (2, retained_target(2, "/a.so")),
    ]);
    let links = vec![multi_link("p11_return", vec![0, 1])];
    prune_linkless_retained(&mut retained, &links);
    assert_eq!(
        retained.keys().copied().collect::<Vec<_>>(),
        vec![0, 1],
        "facts survive exactly while a link does"
    );
}

#[test]
fn template_semantics_route_to_their_template_group() {
    let template = SlotSemantics {
        template0_arg: 1,
        ..SlotSemantics::COUNT_ONLY
    };
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, template),
    ];
    let targets = group_targets(&[(0, "/a.so", ElfAbi::Lp64), (1, "/a.so", ElfAbi::Lp64)]);
    let groups = group_static_slots(
        &slots,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        false,
        &targets,
    );
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].entry_program, "p11_entry");
    assert_eq!(group_member_indices(&groups[0]), vec![0]);
    assert_eq!(groups[1].entry_program, "p11_entry_template");
    assert_eq!(group_member_indices(&groups[1]), vec![1]);
}

#[test]
fn journal_grouping_resolves_the_journal_pair() {
    // Journal sessions group over the swapped pair: one journal entry
    // link plus one journal return link per (path, entry program) group.
    // The journal build carries no unsafe/ia32 entry variants, so template
    // semantics, an unsafe policy and an Ilp32 ABI all still resolve the
    // single journal entry program; members, offsets and cookies are the
    // ordinary grouping facts.
    let template = SlotSemantics {
        template1_arg: 1,
        ..SlotSemantics::COUNT_ONLY
    };
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, template),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Ilp32),
        (2, "/b.so", ElfAbi::Lp64),
    ]);
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        let groups = group_static_slots_with_roots(
            &slots,
            policy,
            false,
            &targets,
            StaticRoots::Detailed,
            None,
            true,
            false,
        )
        .unwrap();
        assert_eq!(groups.len(), 2, "{policy:?}: one group per path");
        for group in &groups {
            assert_eq!(group.entry_program, "p11_entry_journal", "{policy:?}");
            assert_eq!(group.return_program, "p11_return_journal", "{policy:?}");
        }
        assert_eq!(group_member_indices(&groups[0]), vec![0, 1]);
        assert_eq!(group_member_indices(&groups[1]), vec![2]);
        assert_eq!(groups[0].path, PathBuf::from("/a.so"));
        assert_eq!(groups[1].path, PathBuf::from("/b.so"));
        for member in groups.iter().flat_map(|group| &group.members) {
            assert_eq!(
                member.cookie,
                attach_cookie(member.slot.index, member.slot.descriptor_index),
                "slot {}",
                member.slot.index
            );
        }
        assert_ne!(grouped_offset(&groups, 0), grouped_offset(&groups, 1));
    }
}

#[test]
fn only_static_slot_programs_have_endpoint_identities() {
    assert_eq!(
        static_endpoint("p11_return", 7),
        Some((7, ProbeSide::Return))
    );
    for program in [
        "p11_entry",
        "p11_entry_ia32",
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
    ] {
        assert_eq!(static_endpoint(program, 7), Some((7, ProbeSide::Entry)));
    }
    for program in [
        "dl_debug_state",
        "function_list_entry",
        "function_list_return",
        "interface_list_entry",
        "interface_list_return",
        "interface_entry",
        "interface_return",
        "task_newtask",
        "sched_process_exec",
        "sched_process_exit",
    ] {
        assert_eq!(static_endpoint(program, 7), None, "{program}");
    }
}

#[test]
fn mandatory_lifecycle_refuses_hook_loss() {
    let mut state = ();
    let outcome = attach_lifecycle_with::<_, ()>(
        &mut state,
        |_, program| {
            assert_eq!(program, "sched_process_exec");
            Err(aya::programs::ProgramError::IOError(io::Error::other("tracefs not found")).into())
        },
        |_, _, _| Ok(()),
    );
    assert!(outcome.is_err());
}

#[test]
fn process_creation_infrastructure_is_mandatory_in_every_scope() {
    let cgroup = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: Arc::new(File::open("/").unwrap()),
    };
    for (scope, policy, expected) in [
        (Scope::Pid(7), CapturePolicy::Allowlisted, true),
        (
            Scope::Pid(7),
            CapturePolicy::UnsafeUnvalidatedMetadata,
            true,
        ),
        (Scope::Pid(7), CapturePolicy::AggregateOnly, true),
        (cgroup, CapturePolicy::Allowlisted, true),
    ] {
        assert_eq!(process_creation_capture_enabled(&scope, policy), expected);
    }
}

#[test]
fn dynamic_export_snapshot_is_exact_and_deduplicates_the_link_pair() {
    let context = LoaderContextId::from_case_id(0);
    let other = LoaderContextId::from_case_id(1);
    let exact = DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 3,
        abi: HookAbi::FunctionList,
    };
    let different = DynamicExportIdentity {
        file_offset: 0x20,
        ..exact
    };
    let links = [
        (context, Some(exact)),
        (context, Some(exact)),
        (context, Some(different)),
        (other, Some(exact)),
        (context, None),
    ];

    let snapshot = dynamic_export_snapshot_with(&links, context, |link| *link);

    assert_eq!(snapshot, [exact, different]);
}

#[test]
fn discovery_counter_snapshots_are_absolute_and_regressions_fail_closed() {
    let cells: [&[u64]; 5] = [&[1, 2], &[3, 4], &[5, 6], &[7, 8], &[9, 10]];
    let first = counter_snapshot_with(
        |index| {
            Ok(cells[index as usize]
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        },
        2,
    )
    .unwrap();
    assert_eq!(first.ring_loss, 3);
    assert_eq!(first.export_state_failures, 7);
    assert_eq!(first.export_bounded_read_failures, 11);
    assert_eq!(first.loader_hits, 15);
    assert_eq!(first.loader_state_read_failures, 19);
    assert_eq!(first.abi_refusals, 2);

    let mut retained = CounterSnapshot::default();
    assert!(retained.replace_with(first));
    assert_eq!(retained, first);
    let cells: [&[u64]; 5] = [&[2, 2], &[4, 4], &[6, 6], &[8, 8], &[10, 10]];
    let next = counter_snapshot_with(
        |index| {
            Ok(cells[index as usize]
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        },
        3,
    )
    .unwrap();
    assert!(retained.replace_with(next));
    assert_eq!(retained.abi_refusals, 3);
    assert_eq!(
        retained.loader_hits, 16,
        "absolute values are replaced, not added"
    );

    let decreased = CounterSnapshot {
        ring_loss: next.ring_loss - 1,
        ..next
    };
    assert!(!retained.replace_with(decreased));
    assert!(!retained.replace_with(CounterSnapshot {
        abi_refusals: next.abi_refusals - 1,
        ..next
    }));
    assert_eq!(
        retained, next,
        "a regressing cell retains the prior authority"
    );
}

/// The produced snapshot carries each ring's submitted total — the
/// kernel half of the cross-check — from its own map cells, and a
/// regressing produced total fails closed like every other cell.
/// (The RED twin first placed these cells in `CounterSnapshot`; the
/// privileged all-zero-healthy checks proved that map must stay
/// failure-only, so the counters moved to their own map.)
#[test]
fn produced_snapshot_carries_each_rings_submit_total() {
    let cells: [&[u64]; 2] = [&[40, 2], &[7]];
    let snapshot = produced_snapshot_with(|index| {
        Ok(cells[index as usize]
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    })
    .unwrap();
    assert_eq!(snapshot.discovery, 42);
    assert_eq!(snapshot.events, 7);

    let mut retained = ProducedSnapshot::default();
    assert!(retained.replace_with(snapshot));
    assert!(!retained.replace_with(ProducedSnapshot {
        discovery: snapshot.discovery - 1,
        ..snapshot
    }));
    assert!(!retained.replace_with(ProducedSnapshot {
        events: snapshot.events - 1,
        ..snapshot
    }));
    assert_eq!(retained, snapshot);
}

#[test]
fn return_failure_suppresses_its_entry_without_blocking_another_slot() {
    for (object_has_unsafe, target_abi, expected_entry) in [
        (false, ElfAbi::Lp64, "p11_entry"),
        (true, ElfAbi::Ilp32, "p11_entry_ia32"),
    ] {
        let slots = [test_slot(0), test_slot(1)];
        let mut attempted = Vec::new();
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            object_has_unsafe,
            |_| Ok(target_abi),
            |program, slot, _| {
                attempted.push((program, slot.index));
                if program == "p11_return" && slot.index == 0 {
                    anyhow::bail!("injected return failure")
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();

        assert_eq!(
            outcome.successful,
            [(1, ProbeSide::Return), (1, ProbeSide::Entry)]
                .into_iter()
                .collect(),
            "slot 1 gets its entry/return pair"
        );
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures[0].0, 0);
        assert_eq!(outcome.completed, [(1, Some(10))]);
        assert_eq!(
            attempted,
            [("p11_return", 0), ("p11_return", 1), (expected_entry, 1),]
        );
    }
}

#[test]
fn journal_singles_attach_attempts_the_journal_pair() {
    // The singles half of Session::attach_targets over a journal session:
    // every slot attempts its journal return then its journal entry, and
    // ordinary root names are never attempted. Journal entry selection is
    // the single journal program (no template/ia32 variants).
    let slots = [test_slot(0), test_slot(1)];
    let mut attempted = Vec::new();
    let outcome = attach_targets_observed_with_roots_journal(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        StaticRoots::Detailed,
        None,
        true,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                attempted.push((program, slot.index));
                Ok(())
            })
        },
        |_| Some(10),
    )
    .unwrap();
    assert_eq!(
        attempted,
        [
            ("p11_return_journal", 0),
            ("p11_return_journal", 1),
            ("p11_entry_journal", 0),
            ("p11_entry_journal", 1),
        ]
    );
    assert!(
        attempted
            .iter()
            .all(|(program, _)| ["p11_entry_journal", "p11_return_journal"].contains(program)),
        "no ordinary root is attempted: {attempted:?}"
    );
    assert_eq!(
        outcome.successful,
        [
            (0, ProbeSide::Return),
            (0, ProbeSide::Entry),
            (1, ProbeSide::Return),
            (1, ProbeSide::Entry),
        ]
        .into_iter()
        .collect(),
        "each slot gains its journal entry/return pair"
    );
    assert_eq!(outcome.completed, [(0, Some(10)), (1, Some(10))]);
    assert!(outcome.failures.is_empty() && !outcome.exhausted);
}

#[test]
fn fd_exhaustion_stops_further_attach_with_one_summary() {
    let slots = [test_slot(0), test_slot(1), test_slot(2)];
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            attempted.push((program, slot.index));
            if slot.index == 1 {
                let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE);
                return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();

    assert_eq!(attempted, [("p11_return", 0), ("p11_return", 1)]);
    assert!(outcome.exhausted);
    // One summary first, then every unfinished slot explicitly: slot 0
    // keeps only a return link and slot 2 was never attempted.
    assert_eq!(
        outcome
            .failures
            .iter()
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>(),
        [1, 0, 2]
    );
    assert_eq!(outcome.failures[0].0, 1);
    for (slot, reason) in &outcome.failures[1..] {
        assert!(
            reason.contains(&format!("before slot {slot} was fully attached")),
            "slot {slot} must fail explicitly: {reason}"
        );
    }
    assert!(
        outcome.failures[0]
            .1
            .contains("fd table exhausted attaching slot 1"),
        "unexpected summary: {}",
        outcome.failures[0].1
    );
    assert!(
        outcome.failures[0].1.contains("ulimit -n"),
        "summary must name the remedy: {}",
        outcome.failures[0].1
    );
}

/// View-collapse fix6 A3 (owner 20:25): a full system file table
/// (ENFILE) is fd exhaustion exactly like a full process table
/// (EMFILE): every further link would fail identically, so the run
/// must stop with the exhaustion summary, not with per-slot errors.
#[test]
fn fd_exhaustion_matches_enfile_like_emfile() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let error = anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("bpf_link_create failed");
        assert!(
            is_fd_exhaustion(&error),
            "errno {errno} must read as fd exhaustion"
        );
    }
    for errno in [libc::EPERM, libc::EINVAL, libc::ENOTSUP] {
        let error = anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("bpf_link_create failed");
        assert!(
            !is_fd_exhaustion(&error),
            "errno {errno} must not read as fd exhaustion"
        );
    }
}

/// The exhaustion summary names the right table: EMFILE keeps the
/// process-limit remedy byte-identical, while ENFILE names the system
/// table instead of misdirecting to `ulimit`.
#[test]
fn fd_exhaustion_summary_names_the_full_table() {
    for (errno, remedy) in [
        (libc::EMFILE, "raise RLIMIT_NOFILE (ulimit -n) and retry"),
        (libc::ENFILE, "the system file table is full (ENFILE)"),
    ] {
        let slots = [test_slot(0), test_slot(1)];
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |_, slot, _| {
                if slot.index == 0 {
                    let exhausted = std::io::Error::from_raw_os_error(errno);
                    return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();
        assert!(outcome.exhausted, "errno {errno} must exhaust");
        assert!(
            outcome.failures[0]
                .1
                .contains("fd table exhausted attaching slot 0"),
            "errno {errno} keeps the summary shape: {}",
            outcome.failures[0].1
        );
        assert!(
            outcome.failures[0].1.contains(remedy),
            "errno {errno} must name its remedy: {}",
            outcome.failures[0].1
        );
    }
}

/// View-collapse fix6 A3 (owner 20:25): the attach outcome reports
/// exactly which slots exhaustion left unfinished, so the engine can
/// withhold those for a next-tick retry while real failures stay
/// terminal. Slot 0 fails really (EPERM) before slot 1 exhausts the
/// table: only slots 1 and 2 wait.
#[test]
fn exhausted_slots_report_unfinished_for_retry() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let slots = [test_slot(0), test_slot(1), test_slot(2)];
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |_, slot, _| {
                if slot.index == 0 {
                    let denied = std::io::Error::from_raw_os_error(libc::EPERM);
                    return Err(anyhow::Error::new(denied).context("bpf_link_create failed"));
                }
                if slot.index == 1 {
                    let exhausted = std::io::Error::from_raw_os_error(errno);
                    return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();
        assert!(outcome.exhausted, "errno {errno} must exhaust");
        assert_eq!(
            outcome.exhausted_slots,
            BTreeSet::from([1, 2]),
            "errno {errno}: only exhaustion-unfinished slots wait"
        );
        assert!(
            outcome.failures.iter().any(|(slot, _)| *slot == 0),
            "the real failure stays reported: {:?}",
            outcome.failures
        );
    }
}
