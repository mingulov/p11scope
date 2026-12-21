
/// Entry-side exhaustion leaves earlier completed slots alone: slots 0
/// and 1 pair fully, slot 2's entry exhausts, and only slots 2 and 3
/// wait for the next tick.
#[test]
fn exhausted_slots_spare_completed_pairs() {
    let slots = [test_slot(0), test_slot(1), test_slot(2), test_slot(3)];
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            if program == "p11_entry" && slot.index == 2 {
                let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE);
                return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();
    assert!(outcome.exhausted);
    assert_eq!(
        outcome.completed,
        [(0, Some(10)), (1, Some(10))],
        "completed pairs stay completed: {:?}",
        outcome.completed
    );
    assert_eq!(
        outcome.exhausted_slots,
        BTreeSet::from([2, 3]),
        "only the unfinished tail waits"
    );
}

/// Multi back end: group exhaustion reports every uncompleted member
/// for retry while completed groups stay attached. Group /b.so's
/// entry exhausts after /a.so paired fully: only slots 2 and 3 wait,
/// on EMFILE and on ENFILE alike.
#[test]
fn multi_exhausted_slots_report_uncompleted_members_for_retry() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let (slots, targets) = two_groups();
        let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
        let mock = MockGroup {
            calls: std::cell::RefCell::new(Vec::new()),
            fail: Box::new(move |path, _, is_return| {
                (path == "/b.so" && !is_return).then(|| io::Error::from_raw_os_error(errno))
            }),
        };
        let (_bundles, outcome) =
            attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
        assert!(outcome.exhausted, "errno {errno} must exhaust");
        assert_eq!(
            outcome
                .completed
                .iter()
                .map(|(slot, _)| *slot)
                .collect::<Vec<_>>(),
            [0, 1],
            "errno {errno}: the completed group stays completed"
        );
        assert_eq!(
            outcome.exhausted_slots,
            BTreeSet::from([2, 3]),
            "errno {errno}: only the unfinished group waits"
        );
    }
}

/// View-collapse fix8 F1 (codex blocking, scheduler seam): multi
/// groups run in path/program order, independently of plan slot
/// order — so exhaustion does NOT imply an index suffix. With the
/// path order reversed (slots 2,3 in `/a.so` attach first, slots
/// 0,1 in `/b.so` exhaust), the completed group keeps its higher
/// indices, the unfinished group waits, and every submitted cookie
/// still names its own slot. The engine twin below proves the plan
/// honors the same alignment after the withhold.
#[test]
fn review_multi_exhaustion_can_precede_completed_indices() {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/b.so", ElfAbi::Lp64),
        (1, "/b.so", ElfAbi::Lp64),
        (2, "/a.so", ElfAbi::Lp64),
        (3, "/a.so", ElfAbi::Lp64),
    ]);
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    assert_eq!(groups.len(), 2);
    assert_eq!(group_member_indices(&groups[0]), vec![2, 3]);
    assert_eq!(group_member_indices(&groups[1]), vec![0, 1]);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |path, _, is_return| {
            (path == "/b.so" && !is_return).then(|| io::Error::from_raw_os_error(libc::EMFILE))
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert!(outcome.exhausted, "the /b.so entry must exhaust");
    assert_eq!(
        outcome
            .completed
            .iter()
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>(),
        [2, 3],
        "the completed group keeps its higher indices"
    );
    assert_eq!(
        outcome.exhausted_slots,
        BTreeSet::from([0, 1]),
        "only the unfinished group waits"
    );
    // Every submitted cookie names its own slot: the completed
    // group's links route to 2 and 3, never to a shifted index.
    for (program, is_return, sites) in mock.calls.borrow().iter() {
        for (offset, cookie) in sites {
            let slot = p11scope_ebpf_common::cookie_slot(*cookie);
            let member = groups
                .iter()
                .flat_map(|group| &group.members)
                .find(|member| member.offset == *offset)
                .unwrap_or_else(|| panic!("{program} site {offset:#x} is grouped"));
            assert_eq!(
                slot, member.slot.index,
                "{program} (return={is_return}): cookie names its own slot"
            );
        }
    }
    // The exhausted group's return side attached before its entry
    // side failed: the caller detaches those partial links (the
    // engine's `detach_failed_slots`), so a return bundle for the
    // unfinished members is kept. Entry bundles belong only to
    // completed members.
    assert!(
        bundles
            .iter()
            .any(|bundle| bundle.program == "p11_return" && bundle.slots == vec![0, 1]),
        "the unfinished group's partial return links are kept for detach: {bundles:?}"
    );
    assert!(
        bundles
            .iter()
            .filter(|bundle| bundle.program == "p11_entry")
            .all(|bundle| bundle.slots.iter().all(|slot| *slot == 2 || *slot == 3)),
        "entry bundles belong entirely to completed members: {bundles:?}"
    );
}

fn aya_attach_errno(errno: i32) -> aya::programs::ProgramError {
    aya::programs::ProgramError::SyscallError(aya::sys::SyscallError {
        call: "perf_event_open",
        io_error: io::Error::from_raw_os_error(errno),
    })
}

#[test]
fn static_attach_context_preserves_aya_errno() {
    let error = static_attach_error("p11_return", &test_slot(2), aya_attach_errno(libc::EMFILE));
    assert!(
        is_fd_exhaustion(&error),
        "Aya's typed EMFILE must survive: {error:#}"
    );
    assert!(
        error
            .to_string()
            .contains("p11_return at /proc/self/fd/42+0x20")
    );
    assert!(error.chain().any(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .is_some()
    }));
}

#[test]
fn typed_aya_fd_exhaustion_stops_return_and_entry_passes() {
    for (failed_program, failed_slot) in [("p11_return", 2), ("p11_entry", 1)] {
        let slots = [test_slot(0), test_slot(1), test_slot(2), test_slot(3)];
        let mut attempted = Vec::new();
        let mut completions = Vec::new();
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, _| {
                attempted.push((program, slot.index));
                if program == failed_program && slot.index == failed_slot {
                    return Err(static_attach_error(
                        program,
                        slot,
                        aya_attach_errno(libc::EMFILE),
                    ));
                }
                Ok(())
            },
            |slot| {
                completions.push(slot.index);
                Some(100 + u64::from(slot.index))
            },
        )
        .unwrap();

        assert!(
            outcome.exhausted,
            "{failed_program} must stop after typed Aya EMFILE"
        );
        // The summary is first; every unfinished slot follows explicitly.
        let expected_failures: &[u32] = if failed_program == "p11_return" {
            &[2, 0, 1, 3]
        } else {
            &[1, 2, 3]
        };
        assert_eq!(
            outcome
                .failures
                .iter()
                .map(|(slot, _)| *slot)
                .collect::<Vec<_>>(),
            expected_failures
        );
        assert_eq!(outcome.failures[0].0, failed_slot);
        assert!(outcome.failures[0].1.contains("fd table exhausted"));
        assert!(
            outcome.failures[0].1.contains("perf_event_open"),
            "original cause lost: {}",
            outcome.failures[0].1
        );
        assert!(outcome.failures[0].1.contains("/proc/self/fd/42"));
        assert!(
            outcome.failures[0].1.contains("os error 24"),
            "original errno lost: {}",
            outcome.failures[0].1
        );
        if failed_program == "p11_return" {
            assert_eq!(
                attempted,
                [("p11_return", 0), ("p11_return", 1), ("p11_return", 2)]
            );
            assert_eq!(
                outcome.successful,
                [(0, ProbeSide::Return), (1, ProbeSide::Return)]
                    .into_iter()
                    .collect()
            );
            assert!(outcome.completed.is_empty());
            assert!(completions.is_empty());
        } else {
            assert_eq!(
                attempted,
                [
                    ("p11_return", 0),
                    ("p11_return", 1),
                    ("p11_return", 2),
                    ("p11_return", 3),
                    ("p11_entry", 0),
                    ("p11_entry", 1)
                ]
            );
            assert_eq!(
                outcome.successful,
                [
                    (0, ProbeSide::Return),
                    (1, ProbeSide::Return),
                    (2, ProbeSide::Return),
                    (3, ProbeSide::Return),
                    (0, ProbeSide::Entry)
                ]
                .into_iter()
                .collect()
            );
            assert_eq!(outcome.completed, [(0, Some(100))]);
            assert_eq!(completions, [0]);
        }
    }
}

#[test]
fn typed_aya_fd_exhaustion_fails_every_unfinished_slot_explicitly() {
    // Callers detach and deactivate exactly the failed indices. After an
    // exhaustion stop, a slot left out of both lists would stay active and
    // link-less, or keep a return that can never pair with an entry.
    for (object_has_unsafe, failed_program, failed_slot) in [
        (false, "p11_return", 0),
        (false, "p11_return", 2),
        (false, "p11_return", 3),
        (false, "p11_entry", 0),
        (false, "p11_entry", 1),
        (false, "p11_entry", 3),
        // Unsafe objects select one of several entry programs per slot; any
        // entry-side exhaustion must still settle every slot.
        (true, "p11_return", 1),
        (true, "entry", 0),
        (true, "entry", 2),
    ] {
        let slots = [test_slot(0), test_slot(1), test_slot(2), test_slot(3)];
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            object_has_unsafe,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, _| {
                let failing = if failed_program == "entry" {
                    program != "p11_return"
                } else {
                    program == failed_program
                };
                if failing && slot.index == failed_slot {
                    return Err(static_attach_error(
                        program,
                        slot,
                        aya_attach_errno(libc::EMFILE),
                    ));
                }
                Ok(())
            },
            |slot| Some(100 + u64::from(slot.index)),
        )
        .unwrap();

        let case = format!(
            "{failed_program} exhausted at slot {failed_slot} (unsafe object: {object_has_unsafe})"
        );
        assert!(outcome.exhausted, "{case}");
        assert_eq!(outcome.failures[0].0, failed_slot, "{case}");
        assert!(
            outcome.failures[0]
                .1
                .contains(&format!("fd table exhausted attaching slot {failed_slot}")),
            "{case}: the summary stays first: {}",
            outcome.failures[0].1
        );
        let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
        let failed: Vec<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        let failed_set: BTreeSet<u32> = failed.iter().copied().collect();
        assert_eq!(
            failed.len(),
            failed_set.len(),
            "{case}: one record per slot"
        );
        assert!(completed.is_disjoint(&failed_set), "{case}");
        assert_eq!(
            completed
                .union(&failed_set)
                .copied()
                .collect::<BTreeSet<_>>(),
            (0..4).collect(),
            "{case}: every slot is a completed pair or an explicit failure"
        );
        for (slot, reason) in &outcome.failures[1..] {
            assert!(
                reason.contains(&format!(
                    "fd table exhausted before slot {slot} was fully attached"
                )) && reason.contains("ulimit -n"),
                "{case}: slot {slot} must fail explicitly, never silently: {reason}"
            );
        }
        // Every retained link belongs to a completed pair or to a failed
        // slot that the caller now detaches; nothing is orphaned.
        for (slot, _) in &outcome.successful {
            assert!(
                completed.contains(slot) || failed_set.contains(slot),
                "{case}: link for slot {slot} has no owner"
            );
        }
    }
}

#[test]
fn emfile_text_without_typed_errno_continues_per_slot() {
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &[test_slot(0), test_slot(1)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            attempted.push((program, slot.index));
            if program == "p11_return" && slot.index == 0 {
                bail!("diagnostic mentions EMFILE, but has no errno cause");
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();
    assert!(!outcome.exhausted);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(
        outcome.successful,
        [(1, ProbeSide::Return), (1, ProbeSide::Entry)]
            .into_iter()
            .collect()
    );
    assert_eq!(outcome.completed, [(1, Some(10))]);
    assert_eq!(
        attempted,
        [("p11_return", 0), ("p11_return", 1), ("p11_entry", 1)]
    );
}

#[test]
fn typed_aya_einval_continues_per_slot() {
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &[test_slot(0), test_slot(1)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            attempted.push((program, slot.index));
            if program == "p11_return" && slot.index == 0 {
                return Err(static_attach_error(
                    program,
                    slot,
                    aya_attach_errno(libc::EINVAL),
                ));
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();
    assert!(!outcome.exhausted);
    assert_eq!(outcome.failures.len(), 1);
    assert!(outcome.failures[0].1.contains("perf_event_open"));
    assert_eq!(
        outcome.successful,
        [(1, ProbeSide::Return), (1, ProbeSide::Entry)]
            .into_iter()
            .collect()
    );
    assert_eq!(outcome.completed, [(1, Some(10))]);
    assert_eq!(
        attempted,
        [("p11_return", 0), ("p11_return", 1), ("p11_entry", 1)]
    );
}

#[test]
fn diagnostic_mixed_targets_select_one_width_matched_entry_each() {
    let mut dependency = test_slot(1);
    dependency.object = PinnedObjectId(1);
    let slots = [test_slot(0), dependency];
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        true,
        |slot| {
            Ok(if slot.object == crate::plan::TEST_PINNED_OBJECT {
                ElfAbi::Lp64
            } else {
                ElfAbi::Ilp32
            })
        },
        |program, slot, _| {
            attempted.push((program, slot.index));
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();

    assert_eq!(
        attempted,
        [
            ("p11_return", 0),
            ("p11_return", 1),
            ("p11_entry", 0),
            ("p11_entry_ia32", 1),
        ]
    );
    assert_eq!(outcome.completed, [(0, Some(10)), (1, Some(10))]);
}

#[test]
fn missing_pinned_target_abi_refuses_before_any_return_attach() {
    let slots = [test_slot(0), test_slot(1)];
    let mut attempted = Vec::new();
    let error = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        true,
        |slot| {
            if slot.index == 1 {
                anyhow::bail!("object was not pinned")
            }
            Ok(ElfAbi::Lp64)
        },
        |program, slot, _| {
            attempted.push((program, slot.index));
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap_err();

    assert_eq!(error.to_string(), "object was not pinned");
    assert!(attempted.is_empty());
}

#[test]
fn entry_failure_records_only_the_successful_return_endpoint() {
    let outcome = attach_targets_with(
        &[test_slot(0)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, _, _| {
            if program == "p11_entry" {
                anyhow::bail!("injected entry failure")
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();

    assert_eq!(
        outcome.successful,
        [(0, ProbeSide::Return)].into_iter().collect()
    );
    assert_eq!(outcome.failures.len(), 1);
    assert!(outcome.completed.is_empty());
}

#[test]
fn first_attach_begins_at_each_slots_own_attach_round() {
    let round = |slots: Vec<u32>, started_ns| pid_continuity::AttachRound {
        slots,
        started_ns,
        last_call_ns: None,
    };
    let rounds = [
        round(vec![0], Some(40)),
        round(vec![1, 2], Some(60)),
        round(vec![3], None),
        round(vec![2], Some(50)),
    ];
    // A later slot of one batch begins at its own round, not the batch.
    assert_eq!(slot_attach_began(&rounds, 0, Some(10)), Some(40));
    assert_eq!(slot_attach_began(&rounds, 1, Some(10)), Some(60));
    // Two rounds for one slot: the earlier start bounds it.
    assert_eq!(slot_attach_began(&rounds, 2, Some(10)), Some(50));
    // No usable round clock: the batch begin still bounds it.
    assert_eq!(slot_attach_began(&rounds, 3, Some(10)), Some(10));
    assert_eq!(slot_attach_began(&rounds, 4, Some(10)), Some(10));
    assert_eq!(slot_attach_began(&rounds, 4, None), None);
}

#[test]
fn static_slot_completion_is_timestamped_before_later_slot_work() {
    let slots = [test_slot(0), test_slot(1)];
    let events = std::cell::RefCell::new(Vec::new());
    let timestamp = std::cell::Cell::new(20u64);
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            events.borrow_mut().push((program, slot.index));
            Ok(())
        },
        |slot: &Slot| {
            let now = timestamp.get();
            timestamp.set(now + 10);
            events.borrow_mut().push(("completed", slot.index));
            Some(now)
        },
    )
    .unwrap();

    assert_eq!(outcome.completed, [(0, Some(20)), (1, Some(30))]);
    assert_eq!(
        *events.borrow(),
        [
            ("p11_return", 0),
            ("p11_return", 1),
            ("p11_entry", 0),
            ("completed", 0),
            ("p11_entry", 1),
            ("completed", 1),
        ],
        "each completion clock is read immediately after its successful slot pair"
    );
}

#[test]
fn replacing_a_slot_does_not_double_count_successful_endpoint_history() {
    let initial = attach_targets_with(
        &[test_slot(0)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| Ok(()),
        |_| Some(10),
    )
    .unwrap();
    let mut history = initial.successful;
    assert_eq!(history.len(), 2);

    let replacement = attach_targets_with(
        &[test_slot(0)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| Ok(()),
        |_| Some(20),
    )
    .unwrap();
    history.extend(replacement.successful);
    assert_eq!(
        history.len(),
        2,
        "the same slot's return/entry endpoint identities are lifetime-deduplicated"
    );

    let new_slot = attach_targets_with(
        &[test_slot(1)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| Ok(()),
        |_| Some(30),
    )
    .unwrap();
    history.extend(new_slot.successful);
    assert_eq!(history.len(), 4);
}

#[test]
fn terminal_detach_orders_every_static_and_dynamic_link_and_keeps_going_after_error() {
    let mut attempted = Vec::new();
    let errors = detach_selected_with(
        vec![
            (ProducerProgram::UProbe("p11_return"), "return-2"),
            (
                ProducerProgram::UProbe("interface_list_entry"),
                "interface-list-entry-1",
            ),
            (
                ProducerProgram::UProbe("interface_list_return"),
                "interface-list-return-1",
            ),
            (ProducerProgram::BtfTracePoint("task_newtask"), "newtask-2"),
            (
                ProducerProgram::UProbe("p11_entry_template_pair"),
                "template-pair-2",
            ),
            (ProducerProgram::UProbe("dl_debug_state"), "loader-1"),
            (ProducerProgram::UProbe("p11_entry"), "lp64-entry-2"),
            (
                ProducerProgram::UProbe("function_list_entry"),
                "function-list-entry-1",
            ),
            (
                ProducerProgram::UProbe("function_list_return"),
                "function-list-return-1",
            ),
            (
                ProducerProgram::UProbe("p11_entry_template_types"),
                "template-types-1",
            ),
            (
                ProducerProgram::UProbe("interface_entry"),
                "interface-entry-1",
            ),
            (
                ProducerProgram::UProbe("interface_return"),
                "interface-return-1",
            ),
            (ProducerProgram::UProbe("p11_entry_ia32"), "ilp32-entry-1"),
            (ProducerProgram::UProbe("p11_entry_template"), "template-2"),
            (
                ProducerProgram::UProbe("interface_list_entry"),
                "interface-list-entry-2",
            ),
            (
                ProducerProgram::UProbe("interface_list_return"),
                "interface-list-return-2",
            ),
            (ProducerProgram::UProbe("p11_return"), "return-1"),
            (
                ProducerProgram::UProbe("p11_entry_template_pair"),
                "template-pair-1",
            ),
            (ProducerProgram::UProbe("dl_debug_state"), "loader-2"),
            (ProducerProgram::UProbe("p11_entry"), "lp64-entry-1"),
            (
                ProducerProgram::UProbe("function_list_entry"),
                "function-list-entry-2",
            ),
            (
                ProducerProgram::UProbe("function_list_return"),
                "function-list-return-2",
            ),
            (
                ProducerProgram::UProbe("p11_entry_template_types"),
                "template-types-2",
            ),
            (ProducerProgram::BtfTracePoint("task_newtask"), "newtask-1"),
            (
                ProducerProgram::UProbe("interface_entry"),
                "interface-entry-2",
            ),
            (
                ProducerProgram::UProbe("interface_return"),
                "interface-return-2",
            ),
            (ProducerProgram::UProbe("p11_entry_ia32"), "ilp32-entry-2"),
            (ProducerProgram::UProbe("p11_entry_template"), "template-1"),
        ],
        |link| {
            attempted.push(link);
            if link == "template-types-1" {
                anyhow::bail!("injected detach failure")
            }
            Ok(())
        },
    );
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].to_string(), "injected detach failure");
    assert_eq!(
        attempted,
        [
            "lp64-entry-2",
            "lp64-entry-1",
            "ilp32-entry-1",
            "ilp32-entry-2",
            "template-2",
            "template-1",
            "template-types-1",
            "template-types-2",
            "template-pair-2",
            "template-pair-1",
            "newtask-2",
            "newtask-1",
            "return-2",
            "return-1",
            "interface-list-entry-1",
            "interface-list-return-1",
            "loader-1",
            "function-list-entry-1",
            "function-list-return-1",
            "interface-entry-1",
            "interface-return-1",
            "interface-list-entry-2",
            "interface-list-return-2",
            "loader-2",
            "function-list-entry-2",
            "function-list-return-2",
            "interface-entry-2",
            "interface-return-2",
        ],
        "every registered link is attempted once and paired entries precede returns"
    );
    assert_eq!(attempted.iter().copied().collect::<BTreeSet<_>>().len(), 28);
}

#[test]
fn immutable_map_inventory_covers_every_authorization_input() {
    assert_eq!(
        BASE_POLICY_MAPS.map(|(name, _)| name),
        [
            "CONFIG",
            "PID_FILTER",
            "CGROUP_FILTER",
            "DESCRIPTORS",
            "ASYNC_FUNCTIONS",
            "MECH_SHAPE",
            "TAIL_CALLS",
            "STACK_GUARD",
            "OBJECT_DESCRIPTORS",
            "OBJECT_ZERO",
        ]
    );
    assert_eq!(
        FEATURE_POLICY_MAPS.map(|(name, _)| name),
        ["ATTR_BOOL_BITS", "PAIR_CALLS"]
    );
    assert_eq!(TAIL_POLICY_MAP, "TAIL_CALLS");
    assert_eq!(PAIR_POLICY_MAP, "PAIR_CALLS");
}

#[test]
fn map_freeze_syscall_attribute_is_only_the_u32_fd() {
    assert_eq!(std::mem::size_of::<BpfMapFreezeAttr>(), 4);
    assert_eq!(std::mem::align_of::<BpfMapFreezeAttr>(), 4);
    assert_eq!(std::mem::offset_of!(BpfMapFreezeAttr, map_fd), 0);
}

#[test]
fn program_array_readback_distinguishes_empty_from_failure() {
    assert_eq!(
        program_array_lookup_result("TAIL_CALLS", 0, 37, Ok(())).unwrap(),
        Some(37)
    );
    assert_eq!(
        program_array_lookup_result(
            "TAIL_CALLS",
            0,
            0,
            Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        )
        .unwrap(),
        None
    );

    let error = program_array_lookup_result(
        "TAIL_CALLS",
        0,
        0,
        Err(std::io::Error::from_raw_os_error(libc::EPERM)),
    )
    .unwrap_err();
    let rendered = format!("{error:#}");
    assert!(rendered.contains("reading back TAIL_CALLS[0]"));
    assert!(rendered.contains("Operation not permitted"));
}

#[test]
fn map_element_lookup_attribute_matches_the_kernel_abi() {
    assert_eq!(std::mem::size_of::<BpfMapElementAttr>(), 32);
    assert_eq!(std::mem::align_of::<BpfMapElementAttr>(), 8);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, map_fd), 0);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, key), 8);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, value), 16);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, flags), 24);
}
