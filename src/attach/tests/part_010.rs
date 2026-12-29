
#[test]
fn counter_bank_multi_refuses_partial_published_rebuild() {
    let mut pairs = pid_continuity::PairBook::default();
    let mut links: Vec<_> = ["p11_counter_bank_return", "p11_counter_bank_entry"]
        .into_iter()
        .map(|program| RegisteredLink::MultiUProbe {
            program,
            slots: vec![0, 1],
            fds: vec![Hook::unguarded(tempfile::tempfile().unwrap())],
            registration: pairs.register(),
        })
        .collect();
    let original_fds: Vec<_> = links
        .iter()
        .flat_map(|link| match link {
            RegisteredLink::MultiUProbe { fds, .. } => fds
                .iter()
                .map(|hook| hook.ask(|file: &std::fs::File| std::os::fd::AsRawFd::as_raw_fd(file)).unwrap())
                .collect::<Vec<_>>(),
            _ => unreachable!(),
        })
        .collect();
    let partial: Result<()> = validate_counter_group_retirement(&links, &BTreeSet::from([1]));
    assert!(partial.is_err());
    assert_eq!(links.len(), 2);
    assert!(links.iter().all(|link| link.slots() == [0, 1]));
    assert!(
        original_fds
            .iter()
            .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
    );
    let whole: Result<()> = validate_counter_group_retirement(&links, &BTreeSet::from([0, 1]));
    whole.unwrap();
    let selected = extract_selected_links(&mut links, &mut pairs, |_| true);
    let mut closed = Vec::new();
    assert!(
        detach_selected_with(
            selected
                .into_iter()
                .map(|link| (link.producer(), link))
                .collect(),
            |link: RegisteredLink| {
                closed.push(link.producer());
                drop(link);
                Ok(())
            }
        )
        .is_empty()
    );
    assert_eq!(
        closed,
        [
            ProducerProgram::UProbe("p11_counter_bank_entry"),
            ProducerProgram::UProbe("p11_counter_bank_return")
        ]
    );
    assert!(links.is_empty());
    let mut links = Vec::new();
    let overflow: Result<(), counter_banks::BankRefusal> =
        reserve_counter_multi_link_capacity(&mut links, usize::MAX);
    assert!(overflow.is_err());
    assert_eq!(
        links.capacity(),
        0,
        "overflow refuses before registry allocation"
    );
}

#[test]
fn selected_multi_late_unsupported_keeps_every_acquired_group_fd() {
    for fail_second_group in [false, true] {
        let (slots, targets) = two_groups();
        let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
        let mut retained: Vec<OwnedFd> = Vec::new();
        let result = attach_target_groups_with(
            &groups,
            |_| Some(7),
            |_, path, _, is_return| {
                let refuse = if fail_second_group {
                    path == Path::new("/b.so") && is_return
                } else {
                    !is_return
                };
                let acquired = if refuse {
                    Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
                } else {
                    Ok(tempfile::tempfile().unwrap().into())
                };
                selected_detailed::multi::retain_success(acquired, |fd| retained.push(fd))
            },
        );
        assert!(
            result.is_err(),
            "real group orchestration must return fallback sentinel"
        );
        assert_eq!(retained.len(), if fail_second_group { 2 } else { 1 });
        assert!(
            retained
                .iter()
                .all(|fd| unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } >= 0),
            "later group failure must leave acquired native fds with their original owner"
        );
        // The preparation failure transfers this same retained Session to
        // actual terminal cleanup; this test grants no joined receipt.
    }
}

#[test]
fn multi_unsupported_aborts_with_the_fallback_sentinel() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    for errno in [libc::ENOTSUP, libc::EOPNOTSUPP] {
        let mock = MockGroup {
            calls: std::cell::RefCell::new(Vec::new()),
            fail: Box::new(move |_, _, _| Some(io::Error::from_raw_os_error(errno))),
        };
        let error = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap_err();
        assert!(
            format!("{error}").contains("multi-uprobe unsupported"),
            "unexpected sentinel text: {error}"
        );
        assert_eq!(mock.calls.borrow().len(), 1);
    }
}

#[test]
fn multi_unsupported_on_entry_side_still_aborts() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::ENOTSUP))
            } else {
                None
            }
        }),
    };
    let error = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap_err();
    assert!(format!("{error}").contains("multi-uprobe unsupported"));
    // Return linked, then the entry side proved the kernel lacks multi.
    assert_eq!(mock.calls.borrow().len(), 2);
}

fn multi_link(program: &'static str, slots: Vec<u32>) -> RegisteredLink {
    RegisteredLink::MultiUProbe {
        program,
        slots,
        fds: Vec::new(),
        registration: None,
    }
}

#[test]
fn multi_link_registry_reports_members_program_and_no_context() {
    let link = multi_link("p11_entry", vec![3, 7]);
    assert_eq!(link.slots(), &[3, 7]);
    assert!(matches!(
        link.producer(),
        ProducerProgram::UProbe("p11_entry")
    ));
    assert_eq!(link.context(), None);
    let link = multi_link("p11_return", vec![9]);
    assert!(matches!(
        link.producer(),
        ProducerProgram::UProbe("p11_return")
    ));
}

#[test]
fn partial_multi_member_detected_whole_bundle_is_not() {
    let links = vec![multi_link("p11_return", vec![3, 7])];
    assert_eq!(
        find_partial_multi_member(&links, &BTreeSet::from([7, 9])),
        Some(7)
    );
    assert_eq!(
        find_partial_multi_member(&links, &BTreeSet::from([3, 7])),
        None
    );
    assert_eq!(
        find_partial_multi_member(&links, &BTreeSet::from([9])),
        None
    );
    assert_eq!(find_partial_multi_member(&[], &BTreeSet::from([7])), None);
}

#[test]
fn slot_coverage_sees_multi_members() {
    let links = vec![multi_link("p11_return", vec![3, 7])];
    assert!(links_cover_slot(&links, 7));
    assert!(!links_cover_slot(&links, 9));
    assert!(!links_cover_slot(&[], 7));
}

#[test]
fn rebuild_closure_collects_every_affected_member() {
    let links = vec![
        multi_link("p11_return", vec![0, 1, 2]),
        multi_link("p11_entry", vec![0, 1, 2]),
        multi_link("p11_return", vec![5, 6]),
        multi_link("p11_entry", vec![5, 6]),
    ];
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([1])),
        Some(BTreeSet::from([0, 1, 2])),
        "a partially retired group rebuilds every member, survivors included"
    );
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([0, 1, 2])),
        None,
        "a wholly retired bundle detaches with no rebuild"
    );
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([9])),
        None,
        "an unlinked slot never triggers a rebuild"
    );
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::new()),
        None,
        "an empty retirement never triggers a rebuild"
    );
    assert_eq!(
        plan_group_rebuild(&[], &BTreeSet::from([1])),
        None,
        "no links means no groups to rebuild"
    );
}

#[test]
fn rebuild_closure_follows_entry_subset_bundles() {
    // An entry-refused member left the return bundle wider than the
    // entry bundle; retiring the refused member still rebuilds the
    // entry side that shares its surviving sibling.
    let links = vec![
        multi_link("p11_return", vec![0, 1]),
        multi_link("p11_entry", vec![0]),
    ];
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([1])),
        Some(BTreeSet::from([0, 1]))
    );
}

#[test]
fn rebuild_closure_is_transitive_over_overlapping_bundles() {
    let links = vec![
        multi_link("p11_return", vec![0, 1]),
        multi_link("p11_return", vec![1, 2]),
    ];
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([0])),
        Some(BTreeSet::from([0, 1, 2]))
    );
}

#[test]
fn affected_group_count_covers_disturbed_bundles_once() {
    let links = vec![
        multi_link("p11_return", vec![0, 1, 2]),
        multi_link("p11_entry", vec![0, 1]),
        multi_link("p11_return", vec![5, 6]),
        multi_link("p11_entry", vec![5, 6]),
    ];
    assert_eq!(
        affected_group_count(&links, &BTreeSet::from([0, 1, 2])),
        1,
        "both sides of one group count once"
    );
    assert_eq!(
        affected_group_count(&links, &BTreeSet::from([1, 5])),
        2,
        "members from two groups count both"
    );
    assert_eq!(
        affected_group_count(&links, &BTreeSet::from([9])),
        0,
        "unlinked members disturb no group"
    );
}

type DropRecord = std::rc::Rc<std::cell::RefCell<Vec<Vec<String>>>>;

fn rebuild_drops() -> (DropRecord, impl FnMut(Vec<MultiLinkBundle<MockLink>>)) {
    let drops = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let record = {
        let drops = std::rc::Rc::clone(&drops);
        move |bundles: Vec<MultiLinkBundle<MockLink>>| {
            drops.borrow_mut().push(
                bundles
                    .iter()
                    .map(|bundle| bundle.program.to_string())
                    .collect(),
            );
        }
    };
    (drops, record)
}

#[test]
fn reattach_all_good_returns_before_entries_with_completions() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, _| None),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(bundles.len(), 4);
    assert_eq!(outcome.successful.len(), 8);
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.completed.len(), 4);
    assert!(
        outcome.completed.iter().all(|(_, at)| *at == Some(9)),
        "reactivation carries the clock"
    );
    assert!(drops.borrow().is_empty(), "no rollback without a partial");
    assert_eq!(mock.calls.borrow().len(), 4);
}

#[test]
fn reattach_entry_partial_drops_member_and_reattaches_the_rest() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 1);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            if !is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 1);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_entry at /a.so+0x18: "),
        "unexpected failure: {}",
        outcome.failures[0].1
    );
    let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(completed, BTreeSet::from([0, 2, 3]));
    assert_eq!(
        outcome.successful.len(),
        6,
        "only kept links count as successful"
    );
    // The dirty round's bundles drop entries-first; the clean group is
    // never detached and the failed member leaves no link behind.
    assert_eq!(drops.borrow().len(), 1);
    assert_eq!(
        drops.borrow()[0],
        vec!["p11_entry".to_string(), "p11_return".to_string()],
        "one rollback round, entries before returns"
    );
    assert_eq!(bundles.len(), 4);
    for bundle in &bundles {
        assert!(
            !bundle.slots.contains(&1),
            "slot 1 keeps no rebuilt link: {bundle:?}"
        );
    }
    let group_b: Vec<_> = bundles
        .iter()
        .filter(|bundle| bundle.slots == vec![2, 3])
        .collect();
    assert_eq!(group_b.len(), 2, "group B attaches once and is kept");
    assert!(
        !outcome.successful.contains(&(1, ProbeSide::Return)),
        "the dropped return endpoint is not reported successful"
    );
    let returns = mock
        .calls
        .borrow()
        .iter()
        .filter(|(_, is_return, _)| *is_return)
        .count();
    assert_eq!(
        returns, 3,
        "group A retries its return once, group B attaches once"
    );
}

/// F-45: a member whose return was refused in a dirty round (another
/// member was entry-partial) is not re-rounded, so its refusal is
/// recorded once — not again with every retry of the remainder.
#[test]
fn reattach_records_a_return_refusal_once_beside_an_entry_partial() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let return_poison = grouped_offset(&groups, 0);
    let entry_poison = grouped_offset(&groups, 1);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            let poison = if is_return {
                return_poison
            } else {
                entry_poison
            };
            sites
                .iter()
                .any(|(offset, _)| *offset == poison)
                .then(|| io::Error::from_raw_os_error(libc::EINVAL))
        }),
    };
    let (_drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    let failed: Vec<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        failed,
        vec![0, 1],
        "one failure per refused member: {:?}",
        outcome.failures
    );
    let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(completed, BTreeSet::from([2, 3]));
    for bundle in &bundles {
        assert!(
            !bundle.slots.contains(&0) && !bundle.slots.contains(&1),
            "no refused member keeps a link: {bundle:?}"
        );
    }
}

#[test]
fn reattach_return_poison_fails_member_without_entry_attempt() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 3);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            if is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 3);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_return at /b.so+0x28: "),
        "unexpected failure: {}",
        outcome.failures[0].1
    );
    let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(completed, BTreeSet::from([0, 1, 2]));
    assert!(
        drops.borrow().is_empty(),
        "a return refusal leaves no partial link to roll back"
    );
    assert!(
        bundles
            .iter()
            .any(|b| b.program == "p11_return" && b.slots == vec![2]),
        "group B return narrows to its survivor: {bundles:?}"
    );
}

#[test]
fn reattach_persistent_entry_poison_terminates_with_no_links() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 4);
    assert!(outcome.completed.is_empty());
    assert!(outcome.successful.is_empty());
    assert!(bundles.is_empty(), "no member keeps a partial link");
    assert_eq!(drops.borrow().len(), 2, "one rollback round per group");
    let returns = mock
        .calls
        .borrow()
        .iter()
        .filter(|(_, is_return, _)| *is_return)
        .count();
    assert_eq!(
        returns, 2,
        "a fully poisoned group never retries its return"
    );
}

#[test]
fn reattach_exhaustion_stops_with_explicit_remainder() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::EMFILE))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 4);
    assert_eq!(outcome.failures[0].0, 0);
    assert!(
        outcome.failures[0].1.contains("fd table exhausted"),
        "first failure keeps the shared summary: {}",
        outcome.failures[0].1
    );
    for (slot, reason) in outcome.failures.iter().skip(1) {
        assert!(
            reason.contains("was not reattached"),
            "slot {slot} is explicitly unattempted, never silent: {reason}"
        );
    }
    assert!(outcome.completed.is_empty());
    assert!(bundles.is_empty(), "the exhausted round keeps no links");
    assert_eq!(drops.borrow().len(), 1);
    assert!(
        mock.calls
            .borrow()
            .iter()
            .all(|(_, _, sites)| sites.iter().all(|(offset, _)| *offset < 0x20)),
        "group B is never attempted after exhaustion"
    );
}

#[test]
fn reattach_unsupported_aborts_every_remaining_member() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, _| Some(io::Error::from_raw_os_error(libc::ENOTSUP))),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 4);
    for (slot, reason) in &outcome.failures {
        assert!(
            reason.contains("multi-uprobe unsupported"),
            "slot {slot} names the abort: {reason}"
        );
    }
    assert!(outcome.completed.is_empty());
    assert!(bundles.is_empty());
    assert!(drops.borrow().is_empty());
    assert_eq!(mock.calls.borrow().len(), 1);
}

fn retained_target(index: u32, path: &str) -> RetainedStaticTarget {
    let slot = group_slot(index, 1, SlotSemantics::COUNT_ONLY);
    let targets = group_targets(&[(index, path, ElfAbi::Lp64)]);
    let (path, abi) = targets.get(&index).cloned().unwrap();
    RetainedStaticTarget {
        slot,
        path,
        abi,
        held: None,
    }
}

/// The strided static-side walk the cadence receipt proof resumes
/// agrees with the whole-set membership test for every slot and
/// every stride size, including strides that split a multi link's
/// member list and walks that end early.
#[test]
fn static_sides_stride_agrees_with_the_side_set() {
    use crate::semantic_capture::{SidesStep, SidesWalk};
    let multi = |program: &'static str, slots: Vec<u32>| RegisteredLink::MultiUProbe {
        program,
        slots,
        fds: vec![Hook::unguarded(File::open("/dev/null").unwrap())],
        registration: None,
    };
    let links = vec![
        multi("p11_entry", (0..100).collect()),
        multi("p11_return", (0..100).filter(|slot| *slot != 57).collect()),
        RegisteredLink::UProbe {
            program: "p11_entry",
            slot: 200,
            hook: dummy_hook(),
            registration: None,
        },
        RegisteredLink::UProbe {
            program: "p11_return",
            slot: 200,
            hook: dummy_hook(),
            registration: None,
        },
        RegisteredLink::UProbe {
            program: "p11_entry",
            slot: 201,
            hook: dummy_hook(),
            registration: None,
        },
    ];
    let sides = current_static_sides_from(&links);
    for slot in (0..110).chain([200, 201, 202]) {
        let expected =
            sides.contains(&(slot, ProbeSide::Entry)) && sides.contains(&(slot, ProbeSide::Return));
        for stride in [1, 7, 64, usize::MAX] {
            let mut walk = SidesWalk::default();
            let mut strides = 0;
            let verdict = loop {
                strides += 1;
                assert!(strides < 1_000, "the walk always advances");
                match static_sides_stride_from(&links, slot, &mut walk, stride) {
                    SidesStep::More => continue,
                    verdict => break verdict,
                }
            };
            assert_eq!(
                verdict == SidesStep::Found,
                expected,
                "slot {slot} stride {stride}"
            );
        }
    }
    // Total units across all strides stay within one visit of each
    // link plus each member compared.
    let members: usize = links.iter().map(|link| link.slots().len()).sum();
    let mut walk = SidesWalk::default();
    let mut strides = 0;
    while static_sides_stride_from(&links, 202, &mut walk, 64) == SidesStep::More {
        strides += 1;
    }
    assert!(strides < (links.len() + members).div_ceil(64));
    for link in links {
        std::mem::forget(link);
    }
}

#[test]
fn pid_continuity_attach_start_precedes_first_return_and_completion() {
    use pid_continuity::{AttachBaseline, NativeAttempt, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let slots = [target.slot.clone(), sibling.slot.clone()];
    let retained = BTreeMap::from([(0, target), (1, sibling)]);
    let mut pairs = PairBook::default();
    let mut links = Vec::new();
    let times = std::cell::RefCell::new(std::collections::VecDeque::from([10, 20, 40, 50]));
    let calls = std::cell::RefCell::new(Vec::new());
    let outcome = attach_targets_observed_with(&slots, CapturePolicy::AggregateOnly, false,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, point| NativeAttempt::run(|| times.borrow_mut().pop_front(), || {
                assert!(matches!(point.location, UProbeAttachLocation::AbsoluteOffset(offset) if offset == slot.file_offset));
                calls.borrow_mut().push((program, slot.index));
                links.push(RegisteredLink::MultiUProbe {
                    program, slots: vec![slot.index],
                    fds: vec![Hook::unguarded(File::open("/dev/null")?)], registration: pairs.register(),
                });
                Ok(())
            }), |_| Some(55)).unwrap();
    assert_eq!(
        *calls.borrow(),
        [
            ("p11_return", 0),
            ("p11_return", 1),
            ("p11_entry", 0),
            ("p11_entry", 1)
        ]
    );
    let completions = std::cell::Cell::new(60);
    pairs.seal(
        &outcome.continuity_rounds,
        Some(AttachBaseline { loss: 7, fault: 0 }),
        Some(0),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || {
            let now = completions.get();
            completions.set(now + 10);
            Some(now)
        },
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
    assert_eq!((first.started_ns, first.completed_ns), (10, 60));
    assert!(
        first.started_ns < 30 && first.completed_ns > 30,
        "EXEC between return and entry cannot look like a completed earlier generation"
    );
    let second = pairs
        .stamp_for(
            &slots[1],
            &pins,
            &links,
            &current_static_sides_from(&links),
            &retained,
        )
        .unwrap();
    assert_eq!((second.started_ns, second.completed_ns), (20, 70));
    assert_eq!(
        outcome.completed,
        [(0, Some(55)), (1, Some(55))],
        "private stamps do not replace existing public completion samples"
    );
}

#[test]
fn pid_continuity_multi_invalidates_connected_survivors_before_detach() {
    use pid_continuity::{AttachBaseline, AttachRound, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let targets: Vec<_> = (0..4)
        .map(|index| {
            let mut target = target.clone();
            target.slot.index = index;
            target.slot.file_offset += u64::from(index) * 8;
            target
        })
        .collect();
    let mut pairs = PairBook::default();
    let mut links = Vec::new();
    let mut retained = BTreeMap::new();
    let bundles = [
        ("p11_return", vec![0, 1]),
        ("p11_entry", vec![0]),
        ("p11_entry", vec![1, 2]),
        ("p11_return", vec![2]),
        ("p11_return", vec![3]),
        ("p11_entry", vec![3]),
    ]
    .into_iter()
    .map(|(program, slots)| MultiLinkBundle {
        program,
        slots,
        links: vec![File::open("/dev/null").unwrap().into()],
    })
    .collect();
    publish_kept_multi_bundles(&mut links, &mut retained, bundles, &targets, &mut pairs);
    pairs.seal(
        &[
            AttachRound {
                slots: vec![0, 1, 2],
                started_ns: Some(10),
                last_call_ns: Some(20),
            },
            AttachRound {
                slots: vec![3],
                started_ns: Some(10),
                last_call_ns: Some(20),
            },
        ],
        Some(AttachBaseline { loss: 0, fault: 0 }),
        Some(0),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(30),
    );
    let requested = BTreeSet::from([0]);
    let affected = plan_group_rebuild(&links, &requested).unwrap();
    assert_eq!(affected, BTreeSet::from([0, 1, 2]));
    pairs.invalidate(&affected);
    let detached = extract_selected_links(&mut links, &mut pairs, |link| {
        link.slots().iter().any(|slot| affected.contains(slot))
    });
    let failures = detach_selected_with(
        detached
            .into_iter()
            .map(|link| (link.producer(), link))
            .collect(),
        |link| {
            for target in targets.iter().take(3) {
                assert!(pairs.recorded_generation(target.slot.index).is_none());
                assert!(
                    pairs
                        .stamp_for(
                            &target.slot,
                            &pins,
                            &links,
                            &current_static_sides_from(&links),
                            &retained
                        )
                        .is_none(),
                    "all transitive survivors are invalid before the first native detach"
                );
            }
            assert!(
                pairs
                    .stamp_for(
                        &targets[3].slot,
                        &pins,
                        &links,
                        &current_static_sides_from(&links),
                        &retained
                    )
                    .is_some()
            );
            drop(link);
            Err(io::Error::other("scripted native detach failure").into())
        },
    );
    assert_eq!(failures.len(), 4);
    assert!(
        attachment_admission(
            &failures.iter().map(ToString::to_string).collect::<Vec<_>>(),
            true
        )
        .is_err()
    );
}
