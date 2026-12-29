use slot_fixtures::{group_member_indices, group_slot, group_targets, grouped_offset, test_slot};

#[test]
fn groups_split_by_attach_path_and_entry_program() {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Ilp32),
    ]);
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, true, &targets);
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0].path, PathBuf::from("/a.so"));
    assert_eq!(groups[0].entry_program, "p11_entry");
    assert_eq!(group_member_indices(&groups[0]), vec![0, 1]);
    assert_eq!(groups[1].path, PathBuf::from("/b.so"));
    assert_eq!(groups[1].entry_program, "p11_entry");
    assert_eq!(group_member_indices(&groups[1]), vec![2]);
    assert_eq!(groups[2].path, PathBuf::from("/b.so"));
    assert_eq!(groups[2].entry_program, "p11_entry_ia32");
    assert_eq!(group_member_indices(&groups[2]), vec![3]);
    for group in &groups {
        for member in &group.members {
            assert_eq!(member.offset, member.slot.file_offset);
            assert_eq!(
                member.cookie,
                attach_cookie(member.slot.index, member.slot.descriptor_index)
            );
        }
    }
}

#[test]
fn groups_sort_scrambled_members_deterministically() {
    let slots = vec![
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Lp64),
    ]);
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    assert_eq!(groups.len(), 2);
    assert_eq!(group_member_indices(&groups[0]), vec![0, 1]);
    assert_eq!(group_member_indices(&groups[1]), vec![2, 3]);
}

type MockLink = Vec<(u64, u64)>;

type MockCall = (String, bool, Vec<(u64, u64)>);
type MockFail = dyn Fn(&str, &[(u64, u64)], bool) -> Option<io::Error>;

struct MockGroup {
    calls: std::cell::RefCell<Vec<MockCall>>,
    fail: Box<MockFail>,
}

impl MockGroup {
    fn leaf(
        &self,
    ) -> impl FnMut(&'static str, &Path, &[(u64, u64)], bool) -> io::Result<MockLink> + '_ {
        |program, path, sites, is_return| {
            self.calls
                .borrow_mut()
                .push((program.to_string(), is_return, sites.to_vec()));
            if let Some(error) = (self.fail)(path.to_str().unwrap(), sites, is_return) {
                return Err(error);
            }
            Ok(sites.to_vec())
        }
    }

    fn programs_called(&self) -> Vec<(String, bool)> {
        self.calls
            .borrow()
            .iter()
            .map(|(program, is_return, _)| (program.clone(), *is_return))
            .collect()
    }
}

fn two_groups() -> (Vec<crate::plan::Slot>, BTreeMap<u32, (PathBuf, ElfAbi)>) {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Lp64),
    ]);
    (slots, targets)
}

#[test]
fn multi_all_good_links_return_before_entry_per_group() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    assert_eq!(groups.len(), 2);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, _| None),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert_eq!(bundles.len(), 4);
    for bundle in &bundles {
        assert_eq!(bundle.links.len(), 1);
        assert_eq!(bundle.slots.len(), 2);
    }
    assert_eq!(bundles[0].program, "p11_return");
    assert_eq!(bundles[1].program, "p11_entry");
    assert_eq!(bundles[2].program, "p11_return");
    assert_eq!(bundles[3].program, "p11_entry");
    assert_eq!(outcome.successful.len(), 8);
    assert!(outcome.failures.is_empty());
    assert!(!outcome.exhausted);
    assert_eq!(outcome.completed.len(), 4);
    assert!(
        outcome.completed.iter().all(|(_, at)| *at == Some(7)),
        "completed carries the clock"
    );
    assert_eq!(mock.calls.borrow().len(), 4);
    let called: Vec<(String, bool)> = mock.programs_called();
    let called: Vec<(&str, bool)> = called.iter().map(|(p, r)| (p.as_str(), *r)).collect();
    assert_eq!(
        called,
        vec![
            ("p11_return", true),
            ("p11_entry", false),
            ("p11_return", true),
            ("p11_entry", false),
        ]
    );
}

#[test]
fn multi_poison_return_refusal_skips_entry_for_that_member() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 1);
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
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert_eq!(outcome.successful.len(), 6);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 1);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_return at /a.so+0x18: ")
    );
    assert_eq!(outcome.completed.len(), 3);
    // Entry never saw the refused member's offset.
    for (program, is_return, sites) in mock.calls.borrow().iter() {
        if program == "p11_entry" && !is_return {
            assert!(
                sites.iter().all(|(offset, _)| *offset != poison),
                "entry must exclude return-refused members"
            );
        }
    }
    let return_a = bundles.iter().find(|b| b.program == "p11_return").unwrap();
    assert_eq!(return_a.slots, vec![0]);
}

#[test]
fn multi_entry_poison_leaves_return_and_records_entry_failure() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 3);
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
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert_eq!(outcome.successful.len(), 7);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 3);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_entry at /b.so+0x28: ")
    );
    assert_eq!(outcome.completed.len(), 3);
    // The return endpoint stays successful without its entry.
    assert!(outcome.successful.contains(&(3, ProbeSide::Return)));
    assert!(!outcome.successful.contains(&(3, ProbeSide::Entry)));
    assert_eq!(bundles.len(), 4);
}

#[test]
fn multi_permission_error_fails_the_side_and_continues() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|path, _, _| {
            if path == "/a.so" {
                Some(io::Error::from_raw_os_error(libc::EPERM))
            } else {
                None
            }
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    // Group /a.so refused wholesale (one fail-fast attempt, no entry
    // attempts); group /b.so attached fully.
    let calls = mock.calls.borrow();
    assert_eq!(calls.len(), 3);
    for (program, _, sites) in calls.iter() {
        if program == "p11_entry" {
            assert!(
                sites.iter().all(|(offset, _)| *offset >= 0x20),
                "no entry attempts for the refused group"
            );
        }
    }
    assert_eq!(outcome.successful.len(), 4);
    assert_eq!(outcome.failures.len(), 2);
    assert_eq!(bundles.len(), 2);
    assert!(bundles.iter().all(|b| b.slots == vec![2, 3]));
}

#[test]
fn multi_exhaustion_ends_the_run_with_a_summary() {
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
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert!(outcome.exhausted);
    // The summary first, then slot 1 (return-only) and the unattempted
    // group's slots 2 and 3, each failed explicitly.
    assert_eq!(
        outcome
            .failures
            .iter()
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert_eq!(outcome.failures[0].0, 0);
    assert_eq!(
        outcome.failures[0].1,
        "fd table exhausted attaching slot 0 (2 endpoints across 1 links); \
             raise RLIMIT_NOFILE (ulimit -n) and retry"
    );
    // Partial links are kept; later groups are never attempted.
    assert_eq!(bundles.len(), 1);
    assert_eq!(bundles[0].program, "p11_return");
    assert!(
        mock.calls
            .borrow()
            .iter()
            .all(|(_, _, sites)| sites.len() <= 2)
    );
    assert_eq!(outcome.successful.len(), 2);
    assert!(outcome.completed.is_empty());
}

#[test]
fn multi_exhaustion_fails_every_unfinished_member_explicitly() {
    for (failed_path, failed_return, expected_failures, expected_completed) in [
        ("/a.so", true, vec![0, 1, 2, 3], vec![]),
        ("/a.so", false, vec![0, 1, 2, 3], vec![]),
        ("/b.so", true, vec![2, 3], vec![0, 1]),
        ("/b.so", false, vec![2, 3], vec![0, 1]),
    ] {
        let case = format!("{failed_path} return={failed_return}");
        let (slots, targets) = two_groups();
        let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
        let mock = MockGroup {
            calls: std::cell::RefCell::new(Vec::new()),
            fail: Box::new(move |path, _, is_return| {
                (path == failed_path && is_return == failed_return)
                    .then(|| io::Error::from_raw_os_error(libc::EMFILE))
            }),
        };
        let (bundles, outcome) =
            attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
        assert!(outcome.exhausted, "{case}");
        let failed: Vec<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        let completed: Vec<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
        assert_eq!(failed, expected_failures, "{case}");
        assert_eq!(completed, expected_completed, "{case}");
        assert!(
            outcome.failures[0]
                .1
                .starts_with(&format!("fd table exhausted attaching slot {}", failed[0])),
            "{case}: {}",
            outcome.failures[0].1
        );
        for (slot, reason) in &outcome.failures[1..] {
            assert!(
                reason.contains(&format!("before slot {slot} was fully attached")),
                "{case}: slot {slot} must fail explicitly: {reason}"
            );
        }
        // A kept bundle belongs wholly to completed or wholly to failed
        // members, so callers detach it whole without a group rebuild.
        for bundle in &bundles {
            let all_completed = bundle.slots.iter().all(|slot| completed.contains(slot));
            let all_failed = bundle.slots.iter().all(|slot| failed.contains(slot));
            assert!(
                all_completed || all_failed,
                "{case}: split bundle {:?}",
                bundle.slots
            );
        }
    }
}

#[test]
fn counter_bank_multi_diagnostics_stay_within_precharged_utf8_bound() {
    let path = Path::new("/proc/self/fd/2147483647");
    for program in ["p11_counter_bank_entry", "p11_counter_bank_return"] {
        for errno in [i32::MIN, libc::EMFILE, i32::MAX] {
            let message = group_site_failure(
                program,
                path,
                u64::MAX,
                &io::Error::from_raw_os_error(errno),
            );
            assert!(message.starts_with(program));
            assert!(message.contains("/proc/self/fd/2147483647+0xffffffffffffffff"));
            assert!(message.ends_with(&format!("errno {errno}")));
            assert!(message.len() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
            assert!(message.capacity() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        }
        let error = io::Error::other("界".repeat(COUNTER_GROUP_DIAGNOSTIC_BYTES));
        let message = group_site_failure(program, Path::new("/tmp/界.so"), 7, &error);
        assert!(message.contains("<invalid FD path>+0x7: errno unavailable"));
        assert!(!message.contains('界'));
        assert!(message.len() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        assert!(message.capacity() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        assert!(!counter_attach_path_is_valid(Path::new("/tmp/界.so")));
        assert!(!counter_attach_path_is_valid(Path::new(
            "/proc/self/fd/12345678901"
        )));
    }
    // These unchanged exhaustion messages also enter Counts' retained
    // failures. Include their actual format capacity, not only text length.
    for (_, message) in [
        unfinished_after_exhaustion(u32::MAX, false),
        unfinished_after_exhaustion(u32::MAX, true),
        exhausted_multi(u32::MAX, usize::MAX, usize::MAX, false),
        exhausted_multi(u32::MAX, usize::MAX, usize::MAX, true),
    ] {
        assert!(message.len() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        assert!(message.capacity() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
    }
    // Detailed keeps the original path and complete error text, including
    // UTF-8 byte growth. The bounded format belongs only to Counts roots.
    let error = io::Error::other("provider 界 failure");
    assert_eq!(
        group_site_failure("p11_return", Path::new("/tmp/界.so"), 0x123, &error),
        "p11_return at /tmp/界.so+0x123: provider 界 failure"
    );
}

// Exercise actual grouping and registered ownership with real file FDs.
// Matching kernel-link qualification remains in the separate native cells.
#[test]
fn counter_bank_multi_groups_use_fixed_roots_and_exact_cookies() {
    let (_fixture, pins, mut first, mut second, _) =
        counter_banks::tests::growth_provider_fixture();
    first.index = 511;
    first.descriptor_index = 17;
    first.file_offset = 0x80;
    second.index = 512;
    second.descriptor_index = 18;
    second.file_offset = 0x90;
    let mut third = first.clone();
    third.index = 513;
    third.descriptor_index = 19;
    third.file_offset = 0xa0;
    let slots = vec![second, third, first];
    let targets: BTreeMap<_, _> = slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                (
                    pins.attach_path_for(slot.object).unwrap(),
                    pins.abi_for(slot.object).unwrap(),
                ),
            )
        })
        .collect();
    let groups: Vec<StaticGroup> = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Counter(CounterMode::Counts),
        false,
        &targets,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        false,
        false,
    )
    .unwrap();
    assert_eq!(groups.len(), 2);
    assert!(
        groups
            .iter()
            .all(|group| group.entry_program == "p11_counter_bank_entry"
                && group.return_program == "p11_counter_bank_return")
    );
    type RecordedMultiCall = (&'static str, Vec<(u64, u64)>, bool);
    let mut calls: Vec<RecordedMultiCall> = Vec::new();
    let (bundles, outcome) = attach_target_groups_with(
        &groups,
        |_| Some(7),
        |program, _, sites, is_return| {
            calls.push((program, sites.to_vec(), is_return));
            Ok(tempfile::tempfile().unwrap().into())
        },
    )
    .unwrap();
    let _: &Vec<MultiLinkBundle<OwnedFd>> = &bundles;
    assert_eq!(calls.len(), 4);
    for pair in calls.as_chunks::<2>().0 {
        assert_eq!((pair[0].0, pair[0].2), ("p11_counter_bank_return", true));
        assert_eq!((pair[1].0, pair[1].2), ("p11_counter_bank_entry", false));
        assert_eq!(pair[0].1, pair[1].1);
    }
    let mut sites: Vec<_> = calls
        .iter()
        .filter(|call| !call.2)
        .flat_map(|call| call.1.iter().copied())
        .collect();
    sites.sort_unstable_by_key(|site| site.1);
    assert_eq!(
        sites,
        [
            (0x80, 0x0000_0011_0000_01ff),
            (0x90, 0x0000_0012_0000_0200),
            (0xa0, 0x0000_0013_0000_0201),
        ]
    );
    let mut completed: Vec<_> = outcome.completed.iter().map(|(index, _)| *index).collect();
    completed.sort_unstable();
    assert_eq!(
        completed,
        [511, 512, 513],
        "each original slot is acknowledged exactly once"
    );
    assert_eq!(outcome.successful.len(), 6);
    assert!(outcome.failures.is_empty() && !outcome.exhausted);
    let mut links: Vec<RegisteredLink> = Vec::new();
    let mut pairs = pid_continuity::PairBook::default();
    let reserved: Result<(), counter_banks::BankRefusal> =
        reserve_counter_multi_link_capacity(&mut links, 1);
    reserved.unwrap();
    let called = std::cell::Cell::new(false);
    let invalid: io::Result<()> = retain_counter_multi_leaf(
        &mut links,
        &mut pairs,
        "p11_counter_bank_return",
        &[(0x80, 0x0000_0011_0000_01ff)],
        &BTreeMap::new(),
        || {
            called.set(true);
            Ok(tempfile::tempfile().unwrap().into())
        },
    );
    assert!(
        invalid.is_err() && !called.get() && links.is_empty(),
        "unknown cookie refuses before the native leaf"
    );
    for (policy, unsafe_object, bad_abi) in [
        (CapturePolicy::Allowlisted, false, false),
        (CapturePolicy::AggregateOnly, true, false),
        (CapturePolicy::AggregateOnly, false, true),
        (CapturePolicy::AggregateOnly, false, false),
    ] {
        let mut target_facts = targets.clone();
        if bad_abi {
            target_facts.get_mut(&511).unwrap().1 = ElfAbi::Ilp32;
        }
        let refused: Result<Vec<StaticGroup>> = group_static_slots_with_roots(
            &slots,
            policy,
            unsafe_object,
            &target_facts,
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        );
        assert!(refused.is_err());
    }
    let detailed = group_static_slots(&slots, CapturePolicy::AggregateOnly, false, &targets);
    assert!(
        detailed
            .iter()
            .all(|group| group.entry_program == "p11_entry")
    );
}

/// The ia32 twin of counter grouping: a Counter policy with bank roots
/// and an ia32 (Ilp32) slot refuses at the LP64 guard — past the earlier
/// policy-mismatch arm — naming the mode. The Lp64 twin is accepted.
/// All three modes reach this guard through the public CLI.
#[test]
fn counter_grouping_refuses_ia32_slots_per_mode_with_lp64_twin() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let (_fixture, pins, first, _, _) = counter_banks::tests::growth_provider_fixture();
        let slots = vec![first.clone()];
        let targets: BTreeMap<_, _> = slots
            .iter()
            .map(|slot| {
                (
                    slot.index,
                    (
                        pins.attach_path_for(slot.object).unwrap(),
                        pins.abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let accepted = group_static_slots_with_roots(
            &slots,
            CapturePolicy::Counter(mode),
            false,
            &targets,
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        );
        assert!(accepted.is_ok(), "{mode:?} Lp64 twin groups");
        let mut ia32 = targets.clone();
        ia32.get_mut(&first.index).unwrap().1 = ElfAbi::Ilp32;
        let error = group_static_slots_with_roots(
            &slots,
            CapturePolicy::Counter(mode),
            false,
            &ia32,
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        )
        .expect_err("ia32 slot must refuse grouping");
        let text = format!("{error:#}");
        assert!(
            text.contains("requires an LP64 retained-FD attach path"),
            "{mode:?}: {text}"
        );
        assert!(
            text.contains(mode.name()),
            "{mode:?}: refusal names the mode: {text}"
        );
        assert!(
            !text.contains("fixed aggregate-only roots"),
            "{mode:?}: past the policy-mismatch arm: {text}"
        );
        // The missing-facts refusal names the mode too.
        let mut missing = targets.clone();
        missing.remove(&first.index);
        let error = group_static_slots_with_roots(
            &slots,
            CapturePolicy::Counter(mode),
            false,
            &missing,
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        )
        .expect_err("missing facts must refuse grouping");
        let text = format!("{error:#}");
        assert!(
            text.contains("target facts missing before grouping"),
            "{mode:?}: {text}"
        );
        assert!(
            text.contains(mode.name()),
            "{mode:?}: refusal names the mode: {text}"
        );
    }
    // Fallback when neither the policy nor preparation pins a mode.
    let (_fixture, pins, first, _, _) = counter_banks::tests::growth_provider_fixture();
    let slots = vec![first.clone()];
    let mut ia32: BTreeMap<_, _> = slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                (
                    pins.attach_path_for(slot.object).unwrap(),
                    pins.abi_for(slot.object).unwrap(),
                ),
            )
        })
        .collect();
    ia32.get_mut(&first.index).unwrap().1 = ElfAbi::Ilp32;
    let error = group_static_slots_with_roots(
        &slots,
        CapturePolicy::AggregateOnly,
        false,
        &ia32,
        StaticRoots::CounterBanks,
        None,
        false,
        false,
    )
    .expect_err("fallback must refuse grouping");
    let text = format!("{error:#}");
    assert!(
        text.contains("private counter grouping requires an LP64"),
        "fallback names counter: {text}"
    );
}

#[test]
fn counter_bank_multi_append_and_late_failure_preserve_old_groups() {
    for refusal in [None, Some(libc::EOPNOTSUPP), Some(libc::EMFILE)] {
        let (_fixture, pins, first, mut second, _) =
            counter_banks::tests::growth_provider_fixture();
        let old_slots: Vec<_> = (0..511)
            .map(|index| {
                let mut slot = first.clone();
                slot.index = index;
                slot.file_offset = 0x1000 + 16 * u64::from(index);
                slot
            })
            .collect();
        let mut addition = first.clone();
        addition.index = 511;
        addition.file_offset = 0x1000 + 16 * 511;
        second.index = 512;
        second.file_offset = 0x1000;
        let fresh = vec![addition, second];
        let all_targets: BTreeMap<_, _> = old_slots
            .iter()
            .chain(&fresh)
            .map(|slot| {
                (
                    slot.index,
                    (
                        pins.attach_path_for(slot.object).unwrap(),
                        pins.abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let old_groups: Vec<StaticGroup> = group_static_slots_with_roots(
            &old_slots,
            CapturePolicy::Counter(CounterMode::Counts),
            false,
            &all_targets,
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        )
        .unwrap();
        let fresh_groups: Vec<StaticGroup> = group_static_slots_with_roots(
            &fresh,
            CapturePolicy::Counter(CounterMode::Counts),
            false,
            &all_targets,
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        )
        .unwrap();
        assert_eq!(old_groups.len(), 1);
        assert_eq!(fresh_groups.len(), 2);
        let mut links: Vec<RegisteredLink> = Vec::new();
        let mut pairs = pid_continuity::PairBook::default();
        let reserved: Result<(), counter_banks::BankRefusal> =
            reserve_counter_multi_link_capacity(&mut links, old_slots.len());
        reserved.unwrap();
        let old_index: BTreeMap<_, _> = old_groups
            .iter()
            .flat_map(|group| &group.members)
            .map(|member| (member.cookie, member.slot.index))
            .collect();
        let (_, old_outcome): (Vec<MultiLinkBundle<()>>, AttachOutcome) =
            attach_target_groups_with(
                &old_groups,
                |_| Some(1),
                |program, _, sites, _| {
                    retain_counter_multi_leaf(
                        &mut links,
                        &mut pairs,
                        program,
                        sites,
                        &old_index,
                        || Ok(tempfile::tempfile().unwrap().into()),
                    )
                },
            )
            .unwrap();
        assert_eq!(old_outcome.completed.len(), 511);
        assert_eq!(links.len(), 2);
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
        let old_members: Vec<u32> = (0..511).collect();
        assert!(
            links
                .iter()
                .all(|link| link.slots() == old_members.as_slice())
        );
        let reserved: Result<(), counter_banks::BankRefusal> =
            reserve_counter_multi_link_capacity(&mut links, fresh.len());
        reserved.unwrap();
        let fresh_index: BTreeMap<_, _> = fresh_groups
            .iter()
            .flat_map(|group| &group.members)
            .map(|member| (member.cookie, member.slot.index))
            .collect();
        let mut native_calls = 0;
        let outcome: Result<(Vec<MultiLinkBundle<()>>, AttachOutcome), BackendFallbackRequired> =
            attach_target_groups_with(
                &fresh_groups,
                |_| Some(2),
                |program, _, sites, _| {
                    assert!(sites.iter().all(|(_, cookie)| {
                        fresh_index
                            .get(cookie)
                            .is_some_and(|slot| matches!(*slot, 511 | 512))
                    }));
                    retain_counter_multi_leaf(
                        &mut links,
                        &mut pairs,
                        program,
                        sites,
                        &fresh_index,
                        || {
                            native_calls += 1;
                            if native_calls == 3
                                && let Some(errno) = refusal
                            {
                                Err(io::Error::from_raw_os_error(errno))
                            } else {
                                Ok(tempfile::tempfile().unwrap().into())
                            }
                        },
                    )
                },
            );
        match refusal {
            None => {
                let (_, outcome) = outcome.unwrap();
                let completed: BTreeSet<_> = outcome
                    .completed
                    .into_iter()
                    .map(|(index, _)| index)
                    .collect();
                assert_eq!(completed, BTreeSet::from([511, 512]));
                assert!(!outcome.exhausted && outcome.failures.is_empty());
                assert_eq!(links.len(), 6);
            }
            Some(libc::EMFILE) => {
                let (_, outcome) = outcome.unwrap();
                assert!(outcome.exhausted);
                assert_eq!(
                    links.len(),
                    4,
                    "the successful fresh return/entry leaves remain owned"
                );
            }
            Some(_) => {
                assert!(outcome.is_err());
                assert_eq!(
                    links.len(),
                    4,
                    "late Unsupported cannot drop earlier acquired leaves inline"
                );
            }
        }
        assert!(
            original_fds
                .iter()
                .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        );
        assert!(
            links[..2]
                .iter()
                .all(|link| link.slots() == old_members.as_slice())
        );
        let requested = BTreeSet::from([511, 512]);
        let candidate_check: Result<()> = validate_counter_group_retirement(&links, &requested);
        candidate_check.unwrap();
        let selected = extract_selected_links(&mut links, &mut pairs, |link| {
            link.slots().iter().any(|slot| requested.contains(slot))
        });
        let selected = selected
            .into_iter()
            .map(|link| (link.producer(), link))
            .collect();
        let mut closed = Vec::new();
        let failures = detach_selected_with(selected, |link: RegisteredLink| {
            closed.push(link.producer());
            drop(link);
            Ok(())
        });
        assert!(failures.is_empty());
        assert!(closed.windows(2).all(|pair| !matches!(
            pair,
            [
                ProducerProgram::UProbe("p11_counter_bank_return"),
                ProducerProgram::UProbe("p11_counter_bank_entry")
            ]
        )));
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .all(|link| link.slots() == old_members.as_slice())
        );
        assert!(
            original_fds
                .iter()
                .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        );
    }
}
