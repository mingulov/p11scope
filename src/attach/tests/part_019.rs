use self::length_group_fixtures::{length_group_slot, length_group_slot_aliased};

/// Multi routing twin (§8.6, §12.1): flag on splits the length
/// endpoints out of their base groups into length groups (entry +
/// return always paired, never mixed) while every other group
/// keeps the base pair; flag off links the base pair everywhere
/// and selects no length program at any endpoint.
#[test]
fn journal_length_grouping_splits_length_endpoints_multi() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let slots = vec![
        length_group_slot(0, "C_Sign"),
        length_group_slot(1, "C_Encrypt"),
        length_group_slot(2, "C_SignInit"),
        length_group_slot(3, "C_Verify"),
    ];
    // Slots 0-2 share one provider path; slot 3 is a second path.
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/a.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Lp64),
    ]);
    // Flag on: length endpoints split into their own groups per path.
    let groups = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        true,
    )
    .unwrap();
    assert_eq!(
        groups.len(),
        3,
        "length splits /a.so, /b.so keeps one group"
    );
    for group in &groups {
        super::journal::validate_journal_group_pair(group.entry_program, group.return_program)
            .unwrap();
    }
    let length_groups: Vec<_> = groups
        .iter()
        .filter(|group| group.entry_program == LENGTH_PROGRAMS[0])
        .collect();
    assert_eq!(length_groups.len(), 2, "one length group per length path");
    for group in &length_groups {
        assert_eq!(group.return_program, LENGTH_PROGRAMS[1]);
    }
    assert_eq!(group_member_indices(length_groups[0]), vec![0, 1]);
    assert_eq!(group_member_indices(length_groups[1]), vec![3]);
    let base_groups: Vec<_> = groups
        .iter()
        .filter(|group| group.entry_program == PROGRAMS[0])
        .collect();
    assert_eq!(base_groups.len(), 1);
    assert_eq!(base_groups[0].return_program, PROGRAMS[1]);
    assert_eq!(group_member_indices(base_groups[0]), vec![2]);
    // Flag off: every group links the base pair; no endpoint links
    // a length program in either backend selection.
    let groups = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        false,
    )
    .unwrap();
    assert_eq!(groups.len(), 2, "flag off groups by path only");
    for group in &groups {
        assert_eq!(group.entry_program, PROGRAMS[0]);
        assert_eq!(group.return_program, PROGRAMS[1]);
    }
}

/// Per-backend link deltas (§8.3): on Multi the flag adds +G entry
/// links and +G return links (G = distinct length-endpoint paths);
/// on Singles the length pair substitutes the base pair at
/// already-linked sites (+0/+0, same link count, different
/// programs). Count-only descriptor-zero slots never take the
/// length pair in any mode.
#[test]
fn journal_length_grouping_counts_link_deltas() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let mut slots = vec![
        length_group_slot(0, "C_Sign"),
        length_group_slot(1, "C_SignInit"),
        length_group_slot(2, "C_Decrypt"),
    ];
    slots.push(group_slot(3, 0, SlotSemantics::COUNT_ONLY));
    assert_eq!(slots[3].descriptor_index, 0);
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/a.so", ElfAbi::Lp64),
    ]);
    let count_links = |groups: &[StaticGroup]| {
        (groups.len(), groups.len()) // one entry + one return link per group
    };
    let off = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        false,
    )
    .unwrap();
    let on = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        true,
    )
    .unwrap();
    // /a.so splits (length + base), /b.so holds only a length slot
    // and keeps one group: +1/+1 here. Each length path with base
    // siblings adds exactly one group (Multi +G/+G bounds it).
    assert_eq!(count_links(&off), (2, 2));
    assert_eq!(count_links(&on), (3, 3));
    for group in on
        .iter()
        .filter(|group| group_member_indices(group).contains(&3u32))
    {
        assert_eq!(group.entry_program, PROGRAMS[0], "count-only stays base");
        assert_eq!(group.return_program, PROGRAMS[1]);
    }
    // Singles substitution: the same slots take the same link
    // count in both modes, with per-slot program substitution.
    let off_plan = singles_journal_link_plan(&slots, false);
    let on_plan = singles_journal_link_plan(&slots, true);
    assert_eq!(off_plan.len(), slots.len());
    assert_eq!(on_plan.len(), slots.len(), "Singles +0/+0 links");
    for (index, entry, ret) in &off_plan {
        assert_eq!(*entry, PROGRAMS[0], "slot {index}: flag off entry");
        assert_eq!(*ret, PROGRAMS[1], "slot {index}: flag off return");
    }
    for (index, entry, ret) in &on_plan {
        let (want_entry, want_return) = if [0u32, 2u32].contains(index) {
            (LENGTH_PROGRAMS[0], LENGTH_PROGRAMS[1])
        } else {
            (PROGRAMS[0], PROGRAMS[1])
        };
        assert_eq!(*entry, want_entry, "slot {index}: flag on entry");
        assert_eq!(*ret, want_return, "slot {index}: flag on return");
    }
}

/// Multi routing twin (§8.6): a `C_Verify`/`C_VerifyFinal` slot
/// (canonical `C_Verify` descriptor, conflicting scalar args 4
/// vs 2) stays in a base group with the flag on, while a
/// single-name `C_VerifyFinal` slot splits into its own length
/// group. Length stays unavailable on the conflict, exact on
/// the single name.
#[test]
fn journal_length_grouping_keeps_conflicting_alias_on_base_multi() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let slots = vec![
        length_group_slot_aliased(0, "C_Verify", &["C_Verify", "C_VerifyFinal"]),
        length_group_slot_aliased(1, "C_VerifyFinal", &["C_VerifyFinal"]),
    ];
    assert_eq!(
        slots[0].descriptor_index,
        crate::kinds::function_id("C_Verify").unwrap() + 1
    );
    let targets = group_targets(&[(0, "/a.so", ElfAbi::Lp64), (1, "/a.so", ElfAbi::Lp64)]);
    let groups = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        true,
    )
    .unwrap();
    assert_eq!(groups.len(), 2, "conflict splits base from length");
    for group in &groups {
        super::journal::validate_journal_group_pair(group.entry_program, group.return_program)
            .unwrap();
        let members = group_member_indices(group);
        if members.contains(&0) {
            assert_eq!(members, vec![0]);
            assert_eq!(group.entry_program, PROGRAMS[0], "conflict stays base");
            assert_eq!(group.return_program, PROGRAMS[1]);
        } else {
            assert_eq!(members, vec![1]);
            assert_eq!(
                group.entry_program, LENGTH_PROGRAMS[0],
                "single takes length"
            );
            assert_eq!(group.return_program, LENGTH_PROGRAMS[1]);
        }
    }
}

/// Singles routing twin (§8.6): the same conflicting alias keeps
/// the base pair in the per-slot link plan with the flag on,
/// while the single-name slot substitutes the length pair.
/// A dynamic attach re-proves exactly the object it links, never the whole
/// pin set: the loader and export attach gates run per member, so an
/// all-objects re-verification would re-fstat every pinned file on every
/// arm. The attached object's own pin is still proved fresh on every
/// attach (fail closed); other objects are proved by their own attaches.
#[test]
fn dynamic_attaches_reverify_only_the_attached_object() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    fn contract(text: &str) -> bool {
        text.contains("check_object_unchanged(object)")
            && !text.contains("objects.check_unchanged()")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    for signature in [
        "    pub(crate) fn attach_dynamic_loader(",
        "    pub(crate) fn attach_dynamic_export(",
    ] {
        let text = body(source, signature);
        assert!(contract(text), "unscoped pin re-proof in {signature}");
        let start = source.find(signature).unwrap();
        let widened =
            source[start..].replacen("check_object_unchanged(object)", "check_unchanged()", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], widened)),
            "widened the re-proof in {signature}"
        );
        let dropped = source[start..].replacen("check_object_unchanged(object)", "Ok(true)", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], dropped)),
            "dropped the re-proof in {signature}"
        );
    }
}

#[test]
fn journal_length_link_plan_keeps_conflicting_alias_on_base_singles() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let slots = vec![
        length_group_slot_aliased(0, "C_Verify", &["C_Verify", "C_VerifyFinal"]),
        length_group_slot_aliased(1, "C_VerifyFinal", &["C_VerifyFinal"]),
    ];
    let plan = singles_journal_link_plan(&slots, true);
    assert_eq!(
        plan,
        vec![
            (0, PROGRAMS[0], PROGRAMS[1]),
            (1, LENGTH_PROGRAMS[0], LENGTH_PROGRAMS[1]),
        ]
    );
    let plan = singles_journal_link_plan(&slots, false);
    assert_eq!(
        plan,
        vec![(0, PROGRAMS[0], PROGRAMS[1]), (1, PROGRAMS[0], PROGRAMS[1]),]
    );
}

#[ignore = "privileged: real Detailed Session group rebuild"]
#[test]
fn stopped_session_rebuilds_no_group_lp64() -> anyhow::Result<()> {
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    // Two endpoints, one provider file: one shared Multi group.
    let (pins, plan) = cell.pin_and_plan(&[init, init + 1])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    let links = session.book.links.len();
    let covering = |session: &super::Session, slot: u32| {
        let covers = |link: &&super::RegisteredLink| link.slots().contains(&slot);
        session.book.links.iter().filter(covers).count()
    };
    anyhow::ensure!(covering(&session, 0) == 2 && covering(&session, 1) == 2);
    session.stop_gate().request_stop();
    anyhow::ensure!(session.mutation_stopped());
    let refused = session.detach_slots(&plan.slots[..1]).unwrap_err();
    anyhow::ensure!(
        refused.to_string().contains("keep their hooks"),
        "{refused:#}"
    );
    // Asked again, with a slot that never had a hook: that one keeps none.
    let mut linkless = plan.slots[0].clone();
    linkless.index = 7;
    let asked = [plan.slots[0].clone(), linkless];
    anyhow::ensure!(session.detach_slots(&asked).is_err());
    anyhow::ensure!(
        session.book.links.len() == links
            && covering(&session, 0) == 2
            && covering(&session, 1) == 2,
        "no link of the group is gone"
    );
    let kept: Vec<_> = session.kept_hooks().iter().collect();
    anyhow::ensure!(
        matches!(&kept[..], [(0, reason)] if reason.starts_with("slot 0 keeps its hooks")),
        "{kept:?}"
    );
    // The hooks are there and count: no attach failed.
    let failed = session.attach_failures();
    anyhow::ensure!(failed.is_empty(), "{failed:?}");
    // Nothing failed: the end closes every hook and says so.
    session.detach_producers()?;
    let failed = session.detach_failures();
    anyhow::ensure!(failed.is_empty(), "{failed:?}");
    anyhow::ensure!(session.book.links.is_empty());
    Ok(())
}

/// A hook without a slot that would not leave stops every change of the
/// slots' hooks too, except one: a whole group needs nothing back and goes.
/// Then nothing takes its place, and each slot is told as unwatched.
#[ignore = "privileged: real Detailed Session group rebuild"]
#[test]
fn stopped_session_lets_a_whole_group_go_and_replaces_nothing_lp64() -> anyhow::Result<()> {
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, mut plan) = cell.pin_and_plan(&[init, init + 1])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(session.has_slot_link(0) && session.has_slot_link(1));
    session.record_global_detach_failure("a hook without a slot stayed".into());
    anyhow::ensure!(session.mutation_stopped());
    let refused = session.detach_slots(&plan.slots[..1]).unwrap_err();
    anyhow::ensure!(
        refused.to_string().contains("keep their hooks"),
        "{refused:#}"
    );
    anyhow::ensure!(session.has_slot_link(0) && session.has_slot_link(1));

    let slots = plan.slots.clone();
    session.detach_slots(&slots)?;
    anyhow::ensure!(!session.has_slot_link(0) && !session.has_slot_link(1));

    anyhow::ensure!(session.replace_targets(&mut plan, &slots, &pins).is_err());
    let named = session.attach_failures();
    anyhow::ensure!(
        matches!(named, [(0, first), (1, second)]
            if first.starts_with("replacement attach: ")
                && second.starts_with("replacement attach: ")),
        "{named:?}"
    );
    for slot in [0, 1] {
        anyhow::ensure!(!plan.is_active(slot), "slot {slot} is not watched");
    }
    Ok(())
}

/// A stop during the load ends it before the next program: the session has
/// its maps for a report, no program and no hook.
#[ignore = "privileged: loads the capture object"]
#[test]
fn a_stopped_load_gives_a_session_without_programs() -> anyhow::Result<()> {
    let stop = std::sync::atomic::AtomicBool::new(true);
    let session = start_own_session(Some(&stop))?;
    assert!(session.stopped_before_attach());
    assert_eq!(session.attached_probes(), 0);
    assert!(session.book.links().is_empty());
    assert!(session.ebpf.programs().all(|(_, program)| program.fd().is_err()));
    stop.store(false, Ordering::SeqCst);
    assert!(!start_own_session(Some(&stop))?.stopped_before_attach());
    Ok(())
}

/// Whichever loading step the stop arrives in, no hook stays in the kernel.
#[ignore = "privileged: loads the capture object"]
#[test]
fn a_stop_in_any_loading_step_attaches_nothing() -> anyhow::Result<()> {
    let links = || -> anyhow::Result<usize> {
        Ok(std::fs::read_dir("/proc/self/fd")?
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.to_string_lossy().ends_with("bpf_link"))
            .count())
    };
    let before = links()?;
    for step in 1.. {
        let stop = std::sync::atomic::AtomicBool::new(false);
        super::TEST_STOP_IN_LOADING_STEP.set(step);
        let session = start_own_session(Some(&stop))?;
        // A stop in the last step is not looked at any more.
        if !session.stopped_before_attach() {
            anyhow::ensure!(step > 10 && links()? > before, "ended at step {step}");
            break;
        }
        anyhow::ensure!(links()? == before, "a stop in loading step {step} left hooks");
    }
    super::TEST_STOP_IN_LOADING_STEP.set(0);
    Ok(())
}

/// Stop signals that arrive all the time do not make a load fail or repeat.
#[ignore = "privileged: loads the capture object"]
#[test]
fn stop_signals_do_not_break_a_program_load_off() -> anyhow::Result<()> {
    let _signal_guard = crate::run::ActualSignalTestGuard::hold();
    let stop = crate::run::install_stop_flag()?;
    // SAFETY: names this thread, which outlives the scope below. Carried as a
    // number: the raw `pthread_t` is a pointer on musl and not `Send`.
    let loader = unsafe { libc::pthread_self() } as usize;
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                // SAFETY: see above; the handler is installed.
                unsafe { libc::pthread_kill(loader as libc::pthread_t, libc::SIGTERM) };
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        let session = start_own_session(None);
        done.store(true, Ordering::SeqCst);
        session.map(drop)
    })?;
    assert!(stop.interrupted());
    Ok(())
}

fn start_own_session(
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> anyhow::Result<super::Session> {
    super::Session::start_inner(
        &super::Scope::Pid(std::process::id()),
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        &super::AttachWay::for_test(super::AttachBackend::Singles, &super::Scope::Pid(std::process::id())),
        None,
        None,
        None,
        false,
        false,
        super::host_stats_slots(),
        stop,
    )
}
