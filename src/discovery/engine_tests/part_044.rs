
/// View-collapse fix6 A3 (owner 20:25): an attach that exhausts the fd
/// table withholds the unfinished slots for a next-tick retry instead
/// of deactivating them. The exhausted seed slot's partial links are
/// detached like any failed slot's, but its cell is excised (its key
/// leaves the index, so the next proven tick re-derives it through the
/// ordinary path), the wait gap is filed, and no static failure is
/// recorded — never a permanent skip.
#[test]
fn static_seed_attach_exhaustion_withholds_slot_for_retry() {
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    let seed = &collected.count_only_seeds[0];
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    let slot = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        })
        .unwrap()
        .unwrap();
    candidate.delta.new.push(slot.clone());

    let mut session = ScriptedSession::default();
    session.fail_target_slots([slot.index]);
    session.exhaust_target_slots([slot.index]);
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();

    // Unlike a terminal failure, a withhold leaves no failure: the apply
    // is complete as far as it could go (mirroring the pre-attach
    // withhold vehicle), and the wait gap below carries the pending
    // coverage — `required_complete == false` would abort pause cycles
    // over work that simply waits for the next tick.
    assert!(outcome.required_complete());
    assert_eq!(session.attached_slots, [1]);
    assert!(
        session
            .failed_cleanup_slot_indices
            .iter()
            .flatten()
            .any(|index| *index == slot.index),
        "the exhausted slot's partial links detach: {:?}",
        session.failed_cleanup_slot_indices
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|kept| kept.index != slot.index),
        "the exhausted cell is excised, not left deactivated in place"
    );
    assert!(
        engine
            .publish.plan
            .slot_index_for_key(plan::AttachKey::of(&slot))
            .is_none(),
        "the exhausted key leaves the index for next-tick re-derivation"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery attach"
                && skip.reason.contains("no file descriptor was free")
                && skip.reason.contains("until a later attempt")),
        "the wait gap is filed: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        outcome.static_failures.is_empty(),
        "the withheld slot pends, it did not fail: {:?}",
        outcome.static_failures
    );
}

/// View-collapse fix8 F1 (codex blocking, integrated mixed-group
/// regression): exhaustion is not an index suffix — a LOWER slot can
/// wait while a HIGHER slot completes (see the attach-seam twin
/// `review_multi_exhaustion_can_precede_completed_indices`). Withholding
/// the lower cell must not renumber the surviving linked registration:
/// submitted indices, Session registrations, published plan indices
/// and the next tick's retry indices stay aligned, and the retry
/// reuses the same cell instead of burning a fresh one per attempt.
#[test]
fn exhaustion_withhold_preserves_surviving_attached_slot_indices() {
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(pins.clone(), vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    let seed = &collected.count_only_seeds[0];
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    // Two cells on one object: the lower waits, the higher completes.
    let low = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        })
        .unwrap()
        .unwrap();
    let high = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset.wrapping_add(8),
        })
        .unwrap()
        .unwrap();
    assert_eq!((low.index, high.index), (0, 1));
    let low_key = plan::AttachKey::of(&low);
    let high_key = plan::AttachKey::of(&high);
    candidate.delta.new.push(low.clone());
    candidate.delta.new.push(high.clone());

    let mut session = ScriptedSession::default();
    session.fail_target_slots([low.index]);
    session.exhaust_target_slots([low.index]);
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();

    assert!(outcome.required_complete());
    assert_eq!(session.attached_slots, [2]);
    assert_eq!(
        session
            .attached_requests
            .iter()
            .map(|request| request.iter().map(|(slot, _, _)| *slot).collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        vec![vec![0, 1]],
        "the Session was asked for the original indices"
    );
    // The surviving linked registration keeps its submitted index: no
    // excision may shift an active cell down over a withheld hole.
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "both cells survive, the hole stays a hole"
    );
    assert_eq!(
        engine.publish.plan.slot_index_for_key(high_key),
        Some(1),
        "the completed slot still publishes its submitted index"
    );
    assert_eq!(
        engine.publish.plan.slot_index_for_key(low_key),
        None,
        "the withheld key leaves the index for next-tick re-derivation"
    );
    assert!(
        outcome.static_failures.is_empty(),
        "the withheld slot pends, it did not fail: {:?}",
        outcome.static_failures
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery attach"
                && skip.reason.contains("no file descriptor was free")
                && skip.reason.contains("until a later attempt")),
        "the wait gap is filed: {:?}",
        engine.publish.counters.object_skips
    );

    // Next-tick retry through the ordinary seed path: the withheld
    // endpoint re-derives IN PLACE at index 0 — no fresh cell is
    // consumed — and the completed slot is untouched.
    let mut retry = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let placement = place_count_only_seed(&mut retry, seed);
    assert_eq!(placement, SeedPlacement::Placed);
    assert_eq!(
        retry
            .delta
            .new
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        vec![0],
        "the retry re-derives the withheld endpoint at its own index"
    );
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, retry, &mut additions_allowed, false, &[])
        .unwrap();
    assert_eq!(session.attached_slots, [1]);
    assert_eq!(
        session
            .attached_requests
            .iter()
            .map(|request| request.iter().map(|(slot, _, _)| *slot).collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        vec![vec![0]],
        "the retry attaches the same index the hole held"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "the retry consumed no fresh cell"
    );
    assert_eq!(engine.publish.plan.slot_index_for_key(low_key), Some(0));
    assert_eq!(engine.publish.plan.slot_index_for_key(high_key), Some(1));
    assert!(outcome.static_failures.is_empty());
}

/// N1 semantic variant (tier-3 review of port3 fix1, rv1): fd
/// exhaustion withholds whatever shape failed, semantic included.
/// Like `exhaustion_withhold_preserves_surviving_attached_slot_indices`
/// the lower cell waits while the higher completes — but the waiting
/// cell is semantic, so its withheld seed must re-clear semantic:
/// pre-fix the refresh recorded it count-only and the retry's rebuild
/// failed validation instead of re-deriving the key in place.
#[test]
fn exhaustion_withhold_reuses_a_semantic_cell_in_place_on_retry() {
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(pins.clone(), vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    let seed = &collected.count_only_seeds[0];
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    // Two cells on one object: the lower waits, the higher completes.
    let low = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        })
        .unwrap()
        .unwrap();
    let high = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset.wrapping_add(8),
        })
        .unwrap()
        .unwrap();
    assert_eq!((low.index, high.index), (0, 1));
    let low_key = plan::AttachKey::of(&low);
    let high_key = plan::AttachKey::of(&high);
    candidate.delta.new.push(low.clone());
    candidate.delta.new.push(high.clone());
    // The lower cell is semantic when the fd table exhausts: same key,
    // same names, a real descriptor with authority.
    let (descriptor, ambiguous) =
        crate::kinds::descriptor_index(&["C_GetFunctionList".to_string()]);
    assert!(
        !ambiguous && descriptor != 0,
        "the twin needs a semantic descriptor"
    );
    let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    for slot in [
        &mut candidate.plan.slots[low.index as usize],
        &mut candidate.delta.new[0],
    ] {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }

    let mut session = ScriptedSession::default();
    session.fail_target_slots([low.index]);
    session.exhaust_target_slots([low.index]);
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();

    assert!(outcome.required_complete());
    assert_eq!(session.attached_slots, [2]);
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "both cells survive, the hole stays a hole"
    );
    assert_eq!(
        engine.publish.plan.slot_index_for_key(high_key),
        Some(1),
        "the completed slot still publishes its submitted index"
    );
    assert_eq!(
        engine.publish.plan.slot_index_for_key(low_key),
        None,
        "the withheld key leaves the index for next-tick re-derivation"
    );
    assert!(
        outcome.static_failures.is_empty(),
        "the withheld slot pends, it did not fail: {:?}",
        outcome.static_failures
    );
    // The N1 pin: the withheld semantic generation re-clears semantic,
    // so the committed plan still validates for the next rebuild.
    assert_eq!(
        engine.publish.plan.revivable().get(&low_key),
        Some(&plan::RetiredPositions::at(true, 0)),
        "a withheld semantic cell re-clears semantic"
    );
    engine
        .publish.plan
        .validate_slot_index()
        .expect("the withheld plan stays rebuildable");

    // Next-tick retry through the ordinary seed path: the withheld
    // endpoint re-derives IN PLACE at index 0 — no fresh cell is
    // consumed — and the completed slot is untouched.
    let mut retry = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let placement = place_count_only_seed(&mut retry, seed);
    assert_eq!(placement, SeedPlacement::Placed);
    assert_eq!(
        retry
            .delta
            .new
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        vec![0],
        "the retry re-derives the withheld endpoint at its own index"
    );
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, retry, &mut additions_allowed, false, &[])
        .unwrap();
    assert_eq!(session.attached_slots, [1]);
    assert_eq!(
        session
            .attached_requests
            .iter()
            .map(|request| request.iter().map(|(slot, _, _)| *slot).collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        vec![vec![0]],
        "the retry attaches the same index the hole held"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "the retry consumed no fresh cell"
    );
    assert_eq!(engine.publish.plan.slot_index_for_key(low_key), Some(0));
    assert_eq!(engine.publish.plan.slot_index_for_key(high_key), Some(1));
    assert!(outcome.static_failures.is_empty());
}

#[test]
fn static_seed_preflight_refusal_keeps_accepted_plan_and_links_unchanged() {
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    let seed = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object,
        object_path: module.path.clone(),
        file_offset: ElfSnapshot::read(&candidate.pinned.file_for(object).unwrap())
            .unwrap()
            .defined_symbol("C_GetFunctionList")
            .unwrap()
            .unwrap()
            .file_offset,
    };
    let slot = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path,
            file_offset: seed.file_offset,
        })
        .unwrap()
        .unwrap();
    candidate.delta.new.push(slot);
    let accepted_plan = engine.publish.plan.clone();
    let mut session = ScriptedSession::refusing_preflight();
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();

    assert!(outcome.refused());
    assert!(!outcome.required_complete());
    assert_eq!(engine.publish.plan, accepted_plan);
    assert!(session.attached_slots.is_empty());
    assert!(session.detached_slots.is_empty());
}

fn assert_owned_child_reaped(view: &ProcessView) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: valid output; WNOHANG cannot block and WNOWAIT cannot reap
        // a child if cleanup regresses. This probe never sends a signal.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                view.pid(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        assert_eq!(result, -1, "the fixture child is still owned and waitable");
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            assert!(std::time::Instant::now() < deadline);
            continue;
        }
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ECHILD),
            "the fixture child must have been reaped"
        );
        assert!(!view.still_the_same(), "the fixture child must have exited");
        return;
    }
}

#[test]
fn owned_mapper_cleanup_oracle_rejects_an_exited_unreaped_child() {
    let mut child = OwnedMapper::ready();
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let fallback =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(0), pid).unwrap();
    child.0.kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: valid output for the owned child. WNOWAIT observes exit
        // without consuming Child's wait status or allowing PID reuse.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                assert!(std::time::Instant::now() < deadline);
                continue;
            }
            panic!("observe owned child exit: {error}");
        }
        // SAFETY: zero-initialized storage, filled by successful waitid.
        let info = unsafe { info.assume_init() };
        if unsafe { info.si_pid() } == pid as i32 {
            assert_eq!(info.si_code, libc::CLD_KILLED);
            assert_eq!(unsafe { info.si_status() }, libc::SIGKILL);
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // The WNOWAIT observation above proves exit without reaping on either
    // backend. The /proc fallback still recognizes this zombie's generation.
    let refused = std::panic::catch_unwind(|| assert_owned_child_reaped(&view));
    let fallback_refused = std::panic::catch_unwind(|| assert_owned_child_reaped(&fallback));
    drop(child);
    assert_owned_child_reaped(&view);
    assert_owned_child_reaped(&fallback);
    assert!(refused.is_err(), "the cleanup oracle must reject a zombie");
    assert!(
        fallback_refused.is_err(),
        "the cleanup oracle must reject a zombie on the /proc fallback"
    );
}

#[test]
fn owned_mapper_rejects_bad_readiness_and_reaps_the_child() {
    use std::process::{Command, Stdio};

    let owned = ParkedSleep::spawn_unparked(
        Command::new("sh")
            .args(["-c", "printf 'wrong\\n'; read -r ignored"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    );
    let view = ProcessView::open(ProcessViewId::for_test(0), owned.pid()).unwrap();
    let error = OwnedMapper::from_child(owned.into_inner(), std::time::Duration::from_secs(5))
        .err()
        .expect("a foreign acknowledgement must be rejected");
    assert!(error.contains("unexpected fixture readiness"), "{error}");
    assert_owned_child_reaped(&view);
}

#[test]
fn owned_mapper_bounds_partial_readiness_and_reaps_the_child() {
    use std::process::{Command, Stdio};

    let owned = ParkedSleep::spawn_unparked(
        Command::new("sh")
            .args(["-c", "printf 'rea'; read -r ignored"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    );
    let view = ProcessView::open(ProcessViewId::for_test(0), owned.pid()).unwrap();
    let error = OwnedMapper::from_child(owned.into_inner(), std::time::Duration::from_millis(50))
        .err()
        .expect("an incomplete acknowledgement must reach its deadline");
    assert!(error.contains("readiness deadline"), "{error}");
    assert_owned_child_reaped(&view);
}

/// Block until `pid` has exec'd past its fork-of-the-test-runner phase:
/// its exe link no longer names this test binary AND its maps already carry
/// that image's executable mapping (the exe link alone switches in
/// `begin_new_exec()`, before the new segments are mapped — see
/// `maps_have_executable_image`). A snapshot taken before this point sees
/// the test runner's own mappings, including transiently dlopened
/// `/tmp/.tmp*/provider.so` fixtures that vanish before pin time (hosted CI
/// run 37422857664). Bounded like the snapshot loop below, with a generous
/// deadline plus a final predicate check after the last sleep (P2-6: the
/// child may settle during that sleep); on timeout FAILS LOUD naming the
/// child and the last evidence, never silently proceeds.
fn wait_for_child_exec(pid: u32) {
    let this_image = std::env::current_exe().unwrap();
    let exe = format!("/proc/{pid}/exe");
    let maps_path = format!("/proc/{pid}/maps");
    let settled = || {
        let image = std::fs::read_link(&exe).ok();
        let maps = std::fs::read_to_string(&maps_path).ok();
        let execed = image.as_ref().is_some_and(|image| {
            image != &this_image
                && maps
                    .as_ref()
                    .is_some_and(|maps| maps_have_executable_image(maps, image))
        });
        let evidence = format!(
            "exe={image:?} maps_head={:?}",
            maps.as_deref()
                .map(|maps| maps.lines().take(3).collect::<Vec<_>>().join("\\n"))
        );
        (execed, evidence)
    };
    for _ in 0..3000 {
        if settled().0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (execed, evidence) = settled();
    if execed {
        return;
    }
    panic!("sleep child {pid} never execed; last evidence: {evidence}");
}

// Self-contained fixture control: exercise this actual code without compiling
// the observer when checking loader phases and the existing wait budget.
mod provider_pair_readiness {
    use std::path::{Path, PathBuf};

    pub(super) fn indices(paths: &[PathBuf], exe: &Path) -> Option<(usize, usize)> {
        let image = paths.iter().position(|path| path == exe)?;
        // Keep the existing facts consumer's libc classification; readiness
        // must wait for that same object, rather than accepting the loader.
        let libc = paths
            .iter()
            .position(|path| path != exe && path.to_string_lossy().contains("libc.so"))?;
        Some((image, libc))
    }

    pub(super) fn poll<T>(
        mut attempt: impl FnMut() -> Option<T>,
        mut pause: impl FnMut(),
        polls: usize,
    ) -> Option<T> {
        for _ in 0..polls {
            if let Some(pair) = attempt() {
                return Some(pair);
            }
            pause();
        }
        attempt()
    }

    #[test]
    fn executable_and_loader_do_not_prove_libc_ready() {
        let exe = Path::new("/fixture/sleep");
        let paths = vec![exe.to_path_buf(), PathBuf::from("/fixture/ld-linux.so.2")];
        assert_eq!(indices(&paths, exe), None);
    }

    #[test]
    fn ready_pair_selects_exact_executable_and_libc() {
        let exe = Path::new("/fixture/sleep");
        let paths = vec![
            PathBuf::from("/fixture/other-program"),
            PathBuf::from("/fixture/ld-linux.so.2"),
            PathBuf::from("/fixture/libc.so.6"),
            exe.to_path_buf(),
        ];
        assert_eq!(indices(&paths, exe), Some((3, 2)));
    }

    #[test]
    fn delayed_libc_is_checked_on_the_final_existing_attempt() {
        let exe = Path::new("/fixture/sleep");
        let phase = std::cell::Cell::new(0);
        let result = poll(
            || {
                let mut paths = vec![exe.to_path_buf(), PathBuf::from("/fixture/ld-linux.so.2")];
                if phase.get() == 2 {
                    paths.push(PathBuf::from("/fixture/libc.so.6"));
                }
                indices(&paths, exe)
            },
            || phase.set(phase.get() + 1),
            2,
        );
        assert_eq!(result, Some((0, 2)));
        assert_eq!(phase.get(), 2);
    }

    #[test]
    fn missing_libc_exhausts_the_existing_attempt_budget() {
        let exe = Path::new("/fixture/sleep");
        let paths = vec![exe.to_path_buf(), PathBuf::from("/fixture/ld-linux.so.2")];
        let attempts = std::cell::Cell::new(0);
        let pauses = std::cell::Cell::new(0);
        let result = poll(
            || {
                attempts.set(attempts.get() + 1);
                indices(&paths, exe)
            },
            || pauses.set(pauses.get() + 1),
            3,
        );
        assert_eq!(result, None);
        assert_eq!((attempts.get(), pauses.get()), (4, 3));
    }
}

/// Two provider modules over distinct executable objects the live child
/// really mapped. Keep the existing bounded wait and final snapshot attempt.
fn snapshot_two_provider_modules(view: &ProcessView) -> Vec<ScannedModule> {
    let attempt = || {
        let bytes = std::fs::read(format!("/proc/{}/maps", view.pid())).unwrap();
        let maps = parse_maps(&bytes).unwrap();
        let map_index = MapIndex::new(&maps).expect("the live child maps snapshot is valid");
        let exe = std::fs::read_link(format!("/proc/{}/exe", view.pid())).unwrap();
        let mut keys = BTreeSet::new();
        let mut objects = Vec::new();
        for mapping in maps
            .iter()
            .filter(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        {
            let Resolved::File {
                path: MappedPath::Usable(path),
                ..
            } = map_index.resolve(mapping.start)
            else {
                continue;
            };
            if !keys.insert(ObjectKey::of(mapping)) {
                continue;
            }
            objects.push((mapping, path));
        }
        let paths: Vec<_> = objects.iter().map(|(_, path)| path.clone()).collect();
        let (exe, libc) = provider_pair_readiness::indices(&paths, &exe)?;
        Some(vec![
            provider_module(view, objects[exe].0, &objects[exe].1, 0x1000),
            provider_module(view, objects[libc].0, &objects[libc].1, 0x1000),
        ])
    };
    provider_pair_readiness::poll(
        attempt,
        || std::thread::sleep(std::time::Duration::from_millis(10)),
        3000,
    )
    .expect("the live child never mapped its executable and libc provider pair")
}

fn child_provider_modules(view: &ProcessView) -> Vec<ScannedModule> {
    wait_for_child_exec(view.pid());
    snapshot_two_provider_modules(view)
}

/// Settle a pipe-held pre-exec child: asserts the child is provably still
/// a fork of the test runner (it cannot have passed the release gate),
/// then releases it and waits for exec settle. The pre-exec assertion is
/// what makes the RED direction deterministic: a helper that snapshots
/// without waiting sees test-runner mappings.
fn child_provider_modules_with_held_child(
    view: &ProcessView,
    child: &mut HeldChild,
) -> Vec<ScannedModule> {
    let test_image = std::env::current_exe().unwrap();
    let exe = std::fs::read_link(format!("/proc/{}/exe", child.pid()))
        .expect("the held child is alive and readable");
    assert_eq!(
        exe, test_image,
        "the held child exec'd before release: the handshake is broken"
    );
    child.release();
    wait_for_child_exec(child.pid());
    snapshot_two_provider_modules(view)
}

fn pin_test_modules(view: &ProcessView, modules: &[ScannedModule]) -> PinnedObjects {
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (mut pins, skipped) = pin_scanned_view_objects(view, modules, &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    // Synthetic entries use fake offsets; prove them so engine-logic tests
    // keep binding under the strict rule.
    pins.prove_scanned_entries_for_test(modules);
    pins
}

/// A live child, an Engine that retains one process view on it, and one
/// accepted provider already attached in slot 0. The returned modules are
/// `[accepted, peer]`; the peer is what a later candidate allocates.
fn engine_with_one_accepted_provider() -> (ParkedSleep, Engine, Vec<ScannedModule>) {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(3), child.pid()).unwrap();
    let modules = child_provider_modules(&view);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.ids.set_next(4);
    engine.view_table.views.push(view);
    let pins = pin_test_modules(&engine.view_table.views[0], &modules[..1]);
    let candidate = engine
        .live_candidate(pins, vec![modules[0].clone()], Vec::new())
        .unwrap();
    assert_eq!(candidate.delta.new.len(), 1);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(outcome.accepted(), "the first candidate is accepted whole");
    assert_eq!(engine.publish.plan.slots.len(), 1);
    assert!(engine.publish.plan.module_of_slot(0).is_some());
    (child, engine, modules)
}

/// The candidate that allocates one more cell for the peer provider.
fn peer_candidate(engine: &mut Engine, modules: &[ScannedModule]) -> LiveCandidate {
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules[1..2]));
    let candidate = engine
        .live_candidate(pins, modules.to_vec(), skipped)
        .unwrap();
    assert_eq!(
        candidate.delta.new.len(),
        1,
        "only the peer provider is newly allocated"
    );
    assert_eq!(candidate.plan.slots.len(), 2);
    candidate
}

/// A raw fork held pre-exec by a parent/child pipe handshake (P2-6):
/// the child signals readiness, then blocks on the release pipe until
/// [`HeldChild::release`] writes the release byte. No sleep establishes
/// the ordering under test — the child cannot exec before release, however
/// the host schedules. Dropping without release kills and reaps the held
/// child.
struct HeldChild {
    pid: u32,
    release: Option<std::fs::File>,
}

impl HeldChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    /// Writes the release byte, then closes the pipe: the child execs
    /// `sleep 600`. An explicit byte, not EOF: `O_CLOEXEC` does not cross
    /// fork, so an unrelated forked-but-never-exec'd child may inherit the
    /// writer and an EOF-close release would hang until it exits. A write
    /// failure means the child is already dead; the exec wait then fails
    /// loudly instead of hanging.
    fn release(&mut self) {
        if let Some(release) = self.release.take() {
            use std::os::unix::io::AsRawFd as _;
            let fd = release.as_raw_fd();
            let byte = [1u8];
            loop {
                // SAFETY: one byte into the live release pipe. Rust ignores
                // SIGPIPE process-wide, so a dead child surfaces as EPIPE.
                let wrote = unsafe { libc::write(fd, byte.as_ptr() as *const _, 1) };
                if wrote == 1 {
                    break;
                }
                if wrote == -1
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }
        }
    }
}

/// Changes the times of the file at every read of an ELF file.
fn touch_at_every_elf_read(path: std::path::PathBuf) {
    use crate::discovery::scan::{ReadMoment, hook_elf_reads_for_test};
    use std::os::unix::fs::PermissionsExt as _;
    hook_elf_reads_for_test(Some(Box::new(move |moment| {
        if moment == ReadMoment::After {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&path, mode).unwrap();
        }
    })));
}

/// The capture goes on, says why there is no loader hook, and tries again.
#[test]
fn a_loader_that_changes_at_every_read_is_a_gap_and_asked_for_again() {
    let (fixture, view, _module, _pins) = loaded_seed_provider_with_owned_loader(true);
    let pid = view.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.views.push(view);
    touch_at_every_elf_read(fixture._dir.path().join("seed-loader.so"));
    let armed = engine.arm_loader_or_partial(
        0,
        &mut ScriptedSession::default(),
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    crate::discovery::scan::hook_elf_reads_for_test(None);
    assert!(!armed.unwrap());
    let rows = &engine.publish.counters.object_skips;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].reason, "the file changed every time it was read");
    assert!(engine.refresh_queue.get(&pid).is_some());
}

/// Other bytes that were there when the symbols were read, but not when the
/// library was found, place no hook, also when the right ones come back.
#[test]
fn a_library_with_other_bytes_than_when_it_was_found_gets_no_hook() {
    let (_fixture, _view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let (right, moved) = library_with_moved_symbol(&module.path);
    overwrite_in_place(&module.path, &moved);
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    overwrite_in_place(&module.path, &right);
    assert!(collected.dynamic.is_empty() && collected.count_only_seeds.is_empty());
    let rows = &engine.publish.counters.object_skips;
    assert_eq!(rows[0].reason, "the library changed after it was found");
}
