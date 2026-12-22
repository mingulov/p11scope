
/// Tombstone-occupancy fixture: fold seven callers with semantic
/// bindings through the real fold — five distinct tickets, one
/// zero-cookie image, one duplicate ticket — and count the
/// inserted tombstones directly. Bounds the per-fold retention
/// the soak legs can only estimate from edge and caller counts.
#[test]
fn fold_inserts_one_tombstone_per_distinct_folded_image() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    assert_eq!(
        std::mem::size_of::<(NativeDomainId, u64)>(),
        16,
        "one tombstone key is two u64s"
    );
    let mut ids = Vec::new();
    for (slot, cookie) in [0u32, 1, 2, 3, 4, 5, 6]
        .into_iter()
        .zip([500u64, 501, 502, 503, 504, 0, 500])
    {
        let id = stage_exited_caller(&mut native, 5020 + slot, 100);
        let pin = std::sync::Arc::new(crate::process::PidPin::test_proc_only(1234 + slot));
        native
            .scene
            .coordinator
            .semantic_bindings
            .insert_for_test(semantics::SemanticCallerBinding::scripted(
                id,
                ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
                domain,
                ImageIdentity {
                    task_cookie: cookie,
                    exec_id: 1,
                },
                pin,
            ))
            .expect("the binding fits");
        ids.push(id);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .semantic_bindings
            .folded_images_len_for_test(),
        0,
        "no tombstone before the fold"
    );
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        7,
        "every row folds"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .semantic_bindings
            .folded_images_len_for_test(),
        5,
        "one tombstone per distinct nonzero image: five tickets, no zero-cookie entry, no duplicate"
    );
}

/// Twin: an exec newcomer the next pass enumerates and admits is
/// covered, never counted as short-lived.
#[test]
fn exec_newcomer_admitted_by_the_next_pass_is_covered_not_counted() {
    let (mut native, caller) = NativeScene::new();
    native.scene.source.spawn(8, 800);
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        8,
        at,
        at,
    )));
    // The next pass enumerates pid 8, which admits; a second pass
    // follows so a missed reconcile would count it.
    for pids in [vec![7u32, 8], vec![7u32]] {
        let generation = native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let mut catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
        for pid in pids {
            if pid == 7 {
                continue;
            }
            catalog
                .processes
                .push(crate::inspect_system::ProcessRecord {
                    pid,
                    status: crate::inspect_system::MemberStatus::Scanned,
                    work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                    own_work: 0,
                    objects: Vec::new(),
                    generation: Some(crate::inspect_system::MemberGeneration {
                        start_time: Some(800),
                        exe: None,
                    }),
                    complete_scan: None,
                    application: crate::inspect_identity::InspectApplicationResult::Unknown(
                        crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                    ),
                    hints_examined: false,
                });
        }
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            u64::MAX,
            native.stamps.tick(),
        );
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert!(
        native.scene.coordinator.adapter.live_id(8).is_some(),
        "pid 8 admits on its enumerated pass"
    );
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .gap_subjects()
            .contains(&"short-lived processes never scanned".to_string()),
        "an admitted newcomer is covered: {:?}",
        native.gap_subjects()
    );
}

/// Twin: an exec newcomer the next pass enumerates but cannot admit
/// (its pin is gone) is seen by scan machinery, never counted as
/// short-lived; its fate belongs to the admission-failure gap.
#[test]
fn exec_newcomer_seen_but_unadmitted_is_covered_not_counted() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        8,
        at,
        at,
    )));
    for pids in [vec![7u32, 8], vec![7u32]] {
        let generation = native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let mut catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
        for pid in pids {
            if pid == 7 {
                continue;
            }
            catalog
                .processes
                .push(crate::inspect_system::ProcessRecord {
                    pid,
                    status: crate::inspect_system::MemberStatus::Scanned,
                    work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                    own_work: 0,
                    objects: Vec::new(),
                    generation: Some(crate::inspect_system::MemberGeneration {
                        start_time: Some(800),
                        exe: None,
                    }),
                    complete_scan: None,
                    application: crate::inspect_identity::InspectApplicationResult::Unknown(
                        crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                    ),
                    hints_examined: false,
                });
        }
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            u64::MAX,
            native.stamps.tick(),
        );
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert!(
        native.scene.coordinator.adapter.live_id(8).is_none(),
        "pid 8 stays unadmitted without a source pin"
    );
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .gap_subjects()
            .contains(&"short-lived processes never scanned".to_string()),
        "an enumerated newcomer is seen: {:?}",
        native.gap_subjects()
    );
}

/// An exec newcomer the pass lists but that exits before its scan is
/// NOT covered: `Exited` members carry no disclosure anywhere else
/// in inventory output, so the newcomer stays pending and counts
/// once the next enumeration misses it too.
#[test]
fn exec_newcomer_exited_before_its_scan_is_counted_not_covered() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        8,
        at,
        at,
    )));
    // Pass one lists pid 8 but marks it exited before its scan; pass
    // two never lists it.
    let generation = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .map(|record| crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        });
    let mut first = capture_catalog(
        &native.scene.pins,
        &[&native.scene.path],
        7,
        generation.clone(),
    );
    first.processes.push(crate::inspect_system::ProcessRecord {
        pid: 8,
        status: crate::inspect_system::MemberStatus::Exited,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: None,
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: false,
    });
    native.scene.coordinator.apply_catalog(
        first,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        native.stamps.tick(),
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let second = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
    native.scene.coordinator.apply_catalog(
        second,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        native.stamps.tick(),
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let short = gaps
        .iter()
        .find(|gap| gap.subject == SHORT_LIVED_NEVER_SCANNED_SUBJECT);
    let Some(gap) = short else {
        panic!(
            "an exited-before-scan newcomer must be counted: {:?}",
            native.gap_subjects()
        );
    };
    assert_eq!(gap.reason, short_lived_never_scanned_reason(1, 0));
}

/// Twin: one miss is grace, not death. An exec newcomer missing a
/// single enumeration stays pending — a live process whose hook
/// drains between a pass's listing and its apply must not be
/// counted as "started and exited" — and lands in the post-pass
/// remainder at the terminal disclosure, never in the short-lived
/// count.
#[test]
fn single_miss_does_not_count_as_short_lived() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        8,
        at,
        at,
    )));
    // One pass enumerates only the long-lived pid 7: the newcomer
    // earns its first miss and stays pending.
    let generation = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .map(|record| crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        });
    let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
    native.scene.coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        native.stamps.tick(),
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .gap_subjects()
            .contains(&SHORT_LIVED_NEVER_SCANNED_SUBJECT.to_string()),
        "one miss is grace: {:?}",
        native.gap_subjects()
    );
    assert!(
        native
            .gap_subjects()
            .contains(&"discovery coverage ended before stop".to_string()),
        "the still-pending pid lands in the post-pass remainder: {:?}",
        native.gap_subjects()
    );
}

/// Twin: an exec newcomer the passes list as examined-but-unadmitted
/// is covered by those listings' own disclosure — dropped from
/// pending, never counted as short-lived — for every non-Exited
/// listing status, not just `Scanned`. Two passes, so a status
/// wrongly earning misses would count.
#[test]
fn exec_newcomer_listed_but_unadmitted_is_covered_not_counted() {
    let statuses: Vec<(&str, crate::inspect_system::MemberStatus)> = vec![
        (
            "unreadable",
            crate::inspect_system::MemberStatus::Unreadable {
                reason: "test listing".to_string(),
            },
        ),
        (
            "not_selected",
            crate::inspect_system::MemberStatus::NotSelected { loss: None },
        ),
        (
            "memory_unavailable",
            crate::inspect_system::MemberStatus::MemoryUnavailable {
                reason: "test listing",
            },
        ),
        (
            "maps_matched",
            crate::inspect_system::MemberStatus::MapsMatched,
        ),
    ];
    for (label, status) in statuses {
        let (mut native, caller) = NativeScene::new();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
            native.domain,
            8,
            at,
            at,
        )));
        // Two passes list pid 8 with the status: covered means
        // dropped from pending on the first, so the second has
        // nothing to miss and the terminal stays silent.
        for _ in 0..2 {
            let generation = native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .map(|record| crate::inspect_system::MemberGeneration {
                    start_time: record.start_time,
                    exe: record.exe.clone(),
                });
            let mut catalog =
                capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
            catalog
                .processes
                .push(crate::inspect_system::ProcessRecord {
                    pid: 8,
                    status: status.clone(),
                    work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                    own_work: 0,
                    objects: Vec::new(),
                    generation: None,
                    complete_scan: None,
                    application: crate::inspect_identity::InspectApplicationResult::Unknown(
                        crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                    ),
                    hints_examined: false,
                });
            native.scene.coordinator.apply_catalog(
                catalog,
                &mut UnavailableImageGuard,
                &mut native.cookies,
                u64::MAX,
                native.stamps.tick(),
            );
            native.scene.coordinator.commit_batch(false).unwrap();
        }
        native.scene.coordinator.note_post_pass_exec_newcomers();
        native.scene.coordinator.commit_batch(false).unwrap();
        assert!(
            !native
                .gap_subjects()
                .contains(&SHORT_LIVED_NEVER_SCANNED_SUBJECT.to_string()),
            "a {label}-listed newcomer is covered: {:?}",
            native.gap_subjects()
        );
        assert!(
            !native
                .gap_subjects()
                .contains(&"discovery coverage ended before stop".to_string()),
            "a {label}-listed newcomer leaves no post-pass remainder: {:?}",
            native.gap_subjects()
        );
    }
}

/// The pending map is bounded: arrivals past the bound count as
/// untracked and disclose beside the confirmed total, never growing
/// the map and never silently dropped.
#[test]
fn exec_newcomer_overflow_counts_untracked_beside_the_confirmed_total() {
    let (mut native, caller) = NativeScene::new();
    for pid in 1000..(1000 + MAX_PENDING_EXEC_NEWCOMERS as u32) {
        native
            .scene
            .coordinator
            .newcomers.pending_exec_newcomers
            .insert(pid, 0);
    }
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        9,
        at,
        at,
    )));
    assert_eq!(
        native.scene.coordinator.newcomers.pending_exec_newcomers.len(),
        MAX_PENDING_EXEC_NEWCOMERS,
        "a full map does not grow"
    );
    assert_eq!(native.scene.coordinator.newcomers.short_lived_untracked, 1);
    // Two passes miss every pending pid, so all of them count.
    for _ in 0..2 {
        let generation = native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            u64::MAX,
            native.stamps.tick(),
        );
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let short = gaps
        .iter()
        .find(|gap| gap.subject == SHORT_LIVED_NEVER_SCANNED_SUBJECT)
        .expect("the untracked arrival must disclose");
    assert_eq!(
        short.reason,
        short_lived_never_scanned_reason(MAX_PENDING_EXEC_NEWCOMERS as u64, 1)
    );
}

/// The terminal disclosure drains every count: a repeated call stages
/// nothing. (Gap dedup would hide a missing drain behind a repeat
/// bump, so this pins the repeat count, not just the gap list.)
#[test]
fn terminal_exec_disclosure_drains_so_a_repeat_call_stays_silent() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        9,
        at,
        at,
    )));
    for _ in 0..2 {
        let generation = native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            u64::MAX,
            native.stamps.tick(),
        );
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == SHORT_LIVED_NEVER_SCANNED_SUBJECT),
        "the first terminal call discloses: {:?}",
        native.gap_subjects()
    );
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let (index, _) = registry
        .gaps()
        .iter()
        .enumerate()
        .find(|(_, gap)| gap.subject == SHORT_LIVED_NEVER_SCANNED_SUBJECT)
        .expect("the disclosed gap stays");
    assert_eq!(
        registry.gap_repeats()[index],
        1,
        "a repeated terminal call stages nothing: {:?}",
        native.gap_subjects()
    );
}

/// The short-lived extractor stages only the counted gap: the
/// pending population stays undisclosed (the stop-diff disclosure
/// names those pids instead), and a repeat call stays silent.
#[test]
fn short_lived_extractor_stages_only_the_counted_gap() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        9,
        at,
        at,
    )));
    for _ in 0..2 {
        let generation = native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            u64::MAX,
            native.stamps.tick(),
        );
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    let late = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
        native.domain,
        10,
        late,
        late,
    )));
    assert_eq!(native.scene.coordinator.newcomers.short_lived_never_scanned, 1);
    assert!(
        native
            .scene
            .coordinator
            .newcomers.pending_exec_newcomers
            .contains_key(&10),
        "the late hook is still pending at the terminal call"
    );
    assert!(native.scene.coordinator.note_short_lived_never_scanned());
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == SHORT_LIVED_NEVER_SCANNED_SUBJECT),
        "the extractor discloses the counted gap: {:?}",
        native.gap_subjects()
    );
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "discovery coverage ended before stop"),
        "the extractor never names the pending population: {:?}",
        native.gap_subjects()
    );
    assert!(
        native
            .scene
            .coordinator
            .newcomers.pending_exec_newcomers
            .contains_key(&10),
        "the pending map stays for the stop-diff disclosure"
    );
    assert_eq!(native.scene.coordinator.newcomers.short_lived_never_scanned, 0);
    assert!(!native.scene.coordinator.note_short_lived_never_scanned());
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let (index, _) = registry
        .gaps()
        .iter()
        .enumerate()
        .find(|(_, gap)| gap.subject == SHORT_LIVED_NEVER_SCANNED_SUBJECT)
        .expect("the disclosed gap stays");
    assert_eq!(
        registry.gap_repeats()[index],
        1,
        "a repeated extractor call stages nothing: {:?}",
        native.gap_subjects()
    );
}

#[test]
fn an_exec_hook_mints_while_the_leader_holds_no_ticket_yet() {
    // Fedora's lost race: the EXEC record drains before the new image
    // enters any instrumented endpoint, so its leader holds no ticket
    // in this domain yet (`NoCookie`: the pidfd was live before and
    // after the lookup). Liveness through the held pin plus the
    // ordered hook prove the turnover: the successor mints, disclosed,
    // and the new image's first row binds to it. Refusing here retired
    // the caller and left the pid to a later scalar-PID re-admission.
    let (mut native, caller) = NativeScene::new();
    native.query_answer(7, 500, CookieQuery::NoCookie);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let drain = exec_hook_drain(native.domain, at, at);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::ExecRetired { old, new }] = receipt.events.as_slice() else {
        panic!(
            "a live pin without a ticket must still mint: {:?}",
            receipt.events
        );
    };
    assert_eq!(*old, caller);
    let successor = *new;
    assert_ne!(successor, caller);
    let adapter = &native.scene.coordinator.adapter;
    assert!(adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(successor));
    native.scene.coordinator.commit_batch(false).unwrap();
    let subjects = native.gap_subjects();
    assert!(
        subjects.contains(&"exec successor minted without a held predecessor".to_string()),
        "the unheld predecessor is disclosed: {subjects:?}"
    );
    assert!(
        !subjects.contains(&"successor admission refused without a live image".to_string()),
        "a live pin is not refused: {subjects:?}"
    );
    // The new image's first entry mints its ticket after the hook; its
    // row binds to the minted successor, never to the retired image.
    native.answer(7, 500, 41);
    let t0 = native.stamps.tick();
    let row = native.row(41, 2, 7, t0, 0);
    native.witness(vec![row]);
    assert!(
        native
            .scene
            .coordinator
            .binder
            .holds_image(native.domain, successor),
        "the successor's own row binds: {:?}",
        native.gap_subjects()
    );
    assert!(
        !native
            .scene
            .coordinator
            .binder
            .holds_image(native.domain, caller)
    );
}

#[test]
fn an_exec_hook_for_an_exited_process_mints_no_successor() {
    // Twin: the held pin reports the process exited during the query,
    // so no current image exists. The hook still proved the old image
    // ended: it retires without a successor, and the refusal names the
    // exit.
    let (mut native, caller) = NativeScene::new();
    native.query_answer(7, 500, CookieQuery::Exited);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let drain = exec_hook_drain(native.domain, at, at);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::Retired { id, .. }] = receipt.events.as_slice() else {
        panic!("an exited pin mints nothing: {:?}", receipt.events);
    };
    assert_eq!(*id, caller);
    assert_eq!(native.scene.coordinator.adapter.live_id(7), None);
    native.scene.coordinator.commit_batch(false).unwrap();
    let refusal = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .find(|gap| gap.subject == "successor admission refused without a live image")
        .map(|gap| gap.reason.clone())
        .expect("the refusal is disclosed");
    assert!(refusal.contains("exited"), "{refusal}");
    assert!(
        !native
            .gap_subjects()
            .contains(&"exec successor minted without a held predecessor".to_string())
    );
}

#[test]
fn an_ordered_exec_hook_for_a_held_caller_mints_no_successor() {
    // The won race, held successor: the row path proved the exec
    // transition and the successor bound its own first row, so the
    // binder holds an image for it. An ORDERED exec hook (stamped
    // after the successor's admission, comparable clocks, the held
    // pin answering live) must stay out: the row path owns this
    // caller, and only the holds-image skip stops the mint. This
    // pins the mutual exclusion the stale-hint test cannot (a stale
    // hook skips before the holds check runs).
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    // Gen-0 binds, then its next image proves the row-proven
    // transition: the won race mints the successor.
    let first = native.row(41, 1, 7, 100, 0);
    native.witness(vec![first]);
    let later = native.row(41, 2, 7, 1_100, 1);
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    assert_ne!(successor, caller);
    // The successor's own first row binds to it: the row path now
    // holds this caller.
    let t0 = native.stamps.tick();
    let row = native.row(41, 2, 7, t0, 0);
    let bound_events = native.witness(vec![row]);
    assert!(bound_events.is_empty(), "{bound_events:?}");
    assert!(
        native
            .scene
            .coordinator
            .binder
            .holds_image(native.domain, successor),
        "the successor's own row binds: {:?}",
        native.gap_subjects()
    );
    // Preconditions for the pin: comparable clocks, the live pin
    // held, and an ordered hook (stamped after the successor's
    // admission, so the stale skip cannot engage).
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    assert!(native.scene.coordinator.leader_exit.exit_clocks_comparable);
    assert!(native.scene.coordinator.adapter.live_pin(7).is_some());
    let admitted_ns = native
        .scene
        .coordinator
        .adapter
        .record(successor)
        .unwrap()
        .admitted_ns;
    let hook_ts_ns = admitted_ns + 10;
    assert!(
        hook_ts_ns >= admitted_ns,
        "the hook is ordered against the admission"
    );
    let before = native.gap_subjects();
    let at = native.stamps.tick();
    let drain = exec_hook_drain(native.domain, at, hook_ts_ns);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    // The row path still owns the caller: live, unretired, held.
    assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(successor));
    assert!(
        !native
            .scene
            .coordinator
            .adapter
            .record(successor)
            .unwrap()
            .retired
    );
    assert!(
        native
            .scene
            .coordinator
            .binder
            .holds_image(native.domain, successor)
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let after = native.gap_subjects();
    for subject in [
        "exec successor minted without a held predecessor",
        "successor admission refused without comparable clocks",
        "successor admission refused without a live image",
        "successor admission refused while stopped",
        "duplicate exec handoff refused",
        "exec handoff without custody refused",
    ] {
        assert!(
            !after.iter().any(|gap| gap == subject),
            "no hook mint or refusal gap: {after:?} (before: {before:?})"
        );
    }
}

#[test]
fn an_exec_hook_under_a_mismatched_numbering_mints_no_successor() {
    // The EXEC tgid is the kernel's initial-namespace number, but the
    // registry lookup uses the observer's own /proc numbering. When the
    // two numberings disagree (a nested or unknown observer), PID
    // equality is a numeric coincidence with an unrelated caller: the
    // hook must do nothing — no events, no mint, no gap — and leave the
    // live caller untouched.
    for numbering in [
        crate::pidns::test_seam::nested(),
        crate::pidns::PidNumbering {
            observer: crate::pidns::ObserverPidNs::Unknown("scripted unreadable namespace".into()),
            proc_view: crate::pidns::ProcView::Own,
        },
    ] {
        let label = numbering.observer.label();
        let (mut native, caller) = NativeScene::new();
        native.answer(7, 500, 41);
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        // NO rows: gen-0 never binds, so this is the unheld lost race
        // the hook would mint under an agreeing numbering.
        let at = native.stamps.tick();
        assert!(at >= 50, "the hook is ordered against the admission");
        assert!(
            native.scene.coordinator.adapter.live_pin(7).is_some(),
            "the live pin is held"
        );
        let drain = exec_hook_drain(native.domain, at, at);
        let receipt = crate::pidns::test_seam::with_numbering(numbering, || {
            assert!(
                !crate::pidns::numbering().agrees(),
                "the scene runs mismatched"
            );
            native.stage(NativeBatch::Lifecycle(drain))
        });
        assert!(receipt.events.is_empty(), "{label}: {:?}", receipt.events);
        let adapter = &native.scene.coordinator.adapter;
        assert!(!adapter.record(caller).unwrap().retired, "{label}");
        assert_eq!(adapter.live_id(7), Some(caller), "{label}");
        native.scene.coordinator.commit_batch(false).unwrap();
        let after = native.gap_subjects();
        for subject in [
            "exec successor minted without a held predecessor",
            "successor admission refused without comparable clocks",
            "successor admission refused without a live image",
            "successor admission refused while stopped",
            "successor admission refused with a stale staging clock",
            "duplicate exec handoff refused",
            "exec handoff without custody refused",
        ] {
            assert!(
                !after.iter().any(|gap| gap == subject),
                "{label}: no hook mint or refusal gap: {after:?}"
            );
        }
    }
}
