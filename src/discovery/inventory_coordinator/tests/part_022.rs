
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
                ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777), None),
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
