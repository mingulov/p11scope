
/// A learned staging after the plan already stabilized invalidates the
/// fast paths: `plan_rebuild_stable` clears and the shallow-idle latch
/// holds, so the next frame rebuilds and attaches the new file instead
/// of reusing the unchanged candidate.
#[test]
fn learned_staging_invalidates_a_stable_plan() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.plan_rebuild_stable = true;
    assert!(engine.discovery_shallow_idle());
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(
        !engine.publish.plan_rebuild_stable,
        "staging must invalidate the unchanged-candidate fast path"
    );
    assert!(
        !engine.discovery_shallow_idle(),
        "staging must block the shallow-idle frame skip until a refresh consumes it"
    );
    // The staged file joins the plan on the next apply and stays after
    // its only mapper exits (the pin holds the file).
    let mut session = ScriptedSession::with_records([], 0);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .unwrap();
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.contains("seed-provider.so")),
        "the learned provider joins the plan"
    );
    drop(fixture);
    let mut session = ScriptedSession::with_records([], 0);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .unwrap();
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.contains("seed-provider.so")),
        "the learned provider stays attached after its only mapper exits"
    );
}

/// A replaced file at the same display path stages as fresh: identity
/// is the pinned key, never the spelling, so the new inode's first use
/// is its own named gap and the old slots are untouched.
#[test]
fn learned_replaced_file_at_same_path_stages_fresh() {
    let dir = tempfile::tempdir().unwrap();
    let build = |name: &str, ret: u32| {
        let c = dir.path().join(format!("{name}.c"));
        let so = dir.path().join(format!("lib{name}.so"));
        std::fs::write(
            &c,
            format!("unsigned long C_GetFunctionList(void **out){{ (void)out; return {ret}; }}\n"),
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&so)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        so
    };
    let first = build("replaced_one", 5);
    let second = build("replaced_two", 6);
    let display = "/opt/vendor/libprovider.so".to_string();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    for so in [&first, &second] {
        let file = std::fs::File::open(so).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        tx.send(crate::fanotify::LearnMsg::Candidate(
            crate::fanotify::LearnedCandidate {
                file,
                stamp,
                display_path: display.clone(),
                changed_copy: false,
                brought_by: None,
                loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
                loader_unknown_reason: None,
                run_learned: false,
                proving_retained: false,
                loader_pid: None,
            },
        ))
        .unwrap();
    }
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        2,
        "same spelling, new identity: both stage"
    );
    assert_eq!(engine.learn.learned_notes.len(), 2);
}

/// A held provider file unlinked before staging is refused, not
/// staged: the held descriptor's link count is zero, so the learner
/// boundary files the finite replaced/deleted row and pins nothing.
#[test]
fn learned_deleted_held_file_is_refused_not_staged() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("gone.c");
    let so = dir.path().join("libgone.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    std::fs::remove_file(&so).unwrap();
    assert_eq!(
        file.metadata().unwrap().nlink(),
        0,
        "the held inode is really unlinked"
    );
    // The display label comes from the held descriptor itself, exactly
    // as the drain derives it (the kernel appends " (deleted)").
    let display_path = crate::fanotify::display_path_for(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path,
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "a deleted held file must not stage"
    );
    assert!(
        engine.learn.learned_notes.is_empty(),
        "a refused deleted file keeps no loader note"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "a provider file was replaced or deleted before staging; \
                         it was not learned"
        }),
        "the deletion files its finite named refusal: {public:?}"
    );
}

/// A held provider file deleted after the entry link-count check but
/// before the pin completes is still refused, not staged: the pin
/// worker would see a stable already-unlinked inode and its hash
/// bracket would pass, so staging must revalidate the held fd after
/// pinning, before anything is absorbed or published.
#[test]
fn learned_file_deleted_between_check_and_pin_is_refused_not_staged() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("racing.c");
    let so = dir.path().join("libracing.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    assert!(
        file.metadata().unwrap().nlink() > 0,
        "the file is alive at candidate entry, so the entry check passes"
    );
    let display_path = crate::fanotify::display_path_for(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path,
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // The unlink lands inside staging, past the entry check and
    // before the pin: exactly the window the entry check cannot see.
    engine.learn.learned_unlink_before_pin_for_test = Some(so.clone());
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert!(!so.exists(), "the in-staging unlink really fired");
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "a file deleted between check and pin must not stage"
    );
    assert!(
        engine.learn.learned_notes.is_empty(),
        "a refused deleted file keeps no loader note"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "a provider file was replaced or deleted before staging; \
                         it was not learned"
        }),
        "the in-window deletion files its finite named refusal: {public:?}"
    );
}

/// A held provider file replaced by a rename over its opened
/// pathname is refused even when another hard link keeps the old
/// inode at `nlink == 1`: the link count alone cannot see that the
/// opened dentry is gone, so staging must also consult the held
/// descriptor's ` (deleted)` link state.
#[test]
fn learned_file_replaced_over_opened_path_with_hard_link_is_refused() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let build = |name: &str, ret: u32| {
        let c = dir.path().join(format!("{name}.c"));
        let so = dir.path().join(format!("lib{name}.so"));
        std::fs::write(
            &c,
            format!("unsigned long C_GetFunctionList(void **out){{ (void)out; return {ret}; }}\n"),
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&so)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        so
    };
    let so = build("linked", 5);
    let replacement = build("linked_replacement", 6);
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    // A sibling hard link keeps the old inode linked after the
    // rename over the opened pathname: nlink never reaches zero.
    std::fs::hard_link(&so, dir.path().join("liblinked-sibling.so")).unwrap();
    std::fs::rename(&replacement, &so).unwrap();
    assert_eq!(
        file.metadata().unwrap().nlink(),
        1,
        "the sibling link keeps the held inode at nlink 1"
    );
    let display_path = crate::fanotify::display_path_for(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path,
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "a file replaced over its opened pathname must not stage"
    );
    assert!(
        engine.learn.learned_notes.is_empty(),
        "a refused replaced file keeps no loader note"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "a provider file was replaced or deleted before staging; \
                         it was not learned"
        }),
        "the replacement files its finite named refusal: {public:?}"
    );
}

/// An unavailable-learning signal from a live drain files the finite
/// unmarked-filesystems row once: the drain runs with active marks, so
/// learning is partly — never totally — unavailable. Membership-style
/// failures are counted named gaps, never silently dropped.
#[test]
fn learned_unavailable_files_a_named_gap() {
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Unavailable).unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == "learned provider file" && skip.reason == render::LEARNED_UNMARKED_REASON
        }),
        "partial learning files its named gap: {public:?}"
    );
    assert!(
        public.iter().all(|skip| {
            skip.name != "learned provider file"
                || skip.reason != render::LEARNED_UNAVAILABLE_REASON
        }),
        "a live drain never claims total unavailability: {public:?}"
    );
    // Other scopes never arm the drain.
    let mut pid_engine = Engine::empty();
    pid_engine.inputs.scope = Scope::Pid(1);
    pid_engine.start_file_learning();
    assert!(pid_engine.learn.file_learner.is_none());
    assert!(pid_engine.publish.counters.object_skips.is_empty());
}

/// File learning never arms for an owned `run`: `start_file_learning`
/// is a no-op on the run-tree cgroup scope, so a non-member process
/// opening a provider during a run is never staged (privacy, run-tree
/// only via the watch's direct scans — fanotify marks are
/// filesystem-wide and never armed here).
#[test]
fn start_file_learning_is_noop_for_owned_run_tree() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    engine.start_file_learning();
    assert!(
        engine.learn.file_learner.is_none(),
        "an owned run never arms the fanotify drain"
    );
    assert!(
        engine.learn.learned_rx.is_none(),
        "an owned run never opens the learn channel"
    );
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a no-op arming files no gap: {:?}",
        engine.publish.counters.object_skips
    );
    // A plain user cgroup (no owned run) likewise never arms.
    let mut cgroup_engine = Engine::empty();
    cgroup_engine.inputs.scope = Scope::Cgroup {
        id: 2,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    cgroup_engine.start_file_learning();
    assert!(cgroup_engine.learn.file_learner.is_none());
    assert!(cgroup_engine.learn.learned_rx.is_none());
}

/// Loader exhaustion names once and never blocks run-tree learning: with
/// all 256 contexts spent, the 257th preflight refuses with the exact
/// capacity reason, two real arms through the arming path file exactly
/// one deduped gap row, and a run-learned provider still stages
/// (staging needs no loader context, so post-exhaustion mappers'
/// calls still land via the file-identity probes). Twin of the
/// privileged many-shortlived cell, which pins that short-lived churn
/// never reaches exhaustion at all.
#[test]
fn loader_exhaustion_names_once_and_watch_still_stages() {
    use crate::discovery::loader::{LoaderContextSpec, MAX_LOADER_CONTEXTS};
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    // Spend all 256 contexts through direct registry commits (pressure
    // precedent): each preflight+prepare mints one lifetime ID.
    let view = ProcessViewId::for_test(0);
    for _ in 0..MAX_LOADER_CONTEXTS {
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: scopekit_elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    // The 257th refuses with the exact named reason.
    let refusal = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: scopekit_elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect_err("the 257th preflight must refuse");
    assert_eq!(
        refusal, "loader context capacity 256 is exhausted",
        "the capacity names itself exactly"
    );
    // Two real arms through the arming path file exactly one gap row
    // (mark dedupes): the refusal must surface from the arm, not from
    // a test that files the row itself.
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), sleeper.pid()).expect("sleeper view opens"));
    let mut session = ScriptedSession::default();
    let arms_before = engine.loader.loader_arms;
    for _ in 0..2 {
        engine
            .arm_loader_or_partial(
                0,
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new(),
            )
            .expect("a refused arm is ordinary, never fatal");
    }
    assert_eq!(
        engine.loader.loader_arms,
        arms_before + 2,
        "both arms ran through the arming path"
    );
    sleeper.close();

    let exhaustion_rows = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live loader arming"
                && skip.reason == crate::discovery::loader::LOADER_CHILD_RESERVE_REASON
        })
        .count();
    assert_eq!(
        exhaustion_rows, 1,
        "exhaustion names itself once, never twice: {:?}",
        engine.publish.counters.object_skips
    );
    // Run-tree learning still stages despite the full registry.
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: true,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "run-learned staging needs no loader context"
    );
}

/// The owned-child loader-context reserve: under owned runs,
/// non-child members refuse past 248 contexts so the direct child's
/// exec chain keeps 8; the child itself, and every view outside owned
/// runs, draws to 256.
#[test]
fn loader_reserve_holds_contexts_for_the_owned_child() {
    use crate::discovery::loader::{
        LOADER_CAPACITY_EXHAUSTED_REASON, LOADER_CHILD_RESERVE_REASON, MAX_LOADER_CONTEXTS,
        OWNED_CHILD_CONTEXT_RESERVE,
    };
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    let me = std::process::id();
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(2);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), sleeper.pid()).expect("sleeper view opens"));
    let fill = |engine: &mut Engine, count: usize| {
        use crate::discovery::loader::LoaderContextSpec;
        for _ in 0..count {
            let prepared = engine
                .loader_registry
                .preflight(LoaderContextSpec {
                    view: ProcessViewId::for_test(0),
                    loader: PinnedObjectId(9),
                    mapping: None,
                    hook: scopekit_elf::SymbolFact {
                        virtual_address: 0x2100,
                        file_offset: 0x2100,
                    },
                    state_address: None,
                })
                .expect("reserve fill must preflight below capacity");
            engine
                .loader_registry
                .prepare(prepared)
                .expect("reserve fill must prepare");
        }
    };
    // One below the reserve line nobody refuses.
    fill(
        &mut engine,
        MAX_LOADER_CONTEXTS - OWNED_CHILD_CONTEXT_RESERVE - 1,
    );
    assert!(
        engine.loader_reserve_refusal(ProcessViewId::for_test(1)).is_none(),
        "a member below the reserve line draws normally"
    );
    assert!(
        engine.loader_reserve_refusal(ProcessViewId::for_test(0)).is_none(),
        "the child below the reserve line draws normally"
    );
    // At the line members refuse with the reserve reason (distinct
    // from total exhaustion) while the child still draws.
    fill(&mut engine, 1);
    assert_eq!(
        engine.loader_reserve_refusal(ProcessViewId::for_test(1)).as_deref(),
        Some(LOADER_CHILD_RESERVE_REASON),
        "a member past the line refuses with the reserve reason"
    );
    assert_ne!(
        LOADER_CHILD_RESERVE_REASON,
        LOADER_CAPACITY_EXHAUSTED_REASON
    );
    assert!(
        engine.loader_reserve_refusal(ProcessViewId::for_test(0)).is_none(),
        "the child past the line still draws from the reserve"
    );
    // Outside owned runs nobody refuses, however full the registry.
    engine.owned_run.owned_run_pid = None;
    assert!(
        engine.loader_reserve_refusal(ProcessViewId::for_test(1)).is_none(),
        "an unowned scope draws to capacity"
    );
    engine.owned_run.owned_run_pid = Some(me);
    engine.inputs.scope = Scope::Pid(me);
    assert!(
        engine.loader_reserve_refusal(ProcessViewId::for_test(1)).is_none(),
        "a non-tree scope draws to capacity"
    );
    sleeper.close();
}

/// End to end through the real arm path: with 248 contexts spent, the
/// owned child's arm still binds the 249th context while a member arm
/// refuses with the one deduped capacity row.
#[test]
fn loader_reserve_refuses_member_arms_but_arms_the_child() {
    use crate::discovery::loader::{MAX_LOADER_CONTEXTS, OWNED_CHILD_CONTEXT_RESERVE};
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    let me = std::process::id();
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(3);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    let first_sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(first_sleeper.pid());
    engine.view_table.views.push(
        ProcessView::open(ProcessViewId::for_test(1), first_sleeper.pid()).expect("sleeper view opens"),
    );
    let second_sleeper =
        ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(second_sleeper.pid());
    engine.view_table.views.push(
        ProcessView::open(ProcessViewId::for_test(2), second_sleeper.pid()).expect("sleeper view opens"),
    );
    let mut session = ScriptedSession::default();
    // Bind one real context first: the fill below reuses its loader
    // object, so later admissions still resolve every context (a fill
    // on a phantom loader object would poison admission for all of
    // them, and a fill on a real view would short-circuit its arm).
    engine
        .arm_loader_or_partial(
            1,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .expect("the establishing arm binds");
    assert_eq!(
        engine.loader_registry.allocated_contexts(),
        1,
        "the establishing arm minted one context"
    );
    let loader = engine
        .loader_registry
        .context(crate::discovery::loader::LoaderContextId::from_case_id(0))
        .expect("one bound context")
        .spec
        .loader;
    for _ in 1..(MAX_LOADER_CONTEXTS - OWNED_CHILD_CONTEXT_RESERVE) {
        let prepared = engine
            .loader_registry
            .preflight(crate::discovery::loader::LoaderContextSpec {
                view: ProcessViewId::for_test(7),
                loader,
                mapping: None,
                hook: scopekit_elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("reserve fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("reserve fill must prepare");
    }
    // The child binds past the line from the reserve.
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .expect("the child arms past the reserve line");
    assert_eq!(
        engine.loader_registry.allocated_contexts(),
        MAX_LOADER_CONTEXTS - OWNED_CHILD_CONTEXT_RESERVE + 1,
        "the child minted past the reserve line"
    );
    // A member arm then refuses with the capacity row.
    engine
        .arm_loader_or_partial(
            2,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .expect("a refused member arm is ordinary, never fatal");
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(2))
            .is_empty(),
        "the refused member bound no context"
    );
    first_sleeper.close();

    second_sleeper.close();

    let exhaustion_rows = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live loader arming"
                && skip.reason == crate::discovery::loader::LOADER_CHILD_RESERVE_REASON
        })
        .count();
    assert_eq!(
        exhaustion_rows, 1,
        "the reserve refusal names itself once: {:?}",
        engine.publish.counters.object_skips
    );
}

/// The file-only apply attaches a staged learned file without any
/// discovery batch or inventory refresh: the plan gains the module in
/// the same service tick, and the shallow-idle latch discharges.
#[test]
fn learned_staging_applies_without_a_discovery_batch() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(
        !engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.contains("seed-provider.so")),
        "staging alone must not attach yet, or this twin proves nothing"
    );
    let mut session = ScriptedSession::with_records([], 0);
    let mut calls = crate::semantics::State::new(engine.plan());
    assert!(calls.follows(engine.plan()));
    engine.apply_learned_staging(&mut session);
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.contains("seed-provider.so")),
        "the file-only apply joins the learned provider to the plan"
    );
    assert!(
        !calls.follows(engine.plan()),
        "the reader of the calls sees that its plan is old"
    );
    calls.sync_plan(engine.plan());
    assert!(calls.follows(engine.plan()));
    assert!(
        engine.discovery_shallow_idle(),
        "the apply discharges the shallow-idle latch"
    );
}

/// Fix4 failure twin (sm1 strict-system gap): a kernel-thread exit
/// (a btrfs-endio-write kworker on a quiet host) must not count a
/// descendant gap. The exit drains for a pid the ledger already
/// proved a kernel thread; the gap stays 0.
#[test]
fn system_kworker_exit_counts_no_descendant_gap() {
    // Empty proc fixture: the known set alone drives the skip, with
    // no host /proc involved.
    let dir = tempfile::tempdir().unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = dir.path().to_path_buf();
    engine.newcomer.known_kernel_threads.insert(4242, 0);
    drain_newcomer_exit(&mut engine, 4242, 200);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a proven kernel-thread exit must not gap"
    );
}

/// Fix4 healthy twin: a real user-process descendant exit still
/// counts. Pid 4343 is unclassifiable under the empty proc fixture,
/// so fail-closed counts it like any user generation.
#[test]
fn system_user_exit_still_counts_descendant_gap() {
    let dir = tempfile::tempdir().unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = dir.path().to_path_buf();
    drain_newcomer_exit(&mut engine, 4343, 200);
    assert_eq!(engine.pid_descendant_gaps(), 1);
}
