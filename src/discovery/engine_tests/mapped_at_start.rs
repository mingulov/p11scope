// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// A file that an option names has its probes whether or not a program maps
/// it. The summary says that earlier calls are missing only when the first
/// scan found a program with the library, and not when one loaded it later.
#[test]
fn only_a_library_the_first_scan_found_mapped_was_there_before_the_watch() {
    use crate::render::PrearmWatchEnd;

    let mut wrong = Vec::new();
    for by_manifest in [true, false] {
        for mapped_first in [true, false] {
            let mut fixture = DiscoveryLifecycleFixture::start();
            if mapped_first {
                fixture.load();
            }
            let pid = fixture.pid();
            let mut args = system_args(Vec::new(), None);
            args.scope = crate::cli::ScopeArg::Pid(pid);
            if by_manifest {
                args.manifests = vec![fixture.manifest.clone()];
            } else {
                args.prearm_modules = vec![fixture.provider.clone()];
            }
            let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
            let mut engine = Engine::discover(&args, &Scope::Pid(pid), Some(view)).unwrap();
            engine.scheduler.set_quantum_ns_for_test(u64::MAX);
            engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
            if !mapped_first {
                fixture.load();
            }
            engine.request_refresh(pid, None);
            refresh_until_provider_mapped(&mut engine, pid);
            engine.publish_current_capture_facts().unwrap();
            let mut session = ScriptedSession::default();
            // An option brought the probes before the capture began.
            session.scripted_beginning = Some(1000);
            for slot in engine.plan().slots.iter() {
                session.scripted_links.insert(slot.index);
                session.scripted_stamps.insert(slot.index, 900);
            }
            engine.set_scope_start_ns(Some(50));
            engine.finish_prearm_capture(
                &session,
                PrearmWatchEnd::ScopeEnd,
                Some(&BTreeSet::new()),
                &[],
                Some(5000),
                &crate::metrics::KernelEvidence::default(),
                0,
                None,
                false,
                None,
            );
            let case = format!("by manifest {by_manifest}, mapped first {mapped_first}");
            let [module] = engine.publish.discovery.modules.as_slice() else {
                panic!("{case}: one library");
            };
            assert!(module.sources.contains(&"scan"), "{case}: {module:?}");
            let mut told = crate::render::tests::evidence();
            told.discovery = engine.publish.discovery.clone();
            let line = crate::render::early_calls_line(&told);
            if line.is_some() != mapped_first {
                wrong.push(format!("{case}: {line:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A library that a program loads during the capture and that only a scan finds
/// is named: the program could call it before its hooks. A program that was held
/// until then could not.
#[test]
fn a_library_that_a_later_scan_found_in_use_is_named() {
    use crate::render::PrearmWatchEnd;

    for (owned, held, named) in [
        (false, true, true),
        (true, true, false),
        (true, false, true),
    ] {
        let mut fixture = DiscoveryLifecycleFixture::start();
        let pid = fixture.pid();
        let mut args = system_args(Vec::new(), None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
        let mut engine = Engine::discover(&args, &Scope::Pid(pid), Some(view)).unwrap();
        engine.scheduler.set_quantum_ns_for_test(u64::MAX);
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        if !held {
            engine.note_members_not_held();
        }
        fixture.load();
        engine.request_refresh(pid, None);
        refresh_until_provider_mapped(&mut engine, pid);
        engine.publish_current_capture_facts().unwrap();
        let mut session = ScriptedSession::default();
        session.scripted_beginning = Some(100);
        for slot in engine.plan().slots.iter() {
            session.scripted_links.insert(slot.index);
            session.scripted_stamps.insert(slot.index, 900);
        }
        engine.set_scope_start_ns(Some(50));
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            None,
            &[],
            Some(5000),
            &crate::metrics::KernelEvidence::default(),
            0,
            None,
            owned,
            None,
        );
        let mut told = crate::render::tests::evidence();
        told.discovery = engine.publish.discovery.clone();
        let line = crate::render::early_calls_line(&told).unwrap_or_default();
        let [module] = told.discovery.modules.as_slice() else {
            panic!("one library");
        };
        let is_named = line.starts_with("A program could use") && line.contains(&module.path);
        assert_eq!(is_named, named, "owned {owned}, held {held}: {line:?}");
    }
}

/// A library that a program had from the start, with functions that were hooked
/// only later, such as those of a list that it builds when it is asked: calls
/// since the beginning are missing, unless the program was held until then.
#[test]
fn a_library_mapped_at_the_start_and_hooked_after_the_beginning_is_named() {
    use crate::render::{EarlyUse, PrearmWatchEnd};

    for (owned, hooked_ns, wanted) in [
        (false, 900, EarlyUse::BeforeWatch),
        (false, 1001, EarlyUse::BeforeHooks),
        (true, 1001, EarlyUse::BeforeWatch),
    ] {
        let mut fixture = DiscoveryLifecycleFixture::start();
        fixture.load();
        let pid = fixture.pid();
        let mut args = system_args(Vec::new(), None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
        let mut engine = Engine::discover(&args, &Scope::Pid(pid), Some(view)).unwrap();
        engine.scheduler.set_quantum_ns_for_test(u64::MAX);
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        engine.publish_current_capture_facts().unwrap();
        let mut session = ScriptedSession::default();
        session.scripted_beginning = Some(1000);
        for slot in engine.plan().slots.iter() {
            session.scripted_links.insert(slot.index);
            session.scripted_stamps.insert(slot.index, 900);
        }
        let last = engine.plan().slots.last().unwrap().index;
        session.scripted_stamps.insert(last, hooked_ns);
        engine.set_scope_start_ns(Some(50));
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            None,
            &[],
            Some(5000),
            &crate::metrics::KernelEvidence::default(),
            0,
            None,
            owned,
            None,
        );
        let [module] = engine.publish.discovery.modules.as_slice() else {
            panic!("one library");
        };
        assert_eq!(module.early_use, wanted, "owned {owned}, {hooked_ns}");
    }
}

/// A program that loads a listed library after discovery, which no scan sees
/// before its hooks are set late: calls until then are not counted, unless
/// every program stood still for the hooks.
#[test]
fn a_program_that_loads_a_listed_library_unseen_before_its_late_hooks() {
    use crate::render::{EarlyUse, PrearmWatchEnd};

    for (by_manifest, owned, wanted) in [
        (true, false, EarlyUse::BeforeHooks),
        (false, false, EarlyUse::BeforeHooks),
        (true, true, EarlyUse::Nothing),
        (false, true, EarlyUse::Nothing),
    ] {
        let mut fixture = DiscoveryLifecycleFixture::start();
        let pid = fixture.pid();
        let mut args = system_args(Vec::new(), None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        if by_manifest {
            args.manifests = vec![fixture.manifest.clone()];
        } else {
            args.prearm_modules = vec![fixture.provider.clone()];
        }
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
        let mut engine = Engine::discover(&args, &Scope::Pid(pid), Some(view)).unwrap();
        engine.scheduler.set_quantum_ns_for_test(u64::MAX);
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        // The program maps the library, but no scan looks before the end.
        fixture.load();
        engine.publish_current_capture_facts().unwrap();
        let mut session = ScriptedSession::default();
        session.scripted_beginning = Some(1000);
        for slot in engine.plan().slots.iter() {
            session.scripted_links.insert(slot.index);
            session.scripted_stamps.insert(slot.index, 1100);
        }
        engine.set_scope_start_ns(Some(50));
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            None,
            &[],
            Some(5000),
            &crate::metrics::KernelEvidence::default(),
            0,
            None,
            owned,
            None,
        );
        let case = format!("by manifest {by_manifest}, owned {owned}");
        let [module] = engine.publish.discovery.modules.as_slice() else {
            panic!("{case}: one library");
        };
        assert!(
            !module.sources.contains(&"scan"),
            "{case}: no scan saw it: {module:?}"
        );
        assert_eq!(module.early_use, wanted, "{case}");
        let mut told = crate::render::tests::evidence();
        told.discovery = engine.publish.discovery.clone();
        told.verdict();
        // Listed but never seen: uncorroborated already says partial. The
        // sentence about early use names the missing calls beside it.
        assert_eq!(told.completeness, "PARTIAL", "{case}");
        let line = crate::render::early_calls_line(&told);
        assert_eq!(line.is_some(), wanted == EarlyUse::BeforeHooks, "{case}");
    }
}

/// A program that uses a library with one function that cannot be hooked: the
/// row names no early use (its hooks came in time), but the word is partial
/// by the gap that names the unhooked function.
#[test]
fn a_program_that_uses_a_library_with_one_function_that_cannot_be_hooked() {
    use crate::render::{EarlyUse, PrearmWatchEnd};

    let mut fixture = DiscoveryLifecycleFixture::start();
    let pid = fixture.pid();
    let mut args = system_args(Vec::new(), None);
    args.scope = crate::cli::ScopeArg::Pid(pid);
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let mut engine = Engine::discover(&args, &Scope::Pid(pid), Some(view)).unwrap();
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    fixture.load();
    engine.request_refresh(pid, None);
    refresh_until_provider_mapped(&mut engine, pid);
    engine.publish_current_capture_facts().unwrap();
    let mut session = ScriptedSession::default();
    session.scripted_beginning = Some(1000);
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let failed = engine.plan().slots.last().unwrap().index;
    let failures = [(failed, "could not be hooked".to_string())];
    engine.set_scope_start_ns(Some(50));
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        None,
        &failures,
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let [module] = engine.publish.discovery.modules.as_slice() else {
        panic!("one library");
    };
    assert_eq!(module.early_use, EarlyUse::Nothing);
    let mut told = crate::render::tests::evidence();
    told.discovery = engine.publish.discovery.clone();
    crate::render::add_library_gaps(
        &mut told.discovery,
        engine.publish.plan(),
        false,
        engine.publish.plan().skipped.iter(),
        &failures,
        &[],
    );
    told.verdict();
    assert_eq!(told.completeness, "PARTIAL");
    assert!(crate::render::early_calls_line(&told).is_none());
    assert!(
        told.discovery.modules_skipped.iter().any(|row| row
            .reason
            .starts_with("calls may be missing: ")),
        "the unhooked function is named"
    );
}
