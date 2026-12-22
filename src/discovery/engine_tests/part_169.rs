/// Maps one more provider into the fixture child, in a place no scan of it
/// has seen yet. The pipes come back: closing them ends the child.
fn map_an_unseen_provider(
    fixture: &mut TabledSeedProvider,
    engine: &mut Engine,
) -> (
    PathBuf,
    impl FnOnce() -> (std::process::ChildStdin, std::process::ChildStdout) + 'static,
) {
    use std::io::{Read as _, Write as _};
    let pid = engine.view_table.views[0].pid();
    let library = compile_tabled_provider(fixture.dir.path(), "tabled-replacement");
    engine.inputs.module_hints.push(library.clone());
    let mut input = fixture.child.stdin.take().unwrap();
    let mut output = fixture.child.stdout.take().unwrap();
    let mapped = library.clone();
    let map = move || {
        input.write_all(b"a").unwrap();
        let mut ack = [0];
        output.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"A");
        wait_tabled_mapping(pid, &mapped);
        (input, output)
    };
    (library, map)
}

fn shows_provider(engine: &Engine, view: ProcessViewId, library: &std::path::Path) -> bool {
    engine
        .publish
        .modules
        .iter()
        .any(|module| module.scanned.view == view && *library == *module.scanned.path)
}

fn unfinished_look_rows(engine: &Engine) -> usize {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
        .count()
}

/// A look that ends after its frame is applied all the same. No frame would
/// ever be long enough for it otherwise.
#[test]
fn a_look_that_outlasts_its_frame_is_applied() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    engine.loader.loader_arm_scan_after_scan =
        Some(|engine| engine.frame.frame_deadline_ns = Some(0));
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(unfinished_look_rows(&engine), 0);
}

/// A look cut short by the used-up allowance stays owed, and the next pass
/// takes it up again.
#[test]
fn a_look_that_was_cut_stays_owed_until_it_is_applied() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    engine.loader.loader_arm_scan_after_scan = Some(|engine| {
        engine.budget.charge(u64::MAX);
    });
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(!outcome.required_complete());
    assert!(!shows_provider(&engine, key.view, &library));
    assert_eq!(engine.loader.pending_loader_arm_scans.iter().collect::<Vec<_>>(), [&key]);

    engine.budget = CaptureWorkBudget::default();
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(unfinished_look_rows(&engine), 0);
}
