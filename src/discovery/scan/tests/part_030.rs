
/// Safety twin: foreign-root ENOENT with a disagreeing VMA refuses
/// by name, exactly like the ESRCH shape.
#[test]
fn map_files_fallback_refuses_foreign_enoent_when_the_vma_identity_differs() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.root_failure = Some(MapFilesFallbackFixture::foreign_enoent());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((
        MapFilesFallbackFixture::scripted_held(StatFileId::from_word(37, 9, None)),
        StatFileId::from_word(37, 10, None),
    ));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the mismatched object must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "the mismatched object must not join, got {:?}",
        outcome.modules()
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == subject
                && skip.reason.contains("map_files")
                && skip.reason.contains("refused")
        }),
        "the mismatch must refuse with a named map_files gap, got {:?}",
        outcome.skipped()
    );
}

/// Scope twin: ENOENT under the observer's own root is a genuinely
/// missing file, not a jail — no `map_files` attempt even when the
/// route would serve, and the original gap stays verbatim.
#[test]
fn map_files_fallback_ignores_same_root_enoent() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::same_root_enoent());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the missing object must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == subject)
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    assert_eq!(
        skip.reason,
        "opening object within retained target root: No such file or directory (os error 2)",
        "the same-root gap keeps its exact wording"
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .all(|line| !line.starts_with("map_files")),
        "the same-root failure must not touch map_files, got {:?}",
        fixture.log.borrow()
    );
}

/// Stacked-fallback twin: in a same-namespace chroot the host
/// fallback runs first and, when it fails, the preserved target
/// errno still triggers `map_files` second. The stacked gap keeps
/// both annotations in order, then the foreign suffix.
#[test]
fn map_files_fallback_stacks_after_a_failed_host_fallback_in_a_shared_namespace() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MappedOpenError {
        reason: "opening object within retained target root: No such file or directory \
                     (os error 2) (host-root fallback: open failed: No such file or directory \
                     (os error 2))"
            .into(),
        foreign_target_root: Some("/proc/12345/root".into()),
        errno: Some(libc::ENOENT),
    });
    fixture.map_files = MapFilesScript::Fail(libc::EPERM);
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the unopenable object must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == subject)
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    let host = skip
        .reason
        .find("(host-root fallback:")
        .unwrap_or_else(|| panic!("the host attempt stays recorded, got {:?}", skip.reason));
    let map_files = skip
        .reason
        .find("(map_files fallback:")
        .unwrap_or_else(|| panic!("the second attempt stays recorded, got {:?}", skip.reason));
    assert!(
        host < map_files,
        "the host attempt precedes the map_files attempt, got {:?}",
        skip.reason
    );
    assert!(
        skip.reason
            .contains("(target root /proc/12345/root differs from the observer root)"),
        "the foreign root keeps its suffix, got {:?}",
        skip.reason
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the fallback must open the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
}

#[test]
fn a_scan_request_for_another_pid_than_its_view_is_refused() {
    let pid = std::process::id();
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(71), pid).unwrap();
    let result = scan_process_view(
        &ScanRequest {
            pid: pid + 1,
            hints: &[],
            hooks: &HookRegistry::default(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(
        result.err().as_deref(),
        Some("scan request pid does not match its process view"),
        "tables read from one process must never be filed under another"
    );
}
