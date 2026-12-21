
/// Retains an owned private test directory directly, so transport tests can
/// exercise real AtomicFile publication even on a sandbox whose `/` has an
/// untrusted mapped owner. Production callers always use `AtomicFile::create`.
pub(crate) fn atomic_file_test_fixture(path: &Path) -> AtomicFile {
    let directory_path = path.parent().unwrap();
    let directory = std::fs::File::open(directory_path).unwrap();
    validate_trusted_directory(&directory, directory_path).unwrap();
    let final_name = c_name(path.file_name().unwrap(), "test output name").unwrap();
    check_final_name(&directory, &final_name, path).unwrap();
    let temp_name =
        CString::new(format!(".p11scope.{}.fixture.tmp", std::process::id())).unwrap();
    let temp_file = openat_profile(&directory, &temp_name).unwrap();
    let identity = FileIdentity::from_metadata(&temp_file.metadata().unwrap());
    AtomicFile {
        directory,
        temp_file,
        temp_name,
        final_name,
        final_path: path.to_path_buf(),
        identity,
        owner: unsafe { libc::geteuid() },
        handover: None,
        cleanup: true,
        fail_sync_with: None,
        fail_write_with: None,
        fail_write_after: None,
    }
}

pub(crate) fn atomic_file_test_fixture_read_only(output: &mut AtomicFile) {
    let temporary = output
        .final_path
        .parent()
        .unwrap()
        .join(output.temp_name.to_str().unwrap());
    output.temp_file = std::fs::File::open(temporary).unwrap();
}

fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn private_stream_refuses_a_symlinked_target() {
    let dir = private_tempdir();
    let target = dir.path().join("target");
    std::fs::write(&target, b"do not touch").unwrap();
    let link = dir.path().join("trace.log");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(create_private_stream(&link).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"do not touch");
}

#[test]
fn private_stream_refuses_a_symlinked_parent() {
    let dir = private_tempdir();
    let target_dir = dir.path().join("target-dir");
    std::fs::create_dir(&target_dir).unwrap();
    let target = target_dir.join("trace.log");
    std::fs::write(&target, b"do not touch").unwrap();
    let link = dir.path().join("parent");
    std::os::unix::fs::symlink(&target_dir, &link).unwrap();

    assert!(create_private_stream(&link.join("trace.log")).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"do not touch");
}

#[test]
fn private_stream_refuses_a_fifo_without_blocking() {
    let dir = private_tempdir();
    let fifo = dir.path().join("trace.log");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    // No reader exists: a blocking open would hang here.
    assert!(create_private_stream(&fifo).is_err());
}

/// M-2: opening the trace sink is the fail-fast preflight, not the
/// start of the capture. A capture that fails after it (discovery,
/// attach) must leave a previous file byte-for-byte and mode-for-mode as
/// it was, and must not leave behind a file it created.
#[test]
fn private_stream_leaves_an_existing_file_untouched_until_the_capture_begins() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    std::fs::write(&path, b"previous trace\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    drop(create_private_stream(&path).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), b"previous trace\n");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn private_stream_removes_a_file_it_created_when_the_capture_never_began() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    drop(create_private_stream(&path).unwrap());
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "an unstarted capture left {}",
        path.display()
    );
}

#[test]
fn private_stream_file_is_private_from_creation_before_begin() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    // A newly created stream target is 0600 the moment its name
    // appears, from the creation mode — never created permissive and
    // chmod'ed after. With O_TMPFILE the name appears at begin; on a
    // filesystem without it, at preflight.
    let stream = create_private_stream(&path).unwrap();
    if let Ok(metadata) = std::fs::metadata(&path) {
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
    let file = stream.begin().unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(file);
}

/// Mechanical pin: the recovery copy paths never materialize a
/// whole report or journal — the chunked copier uses one fixed
/// scratch, migration streams through it, and serialized saves
/// write through a bounded streaming serializer. A whole-buffer
/// allocator in any of these bodies fails here.
#[test]
fn recovery_copy_paths_use_bounded_scratch_only() {
    fn body_of<'a>(production: &'a str, name: &str) -> &'a str {
        // No paren in the needle: generic signatures carry type
        // parameters between the name and the argument list.
        production
            .split_once(&format!("fn {name}"))
            .unwrap_or_else(|| panic!("{name} moved"))
            .1
            .split_once("\n}\n")
            .unwrap_or_else(|| panic!("{name} end moved"))
            .0
    }
    let production = crate::test_support::split_sources::production("src/output.rs");
    let copy = body_of(production, "copy_journal_chunked");
    assert!(
        copy.contains("[0u8; 8 * 1024]"),
        "the copy keeps its fixed scratch"
    );
    for name in [
        "copy_journal_chunked",
        "migrate_staging_over_chain",
        "save_serialized_report",
    ] {
        let body = body_of(production, name);
        for banned in [
            "Vec::new",
            "with_capacity",
            "read_to_end",
            "to_vec(",
            "to_vec_pretty",
            "read_to_string",
            "collect::<Vec",
        ] {
            assert!(
                !body.contains(banned),
                "{name} must not materialize a whole buffer: found {banned}"
            );
        }
    }
    assert!(
        body_of(production, "migrate_staging_over_chain").contains("copy_journal_chunked"),
        "migration streams through the bounded copier"
    );
    assert!(
        body_of(production, "save_serialized_report").contains("to_writer_pretty"),
        "serialized saves stream through the bounded serializer"
    );
    let recover = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn recover_failed_streamed_write",
    );
    assert!(
        recover.contains("save_serialized_report"),
        "the streamed routine saves through the bounded serializer"
    );
    for banned in ["to_vec_pretty", "to_vec("] {
        assert!(
            !recover.contains(banned),
            "the streamed routine must not render whole: found {banned}"
        );
    }
}

/// Mechanical pin: every report-stream open in this module is
/// read-write (recovery re-reads live bytes and staging journals
/// from their held descriptors). `O_WRONLY` may appear only in
/// comments. A new write-only report open fails here.
#[test]
fn report_stream_opens_are_read_write_only() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let hits: Vec<&str> = production
        .lines()
        .filter(|line| line.contains("O_WRONLY") && !line.trim_start().starts_with('/'))
        .collect();
    assert!(
        hits.is_empty(),
        "a write-only report open bypasses recovery re-reads: {hits:?}"
    );
}

/// Mechanical pin: every buffered report sink in this module
/// ends with an explicit checked `finish` — drop never does the
/// last write. Each struct holding a `BufWriter` must implement
/// [`FinishReportStream`] (the allowlist below fails to compile
/// otherwise) and carry a test-build drop guard (a sink dropped
/// without `finish` panics). A new buffered sink with neither
/// fails here.
#[test]
fn every_buffered_report_sink_finishes_explicitly() {
    fn assert_finish<T: FinishReportStream>() {}
    assert_finish::<TraceFileWriter>();
    let production = crate::test_support::split_sources::production("src/output.rs");
    let lines: Vec<&str> = production.lines().collect();
    let mut sinks = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let rest = trimmed
            .strip_prefix("pub(crate) struct ")
            .or_else(|| trimmed.strip_prefix("struct "))
            .or_else(|| trimmed.strip_prefix("pub struct "));
        let Some(rest) = rest else { continue };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        // The struct's own line plus its brace-balanced body:
        // a buffered field anywhere inside flags the sink.
        let mut depth = 0i32;
        let mut body = String::new();
        for body_line in &lines[index..] {
            depth += body_line.chars().filter(|c| *c == '{').count() as i32;
            depth -= body_line.chars().filter(|c| *c == '}').count() as i32;
            body.push_str(body_line);
            if depth == 0 && (body.contains('{') || body.contains(';')) {
                break;
            }
        }
        if body.contains("BufWriter") {
            sinks.push(name);
        }
    }
    assert!(
        sinks.contains(&"TraceFileWriter".to_string()),
        "the scan must find the known buffered sink: {sinks:?}"
    );
    // Full text, not production: the per-sink `assert_finish`
    // instantiations live in test code.
    let source = crate::test_support::split_sources::read("src/output.rs");
    for name in &sinks {
        assert!(
            source.contains(&format!("assert_finish::<{name}>")),
            "buffered report sink {name} implements no explicit finish"
        );
        assert!(
            production.contains(&format!("impl Drop for {name}")),
            "buffered report sink {name} has no drop guard"
        );
    }
}

/// Mechanical pin: the sink constructor runs exactly once in
/// production, inside the scope function — the scope is the only
/// finish owner, so no production path can hold an unfinished
/// sink. (Test builds construct directly through
/// `new_for_tests`, which this production scan does not see.)
#[test]
fn trace_sink_constructor_is_scope_only() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let lines: Vec<&str> = production.lines().collect();
    let hits: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("TraceFileWriter::new("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "one production construction, inside the scope: {hits:?}"
    );
    let window = lines[hits[0].saturating_sub(12)..hits[0]].join("\n");
    assert!(
        window.contains("fn with_trace_file_sink"),
        "the construction must sit inside the scope function"
    );
    // The constructor stays inside the output module: production
    // outside it cannot even name it (a visibility widening fails
    // here, before any new use appears).
    for line in &lines {
        if line.contains("fn new(inner: std::io::BufWriter") {
            assert!(
                line.trim_start().starts_with("fn new(")
                    || line.trim_start().starts_with("pub(super) fn new("),
                "the sink constructor must stay private: {line}"
            );
        }
    }
}

/// The drop guard itself: a sink dropped without `finish` fails
/// loudly instead of losing its tail silently.
#[test]
#[should_panic(expected = "must end with finish()")]
fn dropping_an_unfinished_sink_panics() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let mut writer = TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path);
    std::io::Write::write_all(&mut writer, b"tail\n").unwrap();
}

/// Scope killing test, both-fail shape: the body hands bytes
/// then returns early, and the scope finish fails too. Both
/// causes survive (neither masks the other) and the recovery
/// holds every handed byte with the typed note.
#[test]
fn trace_scope_body_error_and_finish_failure_report_both() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = hold_recovered_override(&recovered_base);
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(0));
    let result: anyhow::Result<()> = with_trace_file_sink(
        Some((out_path.clone(), std::io::BufWriter::new(file))),
        |out_file| {
            let writer = out_file.as_mut().unwrap();
            std::io::Write::write_all(writer, b"body line\n").unwrap();
            Err(anyhow::anyhow!("body exploded"))
        },
    );
    let error = result.expect_err("both failures must surface");
    let message = format!("{error:#}");
    assert!(message.contains("body exploded"), "{message}");
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    let handed = fault_seam::trace_handed();
    assert_eq!(handed, b"body line\n");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the save");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        handed,
        "the recovery holds every handed byte"
    );
}

/// Scope finish-fail shape: the body succeeds but the scope
/// finish fails. The finish failure propagates with the typed
/// note (no silent success) and the recovery holds every handed
/// byte. Defensive in production (a successful terminal already
/// finished), pinned so the arm can never mask.
#[test]
fn trace_scope_body_success_and_finish_failure_reports_finish() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = hold_recovered_override(&recovered_base);
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(0));
    let result: anyhow::Result<()> = with_trace_file_sink(
        Some((out_path.clone(), std::io::BufWriter::new(file))),
        |out_file| {
            let writer = out_file.as_mut().unwrap();
            std::io::Write::write_all(writer, b"body line\n").unwrap();
            Ok(())
        },
    );
    let error = result.expect_err("the finish failure must surface");
    let message = format!("{error:#}");
    assert!(message.contains("finishing trace output file"), "{message}");
    assert!(message.contains("capture saved to"), "{message}");
    let handed = fault_seam::trace_handed();
    assert_eq!(handed, b"body line\n");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the save");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        handed,
        "the recovery holds every handed byte"
    );
}

/// Scope success shape: the body hands bytes and succeeds, the
/// scope finish lands them, nothing is saved, nothing is lost.
#[test]
fn trace_scope_success_lands_and_reports_clean() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = hold_recovered_override(&recovered_base);
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(usize::MAX));
    let result: anyhow::Result<()> = with_trace_file_sink(
        Some((out_path.clone(), std::io::BufWriter::new(file))),
        |out_file| {
            let writer = out_file.as_mut().unwrap();
            std::io::Write::write_all(writer, b"body line\n").unwrap();
            Ok(())
        },
    );
    result.expect("a clean body and finish succeed");
    assert_eq!(fault_seam::trace_handed(), b"body line\n");
    assert_eq!(
        std::fs::read(&out_path).unwrap(),
        b"body line\n",
        "the scope finish lands every handed byte"
    );
    let recovery: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    assert!(recovery.is_empty(), "no fault, no recovery file");
}

#[test]
fn private_stream_creates_0600_and_truncates_an_existing_file() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    let mut file = create_private_stream(&path).unwrap().begin().unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::io::Write::write_all(&mut file, b"first").unwrap();
    drop(file);
    // A pre-existing, world-readable target is truncated and made private
    // once the capture begins.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let stream = create_private_stream(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"first");
    drop(stream.begin().unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), b"");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// J-02sp#7: a trace sink that would create its file holds no
/// directory entry until the capture begins, so a stream dropped before
/// it began has no name to unlink — a file written at that name in the
/// meantime is left exactly as it is.
#[test]
fn an_unbegun_private_stream_holds_no_name_and_its_drop_unlinks_nothing() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    let stream = create_private_stream(&path).unwrap();
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the name exists before the capture began"
    );
    std::fs::write(&path, b"written meanwhile").unwrap();
    drop(stream);
    assert_eq!(std::fs::read(&path).unwrap(), b"written meanwhile");
}

/// DR-RETRO-C6-2 (review C4): an unbegun drop removes only a name the
/// stream itself created. An unnamed stream never created one, so even a
/// name that came to hold its very inode is left alone.
#[test]
fn an_unbegun_unnamed_stream_never_unlinks_a_name_it_did_not_create() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    let stream = create_private_stream(&path).unwrap();
    if stream.origin != StreamOrigin::Unnamed {
        let _ = crate::sink::try_stderr_line("skipped: this filesystem has no O_TMPFILE");
        return;
    }
    // Someone else named the same inode (through its descriptor link).
    linkat_unnamed(
        stream.file.as_ref().unwrap(),
        &stream.directory,
        &stream.final_name,
    )
    .unwrap();
    drop(stream);
    assert!(
        std::fs::symlink_metadata(&path).is_ok(),
        "an unnamed stream's drop unlinked a name it never created"
    );
}

/// DR-RETRO-C6-2: the descriptor link an unnamed file is named through
/// is proven at preflight, so a `/proc` that does not serve this process
/// fails before attach with the reason, not after it with ENOENT.
#[test]
fn an_unresolvable_link_source_fails_the_preflight_by_name() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    let ours = dir.path().join("ours");
    std::fs::write(&ours, b"").unwrap();
    let identity = FileIdentity::from_metadata(&std::fs::metadata(&ours).unwrap());
    check_link_source(&ours, identity, &path).unwrap();
    let missing = check_link_source(&dir.path().join("fd/7"), identity, &path).unwrap_err();
    assert!(missing.contains("cannot name its own files"), "{missing}");
    assert!(missing.contains("nsenter: -p with -m"), "{missing}");
    let other = dir.path().join("other");
    std::fs::write(&other, b"").unwrap();
    let elsewhere = check_link_source(&other, identity, &path).unwrap_err();
    assert!(elsewhere.contains("does not name"), "{elsewhere}");
    // The preflight checks the very path the link uses, for every
    // unnamed stream.
    let source = crate::test_support::split_sources::read("src/output.rs");
    let preflight = source
        .split_once("fn create_private_stream_with(")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    assert!(preflight.contains(
        "if origin == StreamOrigin::Unnamed {\n        check_link_source(&unnamed_link_source(&file), identity, &final_path)?;"
    ));
    let link = source.split_once("fn linkat_unnamed(").unwrap().1;
    assert!(link[..400].contains("CString::new(unnamed_link_source(file)"));
}

/// The fallback for a filesystem without `O_TMPFILE`: the file is
/// created private at preflight, removed by an unbegun drop while it is
/// still that file, and kept once something else stands at the name.
#[test]
fn a_stream_without_o_tmpfile_creates_at_preflight_and_removes_only_its_own_file() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    let stream = create_private_stream_with(&path, false).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(stream);
    assert!(std::fs::symlink_metadata(&path).is_err());

    let stream = create_private_stream_with(&path, false).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"someone else's").unwrap();
    drop(stream);
    assert_eq!(std::fs::read(&path).unwrap(), b"someone else's");

    std::fs::remove_file(&path).unwrap();
    let mut file = create_private_stream_with(&path, false)
        .unwrap()
        .begin()
        .unwrap();
    std::io::Write::write_all(&mut file, b"line").unwrap();
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"line");
}

/// A name that appeared during startup is opened like a file that
/// existed at preflight: same checks, truncated and made private at
/// begin.
#[test]
fn a_stream_name_that_appeared_during_startup_is_reused_at_begin() {
    let dir = private_tempdir();
    let path = dir.path().join("trace.log");
    let stream = create_private_stream(&path).unwrap();
    std::fs::write(&path, b"appeared").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let inode = std::fs::metadata(&path).unwrap().ino();
    let mut file = stream.begin().unwrap();
    std::io::Write::write_all(&mut file, b"line\n").unwrap();
    drop(file);
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.ino(), inode);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&path).unwrap(), b"line\n");
}

#[test]
fn commit_publishes_atomically_and_replaces_stale_content() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    std::fs::write(&path, b"stale").unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"stale",
        "not visible before commit"
    );
    a.commit().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"{\"ok\":true}");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "no temp left"
    );
}

/// An abandoned file unlinks its temp on drop: an early error
/// after the sink opened (a startup stop, a refused path) leaves
/// no orphan `.p11scope.<pid>.*.tmp` behind, and a previous
/// report stays untouched.
#[test]
fn abandoning_unlinks_the_temp_and_keeps_any_previous_report() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    std::fs::write(&path, b"stale").unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    assert_eq!(temp_litter(dir.path()).len(), 1, "one live temp");
    drop(a);
    assert_eq!(
        temp_litter(dir.path()),
        Vec::<String>::new(),
        "no orphan temp left"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"stale",
        "the previous report stays untouched"
    );
}

/// The commit gate is identity/owner/mode-only: it re-verifies the
/// temp's dev/ino, owner and mode, never its bytes. Anyone who can
/// open the live temp for writing can therefore append bytes that
/// the commit accepts and publishes. (This is why the handover
/// timing matters: whoever owns the live temp during the capture
/// can append to the report.)
#[test]
fn commit_accepts_bytes_appended_through_a_reopened_temp_path() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"legit\":true}").unwrap();
    // Reopen the live temp by name — the same open+append any
    // owner-capable writer can issue — and append injected bytes.
    let temp = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".p11scope.")
        })
        .expect("the live temp exists beside the final name during the capture");
    let mut reopened = std::fs::OpenOptions::new()
        .append(true)
        .open(&temp)
        .unwrap();
    std::io::Write::write_all(&mut reopened, b"INJECTED").unwrap();
    drop(reopened);
    a.commit().unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"{\"legit\":true}INJECTED",
        "the commit publishes whatever the live temp holds"
    );
}

fn mkfifo(path: &Path) {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
}

fn file_type(path: &Path) -> std::fs::FileType {
    std::fs::symlink_metadata(path).unwrap().file_type()
}

fn temp_litter(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".p11scope."))
        .collect()
}

fn with_trailing_slash(path: &Path) -> PathBuf {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    bytes.push(b'/');
    PathBuf::from(OsStr::from_bytes(&bytes))
}

/// RB-1 / HIGH-3: publication renames over the final name, and
/// `rename(2)` replaces any non-directory. A FIFO, socket, symlink (think
/// `/dev/stdout`) or directory at the final name is refused before any
/// temp file exists, and is left exactly as it was.
#[test]
fn atomic_file_refuses_a_non_regular_final_name_up_front() {
    use std::os::unix::fs::FileTypeExt as _;
    let dir = private_tempdir();
    let fifo = dir.path().join("null");
    mkfifo(&fifo);
    let link = dir.path().join("stdout");
    std::os::unix::fs::symlink("/proc/self/fd/1", &link).unwrap();
    let socket = dir.path().join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let captures = dir.path().join("captures");
    std::fs::create_dir(&captures).unwrap();

    for (path, expected) in [
        (fifo.clone(), "a FIFO"),
        (link.clone(), "a symbolic link"),
        (socket.clone(), "a socket"),
        (captures.clone(), "is a directory"),
        (with_trailing_slash(&captures), "names a directory"),
        (
            with_trailing_slash(&dir.path().join("not-yet")),
            "names a directory",
        ),
    ] {
        let error = AtomicFile::create(&path)
            .err()
            .unwrap_or_else(|| panic!("{} must be refused", path.display()));
        assert!(error.contains(expected), "{}: {error}", path.display());
        assert!(error.contains("-o"), "{}: {error}", path.display());
    }
    assert!(file_type(&fifo).is_fifo());
    assert!(file_type(&link).is_symlink());
    assert!(file_type(&socket).is_socket());
    assert!(file_type(&captures).is_dir());
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
    assert_eq!(temp_litter(&captures), Vec::<String>::new());
}

/// RB-1 as root: `sudo p11scope profile ... -o /dev/null` must never
/// replace the host's `/dev/null`. Refused by kind before the temp file
/// is created, whatever the privilege.
#[test]
fn atomic_file_refuses_dev_null_by_kind() {
    use std::os::unix::fs::FileTypeExt as _;
    let error = AtomicFile::create(Path::new("/dev/null"))
        .err()
        .expect("/dev/null must be refused");
    assert!(error.contains("a character device"), "{error}");
    assert!(error.contains("refusing to replace it"), "{error}");
    assert!(file_type(Path::new("/dev/null")).is_char_device());
}

/// The commit re-checks the final name: something non-regular that
/// appeared at it during the capture is refused, never replaced.
#[test]
fn commit_refuses_a_non_regular_final_name_that_appeared_after_create() {
    use std::os::unix::fs::FileTypeExt as _;
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{}").unwrap();
    mkfifo(&path);
    let error = a
        .commit()
        .expect_err("a FIFO that appeared must be refused");
    assert!(error.contains("a FIFO"), "{error}");
    assert!(file_type(&path).is_fifo());
    // The refused capture is kept for the operator, never deleted.
    assert!(error.contains("kept"), "{error}");
    let litter = temp_litter(dir.path());
    assert_eq!(litter.len(), 1, "the refused capture is kept, not deleted");
    assert!(error.contains(&litter[0]), "{error}");
    assert_eq!(
        std::fs::read(dir.path().join(&litter[0])).unwrap(),
        b"{}",
        "the kept temp holds the finished capture"
    );
    std::fs::remove_file(dir.path().join(&litter[0])).unwrap();
}

#[test]
fn commit_refuses_a_regular_final_name_swapped_for_a_symlink() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    std::fs::write(&path, b"stale").unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, b"do not touch").unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{}").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    let error = a
        .commit()
        .expect_err("a swapped-in symlink must be refused");
    assert!(error.contains("a symbolic link"), "{error}");
    assert!(file_type(&path).is_symlink());
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"do not touch");
    // The refused capture is kept for the operator, never deleted.
    assert!(error.contains("kept"), "{error}");
    let litter = temp_litter(dir.path());
    assert_eq!(litter.len(), 1, "the refused capture is kept, not deleted");
    assert!(error.contains(&litter[0]), "{error}");
    assert_eq!(
        std::fs::read(dir.path().join(&litter[0])).unwrap(),
        b"{}",
        "the kept temp holds the finished capture"
    );
    std::fs::remove_file(dir.path().join(&litter[0])).unwrap();
}

/// A regular file that appeared at a name that was absent at create is
/// still an ordinary replace (a second capture to the same name).
#[test]
fn commit_replaces_a_regular_file_that_appeared_after_create() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    std::fs::write(&path, b"other").unwrap();
    a.commit().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"{\"ok\":true}");
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

#[test]
fn atomic_file_refuses_a_symlinked_parent() {
    let dir = private_tempdir();
    let target_dir = dir.path().join("target-dir");
    std::fs::create_dir(&target_dir).unwrap();
    let target = target_dir.join("observed.json");
    std::fs::write(&target, b"do not touch").unwrap();
    let link = dir.path().join("parent");
    std::os::unix::fs::symlink(&target_dir, &link).unwrap();

    assert!(AtomicFile::create(&link.join("observed.json")).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"do not touch");
}

#[test]
fn output_refuses_a_symlinked_intermediate_ancestor() {
    let dir = private_tempdir();
    let target_dir = dir.path().join("target-dir");
    let target = target_dir.join("nested/observed.json");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, b"do not touch").unwrap();
    let link = dir.path().join("ancestor");
    std::os::unix::fs::symlink(&target_dir, &link).unwrap();
    let path = link.join("nested/observed.json");

    assert!(AtomicFile::create(&path).is_err());
    assert!(create_private_stream(&path).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"do not touch");
}
