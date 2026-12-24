
/// B1: the live event file opens with the `-o` hardening. A symlink
/// at the name is refused and its target is left byte-for-byte untouched
/// (a plain `OpenOptions` open would truncate through it).
#[test]
fn event_log_refuses_a_symlink_and_leaves_its_target_untouched() {
    let dir = private_tempdir();
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not truncate").unwrap();
    let link = dir.path().join("events.jsonl");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let Err(error) = EventWriter::create(&link, 1 << 20, 5) else {
        panic!("a symlink at the event-log path must be refused");
    };
    assert!(
        error.contains("it is a symbolic link"),
        "clear symlink refusal: {error}"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not truncate");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the planted link is left as it was"
    );
}

/// B1: a new event file is private from creation.
#[test]
fn event_log_creates_private_0600_and_truncates_an_existing_file_to_0600() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    drop(EventWriter::create(&path, 1 << 20, 5).unwrap());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600,
        "a new file is 0600, not the default umask mode"
    );
    // A pre-existing world-readable file is truncated and made private,
    // like `-o`: same policy, documented difference is only that the
    // truncate happens at creation rather than at a later begin.
    std::fs::write(&path, b"previous run\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(EventWriter::create(&path, 1 << 20, 5).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), b"");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// B1: a FIFO at the name is refused without blocking. No reader exists:
/// a plain blocking open would hang here.
#[test]
fn event_log_refuses_a_fifo_without_blocking() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = private_tempdir();
    let fifo = dir.path().join("events.jsonl");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("no NUL in temp path");
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let Err(error) = EventWriter::create(&fifo, 1 << 20, 5) else {
        panic!("a FIFO at the event-log path must be refused");
    };
    assert!(
        error.contains("it is a FIFO"),
        "clear non-regular refusal: {error}"
    );
}

/// B1: a directory at the name is refused (non-regular final component).
#[test]
fn event_log_refuses_a_directory() {
    let dir = private_tempdir();
    let subdir = dir.path().join("events.jsonl");
    std::fs::create_dir(&subdir).unwrap();
    let Err(error) = EventWriter::create(&subdir, 1 << 20, 5) else {
        panic!("a directory at the event-log path must be refused");
    };
    assert!(
        error.contains("it is a directory"),
        "clear non-regular refusal: {error}"
    );
}

/// B1: a device at the name is refused without opening it for the
/// stream. `/dev/null` opens fine with plain flags, so only the
/// regular-file check refuses it — the same check that now refuses
/// `/dev/full` up front (see `a_full_event_log_disk_is_an_error`).
#[test]
fn event_log_refuses_a_device() {
    let Err(error) = EventWriter::create(std::path::Path::new("/dev/null"), 1 << 20, 5) else {
        panic!("a device at the event-log path must be refused");
    };
    assert!(
        error.contains("it is a character device"),
        "clear non-regular refusal: {error}"
    );
}

/// B1: the live file inherits `-o`'s trusted-parent check. A directory
/// writable by others without the sticky bit is refused by name, like
/// `-o`, before anything is created in it.
#[test]
fn event_log_refuses_an_untrusted_parent_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = private_tempdir();
    let loose = dir.path().join("loose");
    std::fs::create_dir(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o777)).unwrap();
    let path = loose.join("events.jsonl");
    let Err(error) = EventWriter::create(&path, 1 << 20, 5) else {
        panic!("an untrusted parent directory must be refused");
    };
    assert!(error.contains("untrusted"), "names the parent: {error}");
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "nothing was created in the refused directory"
    );
}

/// B1: the rotation rename never follows or clobbers a planted
/// `<path>.1` symlink: it fails closed and leaves both the link and its
/// target untouched.
#[test]
fn event_log_rotation_refuses_a_planted_symlink_target() {
    let dir = private_tempdir();
    let live = dir.path().join("events.jsonl");
    std::fs::write(&live, b"live").unwrap();
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    let rotated = dir.path().join("events.jsonl.1");
    std::os::unix::fs::symlink(&victim, &rotated).unwrap();
    let directory = std::fs::File::open(dir.path()).unwrap();
    let error = rename_live_to_rotated(&directory, &live, &rotated).unwrap_err();
    assert!(error.contains("refusing to replace"), "{error}");
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
    assert!(
        std::fs::symlink_metadata(&rotated)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the planted rotation link is left as it was"
    );
    assert_eq!(std::fs::read(&live).unwrap(), b"live");
}

/// B1: a full rotation through `append` fails closed on a planted
/// rotation symlink instead of writing through it.
#[test]
fn event_log_append_rotation_does_not_follow_a_planted_symlink() {
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 512, 5).unwrap();
    writer.append("first", serde_json::json!({}), 1).unwrap();
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    // The next rotation sequence is 1: no prior files existed at creation.
    let planted = dir.path().join("events.jsonl.1");
    std::os::unix::fs::symlink(&victim, &planted).unwrap();
    // A payload large enough to force the rotation.
    let big = serde_json::json!({"pad": "x".repeat(1024)});
    let error = writer.append("second", big, 2).unwrap_err();
    assert!(error.contains("refusing to replace"), "{error}");
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
    assert!(
        std::fs::symlink_metadata(&planted)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the planted rotation link is left as it was"
    );
}

/// B1: retention eviction never follows a symlink victim: it leaves both the
/// link and its target untouched.
#[test]
fn event_log_eviction_leaves_a_symlink_victim() {
    let dir = private_tempdir();
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    let link = dir.path().join("events.jsonl.1");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let directory = std::fs::File::open(dir.path()).unwrap();
    assert_eq!(
        remove_retained_file(&directory, &link, (0, 0)),
        Ok(Eviction::LeftAnotherFile)
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the planted victim link is left as it was"
    );
    // A missing victim is already evicted.
    remove_retained_file(&directory, &dir.path().join("events.jsonl.9"), (0, 0)).unwrap();
}

/// A bare relative name has no parent path, and a second run with it must
/// still number its rotations after the first run's. The run happens in a
/// child process, which has a working directory of its own.
#[test]
fn event_log_bare_name_continues_the_sequence_of_an_earlier_run() {
    const CHILD: &str = "P11SCOPE_TEST_BARE_EVENT_LOG";
    if std::env::var_os(CHILD).is_some() {
        let mut writer = EventWriter::create(Path::new("events.jsonl"), 1, 5).unwrap();
        writer.append("first", serde_json::json!({}), 1).unwrap();
        writer.append("second", serde_json::json!({}), 2).unwrap();
        return;
    }
    let dir = private_tempdir();
    let earlier = dir.path().join("events.jsonl.1");
    std::fs::write(&earlier, b"an earlier run").unwrap();
    let name = format!(
        "{}::event_log_bare_name_continues_the_sequence_of_an_earlier_run",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--nocapture"])
        .env(CHILD, "1")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{said}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(said.contains("1 passed"), "the child ran the test: {said}");
    assert_eq!(std::fs::read(&earlier).unwrap(), b"an earlier run");
    let rotated = std::fs::read_to_string(dir.path().join("events.jsonl.2")).unwrap();
    assert!(rotated.contains("\"kind\":\"first\""), "{rotated}");
}

/// Rotation renames what is at the live name. Another file there (an editor
/// saves by replacing it) is not this run's: it is not renamed, and the
/// stream ends saying so instead of naming it as the file with our lines.
#[test]
fn event_log_rotation_does_not_rename_a_replaced_live_file() {
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1, 5).unwrap();
    writer.append("first", serde_json::json!({}), 1).unwrap();
    let other = dir.path().join("other");
    std::fs::write(&other, b"someone else's").unwrap();
    std::fs::rename(&other, &path).unwrap();
    let error = writer
        .append("second", serde_json::json!({}), 2)
        .unwrap_err();
    assert!(error.contains("holds another file"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), b"someone else's");
    assert!(
        std::fs::symlink_metadata(dir.path().join("events.jsonl.1")).is_err(),
        "nothing was renamed"
    );
}

/// The next live file of a bare name is refused with a directory to name.
#[test]
fn event_log_reopen_names_the_current_directory_for_a_bare_name() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = private_tempdir();
    let held = dir.path().join("held");
    std::fs::create_dir(&held).unwrap();
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o770)).unwrap();
    let directory = std::fs::File::open(&held).unwrap();
    let error = reopen_event_live_file(&directory, Path::new("events.jsonl")).unwrap_err();
    assert!(error.contains("ancestor . is untrusted"), "{error}");
}

/// The stream stays in the directory it was opened in: a path that names
/// another one by the next rotation touches nothing there.
#[test]
fn event_log_rotation_stays_in_the_directory_it_opened() {
    let dir = private_tempdir();
    let (live, moved, other) = (
        dir.path().join("live"),
        dir.path().join("moved"),
        dir.path().join("other"),
    );
    for made in [&live, &other] {
        std::fs::create_dir(made).unwrap();
    }
    let names = ["events.jsonl", "events.jsonl.1", "events.jsonl.2"];
    for name in names {
        std::fs::write(other.join(name), name).unwrap();
    }
    let mut writer = EventWriter::create(&live.join("events.jsonl"), 1, 2).unwrap();
    for at in 1..=2 {
        writer.append("first", serde_json::json!({}), at).unwrap();
    }
    std::fs::rename(&live, &moved).unwrap();
    std::os::unix::fs::symlink(&other, &live).unwrap();
    for at in 3..=5 {
        writer.append("later", serde_json::json!({}), at).unwrap();
    }
    let listed = |at: &std::path::Path| {
        let mut listed: Vec<String> = std::fs::read_dir(at)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        listed.sort();
        listed
    };
    assert_eq!(listed(&other), names, "nothing created or removed there");
    for name in names {
        assert_eq!(std::fs::read(other.join(name)).unwrap(), name.as_bytes());
    }
    // The limit of two files still holds where the stream is.
    let kept = listed(&moved);
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert_eq!(kept[0], "events.jsonl");
    assert_ne!(kept[1], "events.jsonl.1", "the oldest rotation is gone");
}

/// Retention deletes only the file it rotated there. Another file at the
/// name stays, the record says so, and the stream goes on: sequence numbers
/// are never reused, so later rotations take new names.
#[test]
fn event_log_eviction_leaves_a_replaced_rotation_and_goes_on() {
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1, 2).unwrap();
    for at in 1..=2 {
        writer.append("first", serde_json::json!({}), at).unwrap();
    }
    let rotated = dir.path().join("events.jsonl.1");
    let other = dir.path().join("other");
    std::fs::write(&other, b"someone else's").unwrap();
    std::fs::rename(&other, &rotated).unwrap();
    writer.append("second", serde_json::json!({}), 3).unwrap();
    let live = std::fs::read_to_string(&path).unwrap();
    let before = std::fs::read_to_string(dir.path().join("events.jsonl.2")).unwrap();
    assert!(
        (live + &before).contains("the name holds another file; it was left in place"),
        "the record names what happened"
    );
    for at in 4..=8 {
        writer.append("later", serde_json::json!({}), at).unwrap();
    }
    writer.finish(serde_json::json!({}), 9).unwrap();
    assert_eq!(std::fs::read(&rotated).unwrap(), b"someone else's");
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    // The live file, one rotation of this stream and the file left alone.
    assert_eq!(names.len(), 3, "{names:?}");
    assert_eq!(names[..2], ["events.jsonl", "events.jsonl.1"]);
    let text: String = [&names[2], &names[0]]
        .iter()
        .map(|name| std::fs::read_to_string(dir.path().join(name)).unwrap())
        .collect();
    assert!(text.contains("\"kind\":\"ended\""), "{text}");
}

/// Someone's symlink or directory at an old rotation name is left there like
/// any other file of theirs: it does not end the stream.
#[test]
fn event_log_eviction_goes_on_past_a_symlink_or_a_directory() {
    for planted in ["symlink", "directory"] {
        let dir = private_tempdir();
        let path = dir.path().join("events.jsonl");
        let mut writer = EventWriter::create(&path, 1, 2).unwrap();
        for at in 1..=2 {
            writer.append("first", serde_json::json!({}), at).unwrap();
        }
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"do not touch").unwrap();
        let rotated = dir.path().join("events.jsonl.1");
        std::fs::remove_file(&rotated).unwrap();
        if planted == "symlink" {
            std::os::unix::fs::symlink(&victim, &rotated).unwrap();
        } else {
            std::fs::create_dir(&rotated).unwrap();
        }
        writer.append("second", serde_json::json!({}), 3).unwrap();
        let said = std::fs::read_to_string(&path).unwrap()
            + &std::fs::read_to_string(dir.path().join("events.jsonl.2")).unwrap();
        assert!(
            said.contains("the name holds another file; it was left in place"),
            "{planted}: {said}"
        );
        writer.append("later", serde_json::json!({}), 4).unwrap();
        writer.finish(serde_json::json!({}), 5).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
        let left = std::fs::symlink_metadata(&rotated).unwrap().file_type();
        assert!(
            left.is_symlink() || left.is_dir(),
            "{planted}: the entry is left as it was"
        );
    }
}

/// Where inode numbers change, another number proves nothing and retention
/// goes on deleting.
#[test]
fn event_log_eviction_trusts_inode_numbers_only_where_they_stay() {
    assert!(renumbers(libc::MSDOS_SUPER_MAGIC as u64));
    assert!(renumbers(0x2011_BAB0));
    assert!(renumbers(libc::FUSE_SUPER_MAGIC as u64));
    assert!(renumbers(0xFF53_4D42));
    assert!(renumbers(0xFE53_4D42));
    assert!(!renumbers(libc::EXT4_SUPER_MAGIC as u64));
    assert!(!renumbers(libc::TMPFS_MAGIC as u64));
}

/// A retained victim this run handed over — to the sudo invoker or to
/// the explicit `--output-owner` — evicts like the caller's own, but
/// only as root; any other foreign owner keeps the refusal.
#[test]
fn eviction_accepts_handed_over_owners_only_as_root() {
    assert!(eviction_handover_accepts(1000, 1000, None, None));
    assert!(eviction_handover_accepts(1000, 0, Some(1000), None));
    assert!(eviction_handover_accepts(1001, 0, None, Some(1001)));
    assert!(eviction_handover_accepts(1001, 0, Some(1002), Some(1001)));
    assert!(!eviction_handover_accepts(1001, 1000, None, Some(1001)));
    assert!(!eviction_handover_accepts(
        1001,
        1000,
        Some(1001),
        Some(1001)
    ));
    assert!(!eviction_handover_accepts(1002, 0, Some(1000), Some(1001)));
    assert!(!eviction_handover_accepts(1002, 0, None, None));
}

/// Review R-1 (margins): the dump fit bound holds exactly at its
/// boundary. With the records an emitter carries, the smallest rotate
/// size whose contiguous capacity covers carried bytes + per-edge slack +
/// the tail reserve fits; one byte less does not. Loosening any margin
/// (the tail reserve, the largest line, the rotation overhead, the slack)
/// moves the boundary and fails here.
#[test]
fn the_dump_fit_bound_is_exact_at_its_boundary() {
    let mut harness = limited(8);
    harness.stage_scale(&ScaleSpec {
        name: "fit-boundary",
        callers: 3,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 70_000,
    });
    harness.commit();
    let (presentation, _) = presentation_for(&harness);
    assert_eq!(presentation.edges.len(), 6);
    let dir = private_tempdir();
    let mut writer = EventWriter::create(&dir.path().join("big.jsonl"), 1 << 20, 2).unwrap();
    let mut emitter = EdgeEmitter::new();
    emitter
        .emit(
            &mut writer,
            &presentation.edges,
            &IdentityIndex::new(&presentation),
            64,
            1,
        )
        .unwrap();
    let edges = presentation.edges.len() as u64;
    let need = emitter.carried_bytes + DUMP_LINE_SLACK * edges + DUMP_TAIL_RESERVE;
    let per_line = emitter.largest_line + DUMP_LINE_SLACK + ROTATION_OVERHEAD;
    for files in [2u64, 3, 5] {
        let per_file = need.div_ceil(files - 1);
        let boundary = per_file + per_line;
        let probe = dir.path().join(format!("probe-{files}.jsonl"));
        let fits = |max_bytes: u64| {
            emitter.fits(&EventWriter::create(&probe, max_bytes, files as usize).unwrap())
        };
        assert!(fits(boundary), "{files} files at {boundary}");
        assert!(!fits(boundary - 1), "{files} files at {}", boundary - 1);
    }
}

/// A real pipe for stdout-sink tests: the writer acquires its own
/// private description of the write end (like production fd 1), so
/// the test's ends only fill, drain and observe.
fn stdout_test_pipe() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd as _;
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: `pipe` returned two fresh owned descriptors.
    let read = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    // SAFETY: same call, the write end.
    let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    (read, write)
}

fn stdout_test_writer(write: &std::fs::File, budget: std::time::Duration) -> EventWriter {
    use std::os::fd::AsRawFd as _;
    EventWriter::create_stdout_on_fd(write.as_raw_fd(), budget).unwrap()
}

/// Read everything the writer delivered: the writer and the test's
/// own write end must be dropped first, or the read never sees EOF.
fn stdout_drain(mut read: std::fs::File, writer: EventWriter, write: std::fs::File) -> Vec<u8> {
    use std::io::Read as _;
    drop(writer);
    drop(write);
    let mut bytes = Vec::new();
    read.read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn stdout_sink_streams_framed_schema_lines_with_contiguous_seq() {
    let (read, write) = stdout_test_pipe();
    let mut writer = stdout_test_writer(&write, std::time::Duration::from_millis(50));
    assert!(writer.is_stdout());
    writer.begin_batch();
    writer
        .append("started", serde_json::json!({"scope": "pid:7"}), 100)
        .unwrap();
    writer
        .append("pass_committed", serde_json::json!({"pass": 0}), 200)
        .unwrap();
    writer
        .finish(serde_json::json!({"ended_ns": 300}), 300)
        .unwrap();
    assert_eq!(writer.stdout_lost(), (0, 0));
    assert_eq!(writer.stdout_loss_reason(), None);
    assert_eq!(writer.take_stdout_loss_delta(), None);
    let bytes = stdout_drain(read, writer, write);
    // One complete JSON object per line, newline-terminated, no
    // blank lines and no joined lines.
    assert!(bytes.ends_with(b"\n"));
    assert!(!bytes.windows(2).any(|pair| pair == b"\n\n"));
    let lines: Vec<&str> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    for (index, line) in lines.iter().enumerate() {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["schema"], EVENT_SCHEMA, "{line}");
        assert_eq!(value["seq"], index as u64, "{line}");
        assert!(value["at_ns"].is_number(), "{line}");
    }
    let kinds: Vec<String> = lines
        .iter()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(kinds, ["started", "pass_committed", "ended"]);
    let ended: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(ended["event"]["stdout_lost"]["lines"], 0);
    assert_eq!(ended["event"]["stdout_lost"]["bytes"], 0);
}

#[test]
fn stdout_sink_opens_inherited_fd_1() {
    // The test harness always has a stdout: acquisition there must
    // succeed (production passes fd 1 the same way).
    let writer = EventWriter::create_stdout_on_fd(1, std::time::Duration::from_millis(10)).unwrap();
    assert!(writer.is_stdout());
}

#[test]
fn stdout_creation_fails_fast_on_a_closed_fd() {
    // An fd no open file can hold (past any fd table): acquisition
    // fails fast instead of building a writer that could never
    // deliver a line.
    let Err(error) =
        EventWriter::create_stdout_on_fd(i32::MAX, std::time::Duration::from_millis(10))
    else {
        panic!("a closed fd cannot be acquired");
    };
    assert!(error.contains("stdout"), "{error}");
}

#[test]
fn stdout_sink_acquires_a_readerless_pipe_and_sheds_epipe() {
    let (read, write) = stdout_test_pipe();
    // No reader from the start: acquisition still succeeds (the pipe
    // is open), and every line sheds with a broken-pipe reason while
    // capture continues — the same path as a mid-run close.
    drop(read);
    let mut writer = stdout_test_writer(&write, std::time::Duration::from_millis(10));
    writer.begin_batch();
    let len = writer
        .append_sized("started", serde_json::json!({"scope": "pid:7"}), 100)
        .unwrap();
    assert_eq!(writer.stdout_lost(), (1, len));
    let reason = writer.stdout_loss_reason().unwrap();
    assert!(
        reason.contains("pipe") || reason.contains("EPIPE"),
        "{reason}"
    );
}

#[test]
fn stdout_sink_counts_a_closed_pipe_without_an_error() {
    let (read, write) = stdout_test_pipe();
    let mut writer = stdout_test_writer(&write, std::time::Duration::from_millis(50));
    writer.begin_batch();
    // The reader closes mid-run (`head -c` exits): every later line
    // sheds with counters, nothing returns an error, and capture
    // (here: the append sequence) continues to its normal stop.
    drop(read);
    let mut lost_bytes = 0u64;
    for seq in 0..3 {
        let len = writer
            .append_sized(
                "pass_committed",
                serde_json::json!({"pass": seq}),
                100 + seq,
            )
            .unwrap();
        lost_bytes += len;
    }
    assert_eq!(writer.stdout_lost(), (3, lost_bytes));
    let reason = writer.stdout_loss_reason().unwrap();
    assert!(
        reason.contains("pipe") || reason.contains("EPIPE"),
        "{reason}"
    );
    assert_eq!(writer.take_stdout_loss_delta(), Some((3, lost_bytes)));
    assert_eq!(writer.take_stdout_loss_delta(), None);
    // Still usable: the next batch keeps counting, never retiring.
    writer.begin_batch();
    let len = writer
        .append_sized("ended", serde_json::json!({"ended_ns": 999}), 999)
        .unwrap();
    assert_eq!(writer.stdout_lost(), (4, lost_bytes + len));
    assert_eq!(
        writer.take_stdout_loss_delta(),
        Some((1, len)),
        "only the new loss is reported"
    );
}

/// Fill a test pipe exactly to capacity through the test's own
/// (blocking) write end: room exists throughout, so the fill itself
/// never stalls.
fn stdout_fill_pipe(write: &mut std::fs::File, capacity: usize) {
    use std::io::Write as _;
    let chunk = vec![0x55u8; 4096];
    let mut filled = 0;
    while filled < capacity {
        let end = (filled + chunk.len()).min(capacity);
        write.write_all(&chunk[..end - filled]).unwrap();
        filled = end;
    }
}

/// Blocking read of exactly `n` bytes (all present by construction).
fn stdout_drain_exact(read: &mut std::fs::File, n: usize) -> Vec<u8> {
    use std::io::Read as _;
    let mut out = vec![0u8; n];
    read.read_exact(&mut out).unwrap();
    out
}

fn stdout_pipe_capacity(write: &std::fs::File) -> usize {
    use std::os::fd::AsRawFd as _;
    let capacity = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETPIPE_SZ) };
    assert!(capacity >= 4096, "pipe capacity {capacity}");
    capacity as usize
}

#[test]
fn stdout_sink_sheds_a_full_pipe_within_budget_then_recovers() {
    let (mut read, mut write) = stdout_test_pipe();
    let capacity = stdout_pipe_capacity(&write);
    // Fill the pipe before the writer exists: no reader drains
    // during the shed, so the batch must shed within its budget.
    stdout_fill_pipe(&mut write, capacity);
    let mut writer = stdout_test_writer(&write, std::time::Duration::from_millis(20));
    writer.begin_batch();
    // A slow reader must never stall capture: the batch sheds within
    // its budget instead of blocking for a drain. The bound below is
    // generous (500x the budget); a blocking write would hang past
    // any bound.
    let start = std::time::Instant::now();
    let len = writer
        .append_sized("pass_committed", serde_json::json!({"pass": 0}), 100)
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "shed took {elapsed:?}"
    );
    assert_eq!(writer.stdout_lost(), (1, len));
    assert!(
        writer.stdout_loss_reason().unwrap().contains("slow reader"),
        "slow-reader reason names the condition"
    );
    // The reader drains everything (the shed delivered nothing: the
    // pipe was full): the next batch delivers again, and the shed
    // seq stays an accounted gap, never a silent renumber.
    stdout_drain_exact(&mut read, capacity);
    writer.begin_batch();
    writer
        .append("pass_committed", serde_json::json!({"pass": 1}), 200)
        .unwrap();
    assert_eq!(writer.stdout_lost(), (1, len), "no new loss after drain");
    let bytes = stdout_drain(read, writer, write);
    let lines: Vec<&str> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    let value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(value["schema"], EVENT_SCHEMA);
    assert_eq!(value["seq"], 1);
    assert_eq!(value["kind"], "pass_committed");
}

#[test]
fn stdout_sink_repairs_a_shed_partial_line() {
    let (mut read, mut write) = stdout_test_pipe();
    let capacity = stdout_pipe_capacity(&write);
    stdout_fill_pipe(&mut write, capacity);
    // Free exactly one pipe page slot: bytes freed inside the
    // reader's page buy no writable slot, so a partial head needs a
    // fully drained page. The big line below (past PIPE_BUF) then
    // fills that one slot and sheds its tail.
    const HEAD: usize = 4096;
    stdout_drain_exact(&mut read, HEAD);
    let pad = "x".repeat(8192);
    let mut writer = stdout_test_writer(&write, std::time::Duration::from_millis(20));
    writer.begin_batch();
    let len = writer
        .append_sized(
            "pass_committed",
            serde_json::json!({"pass": 0, "pad": pad}),
            100,
        )
        .unwrap();
    assert!(len > 4096, "the line exceeds PIPE_BUF: {len}");
    assert_eq!(writer.stdout_lost(), (1, len - HEAD as u64));
    // Drain the filler but keep the partial head queued: the next
    // batch's repair newline terminates it, so the next line parses.
    stdout_drain_exact(&mut read, capacity - HEAD);
    writer.begin_batch();
    writer
        .append("pass_committed", serde_json::json!({"pass": 1}), 200)
        .unwrap();
    let bytes = stdout_drain(read, writer, write);
    // The partial head, its repair newline, then one complete line.
    // The head cannot parse (it is counted lost); the next line
    // parses whole with its original seq.
    let mut parts = bytes.split(|byte| *byte == b'\n');
    let partial = parts.next().unwrap();
    assert_eq!(partial.len(), HEAD, "the partial head was delivered");
    assert!(
        serde_json::from_str::<serde_json::Value>(std::str::from_utf8(partial).unwrap()).is_err(),
        "a partial line must not parse as an event"
    );
    let whole = parts.next().unwrap();
    let value: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(whole).unwrap()).unwrap();
    assert_eq!(value["schema"], EVENT_SCHEMA);
    assert_eq!(value["seq"], 1);
    assert_eq!(value["kind"], "pass_committed");
}

#[test]
fn stdout_sink_never_rotates_and_reports_neutral_retention() {
    let (read, write) = stdout_test_pipe();
    let mut writer = stdout_test_writer(&write, std::time::Duration::from_millis(50));
    writer.begin_batch();
    writer
        .append("started", serde_json::json!({"scope": "pid:7"}), 100)
        .unwrap();
    // No rotation, no retention, no eviction: the sweep accounting
    // sees one ungenerated stream, so nothing re-sends or dumps.
    assert_eq!(writer.generation(), 0);
    assert_eq!(writer.oldest_generation(), 0);
    assert_eq!(writer.rotations(), 0);
    assert_eq!(writer.evicted_events(), 0);
    assert_eq!(writer.evicted_bytes(), 0);
    assert_eq!(writer.oldest_generation_after(1 << 20), 0);
    assert_eq!(writer.contiguous_capacity(1024), 0);
    writer.reserve(1 << 20).unwrap();
    assert_eq!(writer.generation(), 0, "reserve never rotates stdout");
    drop(stdout_drain(read, writer, write));
}

#[test]
fn totals_cadence_phases_to_a_fake_clock_without_bursts() {
    // A 10s cadence from a fake start: due exactly on the marks,
    // and an emission re-phases the next due date instead of
    // bursting catch-ups.
    let mut cadence = TotalsCadence::new(std::time::Duration::from_secs(10), 1_000);
    assert!(!cadence.due(1_000), "nothing is due at the start");
    assert!(!cadence.due(1_000 + 9_999_999_999));
    assert!(cadence.due(1_000 + 10_000_000_000));
    cadence.mark_emitted(1_000 + 10_000_000_000);
    assert!(!cadence.due(1_000 + 19_999_999_999));
    assert!(cadence.due(1_000 + 20_000_000_000));
    // A late pass (12s after the previous emission) moves the next
    // due date to emission + interval: one totals per pass at most.
    cadence.mark_emitted(1_000 + 32_000_000_000);
    assert!(!cadence.due(1_000 + 40_000_000_000));
    assert!(cadence.due(1_000 + 42_000_000_000));
}

#[test]
fn file_streams_carry_no_stdout_loss_object() {
    // The file stream keeps its exact v1 shape: `stdout_lost` exists
    // only on `--event-log -` lines, never on file lines.
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    assert!(!writer.is_stdout());
    assert_eq!(writer.stdout_lost(), (0, 0));
    assert_eq!(writer.take_stdout_loss_delta(), None);
    writer
        .append("started", serde_json::json!({"scope": "pid:7"}), 100)
        .unwrap();
    writer
        .finish(serde_json::json!({"ended_ns": 200}), 200)
        .unwrap();
    let body = std::fs::read_to_string(&path).unwrap();
    for line in body.lines() {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["schema"], EVENT_SCHEMA);
        assert!(
            value["event"].get("stdout_lost").is_none(),
            "file lines carry no stdout accounting: {line}"
        );
    }
}

/// Fix round 6, folded instances: the stream gate needs a record check
/// mirroring edges. Digests insert on track (queued, not written), so
/// membership alone proves nothing — only carried slots prove the
/// stream carried both rows at least once.
#[test]
fn instance_emitter_has_record_needs_both_carried_slots() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = InstanceEmitter::with_cap(10);
    let id = RegistryInstanceId::from_raw(1);
    let other = RegistryInstanceId::from_raw(2);
    assert!(
        !emitter.has_record(id),
        "a never-tracked instance has no record"
    );
    // Queued but unwritten: a digest exists, yet no slot is carried.
    emitter.mark(id, InstanceKind::Instance, true, 10);
    assert!(
        !emitter.has_record(id),
        "a queued-but-unwritten instance has no record"
    );
    // One of two rows streamed: still incomplete.
    emitter
        .write(
            &mut writer,
            id,
            InstanceKind::Instance,
            serde_json::json!({"instance": 1}),
            10,
            1000,
        )
        .unwrap();
    assert!(
        !emitter.has_record(id),
        "a partially streamed instance has no record until both rows stream"
    );
    emitter
        .write(
            &mut writer,
            id,
            InstanceKind::Edge,
            serde_json::json!({"edge": 1}),
            10,
            1001,
        )
        .unwrap();
    assert!(
        emitter.has_record(id),
        "both rows streamed at least once is a record"
    );
    assert!(
        !emitter.has_record(other),
        "an untracked instance still has no record"
    );
    emitter.forget(id);
    assert!(
        !emitter.has_record(id),
        "a forgotten instance has no record"
    );
}
