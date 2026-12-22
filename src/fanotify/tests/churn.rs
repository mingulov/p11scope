//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests: which moving files are a loss.
use std::os::unix::io::{AsRawFd as _, FromRawFd as _, IntoRawFd as _};
use std::path::Path;

/// Runs `steps` on a drain whose ignore marks are really placed, by an
/// unprivileged fanotify group (Linux 5.13+), so the re-check after
/// each one really runs. Returns the churn gaps filed and the looks
/// that did not settle.
fn drained(steps: impl FnOnce(&mut super::DrainCtx<'_>)) -> (usize, u64) {
    // SAFETY: fanotify_init takes plain flags and returns an owned fd.
    let group = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_NOTIF | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC,
            libc::O_RDONLY as libc::c_uint,
        )
    };
    assert!(
        group >= 0,
        "fanotify_init: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the call returned an owned fd.
    let group = unsafe { std::os::fd::OwnedFd::from_raw_fd(group) };
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: group.as_raw_fd(),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    steps(&mut ctx);
    let gaps = rx
        .try_iter()
        .filter(|message| {
            matches!(
                message,
                super::LearnMsg::ProofGap { reason }
                    if *reason
                        == p11scope_manifest::identity::ProofGapReason::Refused(
                            p11scope_manifest::identity::RefusalCause::Changing
                        )
            )
        })
        .count();
    (gaps, ctx.stats.unreadable)
}

fn event_for(file: std::fs::File) -> super::ParsedFanotifyEvent {
    super::ParsedFanotifyEvent {
        fd: file.into_raw_fd(),
        // Not the drain's own pid, which it skips.
        pid: 1,
        pidfd: None,
        overflow: false,
        total_len: 32,
    }
}

/// One open of `path` that is appended to between its proof and the
/// re-check, with the event fd opened as `how` says.
fn open_while_appended(ctx: &mut super::DrainCtx<'_>, path: &Path, how: &std::fs::OpenOptions) {
    use std::io::Write as _;
    let mut hook = |_file: &std::fs::File| {
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b"one more line\n")
            .unwrap();
    };
    let event = event_for(how.open(path).unwrap());
    assert!(ctx.process_event_with_proved_hook(event, super::SendWindow::Live, &mut hook));
}

fn reading() -> std::fs::OpenOptions {
    let mut how = std::fs::OpenOptions::new();
    how.read(true);
    how
}

/// Three opens of `path`, each finding it back at `start`.
fn three_times_from(ctx: &mut super::DrainCtx<'_>, path: &Path, start: &[u8]) {
    for _ in 0..3 {
        std::fs::write(path, start).unwrap();
        open_while_appended(ctx, path, &reading());
    }
}

fn compiled(dir: &Path, name: &str, code: &str) -> std::path::PathBuf {
    let source = dir.join(format!("{name}.c"));
    let library = dir.join(format!("lib{name}.so"));
    std::fs::write(&source, code).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(&source)
            .status()
            .unwrap()
            .success(),
        "the fixture library must compile"
    );
    library
}

/// A log being appended to is no provider and no loss, however often
/// it is opened.
#[test]
fn learn_appended_log_files_no_gap() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls.jsonl");
    std::fs::write(&log, b"{\"call\":1}\n").unwrap();
    let filed = drained(|ctx| {
        for _ in 0..4 {
            open_while_appended(ctx, &log, &reading());
        }
    });
    assert_eq!(filed, (0, 4), "every open moved and retried, none is lost");
}

/// A start that cannot say what the file is counts: too short, still
/// unwritten (zeros), or unreadable.
#[test]
fn learn_churn_of_an_unjudged_start_files_its_gap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("output");
    for start in [&b"ab"[..], &[0u8; 64][..]] {
        let filed = drained(|ctx| three_times_from(ctx, &path, start));
        assert_eq!(filed, (1, 3), "start {start:?}");
    }
    // The read itself fails on a write-only fd.
    std::fs::write(&path, b"plain text\n").unwrap();
    let filed = drained(|ctx| {
        for _ in 0..3 {
            open_while_appended(ctx, &path, std::fs::OpenOptions::new().write(true));
        }
    });
    assert_eq!(filed, (1, 3), "an unreadable start");
}

/// An ELF file that stays unstable is named, whether or not it names
/// an entry point yet.
#[test]
fn learn_churn_of_an_elf_file_files_its_gap() {
    let dir = tempfile::tempdir().unwrap();
    let plain = compiled(dir.path(), "plain", "int one(void){ return 1; }\n");
    let user = compiled(
        dir.path(),
        "user",
        "extern unsigned long C_GetFunctionList(void **);\n\
         unsigned long use_it(void **out){ return C_GetFunctionList(out); }\n",
    );
    for library in [plain, user] {
        let filed = drained(|ctx| {
            for _ in 0..3 {
                open_while_appended(ctx, &library, &reading());
            }
        });
        assert_eq!(filed, (1, 3), "{}", library.display());
    }
}

/// A provider rewritten in place passes through states that look like
/// any data file; what it was still counts.
#[test]
fn learn_provider_rewritten_in_place_files_its_gap() {
    let dir = tempfile::tempdir().unwrap();
    let provider = compiled(
        dir.path(),
        "vendor",
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    );
    let filed = drained(|ctx| {
        let event = event_for(std::fs::File::open(&provider).unwrap());
        assert!(ctx.process_event(event, super::SendWindow::Live));
        three_times_from(ctx, &provider, b"no header here yet\n");
    });
    assert_eq!(filed, (1, 3));
}

/// A file type never changes, so these are not ELF whatever moves.
#[test]
fn learn_a_directory_is_not_elf() {
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::open(dir.path()).unwrap();
    let (proof, _) = scopekit_elf::ProofMeter::tallied(|meter| {
        super::prove_with_loader(&file, || (None, None), meter)
    });
    assert!(matches!(proof, Ok(super::Proof::NotElf)));
}
