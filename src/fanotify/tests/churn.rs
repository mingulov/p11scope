//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests: which moving files are a loss.

/// An unprivileged fanotify group (Linux 5.13+), so an ignore mark is
/// really placed and the re-check after it really runs.
fn unprivileged_group() -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd as _;
    // SAFETY: fanotify_init takes plain flags and returns an owned fd.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_NOTIF | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC,
            libc::O_RDONLY as libc::c_uint,
        )
    };
    assert!(
        fd >= 0,
        "fanotify_init: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the call returned an owned fd.
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
}

/// Opens `path` `opens` times through the real drain while it is
/// appended to between each proof and its re-check.
fn open_while_appended(path: &std::path::Path, opens: u32) -> (usize, u64) {
    use std::io::Write as _;
    use std::os::unix::io::{AsRawFd as _, IntoRawFd as _};
    let group = unprivileged_group();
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
    let mut hook = |_file: &std::fs::File| {
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b"one more line\n")
            .unwrap();
    };
    for _ in 0..opens {
        let event = super::ParsedFanotifyEvent {
            fd: std::fs::File::open(path).unwrap().into_raw_fd(),
            // Not the drain's own pid, which it skips.
            pid: 1,
            pidfd: None,
            overflow: false,
            total_len: 32,
        };
        assert!(ctx.process_event_with_proved_hook(event, super::SendWindow::Live, &mut hook));
    }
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

/// A log being appended to is no provider and no loss, however often
/// it is opened; a library that names an entry point (here it only
/// imports one) could be a provider, so its churn is still named.
#[test]
fn learn_appended_file_is_a_gap_only_when_it_could_be_a_provider() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls.jsonl");
    std::fs::write(&log, b"{\"call\":1}\n").unwrap();
    assert_eq!(
        open_while_appended(&log, 4),
        (0, 4),
        "every open moved and retried, and none is a lost provider"
    );
    let source = dir.path().join("user.c");
    let library = dir.path().join("libuser.so");
    std::fs::write(
        &source,
        "extern unsigned long C_GetFunctionList(void **);\n\
         unsigned long use_it(void **out){ return C_GetFunctionList(out); }\n",
    )
    .unwrap();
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
    assert_eq!(
        open_while_appended(&library, 4),
        (1, 4),
        "a possible provider that stays unstable files its one gap"
    );
}
