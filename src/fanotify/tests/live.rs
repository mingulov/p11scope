//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests (live).
use super::*;

/// Live drain proof (privileged): a child process opens a provider
/// file and the drain reports it with its display path and loader.
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_drain_reports_opened_provider() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("live.c");
    let so = dir.path().join("liblive.so");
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
    let (mut _learner, rx) = super::FileLearner::start().expect("fanotify group (run as root)");
    _learner.begin_drain().expect("spawn drain");
    // A *child* opens the file: the drain skips the observer's own pid.
    let child = std::process::Command::new("cat")
        .arg(&so)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut got = None;
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(super::LearnMsg::Candidate(candidate))
                if candidate.display_path.ends_with("liblive.so") =>
            {
                got = Some(candidate);
                break;
            }
            Ok(_) => continue,
            Err(_) => continue,
        }
    }
    let _ = child.wait_with_output();
    let candidate = got.expect("the drain reports the opened provider");
    assert!(
        candidate.loader_exe.is_some() || candidate.loader_unknown_reason.is_some(),
        "loader named or finitely unknown"
    );
    assert_ne!((candidate.dev, candidate.ino), (0, 0));
    // A long-lived loader is named, not finitely unknown: the
    // shell opens a second provider and sleeps holding the fd, so
    // the pidfd bracket reads its exe while it provably lives.
    let so2 = dir.path().join("liblive2.so");
    std::fs::copy(&so, &so2).unwrap();
    let mut holder = std::process::Command::new("sh")
        .args(["-c", "exec 3< \"$1\"; sleep 30", "sh"])
        .arg(&so2)
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut got = None;
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(super::LearnMsg::Candidate(candidate))
                if candidate.display_path.ends_with("liblive2.so") =>
            {
                got = Some(candidate);
                break;
            }
            Ok(_) => continue,
            Err(_) => continue,
        }
    }
    let candidate = got.expect("the drain reports the held provider");
    // The holder shell is dash on Debian; on Fedora it is bash, which execs the
    // trailing `sleep` (verified: only `sleep` survives), so the live pid reads
    // as bash or sleep depending on when the drain samples /proc/pid/exe.
    assert!(
        candidate
            .loader_exe
            .as_deref()
            .is_some_and(|exe| exe.ends_with("/sh")
                || exe.ends_with("/dash")
                || exe.ends_with("/bash")
                || exe.ends_with("/sleep")),
        "the still-live holder is named: {:?} / {:?}",
        candidate.loader_exe,
        candidate.loader_unknown_reason
    );
    holder.kill().unwrap();
    let _ = holder.wait();
}
/// Live end-of-capture proof (privileged): stopping the learner while
/// a child keeps opening files system-wide must drain the events
/// queued at the stop instead of reporting the stop itself as lost
/// learning. A busy desktop never has an empty queue at the end of
/// a capture, so a stop that counts any unread event as loss files
/// a spurious learned-loss gap on every busy host. Repeated so a
/// lucky empty queue cannot pass it.
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_stop_under_open_churn_drains_without_loss() {
    let dir = tempfile::tempdir().unwrap();
    for index in 0..2000 {
        std::fs::write(dir.path().join(format!("f{index}")), b"not elf").unwrap();
    }
    for round in 0..3 {
        let (mut learner, rx) = super::FileLearner::start().expect("fanotify group (run as root)");
        learner.begin_drain().expect("spawn drain");
        // A *child* reopens the files without pause: its opens are
        // never the observer's own, and the queue is never empty
        // when the stop lands.
        let mut churn = std::process::Command::new("sh")
            .args([
                "-c",
                "while :; do for f in \"$1\"/f*; do : < \"$f\"; done; done",
                "sh",
            ])
            .arg(dir.path())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        let lost = learner.shutdown_and_join();
        assert!(
            churn.try_wait().unwrap().is_none(),
            "round {round}: the churn must still be running when the stop lands"
        );
        churn.kill().unwrap();
        let _ = churn.wait();
        while rx.try_recv().is_ok() {}
        // Each churn file is checked once: fewer checks mean the drain
        // never saw the churn, and a stop with no events proves nothing.
        let checked = learner.state.final_stats.lock().unwrap().checked;
        assert!(
            checked >= 2000,
            "round {round}: the drain checked {checked} files of the 2000 the churn opens"
        );
        assert!(
            !lost,
            "round {round}: a stop under ordinary open churn must drain the queued events, not report learned loss"
        );
    }
}
/// The rewrite twin of the stop proof (privileged): a child that
/// truncates its files on every open defeats the kernel ignore
/// filter (a modification clears it), so every open is queued and
/// the stop must still decide the queued tail instead of counting
/// it as loss. A provider opened just before the stop is still
/// reported through the pumped channel.
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_stop_under_rewrite_churn_decides_queued_tail() {
    let dir = tempfile::tempdir().unwrap();
    for index in 0..2000 {
        std::fs::write(dir.path().join(format!("f{index}")), b"").unwrap();
    }
    let c = dir.path().join("tail.c");
    let so = dir.path().join("libtail.so");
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
    for round in 0..3 {
        let (mut learner, rx) = super::FileLearner::start().expect("fanotify group (run as root)");
        learner.begin_drain().expect("spawn drain");
        let mut churn = std::process::Command::new("sh")
            .args([
                "-c",
                "while :; do for f in \"$1\"/f*; do : > \"$f\"; done; done",
                "sh",
            ])
            .arg(dir.path())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let opener = std::process::Command::new("cat")
            .arg(&so)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(opener.success());
        let mut seen = false;
        let lost = learner.shutdown_and_join_pumping(|| {
            while let Ok(msg) = rx.try_recv() {
                if let super::LearnMsg::Candidate(candidate) = msg {
                    seen |= candidate.display_path.ends_with("libtail.so");
                }
            }
        });
        churn.kill().unwrap();
        let _ = churn.wait();
        while let Ok(msg) = rx.try_recv() {
            if let super::LearnMsg::Candidate(candidate) = msg {
                seen |= candidate.display_path.ends_with("libtail.so");
            }
        }
        let count = |n: &std::sync::atomic::AtomicU64| n.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            !lost,
            "round {round}: the queued tail is decided, not lost: tail_deadline {}, send_deadline {}, \
             join_timeout {}, read_error {}, shed {}, other {}; drain {:?}",
            count(&learner.state.loss_tail_deadline),
            count(&learner.state.loss_send_deadline),
            count(&learner.state.loss_join_timeout),
            count(&learner.state.loss_read_error),
            count(&learner.state.loss_shed),
            count(&learner.state.loss_other),
            learner.state.final_stats.lock().ok().map(|guard| *guard),
        );
        assert!(
            seen,
            "round {round}: the provider opened before the stop is learned"
        );
    }
}
/// Live shed proof (privileged): the unlimited queue absorbs a flood
/// past the default 16384-event limit without a kernel overflow while
/// nothing drains it, a backlog under the user-space cap is left
/// alone (healthy twin), a backlog past it is shed down to half the
/// cap and filed as the named overflow (failure twin), and the drain
/// still proves a provider opened afterwards.
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_backlog_past_cap_is_shed_as_named_overflow() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    for index in 0..2000 {
        std::fs::write(dir.path().join(format!("f{index}")), b"not elf").unwrap();
    }
    let c = dir.path().join("shed.c");
    let so = dir.path().join("libshed.so");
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
    let (mut learner, rx) = super::FileLearner::start().expect("fanotify group (run as root)");
    // Never begin the drain: this thread reads the group itself.
    let super::PendingArming {
        group,
        tx,
        fionread_unit,
        fionread_exact,
        ..
    } = learner.pending.take().expect("armed learner");
    let raw = group.as_raw_fd();
    // 26000 opens with nobody reading: past the default 16384-event
    // queue limit whether the kernel counts 24 or 32 bytes per event
    // (metadata plus the pidfd info record). One process per pass,
    // so the kernel cannot merge the repeats.
    assert!(
        std::process::Command::new("sh")
            .args([
                "-c",
                "for pass in 1 2 3 4 5 6 7 8 9 10 11 12 13; do cat \"$1\"/f* > /dev/null; done",
                "sh",
            ])
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );
    let queued = super::queued_event_bytes(raw).expect("FIONREAD");
    assert!(
        queued > 16_384 * (super::FANOTIFY_META_LEN + 8),
        "the unlimited queue holds past the default 16384-event limit: {queued} bytes"
    );
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: raw,
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit,
        fionread_exact,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    // Healthy twin: a backlog under the cap is never shed.
    assert!(super::shed_backlog_past_cap(
        raw,
        &mut ctx,
        &mut buf,
        queued * 4
    ));
    assert_eq!(ctx.stats.overflows, 0);
    assert!(rx.try_recv().is_err(), "no overflow under the cap");
    // Failure twin: past the cap the backlog is shed and named.
    let cap = 64 * 1024;
    assert!(super::shed_backlog_past_cap(raw, &mut ctx, &mut buf, cap));
    assert_eq!(ctx.stats.overflows, 1);
    assert!(
        matches!(rx.try_recv(), Ok(super::LearnMsg::QueueOverflow)),
        "the shed files the named overflow"
    );
    let after = super::queued_event_bytes(raw).expect("FIONREAD");
    assert!(
        after < queued / 2,
        "the backlog was shed: {queued} -> {after} bytes"
    );
    // The drain still serves: a provider opened now is proved.
    assert!(
        std::process::Command::new("cat")
            .arg(&so)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut learned = false;
    while !learned && std::time::Instant::now() < deadline {
        // SAFETY: libc read into a live buffer; the group is non-blocking.
        let read = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if read > 0 {
            let chunk = buf[..read as usize].to_vec();
            assert!(ctx.process_read(&chunk, super::SendWindow::Live).0);
        } else {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        while let Ok(msg) = rx.try_recv() {
            match msg {
                super::LearnMsg::Candidate(candidate) => {
                    learned |= candidate.display_path.ends_with("libshed.so");
                }
                super::LearnMsg::QueueOverflow => {
                    panic!("the unlimited queue never overflows in the kernel")
                }
                _ => {}
            }
        }
    }
    assert!(learned, "a provider opened after the shed is still learned");
}
/// Live stop-tail proof (privileged): with no drain thread, 2600
/// negative opens followed by one provider open queue a snapshot;
/// `drain_final_tail` must decide the whole snapshot — the provider
/// opened last is reported and every queued event is counted. A tail
/// that stops early (a byte/event unit error) drops the last quarter,
/// including the provider. Run with `sudo -n` (fanotify needs
/// `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_final_tail_decides_queued_snapshot() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    for index in 0..2600 {
        std::fs::write(dir.path().join(format!("f{index}")), b"not elf").unwrap();
    }
    let c = dir.path().join("tailsnap.c");
    let so = dir.path().join("libtailsnap.so");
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
    let (mut learner, rx) = super::FileLearner::start().expect("fanotify group (run as root)");
    // Never begin the drain: this thread queues the snapshot, then
    // decides exactly it through the stop-tail path.
    let super::PendingArming {
        group,
        tx,
        fionread_unit,
        fionread_exact,
        ..
    } = learner.pending.take().expect("armed learner");
    let raw = group.as_raw_fd();
    assert!(
        std::process::Command::new("sh")
            .args(["-c", "cat \"$1\"/f* > /dev/null", "sh"])
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("cat")
            .arg(&so)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let queued = super::queued_event_bytes(raw).expect("FIONREAD");
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: raw,
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit,
        fionread_exact,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    assert!(
        super::drain_final_tail(raw, &mut ctx, &mut buf),
        "the snapshot tail is decided within the bound (queued {queued} bytes)"
    );
    let mut seen = false;
    let mut overflow = false;
    while let Ok(msg) = rx.try_recv() {
        match msg {
            super::LearnMsg::Candidate(candidate) => {
                seen |= candidate.display_path.ends_with("libtailsnap.so");
            }
            super::LearnMsg::QueueOverflow => overflow = true,
            _ => {}
        }
    }
    assert!(
        !overflow,
        "the unlimited queue never overflows in the kernel"
    );
    assert!(
        seen,
        "the provider opened last is reported (queued {queued} bytes, {} events decided)",
        ctx.stats.events
    );
    assert!(
        ctx.stats.events >= 2601,
        "the whole snapshot is decided, not a prefix: {} events for {queued} queued bytes",
        ctx.stats.events
    );
}
/// Live ignore-mark proof (privileged): a file proved negative stops
/// reporting opens once ignore-marked, and the periodic flush makes
/// its next open report again — the bound that re-proves a file
/// changed without a modification event (a shared writable mapping).
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_ignore_mark_filters_until_flush() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("negative.dat");
    std::fs::write(&path, b"not elf").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let target = super::file_identity(&file).unwrap();
    let (mut learner, _rx) = super::FileLearner::start().expect("fanotify group (run as root)");
    let super::PendingArming { group, .. } = learner.pending.take().expect("armed learner");
    let raw = group.as_raw_fd();
    let open_by_child = || {
        assert!(
            std::process::Command::new("cat")
                .arg(&path)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    };
    let window = std::time::Duration::from_millis(300);
    // Healthy twin: unmarked, the child's open is reported.
    open_by_child();
    assert!(
        read_events_for(raw, target, window).0,
        "an unmarked open is reported"
    );
    assert!(
        super::ignore_negative_inode(raw, &file),
        "ignore mark accepted"
    );
    open_by_child();
    assert!(
        !read_events_for(raw, target, window).0,
        "an ignored open is filtered"
    );
    assert!(super::flush_ignore_marks(raw), "flush accepted");
    open_by_child();
    assert!(
        read_events_for(raw, target, window).0,
        "after the flush the open reports again"
    );
}
/// Live ignore-mark proof (privileged): each proved-negative
/// generation is marked at most once per flush period (re-marking
/// the same file does not recount), and a file that moves between
/// its proof and its mark has the mark removed again and is never
/// cached as negative — its next open re-proves the new content.
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_ignore_mark_counts_once_and_rechecks_the_race() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("negative.dat");
    std::fs::write(&path, b"not elf").unwrap();
    let (mut learner, _rx) = super::FileLearner::start().expect("fanotify group (run as root)");
    let super::PendingArming { group, tx, .. } = learner.pending.take().expect("armed learner");
    let raw = group.as_raw_fd();
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: raw,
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
    // Healthy twin: a fresh negative is marked once and cached.
    let file = std::fs::File::open(&path).unwrap();
    let generation = super::file_generation(&file).unwrap();
    let outcome = ctx.mark_ignored_for(generation, &file);
    ctx.note_negative(generation, &file, false, outcome, super::SendWindow::Live);
    assert_eq!(ctx.ignore_marks, 1, "the first mark counts once");
    assert!(
        !ctx.cache.needs_check(generation),
        "a marked negative is cached"
    );
    // Re-marking the same generation within the period recounts
    // nothing.
    let outcome = ctx.mark_ignored_for(generation, &file);
    assert_eq!(
        outcome,
        super::IgnoreMarkOutcome::Refused,
        "already marked this period"
    );
    assert_eq!(
        ctx.ignore_marks, 1,
        "a re-mark within the period does not recount"
    );
    // A file that moves under its proof is neither cached nor left
    // marked: the generation is captured, the file is rewritten to
    // a new size, and only then is the stale proof recorded.
    let path2 = dir.path().join("raced.dat");
    std::fs::write(&path2, b"not elf either").unwrap();
    let file2 = std::fs::File::open(&path2).unwrap();
    let stale = super::file_generation(&file2).unwrap();
    std::fs::write(&path2, b"not elf either, but longer now").unwrap();
    let outcome = ctx.mark_ignored_for(stale, &file2);
    ctx.note_negative(stale, &file2, false, outcome, super::SendWindow::Live);
    assert!(
        ctx.cache.needs_check(stale),
        "a raced file is never cached negative"
    );
    assert_eq!(ctx.ignore_marks, 1, "a raced mark is removed, not counted");
    assert_eq!(
        ctx.stats.unreadable, 1,
        "the raced negative strikes toward the torn-read gap"
    );
    let fresh = super::file_generation(&file2).unwrap();
    assert_ne!(
        (fresh.2, fresh.3, fresh.4),
        (stale.2, stale.3, stale.4),
        "the race moved size+ctime"
    );
    assert!(
        ctx.cache.needs_check(fresh),
        "the new generation still needs its proof"
    );
}
/// Live drain proof across mount namespaces (privileged): a child in
/// a fresh mount namespace opens a provider file and the drain still
/// reports it (fd identity is namespace-independent).
/// Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_drain_reports_opened_provider_across_mount_ns() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("livens.c");
    let so = dir.path().join("liblivens.so");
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
    let (mut _learner, rx) = super::FileLearner::start().expect("fanotify group (run as root)");
    _learner.begin_drain().expect("spawn drain");
    let child = std::process::Command::new("unshare")
        .args(["-m", "cat"])
        .arg(&so)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut got = None;
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(super::LearnMsg::Candidate(candidate))
                if candidate.display_path.ends_with("liblivens.so") =>
            {
                got = Some(candidate);
                break;
            }
            Ok(_) => continue,
            Err(_) => continue,
        }
    }
    let _ = child.wait_with_output();
    let candidate = got.expect("the drain reports the mount-ns open");
    assert!(
        candidate.loader_exe.is_some() || candidate.loader_unknown_reason.is_some(),
        "loader named or finitely unknown"
    );
    assert_ne!((candidate.dev, candidate.ino), (0, 0));
}
/// The per-file cache stays bounded: negatives may be forgotten under
/// pressure (a re-check is just work), staged providers never are.
#[test]
fn learn_cache_stays_bounded() {
    let mut cache = super::LearnCache::new();
    for ino in 0..(super::LEARN_CACHE_CAP as u64 + 10) {
        let generation = (7, ino, 1024, 0, 0);
        if cache.needs_check(generation) {
            cache.note_decided(generation, false);
        }
    }
    assert!(
        cache.len() <= super::LEARN_CACHE_CAP,
        "negatives must not grow without bound: {}",
        cache.len()
    );
    assert!(cache.needs_check((7, 1, 1024, 0, 0)));
    cache.note_decided((7, 1, 1024, 0, 0), true);
    for ino in 100_000..(100_000 + super::LEARN_CACHE_CAP as u64 + 10) {
        let generation = (7, ino, 1024, 0, 0);
        if cache.needs_check(generation) {
            cache.note_decided(generation, false);
        }
    }
    assert_eq!(cache.decided_provider((7, 1, 1024, 0, 0)), Some(true));
}
/// Parked doubts consult by generation without deciding: the park
/// skips re-reads, never clears.
#[test]
fn learn_cache_parks_and_consults_stable_doubts() {
    let mut cache = super::LearnCache::new();
    let generation = (7, 9, 128, 11, 12);
    assert_eq!(cache.doubted_reason(generation), None);
    cache.note_doubted(generation, "identify failed: not an ELF object");
    assert_eq!(
        cache.doubted_reason(generation),
        Some("identify failed: not an ELF object")
    );
    assert!(cache.needs_check(generation), "a doubt is not a decision");
    assert_eq!(cache.doubted_reason((7, 10, 128, 11, 12)), None);
}
/// The doubt park stays bounded: pressure drops parked doubts
/// (forgetting one only re-examines once) but keeps the current.
#[test]
fn learn_doubt_park_stays_bounded() {
    let mut cache = super::LearnCache::new();
    for ino in 0..(super::LEARN_DOUBT_CAP as u64 + 10) {
        cache.note_doubted((7, ino, 128, 0, 0), "identify failed: always");
    }
    assert!(
        cache.len() <= super::LEARN_DOUBT_CAP,
        "doubts must not grow without bound: {}",
        cache.len()
    );
    let current = (7, super::LEARN_DOUBT_CAP as u64 + 9, 128, 0, 0);
    assert_eq!(
        cache.doubted_reason(current),
        Some("identify failed: always")
    );
    cache.note_doubted(current, &"x".repeat(2000));
    assert_eq!(
        cache.doubted_reason(current).unwrap().chars().count(),
        super::LEARN_DOUBT_REASON_CHARS,
        "parked reasons truncate"
    );
}
/// The stability re-check compares length plus ctime: the parts a
/// racing writer cannot preserve.
#[test]
fn generation_unchanged_compares_length_and_ctime() {
    let before = (7u64, 9u64, 128u64, 11i64, 12i64);
    assert!(super::generation_unchanged(before, before));
    assert!(!super::generation_unchanged(before, (7, 9, 129, 11, 12)));
    assert!(!super::generation_unchanged(before, (7, 9, 128, 13, 12)));
    assert!(!super::generation_unchanged(before, (7, 9, 128, 11, 14)));
    // Device and inode ride the open fd, not the comparison.
    assert!(super::generation_unchanged(before, (8, 10, 128, 11, 12)));
}
/// A stably unprovable file parks its doubt on the first open and
/// skips the re-proof on later opens of the same bytes; a new
/// generation re-proves.
#[test]
fn learn_stable_doubt_parks_and_skips_reproof() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("magic-only");
    let mut bytes = vec![0u8; 128];
    bytes[..4].copy_from_slice(b"\x7fELF");
    std::fs::write(&path, &bytes).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut ctx = super::DrainCtx {
        group: std::os::unix::io::AsRawFd::as_raw_fd(&null),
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
    let event_for = || {
        let file = std::fs::File::open(&path).unwrap();
        super::ParsedFanotifyEvent {
            fd: std::os::unix::io::IntoRawFd::into_raw_fd(file),
            pid: 1,
            pidfd: None,
            overflow: false,
            total_len: 32,
        }
    };
    assert!(ctx.process_event(event_for(), super::SendWindow::Live));
    assert_eq!(ctx.stats.checked, 1);
    assert_eq!(ctx.stats.doubted, 1);
    assert_eq!(ctx.stats.unreadable, 0);
    let generation = super::file_generation(&std::fs::File::open(&path).unwrap()).unwrap();
    let reason = ctx.cache.doubted_reason(generation).expect("parked");
    assert!(reason.contains("identify failed"), "gap named: {reason}");
    // The park files its capture-visible gap: a magic-only
    // refusal is a settled refusal, not a candidate or a load.
    match rx.try_recv().expect("the park files its gap") {
        super::LearnMsg::ProofGap { reason } => assert_eq!(
            reason,
            p11scope_manifest::identity::ProofGapReason::Refused(
                p11scope_manifest::identity::RefusalCause::Tables
            ),
            "a magic-only refusal files the refused gap"
        ),
        _ => panic!("expected the ProofGap message"),
    }
    assert!(rx.try_recv().is_err(), "one park files exactly one gap");
    assert!(ctx.process_event(event_for(), super::SendWindow::Live));
    assert_eq!(ctx.stats.checked, 1, "the park skips the re-proof");
    assert_eq!(ctx.stats.doubted_hits, 1);
    assert_eq!(ctx.stats.doubted, 1);
    assert!(rx.try_recv().is_err(), "a doubted hit files no second gap");
    // New bytes are a new generation: re-prove, re-park.
    bytes.extend_from_slice(&[1u8; 64]);
    std::fs::write(&path, &bytes).unwrap();
    assert!(ctx.process_event(event_for(), super::SendWindow::Live));
    assert_eq!(ctx.stats.checked, 2);
    assert_eq!(ctx.stats.doubted, 2);
    match rx.try_recv().expect("the re-park files its gap") {
        super::LearnMsg::ProofGap { reason } => assert_eq!(
            reason,
            p11scope_manifest::identity::ProofGapReason::Refused(
                p11scope_manifest::identity::RefusalCause::Tables
            ),
            "the new generation files its own refused gap"
        ),
        _ => panic!("expected the ProofGap message"),
    }
    assert!(rx.try_recv().is_err(), "one re-park files exactly one gap");
}
/// Suffix-shared dynamic string tables: `PrefixC_GetFunctionList`
/// stores the entry name mid-token. The pre-filter must let it
/// through to the full parse (which then refuses it: no exact
/// export), never refuse it as a certain negative.
#[test]
fn learn_prefilter_admits_suffix_shared_entry_names() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("suffix.c");
    let so = dir.path().join("libsuffix.so");
    std::fs::write(
        &c,
        "unsigned long PrefixC_GetFunctionList(void){return 1;}\n\
         unsigned long PrefixC_GetInterface(void){return 2;}\n\
         unsigned long PrefixC_GetInterfaceList(void){return 3;}\n",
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
    assert!(
        super::elf_may_export_entry_points(&file).unwrap(),
        "a suffix-shared entry name must reach the full parse"
    );
    assert!(
        !super::check_elf_provider(&file).unwrap(),
        "the full parse is the authority: no exact entry-point export"
    );
}
/// A relocatable object is a certain negative even when it defines
/// an entry-point symbol: it can never be loaded as a provider, and
/// builds open thousands of them per minute.
#[test]
fn learn_prefilter_refuses_relocatable_objects() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("obj.c");
    let o = dir.path().join("obj.o");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-c", "-o"])
            .arg(&o)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&o).unwrap();
    assert!(
        !super::elf_may_export_entry_points(&file).unwrap(),
        "ET_REL is a certain negative"
    );
    assert!(!super::check_elf_provider(&file).unwrap());
}
/// The unread tail of an already-read buffer closes its fds: an
/// early drain exit must not leak the event fds and pidfds the
/// kernel installed for records past the break.
#[test]
fn learn_unread_tail_closes_event_and_pid_fds() {
    use std::os::unix::io::IntoRawFd;
    let tail_fd = dup_fd_high(std::fs::File::open("/bin/sh").unwrap().into_raw_fd());
    let tail_pidfd = dup_fd_high(std::fs::File::open("/bin/sh").unwrap().into_raw_fd());
    let mut buf = vec![0u8; 24 + 8];
    buf[0..4].copy_from_slice(&32u32.to_ne_bytes());
    buf[4] = 3;
    buf[6..8].copy_from_slice(&24u16.to_ne_bytes());
    buf[8..16].copy_from_slice(&0x20u64.to_ne_bytes());
    buf[16..20].copy_from_slice(&tail_fd.to_ne_bytes());
    buf[20..24].copy_from_slice(&1234i32.to_ne_bytes());
    buf[24] = 4;
    buf[26..28].copy_from_slice(&8u16.to_ne_bytes());
    buf[28..32].copy_from_slice(&tail_pidfd.to_ne_bytes());
    super::close_unread_tail(&buf, 0, buf.len());
    for fd in [tail_fd, tail_pidfd] {
        // SAFETY: fcntl probe on a just-closed fd number.
        let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_eq!(rc, -1, "tail fd {fd} must be closed");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
    }
}
