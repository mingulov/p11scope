
/// The executable-image bracket buys each operation with its own
/// unit: the opening generation check, the readlink and the closing
/// check. With fewer than three units the key is refused, never
/// built from an unclosed bracket. Only two current probes make a
/// key: a proved change or an unknown probe on either side refuses
/// it (no image read after a failed opening probe), and an unknown
/// or truncated link (`ENOENT` included) refuses it.
#[test]
fn resume_exec_bracket_admits_each_generation_check_and_the_read() {
    use std::sync::atomic::Ordering;
    for credits in 0..=4u64 {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let operations = std::cell::Cell::new(0u64);
        let image = resume_view_exec(
            &mut budget,
            |admit| {
                if !admit() {
                    return None;
                }
                operations.set(operations.get() + 1);
                Some(GenerationProof::Current)
            },
            |admit| {
                if !admit() {
                    return None;
                }
                operations.set(operations.get() + 1);
                Some(LinkRead::Target(b"/bin/sh".to_vec()))
            },
        );
        assert!(
            operations.get() <= admitted.load(Ordering::SeqCst),
            "credits {credits}: {} operations for {} admitted units",
            operations.get(),
            admitted.load(Ordering::SeqCst)
        );
        let expected = (credits >= 3).then(|| Some(b"/bin/sh".to_vec()));
        assert_eq!(image, expected, "credits {credits}");
        if credits >= 3 {
            assert_eq!(
                operations.get(),
                3,
                "a healthy bracket runs all three steps"
            );
        }
    }
    for (opening, closing, link, expected) in [
        (
            GenerationProof::Changed,
            GenerationProof::Current,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Unknown,
            GenerationProof::Current,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Unknown,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Changed,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Current,
            LinkRead::Unknown,
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Current,
            LinkRead::Target(b"/bin/sh".to_vec()),
            Some(Some(b"/bin/sh".to_vec())),
        ),
    ] {
        let (mut budget, _) = credited_resume_budget(3);
        let reads = std::cell::Cell::new(0u64);
        let mut probes = [opening, closing].into_iter();
        let got = resume_view_exec(
            &mut budget,
            |admit| admit().then(|| probes.next().unwrap()),
            |admit| {
                admit().then(|| {
                    reads.set(reads.get() + 1);
                    link.clone()
                })
            },
        );
        assert_eq!(
            got, expected,
            "opening {opening:?}, closing {closing:?}, link {link:?}"
        );
        if opening != GenerationProof::Current {
            assert_eq!(reads.get(), 0, "no readlink after a failed opening probe");
        }
    }
}

/// The metered primitives issue one native call per admitted unit,
/// closes included (an open buys its close), at every credit count
/// from zero, and agree with the unmetered reads when credit is
/// ample: the mount table read to its end, a start-time row, the
/// executable link, a pidfd poll, fstat and fstatfs.
#[test]
fn metered_primitives_issue_one_native_call_per_admitted_unit() {
    use crate::process::metered_io::{self, syscall_test};
    let pid = std::process::id();
    let file = File::open("/proc/self/exe").unwrap();
    let pidfd = crate::process::ProcessView::open(ProcessViewId(91), pid).unwrap();
    let run = |what: &str, ample: u64, action: &mut dyn FnMut(&mut dyn FnMut() -> bool) -> bool| {
        for credits in (0..=8u64).chain([ample]) {
            let before = syscall_test::count();
            let (healthy, admitted) = syscall_test::with_credits(credits, |admit| action(admit));
            let issued = syscall_test::count() - before;
            assert!(
                issued <= admitted,
                "{what}, credits {credits}: {issued} native calls for {admitted} units"
            );
            if credits == ample {
                assert!(healthy, "{what}: ample credit gives the unmetered answer");
            }
        }
    };
    run("mount table to EOF", 1 << 20, &mut |admit| {
        matches!(
            metered_io::find_line("/proc/self/mountinfo", admit, |_| None::<()>),
            Some(Ok(None))
        )
    });
    let start = crate::process::process_start_time(pid).unwrap();
    run(
        "start time",
        4,
        &mut |admit| matches!(crate::process::metered_start_time(pid, admit), Some(Ok(read)) if read == start),
    );
    let exe = std::fs::read_link("/proc/self/exe").unwrap();
    run("exe link", 1, &mut |admit| {
        metered_io::readlink_once("/proc/self/exe", admit)
            == Some(metered_io::LinkRead::Target(
                exe.as_os_str().as_bytes().to_vec(),
            ))
    });
    run("pidfd generation", 1, &mut |admit| {
        pidfd.metered_generation(admit) == Some(GenerationProof::Current)
    });
    run("fstat", 1, &mut |admit| {
        matches!(
            scopekit_procfs::metered::fstat(std::os::fd::AsRawFd::as_raw_fd(&file), admit),
            Some(Ok(_))
        )
    });
    run("fstatfs", 1, &mut |admit| {
        matches!(
            scopekit_procfs::metered::fstatfs(std::os::fd::AsRawFd::as_raw_fd(&file), admit),
            Some(Ok(_))
        )
    });
    assert_eq!(
        metered_io::readlink_once("/proc/self/no-such-link", &mut || true),
        Some(metered_io::LinkRead::Unknown)
    );
}

/// Generation verdicts carry proof: a reused pid (different start
/// time on the fallback pin) is a proved change, a fallback pin with
/// no retained start time proves nothing, and the closing check turns
/// a probe that runs out of its reserved units into unknown, probing
/// at most once.
#[test]
fn generation_verdicts_distinguish_change_from_unknown() {
    let pid = std::process::id();
    let reused = crate::process::reused_process_view_for_test(ProcessViewId(92), pid).unwrap();
    assert_eq!(
        reused.metered_generation(&mut || true),
        Some(GenerationProof::Changed)
    );
    let unprovable =
        crate::process::unprovable_process_view_for_test(ProcessViewId(93), pid).unwrap();
    assert_eq!(
        unprovable.metered_generation(&mut || true),
        Some(GenerationProof::Unknown)
    );
    let current =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId(94), pid).unwrap();
    assert_eq!(
        current.metered_generation(&mut || true),
        Some(GenerationProof::Current)
    );

    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let mut closing = ClosingGeneration::reserve(&mut budget).expect("credit");
    let mut probes = 0;
    let starved = closing.verdict(|admit| {
        probes += 1;
        for _ in 0..CLOSING_GENERATION_UNITS + 1 {
            if !admit() {
                return None;
            }
        }
        Some(GenerationProof::Changed)
    });
    assert_eq!(
        starved,
        GenerationProof::Unknown,
        "an over-budget probe proves nothing"
    );
    assert_eq!(
        closing.verdict(|_| Some(GenerationProof::Changed)),
        GenerationProof::Unknown
    );
    assert_eq!(probes, 1, "one probe, its verdict shared");
    let mut refused =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    refused.pass_owner().set_scan_stop(WORK_CEILING_REASON);
    assert!(
        ClosingGeneration::reserve(&mut refused).is_none(),
        "a stopped pass reserves nothing"
    );
}

/// Count the provider metadata reads (`fstat`, `fstatfs`, mount
/// table and fdinfo reads) one action performs on this thread.
fn metadata_reads_during<T>(action: impl FnOnce() -> T) -> (T, u64) {
    let reads = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let counted = reads.clone();
    let value = crate::discovery::identity::provider_metadata_read_test::observe(
        move |_| counted.set(counted.get() + 1),
        action,
    );
    (value, reads.get())
}

/// One file's cursor-key metadata reads, each under its own unit:
/// with `credits` units the helper performs at most `credits`
/// reads, a stopped pass performs none, and ample credit yields the
/// same key the unmetered helpers compute for the held fd.
fn assert_cursor_key_reads_are_admitted(file: &File, ample: u64) {
    use std::sync::atomic::Ordering;
    let key = object_key_of(file);
    let expected = crate::discovery::identity::file_inodes_are_unique(file).then(|| {
        InspectedFileKey::for_open_file(file, key.device, key.inode, pin_of(file).unwrap()).unwrap()
    });
    for credits in (0..=8u64).chain([ample]) {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let (got, reads) = metadata_reads_during(|| cursor_file_key_for(file, key, &mut budget));
        assert!(
            reads <= admitted.load(Ordering::SeqCst),
            "credits {credits}: {reads} metadata reads for {} admitted units",
            admitted.load(Ordering::SeqCst)
        );
        if credits == ample {
            assert_eq!(got, expected, "ample credit keys the held fd");
        }
    }
    let (mut stopped, _) = credited_resume_budget(ample);
    stopped.pass_owner().set_scan_stop(WORK_CEILING_REASON);
    let (got, reads) = metadata_reads_during(|| cursor_file_key_for(file, key, &mut stopped));
    assert_eq!((got, reads), (None, 0), "a stopped pass reads nothing");
}

/// The decode-cursor file key is built from metered reads: every
/// `fstat`/`fstatfs` (and, on tmpfs, every mount-table and fdinfo
/// read) is admitted first, on an ordinary filesystem and on tmpfs.
#[test]
fn cursor_file_key_admits_each_metadata_read() {
    use std::os::fd::AsRawFd as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::write(&path, b"provider").unwrap();
    let file = File::open(&path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&file),
        "the positive control needs a unique-inode filesystem"
    );
    assert_cursor_key_reads_are_admitted(&file, 64);
    let shm = tempfile::NamedTempFile::new_in("/dev/shm").unwrap();
    let held = File::open(shm.path()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs fills `stat` for the valid fd; read only on success.
    assert_eq!(
        unsafe { libc::fstatfs(held.as_raw_fd(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful fstatfs above.
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(
        magic,
        crate::discovery::identity::TMPFS_SUPER_MAGIC,
        "/dev/shm is the tmpfs control"
    );
    assert_cursor_key_reads_are_admitted(&held, 1 << 20);
}

/// A completed sweep the cursor cache refuses earns no pass of its
/// own: with the independent cursor frozen, the completion pass
/// raises nothing, while a retained completion (room in the cache)
/// still counts as progress.
#[test]
fn cache_refused_completion_raises_no_pass() {
    let unit = {
        let (key, cursor) = decode_cursor_for_test(1, 2, 3, false, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let at = |pid: u32, inode: u64, word: u64, complete: bool, oversized: bool| {
        let (key, mut cursor) = decode_cursor_for_test(pid, 9, inode, complete, 0);
        cursor.tables = SweepFrontier { snapshot: 0, word };
        if oversized {
            cursor.anchors = Some(
                (0..4096u64)
                    .map(|address| (address, vec![0usize; 4]))
                    .collect(),
            );
            assert!(decode_cursor_bytes(&key, &cursor) > unit * 4);
        }
        (key, cursor)
    };
    for (oversized, cache_bytes, raises) in [(true, unit * 4, false), (false, unit * 64, true)] {
        let mut facts = RetainedFileFacts::default();
        let mut pass = |records: Vec<(DecodeCursorKey, DecodeCursor)>| {
            let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(cache_bytes))
                .with_retained_file_facts(std::mem::take(&mut facts));
            let stored: Vec<bool> = records
                .into_iter()
                .map(|(key, cursor)| budget.record_decode_cursor(key, cursor))
                .collect();
            facts = budget.take_retained_file_facts();
            (facts.resume_observation().raised, stored)
        };
        let _ = pass(vec![
            at(7, 11, 100, false, false),
            at(8, 21, 10, false, false),
        ]);
        let (raised, stored) = pass(vec![
            at(7, 11, 100, false, false),
            at(8, 21, 10, true, oversized),
        ]);
        assert_eq!(
            stored[1], !oversized,
            "the completion is refused only when oversized"
        );
        assert_eq!(
            raised, raises,
            "completion pass (oversized {oversized}): only a retained completion raises"
        );
    }
}

/// A failed native call proves nothing: procfs `ENOENT` (hidepid, a
/// namespace boundary, a racing exit) on a live process neither
/// retires its generation, keys its view without an image, nor
/// reclaims its unfinished cursor. Only a positive proof does: a
/// different start time, a ready pidfd, or no such pid (the control:
/// a reaped child on the fallback pin is still a proved change).
#[test]
fn procfs_enoent_on_a_live_process_proves_nothing() {
    use crate::process::metered_io::{self, NativeOp, syscall_test};
    let pid = std::process::id();
    let pinned =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId(95), pid).unwrap();
    syscall_test::fail_nth(NativeOp::Open, 0, libc::ENOENT);
    let verdict = pinned.metered_generation(&mut || true);
    syscall_test::disarm();
    assert_eq!(
        verdict,
        Some(GenerationProof::Unknown),
        "a hidden stat on a live pid is no exit"
    );
    syscall_test::fail_nth(NativeOp::Readlink, 0, libc::ENOENT);
    let link = metered_io::readlink_once("/proc/self/exe", &mut || true);
    syscall_test::disarm();
    assert_eq!(
        link,
        Some(metered_io::LinkRead::Unknown),
        "a hidden executable link is no image-less state"
    );

    // Control: a reaped child is a proved change.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let reaped =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId(96), child.id())
            .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(
        reaped.metered_generation(&mut || true),
        Some(GenerationProof::Changed),
        "a reaped child is a proved change"
    );

    // Cache victim: two live unfinished cursors fill the cache; a
    // hidden liveness read must not reclaim either for a third.
    let start = crate::process::process_start_time(pid).unwrap();
    let cursor = |inode: u64, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, false, seq);
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(3, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(one * 2 + one / 2))
        .with_retained_file_facts(RetainedFileFacts::default());
    let (first_key, first) = cursor(41, 0);
    let (second_key, second) = cursor(42, 1);
    assert!(budget.record_decode_cursor(first_key.clone(), first));
    assert!(budget.record_decode_cursor(second_key.clone(), second));
    let (third_key, third) = cursor(43, 2);
    syscall_test::fail_nth(NativeOp::Open, 0, libc::ENOENT);
    let _ = budget.record_decode_cursor(third_key, third);
    syscall_test::disarm();
    assert!(
        budget.decode_cursor(&first_key).is_some() && budget.decode_cursor(&second_key).is_some(),
        "a hidden liveness read reclaims no live unfinished cursor"
    );
}

/// The production closing generation proof of a warm view issues
/// only metered native calls, one per debit, at every credit count:
/// a healthy view proves current with the namespace and generation
/// checks, and an interrupted pidfd poll is one attempt that proves
/// nothing (no retry, no current).
#[test]
fn production_closing_proof_issues_one_native_call_per_debit() {
    use crate::process::metered_io::{NativeOp, syscall_test};
    use std::sync::atomic::Ordering;
    let view = ProcessView::open(ProcessViewId(97), std::process::id()).unwrap();
    for credits in 0..=4u64 {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let before = syscall_test::count();
        let proof = syscall_test::record(|| ProcScanIo::new().final_generation(&view, &mut budget));
        let calls = syscall_test::count() - before;
        let debits = admitted.load(Ordering::SeqCst);
        assert!(
            calls <= debits,
            "credits {credits}: {calls} native calls for {debits} debits"
        );
        if credits >= 2 {
            assert_eq!(
                proof,
                Ok(()),
                "credits {credits}: a healthy view proves current"
            );
            assert!(
                calls >= 2,
                "credits {credits}: the healthy proof issues its namespace and generation checks through the metered primitives, got {calls}"
            );
        } else {
            assert!(proof.is_err(), "credits {credits}: an unbought proof fails");
        }
    }
    let (mut budget, _) = credited_resume_budget(8);
    let before = syscall_test::count();
    syscall_test::fail_nth(NativeOp::Poll, 0, libc::EINTR);
    let proof = syscall_test::record(|| ProcScanIo::new().final_generation(&view, &mut budget));
    syscall_test::disarm();
    let polls = syscall_test::since(before)
        .into_iter()
        .filter(|op| *op == NativeOp::Poll)
        .count();
    assert!(
        proof.is_err(),
        "an interrupted poll is unknown, not current"
    );
    assert_eq!(polls, 1, "an interrupted poll is never retried");
}

/// A missing namespace link is a routing hint, never a proof: the
/// closing check of a live warm view whose namespace stat meets
/// `ENOENT` takes only the cold retained-member proof, which needs
/// the original leader at Z, so it fails closed. It never re-enters
/// the warm leader route (whose namespace lookup and pidfd poll would
/// run outside the metered primitives and prove the view current):
/// the failed stat is its only stat, and the metered cold proof that
/// follows stops at the live leader. The positive: a warm
/// view whose leader then exits proves current through its retained
/// live member.
#[test]
fn closing_namespace_enoent_takes_only_the_cold_proof() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::metered_io::{NativeOp, syscall_test};
    use std::sync::atomic::Ordering;
    let view = ProcessView::open(ProcessViewId(99), std::process::id()).unwrap();
    for credits in [1u64, 4, 8, 64] {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let before = syscall_test::count();
        syscall_test::fail_nth(NativeOp::Stat, 0, libc::ENOENT);
        let proof = syscall_test::record(|| ProcScanIo::new().final_generation(&view, &mut budget));
        syscall_test::disarm();
        let calls = syscall_test::since(before);
        let debits = admitted.load(Ordering::SeqCst);
        assert!(
            proof.is_err(),
            "credits {credits}: a hidden namespace link on a live leader proves nothing, got {proof:?}"
        );
        assert_eq!(
            calls.first(),
            Some(&NativeOp::Stat),
            "credits {credits}: the failed stat comes first ({calls:?})"
        );
        assert_eq!(
            calls.iter().filter(|op| **op == NativeOp::Stat).count(),
            1,
            "credits {credits}: the warm route's namespace stat is never retried ({calls:?})"
        );
        assert!(
            calls.len() as u64 <= debits,
            "credits {credits}: {calls:?} for {debits} debits"
        );
        assert!(
            !view.cold_filesystem_observed(),
            "credits {credits}: a live leader never becomes cold custody"
        );
    }
    // Healthy control on the same view: the warm metered proof.
    let (mut budget, _) = credited_resume_budget(8);
    assert_eq!(
        ProcScanIo::new().final_generation(&view, &mut budget),
        Ok(())
    );

    // Positive: the leader exits after the warm view opened.
    let mut group = ColdLeaderSubject::spawn(1);
    let warm = ProcessView::open(ProcessViewId(100), group.pid()).unwrap();
    assert!(!warm.cold_filesystem_observed());
    group.leave_leader();
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        ProcScanIo::new().final_generation(&warm, &mut budget),
        Ok(()),
        "a zombie leader with a live member proves current through cold custody"
    );
    assert!(warm.cold_filesystem_observed());
    group.call_three();
}

/// Read syscalls this thread has issued (per-task I/O accounting:
/// `read`, `pread` and their vector forms).
fn thread_read_syscalls() -> u64 {
    std::fs::read_to_string("/proc/thread-self/io")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("syscr: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The cold closing proof makes only metered native calls, one per
/// debit, on a real group whose leader exited: through the warm view's
/// transition and through an already-cold view, at every credit count
/// and with `EINTR` injected at each native call (one attempt, then a
/// failed proof). Reads outside the counting shim are caught by the
/// thread's own read-syscall counter.
#[test]
fn cold_closing_proof_issues_only_metered_calls_per_debit() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::metered_io::{NativeOp, syscall_test};
    use std::sync::atomic::Ordering;
    let overhead = {
        let first = thread_read_syscalls();
        let second = thread_read_syscalls();
        second - first
    };
    let template = ColdLeaderSubject::spawn(1);
    // A fresh subject and view per measurement: a warm view turns cold
    // on its first transition, so reusing it would measure the cold
    // route under the warm label.
    let fresh = |warm: bool| {
        let mut group = template.sibling(1);
        let view = if warm {
            let view = ProcessView::open(ProcessViewId(101), group.pid()).unwrap();
            assert!(!view.cold_filesystem_observed());
            group.leave_leader();
            view
        } else {
            group.leave_leader();
            ProcessView::open(ProcessViewId(102), group.pid()).unwrap()
        };
        (group, view)
    };
    // One measured closing proof: the outcome, the shim calls, the
    // debits and the read syscalls issued outside the shim.
    let measure = |view: &ProcessView, credits: u64| {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let before = syscall_test::count();
        let reads_before = thread_read_syscalls();
        let proof = syscall_test::record(|| ProcScanIo::new().final_generation(view, &mut budget));
        let reads = thread_read_syscalls() - reads_before - overhead;
        let calls = syscall_test::since(before);
        let shim_reads = calls
            .iter()
            .filter(|op| matches!(op, NativeOp::Read | NativeOp::Pread))
            .count() as u64;
        (
            proof,
            calls,
            admitted.load(Ordering::SeqCst),
            reads.saturating_sub(shim_reads),
        )
    };
    for (name, warm) in [("warm transition", true), ("cold", false)] {
        let (mut group, view) = fresh(warm);
        let (proof, healthy, debits, unmetered) = measure(&view, u64::MAX);
        assert_eq!(
            proof,
            Ok(()),
            "{name}: a cold group with a live member proves current"
        );
        assert!(view.cold_filesystem_observed(), "{name}: the view is cold");
        assert_eq!(unmetered, 0, "{name}: {unmetered} reads outside the shim");
        assert!(
            !healthy.is_empty() && healthy.len() as u64 <= debits,
            "{name}: {healthy:?} for {debits} debits"
        );
        group.call_three();
        for credits in 0..debits {
            let (_group, view) = fresh(warm);
            let (proof, calls, admitted, unmetered) = measure(&view, credits);
            assert!(
                proof.is_err(),
                "{name}, credits {credits}: an unbought proof fails"
            );
            assert!(
                calls.len() as u64 <= admitted && unmetered == 0,
                "{name}, credits {credits}: {calls:?} for {admitted} debits, {unmetered} unmetered reads"
            );
        }
        for (position, op) in healthy.iter().enumerate() {
            if *op == NativeOp::Close {
                continue;
            }
            let nth = healthy[..position]
                .iter()
                .filter(|seen| *seen == op)
                .count() as u32;
            let (_group, view) = fresh(warm);
            syscall_test::fail_nth(*op, nth, libc::EINTR);
            let (proof, calls, admitted, unmetered) = measure(&view, u64::MAX);
            syscall_test::disarm();
            assert!(
                proof.is_err(),
                "{name}: EINTR at {op:?} #{nth} proves nothing"
            );
            assert!(
                calls.len() as u64 <= admitted && unmetered == 0,
                "{name}: EINTR at {op:?} #{nth}: {calls:?} for {admitted} debits"
            );
            assert!(
                calls.iter().filter(|seen| *seen == op).count() <= nth as usize + 1,
                "{name}: EINTR at {op:?} #{nth} was retried ({calls:?})"
            );
        }
    }
}

/// The replay's positioned read on the process memory file is one
/// metered `pread` per admitted unit: a refused admission issues no
/// call, a healthy read issues one, and an interrupted read is one
/// unsuccessful attempt (no retry).
#[test]
fn replay_read_is_one_metered_pread_per_debit() {
    use crate::process::metered_io::{NativeOp, syscall_test};
    let file = File::open("/proc/self/exe").unwrap();
    let mut bytes = [0u8; 64];
    let before = syscall_test::count();
    assert!(file.replay_read_at(&mut bytes, 0, &mut || false).is_none());
    assert!(
        syscall_test::since(before).is_empty(),
        "a refused replay read issues no call"
    );
    let mut admitted = 0u64;
    let before = syscall_test::count();
    let read = file.replay_read_at(&mut bytes, 0, &mut || {
        admitted += 1;
        true
    });
    assert!(matches!(read, Some(Ok(64))), "{read:?}");
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(syscall_test::since(before), vec![NativeOp::Pread]);
    assert_eq!(admitted, 1);
    let before = syscall_test::count();
    syscall_test::fail_nth(NativeOp::Pread, 0, libc::EINTR);
    let read = file.replay_read_at(&mut bytes, 0, &mut || true);
    syscall_test::disarm();
    assert!(
        matches!(read, Some(Err(_))),
        "an interrupted read is an error"
    );
    assert_eq!(
        syscall_test::since(before),
        vec![NativeOp::Pread],
        "an interrupted read is never retried"
    );
}

/// Every metered entry point, at every credit count and with `EINTR`
/// or `ENOENT` injected at each native call it issues, issues at most
/// one native call per debit and never repeats the failed call (no
/// hidden retry; a failed stat read may buy one pid probe after it,
/// admitted like any call). The calls are counted at the one shim every
/// kernel entry goes through; the prepaid close counts against the
/// open's second unit.
#[test]
fn every_metered_entry_point_issues_one_native_call_per_debit() {
    use crate::process::metered_io::{self, MeteredFile, NativeOp, syscall_test};
    let pid = std::process::id();
    let file = File::open("/proc/self/exe").unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
    let view = ProcessView::open(ProcessViewId(98), pid).unwrap();
    let start = crate::process::process_start_time(pid).unwrap();
    let mut group = crate::process::cold_view_tests::ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let cold = ProcessView::open(ProcessViewId(103), group.pid()).unwrap();
    type Entry<'a> = (&'a str, Box<dyn Fn(&mut dyn FnMut() -> bool) + 'a>);
    let entries: Vec<Entry<'_>> = vec![
        (
            "open, read, close",
            Box::new(|admit| {
                if let Some(Ok(mut opened)) = MeteredFile::open("/proc/self/stat", admit) {
                    let _ = opened.read(&mut [0u8; 64], admit);
                }
            }),
        ),
        (
            "find_line",
            Box::new(|admit| {
                let _ = metered_io::find_line("/proc/self/mountinfo", admit, |_| None::<()>);
            }),
        ),
        (
            "read_record",
            Box::new(|admit| {
                let _ = metered_io::read_record("/proc/self/stat", 4096, admit);
            }),
        ),
        (
            "readlink_once",
            Box::new(|admit| {
                let _ = metered_io::readlink_once("/proc/self/exe", admit);
            }),
        ),
        (
            "poll_ready_once",
            Box::new(|admit| {
                let _ = view.metered_generation(admit);
            }),
        ),
        (
            "fstat",
            Box::new(|admit| {
                let _ = scopekit_procfs::metered::fstat(fd, admit);
            }),
        ),
        (
            "fstatfs",
            Box::new(|admit| {
                let _ = scopekit_procfs::metered::fstatfs(fd, admit);
            }),
        ),
        (
            "stat_path",
            Box::new(|admit| {
                let _ = scopekit_procfs::metered::stat_path("/proc/self/ns/mnt", admit);
            }),
        ),
        (
            "pid_absent",
            Box::new(|admit| {
                let _ = metered_io::pid_absent(pid, admit);
            }),
        ),
        (
            "metered_pid_generation",
            Box::new(|admit| {
                let _ = crate::process::metered_pid_generation(pid, start, admit);
            }),
        ),
        (
            "metered_closing_proof",
            Box::new(|admit| {
                let _ = view.metered_closing_proof(admit);
            }),
        ),
        (
            "pread_once",
            Box::new(|admit| {
                let _ = metered_io::pread_once(
                    std::os::fd::AsFd::as_fd(&file),
                    &mut [0u8; 64],
                    0,
                    admit,
                );
            }),
        ),
        (
            "replay_read_at",
            Box::new(|admit| {
                let _ = file.replay_read_at(&mut [0u8; 64], 0, admit);
            }),
        ),
        (
            "cold_closing_proof",
            Box::new(|admit| {
                let _ = cold.cold_closing_proof(admit);
            }),
        ),
    ];
    let measure = |run: &dyn Fn(&mut dyn FnMut() -> bool), credits: u64| {
        let before = syscall_test::count();
        let (_, admitted) = syscall_test::with_credits(credits, run);
        (syscall_test::since(before), admitted)
    };
    let mut exercised = 0usize;
    for (name, run) in &entries {
        let (healthy, debits) = measure(run.as_ref(), u64::MAX);
        assert!(
            !healthy.is_empty(),
            "{name}: the healthy run issues native calls"
        );
        assert!(
            healthy.len() as u64 <= debits,
            "{name}: {} native calls for {debits} debits ({healthy:?})",
            healthy.len()
        );
        for credits in 0..=debits {
            let (calls, admitted) = measure(run.as_ref(), credits);
            assert!(
                calls.len() as u64 <= admitted,
                "{name}, credits {credits}: {calls:?} for {admitted} debits"
            );
        }
        for (position, op) in healthy.iter().enumerate() {
            if *op == NativeOp::Close {
                continue;
            }
            let nth = healthy[..position]
                .iter()
                .filter(|seen| *seen == op)
                .count() as u32;
            for errno in [libc::EINTR, libc::ENOENT] {
                syscall_test::fail_nth(*op, nth, errno);
                let (calls, admitted) = measure(run.as_ref(), u64::MAX);
                syscall_test::disarm();
                assert!(
                    calls.len() as u64 <= admitted,
                    "{name}: errno {errno} at {op:?} #{nth}: {calls:?} for {admitted} debits (healthy {healthy:?})"
                );
                let attempts = calls.iter().filter(|seen| *seen == op).count();
                assert!(
                    attempts <= nth as usize + 1,
                    "{name}: errno {errno} at {op:?} #{nth} was retried ({calls:?})"
                );
                exercised += 1;
            }
        }
    }
    assert!(
        exercised >= 2 * entries.len(),
        "every entry point met a fault"
    );
    drop(entries);
    group.call_three();
}
