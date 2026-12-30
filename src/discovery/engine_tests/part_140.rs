
/// A 1 GiB child that touches every page, signals readiness, then sleeps
/// until killed: its teardown after `SIGKILL` stays non-zombie with
/// `PF_EXITING` and empty maps for ~160 ms (measured on 7.0.0-43), the
/// window a scan must not turn into loud gaps.
const TEARDOWN_1GIB_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
int main(int argc, char **argv) {
    size_t gb = argc > 1 ? strtoul(argv[1], 0, 10) : 1;
    size_t n = gb << 30;
    char *p = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    for (size_t i = 0; i < n; i += 4096) p[i] = 1;
    if (write(STDOUT_FILENO, "R", 1) != 1) return 2;
    for (;;) pause();
    return 0;
}
"#;

struct TeardownChild {
    // ParkedSleep owns kill+wait on drop; no manual Drop needed.
    child: ParkedSleep,
    _temp: tempfile::TempDir,
}

impl TeardownChild {
    fn spawn_1gib() -> Self {
        use std::io::Read as _;
        use std::os::unix::io::AsRawFd as _;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("mt-1gib.c");
        let executable = dir.path().join("mt-1gib");
        std::fs::write(&source, TEARDOWN_1GIB_SOURCE).unwrap();
        let built = std::process::Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-O1"])
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap();
        assert!(built.success(), "fixture build failed: {built}");
        // Custody before readiness: the guard owns the 1 GiB child
        // (it pauses forever) across the readiness poll below, then
        // moves into the returned fixture (whose ParkedSleep field
        // owns kill+wait on drop).
        let mut guard = ParkedSleep::spawn_unparked(
            std::process::Command::new(&executable)
                .arg("1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped()),
        );
        let mut stdout = guard.inner_mut().stdout.take().unwrap();
        let mut poll = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        assert_eq!(
            unsafe { libc::poll(&mut poll, 1, 30_000) },
            1,
            "the 1 GiB child never signalled readiness"
        );
        let mut ready = [0u8; 1];
        stdout.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        Self {
            child: guard,
            _temp: dir,
        }
    }

    fn pid(&self) -> u32 {
        self.child.pid()
    }
}

fn teardown_stat_state_and_flags(pid: u32) -> Option<(String, u32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let end = stat.rfind(')')?;
    let mut fields = stat[end + 1..].split_whitespace();
    let state = fields.next()?.to_string();
    let flags = stat[end + 1..]
        .split_whitespace()
        .nth(6)?
        .parse::<u32>()
        .ok()?;
    Some((state, flags))
}

fn teardown_wait_zombie(pid: u32) {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(10);
    while !crate::process::main_thread_finished(pid) {
        assert!(
            Instant::now() < deadline,
            "pid {pid} never reached Z after SIGKILL"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// After `SIGKILL`, observe the 1 GiB teardown in flight: the window opens
/// within a millisecond and lasts ~160 ms (non-Z, `PF_EXITING`, empty
/// maps). Returns whether the window itself was seen. Under parallel-test
/// descheduling the zombie may legitimately arrive first — that interleaving
/// still requires silence (via the scan-start excuse and the post-scan
/// `gone` proof), so a missed window is reported, never failed. Only a
/// child that neither enters the window nor reaches `Z` within 5 s fails.
fn teardown_wait_window_or_zombie(pid: u32) -> bool {
    use std::time::{Duration, Instant};
    const PF_EXITING: u32 = 0x0000_0004;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let shape = teardown_stat_state_and_flags(pid);
        let exiting = shape.as_ref().is_some_and(|(state, flags)| {
            state != "Z" && state != "X" && state != "x" && flags & PF_EXITING != 0
        });
        if exiting && proc_tgid_maps_is_empty(pid) {
            return true;
        }
        if crate::process::main_thread_finished(pid) || crate::process::number_is_free(pid) {
            return false;
        }
        assert!(
            Instant::now() < deadline,
            "pid {pid} neither entered the teardown window nor reached Z"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Spawn-kill-observe until the teardown window is hit with strict controls
/// passing, up to 5 attempts with a fresh child each time. A miss (zombie
/// first, or a control failing because the zombie landed between reads)
/// cleans up and retries; only a child that never hits in 5 attempts fails.
/// A miss needs a >160 ms deschedule, so the retry loop is stable and the
/// returned scan deterministically exercises the deferral, never the
/// tolerant miss path. Returns the holder, pid and view on the hit attempt.
fn teardown_spawn_until_window_hit(id: ProcessViewId) -> (TeardownChild, u32, ProcessView) {
    for attempt in 1..=5 {
        let mut holder = TeardownChild::spawn_1gib();
        let pid = holder.pid();
        let view = ProcessView::open(id, pid).unwrap();
        assert!(
            view.still_the_same(),
            "attempt {attempt}: the 1 GiB group is live at open"
        );
        holder.child.inner_mut().kill().unwrap();
        // The kill starts the ~160 ms page-teardown window: a hit observed
        // long after it is near the window's end, and a short-budget scan
        // would then silence on the nearly-arrived zombie instead of
        // proving its remainder too small. Treat a stale hit as a miss.
        let killed_at = std::time::Instant::now();
        if !teardown_wait_window_or_zombie(pid) {
            // Zombie arrived first under descheduling: retry with a fresh child.
            teardown_wait_zombie(pid);
            holder.child.inner_mut().wait().unwrap();
            continue;
        }
        // Strict controls on the hit attempt: the window is observed AND the
        // census is unproven, the pidfd unready, kill succeeding. If the
        // zombie landed between the window observation and these reads, treat
        // as a miss and retry rather than failing.
        let pidfd_unready = view.original_exited() == Ok(false);
        let kill_succeeds = !crate::process::number_is_free(pid);
        let census_unproven = !matches!(view.life_within(None), crate::process::Life::Ended(_));
        let still_window = view.main_thread_is_leaving();
        let fresh = killed_at.elapsed() < std::time::Duration::from_millis(50);
        if pidfd_unready && kill_succeeds && census_unproven && still_window && fresh {
            return (holder, pid, view);
        }
        teardown_wait_zombie(pid);
        holder.child.inner_mut().wait().unwrap();
    }
    panic!("no teardown window hit in 5 attempts; the host descheduled >160 ms every time");
}

/// How many `teardown_wait` spans a stage accumulator recorded. The
/// deferral gate records exactly one per scan whose teardown wait ran
/// (`scan_and_pin_with_proof`), so the count proves `deferral_ran`
/// without trusting the silence alone: a scan that silenced via the
/// pre-existing scan-start excuse records none.
fn teardown_wait_span_count(stage: &crate::timing::StageTimings) -> u64 {
    stage
        .ops()
        .iter()
        .find(|(op, _, _)| *op == "teardown_wait")
        .map_or(0, |(_, _, count)| *count)
}

/// A real 1 GiB child killed mid-scan: the scan starts in the
/// `PF_EXITING`-not-zombie window (empty maps, pidfd unready, `kill`
/// succeeds, whole-group proof false) and must file no loud record once
/// the group proves exited as a zombie and after the reap. Retries the
/// setup until the window is hit (bounded, 5 attempts) with strict
/// controls restored, so the silence deterministically exercises the
/// deferral, never the tolerant miss path. The `teardown_wait` span
/// proves the deferral ran (a scan-start-excuse silence records none);
/// a spanless silence retries with a fresh child (bounded, 3 attempts)
/// instead of passing vacuously.
#[test]
fn teardown_large_child_scan_during_exit_holds_refusals_until_proven() {
    use std::time::Duration;
    // A deschedule between the pre-scan asserts and the scan gate lets the
    // zombie land first: the scan then silences via the pre-existing
    // scan-start excuse with no `teardown_wait` span. Such a miss retries
    // with a fresh child (bounded, 3 attempts); only a span-proven
    // deferral may pass, so the silence is never vacuous.
    for attempt in 1..=3 {
        let (mut holder, pid, view) = teardown_spawn_until_window_hit(ProcessViewId::for_test(9100));
        // Strict controls restored on the hit attempt (the helper already
        // verified them to select this attempt; re-assert the window shape
        // here so the test fails, not the helper, if the shape regresses).
        assert!(
            view.main_thread_is_leaving(),
            "the scan starts in the teardown window"
        );
        assert_eq!(
            view.original_exited(),
            Ok(false),
            "the pidfd is not ready during teardown"
        );
        assert!(
            !crate::process::number_is_free(pid),
            "kill still succeeds during teardown"
        );
        assert!(
            !matches!(view.life_within(None), crate::process::Life::Ended(_)),
            "the census is unproven before the zombie (control)"
        );
        // The exact refusal a real scan files when its initial maps read races
        // the teardown (empty snapshot, exe still present): ending-shaped, but
        // outside the mid-scan exit details, so only the teardown deferral
        // silences it. Scripted so the test does not race the exe's own
        // disappearance (~10 ms) against the 160 ms window.
        let refusal = Skipped {
            subject: "capture discovery".into(),
            reason: "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot".into(),
        };
        assert!(
            skip_is_ending_refusal(&refusal),
            "the teardown refusal is one the ending excuse covers"
        );
        assert!(
            !skip_is_mid_scan_exit_refusal(&refusal),
            "empty snapshots stay outside the mid-scan exit details"
        );
        let mut counters = DiscoveryCounters::default();
        let mut stage = crate::timing::StageTimings::default();
        let mut teardown = TeardownDeferralBudget::new();
        let result = scan_and_pin_with(
            &view,
            &[],
            &HookRegistry::builtin(),
            &mut CaptureWorkBudget::default(),
            &mut counters,
            false,
            &mut stage,
            &mut teardown,
            None,
            |_, _, _| {
                Ok::<_, String>(ScanOutcome::Scanned {
                    modules: Vec::new(),
                    skipped: vec![refusal.clone()],
                    scan_ms: 0,
                })
            },
            None,
            crate::discovery::handle_table::Filing::Untracked,
        );
        // After the deferral wait the view is a zombie (pidfd ready), so the
        // pin step fails its still-same check: production callers silence
        // that pinning exit via their gone check, like any post-exit pin.
        // What must not happen is a loud record in the counters.
        if let Err(error) = &result {
            assert!(
                error.to_string().contains("process generation exited")
                    || error.to_string().contains("pinning process view"),
                "a teardown pin fails only on the proven exit: {error:?}"
            );
        }
        teardown_wait_zombie(pid);
        assert!(
            matches!(view.life_within(None), crate::process::Life::Ended(_)) || view.original_exited() == Ok(true),
            "the zombie proves the exit by the verdict"
        );
        holder.child.inner_mut().wait().unwrap();
        assert!(
            crate::process::number_is_free(pid),
            "the reaped pid names no process"
        );
        // A silence with no span came from the scan-start excuse (zombie
        // before the gate), not the deferral: retry while attempts remain.
        // A miss consumes no budget (no wait ran). Loud is never a miss —
        // it fails below, immediately.
        let deferral_ran = teardown_wait_span_count(&stage) == 1;
        let silent = counters.object_skips.is_empty()
            && counters.scan_unavailable.is_none()
            && counters.ending_suppressed_skips > 0;
        if !deferral_ran && silent && attempt < 3 {
            continue;
        }
        assert!(
            deferral_ran,
            "the silence must come from the teardown deferral (exactly one teardown_wait span), not the scan-start excuse: {stage:?} {counters:?}"
        );
        assert!(
            teardown.remaining() < Duration::from_millis(1000),
            "the deferral wait charges the budget: {:?}",
            teardown.remaining()
        );
        assert!(
            counters.object_skips.is_empty(),
            "a teardown scan files no loud record once proven: {:?}",
            counters.object_skips
        );
        assert_eq!(
            counters.scan_unavailable, None,
            "a teardown scan latches no memory-unavailable loss"
        );
        assert!(
            counters.ending_suppressed_skips > 0,
            "the held teardown refusal counts as suppressed, not dropped: {counters:?}"
        );
        return;
    }
    panic!("no deferral hit in 3 tries; the host descheduled every scan start past the window");
}

/// The mem-`gone` latch takes the same deferred proof: a scripted
/// `Unavailable("gone")` against a real tearing-down 1 GiB group must not
/// latch capture-wide loss once the zombie proves the exit.
#[test]
fn teardown_mem_gone_holds_latch_until_proven() {
    let mut holder = TeardownChild::spawn_1gib();
    let pid = holder.pid();
    let view = ProcessView::open(ProcessViewId::for_test(9101), pid).unwrap();
    assert!(view.still_the_same(), "the 1 GiB group is live at open");
    holder.child.inner_mut().kill().unwrap();
    // Observe the teardown in flight. The latch below must stay down
    // either way: via the deferral when the scan starts inside the window
    // (the usual interleaving), or via the post-scan `gone` proof when a
    // deschedule let the zombie arrive first. No hard pre-scan controls:
    // the zombie may legitimately land between any two reads.
    let _hit_window = teardown_wait_window_or_zombie(pid);
    let mut counters = DiscoveryCounters::default();
    let mut budget = CaptureWorkBudget::default();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Unavailable {
                reason: "gone",
                modules: Vec::new(),
                skipped: Vec::new(),
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    // Like the refusal twin: after the wait the pin step fails its
    // still-same check on the zombie, silenced by callers via gone.
    if let Err(error) = &result {
        assert!(
            error.to_string().contains("process generation exited")
                || error.to_string().contains("pinning process view"),
            "a teardown pin fails only on the proven exit: {error:?}"
        );
    }
    teardown_wait_zombie(pid);
    holder.child.inner_mut().wait().unwrap();
    assert!(
        crate::process::number_is_free(pid),
        "the reaped pid names no process"
    );
    assert_eq!(
        counters.scan_unavailable, None,
        "a teardown gone latches nothing once proven: {:?}",
        counters.scan_unavailable
    );
    assert!(
        counters.object_skips.is_empty(),
        "a teardown gone files no record: {:?}",
        counters.object_skips
    );
    // The process is held for its account instead, decided as exited.
    let ledger = budget.exit_rescans();
    assert_eq!(ledger.records().len(), 1, "{:?}", ledger.records());
    assert_eq!(ledger.records()[0].pid, pid);
    assert_eq!(
        ledger.records()[0].proof,
        crate::discovery::exit_rescan::ExitProof::Proven
    );
    assert!(!ledger.latches(), "a proven exit holds no latch");
}

/// The real scan's churn classification composed with the engine latch:
/// a `/proc/<pid>/mem` open fails with known exit churn while the leader
/// has not read dead yet, and the whole group is proven exited by the
/// time the engine decides. That is the ordinary end of a browser helper
/// at the end of a run: no capture-wide memory loss and no mem record.
/// As `unreadable` the same race latched `scan_unavailable` (the
/// FF-NOMOD / CR-RUN-SIGN release-CI reds).
#[test]
fn churn_mem_failure_on_a_group_that_then_exits_latches_nothing() {
    exit_finding_mem_failure_then_exit_latches_nothing(
        ProcessViewId::for_test(9191),
        "cold process filesystem requires the original leader at Z",
    );
}

/// The released-namespace twin (seen with the v0.7.2 binary on fedora:
/// the deferral even proved the exit, but `unreadable` ignored it).
#[test]
fn released_namespace_mem_failure_on_a_group_that_then_exits_latches_nothing() {
    exit_finding_mem_failure_then_exit_latches_nothing(
        ProcessViewId::for_test(9193),
        "cannot identify process mount namespace: No such file or directory (os error 2)",
    );
}

/// The vanished-member twin (seen live with the fix's first cut:
/// Chromium helper teardown, a member's `/proc` entry gone at the open).
#[test]
fn vanished_member_mem_failure_on_a_group_that_then_exits_latches_nothing() {
    exit_finding_mem_failure_then_exit_latches_nothing(
        ProcessViewId::for_test(9194),
        "opening retained proc member: No such file or directory (os error 2)",
    );
}

fn exit_finding_mem_failure_then_exit_latches_nothing(id: ProcessViewId, message: &str) {
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let view = ProcessView::open(id, pid).unwrap();
    let mut counters = DiscoveryCounters::default();
    let mut budget = CaptureWorkBudget::default();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            let outcome = crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                request, view, budget, message,
            );
            // The exit lands after the open's leader read and before the
            // engine's decision; the reap makes the whole-group proof final.
            let inner = child.inner_mut();
            inner.kill().unwrap();
            inner.wait().unwrap();
            outcome
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    if let Err(error) = &result {
        assert!(
            error.to_string().contains("process generation exited")
                || error.to_string().contains("pinning process view"),
            "the pin fails only on the proven exit: {error:?}"
        );
    }
    assert!(
        crate::process::number_is_free(pid),
        "the reaped pid names no process"
    );
    assert_eq!(
        counters.scan_unavailable, None,
        "an exit proven after the open latches no memory loss"
    );
    assert!(
        !counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "an exit files no mem record: {:?}",
        counters.object_skips
    );
    // It is held as a proven exit, owed its account until its call
    // count settles (never silently dropped).
    let ledger = budget.exit_rescans();
    assert_eq!(ledger.records().len(), 1, "{:?}", ledger.records());
    assert_eq!(ledger.records()[0].view, id);
    assert_eq!(
        ledger.records()[0].proof,
        crate::discovery::exit_rescan::ExitProof::Proven
    );
    assert!(!ledger.latches());
    assert_eq!(
        ledger.owed(),
        vec![Skipped {
            subject: format!("/proc/{pid}/mem"),
            reason: "memory re-scan failed while it exited; captured call count unknown; a provider mapping it held was not scanned".into(),
        }],
        "unsettled: owed with an unknown count"
    );
    // Reaped above; the guard's drop finds the status and signals nothing.
    drop(child);
}

/// Loud twin: the same churn on a group that stays alive is held pending
/// its exit proof, and the pending record keeps the capture-wide `gone`
/// latch (the group still runs user code) until a retirement decides it.
#[test]
fn churn_mem_failure_on_a_live_group_still_latches_gone() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(9192), pid).unwrap();
    let mut counters = DiscoveryCounters::default();
    let mut budget = CaptureWorkBudget::default();
    let mut stage = crate::timing::StageTimings::default();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut counters,
        false,
        &mut stage,
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                request,
                view,
                budget,
                "cold process task census contains an unproven or exiting member",
            )
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    assert!(result.is_ok(), "the live scan runs: {result:?}");
    let ledger = budget.exit_rescans();
    assert!(ledger.latches(), "a live group keeps its memory-loss latch");
    assert_eq!(
        ledger.records()[0].proof,
        crate::discovery::exit_rescan::ExitProof::Pending
    );
    assert_eq!(
        ledger.owed(),
        vec![Skipped {
            subject: format!("/proc/{pid}/mem"),
            reason: "memory re-scan failed and the process was not proven exited".into(),
        }],
        "a live group keeps its mem record"
    );
    // A retirement without an exit proof keeps the latch.
    let mut decided = std::mem::take(budget.exit_rescans_mut());
    let start_time = decided.records()[0].start_time;
    decided.settle_retired(ProcessViewId::for_test(9192), pid, start_time, false);
    assert!(decided.latches(), "an unproven retirement keeps the latch");
    assert_eq!(
        teardown_wait_span_count(&stage),
        0,
        "a live leader never enters the teardown wait: {stage:?}"
    );
    child.close();
}

/// Loud twin: a zombie leader with a live member never takes the teardown
/// deferral — its ending-shaped refusal and its mem-`gone` latch both stay
/// loud, since the group can still run user code.
#[test]
fn teardown_deferral_keeps_zombie_leader_with_live_member_loud() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::main_thread_finished(pid),
        "the leader is a real zombie"
    );
    let member = group.tids[0];
    assert!(proc_task_is_live(pid, member), "the member thread is live");
    assert!(
        proc_tgid_maps_is_empty(pid),
        "a zombie leader shows empty TGID maps while alive"
    );
    let view = ProcessView::open(ProcessViewId::for_test(9102), pid).unwrap();
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pin proves the group alive"
    );
    assert!(
        !matches!(view.life_within(None), crate::process::Life::Ended(_)),
        "a live member keeps the group unproven"
    );
    let refusal = Skipped {
        subject: "capture discovery".into(),
        reason: "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot".into(),
    };
    assert!(
        skip_is_ending_refusal(&refusal),
        "the twin refusal is one the ending excuse covers"
    );
    let mut counters = DiscoveryCounters::default();
    let mut budget = CaptureWorkBudget::default();
    let mut stage = crate::timing::StageTimings::default();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut counters,
        false,
        &mut stage,
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Unavailable {
                reason: "gone",
                modules: Vec::new(),
                skipped: vec![refusal.clone()],
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    assert!(result.is_ok(), "the scripted loud scan runs: {result:?}");
    assert!(
        budget.exit_rescans().latches(),
        "a live member keeps its gone latch loud"
    );
    assert_eq!(
        budget.exit_rescans().records()[0].proof,
        crate::discovery::exit_rescan::ExitProof::Pending
    );
    assert!(
        counters.object_skips.iter().any(|skip| skip == &refusal),
        "a live member keeps its ending refusal loud: {:?}",
        counters.object_skips
    );
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "the deferral claims nothing for a live group"
    );
    assert_eq!(
        teardown_wait_span_count(&stage),
        0,
        "a live group never enters the deferral, so it records no teardown_wait span: {stage:?}"
    );
    assert!(
        crate::process::main_thread_finished(pid) && proc_task_is_live(pid, member),
        "leader and member are still in their loud shape at the verdict"
    );
    group.call_three();
}

/// Unit: the shared deferral budget consumes elapsed waits and saturates
/// at zero (exhausted means later teardowns skip the wait and stay loud).
#[test]
fn teardown_deferral_budget_consumes_and_exhausts() {
    use std::time::Duration;
    let mut budget = TeardownDeferralBudget::with_remaining(Duration::from_millis(100));
    assert_eq!(budget.remaining(), Duration::from_millis(100));
    budget.consume(Duration::from_millis(30));
    assert_eq!(budget.remaining(), Duration::from_millis(70));
    budget.consume(Duration::from_millis(100));
    assert!(budget.remaining().is_zero());
}

/// Shared-budget twin: two teardowns share one production-size (1 s)
/// deferral budget. The first hits its window and silences, charging the
/// budget; the test then drains the budget to a 5 ms remainder (simulating
/// the N-1 other teardowns a busy-host pass already waited out), so the
/// second — fresh child, hits its own window — waits only 5 ms
/// (deterministically too small for a 1 GiB teardown on any host, quiet or
/// loaded) and stays loud. Total measured waiting stays within the budget
/// plus overhead — never 2 x 1 s. Deterministic under parallel load: no
/// timing race, only the budget arithmetic. The first scan must charge
/// (remaining assert before the drain) and record its span; the second
/// retry tells a budget-ignored silence (span present, targeted failure)
/// from a window miss (no span, retry).
#[test]
fn teardown_shared_budget_caps_total_wait_and_keeps_later_loud() {
    use std::time::{Duration, Instant};
    let refusal = Skipped {
        subject: "capture discovery".into(),
        reason: "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot".into(),
    };
    let mut teardown = TeardownDeferralBudget::new();
    // First teardown: hits its window, silences, charges the shared budget.
    // (Scan waits only are measured; child spawns are outside the budget.)
    // Retries (bounded, 3 attempts) when a parallel-load deschedule lets
    // the zombie arrive before the scan starts: such a miss would silence
    // via the scan-start excuse with no span and no charge, hiding a
    // first scan that never waited. Loud is never a miss and fails below.
    let (mut holder1, pid1, counters1, stage1, first_elapsed) = 'first: {
        for attempt in 1..=3 {
            let (mut holder, pid, view) = teardown_spawn_until_window_hit(ProcessViewId::for_test(9103));
            let mut counters = DiscoveryCounters::default();
            let mut stage = crate::timing::StageTimings::default();
            let first_start = Instant::now();
            let result = scan_and_pin_with(
                &view,
                &[],
                &HookRegistry::builtin(),
                &mut CaptureWorkBudget::default(),
                &mut counters,
                false,
                &mut stage,
                &mut teardown,
                None,
                |_, _, _| {
                    Ok::<_, String>(ScanOutcome::Scanned {
                        modules: Vec::new(),
                        skipped: vec![refusal.clone()],
                        scan_ms: 0,
                    })
                },
                None,
                crate::discovery::handle_table::Filing::Untracked,
            );
            let elapsed = first_start.elapsed();
            if let Err(error) = &result {
                assert!(
                    error.to_string().contains("process generation exited")
                        || error.to_string().contains("pinning process view"),
                    "a teardown pin fails only on the proven exit: {error:?}"
                );
            }
            let loud = counters.object_skips.iter().any(|skip| skip == &refusal);
            let deferral_ran = teardown_wait_span_count(&stage) == 1;
            // A hit (silent with a span), loud (a bug — the first must
            // silence), or the last attempt's evidence all break; only a
            // spanless silence retries. Misses consume no budget.
            if (!loud && deferral_ran) || loud || attempt == 3 {
                break 'first (holder, pid, counters, stage, elapsed);
            }
            teardown_wait_zombie(pid);
            holder.child.inner_mut().wait().unwrap();
        }
        unreachable!("the bounded loop above always breaks");
    };
    assert!(
        teardown.remaining() < Duration::from_millis(1000),
        "the first scan charges the shared budget (a scan-start-excuse silence would leave it full): {:?}",
        teardown.remaining()
    );
    assert_eq!(
        teardown_wait_span_count(&stage1),
        1,
        "the first silence must come from the deferral, not the scan-start excuse: {stage1:?} {counters1:?}"
    );
    // Simulate the busy-host pass: N-1 other teardowns already spent the
    // shared budget down to a 5 ms remainder. The second teardown below
    // therefore waits at most 5 ms — deterministically too small — and
    // stays loud. The drain is budget arithmetic only, not timing.
    let remaining = teardown.remaining();
    teardown.consume(remaining.saturating_sub(Duration::from_millis(5)));
    assert!(
        teardown.remaining() <= Duration::from_millis(5),
        "the drain leaves a 5 ms remainder: {:?}",
        teardown.remaining()
    );
    // Second teardown: fresh child, hits its own window with the budget
    // nearly spent. Retries (bounded, 3 attempts) when a parallel-load
    // deschedule lets the zombie arrive before the scan starts (then the
    // scan would silence via the scan-start excuse, not the 5 ms wait).
    // A miss consumes no budget (no wait runs), so retries reuse the same
    // 5 ms remainder.
    let (mut holder2, pid2, counters2, second_elapsed) = 'second: {
        for _ in 1..=3 {
            let (mut holder, pid, view) = teardown_spawn_until_window_hit(ProcessViewId::for_test(9104));
            if !view.main_thread_is_leaving() || matches!(view.life_within(None), crate::process::Life::Ended(_)) {
                teardown_wait_zombie(pid);
                holder.child.inner_mut().wait().unwrap();
                continue;
            }
            let mut counters = DiscoveryCounters::default();
            let mut stage = crate::timing::StageTimings::default();
            let second_start = Instant::now();
            let result = scan_and_pin_with(
                &view,
                &[],
                &HookRegistry::builtin(),
                &mut CaptureWorkBudget::default(),
                &mut counters,
                false,
                &mut stage,
                &mut teardown,
                None,
                |_, _, _| {
                    Ok::<_, String>(ScanOutcome::Scanned {
                        modules: Vec::new(),
                        skipped: vec![refusal.clone()],
                        scan_ms: 0,
                    })
                },
                None,
                crate::discovery::handle_table::Filing::Untracked,
            );
            let elapsed = second_start.elapsed();
            if let Err(error) = &result {
                assert!(
                    error.to_string().contains("process generation exited")
                        || error.to_string().contains("pinning process view"),
                    "a teardown pin fails only on the proven exit: {error:?}"
                );
            }
            // Loud with a span: the 5 ms wait ran and stayed loud — the
            // expected budget-spent shape. Loud is never a miss (a miss
            // silences via the scan-start excuse), so the span must be
            // present.
            let loud = counters.object_skips.iter().any(|skip| skip == &refusal);
            if loud {
                assert_eq!(
                    teardown_wait_span_count(&stage),
                    1,
                    "the loud second attempt must have waited out its 5 ms remainder (the span proves the wait ran): {stage:?} {counters:?}"
                );
                break 'second (holder, pid, counters, elapsed);
            }
            // Silent without a span: a missed window (zombie before the
            // wait), not a budget failure — retry while attempts remain.
            // A miss consumes no budget. Silent WITH a span means the
            // 5 ms remainder was ignored: fail targeted, never retry.
            if teardown_wait_span_count(&stage) == 0 {
                teardown_wait_zombie(pid);
                holder.child.inner_mut().wait().unwrap();
            } else {
                panic!(
                    "the budget-spent second teardown silenced after a wait (span present): the 5 ms remainder was ignored: {counters:?} {stage:?}"
                );
            }
        }
        panic!(
            "no loud second attempt in 3 tries; the host descheduled every scan start past the window"
        );
    };
    let total = first_elapsed + second_elapsed;
    teardown_wait_zombie(pid1);
    teardown_wait_zombie(pid2);
    holder1.child.inner_mut().wait().unwrap();
    holder2.child.inner_mut().wait().unwrap();
    assert!(
        counters1.object_skips.is_empty(),
        "the first teardown silences within the shared budget: {:?}",
        counters1.object_skips
    );
    assert!(
        counters1.ending_suppressed_skips > 0,
        "the first held refusal counts as suppressed: {counters1:?}"
    );
    assert!(
        counters2.object_skips.iter().any(|skip| skip == &refusal),
        "the budget-spent second teardown stays loud: {:?}",
        counters2.object_skips
    );
    assert!(
        total <= Duration::from_millis(1000) + Duration::from_millis(200),
        "two teardowns share one 1 s budget, never 2 x 1 s: {total:?}"
    );
}

/// The record of a main thread's exit is often read while the pidfd is still
/// quiet. A program whose one thread is in `do_exit` has lost no link.
#[test]
fn a_program_being_torn_down_is_no_link_loss() {
    for at_removal in [false, true] {
        let id = ProcessViewId::for_test(47);
        let (mut holder, _pid, view) = teardown_spawn_until_window_hit(id);
        let mut engine = Engine::empty();
        engine.view_table.views.push(view);
        engine.queue_leader_exit_assessment(id, None);
        if at_removal {
            let _ = engine.settle_leader_exits_at_removal([id]);
        } else {
            engine.settle_leader_exit_assessment(
                id,
                &mut PendingViewRetirements::new(),
                &mut true,
                &mut PauseClosure::new(true),
            );
        }
        assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
        assert_eq!(
            engine.leader_exit.task_uprobe_link_losses, 0,
            "at_removal={at_removal}"
        );
        holder.child.inner_mut().wait().unwrap();
    }
}
