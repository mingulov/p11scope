
/// Package C lazy loader: a child that starts provider-free and dlopens or
/// dlcloses its provider on stdin commands, so one retained generation can
/// gain and lose a provider mid-capture (the polling-upgrade and unload
/// paths). Protocol on stderr, one line each: `ready` at start, `loaded`
/// after `L`, `unloaded` after `U`; `Q` quits.
const LAZY_LOADER_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
typedef unsigned long (*get_list_fn)(void **);
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    setvbuf(stderr, NULL, _IONBF, 0);
    fprintf(stderr, "P11SCOPE_LAZY ready\n");
    void *handle = NULL;
    for (;;) {
        char cmd = 0;
        if (read(STDIN_FILENO, &cmd, 1) != 1) return 3;
        if (cmd == 'Q') break;
        if (cmd == 'L') {
            if (handle == NULL) {
                handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
                if (handle == NULL) {
                    fprintf(stderr, "P11SCOPE_LAZY dlopen-failed\n");
                    return 4;
                }
                get_list_fn fn_ = (get_list_fn)dlsym(handle, "C_GetFunctionList");
                void *table = NULL;
                if (fn_ == NULL || fn_(&table) != 0 || table == NULL) {
                    fprintf(stderr, "P11SCOPE_LAZY surface-failed\n");
                    return 5;
                }
            }
            fprintf(stderr, "P11SCOPE_LAZY loaded\n");
        } else if (cmd == 'U') {
            if (handle != NULL) {
                dlclose(handle);
                handle = NULL;
            }
            fprintf(stderr, "P11SCOPE_LAZY unloaded\n");
        }
    }
    return 0;
}
"#;

struct LazyLoader {
    // ParkedSleep owns kill+wait on drop; no manual Drop needed.
    child: ParkedSleep,
    stdin: std::process::ChildStdin,
    stderr: std::process::ChildStderr,
}

impl LazyLoader {
    fn spawn(dir: &Path, provider: &Path) -> Self {
        let source = dir.join("lazy_loader.c");
        let binary = dir.join("lazy_loader");
        std::fs::write(&source, LAZY_LOADER_C).expect("the lazy loader source");
        assert!(
            std::process::Command::new("gcc")
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&binary)
                .arg(&source)
                .args(["-ldl"])
                .status()
                .unwrap()
                .success()
        );
        // Custody before readiness: the guard owns the child across
        // the pipe takes, then moves into the loader (whose ParkedSleep
        // field owns kill+wait on drop).
        let mut guard = ParkedSleep::spawn_unparked(
            std::process::Command::new(&binary)
                .arg(provider)
                .env_clear()
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped()),
        );
        let stdin = guard.inner_mut().stdin.take().unwrap();
        let stderr = guard.inner_mut().stderr.take().unwrap();
        let mut loader = Self {
            child: guard,
            stdin,
            stderr,
        };
        loader.wait_for(b"P11SCOPE_LAZY ready\n");
        loader
    }

    fn wait_for(&mut self, marker: &[u8]) {
        use std::os::fd::AsRawFd as _;
        let mut seen = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !seen.ends_with(marker) {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero() && seen.len() < 4096);
            assert!(system_scope_poll_fd(self.stderr.as_raw_fd(), remaining).unwrap());
            let mut byte = [0];
            assert_eq!(
                std::io::Read::read(&mut self.stderr, &mut byte).unwrap(),
                1,
                "lazy loader exited before {marker:?}"
            );
            seen.extend_from_slice(&byte);
        }
    }

    fn send(&mut self, byte: u8) {
        use std::io::Write as _;
        self.stdin.write_all(&[byte]).unwrap();
        self.stdin.flush().unwrap();
    }

    fn pid(&self) -> u32 {
        self.child.pid()
    }
}

/// Package C: a retained exploratory view whose process gains a provider is
/// upgraded by the polling rescan — no loader event exists (the view was
/// never armed and the session carries no records), so the reconcile's
/// polling queue is the only path. The upgrade marks the view dirty, arms
/// its loader context, and admits slots.
#[test]
fn polling_rescan_upgrades_retained_view_that_gains_a_provider() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "upgrade-lazy");
    let mut loader = LazyLoader::spawn(dir.path(), &provider);
    let loader_pid = loader.pid();
    let sleeps = e06_spawn_sleeps(1);
    let sleep_a = sleeps[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[loader_pid, sleep_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 2);
    assert!(engine.publish.plan.modules.is_empty());
    let loader_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == loader_pid)
        .unwrap()
        .id();
    assert!(engine.exploratory_evictable(loader_view));

    loader.send(b'L');
    loader.wait_for(b"P11SCOPE_LAZY loaded\n");

    let mut upgraded = None;
    for frame in 1..=8 {
        refresh_inventory_once(&mut engine);
        if upgraded.is_none()
            && engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with("upgrade-lazy.so"))
        {
            upgraded = Some(frame);
        }
    }
    let upgraded = upgraded.expect("polling finds the gained provider");
    assert!(
        upgraded <= 4,
        "the first reconcile upgrades it: frame {upgraded}"
    );
    assert!(
        engine.turnover.exploratory_dirty.contains(&loader_view),
        "the verifying rescan marks the view dirty"
    );
    assert!(
        !engine.exploratory_evictable(loader_view),
        "the upgraded view is owned, no longer exploratory"
    );
    assert!(
        !engine.loader_registry.ids_for_view(loader_view).is_empty(),
        "the upgrade arms loader tracking"
    );
    assert!(
        !system_scope_slots_for(&engine, "upgrade-lazy.so").is_empty(),
        "the upgrade admits attachable slots"
    );
    // F1: the only loss a polling round can reveal is exactly this one — a
    // provider appeared in a process no loader hook watched, and calls to it
    // before the rescan went unobserved.
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery rotation" && skip.reason == POLLED_PROVIDER_LOSS
        }),
        "the gained provider's unobserved window is published: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery rotation"
                && skip.reason == POLLED_PROVIDER_LOSS)
            .count(),
        1,
        "the gained provider publishes exactly once across all rounds: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("for polling rescan")),
        "queuing the poll itself is not a loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.turnover.polled_pids.is_empty(),
        "settled polls leave no pending pid behind: {:?}",
        engine.turnover.polled_pids
    );
}

/// F1 (kind pod lane): an under-cap cgroup capture polls its provider-free
/// processes (a pod's pause container, `sleep infinity`) every fourth frame,
/// and every poll published "queued N retained exploratory views for polling
/// rescan" as a `discovery unavailable` skip. An exact capture (136/136
/// probes, exact counts) then read `concrete_gap`, depending only on how
/// long it ran. A poll that finds nothing lost nothing: it publishes nothing.
#[test]
fn a_polling_rescan_of_provider_free_processes_is_not_a_loss() {
    let sleeps = e06_spawn_sleeps(2);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);

    for _ in 0..8 {
        refresh_inventory_once(&mut engine);
    }

    assert_eq!(engine.view_table.views.len(), 2);
    assert!(engine.turnover.polling_rescans_queued > 0, "the rounds did poll");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery rotation"),
        "a poll that found nothing is not a loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "no gained provider, no POLLED_PROVIDER_LOSS: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.turnover.polled_pids.is_empty(),
        "fruitless polls settle completely: {:?}",
        engine.turnover.polled_pids
    );
}

/// A full lifecycle queue leaves an optional poll for a later round. No
/// producer record was lost: these retained views are still provider-free,
/// so the delay belongs to scheduling evidence, not discovery truncation.
#[test]
fn optional_polling_defers_at_a_full_refresh_queue_without_record_loss() {
    let (_children, mut engine, pids) = polling_engine_with_full_exec_queue(2);
    let requested = engine.refresh_queue.snapshot_map_for_test();

    engine.queue_polling_rescans(&pids);

    assert_eq!(
        engine.refresh_queue.snapshot_map_for_test(),
        requested,
        "EXEC work stays queued"
    );
    assert!(engine.turnover.polled_pids.is_empty(), "no poll was admitted");
    assert_eq!(engine.turnover.polling_rescans_queued, 0);
    assert_eq!(engine.intake.discovery_truncated, 0, "optional work was deferred");
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 0);
    assert_eq!(engine.frame.frame_deferrals, 1, "the delay stays explicit");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery refresh"),
        "an unadmitted optional poll is not a dropped producer record"
    );
}

/// Checking capacity only before a polling round is insufficient: the
/// first poll can use the last free entry. Stop there instead of treating
/// every later eligible view as overflow beyond the eight-poll bound.
#[test]
fn optional_polling_stops_when_the_last_refresh_entry_is_taken() {
    let (_children, mut engine, pids) =
        polling_engine_with_full_exec_queue(MAX_POLLING_RESCANS + 3);
    engine.refresh_queue.remove_for_test(&FAKE_PID_FLOOR);
    let requested = engine.refresh_queue.snapshot_map_for_test();

    engine.queue_polling_rescans(&pids);

    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert!(requested.iter().all(|(pid, queued)| {
        engine
            .refresh_queue
            .get(pid)
            .is_some_and(|now| now == queued)
    }));
    assert_eq!(engine.turnover.polled_pids, BTreeSet::from([pids[0]]));
    assert_eq!(engine.turnover.polling_rescans_queued, 1);
    assert_eq!(engine.intake.discovery_truncated, 0, "the tail waits, never drops");
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 0);
    assert_eq!(engine.frame.frame_deferrals, 1, "the waiting tail stays explicit");
}

/// Saturated rounds cannot consume the cursor's next candidate. As one
/// entry becomes available each time, every retained exploratory view gets
/// its turn even though genuine EXEC work keeps the rest of the queue full.
#[test]
fn optional_polling_resumes_fairly_after_refresh_capacity_reopens() {
    let (_children, mut engine, pids) = polling_engine_with_full_exec_queue(3);
    engine.queue_polling_rescans(&pids);
    assert_eq!(engine.scheduler.poll_order(&pids), pids);
    engine.refresh_queue.remove_for_test(&FAKE_PID_FLOOR);

    for (index, pid) in pids.iter().copied().enumerate() {
        engine.queue_polling_rescans(&pids);
        assert_eq!(engine.turnover.polled_pids, BTreeSet::from([pid]));
        assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);

        // A saturated round must leave the next eligible view in place.
        let next = pids[(index + 1) % pids.len()];
        engine.queue_polling_rescans(&pids);
        assert_eq!(engine.scheduler.poll_order(&pids)[0], next);

        let view = engine
            .view_table.views
            .iter()
            .find(|view| view.pid() == pid)
            .unwrap()
            .id();
        engine.settle_polling_rescans(
            &[(view, Vec::new(), PinnedObjects::empty())],
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        engine.refresh_queue.remove_for_test(&pid);
    }

    assert_eq!(engine.turnover.polling_rescans_queued, 3);
    assert!(engine.turnover.polled_pids.is_empty());
    assert_eq!(engine.intake.discovery_truncated, 0);
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 0);
}

/// Optional-poll backpressure must not excuse genuine lifecycle overflow.
/// An EXEC for an unretained generation still needs discovery work. Its
/// member here is gone (an impossible pid), so no later pass can retry
/// it: the full queue drops it with explicit loss (run-path R2; a live
/// member defers instead, see
/// `refresh_queue_full_consumed_live_member_defers_unfinished`).
#[test]
fn genuine_exec_overflow_of_a_gone_member_files_refresh_queue_loss() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let mut pending = PendingViewRetirements::new();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    let requested = engine.refresh_queue.snapshot_map_for_test();

    // Hermetic newcomer: the overflowing EXEC must name an impossible pid
    // (no /proc entry on any host), so relief can never admit it.
    let overflow_pid = FAKE_PID_FLOOR + 10_000;
    assert!(
        overflow_pid >= FAKE_PID_FLOOR,
        "the overflow newcomer must sit above every real pid"
    );
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(overflow_pid),
        &mut pending,
    );

    assert_eq!(engine.refresh_queue.snapshot_map_for_test(), requested);
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON),
        "a real EXEC request was dropped and its loss must remain visible"
    );
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(FAKE_PID_FLOOR),
        &mut pending,
    );
    assert_eq!(engine.intake.discovery_truncated, 1, "already-queued EXEC is free");
}

/// R2 typed oracle: what one refused consumed request filed.
#[derive(Debug, PartialEq, Eq)]
struct R2Refusal {
    accepted: bool,
    truncated: u64,
    dropped: u64,
    dropped_unknown: u64,
    max_dropped_age_ms: Option<u64>,
    refresh_rows: Vec<String>,
}

/// An engine whose refresh queue is full of owned requests (relief can
/// never evict an owned entry), so the next new request is refused.
fn r2_full_queue_engine(scope: Scope) -> (Engine, tempfile::TempDir) {
    let proc_root = tempfile::tempdir().expect("hermetic proc root");
    let mut engine = Engine::empty();
    engine.inputs.scope = scope;
    engine.inputs.proc_root = proc_root.path().to_path_buf();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(engine.request_refresh_consumed_for_view(
            FAKE_PID_FLOOR + offset,
            Some(1_000),
            ProcessViewId::for_test(offset),
        ));
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert_eq!(engine.intake.discovery_truncated, 0);
    (engine, proc_root)
}

fn r2_refusal(engine: &Engine, accepted: bool) -> R2Refusal {
    R2Refusal {
        accepted,
        truncated: engine.intake.discovery_truncated,
        dropped: engine.newcomer.newcomer_ages.dropped,
        dropped_unknown: engine.newcomer.newcomer_ages.dropped_unknown,
        max_dropped_age_ms: engine.newcomer.newcomer_ages.max_dropped_age_ms,
        refresh_rows: engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh")
            .map(|skip| skip.reason.clone())
            .collect(),
    }
}

const R2_UNFINISHED: &str =
    "refresh requests exceeded the bounded pending queue; work remains unfinished";
const R2_RETRY_UNFINISHED: &str =
    "refresh retry exceeded the bounded pending queue; work remains unfinished";

#[test]
fn refresh_queue_full_consumed_exec_files_live_loss_and_truncation() {
    // R2 (run-path audit): a consumed record refused at a full queue for a
    // member no later pass can reach is dropped work, as in v0.7.1:
    // truncation +1, the newcomer's dropped age, the live-loss row.
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let gone = FAKE_PID_FLOOR + 10_000;
    // Diff-first arrival 3 ms before the refusal: the dropped age is known.
    engine.newcomer.newcomer_first_seen.insert(gone, Some(1_000_000));
    let accepted = engine.request_refresh_consumed(gone, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 1,
            dropped_unknown: 0,
            max_dropped_age_ms: Some(3),
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    // Without a diff mark the age is unknown, never zero.
    let accepted = engine.request_refresh_consumed(gone + 1, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 2,
            dropped: 1,
            dropped_unknown: 1,
            max_dropped_age_ms: Some(3),
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

#[test]
fn refresh_queue_full_consumed_export_record_of_a_gone_pid_files_live_loss() {
    // Caller-level R2 twin off the lifecycle path (`process_export_record`):
    // an export record for a viewless pid consumes its refresh; at a full
    // queue, a gone pid is dropped with the R2 loss, a live one defers.
    for (live, expected) in [
        (
            false,
            R2Refusal {
                accepted: false,
                truncated: 1,
                dropped: 0,
                dropped_unknown: 1,
                max_dropped_age_ms: None,
                refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
            },
        ),
        (
            true,
            R2Refusal {
                accepted: false,
                truncated: 0,
                dropped: 0,
                dropped_unknown: 0,
                max_dropped_age_ms: None,
                refresh_rows: vec![R2_UNFINISHED.to_string()],
            },
        ),
    ] {
        let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
        let pid = FAKE_PID_FLOOR + 10_000;
        if live {
            std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
        }
        // A getter-return export record; the viewless path never reads
        // its table, so no table words are needed.
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
        record.symbol_id = HookRegistry::builtin().id("C_GetFunctionList").unwrap();
        record.pid_tgid = u64::from(pid) << 32;
        let outcome = engine
            .process_export_record(
                &record,
                &mut ScriptedSession::default(),
                &mut true,
                &mut PendingViewRetirements::new(),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DiscoveryRecordOutcome::Rejected(RecordRejection::ExportNoRetainedView)
        );
        assert_eq!(r2_refusal(&engine, false), expected, "live member: {live}");
    }
}

#[test]
fn refresh_queue_full_consumed_exec_dispatch_files_live_loss() {
    // The same refusal through the real lifecycle seam (the unmatched
    // EXEC caller ignores the return value): the loss is filed in the arm.
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let gone = FAKE_PID_FLOOR + 10_000;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(gone),
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// hg#2: a same-batch record-then-exit refusal. The batch defers the exit
/// (the pid has no retained view) so the exec's refresh refusal is judged
/// before the exit is recorded: the pid is /proc-live (reused), no exit is
/// on the order ledger yet, the refusal defers as unfinished — and the exit
/// that arrives later in the same batch never reconciles it, so the
/// original refresh loss is uncounted. The batch's own exits are order
/// facts whether or not they have dispatched yet, so the refusal must see
/// them: the exit at or after the record hook proves the generation ended
/// and the refusal files the loss, never the unfinished row.
#[test]
fn same_batch_record_then_exit_refusal_counts_the_original_loss() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 3_000_000;
    apply_ordinary_batch(
        &mut engine,
        &mut ScriptedSession::default(),
        vec![exec, exit],
    )
    .unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// hg#2 kind-7 twin: a `LEADER_EXIT_MAPPINGS` record seeds the order
/// ledger exactly like kind 6 (both defer; both tap). A seed that only
/// matched kind 6 would leave this refusal deferred.
#[test]
fn same_batch_mappings_exit_refusal_counts_the_original_loss() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_002;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT_MAPPINGS;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 3_000_000;
    apply_ordinary_batch(
        &mut engine,
        &mut ScriptedSession::default(),
        vec![exec, exit],
    )
    .unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// hg#2 healthy twin: a same-batch exit BEFORE the record hook is a stale
/// exit (an older generation died before this record's clock), so it proves
/// nothing about the record's generation and the refusal still defers.
#[test]
fn same_batch_stale_exit_before_record_hook_still_defers_unfinished() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_001;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 3_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 2_000_000;
    apply_ordinary_batch(
        &mut engine,
        &mut ScriptedSession::default(),
        vec![exec, exit],
    )
    .unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_UNFINISHED.to_string()],
        }
    );
}

/// hg#2 backlog-quantum twin: the quantum extracts deferred exits from
/// its pulled records exactly like an ordinary batch, so it seeds the
/// order ledger from the records in hand before it extracts. Without the
/// quantum-site seed this refusal defers as unfinished and the loss is
/// uncounted; only the quantum-site seed makes it file the loss.
#[test]
fn backlog_quantum_record_then_exit_refusal_counts_the_original_loss() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_003;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 3_000_000;
    for record in [exec, exit] {
        engine
            .intake.pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    engine
        .service_backlog_quantum(&mut ScriptedSession::default())
        .unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// hg#2 backlog-quantum healthy twin: a stale exit (before the record
/// hook) proves nothing, so the quantum-path refusal still defers.
#[test]
fn backlog_quantum_stale_exit_before_record_hook_still_defers_unfinished() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_004;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 3_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 2_000_000;
    for record in [exec, exit] {
        engine
            .intake.pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    engine
        .service_backlog_quantum(&mut ScriptedSession::default())
        .unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_UNFINISHED.to_string()],
        }
    );
}

/// hg#2 retained-pid twin: the exit is NOT deferred (its pid is retained),
/// so it dispatches inline after the exec. The seed covers the full
/// in-hand vec, not just the extracted subset: a seed of the extracted
/// exits only would leave this matched refusal deferred. The owner is a
/// weak-pinned zombie (Tier-1 fixture): weak-live, so it yields to the
/// recorded exit and files the loss.
#[test]
fn same_batch_inline_exit_for_weak_zombie_owner_counts_the_original_loss() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId::for_test(6_031);
    let weak =
        crate::process::start_time_pinned_process_view_for_test(view, pid).expect("weak view");
    let admitted = weak.admitted_ns();
    engine.view_table.views.push(weak);
    engine.view_table.ids.set_next(6_032);
    child
        .inner_mut()
        .kill()
        .expect("kill the owner without reaping it");
    wait_sleep_child_zombie(pid);
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = admitted + 1_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = admitted + 2_000_000;
    apply_ordinary_batch(
        &mut engine,
        &mut ScriptedSession::default(),
        vec![exec, exit],
    )
    .unwrap();
    // The matched exec also issues its (hookless, non-counting) retry
    // signal, refused alongside: the established R9 dropped-plus-retry
    // pair. Only the consumed refusal counts the loss.
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![
                super::REFRESH_QUEUE_DROPPED_REASON.to_string(),
                R2_RETRY_UNFINISHED.to_string(),
            ],
        }
    );
}

/// hg#2 retained-pid healthy twin: a stale inline exit (before the record
/// hook) proves nothing about the weak owner's generation, so the matched
/// refusal still defers.
#[test]
fn same_batch_stale_inline_exit_for_weak_zombie_owner_still_defers_unfinished() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId::for_test(6_033);
    let weak =
        crate::process::start_time_pinned_process_view_for_test(view, pid).expect("weak view");
    let admitted = weak.admitted_ns();
    engine.view_table.views.push(weak);
    engine.view_table.ids.set_next(6_034);
    child
        .inner_mut()
        .kill()
        .expect("kill the owner without reaping it");
    wait_sleep_child_zombie(pid);
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = admitted + 2_000_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = admitted + 1_000_000;
    apply_ordinary_batch(
        &mut engine,
        &mut ScriptedSession::default(),
        vec![exec, exit],
    )
    .unwrap();
    // The matched exec also issues its (hookless, non-counting) retry
    // signal, refused alongside: consumed and retry both defer.
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_UNFINISHED.to_string(), R2_RETRY_UNFINISHED.to_string(),],
        }
    );
}
