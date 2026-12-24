
/// Churn-scale text guard (v080-rss-churn-bound): the concise
/// unidentified-caller lines keep the same facts and counts past
/// the retention bound — the oldest pids, the exact image total,
/// and the exact folded call bound per executable group.
#[test]
fn churn_scale_unidentified_lines_keep_exact_counts() {
    let (mut native, _) = NativeScene::new();
    let rows: Vec<_> = (0..600)
        .map(|index| native.row(41 + index, 1, 1000 + index as u32, 210 + index, 0))
        .collect();
    native.witness(rows);
    let (text, document) = slice_one_views(&native);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"], 600,
        "the run-wide image total stays exact"
    );
    let entries = document["modules"][0]["unbound_use"]["entries"]
        .as_u64()
        .expect("module entries publish");
    let callers = format!(
        "unidentified callers: at least {entries} calls from 600 caller processes not fully identified (exited or never scanned); host pids 1000, 1001, 1002, 1003, 1004 (+595 more; not running now or never scanned)"
    );
    assert!(
        text.lines().any(|candidate| candidate == callers),
        "concise names the oldest pids with the exact more-count:\n{text}"
    );
    let exes = format!(
        "unidentified executables: executable unknown (no exec record) ({entries} calls, host pids 1000, 1001, 1002, 1003, 1004 (+595 more))"
    );
    assert!(
        text.lines().any(|candidate| candidate == exes),
        "concise groups the folded calls with the exact more-count:\n{text}"
    );
}

/// Unidentified callers read as not fully identified (the executable
/// line below may name the program), and the unattributed-use line
/// above uses the same numbers with the same nouns (calls, caller
/// processes).
#[test]
fn unidentified_callers_read_as_not_fully_identified_with_matching_units() {
    let (mut native, _) = NativeScene::new();
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let (text, _) = slice_one_views(&native);
    assert!(
        text.contains("unattributed use: at least 1 call from 1 caller process never bound"),
        "units match: {text}"
    );
    assert!(
        text.contains(
            "unidentified callers: at least 1 call from 1 caller process not fully identified"
        ),
        "no overclaim: {text}"
    );
    assert!(
        !text.contains("never identified"),
        "never identified overstates: {text}"
    );
    assert!(
        !text.contains("entries in 1 witness row"),
        "units mismatch: {text}"
    );
}

/// Slice 1: one tgid, two task cookies — two caller processes.
#[test]
fn one_tgid_two_cookies_counts_two_unidentified_callers() {
    let (mut native, _) = NativeScene::new();
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(42, 1, 9, 220, 0);
    native.witness(vec![first, second]);
    let (text, document) = slice_one_views(&native);
    assert_eq!(document["modules"][0]["unbound_use"]["images"], 2);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        2
    );
    let line = "unidentified callers: at least 2 calls from 2 caller processes not fully identified (exited or never scanned); host pids 9, 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise names both callers:\n{text}"
    );
}

/// Slice 1 twin: a scanned caller binds its row to an edge and
/// counts no unidentified caller.
#[test]
fn a_scanned_caller_binds_and_counts_no_unidentified_caller() {
    let (mut native, _) = NativeScene::new();
    native.scene.source.spawn(9, 900);
    native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 100)
        .unwrap();
    native.scene.project(9, 110);
    native.answer(9, 900, 41);
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.rows, census.bound, census.pending), (1, 1, 0));
    let (text, document) = slice_one_views(&native);
    assert!(document["modules"][0]["unbound_use"].is_null());
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        0
    );
    assert!(
        !text.contains("unidentified callers:"),
        "no unidentified caller reads nothing:\n{text}"
    );
}

/// Slice 1: one task cookie across an exec chain (two exec ids)
/// is one caller process.
#[test]
fn one_cookie_two_exec_ids_counts_one_unidentified_caller() {
    let (mut native, _) = NativeScene::new();
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(41, 2, 9, 220, 0);
    native.witness(vec![first, second]);
    let (text, document) = slice_one_views(&native);
    assert_eq!(document["modules"][0]["unbound_use"]["images"], 1);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        1
    );
    let line = "unidentified callers: at least 2 calls from 1 caller process not fully identified (exited or never scanned); host pids 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "one cookie is one caller:\n{text}"
    );
}

impl NativeScene {
    pub(super) fn execs(&mut self, records: Vec<p11scope_ebpf_common::DiscoveryRecord>) {
        let at = self.stamps.tick();
        let batch = DiscoveryBatch::scripted(self.domain, records, at);
        self.stage(NativeBatch::Lifecycle(batch));
    }
}

/// One staged EXEC record carrying `ticket` and `(dev, ino)`.
fn exec_record(
    ticket: u64,
    tgid: u32,
    hook: u64,
    dev: u64,
    ino: u64,
) -> p11scope_ebpf_common::DiscoveryRecord {
    // SAFETY: DiscoveryRecord contains only integer fields; this
    // is the same fixed EXEC wire shape the producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    record.pid_tgid = (u64::from(tgid) << 32) | u64::from(tgid);
    record.hook_ts_ns = hook;
    record.binding_id = ticket;
    record.pointers[0] = dev;
    record.pointers[1] = ino;
    record
}

fn scene_unbound_exe(native: &NativeScene) -> Vec<UnboundExe> {
    native
        .scene
        .coordinator
        .registry
        .unidentified_pids()
        .iter()
        .map(|pid| pid.exe.clone())
        .collect()
}

/// The EXEC-before-row order: the row's domain-tagged cookie
/// meets the EXEC's ticket in the same domain, and the image
/// keeps the EXEC's `(dev, ino)`.
#[test]
fn exec_before_row_joins_exe_pair_to_the_image() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.execs(vec![exec_record(41, 9, 100, 8, 99)]);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!(exes[0].dev, 8);
    assert_eq!(exes[0].ino, 99);
    assert_eq!(exes[0].resolution, ExeResolution::PathUnknown);
    assert_eq!(exes[0].path, None);
}

/// The row-before-EXEC order (the CALLER_USE map read won the
/// race against the EXEC ring drain): the EXEC backfills the
/// already-staged image.
#[test]
fn row_before_exec_backfills_exe_pair_to_the_image() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    native.execs(vec![exec_record(41, 9, 100, 8, 99)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!((exes[0].dev, exes[0].ino), (8, 99));
    assert_eq!(exes[0].resolution, ExeResolution::PathUnknown);
}

/// Program A calls and then runs B by exec, which keeps the ticket: B did
/// not make the calls, in whichever order the two records arrive.
#[test]
fn an_exec_after_the_call_never_names_its_program() {
    for exec_first in [false, true] {
        let (mut native, _) = NativeScene::new();
        native.scene.coordinator.set_exe_index_dirs(Vec::new());
        let row = native.row(41, 1, 9, 210, 0);
        let exec = exec_record(41, 9, 215, 8, 99);
        if exec_first {
            native.execs(vec![exec]);
            native.witness(vec![row]);
        } else {
            native.witness(vec![row]);
            native.execs(vec![exec]);
        }
        let exes = scene_unbound_exe(&native);
        assert_eq!(exes.len(), 1);
        assert_eq!((exes[0].dev, exes[0].ino), (0, 0), "exec first: {exec_first}");
        assert_eq!(exes[0].resolution, ExeResolution::NoExecRecord);
    }
}

/// Late EXEC past the retention window (R2 twin sr-F1): an image
/// that folded out of the run-wide retained set before its EXEC
/// arrived still resolves in the per-module detail and in JSON —
/// only the run-wide aggregate keeps the honest unknown.
#[test]
fn exec_backfill_past_the_retention_window_resolves_module_and_json_verdicts() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    let rows: Vec<_> = (0..600)
        .map(|index| native.row(41 + index, 1, 1000 + index as u32, 210 + index, 0))
        .collect();
    native.witness(rows);
    assert!(
        !native
            .scene
            .coordinator
            .registry()
            .has_unbound_image(DomainCookie::scripted(native.domain, 41)),
        "cookie 41 folded out of the retained set"
    );
    native.execs(vec![exec_record(41, 1000, 100, 8, 99)]);
    let (text, document) = slice_one_views(&native);
    let executables = document["modules"][0]["unbound_use"]["executables"]
        .as_array()
        .expect("module executables publish");
    let joined = executables
        .iter()
        .find(|exe| exe["pid_host"] == 1000)
        .expect("the folded pid keeps its module row");
    assert_eq!(
        joined["resolution"], "path_unknown",
        "the module verdict joins the late EXEC: {joined}"
    );
    assert_eq!(joined["ino"], 99);
    assert!(
        text.lines()
            .any(|line| line.starts_with("unidentified callers:")),
        "the run-wide line still renders:\n{text}"
    );
}

/// The join is the exact typed pair: another ticket, another
/// domain, or a zero (unavailable) ticket never joins — even
/// when the pid matches. Never a bare-PID join.
#[test]
fn exe_join_needs_the_same_domain_and_ticket() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.execs(vec![
        exec_record(41, 9, 100, 8, 99),
        exec_record(0, 9, 100, 8, 1000),
    ]);
    native.witness(vec![native.row(42, 1, 9, 210, 0)]);
    let other = NativeDomainId::mint();
    let endpoint = native.scene.delta.endpoints[0];
    let foreign = WitnessRow::scripted(other, 41, 1, endpoint.object, endpoint.id, 9, 210);
    // The full read/drain/read/commit protocol per domain: the
    // trailing empty read closes the horizons so the row decides.
    native.stage(native.stamps.read(other, vec![foreign]));
    native.stage(native.stamps.drain(other));
    native.stage(native.stamps.read(other, Vec::new()));
    native.scene.coordinator.commit_batch(false).unwrap();
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 2);
    for exe in &exes {
        assert_eq!(
            (exe.dev, exe.ino, exe.path.clone(), exe.resolution),
            (0, 0, None, ExeResolution::NoExecRecord),
            "unjoined images stay provisionally unjoined: {exe:?}"
        );
    }
}

/// A joined `(0, 0)` pair means the kernel read failed: the
/// image reads unavailable, never missing (the EXEC arrived —
/// loss accounting must not claim it).
#[test]
fn zero_exe_pair_reads_unavailable_not_missing() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.execs(vec![exec_record(41, 9, 100, 0, 0)]);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!(
        (exes[0].dev, exes[0].ino, exes[0].resolution),
        (0, 0, ExeResolution::ExeUnavailable)
    );
}

/// A re-exec keeps its ticket: the latest EXEC wins the pair.
#[test]
fn reexec_keeps_latest_exe_pair() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.execs(vec![
        exec_record(41, 9, 100, 8, 99),
        exec_record(41, 9, 150, 8, 1000),
    ]);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!((exes[0].dev, exes[0].ino), (8, 1000));
}

/// Lifecycle loss flips the domain's still-unjoined images to
/// `exec_record_lost`; joined pairs are unaffected.
#[test]
fn lifecycle_loss_flips_unjoined_images_to_exec_lost() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.execs(vec![exec_record(41, 9, 100, 8, 99)]);
    native.witness(vec![
        native.row(41, 1, 9, 210, 0),
        native.row(42, 1, 10, 220, 0),
    ]);
    let at = native.stamps.tick();
    let mut lost = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    lost.failure = Some("scripted lifecycle loss".into());
    native.stage(NativeBatch::Lifecycle(lost));
    let pids = native.scene.coordinator.registry.unidentified_pids();
    assert_eq!(pids.len(), 2);
    let by_pid: std::collections::HashMap<u32, _> =
        pids.iter().map(|pid| (pid.pid_host, pid)).collect();
    assert_eq!(
        (by_pid[&9].exe.dev, by_pid[&9].exe.ino),
        (8, 99),
        "the joined image keeps its pair"
    );
    assert_eq!(
        by_pid[&10].exe,
        UnboundExe {
            dev: 0,
            ino: 0,
            path: None,
            resolution: ExeResolution::ExecRecordLost,
            identity_candidates: Vec::new(),
        }
    );
}

/// Discovery ring loss observed on a witness read flips the
/// domain's unjoined images too: a lost ring record may be the
/// image's EXEC.
#[test]
fn discovery_ring_loss_flips_unjoined_images_to_exec_lost() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.health.discovery_counters = Some([1, 0, 0, 0, 0]);
    batch.health_read_ns = at;
    batch.rows_anchor_ns = at + 1;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    let pids = native.scene.coordinator.registry.unidentified_pids();
    assert_eq!(pids.len(), 1);
    assert_eq!(pids[0].exe.resolution, ExeResolution::ExecRecordLost);
}

/// The EXEC stash is bounded: past the cap, records shed, the
/// shed counts, and the domain latches loss (the shed record
/// may be the image's EXEC).
#[test]
fn exec_stash_saturation_sheds_and_counts() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.scene.coordinator.set_exec_stash_cap(2);
    native.execs(vec![
        exec_record(41, 9, 100, 8, 99),
        exec_record(42, 10, 100, 8, 100),
        exec_record(43, 11, 100, 8, 101),
    ]);
    assert_eq!(native.scene.coordinator.exec_exe_shed(), 1);
    native.witness(vec![native.row(43, 1, 11, 210, 0)]);
    let pids = native.scene.coordinator.registry.unidentified_pids();
    assert_eq!(pids.len(), 1);
    assert_eq!(pids[0].exe.resolution, ExeResolution::ExecRecordLost);
}

/// A departed EXEC stash pruned after the grace was real evidence
/// the observer discarded: a late row for that image reads
/// `exec_record_lost`, never the false claim that no record existed.
#[test]
fn pruned_exec_record_reads_lost_not_missing() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    let at = native.stamps.tick();
    native.execs(vec![exec_record(41, 9, at, 8, 99)]);
    assert_eq!(native.scene.coordinator.exec_exe_len_for_test(), 1);
    // Observe the exit first: the grace starts there, never at the
    // (possibly old) EXEC instant.
    native.scene.coordinator.prune_departed_native_state(at + 1);
    assert_eq!(native.scene.coordinator.exec_exe_len_for_test(), 1);
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 1 + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.exec_exe_len_for_test(), 0);
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 1);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!(
        exes[0].resolution,
        ExeResolution::ExecRecordLost,
        "a pruned record is named lost, never missing"
    );
}

/// Past the pruned-EXEC tombstone bound the distinction cannot stay
/// exact: the domain latches EXEC loss and the overflow is counted,
/// so an unjoined image still reads lost rather than missing.
#[test]
fn pruned_exec_tombstone_overflow_latches_domain_loss_and_counts() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.scene.coordinator.set_exec_pruned_cap_for_test(1);
    let at = native.stamps.tick();
    native.execs(vec![
        exec_record(41, 9, at, 8, 99),
        exec_record(42, 10, at, 8, 100),
    ]);
    native.scene.coordinator.prune_departed_native_state(at + 1);
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 1 + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 1);
    assert_eq!(native.scene.coordinator.exec_pruned_overflow_for_test(), 1);
    native.witness(vec![native.row(42, 1, 10, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!(exes[0].resolution, ExeResolution::ExecRecordLost);
}

/// A completed witness sweep proves no older row is still in flight:
/// EXEC tombstones then expire, so a steady churn cannot fill the
/// bound and latch EXEC loss. A row pending at the sweep keeps its
/// tombstone until it decides.
#[test]
fn completed_sweep_expires_pruned_exec_tombstones() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    let at = native.stamps.tick();
    native.execs(vec![exec_record(41, 9, at, 8, 99)]);
    native.scene.coordinator.prune_departed_native_state(at + 1);
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 1 + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 1);
    // The sweep must begin after the prune (its health read dates
    // it): only tombstones pruned before the sweep began expire.
    let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, Vec::new()) else {
        unreachable!()
    };
    batch.sweep_completed = true;
    batch.sweep_gaps = false;
    batch.health_read_ns = at + 1 + EXEC_STATE_GRACE_NS + 1_000;
    batch.rows_anchor_ns = batch.health_read_ns;
    batch.rows_read_ns = batch.health_read_ns;
    batch.counts_read_ns = batch.health_read_ns;
    native.stage(NativeBatch::Witness(batch));
    assert_eq!(
        native.scene.coordinator.exec_pruned_for_test(),
        0,
        "a completed sweep expires the tombstone"
    );
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!(
        exes[0].resolution,
        ExeResolution::NoExecRecord,
        "after the sweep the image has no record at all, not a lost one"
    );
}

/// Item 3: a sweep that completed WITH gaps proves nothing about
/// the rows it skipped, so it must not expire EXEC tombstones: a
/// late row for a pruned image still reads `exec_record_lost`.
#[test]
fn sweep_with_gaps_keeps_pruned_exec_tombstones() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    let at = native.stamps.tick();
    native.execs(vec![exec_record(41, 9, at, 8, 99)]);
    native.scene.coordinator.prune_departed_native_state(at + 1);
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 1 + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 1);
    let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, Vec::new()) else {
        unreachable!()
    };
    batch.sweep_completed = true;
    batch.sweep_gaps = true;
    native.stage(NativeBatch::Witness(batch));
    assert_eq!(
        native.scene.coordinator.exec_pruned_for_test(),
        1,
        "a gappy sweep expires no tombstone"
    );
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 1);
    assert_eq!(
        exes[0].resolution,
        ExeResolution::ExecRecordLost,
        "the kept tombstone still names the pruned record lost"
    );
}

/// Item 3: a completed gap-free sweep only proves that no row older
/// than its beginning is still in flight, so only tombstones pruned
/// before the sweep began expire; a tombstone pruned after the
/// sweep began stays until a later sweep proves it.
#[test]
fn sweep_expires_only_tombstones_pruned_before_it_began() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    // Production always begins coverage at startup; the sweep's
    // beginning latches there.
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let at = native.stamps.tick();
    native.execs(vec![exec_record(41, 9, at, 8, 99)]);
    native.scene.coordinator.prune_departed_native_state(at + 1);
    let pruned_old = at + 1 + EXEC_STATE_GRACE_NS;
    native
        .scene
        .coordinator
        .prune_departed_native_state(pruned_old);
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 1);
    // The sweep begins after the old prune ...
    let NativeBatch::Witness(mut first) = native.stamps.read(native.domain, Vec::new()) else {
        unreachable!()
    };
    first.sweep_completed = false;
    first.health_read_ns = pruned_old + 1_000;
    first.rows_anchor_ns = first.health_read_ns;
    first.rows_read_ns = first.health_read_ns;
    first.counts_read_ns = first.health_read_ns;
    native.stage(NativeBatch::Witness(first));
    // ... and the young prune lands after the sweep began.
    native.execs(vec![exec_record(42, 10, pruned_old + 2_000, 8, 100)]);
    native
        .scene
        .coordinator
        .prune_departed_native_state(pruned_old + 3_000);
    native
        .scene
        .coordinator
        .prune_departed_native_state(pruned_old + 3_000 + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 2);
    let NativeBatch::Witness(mut done) = native.stamps.read(native.domain, Vec::new()) else {
        unreachable!()
    };
    done.sweep_completed = true;
    done.sweep_gaps = false;
    native.stage(NativeBatch::Witness(done));
    assert_eq!(
        native.scene.coordinator.exec_pruned_for_test(),
        1,
        "only the tombstone pruned before the sweep began expires"
    );
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    native.witness(vec![native.row(42, 1, 10, 220, 0)]);
    let exes = scene_unbound_exe(&native);
    assert_eq!(exes.len(), 2);
    // The young tombstone still names its record lost; the expired
    // image has no record at all. (A lost record names no
    // identity: the prune discarded it with the stash.)
    assert_eq!(
        exes.iter()
            .filter(|exe| exe.resolution == ExeResolution::ExecRecordLost)
            .count(),
        1,
        "the young tombstone still names its record lost"
    );
    assert_eq!(
        exes.iter()
            .filter(|exe| exe.resolution == ExeResolution::NoExecRecord)
            .count(),
        1,
        "the expired image has no record at all"
    );
}

/// A finished domain produces no more evidence: both departed
/// tombstone maps and the EXEC-loss latch are dropped.
#[test]
fn finishing_a_domain_drops_its_departed_tombstones() {
    let (mut native, _caller) = NativeScene::new();
    let cookie = DomainCookie::scripted(native.domain, 41);
    native.scene.coordinator.exec_stash.exec_pruned.insert(cookie, 1_000);
    native
        .scene
        .coordinator
        .exec_stash.exec_loss_domains
        .insert(native.domain);
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        PairKey {
            image: cookie,
            exec: 1,
            object: 0,
        },
        PrunedPairBase {
            base: 5,
            base_since: 100,
            pruned_since: 100,
            pid: 7,
            owner_start: None,
        },
    );
    native.scene.coordinator.folded_pairs.pair_folded.insert(
        PairKey {
            image: cookie,
            exec: 1,
            object: 1,
        },
        FoldedPair {
            caller: None,
            pid: 7,
            owner_start: None,
            folded_since: 100,
            base: 3,
        },
    );
    native.stage(NativeBatch::Finish {
        domain: native.domain,
    });
    assert_eq!(native.scene.coordinator.exec_pruned_for_test(), 0);
    assert_eq!(
        native.scene.coordinator.exec_loss_domains_for_test(),
        0,
        "the finished domain's latch is gone"
    );
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "the finished domain's pair tombstones are gone"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_folded.len(),
        0,
        "the finished domain's folded pairs are gone"
    );
}

/// Past the pruned-pair tombstone bound the row leaves the map into
/// the exact class aggregate and the overflow counts it once: no
/// base is forgotten silently and `pair_targets` stays bounded.
#[test]
fn dropped_pair_tombstone_overflow_folds_rows_and_counts_once() {
    let (mut native, _caller) = NativeScene::new();
    native.scene.coordinator.set_pair_prune_cap_for_test(1);
    let keys = [
        PairKey {
            image: DomainCookie::scripted(native.domain, 41),
            exec: 1,
            object: 0,
        },
        PairKey {
            image: DomainCookie::scripted(native.domain, 42),
            exec: 1,
            object: 0,
        },
    ];
    for (index, key) in keys.iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            *key,
            PairTarget::Dropped {
                base: 10 + index as u64,
                base_since: 1_000,
                pid: 7,
                owner_start: None,
            },
        );
    }
    native
        .scene
        .coordinator
        .prune_departed_native_state(1_000 + EXEC_STATE_GRACE_NS);
    assert!(
        native.scene.coordinator.pairs.pair_targets.is_empty(),
        "every due dropped row leaves the map at the bound"
    );
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the bounded exact tombstone is full"
    );
    assert_eq!(native.scene.coordinator.pair_prune_overflow_for_test(), 1);
    assert_eq!(
        native.scene.coordinator.pruned_pair_totals(),
        (2, 21),
        "the fold keeps every base exactly once"
    );
    // A later pass has no due row left: the overflow is not
    // re-counted and the aggregate does not move.
    native
        .scene
        .coordinator
        .prune_departed_native_state(1_000 + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.pair_prune_overflow_for_test(), 1);
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (2, 21));
}

/// Churn bound (v080-rss-churn-bound twin G4): pair tombstones
/// must drain by age every pass, not only at domain stop. Past
/// the tombstone keep window the exact per-pair base leaves the
/// map into the exact class aggregate it already joined at prune
/// time, and the prune overflow counts the fold once — so the
/// map stays flat under churn while totals stay exact.
#[test]
fn pair_tombstones_expire_past_the_revival_window_into_exact_totals() {
    let (mut native, _caller) = NativeScene::new();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    // Pid 9 is never spawned: the task is gone, so the age drain
    // still expires its tombstone.
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 5,
            base_since: 1_000,
            pid: 9,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(1_000 + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the pruned base keeps its exact revival tombstone first"
    );
    assert_eq!(
        native.scene.coordinator.pruned_pair_totals(),
        (1, 5),
        "the base joins the exact aggregate at prune time"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(1_000 + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "the tombstone drains by age instead of living until domain stop"
    );
    assert_eq!(
        native.scene.coordinator.pruned_pair_totals(),
        (1, 5),
        "expiry keeps the counted aggregate, never the per-pair row"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        1,
        "the age fold counts exactly once, like a bound fold"
    );
}

/// A pruned dropped pair that revives, re-drops and is pruned again
/// moves its exact base between the live map and the aggregate: the
/// base is counted once, never zero times or twice, and the
/// published totals always match the live state.
#[test]
fn revived_redropped_pair_base_stays_exact_across_prunes() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 5,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (1, 5));
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    // A late row revives the pruned pair: its base returns to the
    // live target and leaves the aggregate (no double count).
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    assert_eq!(
        native.scene.coordinator.pruned_pair_totals(),
        (0, 0),
        "revival moves the base back out of the aggregate"
    );
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Pending { base: 5, .. })
        ),
        "the revival rebases past the exact pruned base"
    );
    // The revived target is dropped again without a newer count and
    // re-pruned: the same base lands in the aggregate exactly once.
    let _ = native
        .scene
        .coordinator
        .drop_pair_count(&row, DiagnosticReason::NotAdmitted);
    assert!(matches!(
        native.scene.coordinator.pairs.pair_targets.get(&key),
        Some(PairTarget::Dropped { base: 5, .. })
    ));
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 1);
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (1, 5));
    assert_eq!(native.scene.coordinator.pair_prune_overflow_for_test(), 0);
}
