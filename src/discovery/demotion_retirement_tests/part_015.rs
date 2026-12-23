
/// What the kernel's records say after the last reading of a capture.
#[derive(Clone, Copy, PartialEq)]
enum LastRecords {
    NoExec,
    /// An exec of the process between the last added and the last reading.
    Exec,
    /// An exec of another process in that time.
    ExecOfAnother,
    Lost,
    /// The time was up before they were read.
    NotRead,
}

fn exec_of(pid: u32, at_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
    // SAFETY: a record of integer fields only.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = at_ns;
    record.binding_id = if pid == 7 { 41 } else { 42 };
    record
}

/// A process that ended shortly before the end of the requested time: the
/// coordinator has stopped, no pass has yet called the process ended, and the
/// last reading still brings its calls.
fn ended_before_the_last_reading(
    mut scene: Cnt1Steady,
    custody: ScopeCustody,
    records: LastRecords,
) -> Cnt1Steady {
    let exec_at = scene.native.stamps.tick();
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.stop();
    scene.drain();
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    pid_tail_read(&mut scene, 2002, custody);
    assert!(
        scene.native.scene.coordinator.last_calls_wait(),
        "the calls wait for the records behind the reading"
    );
    let execs = match records {
        LastRecords::Exec => vec![exec_of(7, exec_at)],
        LastRecords::ExecOfAnother => vec![exec_of(8, exec_at)],
        _ => Vec::new(),
    };
    if records != LastRecords::NotRead {
        let mut batch =
            DiscoveryBatch::scripted(scene.native.domain, execs, scene.native.stamps.tick());
        if records == LastRecords::Lost {
            batch.failure = Some("a record was lost".into());
        }
        scene.native.stage(NativeBatch::Lifecycle(batch));
        assert!(!scene.native.scene.coordinator.last_calls_wait());
    }
    let at = scene.native.stamps.tick();
    scene.native.scene.coordinator.end_capture_coverage(at);
    scene.drain();
    scene.commit();
    scene
}

fn assert_the_last_calls_are_counted(scene: &Cnt1Steady) {
    let gaps = scene.owner_unproven_gaps();
    assert_eq!(scene.edge_count(), 2002, "gaps: {gaps:?}");
    assert!(gaps.is_empty(), "{gaps:?}");
}

#[test]
fn the_last_calls_of_a_process_that_ended_just_before_the_end_are_counted() {
    for records in [LastRecords::NoExec, LastRecords::ExecOfAnother] {
        assert_the_last_calls_are_counted(&ended_before_the_last_reading(
            capture_tail_scene(CaptureScopeCoverage::System),
            ScopeCustody::System,
            records,
        ));
    }
}

#[test]
fn the_last_calls_of_the_one_watched_process_are_counted_when_it_ended_just_before_the_end() {
    let scene = pid_tail_scene();
    let custody = original_exit_custody(&scene);
    assert_the_last_calls_are_counted(&ended_before_the_last_reading(
        scene,
        custody,
        LastRecords::NoExec,
    ));
}

#[test]
fn the_last_calls_are_withheld_with_their_number_and_reason_when_the_records_do_not_prove_them() {
    for (records, why) in [
        (LastRecords::Exec, "ran another program"),
        (LastRecords::Lost, "records of the kernel were lost"),
        (LastRecords::NotRead, "when the counting had ended"),
    ] {
        let scene = ended_before_the_last_reading(
            capture_tail_scene(CaptureScopeCoverage::System),
            ScopeCustody::System,
            records,
        );
        assert_eq!(scene.edge_count(), 1894, "{why}");
        let gaps = scene.owner_unproven_gaps();
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(
            gaps[0].contains("(1894, 2002] (108 unattributed calls)") && gaps[0].contains(why),
            "{gaps:?}"
        );
    }
}

/// Every counted row says through when its count is complete: the start of the
/// last reading for a row whose calls were all added, also for one that was
/// quiet, and the last added reading for one with calls that were withheld.
#[test]
fn a_counted_row_says_through_when_its_calls_were_counted() {
    let until = |scene: &Cnt1Steady| {
        let coordinator = &scene.native.scene.coordinator;
        let ended = coordinator.counting_ended_ns().expect("the counting ended");
        let edge = coordinator
            .registry()
            .edges_of(scene.caller)
            .next()
            .unwrap();
        (coordinator.registry().counted_until_ns(edge).unwrap(), ended)
    };
    let end = |scene: &mut Cnt1Steady| {
        let at = scene.native.stamps.tick();
        scene.native.scene.coordinator.end_capture_coverage(at);
        scene.drain();
        scene.commit();
    };
    for last_count in [2002, 1894] {
        let mut scene = capture_tail_scene(CaptureScopeCoverage::System);
        let before = scene.native.stamps.tick();
        pid_tail_read(&mut scene, last_count, ScopeCustody::System);
        end(&mut scene);
        assert_eq!(scene.edge_count(), last_count);
        let (until, ended) = until(&scene);
        assert!(
            before < until && until < ended,
            "{last_count}: {before} < {until} < {ended}"
        );
    }
    let scene = capture_tail_scene(CaptureScopeCoverage::System);
    let added_before = scene.native.stamps.tick();
    let scene =
        ended_before_the_last_reading(scene, ScopeCustody::System, LastRecords::Exec);
    assert_eq!(scene.edge_count(), 1894);
    let (until, _) = until(&scene);
    assert!(until <= added_before, "{until} is after {added_before}");
}
