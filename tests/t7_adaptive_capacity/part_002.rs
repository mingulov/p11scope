
// Box 5 RED (A-F5): publication cannot strand omission history behind positives.
#[test]
fn export_preserves_omission_history_a_f5() {
    let mut session = ExportSession::new();
    session.append(ExportKind::PositiveEvidence, 32);
    session.append(ExportKind::OmissionHistory, 16);
    session.cutoff_producers(0).expect("cutoff");
    let preview = session.pending_batch();
    session
        .include_final_snapshot(&FinalSnapshot::compute(&preview))
        .expect("snapshot");
    let batch = session.stage_batch().expect("staged");
    assert_eq!(batch.len(), 2, "no subset staging strands omission history");
    assert!(
        batch
            .iter()
            .any(|record| record.kind == ExportKind::OmissionHistory)
    );
    // A partial ack that would strand the omission record is refused.
    let partial = DurableAck {
        through_id: batch[0].id,
        checksum: export_checksum(&batch[..1]),
    };
    assert!(session.commit_ack(&partial).is_err());
    let full = DurableAck {
        through_id: batch[1].id,
        checksum: export_checksum(&batch),
    };
    assert_eq!(session.commit_ack(&full), Ok(2));
}

/// Scripted durable sink: fail, truncate or strand writes on demand.
struct ScriptedSink {
    script: std::collections::VecDeque<ScriptedAction>,
    disk: DiskBudget,
    staged_bytes: u64,
}

#[derive(Clone, Copy)]
enum ScriptedAction {
    FailWrite,
    PartialWrite(u64),
    FillDisk,
    Ok,
}

impl ScriptedSink {
    fn new(script: Vec<ScriptedAction>, disk_bytes: u64) -> Self {
        Self {
            script: script.into(),
            disk: DiskBudget::new(disk_bytes).expect("sink disk"),
            staged_bytes: 0,
        }
    }
}

impl DurableSink for ScriptedSink {
    fn stage(&mut self, records: &[ExportRecord]) -> Result<StagedExport, SinkError> {
        let total: u64 = records.iter().map(|record| record.bytes).sum();
        match self.script.pop_front().unwrap_or(ScriptedAction::Ok) {
            ScriptedAction::FailWrite => {
                return Err(SinkError::WriteFailed {
                    written_bytes: 0,
                    total_bytes: total,
                });
            }
            ScriptedAction::PartialWrite(written) => {
                let written = written.min(total);
                return Err(SinkError::WriteFailed {
                    written_bytes: written,
                    total_bytes: total,
                });
            }
            ScriptedAction::FillDisk => {
                let _ = self.disk.acquire(self.disk.available());
            }
            ScriptedAction::Ok => {}
        }
        if total > self.disk.available() {
            return Err(SinkError::SinkFull {
                needed_bytes: total,
                available_bytes: self.disk.available(),
            });
        }
        self.staged_bytes = total;
        Ok(StagedExport {
            through_id: records.last().map(|record| record.id).unwrap_or(0),
            checksum: export_checksum(records),
            bytes: total,
        })
    }

    fn commit(
        &mut self,
        staged: StagedExport,
        readback_checksum: u64,
    ) -> Result<DurableAck, SinkError> {
        if readback_checksum != staged.checksum {
            return Err(SinkError::ReadbackMismatch {
                expected: staged.checksum,
                actual: readback_checksum,
            });
        }
        self.disk
            .acquire(staged.bytes)
            .map_err(|_| SinkError::SinkFull {
                needed_bytes: staged.bytes,
                available_bytes: self.disk.available(),
            })?;
        Ok(DurableAck {
            through_id: staged.through_id,
            checksum: staged.checksum,
        })
    }
}

fn ready_session() -> (ExportSession, Vec<ExportRecord>) {
    let mut session = ExportSession::new();
    session.append(ExportKind::PositiveEvidence, 100);
    session.append(ExportKind::CounterSnapshot, 200);
    session.cutoff_producers(0).expect("cutoff");
    let preview = session.pending_batch();
    session
        .include_final_snapshot(&FinalSnapshot::compute(&preview))
        .expect("snapshot");
    let batch = session.stage_batch().expect("staged");
    (session, batch)
}

// Box 5 RED: sink failure, partial write and full sink keep pending stable.
#[test]
fn export_survives_sink_failure_partial_write_and_full_sink() {
    let (mut session, batch) = ready_session();
    let mut failing = ScriptedSink::new(vec![ScriptedAction::FailWrite], 1 << 20);
    let err = failing.stage(&batch).unwrap_err();
    assert_eq!(
        err,
        SinkError::WriteFailed {
            written_bytes: 0,
            total_bytes: 300
        }
    );
    let mut partial = ScriptedSink::new(vec![ScriptedAction::PartialWrite(100)], 1 << 20);
    let err = partial.stage(&batch).unwrap_err();
    assert_eq!(
        err,
        SinkError::WriteFailed {
            written_bytes: 100,
            total_bytes: 300
        }
    );
    let mut full = ScriptedSink::new(vec![ScriptedAction::FillDisk], 300);
    let err = full.stage(&batch).unwrap_err();
    assert!(matches!(err, SinkError::SinkFull { .. }), "{err:?}");
    assert_eq!(session.pending_count(), 2, "failed stages strand nothing");
    assert_eq!(session.stage_batch().expect("re-stage").len(), 2);
    let mut healthy = ScriptedSink::new(vec![ScriptedAction::Ok], 1 << 20);
    let staged = healthy.stage(&batch).expect("staged");
    let ack = healthy
        .commit(staged, export_checksum(&batch))
        .expect("committed");
    assert_eq!(session.commit_ack(&ack), Ok(2));
}

// Box 5 RED: crash between stage and commit replays the same stable IDs.
#[test]
fn export_crash_between_stage_and_commit_replays_without_duplication() {
    let (mut session, batch) = ready_session();
    let mut sink = ScriptedSink::new(vec![ScriptedAction::Ok], 1 << 20);
    let staged = sink.stage(&batch).expect("staged");
    let _ = staged;
    assert_eq!(session.pending_count(), 2, "crash strands no record");
    assert_eq!(session.acked_through(), None);
    let replayed = session.stage_batch().expect("re-stage after crash");
    assert_eq!(replayed, batch, "stable IDs survive the crash");
    let staged = sink.stage(&replayed).expect("staged again");
    let ack = sink
        .commit(staged, export_checksum(&replayed))
        .expect("committed");
    session.commit_ack(&ack).expect("acked");
    let report = session.replay_report(&[(0, 0), (1, 0), (1, 0), (7, 0)]);
    assert_eq!(report.duplicates, 3);
    assert_eq!(report.unaccounted, 1);
}

// Box 6: ordinary preflight math for the controller-owned live cells. Link,
// FD, payload and segment budgets are pure arithmetic the controller
// compares against the live host envelope before running privileged cells.
#[test]
fn capacity_preflight_budgets_for_t7_live_cells() {
    use p11scope::capacity::{AttachCost, InventoryBudget};
    for (n, links, payload) in [
        (576u64, 578u64, 4608u64),
        (1024, 1026, 8192),
        (4097, 4099, 32776),
        (6530, 6532, 52240),
        (8192, 8194, 65536),
    ] {
        let cost = AttachCost::for_endpoints(n);
        assert_eq!(cost.links, n);
        assert_eq!(cost.program_loads, 2);
        assert_eq!(cost.teardown_steps, 2 * n);
        assert!(!cost.map_value_sharing_removes_link_cost);
        assert_eq!(cost.links + 2, links, "N entry plus 2 lifecycle links");
        assert_eq!(2 * cost.links, 2 * n, "paired Detailed probes");
        let budget = InventoryBudget::new(n, 8 * n).expect("8N inventory payload");
        assert_eq!(budget.payload_bytes(), payload);
    }
    // Segmented growth to the 6530 union: three full 2112 segments plus a
    // 194 tail under one outer directory.
    let spec = SegmentSpec {
        kind: InnerMapKind::PerCpuArray,
        key_bytes: 4,
        value_bytes: 296,
        max_entries: 2112,
    };
    let mut directory = SegmentDirectory::new(4).expect("directory");
    for len in [2112, 2112, 2112, 194] {
        directory.append(spec, len).expect("segment");
    }
    assert_eq!(directory.total_endpoints(), 6530);
    let at_64 = directory.cost(64);
    assert_eq!(at_64.fds, 5, "one outer plus one FD per inner map");
    assert_eq!(
        (at_64.inner_creations, at_64.outer_publications),
        (4, 4),
        "four inners created and published for the 6530 union"
    );
    assert_eq!(at_64.per_cpu_payload_bytes, 6530 * 296 * 64);
    assert_eq!(at_64.link_pairs, 6530);
    assert_eq!(directory.cost(12).per_cpu_payload_bytes, 6530 * 296 * 12);
}

// Box 6 (L-T7-5): the 8192 boundary cell refuses out-of-envelope runs with
// an explicit FD-naming verdict instead of an ambiguous coverage failure.
#[test]
fn boundary_cell_preflight_refuses_out_of_envelope_with_fd_verdict() {
    use p11scope::capacity::{
        T7_ENVELOPE_RESERVE_FDS, t7_boundary_preflight, t7_is_envelope_exhaustion,
    };
    // Fits: the 8192 boundary under a generous host limit proceeds.
    let fit = t7_boundary_preflight(8192, 1 << 20, 64).expect("fits");
    assert_eq!(fit.endpoints, 8192);
    assert_eq!(fit.required_links, 8194, "N entry plus 2 lifecycle links");
    assert_eq!(
        fit.required_fds,
        8194 + T7_ENVELOPE_RESERVE_FDS,
        "one FD per link lower bound plus the maps/evidence reserve"
    );
    // Refuses: the same cell under a tight limit names FDs and the limit.
    let err = t7_boundary_preflight(8192, 4096, 64).unwrap_err();
    for token in ["8192", "FD", "RLIMIT_NOFILE", "4096"] {
        assert!(err.contains(token), "refusal names the envelope: {err}");
    }
    // Failure classification: FD-exhaustion signatures route to the refusal
    // verdict; genuine coverage bugs still fail the cell.
    assert!(t7_is_envelope_exhaustion(
        "attach failed: Too many open files (os error 24)"
    ));
    assert!(t7_is_envelope_exhaustion("bpf link create: EMFILE"));
    assert!(t7_is_envelope_exhaustion("map update: ENFILE"));
    assert!(!t7_is_envelope_exhaustion(
        "Inventory USAGE[3] did not latch its first call"
    ));
    assert!(!t7_is_envelope_exhaustion("incomplete Inventory link set"));
}

// Box 7: peak, current and retained are measured as separate dimensions.
#[test]
fn envelope_report_measures_peak_current_retained_separately() {
    use p11scope::capacity::EnvelopeReport;
    let mut ram = RamBudget::new(1 << 20).expect("ram");
    let mut history = HistoryBudget::new(1 << 20).expect("history");
    let mut disk = DiskBudget::new(1 << 20).expect("disk");
    ram.acquire(900).expect("ram");
    ram.release(800);
    history.acquire_records(500).expect("history");
    history.release_records(400);
    disk.acquire(300).expect("disk");
    let report = EnvelopeReport::capture(&ram, &history, &disk, 100, 50, 300);
    let rendered = report.render();
    for line in [
        "ram current=100 peak=900 retained=100",
        "history current=100 peak=500 retained=50",
        "disk current=300 peak=300 retained=300",
    ] {
        assert!(
            rendered.contains(line),
            "report renders {line}:\n{rendered}"
        );
    }
}
