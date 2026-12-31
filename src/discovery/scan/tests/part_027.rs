
impl CopyUpScriptIo {
    fn scripted(verdicts: Vec<WitnessVerdict>, candidates: Vec<std::path::PathBuf>) -> Self {
        Self {
            verdicts: verdicts.into(),
            outcomes: std::collections::VecDeque::new(),
            prove_calls: 0,
            witness_used: 0,
            witness_max: 8,
            candidates,
            candidates_err: None,
            opens: std::collections::BTreeMap::new(),
            opened: Vec::new(),
            held: MappedFile {
                identity: scopekit_identity::file::keys::StatFileId::from_word(9, 9, None),
                fs_magic: None,
            },
        }
    }

    fn serve(&mut self, candidate: &std::path::Path, file: std::fs::File) {
        self.opens.insert(candidate.to_path_buf(), file);
    }

    /// Fail the next lower-candidates enumeration with `error`
    /// (a mount-table read failure, never "no candidates").
    fn fail_candidates(&mut self, error: String) {
        self.candidates_err = Some(error);
    }

    fn exhaust(&mut self) {
        self.witness_used = self.witness_max;
    }

    fn script_outcome(&mut self, outcome: WitnessOutcome) {
        self.outcomes.push_back(outcome);
    }
}

impl ScanIo for CopyUpScriptIo {
    type Memory = std::fs::File;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn std::io::Read>> {
        panic!("the join never opens maps")
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory> {
        panic!("the join never opens memory")
    }

    fn final_generation(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        panic!("the join never checks the final generation")
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        _: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        panic!("the join never reads range identity")
    }

    fn prove_original_file(
        &mut self,
        _: &ProcessView,
        _: &std::fs::File,
        _: &MappedFile,
        _: ObjectKey,
        _: (u64, u64),
        _: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        if self.witness_used >= self.witness_max {
            return WitnessVerdict::Failed(WitnessFailure::BudgetExhausted);
        }
        self.prove_calls += 1;
        self.witness_used += 1;
        self.verdicts
            .pop_front()
            .expect("scripted witness queried past its script")
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &std::fs::File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        // Scripted diagnosed outcomes serve queries past the
        // scripted verdicts (a missing verdict past them is a
        // harness bug, not a witness query).
        if self.verdicts.is_empty()
            && let Some(outcome) = self.outcomes.pop_front()
        {
            if self.witness_used >= self.witness_max {
                return WitnessOutcome {
                    verdict: WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
                    diagnosis: None,
                };
            }
            self.prove_calls += 1;
            self.witness_used += 1;
            return outcome;
        }
        WitnessOutcome {
            verdict: self.prove_original_file(view, file, held, key, range, budget),
            diagnosis: None,
        }
    }

    fn held_identity(&mut self, _: &std::fs::File) -> Option<MappedFile> {
        Some(self.held)
    }

    fn lower_candidates(
        &mut self,
        _: &ProcessView,
        _: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        if let Some(error) = &self.candidates_err {
            return Err(error.clone());
        }
        Ok(self.candidates.clone())
    }

    fn open_lower_candidate(
        &mut self,
        _: &ProcessView,
        candidate: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        self.opened.push(candidate.to_path_buf());
        self.opens
            .get(candidate)
            .and_then(|file| file.try_clone().ok())
            .ok_or_else(|| format!("cannot open lower candidate {}", candidate.display()))
    }
}

fn copyup_script_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 42,
        },
        inode: 7,
    }
}

fn run_copyup_join(io: &mut CopyUpScriptIo, merged: &Path) -> Result<CopyUpJoin, String> {
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(1), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: scopekit_identity::file::keys::StatFileId::from_word(42, 7, None),
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    witness_join_with_copyup(
        io,
        &view,
        &file,
        &held,
        copyup_script_key(),
        (0x1000, 0x2000),
        merged,
        &mut budget,
    )
}

#[test]
fn copyup_fallback_first_same_file_wins() {
    let dir = tempfile::tempdir().unwrap();
    let lower0 = dir.path().join("lower0.so");
    let lower1 = dir.path().join("lower1.so");
    std::fs::write(&lower0, b"lower-zero").unwrap();
    std::fs::write(&lower1, b"lower-one").unwrap();
    let mut io = CopyUpScriptIo::scripted(
        vec![
            WitnessVerdict::OtherFile,
            WitnessVerdict::OtherFile,
            WitnessVerdict::SameFile,
        ],
        vec![lower0.clone(), lower1.clone()],
    );
    io.serve(&lower0, std::fs::File::open(&lower0).unwrap());
    io.serve(&lower1, std::fs::File::open(&lower1).unwrap());
    let proof = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Ok(CopyUpJoin::LowerProven(proof)) => proof,
        other => panic!("the second lower candidate proves: {other:?}"),
    };
    assert_eq!(proof.candidate, 1, "the proof carries the winning index");
    assert_eq!(proof.mapped, io.held, "the proof carries the lower held");
    assert_eq!(io.prove_calls, 3, "held plus two lower queries");
    assert_eq!(io.opened, vec![lower0, lower1], "candidates open in order");
}

#[test]
fn copyup_fallback_held_same_file_skips_candidates() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::SameFile],
        vec![PathBuf::from("/lower/lib.so")],
    );
    match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Ok(CopyUpJoin::Held) => {}
        other => panic!("the held file joins without a fallback: {other:?}"),
    }
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert!(io.opened.is_empty(), "no candidate opens");
}

/// Lower-candidate consumer twin (finding 2): a mount-table read
/// failure while enumerating lower candidates is an error with its
/// exact text — never an empty list. A budget stop therefore reaches
/// the scan as the stop it is, not as "no lower candidates".
#[test]
fn lower_candidates_propagates_a_mount_table_stop() {
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(31), std::process::id()).unwrap();
    let mut io = ProcScanIo::new();
    let mut budget = CaptureWorkBudget::with_work_ceiling(1);
    assert!(budget.charge(1));
    let error = io
        .lower_candidates(&view, Path::new("/mnt/merged/lib.so"), &mut budget)
        .expect_err("a stopped table read is an error, never an empty list");
    assert!(
        error.contains(WORK_CEILING_REASON),
        "the stop keeps its text: {error}"
    );
    // Control: the same read with a roomy budget succeeds, so the
    // error above is the stop, not unconditional breakage.
    let mut roomy = CaptureWorkBudget::default();
    io.lower_candidates(&view, Path::new("/mnt/merged/lib.so"), &mut roomy)
        .expect("a roomy read succeeds");
}

/// Empty-check arms twin (finding 2): the production probe reports
/// true only for a read that succeeds with empty text. A failed
/// read keeps the mount-table guard (false), exactly like a table
/// that reads anything at all.
#[test]
fn target_mountinfo_is_empty_keeps_the_guard_on_a_failed_read() {
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(33), std::process::id()).unwrap();
    let mut io = ProcScanIo::new();
    let mut mounts = MountTableCache::default();
    let mut stopped = CaptureWorkBudget::with_work_ceiling(1);
    assert!(stopped.charge(1));
    assert!(
        !io.target_mountinfo_is_empty(&view, &mut mounts, &mut stopped),
        "a failed read keeps the guard"
    );
    let mut roomy = CaptureWorkBudget::default();
    assert!(
        !io.target_mountinfo_is_empty(&view, &mut mounts, &mut roomy),
        "a nonempty table keeps the guard"
    );
}

/// Empty-check decision table (NB1 seam): the shared predicate answers
/// every read shape — `Ok` empty (exempt), `Ok` nonempty and `Err`
/// (both keep the guard) — without a live empty-table target.
#[test]
fn mountinfo_empty_decision_covers_every_read_shape() {
    assert!(
        mountinfo_read_is_empty(&Ok(((), ""))),
        "a kernel-empty table is exempt"
    );
    assert!(
        !mountinfo_read_is_empty(&Ok(((), "17 1 8:1 / / rw\n"))),
        "a nonempty table keeps the guard"
    );
    assert!(
        !mountinfo_read_is_empty(&Err("cannot read mount table: stale".to_string())),
        "a failed read keeps the guard"
    );
}

/// Lower-candidate chain twin: a mount-table stop while enumerating
/// propagates through the fallback search and the copy-up join with
/// its exact text.
#[test]
fn copyup_join_propagates_a_lower_candidates_stop() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile],
        vec![PathBuf::from("/lower/lib.so")],
    );
    let stop = mount_table_read_reason(std::process::id(), WORK_CEILING_REASON);
    io.fail_candidates(stop.clone());
    let error = run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so"))
        .expect_err("a lower-candidates stop refuses the join");
    assert_eq!(error, stop, "the stop keeps its exact text");
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert!(io.opened.is_empty(), "no candidate opens");
}

#[test]
fn copyup_fallback_exhausted_held_keeps_gap() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile],
        vec![PathBuf::from("/lower/lib.so")],
    );
    io.exhaust();
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("an exhausted held query refuses: {other:?}"),
    };
    assert_eq!(
        reason,
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted)
            .gap_reason()
            .expect("the exhausted verdict refuses"),
        "the held exhaustion reason, byte-identical"
    );
    assert_eq!(io.prove_calls, 0, "no query runs past exhaustion");
    assert!(io.opened.is_empty(), "no candidate opens");
}

#[test]
fn copyup_fallback_exhaustion_mid_search_stops() {
    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.so");
    std::fs::write(&lower, b"lower").unwrap();
    let mut io = CopyUpScriptIo::scripted(vec![WitnessVerdict::OtherFile], vec![lower.clone()]);
    io.serve(&lower, std::fs::File::open(&lower).unwrap());
    io.witness_used = 7;
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("exhaustion mid-search refuses: {other:?}"),
    };
    let canonical = WitnessVerdict::OtherFile
        .gap_reason()
        .expect("the other-file verdict refuses");
    assert_eq!(
        reason,
        format!("{canonical}; lower candidates refused: 1 (witness query budget exhausted)"),
        "the exhausting stage is named"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert_eq!(
        io.opened,
        vec![lower],
        "the candidate opens, then the search stops"
    );
}

#[test]
fn copyup_fallback_unopenable_candidate_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.so");
    std::fs::write(&good, b"good").unwrap();
    let bad = PathBuf::from("/lower/missing.so");
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile, WitnessVerdict::SameFile],
        vec![bad.clone(), good.clone()],
    );
    io.serve(&good, std::fs::File::open(&good).unwrap());
    let proof = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Ok(CopyUpJoin::LowerProven(proof)) => proof,
        other => panic!("the openable candidate proves: {other:?}"),
    };
    assert_eq!(proof.candidate, 1, "the proof carries the winning index");
    assert_eq!(io.prove_calls, 2, "held plus the openable query");
    assert_eq!(io.opened, vec![bad, good], "both candidates attempted");
}

#[test]
fn copyup_fallback_no_candidates_keeps_gap() {
    let mut io = CopyUpScriptIo::scripted(vec![WitnessVerdict::OtherFile], Vec::new());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("no lower candidates refuses: {other:?}"),
    };
    assert_eq!(
        reason,
        WitnessVerdict::OtherFile
            .gap_reason()
            .expect("the other-file verdict refuses"),
        "no proven lower keeps the held query's reason"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
}

#[test]
fn copyup_fallback_all_candidates_other_keeps_gap() {
    let dir = tempfile::tempdir().unwrap();
    let lower0 = dir.path().join("lower0.so");
    let lower1 = dir.path().join("lower1.so");
    std::fs::write(&lower0, b"lower-zero").unwrap();
    std::fs::write(&lower1, b"lower-one").unwrap();
    let mut io = CopyUpScriptIo::scripted(
        vec![
            WitnessVerdict::OtherFile,
            WitnessVerdict::OtherFile,
            WitnessVerdict::OtherFile,
        ],
        vec![lower0, lower1],
    );
    for candidate in io.candidates.clone() {
        io.serve(&candidate, std::fs::File::open(&candidate).unwrap());
    }
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("all-other candidates refuse: {other:?}"),
    };
    let canonical = WitnessVerdict::OtherFile
        .gap_reason()
        .expect("the other-file verdict refuses");
    assert_eq!(
        reason,
        format!(
            "{canonical}; lower candidates refused: 2 (the kernel witness proved another file; the kernel witness proved another file)"
        ),
        "every refusal stage named"
    );
    assert_eq!(io.prove_calls, 3, "held plus two lower queries");
}

#[test]
fn copyup_fallback_held_unavailable_refuses_without_fallback() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::Failed(WitnessFailure::Unavailable)],
        vec![PathBuf::from("/lower/lib.so")],
    );
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("an unavailable held query refuses: {other:?}"),
    };
    assert_eq!(
        reason,
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
            .gap_reason()
            .expect("the unavailable verdict refuses"),
        "the held unavailable reason, byte-identical"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert!(io.opened.is_empty(), "no candidate opens");
}

#[test]
fn copyup_fallback_names_per_candidate_refusals() {
    // Every skipped candidate is a counted refusal in the terminal
    // gap (finite stage, never the index or path), not a silent skip.
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.so");
    std::fs::write(&good, b"good").unwrap();
    let bad = PathBuf::from("/lower/missing.so");
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile, WitnessVerdict::OtherFile],
        vec![bad.clone(), good.clone()],
    );
    io.serve(&good, std::fs::File::open(&good).unwrap());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("all-refused candidates refuse: {other:?}"),
    };
    let canonical = WitnessVerdict::OtherFile
        .gap_reason()
        .expect("the other-file verdict refuses");
    assert!(
        reason.starts_with(canonical),
        "the held reason keeps its prefix: {reason}"
    );
    assert!(
        reason.contains("lower candidates refused: 2"),
        "both skips counted: {reason}"
    );
    for stage in [
        "could not be opened",
        "the kernel witness proved another file",
    ] {
        assert!(reason.contains(stage), "refusal stage named: {reason}");
    }
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert!(
        !reason.contains("missing.so"),
        "candidate paths never published: {reason}"
    );
    assert_eq!(io.prove_calls, 2, "held plus the openable query");
}

#[test]
fn copyup_fallback_refusal_publishes_no_candidate_index() {
    // The terminal gap publishes only the refused count and the
    // finite stage words — no candidate index reaches output
    // (allowlist-v3 lower row), in text or JSON alike.
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.so");
    std::fs::write(&good, b"good").unwrap();
    let bad = PathBuf::from("/lower/missing.so");
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile, WitnessVerdict::OtherFile],
        vec![bad.clone(), good.clone()],
    );
    io.serve(&good, std::fs::File::open(&good).unwrap());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("all-refused candidates refuse: {other:?}"),
    };
    assert!(
        reason.contains("lower candidates refused: 2"),
        "both skips counted: {reason}"
    );
    for stage in [
        "could not be opened",
        "the kernel witness proved another file",
    ] {
        assert!(
            reason.contains(stage),
            "finite stage words published: {reason}"
        );
    }
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert!(
        !reason.contains("missing.so"),
        "candidate paths never published: {reason}"
    );
}

#[test]
fn copyup_fallback_all_unopenable_names_each_refusal() {
    // The nested-container shape: every candidate unopenable, each
    // refusal counted with its finite stage (design step 5: named,
    // not silent; never by index).
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile],
        vec![
            PathBuf::from("/lower/first.so"),
            PathBuf::from("/lower/second.so"),
        ],
    );
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("unopenable candidates refuse: {other:?}"),
    };
    assert!(
        reason.contains("lower candidates refused: 2"),
        "both skips counted: {reason}"
    );
    assert!(
        reason.contains("could not be opened"),
        "refusal stage named: {reason}"
    );
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert!(
        !reason.contains("first.so") && !reason.contains("second.so"),
        "candidate paths never published: {reason}"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
}

#[test]
fn copyup_fallback_failed_candidate_verdicts_named() {
    // Failed candidate queries name their finite stage, with the
    // diagnosis note when the query carries one.
    let dir = tempfile::tempdir().unwrap();
    let lower0 = dir.path().join("lower0.so");
    let lower1 = dir.path().join("lower1.so");
    std::fs::write(&lower0, b"lower-zero").unwrap();
    std::fs::write(&lower1, b"lower-one").unwrap();
    let mut io = CopyUpScriptIo::scripted(
        vec![
            WitnessVerdict::OtherFile,
            WitnessVerdict::Failed(WitnessFailure::Unavailable),
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed),
        ],
        vec![lower0.clone(), lower1.clone()],
    );
    io.serve(&lower0, std::fs::File::open(&lower0).unwrap());
    io.serve(&lower1, std::fs::File::open(&lower1).unwrap());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("failed candidates refuse: {other:?}"),
    };
    assert!(
        reason.contains("kernel witness unavailable"),
        "unavailable named: {reason}"
    );
    assert!(
        reason.contains("witness anchor binding failed"),
        "binding failure named: {reason}"
    );
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert_eq!(io.prove_calls, 3, "held plus two lower queries");
}

#[test]
fn copyup_fallback_unavailable_candidate_carries_diagnosis_note() {
    // A diagnosed unavailable candidate appends the plain-words stage.
    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.so");
    std::fs::write(&lower, b"lower").unwrap();
    let mut io = CopyUpScriptIo::scripted(vec![WitnessVerdict::OtherFile], vec![lower.clone()]);
    io.serve(&lower, std::fs::File::open(&lower).unwrap());
    io.script_outcome(WitnessOutcome {
        verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
        diagnosis: Some(WitnessDiagnosis {
            stage: WitnessStage::ExplicitUserspace,
        }),
    });
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("a diagnosed refusal refuses: {other:?}"),
    };
    assert!(
        reason
            .contains("kernel witness unavailable: explicit userspace disables the kernel witness"),
        "diagnosis note carried: {reason}"
    );
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
}

fn k1_red_identity() -> scopekit_identity::file::keys::StatFileId {
    scopekit_identity::file::keys::StatFileId::from_word(42, 7, None)
}

fn k1_red_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 42,
        },
        inode: 7,
    }
}

fn k1_red_entry(start: u64, permissions: &[u8; 4]) -> MapEntry {
    MapEntry {
        start,
        end: start + 0x1000,
        file_offset: 0,
        permissions: *permissions,
        device: Device {
            major: 0,
            minor: 42,
        },
        inode: 7,
        raw_path: Some(b"/opt/prov.so".to_vec()),
    }
}

/// The guard under test. The held magic rides the fake into the
/// held `MappedFile`. The guard marks witness-requiring joins
/// unproven and never consults the witness itself.
fn run_k1_guard(
    io: &mut K1RedIo,
    held: scopekit_identity::file::keys::StatFileId,
    group: &[&MapEntry],
) -> Result<GuardOutcome, String> {
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(1), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let held = MappedFile {
        identity: held,
        fs_magic: io.held_magic,
    };
    mapped_file_guard(io, &view, Some(held), k1_red_key(), group, &mut budget)
}

/// The provider-branch prove step under test: one witness query over
/// the outcome's range, mirroring the production call site. Panics
/// for a proven outcome, which production never proves.
fn run_k1_prove(
    io: &mut K1RedIo,
    held: scopekit_identity::file::keys::StatFileId,
    outcome: GuardOutcome,
) -> Option<String> {
    let GuardOutcome::UnprovenOverlay { range } = outcome else {
        panic!("the prove step runs only for unproven outcomes, got {outcome:?}");
    };
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(1), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: held,
        fs_magic: io.held_magic,
    };
    witness_join(io, &view, &file, &held, k1_red_key(), range, &mut budget)
}

#[test]
fn k1_guard_marks_unproven_without_spending() {
    // The D1 pin: marking a witness-requiring join never consults
    // the witness, so non-provider files spend nothing. No script:
    // any consultation fails loud.
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..3)
        .map(|index| k1_red_entry(0x7f00_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let reads: std::collections::BTreeMap<(u64, u64), scopekit_identity::file::keys::StatFileId> =
        entries
            .iter()
            .map(|entry| ((entry.start, entry.end), held))
            .collect();
    let mut io = K1RedIo::overlay(reads);
    let outcome = run_k1_guard(&mut io, held, &group)
        .expect("the guard marks, never refuses, an equal overlay group");
    assert_eq!(
        outcome,
        GuardOutcome::UnprovenOverlay {
            range: (entries[0].start, entries[0].end),
        },
        "the outcome names the first witness-requiring range"
    );
    assert_eq!(io.prove_calls, 0, "marking spends no query");
    assert_eq!(io.witness_used, 0, "marking spends no budget");
}

/// Busy-host deep scans: the guard reads one group's ranges in
/// ONE batched call (production holds a single filesystem proof
/// across it) instead of one proved call per range, and a
/// different file in the middle of the batch still refuses.
#[test]
fn guard_reads_a_group_in_one_batch_and_refuses_a_middle_mismatch() {
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..3)
        .map(|index| k1_red_entry(0x7f10_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let other = scopekit_identity::file::keys::StatFileId::from_word(42, 8, None);
    let mut reads: std::collections::BTreeMap<
        (u64, u64),
        scopekit_identity::file::keys::StatFileId,
    > = entries
        .iter()
        .map(|entry| ((entry.start, entry.end), held))
        .collect();
    reads.insert((entries[1].start, entries[1].end), other);
    let mut io = K1RedIo::ext4(reads);
    let reason = run_k1_guard(&mut io, held, &group)
        .expect_err("a middle range mapping another file refuses");
    assert!(
        reason.contains("is another file"),
        "the mismatch keeps its named refusal: {reason}"
    );
    assert_eq!(
        io.batch_calls.len(),
        1,
        "one batched read serves the whole group: {:?}",
        io.batch_calls
    );
    assert_eq!(
        io.batch_calls[0],
        entries
            .iter()
            .map(|entry| (entry.start, entry.end))
            .collect::<Vec<_>>(),
        "the batch carries every range in group order"
    );
}

/// Comparable verdict for one range-identity read: the kernel
/// identity on success, errno plus kind on refusal. Unprivileged
/// self reads refuse; parity — not success — is the pin.
fn identity_verdict_key(
    verdict: &std::io::Result<scopekit_identity::file::keys::StatFileId>,
) -> String {
    match verdict {
        Ok(identity) => format!("ok:{}:{}", identity.dev.word(), identity.ino),
        Err(error) => format!("err:{:?}:{:?}", error.raw_os_error(), error.kind()),
    }
}

/// The production batch override reads what the sequential path
/// reads: `ProcScanIo::range_identities` across one filesystem
/// proof returns the same per-range verdicts, in input order, as
/// one proved `range_identity` call per range. The trailing
/// invalid range keeps the group order-sensitive, so a dropped
/// or reordered range fails the comparison.
#[test]
fn production_batch_matches_sequential_range_reads() {
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(1), std::process::id()).unwrap();
    // The test's own first file-backed mappings (its executable,
    // never unloaded mid-test) keep every range mapped for both
    // passes over the group.
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let mut ranges: Vec<(u64, u64)> = maps
        .iter()
        .filter(|entry| {
            entry
                .raw_path
                .as_deref()
                .is_some_and(|path| path.starts_with(b"/"))
        })
        .take(4)
        .map(|entry| (entry.start, entry.end))
        .collect();
    assert!(
        ranges.len() >= 2,
        "the test process maps file-backed ranges"
    );
    // Invalid (start >= end): refused before any filesystem read,
    // so its verdict differs from every mapped range on any host.
    ranges.push((0x1000, 0x1000));
    let mut batch = ProcScanIo::new();
    let batched = batch
        .range_identities(&view, &ranges, &mut CaptureWorkBudget::default())
        .expect("one filesystem proof brackets the group");
    assert_eq!(
        batched.len(),
        ranges.len(),
        "the batch returns one verdict per range"
    );
    let mut sequential_io = ProcScanIo::new();
    let sequential: Vec<std::io::Result<scopekit_identity::file::keys::StatFileId>> = ranges
        .iter()
        .map(|&(start, end)| {
            sequential_io
                .range_identity(&view, start, end, &mut CaptureWorkBudget::default())
                .expect("each range proves on its own")
        })
        .collect();
    let batched_keys: Vec<String> = batched.iter().map(identity_verdict_key).collect();
    let sequential_keys: Vec<String> = sequential.iter().map(identity_verdict_key).collect();
    assert_ne!(
        batched_keys.first(),
        batched_keys.last(),
        "the invalid range keeps the group order-sensitive"
    );
    assert_eq!(
        batched_keys, sequential_keys,
        "the batch reads what the sequential path reads, in order"
    );
}

/// A batch that returns fewer verdicts than ranges refuses the
/// group: the guard never silently truncates to the short batch.
#[test]
fn guard_refuses_a_short_identity_batch() {
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..3)
        .map(|index| k1_red_entry(0x7f10_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let reads: std::collections::BTreeMap<(u64, u64), scopekit_identity::file::keys::StatFileId> =
        entries
            .iter()
            .map(|entry| ((entry.start, entry.end), held))
            .collect();
    let mut io = K1RedIo::ext4(reads);
    io.truncate_batch();
    let reason = run_k1_guard(&mut io, held, &group)
        .expect_err("a short batch refuses instead of truncating");
    assert!(
        reason.contains("2 verdicts for 3 ranges"),
        "the refusal names the short batch: {reason}"
    );
}
