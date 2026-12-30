//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/witness.rs
//!
//! The proof of an overlay lower layer candidate.

use super::*;

/// What the provider-branch join proved: the group joins the held
/// (current) file, or a witness-proven pre-copy-up lower file.
#[derive(Debug)]
pub(crate) enum CopyUpJoin {
    Held,
    LowerProven(LowerProof),
}

/// A lower file the kernel witness proved for the trigger range: the
/// proven open file, its proof-time held identity (the pin's
/// scanned check must still match it), and its index in the
/// mount-table candidate list (the pin recomputes the same list and
/// reopens this index). The candidate path itself stays transient:
/// nothing persists it.
#[derive(Debug)]
pub(crate) struct LowerProof {
    pub file: File,
    pub mapped: MappedFile,
    pub candidate: u32,
}

/// The gap reason for a witness outcome, or `None` for a join. An
/// unavailable verdict with a diagnosis refuses with the canonical
/// prefix plus the plain-words stage; without one the reason stays the
/// exact canonical string.
pub(in crate::discovery::scan) fn witness_refusal(outcome: &WitnessOutcome) -> Option<String> {
    let canonical = outcome.verdict.gap_reason()?;
    match (&outcome.verdict, outcome.diagnosis) {
        (WitnessVerdict::Failed(WitnessFailure::Unavailable), Some(diagnosis)) => {
            Some(diagnosis.enriched_reason())
        }
        _ => Some(canonical.to_string()),
    }
}

/// One lower candidate the copy-up fallback refused: the finite
/// refusal stage. Stages, never paths or indexes: candidate paths
/// stay transient (design section 3e) and no candidate index reaches
/// output (allowlist-v3 lower row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::scan) struct LowerSkip {
    pub(in crate::discovery::scan) stage: LowerSkipStage,
}

/// Why one lower candidate did not prove: the finite vocabulary behind
/// the refusal notes. Notes name no pids, paths, indexes, addresses
/// or run detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::scan) enum LowerSkipStage {
    /// The candidate could not be opened in the observer namespace.
    OpenFailed,
    /// The opened candidate had no readable held identity.
    HeldIdentityUnreadable,
    /// The witness proved the trigger range is another file.
    OtherFile,
    /// The candidate query could not run, with its diagnosis, if any.
    Unavailable(Option<WitnessDiagnosis>),
    /// The candidate could not be installed as the witness anchor.
    AnchorBindingFailed,
    /// The witness budget spent on this candidate: the search stops.
    BudgetExhausted,
    /// The candidate index does not fit the proof's u32 carrier.
    IndexOverflow,
}

impl LowerSkipStage {
    /// The plain-words note for the terminal gap reason.
    pub(in crate::discovery::scan) fn note(self) -> String {
        match self {
            LowerSkipStage::OpenFailed => "could not be opened".to_string(),
            LowerSkipStage::HeldIdentityUnreadable => "held identity unreadable".to_string(),
            LowerSkipStage::OtherFile => "the kernel witness proved another file".to_string(),
            LowerSkipStage::Unavailable(None) => "kernel witness unavailable".to_string(),
            LowerSkipStage::Unavailable(Some(diagnosis)) => {
                format!("kernel witness unavailable: {}", diagnosis.note())
            }
            LowerSkipStage::AnchorBindingFailed => "witness anchor binding failed".to_string(),
            LowerSkipStage::BudgetExhausted => "witness query budget exhausted".to_string(),
            LowerSkipStage::IndexOverflow => "candidate index unrepresentable".to_string(),
        }
    }
}

/// Prove the trigger range against the mount-table lower candidates in
/// kernel stack order: the first same-file verdict wins and stops the
/// search — the proof, not the path, selects the file — with every
/// refusal collected alongside. A spent witness budget stops the
/// search. `None` keeps today's gap, naming the refused count and
/// the finite stages. A mount-table read failure is an error with its
/// exact text, never "no candidates".
pub(in crate::discovery::scan) fn prove_lower_candidates(
    io: &mut impl ScanIo,
    view: &ProcessView,
    key: ObjectKey,
    range: (u64, u64),
    merged: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<(Option<LowerProof>, Vec<LowerSkip>), String> {
    let mut skips = Vec::new();
    let candidates = io.lower_candidates(view, merged, budget)?;
    for (index, candidate) in candidates.into_iter().enumerate() {
        let Ok(candidate_index) = u32::try_from(index) else {
            skips.push(LowerSkip {
                stage: LowerSkipStage::IndexOverflow,
            });
            continue;
        };
        let Ok(file) = io.open_lower_candidate(view, &candidate, budget) else {
            skips.push(LowerSkip {
                stage: LowerSkipStage::OpenFailed,
            });
            continue;
        };
        let Some(mapped) = io.held_identity(&file) else {
            skips.push(LowerSkip {
                stage: LowerSkipStage::HeldIdentityUnreadable,
            });
            continue;
        };
        let outcome = io.prove_original_file_diagnosed(view, &file, &mapped, key, range, budget);
        match outcome.verdict {
            WitnessVerdict::SameFile => {
                return Ok((
                    Some(LowerProof {
                        file,
                        mapped,
                        candidate: candidate_index,
                    }),
                    skips,
                ));
            }
            WitnessVerdict::Failed(WitnessFailure::BudgetExhausted) => {
                skips.push(LowerSkip {
                    stage: LowerSkipStage::BudgetExhausted,
                });
                return Ok((None, skips));
            }
            WitnessVerdict::OtherFile => skips.push(LowerSkip {
                stage: LowerSkipStage::OtherFile,
            }),
            WitnessVerdict::Failed(WitnessFailure::Unavailable) => skips.push(LowerSkip {
                stage: LowerSkipStage::Unavailable(outcome.diagnosis),
            }),
            // The sweep maps final failures to the dead verdict; the deep
            // scan asks one shot per candidate, so it skips to the next
            // candidate like for an unanswered question.
            WitnessVerdict::Failed(WitnessFailure::Dead) => skips.push(LowerSkip {
                stage: LowerSkipStage::Unavailable(outcome.diagnosis),
            }),
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed) => skips.push(LowerSkip {
                stage: LowerSkipStage::AnchorBindingFailed,
            }),
        }
    }
    Ok((None, skips))
}

/// The terminal gap reason for a fallback search that proved no lower
/// file: the held query's reason plus the refused count and the finite
/// stage words. No skips (no candidates) keeps the held reason
/// byte-identical; otherwise the stages are named in order, the first
/// eight in full and any rest counted — never by candidate index or
/// path. The held prefix is untouched, so family matchers keep working.
pub(in crate::discovery::scan) fn with_lower_skips(held: &str, skips: &[LowerSkip]) -> String {
    const LISTED: usize = 8;
    if skips.is_empty() {
        return held.to_string();
    }
    let mut parts: Vec<String> = skips
        .iter()
        .take(LISTED)
        .map(|skip| skip.stage.note())
        .collect();
    if skips.len() > LISTED {
        parts.push(format!("and {} more", skips.len() - LISTED));
    }
    format!(
        "{}; lower candidates refused: {} ({})",
        held,
        skips.len(),
        parts.join("; ")
    )
}

/// Prove one witness-requiring provider file, falling back to the
/// pre-copy-up lower file on an other-file verdict: `Ok` joins (held
/// or proven lower), `Err` refuses with the gap reason. The fallback
/// spends from the same per-scan witness budget as the held query; a
/// held verdict other than other-file refuses without a fallback. No
/// proven lower keeps the held query's reason and appends the refused
/// count with the finite stages (no candidates keeps it byte-identical).
#[allow(clippy::too_many_arguments)] // The join's inputs are already separate bindings at both call sites.
pub(crate) fn witness_join_with_copyup(
    io: &mut impl ScanIo,
    view: &ProcessView,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    range: (u64, u64),
    merged: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<CopyUpJoin, String> {
    let outcome = io.prove_original_file_diagnosed(view, file, held, key, range, budget);
    if outcome.verdict == WitnessVerdict::SameFile {
        return Ok(CopyUpJoin::Held);
    }
    if outcome.verdict == WitnessVerdict::OtherFile {
        let (proof, skips) = prove_lower_candidates(io, view, key, range, merged, budget)?;
        if let Some(proof) = proof {
            return Ok(CopyUpJoin::LowerProven(proof));
        }
        let held = witness_refusal(&outcome).expect("a non-join verdict refuses");
        return Err(with_lower_skips(&held, &skips));
    }
    Err(witness_refusal(&outcome).expect("a non-join verdict refuses"))
}

/// The examined-mode lower-file mapping key: the observer-side key for
/// the proven lower fd, re-derived through the shared metered resolve
/// on the caller's budget — never a fresh allowance, never the
/// unmetered primitive. The lower fd opens in the observer namespace,
/// hence the observer-side key; the lower file's facts cache under
/// this key since the cache pin carries no device. Failure keeps the
/// named gap, so the file stays learnable through ordinary scans.
pub(crate) fn lower_proven_key(
    file: &File,
    budget: &mut CaptureWorkBudget,
) -> Result<ObjectKey, String> {
    #[cfg(test)]
    if let Ok(metadata) = file.metadata() {
        use std::os::unix::fs::MetadataExt as _;
        LOWER_PROVEN_RESOLVED.with(|seam| seam.set(Some((metadata.dev(), metadata.ino()))));
    }
    match identity_of(file, budget) {
        Ok(lower_mapping) => Ok(lower_mapping.row_key()),
        Err(reason) => Err(format!("lower mapping identity unavailable: {reason}")),
    }
}

/// Classifier for a mem failure the scan keeps loud. The scan path
/// diverts proven-exit opens (see `mem_open_exited_for_view`) before
/// reaching this, so the `ESRCH` arm below is the loud `gone` outcome
/// for an unproven group: no published skip (see
/// `only_a_refusal_to_read_target_memory_is_a_published_loss`), but the
/// reason still latches `scan_unavailable`.
///
/// A wrapped failure that names an exit in progress
/// ([`wrapped_mem_failure_names_exit`]) whose leader did not yet read
/// dead at the open takes the same `gone` class, still published with
/// its own reason: the engine holds the process in its exit-rescan
/// ledger (`crate::discovery::exit_rescan`) instead of latching, decides
/// it by the whole-group exit proof (at the scan or at the view's
/// retirement), and names it with its captured call count unless it is
/// a proven, call-free, fully attached exit. As `unreadable`
/// it skipped both, so a group that finished exiting a moment after
/// the open latched a capture-wide memory loss (Firefox and Chromium
/// helper teardown at the end of a run).
pub(in crate::discovery::scan) fn mem_unavailable(error: &std::io::Error) -> (&'static str, bool) {
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => ("ptrace", true),
        Some(libc::ESRCH) => ("gone", false),
        None if wrapped_mem_failure_names_exit(&error.to_string()) => ("gone", true),
        _ => ("unreadable", true),
    }
}

/// The subject of the record a failed `/proc/<pid>/mem` open files.
pub(crate) fn mem_open_subject(pid: u32) -> String {
    format!("/proc/{pid}/mem")
}
