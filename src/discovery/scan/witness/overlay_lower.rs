//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/witness.rs
//!
//! Overlay lower layer candidates and their proof.

use super::*;

/// One mountinfo escape group decoded, shared by the overlay layer
/// readers: spaces, tabs, newlines and backslashes in mountpoints and
/// layer paths.
pub(in crate::discovery::scan) fn unescape_mountinfo_field(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Covering overlay row for `merged`: the longest mountpoint prefix
/// among overlay rows, with its superblock options and the path's
/// remainder. Selected without a layer filter, so the upper and lower
/// readers always resolve the same row: a nested lower-only mount
/// inside an overlay with an upperdir answers no upper (its own row
/// names none), never the outer row's. `None` when no overlay row
/// covers the path or the remainder escapes (fail closed). A row
/// without the wanted layer yields no candidate in that reader.
pub(in crate::discovery::scan) fn overlay_row_for(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Option<(String, String)> {
    let merged_str = merged.to_string_lossy();
    let mut best: Option<(usize, String, String)> = None;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split_whitespace().collect();
        let post_fields: Vec<&str> = post.split_whitespace().collect();
        let (Some(mountpoint), Some(fstype)) = (pre_fields.get(4), post_fields.first()) else {
            continue;
        };
        if *fstype != "overlay" {
            continue;
        }
        let mountpoint = unescape_mountinfo_field(mountpoint);
        let rest = match merged_str.strip_prefix(mountpoint.as_str()) {
            Some(rest) => rest,
            None => continue,
        };
        let rel = if rest.is_empty() {
            ""
        } else if let Some(rel) = rest.strip_prefix('/') {
            rel
        } else if mountpoint.ends_with('/') {
            // The root mount consumed the only separator: the rest is
            // already relative. Every other mountpoint ends mid-path
            // here, so only the root falls through.
            rest
        } else {
            continue;
        };
        if std::path::Path::new(rel)
            .components()
            .any(|component| component == std::path::Component::ParentDir)
        {
            continue;
        }
        let super_opts = post_fields.get(2).unwrap_or(&"");
        let len = mountpoint.len();
        // An over-mount at the same mountpoint appears later in
        // mountinfo and is the visible one, so equal lengths resolve to
        // the later row.
        if best
            .as_ref()
            .is_some_and(|(best_len, _, _)| *best_len > len)
        {
            continue;
        }
        best = Some((len, (*super_opts).to_string(), rel.to_string()));
    }
    best.map(|(_, opts, rel)| (opts, rel))
}

/// Lower-layer candidates for a merged path, read back from a mount
/// table: the overlay mount with the longest mountpoint prefix of the
/// path contributes its `lowerdir` stack in order, each joined with the
/// path's remainder. fsconfig rows (`lowerdir+=` per layer) contribute
/// in entry order; a row naming any `datadir` layer refuses outright,
/// as does a `lowerdir` stack with an empty element between non-empty
/// ones (the legacy data-only separator).
/// Empty when no overlay row covers the path, the row names no
/// lowerdir, or the remainder escapes (fail closed): the caller keeps
/// the named gap. Mountinfo escapes are decoded on both sides; the
/// stack splits on `:` exactly like the kernel mount parser.
///
/// The scan and the pin both compute this list — the scan to prove one
/// candidate, the pin to reopen the proven index — so both must feed it
/// the same normalized merged path and the target's mount table. A
/// non-UTF-8 table or path yields no candidates: the gap, never a join.
pub(crate) fn lower_candidates_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    lower_rooted_candidates_from_mountinfo(mountinfo, merged)
        .into_iter()
        .map(|(_, candidate)| candidate)
        .collect()
}

/// Each lower-layer candidate paired with its layer directory: the
/// same list [`lower_candidates_from_mountinfo`] returns, with the
/// root each entry was joined under. Callers that treat an entry's
/// absence as "no entry" must first require the root to stat as a
/// directory — an unstatable layer proves no absence.
pub(crate) fn lower_rooted_candidates_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
    let Some((super_opts, rel)) = overlay_row_for(mountinfo, merged) else {
        return Vec::new();
    };
    let Some(lowers) = overlay_lowerdirs(&super_opts) else {
        return Vec::new();
    };
    if lowers.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for lower in lowers {
        let root = std::path::PathBuf::from(&lower);
        let candidate = root.join(&rel);
        if !out
            .iter()
            .any(|(_, known): &(std::path::PathBuf, std::path::PathBuf)| *known == candidate)
        {
            out.push((root, candidate));
        }
    }
    out
}

/// The `upperdir` of an overlay row's super options, unescaped. `None`
/// when the row names none.
pub(in crate::discovery::scan) fn overlay_upperdir(super_opts: &str) -> Option<String> {
    super_opts
        .split(',')
        .find_map(|opt| opt.strip_prefix("upperdir="))
        .filter(|dir| !dir.is_empty())
        .map(unescape_mountinfo_field)
}

/// The ordered `lowerdir` stack of an overlay row's super options,
/// unescaped. `None` refuses the row outright: a `datadir` layer or
/// the legacy data-only `::` separator names a layer this reader
/// cannot resolve, so the stack would be incomplete.
pub(in crate::discovery::scan) fn overlay_lowerdirs(super_opts: &str) -> Option<Vec<String>> {
    let mut lowers = Vec::new();
    for opt in super_opts.split(',') {
        // A data-only lower layer this reader cannot resolve: the stack
        // would be incomplete, so the row refuses outright.
        if opt.starts_with("datadir") {
            return None;
        }
        if let Some(stack) = opt.strip_prefix("lowerdir=") {
            let layers: Vec<&str> = stack.split(':').collect();
            // The legacy data-only separator (`lowerdir=/a::/b`): the
            // kernel prints the user's colon string verbatim, and an
            // empty element between non-empty ones names a layer this
            // reader cannot resolve — the row refuses like `datadir`.
            let data_only_gap = layers.iter().enumerate().any(|(at, layer)| {
                layer.is_empty()
                    && layers[..at].iter().any(|peer| !peer.is_empty())
                    && layers[at + 1..].iter().any(|peer| !peer.is_empty())
            });
            if data_only_gap {
                return None;
            }
            lowers.extend(
                layers
                    .iter()
                    .filter(|layer| !layer.is_empty())
                    .map(|layer| unescape_mountinfo_field(layer)),
            );
        } else if let Some(dir) = opt.strip_prefix("lowerdir+=") {
            // fsconfig mounts print one lowerdir+= per layer, in kernel
            // order: each entry is one layer, never a colon stack.
            if !dir.is_empty() {
                lowers.push(unescape_mountinfo_field(dir));
            }
        }
    }
    Some(lowers)
}

/// The upper-layer candidate paired with its layer directory: the
/// same path [`upper_candidate_from_mountinfo`] returns, with the
/// root it was joined under (see
/// [`lower_rooted_candidates_from_mountinfo`] for why the root
/// matters).
pub(crate) fn upper_rooted_candidate_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let (super_opts, rel) = overlay_row_for(mountinfo, merged)?;
    let upper = overlay_upperdir(&super_opts)?;
    let root = std::path::PathBuf::from(&upper);
    let candidate = root.join(&rel);
    Some((root, candidate))
}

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
        Ok(lower_mapping) => Ok(ObjectKey {
            device: Device {
                major: lower_mapping.device_major,
                minor: lower_mapping.device_minor,
            },
            inode: lower_mapping.inode,
        }),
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
