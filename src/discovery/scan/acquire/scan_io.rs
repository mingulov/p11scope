//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/acquire.rs
//!
//! The scan I/O seam and its procfs implementation.

use super::*;
use scopekit_procfs::mountinfo::lower_candidates_from_mountinfo;

/// One mapped file: its identity, its change pin and its `st_dev`.
pub(crate) type RangeFile = (scopekit_identity::file::keys::StatFileId, Pin, u64);

pub(crate) trait ScanIo {
    type Memory: ScanMemory;
    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>>;
    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory>;
    /// Open an object as the *target* sees it (spec §4.5: needs only
    /// `PTRACE_MODE_READ`; `map_files` is never required, and a
    /// container's own file is never copied out). A chroot-like view
    /// (foreign root, shared mount namespace) additionally retries the
    /// observer root; the opened-file identity guard below still
    /// verifies the mapping like-for-like, so a same-path different
    /// file is refused. The default is the production open; scripted
    /// IOs override it to fail or serve fixture bytes.
    fn open_mapped_object(
        &mut self,
        view: &ProcessView,
        path: &str,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, MappedOpenError> {
        match view.with_filesystem(budget, |filesystem, _| {
            Ok(filesystem.open_mapped_object(Path::new(path)))
        }) {
            Ok(opened) => opened,
            Err(reason) => Err(MappedOpenError {
                reason,
                foreign_target_root: None,
                errno: None,
            }),
        }
    }
    /// Open the VMA `[start, end)` of `view` through its
    /// `/proc/<pid>/map_files` link: the kernel's own `vm_file` for
    /// that range. The open runs under the view's generation pin, so
    /// an exit (or pid reuse) fails instead of opening another
    /// process's file. The default opens the live link; scripted IOs
    /// override it to serve fixture files.
    fn open_map_files(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        match view.run_while_same(|| {
            std::fs::File::open(format!("/proc/{}/map_files/{start:x}-{end:x}", view.pid()))
        }) {
            Ok(opened) => opened,
            Err(reason) => Err(std::io::Error::other(reason)),
        }
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String>;
    fn maps_now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
    /// Raw `/proc/<pid>/stat` text for empty-maps classification
    /// (kernel-thread detection). The caller reads it under the view's
    /// generation pin; the default reads the live proc file.
    fn stat_text(&mut self, view: &ProcessView) -> std::io::Result<String> {
        scopekit_procfs::stat::read_stat_path(format!("/proc/{}/stat", view.pid()))
    }
    /// Target of `/proc/<pid>/exe` for empty-maps classification
    /// (zombie/exiting detection: `NotFound` means the executable is gone).
    /// The caller reads it under the view's generation pin; the default
    /// reads the live proc link.
    fn exe_target(&mut self, view: &ProcessView) -> std::io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{}/exe", view.pid()))
    }
    /// The executable image link for a resumable cursor key: one
    /// metered, bounded readlink of `/proc/<pid>/exe`.
    fn exe_link(
        &mut self,
        view: &ProcessView,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<LinkRead> {
        scopekit_procfs::metered::readlink_once(&format!("/proc/{}/exe", view.pid()), admit)
    }
    /// The opened object's own `vm_file`, when `map_files` is readable
    /// (`identity::self_mapped_file`).
    fn held_identity(
        &mut self,
        file: &File,
    ) -> Option<scopekit_identity::file::mapped::MappedFile> {
        crate::discovery::identity::self_mapped_file(file).ok()
    }
    /// A target range's `vm_file` identity, read while the generation holds.
    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        view.run_while_same(|| {
            scopekit_identity::file::map_files::map_files_identity(view.pid(), start, end)
        })
    }
    /// Every range's `vm_file` identity for one guard group, in input
    /// order. The default reads them one by one; the production IO
    /// overrides it to hold one filesystem proof across the group
    /// instead of re-proving the view around every range.
    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<scopekit_identity::file::keys::StatFileId>>, String> {
        ranges
            .iter()
            .map(|&(start, end)| self.range_identity(view, start, end, budget))
            .collect()
    }
    /// The file behind each range, read through the mapping: its identity,
    /// its change pin and its `st_dev`, in input order. `None` for a file that
    /// cannot be read this way; the caller then opens it.
    fn mapped_files(
        &mut self,
        _view: &ProcessView,
        ranges: &[(u64, u64)],
        _budget: &mut CaptureWorkBudget,
    ) -> Vec<Option<RangeFile>> {
        vec![None; ranges.len()]
    }
    /// Whether the target's mount table reads kernel-empty: a read that
    /// succeeds with empty text (a sandboxed target's dangling root
    /// breaks table rendering), as opposed to an unreadable or nonempty
    /// table, which keeps the mount-table guard. The default runs the
    /// live probe; scripted IOs override it to script the exemption.
    fn target_mountinfo_is_empty(
        &mut self,
        view: &ProcessView,
        mounts: &mut crate::process::MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> bool {
        mountinfo_read_is_empty(&view.open_then_cached_mountinfo(|_| Ok(()), mounts, budget))
    }
    /// The served file's own key, re-stated for the exempt-path
    /// maps-key check (the exemption skips the mount-table guard, so
    /// the proven file is bound to the maps key here instead — a fresh
    /// read, never a reused identity). The default stats the live fd;
    /// scripted IOs override it to script the racing-VMA shape.
    fn restated_fd_key(&mut self, file: &File) -> std::io::Result<ObjectKey> {
        scopekit_identity::file::rows::row_hint(file)
    }
    /// Stash a cold-minted survivor for this scan: later `open_maps`
    /// and `range_identity` calls route to it. The default drops the
    /// stash (scripted IOs never serve survivor reads).
    fn note_cold_member(&mut self, _pid: u32, _member: RetainedGroupMember, _minter: Arc<PidPin>) {}
    /// The stashed cold survivor for `pid`, if this scan holds one.
    fn cold_member_for(&self, _pid: u32) -> Option<&RetainedGroupMember> {
        None
    }
    /// Whether this IO stashes a cold-minted survivor for later reads.
    /// Production `ProcScanIo` only; scripted IOs keep the default so
    /// a cold attempt never mints a real member for fixture bytes.
    fn accepts_cold_member(&self) -> bool {
        false
    }
    /// Prove the witness-requiring caller range `[start, end)` of the
    /// scanned process is the held file. The default has no backend and
    /// reports unavailable; the production IO spends the per-scan
    /// witness budget and runs the kernel witness.
    fn prove_original_file(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        let _ = (view, file, held, key, range, budget);
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    }
    /// The diagnosed prove step: the verdict plus the failure stage,
    /// if any. The default pairs this IO's verdict with no diagnosis
    /// (scripted IOs refuse with the canonical reason); the production
    /// IO spends the per-scan budget and runs the diagnosed witness.
    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        WitnessOutcome {
            verdict: self.prove_original_file(view, file, held, key, range, budget),
            diagnosis: None,
        }
    }
    /// Lower-layer candidates for a merged path, in kernel stack order,
    /// read back from the target's mount table. The default names none,
    /// so scripted scans keep the named gap; the production IO parses
    /// the target's table exactly like the pin site does. A mount-table
    /// read failure is an error with its exact text — never an empty
    /// list, so a budget stop cannot read as "no lower candidates".
    fn lower_candidates(
        &mut self,
        view: &ProcessView,
        merged: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        let _ = (view, merged, budget);
        Ok(Vec::new())
    }
    /// Open one lower candidate in the observer's mount namespace (the
    /// mounter's: a container cannot see its own lowerdirs). The default
    /// refuses, so scripted scans keep the named gap.
    fn open_lower_candidate(
        &mut self,
        view: &ProcessView,
        candidate: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        let _ = (view, budget);
        Err(format!(
            "cannot open lower candidate {}: unscripted scan IO",
            candidate.display()
        ))
    }
}

pub(crate) struct ProcScanIo {
    pub(in crate::discovery::scan) cold: Option<ProcColdMember>,
    pub(in crate::discovery::scan) witness_used: u32,
}

impl ProcScanIo {
    pub(crate) fn new() -> Self {
        Self {
            cold: None,
            witness_used: 0,
        }
    }

    /// A scan that already spent `used` witness queries (the privileged
    /// budget-exhaustion cell drives production with a spent budget).
    #[cfg(test)]
    pub(crate) fn with_witness_used(used: u32) -> Self {
        Self {
            cold: None,
            witness_used: used,
        }
    }

    /// Witness queries this scan spent (the privileged cells assert the
    /// production budget spend exactly).
    #[cfg(test)]
    pub(crate) fn witness_used(&self) -> u32 {
        self.witness_used
    }
}

/// One scan's cold survivor: the member plus the minter Arc that keeps
/// its borrow alive. Dropped with the scan; never shared across scans.
pub(in crate::discovery::scan) struct ProcColdMember {
    pub(in crate::discovery::scan) pid: u32,
    pub(in crate::discovery::scan) member: RetainedGroupMember,
    pub(in crate::discovery::scan) _minter: Arc<PidPin>,
}

impl ScanIo for ProcScanIo {
    type Memory = File;

    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        // The survivor's maps for a cold scan, not the dead leader's
        // empty ones; live scans see the ordinary open unchanged.
        if let Some(member) = self.cold_member_for(view.pid()) {
            return Ok(Box::new(member.open_maps()?));
        }
        view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_maps()))
            .map_err(std::io::Error::other)
            .and_then(|file| file.map(|file| Box::new(file) as Box<dyn Read>))
    }

    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(std::io::Error::other)?
    }

    /// The closing generation proof. A warm view proves it through the
    /// metered primitives, one debit (a stop poll plus one charged work
    /// unit) per native call: its mount namespace, then its generation.
    /// A view whose leader exited (now, shown by a missing namespace
    /// link, or earlier) takes only the cold retained-member proof, so
    /// there is one closing path and it never falls back to the warm
    /// leader route.
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        let mut refusal = None;
        let mut admit = || {
            if let Some(reason) = budget.stopped_now() {
                refusal = Some(reason);
                return false;
            }
            match budget.spend(1) {
                Ok(()) => true,
                Err(reason) => {
                    refusal = Some(reason);
                    false
                }
            }
        };
        let cold = if view.cold_filesystem_observed() {
            view.cold_closing_proof(&mut admit)
        } else {
            match view.metered_closing_proof(&mut admit) {
                None => None,
                Some(ClosingProof::Current) => Some(Ok(())),
                Some(ClosingProof::ColdTransition) => view.cold_closing_proof(&mut admit),
                Some(ClosingProof::Failed(reason)) => Some(Err(reason)),
            }
        };
        cold.unwrap_or_else(|| Err(refusal.unwrap_or(WORK_CEILING_REASON).into()))
    }

    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        budget: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        // One range through the stashed survivor when this scan holds
        // it: sequential cold-scan proofs (zombie scans are rare). The
        // member re-proves birth and liveness itself, which subsumes
        // the pin check for a proved survivor.
        if let Some(member) = self.cold_member_for(view.pid()) {
            return Ok(member
                .stat_map_file(start, end)
                .map_err(std::io::Error::other));
        }
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(filesystem
                .mapped_file_metadata(start, end, budget)
                .map(|metadata| {
                    use std::os::unix::fs::MetadataExt;
                    scopekit_identity::file::keys::StatFileId::from_word(
                        metadata.dev(),
                        metadata.ino(),
                    )
                }))
        })
    }

    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<scopekit_identity::file::keys::StatFileId>>, String> {
        // The cold survivor re-proves membership per range; zombie
        // scans are rare, so they keep the sequential reads.
        if self.cold_member_for(view.pid()).is_some() {
            return ranges
                .iter()
                .map(|&(start, end)| self.range_identity(view, start, end, budget))
                .collect();
        }
        // One filesystem proof brackets the whole group: `with_filesystem`
        // validates the pinned generation and mount namespace before
        // and after the batch, where the per-range path re-validated
        // around every range. The pidfd pin makes exit one-way, so a
        // mid-batch exit still fails the after-check; each range's
        // own stat and error are unchanged.
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(ranges
                .iter()
                .map(|&(start, end)| {
                    filesystem
                        .mapped_file_metadata(start, end, budget)
                        .map(|metadata| {
                            use std::os::unix::fs::MetadataExt;
                            scopekit_identity::file::keys::StatFileId::from_word(
                                metadata.dev(),
                                metadata.ino(),
                            )
                        })
                })
                .collect())
        })
    }

    fn mapped_files(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Vec<Option<RangeFile>> {
        use std::os::unix::fs::MetadataExt as _;
        let unknown = vec![None; ranges.len()];
        if self.cold_member_for(view.pid()).is_some() {
            return unknown;
        }
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(ranges
                .iter()
                .map(|&(start, end)| {
                    let file = filesystem.mapped_file_metadata(start, end, budget).ok()?;
                    Some((
                        scopekit_identity::file::keys::StatFileId::from_word(
                            file.dev(),
                            file.ino(),
                        ),
                        scopekit_identity::file::change::pin_from_metadata(&file),
                        file.dev(),
                    ))
                })
                .collect())
        })
        .unwrap_or(unknown)
    }

    fn prove_original_file(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        self.prove_original_file_diagnosed(view, file, held, key, range, budget)
            .verdict
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        // Explicit userspace loads no BPF: the deep-scan witness stays
        // off with its named reason, spending neither budget nor query.
        if budget.explicit_userspace() {
            return WitnessOutcome {
                verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
                diagnosis: Some(WitnessDiagnosis {
                    stage: WitnessStage::ExplicitUserspace,
                }),
            };
        }
        // The per-scan budget spends before the run: a failed attempt
        // still spends, and exhaustion refuses without running. The
        // deep scan keeps its single trigger range; only the sweep
        // passes every refused range of the key. A pass over a cgroup has one
        // share for all its programs instead.
        if budget.has_collection_work() {
            return prove_original_file_diagnosed(view.pid(), file, held, key, &[range], budget);
        }
        if self.witness_used >= OVERLAY_WITNESS_QUERIES_PER_SCAN {
            return WitnessOutcome {
                verdict: WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
                diagnosis: None,
            };
        }
        self.witness_used += 1;
        prove_original_file_diagnosed(view.pid(), file, held, key, &[range], budget)
    }

    fn lower_candidates(
        &mut self,
        view: &ProcessView,
        merged: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        // The target's own table through the retained view (never the
        // observer's): the mountpoints match the merged path there. The
        // lowerdir paths the table names resolve in the mounter's
        // namespace instead (see `open_lower_candidate`). A read failure
        // propagates with its exact text (a budget stop keeps its stop
        // for the continuation filters); only a normalization failure
        // names nothing.
        let mut mounts = MountTableCache::default();
        let ((), text) = view.open_then_cached_mountinfo(|_| Ok(()), &mut mounts, budget)?;
        let Some(normalized) = merged
            .to_str()
            .and_then(crate::discovery::identity::normalize_target_path)
        else {
            return Ok(Vec::new());
        };
        Ok(lower_candidates_from_mountinfo(
            text,
            Path::new(&normalized),
        ))
    }

    fn open_lower_candidate(
        &mut self,
        view: &ProcessView,
        candidate: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        // Lowerdir paths are recorded at mount time in the mounter's
        // namespace — the observer's for every container runtime, shared
        // for loop mounts — so they open here, never under the target's
        // root (a container cannot see its own lowerdirs).
        let _ = (view, budget);
        open_object(candidate).map_err(String::from)
    }

    fn note_cold_member(&mut self, pid: u32, member: RetainedGroupMember, minter: Arc<PidPin>) {
        self.cold = Some(ProcColdMember {
            pid,
            member,
            _minter: minter,
        });
    }

    fn cold_member_for(&self, pid: u32) -> Option<&RetainedGroupMember> {
        self.cold
            .as_ref()
            .filter(|cold| cold.pid == pid)
            .map(|cold| &cold.member)
    }

    fn accepts_cold_member(&self) -> bool {
        true
    }
}
