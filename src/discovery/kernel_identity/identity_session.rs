//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/kernel_identity.rs
//!
//! The loaded identity iterator session.

use super::*;

#[cfg(test)]
pub(super) struct DropObserver(pub(super) Option<Box<dyn FnOnce()>>);

#[cfg(test)]
impl Drop for DropObserver {
    fn drop(&mut self) {
        if let Some(observe) = self.0.take() {
            observe();
        }
    }
}

/// The scope tracker belongs to this one fresh object; a failed replacement
/// cannot be bypassed by calling its iterator with an unrelated ready tracker.
pub(crate) struct IdentitySession {
    pub(super) object: SessionObject,
    pub(super) scope: ScopeBitmap,
    pub(super) generation: u64,
    pub(super) token: Arc<()>,
    pub(super) binding: Option<PassBinding>,
    pub(super) sticky: Option<KernelSticky>,
    pub(super) consecutive_deadlines: u32,
    pub(super) fallback: KernelFallbackLedger,
}

pub(super) enum SessionObject {
    Kernel(StrictIdentity),
    #[cfg(test)]
    Fixture {
        _object: File,
        anchor: Vec<u8>,
        target: Vec<u8>,
        config: Option<crate::attach::identity_iter::IdentityConfig>,
        fail_config: bool,
        /// Writes allowed before `fail_config` starts failing.
        fail_config_after: usize,
        reads: std::cell::Cell<usize>,
        target_steps: std::cell::RefCell<std::collections::VecDeque<FixtureTarget>>,
        target_trace: Arc<std::sync::Mutex<FixtureRunTrace>>,
        scope_words: std::cell::RefCell<BTreeMap<u32, u64>>,
        /// The fixture's own run limit, so that a loaded machine cannot turn
        /// a scripted run into a deadline fallback.
        target_run_limit: std::time::Duration,
    },
}

#[cfg(test)]
pub(super) enum FixtureTarget {
    Bytes(Vec<u8>),
    Deadline(Vec<u8>),
    Failure(RunFailure),
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct FixtureRunTrace {
    pub(super) scopes: Vec<BTreeSet<u32>>,
    pub(super) concrete_runs: usize,
    pub(super) closed: Vec<(tests::ClosedFdEvidence, tests::ClosedFdEvidence)>,
    pub(super) outcomes: Vec<Result<(), RunFailure>>,
    pub(super) pidfds: Vec<Option<i32>>,
    /// The member target per target run (`Some` exactly for TID runs),
    /// aligned with `scopes`/`pidfds`/`outcomes`.
    pub(super) tids: Vec<Option<(u32, u32)>>,
    /// Every config write attempt, in order (install, member target,
    /// reset): the exact bytes each call carried.
    pub(super) config_writes: Vec<crate::attach::identity_iter::IdentityConfig>,
}

#[cfg(test)]
impl FixtureRunTrace {
    pub(super) fn all_concrete_runs_closed(&self) -> bool {
        self.concrete_runs == self.closed.len()
            && self
                .closed
                .iter()
                .all(|(iterator, link)| iterator.was_closed() && link.was_closed())
    }
}

pub(super) fn probe_succeeded(
    report: &crate::attach::identity_iter::FunctionalProbeReport,
) -> bool {
    use crate::attach::identity_iter::{AnchorOutcome, TargetVerdict};
    // The emitter check is numbering-aware: the pidfd-bound nested run
    // proves the single emitter is the child by construction, while its
    // initial-namespace tgid is unknowable to compare by number.
    let single_emitter = if crate::pidns::numbering().agrees() {
        report.pids_seen == [report.child_pid]
    } else {
        report.pids_seen.len() == 1
    };
    report.anchor_outcomes == [(0, AnchorOutcome::Ok), (1, AnchorOutcome::Ok)]
        && report.hardlink_verdict == TargetVerdict::Slot(0)
        && report.second_verdict == TargetVerdict::Slot(1)
        && report.copy_verdict == TargetVerdict::Unmatched
        && single_emitter
        && report.demoted_pids.is_empty()
        && report.stale_unmatched
}

/// Why the witness session failed to load, with the underlying
/// error. [`IdentitySession::probe_and_load`] collapses these to its
/// two static strings; the overlay witness maps them to stages instead.
#[derive(Debug)]
pub(crate) enum IdentityLoadFailure {
    /// The strict object load failed.
    ObjectLoad(crate::attach::identity_iter::LoadError),
    /// The functional probe failed at its stage.
    ProbeFailed(crate::attach::identity_iter::ProbeError),
    /// The functional probe ran but its report failed the checks.
    ProbeMismatch,
}

impl IdentitySession {
    #[cfg(test)]
    pub(super) fn install_unowned_for_test<'p>(
        &mut self,
        pass: AnchorPass<'p>,
        generation: u64,
        deadline: std::time::Instant,
    ) -> Result<AnchorPass<'p>, &'static str> {
        self.install_pass(pass, generation, deadline)
    }

    pub(crate) fn probe_and_load(
        btf: &aya::Btf,
        dir: &std::path::Path,
    ) -> Result<Self, &'static str> {
        Self::probe_and_load_detailed(btf, dir).map_err(|failure| match failure {
            IdentityLoadFailure::ObjectLoad(_) => "identity object load failed",
            IdentityLoadFailure::ProbeFailed(_) | IdentityLoadFailure::ProbeMismatch => {
                "identity functional probe failed"
            }
        })
    }

    pub(crate) fn probe_and_load_detailed(
        btf: &aya::Btf,
        dir: &std::path::Path,
    ) -> Result<Self, IdentityLoadFailure> {
        let loaded = probe_then_fresh(
            || {
                crate::attach::identity_iter::load_identity_object_strict(btf)
                    .map_err(IdentityLoadFailure::ObjectLoad)
            },
            |loaded| {
                let report = crate::attach::identity_iter::run_functional_probe(dir, loaded, 1)
                    .map_err(IdentityLoadFailure::ProbeFailed)?;
                if probe_succeeded(&report) {
                    Ok(())
                } else {
                    Err(IdentityLoadFailure::ProbeMismatch)
                }
            },
        )?;
        Ok(Self {
            object: SessionObject::Kernel(loaded),
            scope: ScopeBitmap::default(),
            generation: 0,
            token: Arc::new(()),
            binding: None,
            sticky: None,
            consecutive_deadlines: 0,
            fallback: KernelFallbackLedger::default(),
        })
    }

    pub(crate) fn replace_scope(&mut self, tgids: &[u32]) -> Result<(), &'static str> {
        self.binding = None;
        match &mut self.object {
            SessionObject::Kernel(loaded) => self
                .scope
                .replace(&mut loaded.ebpf, tgids)
                .map_err(|_| "identity scope is unavailable"),
            #[cfg(test)]
            SessionObject::Fixture { scope_words, .. } => {
                self.scope.fixture_replace_observed(tgids, |word, bits| {
                    scope_words.borrow_mut().insert(word, bits);
                })
            }
        }
    }

    /// The time one target run of this session may take.
    pub(super) fn target_run_limit(&self) -> std::time::Duration {
        #[cfg(test)]
        if let SessionObject::Fixture {
            target_run_limit, ..
        } = &self.object
        {
            return *target_run_limit;
        }
        super::kernel_proof::TARGET_RUN_LIMIT
    }

    pub(super) fn configure(
        &mut self,
        config: crate::attach::identity_iter::IdentityConfig,
    ) -> Result<(), &'static str> {
        match &mut self.object {
            SessionObject::Kernel(loaded) => {
                crate::attach::identity_iter::write_identity_config(&mut loaded.ebpf, &config)
                    .map_err(|_| "identity anchor configuration failed")
            }
            #[cfg(test)]
            SessionObject::Fixture {
                config: installed,
                fail_config,
                fail_config_after,
                target_trace,
                ..
            } => {
                // Attempts record before the gate, so a failed write
                // still shows the bytes it carried.
                target_trace.lock().unwrap().config_writes.push(config);
                if *fail_config {
                    if *fail_config_after > 0 {
                        *fail_config_after -= 1;
                    } else {
                        return Err("injected configuration failure");
                    }
                }
                *installed = Some(config);
                Ok(())
            }
        }
    }

    pub(super) fn read(
        &self,
        run: RunKind,
        pid: Option<std::os::fd::BorrowedFd<'_>>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        match &self.object {
            SessionObject::Kernel(loaded) => {
                let program = match run {
                    RunKind::Anchor => &loaded.anchor_fd,
                    RunKind::Target => &loaded.target_fd,
                };
                crate::attach::identity_iter::attach_and_read_run_typed(
                    program.as_fd(),
                    pid,
                    deadline,
                    max_bytes,
                )
                .map_err(|error| match error {
                    crate::attach::identity_iter::OwnedRunError::Attach(_) => {
                        RunFailure::AttachOrRead
                    }
                    // Unreachable on the ordinary path (its attach never
                    // pre-screens a member target); fail closed as any
                    // other attach error if it ever arrives.
                    crate::attach::identity_iter::OwnedRunError::TargetExited(_) => {
                        RunFailure::AttachOrRead
                    }
                    crate::attach::identity_iter::OwnedRunError::Read(error) => error.into(),
                })
            }
            #[cfg(test)]
            SessionObject::Fixture { .. } => Self::run_fixture_target(
                &self.object,
                run,
                pid.map(|fd| std::os::fd::AsRawFd::as_raw_fd(&fd)),
                None,
                deadline,
                max_bytes,
            ),
        }
    }

    /// One member (TID-scoped) target run over the validated selector's
    /// task. The tid selects the task only at attach; generation proof
    /// stays the confirm path's job.
    pub(super) fn read_member(
        &self,
        selector: ValidatedMemberSelector<'_>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        match &self.object {
            SessionObject::Kernel(loaded) => {
                attach_and_read_member_run(loaded.target_fd.as_fd(), selector, deadline, max_bytes)
                    .map_err(|error| match error {
                        OwnedRunError::Attach(_) => RunFailure::AttachOrRead,
                        OwnedRunError::TargetExited(_) => RunFailure::TargetExited,
                        OwnedRunError::Read(error) => error.into(),
                    })
            }
            #[cfg(test)]
            SessionObject::Fixture { .. } => Self::run_fixture_target(
                &self.object,
                RunKind::Target,
                None,
                Some((selector.tgid(), selector.tid())),
                deadline,
                max_bytes,
            ),
        }
    }

    /// Scripted target/anchor consumption shared by ordinary and member
    /// runs: identical bytes, accounting and evidence, with the pidfd
    /// and member-target recordings supplied per run kind.
    #[cfg(test)]
    pub(super) fn run_fixture_target(
        object: &SessionObject,
        run: RunKind,
        pid_record: Option<i32>,
        member: Option<(u32, u32)>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        let SessionObject::Fixture {
            anchor,
            target,
            reads,
            target_steps,
            target_trace,
            scope_words,
            ..
        } = object
        else {
            unreachable!("fixture runs need the fixture object")
        };
        use std::os::unix::fs::FileExt;
        reads.set(reads.get() + 1);
        let step = (run == RunKind::Target)
            .then(|| target_steps.borrow_mut().pop_front())
            .flatten();
        let scope: BTreeSet<_> = scope_words
            .borrow()
            .iter()
            .flat_map(|(&word, &bits)| {
                (0..64)
                    .filter_map(move |bit| (bits & (1u64 << bit) != 0).then_some(word * 64 + bit))
            })
            .collect();
        if run == RunKind::Target {
            let mut trace = target_trace.lock().unwrap();
            trace.scopes.push(scope);
            trace.pidfds.push(pid_record);
            trace.tids.push(member);
        }
        if let Some(FixtureTarget::Failure(reason)) = step {
            target_trace.lock().unwrap().outcomes.push(Err(reason));
            return Err(reason);
        }
        let bytes = match &step {
            Some(FixtureTarget::Bytes(bytes) | FixtureTarget::Deadline(bytes)) => bytes,
            _ => match run {
                RunKind::Anchor => anchor,
                RunKind::Target => target,
            },
        };
        let (file, file_path) = tempfile::NamedTempFile::new().unwrap().into_parts();
        file.write_at(bytes, 0).unwrap();
        let (link, link_path) = tempfile::NamedTempFile::new().unwrap().into_parts();
        let tokens = (tests::FdToken::of(&file), tests::FdToken::of(&link));
        if run == RunKind::Target {
            target_trace.lock().unwrap().concrete_runs += 1;
        }
        let read_deadline = if matches!(step, Some(FixtureTarget::Deadline(_))) {
            std::time::Instant::now() - std::time::Duration::from_millis(1)
        } else {
            deadline
        };
        let result = crate::attach::identity_iter::consume_owned_run(
            file.into(),
            link.into(),
            read_deadline,
            max_bytes,
        )
        .map_err(RunFailure::from);
        let closed = (
            tests::ClosedFdEvidence::capture(tokens.0, file_path),
            tests::ClosedFdEvidence::capture(tokens.1, link_path),
        );
        if run == RunKind::Target {
            let mut trace = target_trace.lock().unwrap();
            trace.closed.push(closed);
            trace
                .outcomes
                .push(result.as_ref().map(|_| ()).map_err(|reason| *reason));
        }
        result
    }

    /// D3d capture disclosure input: the session-owned fallback totals
    /// (affected passes/PIDs/keys with the first finite reason). Read-only:
    /// the ledger, sticky status and counters stay session-owned.
    pub(crate) fn fallback_totals(&self) -> KernelFallbackTotals {
        self.fallback.totals()
    }

    /// Reset the deadline streak before one witness query. The witness
    /// session is process-wide, so three consecutive overdue runs would
    /// otherwise stick `Deadlines` for the rest of a long inventory — a
    /// load spike blacking out every later query. Each query starts
    /// fresh; only the deadline streak resets, never a `StreamInvalid`
    /// stick (a corrupt stream stays stuck).
    pub(crate) fn reset_witness_deadline_streak(&mut self) {
        self.consecutive_deadlines = 0;
        if self.sticky == Some(KernelSticky::Deadlines) {
            self.sticky = None;
        }
    }

    /// Install only this pass's observer anchors. Target-range proof belongs
    /// to D3c. A generation is spent before I/O so a failed pass cannot reuse it.
    pub(crate) fn install_anchors<'s, 'p>(
        &'s mut self,
        pass: AnchorPass<'p>,
        generation: u64,
        deadline: std::time::Instant,
    ) -> Result<InstalledAnchorPass<'s, 'p>, &'static str> {
        let pass = self.install_pass(pass, generation, deadline)?;
        Ok(InstalledAnchorPass {
            pass: Some(pass),
            session: self,
            failed_target: None,
            target_attempts: 0,
        })
    }

    pub(super) fn install_pass<'p>(
        &mut self,
        pass: AnchorPass<'p>,
        generation: u64,
        deadline: std::time::Instant,
    ) -> Result<AnchorPass<'p>, &'static str> {
        self.binding = None;
        self.scope.invalidate();
        self.fallback.begin_pass();
        let result = self.install_pass_inner(pass, generation, deadline);
        if result.is_err() {
            self.binding = None;
            self.scope.invalidate();
        }
        result
    }

    pub(super) fn install_pass_inner<'p>(
        &mut self,
        mut pass: AnchorPass<'p>,
        generation: u64,
        deadline: std::time::Instant,
    ) -> Result<AnchorPass<'p>, &'static str> {
        pass.expected_matches.clear();
        pass.expected_examined.clear();
        #[cfg(test)]
        pass.expected.clear();
        if generation <= self.generation || generation >= u64::from(u32::MAX) {
            return Err("identity generation is unavailable");
        }
        self.generation = generation;
        let Some(arena) = pass.arena.as_ref() else {
            return Err("identity anchor arena is unavailable");
        };
        let slots = (arena.len() / crate::attach::identity_iter::ANCHOR_STRIDE) as u32;
        let config = arena.config(
            generation,
            slots,
            crate::attach::identity_iter::observer_tgid_for_config(),
        );
        // The anchor program never reads the scope bitmap (see
        // `p11_anchor_vma`), and every nested target run re-establishes
        // the permissive bitmap before reading: a nested install skips
        // the selective write, saving a full clear plus refill (~131k
        // bpf syscalls) per pass inside the witness deadline. The ready
        // latch still authorizes the anchor run below.
        if !crate::pidns::numbering().agrees() {
            self.scope.mark_ready_without_write();
        } else {
            self.replace_scope(&[std::process::id()])?;
        }
        self.configure(config)?;
        let binding = PassBinding {
            session: self.token.clone(),
            generation,
            arena_base: arena.base(),
            arena_len: arena.len(),
        };
        pass.binding = Some(binding.clone());
        self.binding = Some(binding);
        let pid_lease = pass
            .reservations
            .immediate()
            .pin()
            .map_err(|_| "identity anchor FD headroom is unavailable")?;
        let pid = crate::attach::identity_iter::open_pidfd(std::process::id())
            .map_err(|_| "identity anchor observer is unavailable")?;
        let run_lease = pass
            .reservations
            .immediate()
            .transient()
            .map_err(|_| "identity anchor FD headroom is unavailable")?;
        let result = pass.read_run(
            self,
            RunKind::Anchor,
            Some(pid.as_fd()),
            deadline,
            (slots as usize + 1) * crate::attach::identity_iter::RECORD_LEN,
        );
        drop(run_lease);
        drop(pid);
        drop(pid_lease);
        let bytes = result?;
        pass.accept_anchor_run(&bytes, generation)
            .map_err(|_| "identity anchor installation failed")?;
        Ok(pass)
    }
}

/// The probe mutates scope/config/generation. Production requires a distinct
/// fresh strict-loaded object after the complete probe owner has been dropped.
pub(super) fn probe_then_fresh<L, E>(
    mut load: impl FnMut() -> Result<L, E>,
    probe: impl FnOnce(&mut L) -> Result<(), E>,
) -> Result<L, E> {
    let mut loaded = load()?;
    probe(&mut loaded)?;
    drop(loaded);
    load()
}
