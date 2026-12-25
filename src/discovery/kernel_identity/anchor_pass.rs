//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/kernel_identity.rs
//!
//! Anchor pass preparation, installation and member reads.

use super::*;

pub(super) struct Candidate<'p> {
    pub(super) keys: BTreeSet<ObjectKey>,
    pub(super) slot: Slot,
    pub(super) file: AnchorFile<'p>,
}

/// `read_run` returns completed bytes only: its descriptors close before
/// this owner can release its arena, then its scanner-opened files.
pub(crate) struct AnchorPass<'p> {
    pub(super) arena: Option<AnchorArena>,
    #[cfg(test)]
    pub(super) after_arena: Option<DropObserver>,
    pub(super) candidates: Vec<Candidate<'p>>,
    #[cfg(test)]
    pub(super) after_files: Option<DropObserver>,
    pub(crate) fallback: BTreeMap<ObjectKey, AnchorDeny>,
    pub(super) expected_matches: BTreeMap<(ObjectKey, PinnedObjectId), BTreeSet<Slot>>,
    pub(super) expected_examined: BTreeMap<ObjectKey, BTreeSet<Slot>>,
    #[cfg(test)] // Custody/alias observations only; never proof authority.
    pub(super) expected: BTreeMap<ObjectKey, BTreeSet<Slot>>,
    pub(super) reservations: ReservationOwner,
    pub(super) binding: Option<PassBinding>,
}

#[derive(Clone)]
pub(super) struct PassBinding {
    pub(super) session: Arc<()>,
    pub(super) generation: u64,
    pub(super) arena_base: u64,
    pub(super) arena_len: u64,
}

impl PassBinding {
    pub(super) fn same_installation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.session, &other.session)
            && self.generation == other.generation
            && self.arena_base == other.arena_base
            && self.arena_len == other.arena_len
    }
}

/// Owns the installed arena and files while exclusively borrowing the loaded
/// object. Scope/configuration cannot be changed through another pass until
/// this guard has released its mappings and files.
pub(crate) struct InstalledAnchorPass<'s, 'p> {
    pub(super) pass: Option<AnchorPass<'p>>,
    pub(super) session: &'s mut IdentitySession,
    pub(super) failed_target: Option<RunFailure>,
    pub(super) target_attempts: u32,
}

impl InstalledAnchorPass<'_, '_> {
    /// This pass's terminal target-run failure, if its run was attempted
    /// and failed. The witness reads it to stage an overdue run.
    pub(crate) fn failed_target(&self) -> Option<RunFailure> {
        self.failed_target
    }

    /// A raw target read without a charged batch: custody probing only, not
    /// a proof attempt, so it never consumes the per-pass attempt budget.
    pub(crate) fn read_target(
        &mut self,
        pid: Option<std::os::fd::BorrowedFd<'_>>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, &'static str> {
        self.read_target_typed(pid, deadline, max_bytes)
            .map_err(|_| "identity target run is unavailable")
    }

    pub(super) fn read_target_typed(
        &mut self,
        pid: Option<std::os::fd::BorrowedFd<'_>>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        let pass = self.pass.as_mut().expect("installed guard owns its pass");
        let lease = pass
            .reservations
            .immediate()
            .transient()
            .map_err(|_| RunFailure::FdHeadroom)?;
        let result = pass.read_run_typed(self.session, RunKind::Target, pid, deadline, max_bytes);
        // The concrete read closes iterator/link before this lease or the
        // enclosing guard can release the arena and examined files.
        drop(lease);
        result
    }

    pub(super) fn read_member_typed(
        &mut self,
        selector: ValidatedMemberSelector<'_>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        let pass = self.pass.as_mut().expect("installed guard owns its pass");
        let lease = pass
            .reservations
            .immediate()
            .transient()
            .map_err(|_| RunFailure::FdHeadroom)?;
        let result = pass.read_run_member(self.session, selector, deadline, max_bytes);
        // The concrete read closes iterator/link before this lease or the
        // enclosing guard can release the arena and examined files.
        drop(lease);
        result
    }

    pub(super) fn replace_target_scope(&mut self, tgids: &[u32]) -> Result<(), RunFailure> {
        let pass = self.pass.as_ref().expect("installed guard owns its pass");
        if !pass.owns_installation(self.session) {
            return Err(RunFailure::Scope);
        }
        let result = match &mut self.session.object {
            SessionObject::Kernel(loaded) => self
                .session
                .scope
                .replace(&mut loaded.ebpf, tgids)
                .map_err(|_| RunFailure::Scope),
            #[cfg(test)]
            SessionObject::Fixture { scope_words, .. } => self
                .session
                .scope
                .fixture_replace_observed(tgids, |word, bits| {
                    scope_words.borrow_mut().insert(word, bits);
                })
                .map_err(|_| RunFailure::Scope),
        };
        if result.is_err() {
            self.session.binding = None;
            self.session.scope.invalidate();
        }
        result
    }

    /// Make the scope permissive for nested pidfd-bound runs (the
    /// bound task's initial-namespace tgid is unknowable, so no
    /// selective bitmap can name it). Same binding discipline as
    /// [`Self::replace_target_scope`].
    pub(super) fn replace_permissive(&mut self) -> Result<(), RunFailure> {
        let pass = self.pass.as_ref().expect("installed guard owns its pass");
        if !pass.owns_installation(self.session) {
            return Err(RunFailure::Scope);
        }
        let result = match &mut self.session.object {
            SessionObject::Kernel(loaded) => self
                .session
                .scope
                .replace_permissive(&mut loaded.ebpf)
                .map_err(|_| RunFailure::Scope),
            #[cfg(test)]
            SessionObject::Fixture { .. } => {
                self.session.scope.replace_permissive_fixture();
                Ok(())
            }
        };
        if result.is_err() {
            self.session.binding = None;
            self.session.scope.invalidate();
        }
        result
    }

    /// Write (`Some`) or reset (`None`) the member-run target, keeping
    /// the installed generation, arena and slot budget. A failed write
    /// invalidates the binding exactly like [`Self::replace_target_scope`]:
    /// a stuck target would hijack later ordinary runs, so nothing may
    /// run on afterwards.
    pub(super) fn replace_member_target(
        &mut self,
        target: Option<(u32, u32)>,
    ) -> Result<(), RunFailure> {
        let pass = self.pass.as_ref().expect("installed guard owns its pass");
        if !pass.owns_installation(self.session) {
            return Err(RunFailure::Scope);
        }
        let Some(binding) = self.session.binding.clone() else {
            return Err(RunFailure::Scope);
        };
        let (target_tgid, target_tid) = target.unwrap_or((0, 0));
        let config = crate::attach::identity_iter::IdentityConfig {
            generation: binding.generation,
            arena_base: binding.arena_base,
            arena_len: binding.arena_len,
            slots: (binding.arena_len / crate::attach::identity_iter::ANCHOR_STRIDE) as u32,
            observer_tgid: std::process::id(),
            target_tgid,
            target_tid,
        };
        let result = self
            .session
            .configure(config)
            .map_err(|_| RunFailure::Scope);
        if result.is_err() {
            self.session.binding = None;
            self.session.scope.invalidate();
        }
        result
    }
}

/// One member (TID-scoped) target run over the validated selector's
/// task: a TID-only iterator link plus its reader. The tid derives
/// privately from retained custody here — callers pass only the
/// validated selector, never a numeric tid.
pub(crate) fn attach_and_read_member_run(
    prog: std::os::fd::BorrowedFd<'_>,
    member: ValidatedMemberSelector<'_>,
    deadline: std::time::Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, OwnedRunError> {
    // Encode once, up front: an encode-time refusal (the target exited
    // before the run) classifies exactly here, and the link below never
    // re-gates the same death as an attempted run.
    let (info, len) = encode_tid_selector(member.tgid(), member.tid()).map_err(|error| {
        OwnedRunError::TargetExited(ProbeError {
            stage: "encode",
            detail: error.to_string(),
        })
    })?;
    let link = link_create_task_vma_tid_encoded(prog, &info, len).map_err(|error| {
        OwnedRunError::Attach(ProbeError {
            stage: "link",
            detail: error.to_string(),
        })
    })?;
    let iter = iter_create(link.as_fd()).map_err(|error| {
        OwnedRunError::Attach(ProbeError {
            stage: "iter",
            detail: error.to_string(),
        })
    })?;
    consume_owned_run(iter, link, deadline, max_bytes).map_err(OwnedRunError::Read)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunFailure {
    Scope,
    AnchorNotInstalled,
    FdHeadroom,
    Deadline,
    Clock,
    StreamInvalid,
    AttachOrRead,
    BelowThreshold,
    TargetLimit,
    /// The member target exited before the run: the pre-syscall gate
    /// refused, so no syscall ran. A dead selector, never an attempted
    /// run — the member branch resets without counting or demoting.
    TargetExited,
}

impl<'p> AnchorPass<'p> {
    pub(crate) fn only_capture_excluded(&self) -> bool {
        self.arena.is_none()
            && !self.fallback.is_empty()
            && self
                .fallback
                .values()
                .all(|reason| *reason == AnchorDeny::CaptureWatched)
    }

    pub(crate) fn prepare_excluding(
        pins: &'p PinnedObjects,
        admitted: impl IntoIterator<Item = (ObjectKey, PinnedObjectId)>,
        custody: ExaminedCustody,
        exclusions: &KernelAnchorExclusions,
    ) -> Self {
        Self::prepare_limits(
            pins,
            admitted,
            custody,
            EXAMINED_ANCHOR_CAP,
            TOTAL_ANCHOR_CAP,
            exclusions,
        )
    }

    #[cfg(test)]
    pub(crate) fn prepare(
        pins: &'p PinnedObjects,
        admitted: impl IntoIterator<Item = (ObjectKey, PinnedObjectId)>,
        custody: ExaminedCustody,
    ) -> Self {
        Self::prepare_limits(
            pins,
            admitted,
            custody,
            EXAMINED_ANCHOR_CAP,
            TOTAL_ANCHOR_CAP,
            &KernelAnchorExclusions::default(),
        )
    }

    pub(super) fn prepare_limits(
        pins: &'p PinnedObjects,
        admitted: impl IntoIterator<Item = (ObjectKey, PinnedObjectId)>,
        mut custody: ExaminedCustody,
        examined_cap: usize,
        total_cap: usize,
        exclusions: &KernelAnchorExclusions,
    ) -> Self {
        let mut pass = Self {
            arena: None,
            #[cfg(test)]
            after_arena: None,
            candidates: Vec::new(),
            #[cfg(test)]
            after_files: None,
            fallback: custody
                .missing
                .into_iter()
                .map(|((_, key), reason)| (key, reason))
                .collect(),
            expected_matches: BTreeMap::new(),
            expected_examined: BTreeMap::new(),
            #[cfg(test)]
            expected: BTreeMap::new(),
            reservations: custody.owner.clone(),
            binding: None,
        };
        let mut admitted_by_id: BTreeMap<PinnedObjectId, BTreeSet<ObjectKey>> = BTreeMap::new();
        for (key, id) in admitted {
            admitted_by_id.entry(id).or_default().insert(key);
        }
        for (id, keys) in admitted_by_id {
            let Some(file) = pins.file_for(id) else {
                for key in keys {
                    pass.fallback.insert(key, AnchorDeny::AnchorNotInstalled);
                }
                continue;
            };
            // One retained ID may have several mapped aliases. Exclude the
            // entire file before allocating or mapping any anchor slot.
            if exclusions.excludes(&keys, &file) {
                for key in keys {
                    pass.fallback.insert(key, AnchorDeny::CaptureWatched);
                }
                continue;
            }
            if pass.candidates.len() >= total_cap.min(TOTAL_ANCHOR_CAP) {
                for key in keys {
                    pass.fallback.insert(key, AnchorDeny::AnchorCap);
                }
                continue;
            }
            pass.candidates.push(Candidate {
                keys,
                slot: Slot(pass.candidates.len() as u32),
                file: AnchorFile::Pinned {
                    id,
                    file,
                    pins: std::marker::PhantomData,
                },
            });
        }
        let callers = &custody.callers;
        custody.candidates.sort_by_key(|held| {
            (
                Reverse(callers.get(&held.examined.key).copied().unwrap_or(0)),
                held.examined.key,
                held.ordinal,
            )
        });
        let mut examined_anchors = 0;
        for held in custody.candidates {
            let keys = BTreeSet::from([held.examined.key]);
            if exclusions.excludes(&keys, &held.file) {
                pass.fallback
                    .insert(held.examined.key, AnchorDeny::CaptureWatched);
                continue;
            }
            if examined_anchors >= examined_cap.min(EXAMINED_ANCHOR_CAP)
                || pass.candidates.len() >= total_cap.min(TOTAL_ANCHOR_CAP)
            {
                pass.fallback
                    .insert(held.examined.key, AnchorDeny::AnchorCap);
                continue;
            }
            pass.candidates.push(Candidate {
                keys,
                slot: Slot(pass.candidates.len() as u32),
                file: AnchorFile::Examined(held),
            });
            examined_anchors += 1;
        }
        if pass.candidates.is_empty() {
            return pass;
        }
        let arena = match AnchorArena::reserve(pass.candidates.len() as u32) {
            Ok(arena) => arena,
            Err(_) => {
                for candidate in &pass.candidates {
                    for key in &candidate.keys {
                        pass.fallback.insert(*key, AnchorDeny::AnchorNotInstalled);
                    }
                }
                pass.candidates.clear();
                return pass;
            }
        };
        pass.candidates.retain(|candidate| {
            let file = candidate.file.file();
            let mapped = file.metadata().is_ok_and(|meta| meta.len() > 0)
                && arena.map_slot(candidate.slot.0, file.as_fd()).is_ok();
            if !mapped {
                for key in &candidate.keys {
                    pass.fallback.insert(*key, AnchorDeny::AnchorNotInstalled);
                }
            }
            mapped
        });
        pass.arena = Some(arena);
        pass
    }

    pub(super) fn accept_anchor_run(
        &mut self,
        bytes: &[u8],
        generation: u64,
    ) -> Result<(), String> {
        self.expected_matches.clear();
        self.expected_examined.clear();
        #[cfg(test)]
        self.expected.clear();
        let run = parse(
            bytes,
            &Expect {
                generation,
                slots: self.arena.as_ref().map_or(0, |arena| {
                    (arena.len() / crate::attach::identity_iter::ANCHOR_STRIDE) as u32
                }),
                // Anchor records carry slots, not tgids, so the parser
                // never consults the scope for this run.
                scope: &BTreeSet::from([std::process::id()]),
                enforce_scope: true,
                mode: RunMode::PerPid,
                run: RunKind::Anchor,
            },
        )
        .map_err(|_| "anchor installation stream is invalid".to_string())?;
        for candidate in &self.candidates {
            let root = match run.anchors.get(&candidate.slot.0) {
                Some(crate::attach::identity_iter::AnchorOutcome::Ok) => candidate.slot,
                Some(crate::attach::identity_iter::AnchorOutcome::Dup(root)) => Slot(*root),
                _ => {
                    for key in &candidate.keys {
                        self.fallback.insert(*key, AnchorDeny::AnchorNotInstalled);
                    }
                    continue;
                }
            };
            // Parser aliases are valid only relative to installed OK records.
            // A failed userspace mapping may leave a reserved slot gap: it
            // cannot supply an alias root even if an injected stream says OK.
            if !self
                .candidates
                .iter()
                .any(|installed| installed.slot == root)
            {
                for key in &candidate.keys {
                    self.fallback.insert(*key, AnchorDeny::AnchorNotInstalled);
                }
                continue;
            }
            for key in &candidate.keys {
                match &candidate.file {
                    AnchorFile::Pinned { id, .. } => {
                        self.expected_matches
                            .entry((*key, *id))
                            .or_default()
                            .insert(root);
                    }
                    AnchorFile::Examined(_) => {
                        self.expected_examined.entry(*key).or_default().insert(root);
                    }
                }
                #[cfg(test)]
                self.expected.entry(*key).or_default().insert(root);
            }
        }
        self.expected_matches
            .retain(|(key, _), _| !self.fallback.contains_key(key));
        self.expected_examined
            .retain(|key, _| !self.fallback.contains_key(key));
        #[cfg(test)]
        self.expected
            .retain(|key, _| !self.fallback.contains_key(key));
        Ok(())
    }

    pub(super) fn read_run(
        &mut self,
        session: &IdentitySession,
        run: RunKind,
        pid: Option<std::os::fd::BorrowedFd<'_>>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, &'static str> {
        self.read_run_typed(session, run, pid, deadline, max_bytes)
            .map_err(|_| "identity pass installation is unavailable")
    }

    pub(super) fn owns_installation(&self, session: &IdentitySession) -> bool {
        let Some(binding) = &self.binding else {
            return false;
        };
        session.binding.as_ref().is_some_and(|installed| {
            binding.same_installation(installed)
                && Arc::ptr_eq(&binding.session, &session.token)
                && binding.generation == session.generation
                && self.arena.as_ref().is_some_and(|arena| {
                    arena.base() == binding.arena_base && arena.len() == binding.arena_len
                })
        })
    }

    pub(super) fn read_run_typed(
        &mut self,
        session: &IdentitySession,
        run: RunKind,
        pid: Option<std::os::fd::BorrowedFd<'_>>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        if !self.owns_installation(session) || !session.scope.ready() {
            return Err(RunFailure::Scope);
        }
        session.read(run, pid, deadline, max_bytes)
    }

    pub(super) fn read_run_member(
        &mut self,
        session: &IdentitySession,
        selector: ValidatedMemberSelector<'_>,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunFailure> {
        if !self.owns_installation(session) || !session.scope.ready() {
            return Err(RunFailure::Scope);
        }
        session.read_member(selector, deadline, max_bytes)
    }

    #[cfg(test)]
    pub(super) fn read_fixture_run(
        &mut self,
        iter: std::os::fd::OwnedFd,
        link: std::os::fd::OwnedFd,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, crate::attach::identity_iter::ReadError> {
        crate::attach::identity_iter::consume_owned_run(iter, link, deadline, max_bytes)
    }
}
