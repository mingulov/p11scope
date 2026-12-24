//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProducerProgram {
    UProbe(&'static str),
    RawTracePoint(&'static str),
    BtfTracePoint(&'static str),
    InstanceHook(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ProbeSide {
    Return,
    Entry,
}

/// How one individually attached (dynamic loader/export, diagnostic)
/// hook is linked: a perf `uprobe` in aya's link table, or a raw
/// uprobe-multi link fd outside it. The program, hook identity and
/// registry handling are identical; only the link lifetime differs (aya
/// detach vs drop).
pub(super) enum IndividualLinkId {
    Perf(UProbeLinkId),
    Multi(OwnedFd),
}

/// The Session's link registry with a revision that moves on every
/// mutable borrow. A resumable reader (the cadence receipt proof) keeps
/// its walk position only while the revision it started under still
/// holds; shared reads leave it alone. Any `&mut` access counts as a
/// change, so a borrow that only looked still restarts the reader
/// (conservative, never stale).
pub(super) struct RevisedLinks {
    pub(super) links: Vec<RegisteredLink>,
    pub(super) revision: u64,
}

impl RevisedLinks {
    pub(super) fn new() -> Self {
        Self {
            links: Vec::new(),
            revision: 0,
        }
    }
}

impl std::ops::Deref for RevisedLinks {
    type Target = Vec<RegisteredLink>;
    fn deref(&self) -> &Self::Target {
        &self.links
    }
}

impl std::ops::DerefMut for RevisedLinks {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.revision = self.revision.wrapping_add(1);
        &mut self.links
    }
}

/// One link whose lifetime this session owns. Static, loader/export, and
/// lifecycle links all remain in this one registry.
pub(super) enum RegisteredLink {
    UProbe {
        program: &'static str,
        slot: u32,
        id: UProbeLinkId,
        registration: Option<pid_continuity::RegistrationId>,
    },
    /// One attached multi group side outside Aya's link table: the
    /// program, its member slots, and the live link fds (one per bisect
    /// leaf). Detach is drop: closing the fds detaches the links.
    MultiUProbe {
        program: &'static str,
        slots: Vec<u32>,
        fds: Vec<OwnedFd>,
        registration: Option<pid_continuity::RegistrationId>,
    },
    RawTracePoint {
        program: &'static str,
        id: RawTracePointLinkId,
    },
    BtfTracePoint {
        program: &'static str,
        id: BtfTracePointLinkId,
    },
    DiagnosticUProbe {
        program: &'static str,
        id: IndividualLinkId,
    },
    DynamicUProbe {
        program: &'static str,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        abi: Option<HookAbi>,
        id: IndividualLinkId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DynamicExportIdentity {
    pub(crate) object: PinnedObjectId,
    pub(crate) file_offset: u64,
    pub(crate) cookie: u64,
    pub(crate) abi: HookAbi,
}

pub(super) fn dynamic_export_snapshot_with<T>(
    links: &[T],
    context: LoaderContextId,
    mut identity: impl FnMut(&T) -> (LoaderContextId, Option<DynamicExportIdentity>),
) -> Vec<DynamicExportIdentity> {
    let mut snapshot = Vec::new();
    for link in links {
        let (linked_context, export) = identity(link);
        if linked_context != context {
            continue;
        }
        if let Some(export) = export
            && !snapshot.contains(&export)
        {
            snapshot.push(export);
        }
    }
    snapshot
}

impl RegisteredLink {
    pub(super) fn producer(&self) -> ProducerProgram {
        match self {
            Self::UProbe { program, .. }
            | Self::MultiUProbe { program, .. }
            | Self::DynamicUProbe { program, .. }
            | Self::DiagnosticUProbe { program, .. } => ProducerProgram::UProbe(program),
            Self::RawTracePoint { program, .. } => ProducerProgram::RawTracePoint(program),
            Self::BtfTracePoint { program, .. } => ProducerProgram::BtfTracePoint(program),
        }
    }

    pub(super) fn slots(&self) -> &[u32] {
        match self {
            Self::UProbe { slot, .. } => std::slice::from_ref(slot),
            Self::MultiUProbe { slots, .. } => slots,
            Self::RawTracePoint { .. }
            | Self::BtfTracePoint { .. }
            | Self::DiagnosticUProbe { .. }
            | Self::DynamicUProbe { .. } => &[],
        }
    }

    pub(super) fn context(&self) -> Option<LoaderContextId> {
        match self {
            Self::DynamicUProbe { context, .. } => Some(*context),
            Self::UProbe { .. }
            | Self::MultiUProbe { .. }
            | Self::RawTracePoint { .. }
            | Self::BtfTracePoint { .. }
            | Self::DiagnosticUProbe { .. } => None,
        }
    }
}

pub(super) fn links_cover_slot(links: &[RegisteredLink], slot: u32) -> bool {
    links.iter().any(|link| link.slots().contains(&slot))
}

/// One statically attached slot's exact reattach facts: the descriptor the
/// attach used plus the pinned path/ABI it resolved. Retained so a
/// multi-group rebuild can reattach surviving siblings without re-deriving
/// identity; facts survive exactly while a link does.
#[derive(Debug)]
pub(crate) struct RetainedStaticTarget {
    pub(super) slot: Slot,
    pub(super) path: PathBuf,
    pub(super) abi: ElfAbi,
    pub(super) held: Option<crate::discovery::identity::RetainedInventoryTarget>,
}

impl Clone for RetainedStaticTarget {
    fn clone(&self) -> Self {
        Self {
            slot: self.slot.clone(),
            path: self.path.clone(),
            abi: self.abi,
            held: self.held.as_ref().map(|target| target.share()),
        }
    }
}

impl RetainedStaticTarget {
    pub(super) fn retirement_lease(&self) -> Option<Arc<std::fs::File>> {
        self.held.as_ref().map(|target| target.retirement_lease())
    }
}

/// Retains exact reattach facts for every requested slot that gained a
/// link. Reattach overwrites: a replacement's new descriptor supersedes
/// the frozen one the rebuild pruned.
/// Retain the successfully attached static targets. Production and host
/// tests share this retention over their own attach outcomes.
pub(crate) fn retain_from_successful(
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    targets: &[Slot],
    attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
    successful: &BTreeSet<StaticEndpoint>,
) {
    let linked: BTreeSet<u32> = successful.iter().map(|(slot, _)| *slot).collect();
    for slot in targets {
        if !linked.contains(&slot.index) {
            continue;
        }
        let (path, abi) = attach_targets
            .get(&slot.index)
            .expect("every selected target has retained pinned facts");
        retained.insert(
            slot.index,
            RetainedStaticTarget {
                slot: slot.clone(),
                path: path.clone(),
                abi: *abi,
                held: None,
            },
        );
    }
}

/// Drops retained facts for slots with no remaining link. The rebuild
/// consults facts only for link-carrying survivors, so pruning is what
/// keeps a detached slot's descriptor from ever reattaching stale.
pub(super) fn prune_linkless_retained(
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    links: &[RegisteredLink],
) {
    retained.retain(|slot, _| links_cover_slot(links, *slot));
}

/// Invalidate selected registration facts before taking ownership out of the
/// live registry. The native detach callback cannot see an old valid stamp.
pub(super) fn extract_selected_links(
    links: &mut Vec<RegisteredLink>,
    pairs: &mut pid_continuity::PairBook,
    mut select: impl FnMut(&RegisteredLink) -> bool,
) -> Vec<RegisteredLink> {
    let selected: Vec<_> = links.iter().map(&mut select).collect();
    let affected = links
        .iter()
        .zip(&selected)
        .filter(|(_, selected)| **selected)
        .flat_map(|(link, _)| link.slots().iter().copied())
        .collect();
    pairs.invalidate(&affected);
    let mut taken = Vec::new();
    let mut retained = Vec::new();
    for (link, selected) in std::mem::take(links).into_iter().zip(selected) {
        if selected {
            taken.push(link);
        } else {
            retained.push(link);
        }
    }
    *links = retained;
    taken
}

/// The exhaustion remedy tail: the process-limit raise for `EMFILE`
/// (byte-identical to the historical wording), the system-table note
/// for `ENFILE` — which must never misdirect to `ulimit`.
pub(super) fn exhaustion_remedy(enfile: bool) -> &'static str {
    if enfile {
        "the system file table is full (ENFILE)"
    } else {
        "raise RLIMIT_NOFILE (ulimit -n) and retry"
    }
}

/// Explicit failure for a slot left without a completed pair when fd exhaustion
/// stops attachment. Callers detach and deactivate exactly the failed indices,
/// so an unlisted slot would stay link-less or keep an entry-less return link.
pub(super) fn unfinished_after_exhaustion(slot: u32, enfile: bool) -> (u32, String) {
    (
        slot,
        format!(
            "fd table exhausted before slot {slot} was fully attached; {}",
            exhaustion_remedy(enfile)
        ),
    )
}

pub(super) fn exhausted_multi(
    slot: u32,
    endpoints: usize,
    links: usize,
    enfile: bool,
) -> (u32, String) {
    (
        slot,
        format!(
            "fd table exhausted attaching slot {slot} ({endpoints} endpoints across {links} links); {}",
            exhaustion_remedy(enfile)
        ),
    )
}

/// True when the attach error chain bottoms out at handle exhaustion
/// ([`is_handle_exhaustion_errno`](crate::fd_budget::is_handle_exhaustion_errno)):
/// the fd table is full, so every further link would fail identically.
pub(crate) fn is_fd_exhaustion(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<io::Error>(),
            Some(io)
                if io
                    .raw_os_error()
                    .is_some_and(crate::fd_budget::is_handle_exhaustion_errno)
        )
    })
}

/// The first open(2)-family errno in the attach error chain, if any: the
/// exhaustion summaries name the full table from it (`ENFILE` is the
/// system table, not the process limit). `None` only when no io cause
/// exists — impossible beside a true [`is_fd_exhaustion`].
pub(super) fn attach_chain_errno(error: &anyhow::Error) -> Option<i32> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>()?.raw_os_error())
}

/// A pinned provider object changed (its bytes, or the file was replaced
/// or deleted) between the pin and the attach. Typed so the
/// unsupported-environment hint below never dresses it up as a missing
/// privilege: the environment is fine, the provider file moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PinnedProviderChanged;

impl std::fmt::Display for PinnedProviderChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "a pinned provider object changed before attach; refusing to observe changed bytes",
        )
    }
}

impl std::error::Error for PinnedProviderChanged {}

/// The same cause seen by the post-attach recheck: the provider changed
/// while its probes were being attached. Typed like
/// [`PinnedProviderChanged`] so it never gains the environment hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PinnedProviderChangedWhileAttaching;

impl std::fmt::Display for PinnedProviderChangedWhileAttaching {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "a pinned provider object changed while attaching; refusing to observe changed bytes",
        )
    }
}

impl std::error::Error for PinnedProviderChangedWhileAttaching {}

/// Whether one error chain carries a typed changed-provider cause
/// (before or while attaching).
pub(crate) fn is_pinned_provider_changed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<PinnedProviderChanged>().is_some()
            || cause
                .downcast_ref::<PinnedProviderChangedWhileAttaching>()
                .is_some()
    })
}

/// One static original transfers as one owning payload. Keep the native
/// legacy perf representation intact instead of flattening per-CPU leaves.
pub(super) fn take_collected_owned_link(
    ebpf: &mut Ebpf,
    original: RegisteredLink,
) -> Result<OwnedLink> {
    match original {
        RegisteredLink::MultiUProbe { fds, .. } => Ok(OwnedLink::Multi(fds)),
        RegisteredLink::UProbe { program, id, .. } => {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during collected transfer"))?
                .try_into()?;
            Ok(OwnedLink::Probe(probe.take_link(id).with_context(
                || format!("transferring original {program}"),
            )?))
        }
        _ => bail!("collected retirement cannot transfer a nonstatic registration"),
    }
}

/// Move one registered link out of Aya into worker-owned values, without
/// closing anything: singles become `FdLink`s via `take_link` plus
/// `into_fd_links()` (Inventory precedent `activation.rs:433-466`), multis
/// move their fds. A single uprobe id can expand to several `FdLink`s.
/// A link that is not fd-backed detaches synchronously on drop instead
/// and still counts as closed. On the normal detach path the transfer
/// runs after publication, never before a held child's resume; the
/// `Drop` fallback reuses this transfer best-effort and offers no
/// ordering guarantee.
pub(super) fn take_owned_links(ebpf: &mut Ebpf, link: RegisteredLink) -> Result<Vec<OwnedLink>> {
    match link {
        RegisteredLink::MultiUProbe { fds, .. } => Ok(vec![OwnedLink::Multi(fds)]),
        RegisteredLink::UProbe { program, id, .. } => (|| {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            let taken = probe
                .take_link(id)
                .with_context(|| format!("detaching {program}"))?;
            match taken.into_fd_links() {
                Ok(links) => Ok(links.into_iter().map(OwnedLink::Fd).collect()),
                Err(link) => Ok(vec![OwnedLink::Probe(link)]),
            }
        })(),
        RegisteredLink::RawTracePoint { program, id } => (|| {
            let tracepoint: &mut RawTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            let taken = tracepoint
                .take_link(id)
                .with_context(|| format!("detaching {program}"))?;
            Ok(vec![OwnedLink::Fd(taken.into())])
        })(),
        RegisteredLink::BtfTracePoint { program, id } => (|| {
            let tracepoint: &mut BtfTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            let taken = tracepoint
                .take_link(id)
                .with_context(|| format!("detaching {program}"))?;
            Ok(vec![OwnedLink::Fd(taken.into())])
        })(),
        RegisteredLink::DynamicUProbe { program, id, .. }
        | RegisteredLink::DiagnosticUProbe { program, id } => match id {
            IndividualLinkId::Perf(id) => (|| {
                let probe: &mut UProbe = ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing during detach"))?
                    .try_into()?;
                let taken = probe
                    .take_link(id)
                    .with_context(|| format!("detaching {program}"))?;
                match taken.into_fd_links() {
                    Ok(links) => Ok(links.into_iter().map(OwnedLink::Fd).collect()),
                    Err(link) => Ok(vec![OwnedLink::Probe(link)]),
                }
            })(),
            IndividualLinkId::Multi(fd) => Ok(vec![OwnedLink::Multi(vec![fd])]),
        },
    }
}

pub(super) fn detach_registered_link(ebpf: &mut Ebpf, link: RegisteredLink) -> Result<()> {
    match link {
        // Detach is drop: closing the last link fd detaches the kernel
        // link, so moving the fds out here releases every leaf.
        RegisteredLink::MultiUProbe { fds, .. } => {
            drop(fds);
            Ok(())
        }
        RegisteredLink::UProbe { program, id, .. } => (|| {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            probe
                .detach(id)
                .with_context(|| format!("detaching {program}"))
        })(),
        RegisteredLink::RawTracePoint { program, id } => (|| {
            let tracepoint: &mut RawTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            tracepoint
                .detach(id)
                .with_context(|| format!("detaching {program}"))
        })(),
        RegisteredLink::BtfTracePoint { program, id } => (|| {
            let tracepoint: &mut BtfTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            tracepoint
                .detach(id)
                .with_context(|| format!("detaching {program}"))
        })(),
        RegisteredLink::DynamicUProbe { program, id, .. }
        | RegisteredLink::DiagnosticUProbe { program, id } => match id {
            IndividualLinkId::Perf(id) => (|| {
                let probe: &mut UProbe = ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing during detach"))?
                    .try_into()?;
                probe
                    .detach(id)
                    .with_context(|| format!("detaching {program}"))
            })(),
            // Detach is drop: closing the fd detaches the link.
            IndividualLinkId::Multi(fd) => {
                drop(fd);
                Ok(())
            }
        },
    }
}

impl Session {
    pub(super) fn attach_lifecycle_program(
        ebpf: &mut Ebpf,
        program: &'static str,
    ) -> Result<RegisteredLink> {
        if program == "task_newtask" {
            let hook: &mut BtfTracePoint = ebpf
                .program_mut(program)
                .context("required task_newtask program")?
                .try_into()?;
            Ok(RegisteredLink::BtfTracePoint {
                program,
                id: hook.attach()?,
            })
        } else {
            let hook: &mut RawTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("required raw {program} program"))?
                .try_into()?;
            Ok(RegisteredLink::RawTracePoint {
                program,
                id: hook.attach(program)?,
            })
        }
    }

    /// Applies the attachment half of a descriptor downgrade after the caller
    /// has detached the old links and synchronized semantic consumers. A failed
    /// replacement cannot fall back to the frozen descriptor it replaced.
    pub fn replace_targets(
        &mut self,
        plan: &mut AttachPlan,
        replace: &[Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome> {
        if !replace.is_empty() && self.native_retirement.blocking() {
            bail!("replacement refused while old global native ownership is pending or uncertain");
        }
        if let Some(slot) = replace.iter().find(|slot| self.has_slot_link(slot.index)) {
            bail!(
                "replacement slot {} still has an old link; detach and synchronize it before reattach",
                slot.index
            );
        }
        // A′ reattach rule: a replaced slot's count-only cell clears
        // before its new link goes live, so a downgraded slot index
        // can return to semantic capture. Slots that do not clear
        // refuse like failed fresh targets and never attach.
        let switch_failed = clear_count_only_switches(&mut self.ebpf, replace);
        let replace_filtered: Vec<Slot>;
        let replace: &[Slot] = if switch_failed.is_empty() {
            replace
        } else {
            let refused: BTreeSet<u32> = switch_failed.iter().map(|(index, _)| *index).collect();
            self.attach.extend(switch_failed);
            for slot in replace {
                if refused.contains(&slot.index) {
                    plan.deactivate(slot.index);
                }
            }
            replace_filtered = replace
                .iter()
                .filter(|slot| !refused.contains(&slot.index))
                .cloned()
                .collect();
            &replace_filtered
        };
        // The rebuild replace path has no engine access for the ended-watch
        // set; unreachable in-packet (ends happen at capture end, after all
        // attaches) — mid-capture evaluation threads the real set here.
        let (failed, completed) = match self.attach_targets(replace, objects, &BTreeSet::new()) {
            Ok(outcome) => outcome,
            Err(error) => {
                for slot in replace {
                    self.attach
                        .push(slot.index, format!("replacement attach: {error:#}"));
                    plan.deactivate(slot.index);
                }
                return Err(error);
            }
        };
        let failed: BTreeSet<_> = failed.into_iter().collect();
        let failed_slots: Vec<_> = replace
            .iter()
            .filter(|slot| failed.contains(&slot.index))
            .cloned()
            .collect();
        // An entry failure still leaves a successful return link behind. Remove
        // it before retiring the slot so failed replacement evidence is exact.
        let detach = self.detach_failed_slots(&failed_slots);
        for slot in &failed_slots {
            plan.deactivate(slot.index);
        }
        let (failed_detach, rebuild) = match detach {
            Ok(rebuild) => (false, rebuild),
            Err(_) => (true, DetachOutcome::default()),
        };
        Ok(ReplacementOutcome {
            completed,
            failed_detach,
            rebuild,
        })
    }

    pub(crate) fn has_slot_link(&self, slot: u32) -> bool {
        links_cover_slot(&self.book.links, slot)
    }

    pub(super) fn detach_links(
        &mut self,
        mut select: impl FnMut(&RegisteredLink) -> bool,
    ) -> Result<()> {
        self.detach_links_with_ended(&mut select, None, &BTreeSet::new())
    }

    pub(super) fn detach_links_with_ended(
        &mut self,
        mut select: impl FnMut(&RegisteredLink) -> bool,
        ended: Option<(&crate::process::ProcessView, &EndedPidRetirement, &[Slot])>,
        excluded: &BTreeSet<u32>,
    ) -> Result<()> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "native registry mutation refused during original retirement preparation"
        );
        anyhow::ensure!(
            self.deferred.is_empty(),
            "native registry mutation refused while a collected group deferral owns removals"
        );
        // Resolve singles' fallible program lookup before extracting any
        // ownership. A refused lookup keeps all native handles untouched and
        // therefore opens no physical detach episode.
        let choices: Vec<_> = self.book.links.iter().map(&mut select).collect();
        for (link, chosen) in self.book.links.iter().zip(&choices) {
            if !chosen {
                continue;
            }
            if let RegisteredLink::UProbe { program, .. } = link {
                let _: &mut UProbe = self
                    .ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing before static detach"))?
                    .try_into()?;
            }
        }
        let ended = ended
            .filter(|_| !self.mutation_stopped())
            .and_then(|(owner, proof, slots)| {
                proof.check(
                    &self.discovery_domain,
                    self.setup.uprobe_scope(),
                    owner,
                    slots,
                    &self.book.links,
                    &self.book.retained_static,
                )
            });
        // Program/group preflight has succeeded. Preserve the held physical
        // points immediately before these exact owned links enter retirement,
        // while the old complete entry/return pair can still be verified.
        let stopped = self.mutation_stopped();
        self.book.global_retirements.retire_selected(
            self.setup.uprobe_scope(),
            stopped,
            &self.book.links,
            &choices,
            excluded,
            &self.book.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        let mut choices = choices.into_iter();
        let selected =
            extract_selected_links(&mut self.book.links, &mut self.book.pid_pairs, |_| {
                choices.next().expect("one choice per original link")
            });
        let affected: BTreeSet<_> = selected
            .iter()
            .filter(|link| {
                matches!(
                    link,
                    RegisteredLink::UProbe { .. } | RegisteredLink::MultiUProbe { .. }
                )
            })
            .flat_map(|link| link.slots().iter().copied())
            .collect();
        // All fallible group/program preparation has finished; these exact
        // owned handles are about to enter the first actual detach attempt.
        if matches!(self.setup.uprobe_scope(), UProbeScope::OneProcess(_)) {
            ended_pid_retirement::begin_detach_gap(
                &mut self.book.pid_pairs,
                &affected,
                pid_continuity::comparable_monotonic_ns(),
                &self.book.retained_static,
                ended,
            );
        }
        let mut first_error = None;
        // The production loop keeps each link's identity beside its
        // detach outcome, so a failure quarantines only that link's attach
        // unit. Order matches `detach_selected_with`, which keeps serving
        // the scripted tests.
        let mut selected: Vec<(ProducerProgram, RegisteredLink)> = selected
            .into_iter()
            .map(|link| (link.producer(), link))
            .collect();
        selected.sort_by_key(|(producer, _)| detach_producer_order(producer));
        for (_, link) in selected {
            let keys = DetachQuarantine::of_link(&link);
            if let Err(error) = self.detach_link(link) {
                let message = format!("{error:#}");
                self.record_detach_failure(keys, message.clone());
                if first_error.is_none() {
                    first_error = Some(anyhow!(message));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub(super) fn detach_link(&mut self, link: RegisteredLink) -> Result<()> {
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic_span = self
            .reexec_diagnostic()
            .filter(|diag| diag.active())
            .map(|diag| {
                let phase = match &link {
                    RegisteredLink::UProbe {
                        program: "p11_return" | "p11_return_journal" | "p11_return_journal_length",
                        ..
                    } => DiagnosticPhase::NativeReturn,
                    RegisteredLink::UProbe { .. } => DiagnosticPhase::NativeEntry,
                    _ => DiagnosticPhase::NativeOther,
                };
                diag.begin(phase, [Some(0), None, None, None])
            });
        let result = detach_registered_link(&mut self.ebpf, link);
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = diagnostic_span {
            span.finish_result(&result);
        }
        result
    }

    /// Revision of the link registry (see [`RevisedLinks`]): a strided
    /// receipt proof resumes only under the revision it started under.
    pub(crate) fn attachment_revision(&self) -> u64 {
        self.book.links.revision
    }
}
