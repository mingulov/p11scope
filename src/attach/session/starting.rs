//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/session.rs

use super::*;

/// DISCOVERY ring bytes for a cgroup or system capture (RB-2). Every exec
/// and thread-group-leader exit in scope produces one 920-byte discovery
/// record; 2 MiB holds about 2,260 of them, the margin a busy host needs
/// between drains, for 2 MiB of locked kernel memory per capture. The
/// compiled ring is the same size, so a named process loads it too.
/// `--ring-bytes` still sizes only EVENTS.
pub(crate) const SHARED_SCOPE_DISCOVERY_BYTES: u32 = 2 * 1024 * 1024;

pub(crate) fn discovery_ring_bytes(scope: &Scope) -> u32 {
    match scope {
        Scope::Pid(_) => p11scope_ebpf_common::DISCOVERY_BYTES,
        Scope::Cgroup { .. } | Scope::System => {
            SHARED_SCOPE_DISCOVERY_BYTES.max(p11scope_ebpf_common::DISCOVERY_BYTES)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::attach) enum SessionPreparation {
    ValidatePolicy,
    ValidateRuntime,
    ValidateStopGate,
    ValidatePrograms,
    PublishScope,
    PrepareIdentity,
    PublishDescriptors,
    PublishAsync,
    PublishShapes,
    PublishAttributes,
    PublishObjects,
    PublishJournalClasses,
    FreezePublished,
    SelectScope,
    LoadProgram(&'static str),
    LoadImagePrograms,
    LoadCounterPrograms,
    FreezeDeferred(&'static str),
    PublishTailCalls,
    PrepareEventsDomain,
}

impl SessionPreparation {
    /// The steps that load programs or use loaded ones.
    pub(super) fn needs_loaded_programs(self) -> bool {
        matches!(
            self,
            Self::LoadProgram(_)
                | Self::LoadImagePrograms
                | Self::LoadCounterPrograms
                | Self::PublishTailCalls
        )
    }
}

// BTF and object creation are prerequisites. This is the single loaded-object
// preparation order used by startup; activation cannot bypass a preparation failure.
pub(in crate::attach) fn prepare_session_with(
    object_has_unsafe: bool,
    roots: StaticRoots,
    journal: bool,
    key_sizes: bool,
    mut operation: impl FnMut(SessionPreparation) -> Result<()>,
) -> Result<()> {
    use SessionPreparation::*;
    for step in [
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        FreezePublished,
        SelectScope,
    ] {
        // The journal class array is RDONLY_PROG like DESCRIPTORS: userspace
        // fill runs before the published freeze, and only for journal roots.
        if journal && step == FreezePublished {
            operation(PublishJournalClasses)?;
        }
        operation(step)?;
    }
    if journal {
        // The journal session is the key-tracking lane. It arms no loader or
        // getter hook, so those programs are not even verified: that takes
        // seconds on a busy machine, before the first key can be recorded.
        for name in journal::journal_load_programs(key_sizes) {
            if !uses_dynamic_load_flag(name) {
                operation(LoadProgram(name))?;
            }
        }
    } else {
        for name in expected_programs(object_has_unsafe) {
            operation(LoadProgram(name))?;
        }
    }
    operation(LoadImagePrograms)?;
    if roots == StaticRoots::CounterBanks {
        operation(LoadCounterPrograms)?;
    }
    for (name, meta) in BASE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) && name != TAIL_POLICY_MAP {
            operation(FreezeDeferred(name))?;
        }
    }
    if journal {
        operation(FreezeDeferred("JOURNAL_CLASSES"))?;
    }
    operation(PublishTailCalls)?;
    operation(PrepareEventsDomain)?;
    Ok(())
}

pub(in crate::attach) fn activate_after_preparation_with<T>(
    preparation: Result<()>,
    activate: impl FnOnce() -> Result<T>,
) -> Result<T> {
    preparation?;
    activate()
}

/// A refused attested start, by stage: the journal preparation, the
/// shared session factory (host probe, load, attach), the
/// object-decode freeze, the native domain read, or the seal itself.
/// A seal refusal keeps its inner site; every other stage maps to
/// its own attachment site. Display keeps the underlying chain for
/// the journal gate's finite build reason.
#[derive(Debug)]
pub(crate) enum StartAttestedError {
    JournalPrepare(anyhow::Error),
    SessionFactory(anyhow::Error),
    ObjectDecode(anyhow::Error),
    NativeDomain(anyhow::Error),
    Seal(crate::inventory_semantics::SemanticRefusal),
}

impl std::fmt::Display for StartAttestedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JournalPrepare(error) => write!(f, "journal prepare refused: {error:#}"),
            Self::SessionFactory(error) => write!(f, "session factory refused: {error:#}"),
            Self::ObjectDecode(error) => write!(f, "object decode refused: {error:#}"),
            Self::NativeDomain(error) => write!(f, "native domain refused: {error:#}"),
            Self::Seal(refusal) => write!(f, "attested semantic attachment refused: {refusal}"),
        }
    }
}

impl std::error::Error for StartAttestedError {}

impl StartAttestedError {
    /// The finite refusal for the lane: the seal's own refusal with
    /// its site, or the failed stage's attachment site.
    pub(crate) fn refusal(&self) -> crate::inventory_semantics::SemanticRefusal {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        match self {
            Self::JournalPrepare(_) => SemanticRefusal::Attachment(Site::SessionJournalPrepare),
            Self::SessionFactory(_) => SemanticRefusal::Attachment(Site::SessionFactory),
            Self::ObjectDecode(_) => SemanticRefusal::Attachment(Site::SessionObjectDecode),
            Self::NativeDomain(_) => SemanticRefusal::Attachment(Site::SessionNativeDomain),
            Self::Seal(refusal) => *refusal,
        }
    }
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    // The product starts captures with `start_for_capture` and
    // `start_attested`; only tests keep the direct constructors.
    #[cfg(test)]
    pub(crate) fn start(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            None,
            None,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
            None,
        )
    }

    /// Test-only armed start: like [`Session::start`], but the session
    /// arms in-place count-only narrowing at load, so downgrade tests
    /// exercise the production gate. Production constructors stay
    /// unarmed: downgrade has no production writer yet.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_armed(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            None,
            None,
            false,
            true,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
            None,
        )
    }

    /// The Engine passes only the authority already warned and recorded by
    /// its CLI preflight. Other factories continue to request default safety.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_for_capture(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        counter: Option<&counter_banks::CounterSpec>,
        admission: Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
        track_short_lived: bool,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            counter,
            None,
            track_short_lived,
            false,
            require_multi_capable_host(),
            || match admission {
                Some(admission) => Ok(admission),
                None => crate::uretprobe_hazard::admit(None, false),
            },
            stop,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn start_with_selected(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        host: MultiHostVerdict,
        admission: impl FnOnce() -> std::result::Result<
            crate::uretprobe_hazard::ReturnProbeAdmission,
            crate::uretprobe_hazard::Action,
        >,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        // 6.14 Option B: no factory path starts a counter session
        // with the exe-identity read armed (Detailed objects only).
        if track_short_lived && !policy.allows_track_short_lived() {
            bail!(
                "--track-short-lived arms Detailed captures only; refusing it for counter mode {}",
                policy
                    .counter_mode()
                    .expect("non-Detailed policy here is a counter policy")
                    .name()
            );
        }
        // Count-only arming rides Detailed objects only: counter
        // objects carry no switch cell to gate.
        if count_only_armed && !policy.allows_count_only_armed() {
            bail!(
                "count-only arming needs a Detailed object; refusing it for counter mode {}",
                policy
                    .counter_mode()
                    .expect("non-Detailed policy here is a counter policy")
                    .name()
            );
        }
        let pause_key = pause_key_for(scope, pause_generation.as_ref())?;
        let _host = host?;
        let admission = admission().map_err(crate::uretprobe_hazard::refusal_error)?;
        // Raise before the first link: every return/entry pair burns fds
        // against RLIMIT_NOFILE, and no tracker (the previous raise site)
        // exists yet at attach time. A 1024 soft limit dies near slot 256.
        let _ = crate::fd_budget::raise_nofile_soft_to_hard();
        let SessionBackend { backend, fallback } = select_session_backend(
            selection,
            matches!(scope, Scope::Pid(_)) || selected.is_some(),
            multi_functional_probe,
            kernel_multi_pid_filter,
        )?;
        let started = match Self::start_on_backend(
            plan,
            scope,
            objects,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            &admission,
            stop,
        ) {
            Ok(session) => Ok((session, fallback)),
            Err(error) => {
                // 48-loaded programs cannot single-attach, so a refused
                // attempt is rebuilt on singles at session granularity; the
                // dropped session detaches every probe it created.
                let Some(refusal) = refusal_for_singles_retry(selection, backend, &error) else {
                    return Err(error);
                };
                let reason = format!("the uprobe-multi attach failed: {refusal}");
                Self::start_on_backend(
                    plan,
                    scope,
                    objects,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    AttachBackend::Singles,
                    selected,
                    counter,
                    journal,
                    track_short_lived,
                    count_only_armed,
                    &admission,
                    stop,
                )
                .map(|session| (session, Some(reason)))
            }
        };
        let (mut session, fallback) = started?;
        session.setup.chosen(selection, fallback);
        #[cfg(feature = "h6-reexec-diagnostic")]
        {
            session.reexec_diagnostic = reexec_diagnostic::Diagnostic::selected(
                matches!(scope, Scope::Pid(_)),
                selection == BackendSelection::Singles,
            );
        }
        Ok(session)
    }

    /// The receipt is minted from this new Session's maps and retained links;
    /// the caller supplies only the coordinator's move-only accepted subset.
    /// Every stage maps to the typed error: a refused seal keeps its inner
    /// refusal (with its site) instead of collapsing to a bare code.
    pub(crate) fn start_attested(
        subset: crate::inventory_semantics::AttestedSubset,
        scope: &Scope,
        selection: BackendSelection,
        journal: Option<&journal::JournalSpec>,
    ) -> std::result::Result<(Self, AttachedSemanticSet), StartAttestedError> {
        // Gate the journal request before any host probe or load:
        // builds that omit the production object refuse here with the
        // finite build reason. (The preparation re-resolves the same
        // bytes; resolution is side-effect-free.)
        if let Some(spec) = journal {
            spec.prepare()
                .map(|_| ())
                .map_err(StartAttestedError::JournalPrepare)?;
        }
        // Thread through the shared factory directly: `Self::start`
        // pins the journal request to `None`, which would silently
        // drop the opt-in. Defaults match `Self::start` exactly.
        let mut session = Self::start_with_selected(
            subset.plan(),
            scope,
            subset.pins(),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            selection,
            None,
            None,
            journal,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
            None,
        )
        .map_err(StartAttestedError::SessionFactory)?;
        // H7 slice D: freeze the receipt-bound object rows before minting
        // the receipt. A readback disagreement refuses the attested
        // session; without verified rows no 608-byte record decodes.
        session.proofs.keep_object_rows(
            freeze_object_decode_table(&session.ebpf).map_err(StartAttestedError::ObjectDecode)?,
        );
        let domain = session
            .native_domain()
            .context("Detailed image domain unavailable")
            .map_err(StartAttestedError::NativeDomain)?;
        let attached = seal_attached_subset_native(
            &session.ebpf,
            subset,
            domain,
            session.setup.policy(),
            session.semantic_descriptors(),
            session.book.retained(),
            &session.current_static_sides(),
            |object| {
                session
                    .proofs
                    .instance()
                    .watched(object)
                    .map(|watched| watched.retained_target())
            },
        )
        .map_err(|refusal| {
            StartAttestedError::Seal(seal_refusal_with_instance_cause(
                refusal,
                session.proofs.instance().refused_cause(),
            ))
        })?;
        // Only a successful seal retains: the producers drain derives its
        // linkage from this sealed fact. A refused seal keeps no linkage.
        session.proofs.sealed(&attached);
        Ok((session, attached))
    }

    /// Whether the attachment still holds as a whole, with the files that
    /// `judged` names unchanged.
    pub(crate) fn validate_semantic_set(
        &self,
        attached: &AttachedSemanticSet,
        judged: JudgedFiles,
    ) -> Result<()> {
        let domain = self
            .native_domain()
            .context("Detailed image domain unavailable")?;
        let switched = self.count_only_switched(attached);
        attached
            .validate_files_with(
                domain,
                self.setup.policy(),
                self.semantic_descriptors(),
                self.book.retained(),
                &self.current_static_sides(),
                |object| {
                    self.proofs
                        .instance()
                        .watched(object)
                        .map(|watched| watched.retained_target())
                },
                &switched,
                judged,
            )
            .map_err(|reason| anyhow!("attested semantic attachment refused: {reason}"))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn start_on_backend(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        admission: &crate::uretprobe_hazard::ReturnProbeAdmission,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        if !objects.check_unchanged_soon().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChanged.into());
        }
        // The loaded STATS map follows the plan's sized Detailed ceiling,
        // so admission and the kernel table cannot disagree.
        let stats_slots = stats_map_slots(plan.admission_policy(), counter.is_some());
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        let load_start = monotonic_ns();
        let mut session = Self::start_inner(
            scope,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            stats_slots,
            stop,
        )
        .map_err(|error| {
            if counter.is_some() {
                counter_banks::map_counter_start_error(error)
            } else {
                unsupported_environment_context(error)
            }
        })?;
        let load_end = monotonic_ns();
        session.return_probe_admission = Some(admission.clone());
        // Counter sessions stage banks through the Engine after start; the
        // bank guard refuses Detailed slot attach once banks exist.
        let static_attach_ms = if session.stopped_before_attach {
            None
        } else if policy.counter_mode().is_none() {
            let attach_start = monotonic_ns();
            session
                // Watches cannot have ended before the initial attach (ends
                // happen at capture end or on detected change, both after
                // start), so the start path enforces an empty ended set.
                .attach_plan(plan, objects, &BTreeSet::new())
                .map_err(unsupported_environment_context)?;
            ms(attach_start, monotonic_ns())
        } else {
            None
        };
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_session_split_line(ms(load_start, load_end), static_attach_ms)
            );
        }
        // The lifecycle producers ran through the whole static attach: stage
        // what they produced before the Engine's per-view phases (RB-2).
        // The Engine holds nothing yet; whatever does not fit waits in the
        // kernel ring for the next staging call after the first batch.
        session.stage_discovery(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM, 0)?;
        // The error path drops `session`, which detaches every probe.
        if !objects.check_unchanged_soon().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChangedWhileAttaching.into());
        }
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn start_inner(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        let (mut session, prepared_instance) = Self::prepare_inner_unlinked(
            scope,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            stats_slots,
            stop,
        )?;
        if !session.stopped_before_attach {
            let lifecycle = activate_after_preparation_with(Ok(()), || {
                attach_lifecycle_with(
                    &mut session.ebpf,
                    Self::attach_lifecycle_program,
                    |ebpf, _, link| detach_registered_link(ebpf, link),
                )
            })?;
            session.book.adopt(lifecycle);
            // Preserve ordinary activation order: mandatory lifecycle first,
            // then image continuity, and endpoint attachment only afterwards.
            session.proofs.lifecycle_up(scope);
            session
                .proofs
                .start_instance(&mut session.ebpf, prepared_instance);
        }
        Ok(session)
    }
}
