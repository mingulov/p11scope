//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Internal-only diagnosis of `caller_custody_unproven`.
//!
//! Compiled only with the `custody-diag` Cargo feature (off by default, never
//! part of a release build). The production candidate factories
//! (`prepare_legacy_semantic_candidate`, `prepare_scoped_semantic_candidate`
//! and their callees) are NOT touched: when one of them refuses, the caller
//! re-evaluates the same conditions, in the same order, over read-only state
//! and writes one typed JSON line per refusal to stderr. Nothing here reaches
//! the capture document or its schema, and nothing here decides admission.

use super::*;
use crate::discovery::caller_registry::PreparedScopedCaller;
use std::sync::OnceLock;
use std::time::Instant;

/// The refusal exit that fired. `id()` is the typed, stable name written to
/// stderr; the mapping is pinned by tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CustodyExit {
    ScopeUnsupported,
    CallerUnknown,
    CallerNotLive,
    NoCustodyPin,
    PidScopeMismatch,
    LeaderExitPending,
    RecordPidMismatch,
    StartTimeUnknown,
    StartTimeMismatch,
    ExeUnknown,
    PinStale,
    GenerationMismatch,
    RefusedSuccessor,
    SuccessorUnmatched,
    SuccessorInexact,
    SuccessorDomainOrPin,
    BindingHistoryMismatch,
    HistoryMismatch,
    HistoryPinStale,
    BindingDomainMismatch,
    BindingPinStale,
    ExpectedPinMismatch,
    SharedCustodyMissing,
    SharedCustodyMismatch,
    ScopedNoPreparedPin,
    /// Every re-evaluated condition passed: the diagnosis drifted from the
    /// production factory (a defect of this module, never an admission).
    Undiagnosed,
}

impl CustodyExit {
    #[cfg(test)]
    pub(crate) const ALL: [CustodyExit; 26] = [
        Self::ScopeUnsupported,
        Self::CallerUnknown,
        Self::CallerNotLive,
        Self::NoCustodyPin,
        Self::PidScopeMismatch,
        Self::LeaderExitPending,
        Self::RecordPidMismatch,
        Self::StartTimeUnknown,
        Self::StartTimeMismatch,
        Self::ExeUnknown,
        Self::PinStale,
        Self::GenerationMismatch,
        Self::RefusedSuccessor,
        Self::SuccessorUnmatched,
        Self::SuccessorInexact,
        Self::SuccessorDomainOrPin,
        Self::BindingHistoryMismatch,
        Self::HistoryMismatch,
        Self::HistoryPinStale,
        Self::BindingDomainMismatch,
        Self::BindingPinStale,
        Self::ExpectedPinMismatch,
        Self::SharedCustodyMissing,
        Self::SharedCustodyMismatch,
        Self::ScopedNoPreparedPin,
        Self::Undiagnosed,
    ];

    pub(crate) const fn id(self) -> &'static str {
        match self {
            Self::ScopeUnsupported => "scope_unsupported",
            Self::CallerUnknown => "caller_unknown",
            Self::CallerNotLive => "caller_not_live",
            Self::NoCustodyPin => "no_custody_pin",
            Self::PidScopeMismatch => "pid_scope_mismatch",
            Self::LeaderExitPending => "leader_exit_pending",
            Self::RecordPidMismatch => "record_pid_mismatch",
            Self::StartTimeUnknown => "start_time_unknown",
            Self::StartTimeMismatch => "start_time_mismatch",
            Self::ExeUnknown => "exe_unknown",
            Self::PinStale => "pin_stale",
            Self::GenerationMismatch => "generation_mismatch",
            Self::RefusedSuccessor => "refused_successor",
            Self::SuccessorUnmatched => "successor_unmatched",
            Self::SuccessorInexact => "successor_inexact",
            Self::SuccessorDomainOrPin => "successor_domain_or_pin",
            Self::BindingHistoryMismatch => "binding_history_mismatch",
            Self::HistoryMismatch => "history_mismatch",
            Self::HistoryPinStale => "history_pin_stale",
            Self::BindingDomainMismatch => "binding_domain_mismatch",
            Self::BindingPinStale => "binding_pin_stale",
            Self::ExpectedPinMismatch => "expected_pin_mismatch",
            Self::SharedCustodyMissing => "shared_custody_missing",
            Self::SharedCustodyMismatch => "shared_custody_mismatch",
            Self::ScopedNoPreparedPin => "scoped_no_prepared_pin",
            Self::Undiagnosed => "undiagnosed",
        }
    }
}

/// One diagnosed refusal: the exit plus what was seen against what was held.
pub(crate) struct CustodyDiag {
    pub(crate) exit: CustodyExit,
    pub(crate) held_start_time: Option<u64>,
    pub(crate) held_exe: Option<String>,
}

impl CustodyDiag {
    fn exit(exit: CustodyExit) -> Self {
        Self {
            exit,
            held_start_time: None,
            held_exe: None,
        }
    }
}

static READY: OnceLock<Instant> = OnceLock::new();

/// Mark the semantic seal (`semantic lane ready`); later lines carry the
/// elapsed milliseconds since it.
pub(crate) fn mark_ready() {
    let _ = READY.set(Instant::now());
}

fn elapsed_ms_since_ready() -> Option<u64> {
    READY
        .get()
        .map(|ready| u64::try_from(ready.elapsed().as_millis()).unwrap_or(u64::MAX))
}

/// The one stderr line per refusal.
pub(crate) fn render_line(
    diag: &CustodyDiag,
    pid: Option<u32>,
    seen_start_time: Option<u64>,
    seen_exe: Option<String>,
    pass: u64,
    elapsed_ms: Option<u64>,
) -> String {
    let value = serde_json::json!({
        "exit": diag.exit.id(),
        "pid": pid,
        "seen_start_time": seen_start_time,
        "held_start_time": diag.held_start_time,
        "seen_exe": seen_exe,
        "held_exe": diag.held_exe,
        "pass": pass,
        "elapsed_ms_since_ready": elapsed_ms,
    });
    format!("p11scope: custody-diag: {value}")
}

impl SemanticBindingSet {
    /// Mirror of `candidate_custody`, same order, read-only.
    fn diagnose_custody(
        &self,
        caller: CallerId,
        incarnation: u32,
        generation: &crate::inspect_system::MemberGeneration,
        domain: NativeDomainId,
    ) -> Option<CustodyDiag> {
        let held = |generation: &crate::inspect_system::MemberGeneration, exit| CustodyDiag {
            exit,
            held_start_time: generation.start_time,
            held_exe: Some(format!("{:?}", generation.exe)),
        };
        if self.refused_successors.contains_key(&caller) {
            return Some(CustodyDiag::exit(CustodyExit::RefusedSuccessor));
        }
        if let Some(successor) = self.successors.get(&caller) {
            if !successor.matches(incarnation, generation) {
                return Some(held(&successor.generation, CustodyExit::SuccessorUnmatched));
            }
            if !successor.custody.is_exact() {
                return Some(held(&successor.generation, CustodyExit::SuccessorInexact));
            }
            if successor.custody.domain != domain || !successor.custody.pin.still_the_same() {
                return Some(held(
                    &successor.generation,
                    CustodyExit::SuccessorDomainOrPin,
                ));
            }
            return None;
        }
        let binding = self.get(caller);
        let history = self.admission_images.get(&caller);
        if let (Some(binding), Some(history)) = (binding, history)
            && (binding.domain != history.domain || !Arc::ptr_eq(&binding.pin, &history.pin))
        {
            return Some(held(
                &history.generation,
                CustodyExit::BindingHistoryMismatch,
            ));
        }
        if let Some(history) = history {
            if history.incarnation != incarnation
                || &history.generation != generation
                || history.domain != domain
            {
                return Some(held(&history.generation, CustodyExit::HistoryMismatch));
            }
            if !history.pin.still_the_same() {
                return Some(held(&history.generation, CustodyExit::HistoryPinStale));
            }
            return None;
        }
        if let Some(binding) = binding {
            if binding.domain != domain {
                return Some(CustodyDiag::exit(CustodyExit::BindingDomainMismatch));
            }
            if !binding.pin.still_the_same() {
                return Some(CustodyDiag::exit(CustodyExit::BindingPinStale));
            }
        }
        None
    }

    /// The pin `candidate_custody` would select, for the later pin checks.
    fn expected_custody_pin(&self, caller: CallerId) -> Option<Arc<PidPin>> {
        if let Some(successor) = self.successors.get(&caller) {
            return Some(successor.custody.pin.clone());
        }
        if let Some(history) = self.admission_images.get(&caller) {
            return Some(history.pin.clone());
        }
        self.get(caller).map(|binding| binding.pin.clone())
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Mirror of `seal_semantic_candidate`, same order, read-only.
    fn diagnose_seal(
        &self,
        caller: CallerId,
        pin: &PidPin,
        domain: NativeDomainId,
        required_generation: Option<&crate::inspect_system::MemberGeneration>,
        share_first_custody: impl FnOnce() -> Option<Arc<PidPin>>,
    ) -> CustodyDiag {
        let Some(record) = self.adapter.record(caller) else {
            return CustodyDiag::exit(CustodyExit::CallerUnknown);
        };
        if self.adapter.leader_exit_pending(caller) {
            return CustodyDiag::exit(CustodyExit::LeaderExitPending);
        }
        if record.retired || self.adapter.live_id(record.pid) != Some(caller) {
            return CustodyDiag::exit(CustodyExit::CallerNotLive);
        }
        if record.pid != pin.pid() {
            return CustodyDiag::exit(CustodyExit::RecordPidMismatch);
        }
        if record.start_time.is_none() {
            return CustodyDiag::exit(CustodyExit::StartTimeUnknown);
        }
        if record.start_time != pin.start_time() {
            return CustodyDiag {
                exit: CustodyExit::StartTimeMismatch,
                held_start_time: pin.start_time(),
                held_exe: None,
            };
        }
        if record.exe.is_none() {
            return CustodyDiag::exit(CustodyExit::ExeUnknown);
        }
        if !pin.still_the_same() {
            return CustodyDiag::exit(CustodyExit::PinStale);
        }
        let generation = crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        };
        if let Some(required) = required_generation
            && required != &generation
        {
            return CustodyDiag {
                exit: CustodyExit::GenerationMismatch,
                held_start_time: required.start_time,
                held_exe: Some(format!("{:?}", required.exe)),
            };
        }
        if let Some(diag) =
            self.semantic_bindings
                .diagnose_custody(caller, record.incarnation, &generation, domain)
        {
            return diag;
        }
        if let Some(expected) = self.semantic_bindings.expected_custody_pin(caller) {
            if expected.pid() != pin.pid() || expected.start_time() != pin.start_time() {
                return CustodyDiag {
                    exit: CustodyExit::ExpectedPinMismatch,
                    held_start_time: expected.start_time(),
                    held_exe: None,
                };
            }
            return CustodyDiag::exit(CustodyExit::Undiagnosed);
        }
        match share_first_custody() {
            None => CustodyDiag::exit(CustodyExit::SharedCustodyMissing),
            Some(shared)
                if shared.pid() != pin.pid()
                    || shared.start_time() != pin.start_time()
                    || !shared.still_the_same()
                    || !pin.still_the_same() =>
            {
                CustodyDiag {
                    exit: CustodyExit::SharedCustodyMismatch,
                    held_start_time: shared.start_time(),
                    held_exe: None,
                }
            }
            Some(_) => CustodyDiag::exit(CustodyExit::Undiagnosed),
        }
    }

    /// Why `prepare_legacy_semantic_candidate` returned `None`.
    pub(crate) fn diagnose_legacy_custody(
        &self,
        caller: CallerId,
        domain: NativeDomainId,
    ) -> CustodyDiag {
        match self.engine.scope {
            Scope::Pid(_) | Scope::System => {}
            _ => return CustodyDiag::exit(CustodyExit::ScopeUnsupported),
        }
        if self.adapter.record(caller).is_none() {
            return CustodyDiag::exit(CustodyExit::CallerUnknown);
        }
        let Some(pin) = self.adapter.semantic_custody_ref(caller) else {
            let live = self.adapter.record(caller).is_some_and(|record| {
                !record.retired && self.adapter.live_id(record.pid) == Some(caller)
            });
            return CustodyDiag::exit(if live {
                CustodyExit::NoCustodyPin
            } else {
                CustodyExit::CallerNotLive
            });
        };
        if matches!(self.engine.scope, Scope::Pid(pid) if pid != pin.pid()) {
            return CustodyDiag::exit(CustodyExit::PidScopeMismatch);
        }
        self.diagnose_seal(caller, pin, domain, None, || {
            self.adapter.shared_semantic_custody(caller)
        })
    }

    /// Why `prepare_scoped_semantic_candidate` returned `None` (or no pin was
    /// prepared for the attempt's caller).
    pub(crate) fn diagnose_scoped_custody(
        &self,
        caller: CallerId,
        domain: NativeDomainId,
        prepared: Option<&PreparedScopedCaller<Source::Pin>>,
    ) -> CustodyDiag {
        let Some(prepared) = prepared else {
            return CustodyDiag::exit(CustodyExit::ScopedNoPreparedPin);
        };
        let Some(pin) = self.adapter.scoped_semantic_custody_ref(prepared) else {
            return CustodyDiag::exit(CustodyExit::NoCustodyPin);
        };
        self.diagnose_seal(caller, pin, domain, Some(prepared.generation()), || {
            self.adapter.scoped_shared_semantic_custody(prepared)
        })
    }

    /// Write the stderr line for one refusal.
    pub(crate) fn emit_custody_diag(&self, caller: CallerId, diag: &CustodyDiag) {
        let record = self.adapter.record(caller);
        eprintln!(
            "{}",
            render_line(
                diag,
                record.map(|record| record.pid),
                record.and_then(|record| record.start_time),
                record.map(|record| format!("{:?}", record.exe)),
                self.passes,
                elapsed_ms_since_ready(),
            )
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::caller_registry::{ExeIdentity, ImageAuthority, RegistryLimits};
    use crate::discovery::hooks::HookRegistry;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::process::{Child, Command, Stdio};
    use std::rc::Rc;

    /// Knobs shared with the coordinator-owned source: each one models one
    /// way the real source can refuse custody.
    #[derive(Default)]
    struct Knobs {
        no_custody_ref: Cell<bool>,
        no_share: Cell<bool>,
        share_other: RefCell<Option<Arc<PidPin>>>,
        no_exe: Cell<bool>,
        no_start: Cell<bool>,
        skew_start: Cell<bool>,
    }

    struct KnobSource {
        knobs: Rc<Knobs>,
    }

    impl ProcessSource for KnobSource {
        type Pin = PidPin;
        fn open(&mut self, pid: u32) -> Result<PidPin, String> {
            OsProcessSource.open(pid)
        }
        fn still_the_same(&self, pin: &PidPin) -> bool {
            OsProcessSource.still_the_same(pin)
        }
        fn start_time(&self, pid: u32) -> Option<u64> {
            if self.knobs.no_start.get() {
                return None;
            }
            let start = OsProcessSource.start_time(pid);
            if self.knobs.skew_start.get() {
                start.map(|start| start + 1)
            } else {
                start
            }
        }
        fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
            if self.knobs.no_exe.get() {
                None
            } else {
                OsProcessSource.exe_identity(pid)
            }
        }
        fn gone(&self, pid: u32) -> bool {
            OsProcessSource.gone(pid)
        }
        fn proven_exited(&self, pid: u32) -> bool {
            OsProcessSource.proven_exited(pid)
        }
        fn leader_proven_live(&self, pid: u32, pin: &PidPin) -> bool {
            OsProcessSource.leader_proven_live(pid, pin)
        }
        fn shared_semantic_custody(&self, pin: &Arc<PidPin>) -> Option<Arc<PidPin>> {
            if self.knobs.no_share.get() {
                return None;
            }
            if let Some(other) = self.knobs.share_other.borrow().as_ref() {
                return Some(other.clone());
            }
            Some(pin.clone())
        }
        fn semantic_custody_ref<'pin>(&self, pin: &'pin PidPin) -> Option<&'pin PidPin> {
            if self.knobs.no_custody_ref.get() {
                None
            } else {
                Some(pin)
            }
        }
    }

    struct Scene {
        coordinator: InventoryCoordinator<KnobSource>,
        knobs: Rc<Knobs>,
        child: Child,
        caller: CallerId,
        domain: NativeDomainId,
    }

    fn sleeper() -> Child {
        Command::new("sleep")
            .arg("120")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep")
    }

    fn scene_with(scope: Scope, knobs: Rc<Knobs>) -> Scene {
        try_scene_with(scope, knobs).expect("admit the sleeper")
    }

    fn try_scene_with(scope: Scope, knobs: Rc<Knobs>) -> Option<Scene> {
        let child = sleeper();
        let pid = child.id();
        let mut coordinator = InventoryCoordinator::new(
            scope,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            KnobSource {
                knobs: knobs.clone(),
            },
            RegistryLimits::default_limits(),
        )
        .unwrap();
        let admitted = coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 1);
        let mut scene = Scene {
            coordinator,
            knobs,
            child,
            caller: CallerId(u32::MAX),
            domain: NativeDomainId::mint(),
        };
        scene.caller = admitted.ok()?;
        Some(scene)
    }

    fn scene() -> Scene {
        scene_with(Scope::System, Rc::new(Knobs::default()))
    }

    impl Drop for Scene {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Scene {
        fn generation(&self) -> crate::inspect_system::MemberGeneration {
            let record = self.coordinator.adapter.record(self.caller).unwrap();
            crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            }
        }

        fn incarnation(&self) -> u32 {
            self.coordinator
                .adapter
                .record(self.caller)
                .unwrap()
                .incarnation
        }

        /// The production factory refuses AND the diagnosis names `exit`.
        fn assert_refused_as(&self, exit: CustodyExit) {
            assert!(
                self.coordinator
                    .prepare_legacy_semantic_candidate(self.caller, self.domain)
                    .is_none(),
                "production must refuse for {exit:?}"
            );
            let diag = self
                .coordinator
                .diagnose_legacy_custody(self.caller, self.domain);
            assert_eq!(diag.exit, exit, "diagnosed {}", diag.exit.id());
        }

        fn dead_pin() -> Arc<PidPin> {
            let mut other = sleeper();
            let pin = Arc::new(PidPin::open(other.id()).expect("pin the second sleeper"));
            other.kill().unwrap();
            other.wait().unwrap();
            assert!(!pin.still_the_same());
            pin
        }

        fn successor(
            &self,
            incarnation: u32,
            domain: NativeDomainId,
            refusal: Option<SemanticBindingRefusal>,
            pin: Arc<PidPin>,
        ) -> PublishedSemanticSuccessor {
            PublishedSemanticSuccessor {
                custody: SemanticHandoffCustody {
                    origin: self.caller,
                    domain,
                    pin,
                    refusal,
                },
                incarnation,
                generation: self.generation(),
            }
        }

        fn live_pin(&self) -> Arc<PidPin> {
            Arc::new(PidPin::open(self.child.id()).expect("pin the sleeper"))
        }

        fn history(
            &self,
            incarnation: u32,
            domain: NativeDomainId,
            pin: Arc<PidPin>,
        ) -> SemanticAdmissionHistory {
            SemanticAdmissionHistory {
                domain,
                image: ImageIdentity {
                    task_cookie: 1,
                    exec_id: 0,
                },
                incarnation,
                generation: self.generation(),
                pin,
                initial_scope_cut: false,
                pending_gap: None,
            }
        }

        fn binding(&self, domain: NativeDomainId, pin: Arc<PidPin>) -> SemanticCallerBinding {
            SemanticCallerBinding::scripted(
                self.caller,
                ModuleKey::Unidentified {
                    path: "/custody-diag/provider.so".into(),
                },
                domain,
                ImageIdentity {
                    task_cookie: 7,
                    exec_id: 0,
                },
                pin,
            )
        }
    }

    #[test]
    fn exit_ids_are_exact_unique_and_exhaustive() {
        let expected = [
            "scope_unsupported",
            "caller_unknown",
            "caller_not_live",
            "no_custody_pin",
            "pid_scope_mismatch",
            "leader_exit_pending",
            "record_pid_mismatch",
            "start_time_unknown",
            "start_time_mismatch",
            "exe_unknown",
            "pin_stale",
            "generation_mismatch",
            "refused_successor",
            "successor_unmatched",
            "successor_inexact",
            "successor_domain_or_pin",
            "binding_history_mismatch",
            "history_mismatch",
            "history_pin_stale",
            "binding_domain_mismatch",
            "binding_pin_stale",
            "expected_pin_mismatch",
            "shared_custody_missing",
            "shared_custody_mismatch",
            "scoped_no_prepared_pin",
            "undiagnosed",
        ];
        let ids: Vec<&str> = CustodyExit::ALL.iter().map(|exit| exit.id()).collect();
        assert_eq!(ids, expected);
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
    }

    #[test]
    fn healthy_caller_is_admitted_and_diagnosis_is_undiagnosed() {
        let scene = scene();
        assert!(
            scene
                .coordinator
                .prepare_legacy_semantic_candidate(scene.caller, scene.domain)
                .is_some()
        );
        assert_eq!(
            scene
                .coordinator
                .diagnose_legacy_custody(scene.caller, scene.domain)
                .exit,
            CustodyExit::Undiagnosed
        );
    }

    #[test]
    fn scope_and_caller_exits() {
        let scene = scene_with(Scope::Pid(std::process::id()), Rc::new(Knobs::default()));
        // The sleeper is not the scope's pid.
        scene.assert_refused_as(CustodyExit::PidScopeMismatch);

        let scene = scene_with(
            Scope::Cgroup {
                id: 1,
                path: "/".into(),
                dir: Arc::new(std::fs::File::open("/").unwrap()),
            },
            Rc::new(Knobs::default()),
        );
        scene.assert_refused_as(CustodyExit::ScopeUnsupported);

        let mut scene = self::scene();
        scene.caller = CallerId(u32::MAX);
        scene.assert_refused_as(CustodyExit::CallerUnknown);

        let mut scene = self::scene();
        scene
            .coordinator
            .adapter
            .mark_leader_exit_pending(scene.caller, true);
        scene.assert_refused_as(CustodyExit::LeaderExitPending);

        let mut scene = self::scene();
        scene.child.kill().unwrap();
        scene.child.wait().unwrap();
        // Dead before any reconcile: live id intact, pin stale.
        scene.assert_refused_as(CustodyExit::PinStale);
        let observed = BTreeSet::new();
        scene
            .coordinator
            .adapter
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 2);
        scene.assert_refused_as(CustodyExit::CallerNotLive);
    }

    #[test]
    fn source_exits() {
        let scene = scene();
        scene.knobs.no_custody_ref.set(true);
        scene.assert_refused_as(CustodyExit::NoCustodyPin);

        let scene = self::scene();
        scene.knobs.no_share.set(true);
        scene.assert_refused_as(CustodyExit::SharedCustodyMissing);

        let scene = self::scene();
        *scene.knobs.share_other.borrow_mut() = Some(Scene::dead_pin());
        scene.assert_refused_as(CustodyExit::SharedCustodyMismatch);
    }

    #[test]
    fn successor_exits() {
        let mut scene = scene();
        let (incarnation, domain) = (scene.incarnation(), scene.domain);
        let live = scene.live_pin();

        let refused = scene.successor(incarnation, domain, None, live.clone());
        scene
            .coordinator
            .semantic_bindings
            .refused_successors
            .insert(scene.caller, refused);
        scene.assert_refused_as(CustodyExit::RefusedSuccessor);
        scene
            .coordinator
            .semantic_bindings
            .release_unused_successors();

        let other_incarnation = scene.successor(incarnation + 1, domain, None, live.clone());
        scene
            .coordinator
            .semantic_bindings
            .successors
            .insert(scene.caller, other_incarnation);
        scene.assert_refused_as(CustodyExit::SuccessorUnmatched);

        let inexact = scene.successor(
            incarnation,
            domain,
            Some(SemanticBindingRefusal::NoLiveCaller),
            live.clone(),
        );
        scene
            .coordinator
            .semantic_bindings
            .successors
            .insert(scene.caller, inexact);
        scene.assert_refused_as(CustodyExit::SuccessorInexact);

        let wrong_domain = scene.successor(incarnation, NativeDomainId::mint(), None, live);
        scene
            .coordinator
            .semantic_bindings
            .successors
            .insert(scene.caller, wrong_domain);
        scene.assert_refused_as(CustodyExit::SuccessorDomainOrPin);

        let stale = scene.successor(incarnation, domain, None, Scene::dead_pin());
        scene
            .coordinator
            .semantic_bindings
            .successors
            .insert(scene.caller, stale);
        scene.assert_refused_as(CustodyExit::SuccessorDomainOrPin);

        // Healthy twin: an exact successor with the live pin is accepted.
        let exact = scene.successor(incarnation, domain, None, scene.live_pin());
        scene
            .coordinator
            .semantic_bindings
            .successors
            .insert(scene.caller, exact);
        assert!(
            scene
                .coordinator
                .prepare_legacy_semantic_candidate(scene.caller, domain)
                .is_some()
        );
        assert_eq!(
            scene
                .coordinator
                .diagnose_legacy_custody(scene.caller, domain)
                .exit,
            CustodyExit::Undiagnosed
        );
    }

    #[test]
    fn history_and_binding_exits() {
        let mut scene = scene();
        let (incarnation, domain) = (scene.incarnation(), scene.domain);
        let live = scene.live_pin();

        let history = scene.history(incarnation + 1, domain, live.clone());
        scene
            .coordinator
            .semantic_bindings
            .admission_images
            .insert(scene.caller, history);
        scene.assert_refused_as(CustodyExit::HistoryMismatch);

        let history = scene.history(incarnation, NativeDomainId::mint(), live.clone());
        scene
            .coordinator
            .semantic_bindings
            .admission_images
            .insert(scene.caller, history);
        scene.assert_refused_as(CustodyExit::HistoryMismatch);

        let history = scene.history(incarnation, domain, Scene::dead_pin());
        scene
            .coordinator
            .semantic_bindings
            .admission_images
            .insert(scene.caller, history);
        scene.assert_refused_as(CustodyExit::HistoryPinStale);

        // Binding and history that disagree on the pin.
        let history = scene.history(incarnation, domain, live.clone());
        scene
            .coordinator
            .semantic_bindings
            .admission_images
            .insert(scene.caller, history);
        let binding = scene.binding(domain, scene.live_pin());
        scene
            .coordinator
            .semantic_bindings
            .insert_for_test(binding)
            .unwrap();
        scene.assert_refused_as(CustodyExit::BindingHistoryMismatch);
    }

    #[test]
    fn binding_and_history_on_one_pin_are_accepted() {
        let mut scene = scene();
        let (incarnation, domain) = (scene.incarnation(), scene.domain);
        let live = scene.live_pin();
        let history = scene.history(incarnation, domain, live.clone());
        let binding = scene.binding(domain, live);
        scene
            .coordinator
            .semantic_bindings
            .admission_images
            .insert(scene.caller, history);
        scene
            .coordinator
            .semantic_bindings
            .insert_for_test(binding)
            .unwrap();
        assert!(
            scene
                .coordinator
                .prepare_legacy_semantic_candidate(scene.caller, domain)
                .is_some()
        );
        assert_eq!(
            scene
                .coordinator
                .diagnose_legacy_custody(scene.caller, domain)
                .exit,
            CustodyExit::Undiagnosed
        );
    }

    #[test]
    fn binding_only_exits() {
        let mut scene = scene();
        let domain = scene.domain;
        let binding = scene.binding(NativeDomainId::mint(), scene.live_pin());
        scene
            .coordinator
            .semantic_bindings
            .insert_for_test(binding)
            .unwrap();
        scene.assert_refused_as(CustodyExit::BindingDomainMismatch);

        let mut scene = self::scene();
        let binding = scene.binding(scene.domain, Scene::dead_pin());
        scene
            .coordinator
            .semantic_bindings
            .insert_for_test(binding)
            .unwrap();
        scene.assert_refused_as(CustodyExit::BindingPinStale);

        // A live pin of another process than the caller's.
        let mut scene = self::scene();
        let other = Arc::new(PidPin::open(std::process::id()).unwrap());
        let binding = scene.binding(scene.domain, other);
        scene
            .coordinator
            .semantic_bindings
            .insert_for_test(binding)
            .unwrap();
        scene.assert_refused_as(CustodyExit::ExpectedPinMismatch);
        let _ = domain;
    }

    #[test]
    fn record_exits_when_admission_keeps_the_caller() {
        // Whether the adapter admits a caller whose start time or exe the
        // source cannot read is its own contract; when it does, the exit is
        // named, and when it does not, there is no refusal to diagnose.
        for (label, exit) in [
            ("no_start", CustodyExit::StartTimeUnknown),
            ("skew_start", CustodyExit::StartTimeMismatch),
            ("no_exe", CustodyExit::ExeUnknown),
        ] {
            let knobs = Rc::new(Knobs::default());
            match label {
                "no_start" => knobs.no_start.set(true),
                "skew_start" => knobs.skew_start.set(true),
                _ => knobs.no_exe.set(true),
            }
            match try_scene_with(Scope::System, knobs) {
                Some(scene) => scene.assert_refused_as(exit),
                None => eprintln!("custody-diag test: admission refuses {label}"),
            }
        }
        // A pin of another process than the record's.
        let scene = scene();
        let other = PidPin::open(std::process::id()).unwrap();
        let diag =
            scene
                .coordinator
                .diagnose_seal(scene.caller, &other, scene.domain, None, || None);
        assert_eq!(diag.exit, CustodyExit::RecordPidMismatch);

        // The scoped path reaches the seal with a pin for a retired caller:
        // liveness is judged before the pid comparison.
        let mut scene = self::scene();
        scene.child.kill().unwrap();
        scene.child.wait().unwrap();
        scene.coordinator.adapter.reconcile(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            2,
        );
        let diag =
            scene
                .coordinator
                .diagnose_seal(scene.caller, &other, scene.domain, None, || None);
        assert_eq!(diag.exit, CustodyExit::CallerNotLive);
    }

    #[test]
    fn record_exits() {
        // The scoped-only exits.
        let scene = scene();
        let other = crate::inspect_system::MemberGeneration {
            start_time: Some(1),
            exe: None,
        };
        let pin = scene
            .coordinator
            .adapter
            .semantic_custody_ref(scene.caller)
            .unwrap();
        let diag =
            scene
                .coordinator
                .diagnose_seal(scene.caller, pin, scene.domain, Some(&other), || None);
        assert_eq!(diag.exit, CustodyExit::GenerationMismatch);
        assert_eq!(
            scene
                .coordinator
                .diagnose_scoped_custody(scene.caller, scene.domain, None)
                .exit,
            CustodyExit::ScopedNoPreparedPin
        );
    }

    #[test]
    fn line_is_typed_json_with_every_field() {
        let diag = CustodyDiag {
            exit: CustodyExit::PinStale,
            held_start_time: Some(11),
            held_exe: Some("held".into()),
        };
        let line = render_line(
            &diag,
            Some(42),
            Some(10),
            Some("seen".into()),
            7,
            Some(1500),
        );
        let json = line.strip_prefix("p11scope: custody-diag: ").unwrap();
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "exit": "pin_stale",
                "pid": 42,
                "seen_start_time": 10,
                "held_start_time": 11,
                "seen_exe": "seen",
                "held_exe": "held",
                "pass": 7,
                "elapsed_ms_since_ready": 1500,
            })
        );
    }
}
