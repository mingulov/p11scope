//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! p11scope's own loop over the made-up machine: the same as
//! `inventory --system`, but for the reading of `/proc` and of library files.

use super::course::{LIBS, Lib};
use super::machine::{Found, Moment, Sight, World, file_name};
use crate::attach::capture::world_lane::WorldLane;
use crate::discovery::caller_registry::RegistryGap;
use crate::discovery::identity::PinnedObjects;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::inspect_system::{
    AdmissionRecord, AdmissionSummary, Catalog, CatalogLowering, CatalogObject, CompleteMemberScan,
    MemberGeneration, MemberStatus, MemberWorkDisposition, Observation, ObservationEvidence,
    ProcessRecord,
};
use crate::inventory::*;
use crate::inventory_diagnostics::{
    CaptureOutcome, CaptureSettlement, DiagnosticConfig, DiagnosticOutcome, RetainedIdentityView,
};
use crate::plan::AdmissionPolicy;
use std::sync::Arc;

type Pin = <World as ProcessSource>::Pin;

const SCOPE: &str = "a made-up world";
const TICK: Duration = Duration::from_millis(10);
/// Functions of each library.
const FUNCTIONS: u64 = 2;

/// The library files. They hold nothing: what a scan reads from a file is no
/// part of this world.
pub(super) struct Files {
    folder: tempfile::TempDir,
}

impl Files {
    pub(super) fn new() -> Self {
        let folder = tempfile::tempdir().expect("a folder for the libraries");
        for lib in (0..LIBS).map(Lib) {
            fx::provider(&folder, &file_name(lib), &file_name(lib));
        }
        Self { folder }
    }

    pub(super) fn path(&self, lib: usize) -> PathBuf {
        let lib = Lib(u8::try_from(lib).expect("a library"));
        self.folder.path().join(file_name(lib))
    }
}

/// What the user gets when the capture has ended.
pub(super) struct Report {
    pub shown: Presentation,
    /// The same gaps as those shown, with the numbers that stand in the texts.
    pub gaps: Vec<(RegistryGap, u64)>,
    /// What p11scope decided on the way, one line each, when it was asked.
    pub decisions: Option<String>,
}

/// The world has no names for the decisions; its numbers are enough.
struct Unnamed;

impl RetainedIdentityView for Unnamed {
    fn application(&self, _: u32) -> Option<&str> {
        None
    }
    fn module(&self, _: u32) -> Option<&str> {
        None
    }
}

impl Report {
    /// What kinds of things it says, each once.
    pub(super) fn says(&self) -> BTreeSet<String> {
        let rows = self.shown.edges.iter().map(|row| {
            let earlier = row.earlier_calls.map_or("", |_| ", earlier calls named");
            format!("row: {}{earlier}", row.coverage.state())
        });
        let modules = self.shown.modules.iter();
        let unbound = modules.filter_map(|module| module.unbound_use.as_ref());
        let unbound = unbound.flat_map(|unbound| unbound.reasons.keys());
        let unbound = unbound.map(|reason| format!("unidentified: {reason}"));
        let ended = self
            .shown
            .modules
            .iter()
            .filter(|one| one.departed_use.is_some());
        let ended = ended.map(|_| "sum of ended programs".to_owned());
        let gaps = self
            .gaps
            .iter()
            .map(|(gap, _)| format!("gap: {}", gap.subject));
        rows.chain(unbound).chain(ended).chain(gaps).collect()
    }

    pub(super) fn text(&self) -> String {
        let verbose = crate::cli::TextVerbosity::Verbose;
        crate::inventory_present::render_snapshot_with_verbosity(&self.shown, verbose)
    }
}

/// Plays the course to its end. `explain` also asks for the decisions.
pub(super) fn play(world: &World, files: &Arc<Files>, explain: bool) -> Report {
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        world.clone(),
        world
            .room()
            .map_or_else(RegistryLimits::default_limits, limits),
    )
    .expect("a coordinator");
    if explain {
        let decisions = coordinator.enable_diagnostics(DiagnosticConfig::default());
        decisions.expect("room for the decisions");
    }
    let mut watch = Watch {
        world: world.clone(),
        files: Arc::clone(files),
        coordinator,
        stream: EventLogState::new(None),
        state: StreamState::new(),
        started_ns: now_ns(),
    };
    let lane = NativeLane::start(
        WorldLane::new(world.clone()),
        watch.host(),
        LaneWindows::PROVISIONAL,
        None,
    );
    let lane = lane.map_err(|(_, reason)| reason).expect("the lane starts");
    let stop = || world.stopped();
    let clock = LoopClock {
        deadline: Some(crate::clock::now() + Duration::from_secs(365 * 24 * 3600)),
        stop: &stop,
        second_stop: &|| false,
        now: &crate::clock::now,
        interval: 2 * TICK,
        tick: TICK,
        collection_tick: TICK,
    };
    let outcome =
        run_classic_finalizing(&mut watch, Some(lane), &clock, None, &mut Watch::published);
    if let Some(error) = outcome.error {
        panic!("the run failed: {error:#}");
    }
    assert!(outcome.retained.is_none(), "the run came to its end");
    watch.report()
}

/// Room for so many programs, each with one library.
fn limits(programs: usize) -> RegistryLimits {
    RegistryLimits {
        max_callers: programs,
        max_edges: programs,
        ..RegistryLimits::default_limits()
    }
}

struct Watch {
    world: World,
    files: Arc<Files>,
    coordinator: InventoryCoordinator<World>,
    stream: EventLogState,
    state: StreamState,
    started_ns: u64,
}

impl Watch {
    fn view(&self, now_ns: u64) -> Presentation {
        let passes = self.coordinator.passes();
        Presentation::capture(&self.coordinator, SCOPE, self.started_ns, now_ns, passes)
    }

    /// As the run without a dashboard: the rows of ended programs that were
    /// shown go into the sum of their library.
    fn published(&mut self, what: Publish<'_>) -> Result<()> {
        if let Publish::Pass { now_ns, .. } = what {
            self.state.last_stream_view = Some(Arc::new(self.view(now_ns)));
            retire_rendered_callers(
                &mut self.coordinator,
                None,
                &self.stream,
                &mut self.state,
                now_ns,
            );
            self.world.published();
        }
        Ok(())
    }

    fn report(mut self) -> Report {
        let coordinator = &mut self.coordinator;
        let staged = coordinator.disclose_settled_aggregates_for_final();
        if coordinator.take_owed_tail_commit() || staged {
            coordinator.commit_batch(false).expect("the last commit");
        }
        let decisions = coordinator.take_diagnostics(DiagnosticOutcome {
            capture_outcome: CaptureOutcome::Completed,
            capture_settlement: CaptureSettlement::Unavailable,
        });
        let decisions = decisions.map(|decisions| {
            let mut lines = Vec::new();
            let written = decisions.write_jsonl(&mut lines, &Unnamed, || false);
            written.expect("the decisions can be written");
            String::from_utf8(lines).expect("text")
        });
        let registry = coordinator.registry();
        let gaps = registry.gaps().iter().cloned();
        Report {
            gaps: gaps.zip(registry.gap_repeats().iter().copied()).collect(),
            decisions,
            shown: self.view(now_ns()),
        }
    }
}

impl PassDriver<Pin> for Watch {
    type Host = InventoryCoordinator<World>;

    fn host(&mut self) -> &mut Self::Host {
        &mut self.coordinator
    }

    /// The look takes two ticks: one comes before it and one after it.
    fn collector(&mut self) -> CollectJob {
        let world = self.world.clone();
        let files = Arc::clone(&self.files);
        let policy = AdmissionPolicy::Inventory(self.coordinator.attach_set().budget());
        CollectJob::OnThisThread(Box::new(move |tick| {
            let began_ns = now_ns();
            tick();
            let sights = world.asks(Moment::Looked, || world.look());
            tick();
            Ok(catalog(&files, policy, began_ns, &sights))
        }))
    }

    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        let guard = &mut UnavailableImageGuard;
        let catalog = collected.legacy()?;
        Ok(self
            .coordinator
            .apply_catalog(catalog, guard, identity, u64::MAX, now_ns))
    }

    fn commit(&mut self, engine_changed: bool) -> Result<()> {
        self.coordinator.commit_batch(engine_changed).map(|_| ())
    }

    fn on_stop_requested(&mut self) {
        self.coordinator.enter_terminal_phase();
        self.coordinator
            .freeze_prearm_stop(crate::attach::monotonic_ns());
        self.coordinator.stop_caller_metadata();
    }

    fn on_lane_stopped(&mut self) {
        self.coordinator.enter_terminal_phase();
        self.coordinator
            .note_unseen_at_stop(&self.world.live_pids(), 0);
    }
}

/// What a scan would have given of what the look found.
fn catalog(files: &Files, policy: AdmissionPolicy, began_ns: u64, sights: &[Sight]) -> Catalog {
    let mapped = |lib: usize| sights.iter().filter(move |sight| sight.maps(lib));
    let libs: Vec<usize> = (0..usize::from(LIBS))
        .filter(|lib| mapped(*lib).next().is_some())
        .collect();
    let paths: Vec<PathBuf> = libs.iter().map(|lib| files.path(*lib)).collect();
    let held: Vec<(&Path, &str)> = paths
        .iter()
        .map(|path| (path.as_path(), path.to_str().expect("a plain path")))
        .collect();
    let pins: PinnedObjects = fx::pass_pins(&held);
    let modules: Vec<_> = paths
        .iter()
        .map(|path| fx::module(&pins, path, &fx::offsets(FUNCTIONS)))
        .collect();
    let plan = fx::lower_named(&modules, &pins, policy);
    let objects = libs
        .iter()
        .zip(&held)
        .map(|(lib, (_, path))| object(&pins, path, mapped(*lib)))
        .collect();
    let read = sights.iter();
    let read = read.filter(|sight| matches!(sight.found, Found::Maps { .. }));
    let read = read.count();
    Catalog {
        collection_start_ns: Some(began_ns),
        collection_end_ns: Some(now_ns()),
        read_ns: sights.iter().filter_map(read_at).collect(),
        scan_status: "complete",
        lowering: Some(CatalogLowering {
            plan,
            pins,
            modules: Vec::new(),
        }),
        enumerated: sights.len(),
        selected: read,
        scanned: read,
        maps_matched: 0,
        unexamined: sights.len() - read,
        unexamined_objects: 0,
        snapshots_unavailable: 0,
        attribution_losses: BTreeMap::new(),
        cap: sights.len(),
        scan_ms: 0,
        wall_ms: None,
        processes: sights.iter().map(|sight| process(sight, &libs)).collect(),
        objects,
        relationships: Vec::new(),
        admission: AdmissionSummary {
            uncorroborated_candidates: 0,
            module_ambiguous: 0,
            admitted: libs.len(),
            partial: 0,
            refused: 0,
            unresolved: 0,
        },
        admission_scope: crate::plan::AdmissionScope::Shared,
        skipped: Vec::new(),
        notes: Vec::new(),
        explanation: None,
        excluded: Vec::new(),
        exclude_inputs: Vec::new(),
        stage_timings: crate::timing::StageTimings::new(),
        sweep_digests: BTreeMap::new(),
        seen: Default::default(),
        unchanged: Default::default(),
        stopped: false,
    }
}

/// When the look read this process, if it did.
fn read_at(sight: &Sight) -> Option<(u32, u64)> {
    matches!(sight.found, Found::Maps { .. }).then_some((sight.pid, sight.began_ns))
}

fn object<'a>(
    pins: &PinnedObjects,
    path: &str,
    mapped: impl Iterator<Item = &'a Sight>,
) -> CatalogObject {
    let pinned = pins.pinned().find(|summary| summary.path == path);
    let pinned = pinned.expect("the library is held");
    let observations = mapped.map(|sight| Observation {
        pid: sight.pid,
        path: path.to_string(),
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
        double_loaded: false,
        evidence: ObservationEvidence::DeepScan,
    });
    CatalogObject {
        path: path.to_string(),
        key: pinned.key,
        sha256: Some(pinned.sha256.to_string()),
        build_id: None,
        identity_source: Some("mountinfo"),
        note: None,
        pre_copy_up: false,
        mappings: Vec::new(),
        observations: observations.collect(),
        admission: AdmissionRecord::Admitted {
            class: "exact",
            endpoints: usize::try_from(FUNCTIONS).expect("a few"),
        },
    }
}

fn process(sight: &Sight, libs: &[usize]) -> ProcessRecord {
    let generation = MemberGeneration {
        start_time: Some(sight.start_time),
        exe: Some(sight.exe.clone()),
    };
    let (status, complete_ns) = match sight.found {
        Found::Maps { complete_ns, .. } => (MemberStatus::Scanned, complete_ns),
        Found::NotReached => (MemberStatus::NotSelected { loss: None }, None),
        Found::Ended => (MemberStatus::Exited, None),
    };
    ProcessRecord {
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        complete_scan: complete_ns.map(|ended_ns| {
            CompleteMemberScan::scripted(generation.clone(), sight.began_ns, ended_ns)
        }),
        hints_examined: true,
        pid: sight.pid,
        status,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: (0..libs.len()).filter(|at| sight.maps(libs[*at])).collect(),
        generation: Some(generation),
    }
}
