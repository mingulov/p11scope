//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! p11scope's own loop over the made-up machine: the same as
//! `inventory --system`, but for the reading of `/proc` and of library files.
//! Its report is put in the words that the world's judge reads.

use super::machine::{Found, Sight, World, file_name, program_of};
use crate::attach::capture::world_lane::WorldLane;
use crate::discovery::caller_registry::{
    CallerId, ModuleId, REFUSED_COUNT_SUBJECTS, RegistryGap, UseCoverage,
};
use crate::discovery::identity::PinnedObjects;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::inspect_system::{
    AdmissionRecord, AdmissionSummary, Catalog, CatalogLowering, CatalogObject, CompleteMemberScan,
    MemberGeneration, MemberStatus, MemberWorkDisposition, Observation, ObservationEvidence,
    PidGap, ProcessRecord,
};
use crate::inventory::*;
use crate::inventory_diagnostics::{
    CaptureOutcome, CaptureSettlement, DiagnosticConfig, DiagnosticOutcome, RetainedIdentityView,
};
use crate::plan::AdmissionPolicy;
use p11scope_made_up_world::said::{Counting, Facts, Gap, Module, Name, Row, Said, Unnamed};
use p11scope_made_up_world::{LIBS, Lib, Moment};
use std::sync::Arc;

type Pin = <World as ProcessSource>::Pin;

/// The gap for a use of a library that has no place in the report. It does not
/// say how many calls it stands for.
const NO_LIBRARY: &str = "native witness for an unknown module";

/// The gap for counters that were not read to the end.
const NOT_ALL_READ: &str = "native count refresh loss";

/// The gap for calls of a library by programs that were not identified.
const UNIDENTIFIED: &str = "used by an unidentified caller image";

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
struct Nameless;

impl RetainedIdentityView for Nameless {
    fn application(&self, _: u32) -> Option<&str> {
        None
    }
    fn module(&self, _: u32) -> Option<&str> {
        None
    }
}

impl Report {
    /// What kinds of things it says, each once.
    pub(super) fn says(&self) -> Vec<String> {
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
        let all = rows.chain(unbound).chain(ended).chain(gaps);
        all.collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// The report in the words of the world's judge.
    pub(super) fn said(&self, files: &Files) -> Said {
        let shown = &self.shown;
        let lib_of = |module: ModuleId| lib_of(shown, files, module);
        // A row and a gap name a program by the place it has among the callers.
        let number = |caller: CallerId| {
            let at = shown.callers.iter().position(|one| one.id == caller);
            at.map_or(u64::MAX, |at| at as u64)
        };
        let rows = shown.edges.iter().map(|row| {
            let caller = shown.callers.iter().find(|caller| caller.id == row.caller);
            let name = caller.and_then(|caller| {
                let program = program_of(caller.exe.as_ref()?);
                Some(Name {
                    process: caller.pid,
                    started: caller.start_time?,
                    program,
                })
            });
            let counting = match row.coverage {
                UseCoverage::Counted {
                    since_ns, lossy, ..
                } => Counting::Since { since_ns, lossy },
                UseCoverage::WatchedNoUse { since_ns, until_ns } => {
                    Counting::NoUse { since_ns, until_ns }
                }
                _ => Counting::Other,
            };
            Row {
                name,
                lib: lib_of(row.module),
                caller: number(row.caller),
                calls: row.entry_count,
                counting,
                until_ns: row.counted_until_ns,
                earlier_named: row.earlier_calls.is_some(),
                // inventory tells no errors, mechanisms, sessions or keys.
                facts: Facts::default(),
            }
        });
        let modules = shown.modules.iter().map(|module| Module {
            lib: lib_of(module.id),
            ended: module.departed_use.as_ref().map(|ended| ended.entries),
            named: module.departed_use.as_ref().map_or_else(Vec::new, |ended| {
                let called = ended.identities.values().filter(|one| one.made_calls);
                let names = called.filter_map(|one| {
                    Some(Name {
                        process: one.pid,
                        started: one.start_time?,
                        program: program_of(one.exe.as_ref()?),
                    })
                });
                names.collect()
            }),
            unnamed_ended: module
                .departed_use
                .as_ref()
                .is_some_and(|ended| ended.identities_saturated || ended.identities_dropped > 0),
            unidentified_gap: shown
                .gaps
                .iter()
                .any(|gap| gap.module == Some(module.id) && gap.subject == UNIDENTIFIED),
            unidentified: module.unbound_use.as_ref().map(|unbound| {
                let reasons = unbound.reasons.keys();
                (
                    unbound.entries,
                    reasons.map(|reason| reason.to_string()).collect(),
                )
            }),
        });
        let gaps = self.gaps.iter().map(|(gap, repeats)| {
            let refused = REFUSED_COUNT_SUBJECTS.contains(&gap.subject.as_str());
            Gap {
                calls: refused.then(|| gap.units.unwrap_or(0) * repeats),
                no_library: gap.subject == NO_LIBRARY,
                not_all_read: gap.subject == NOT_ALL_READ,
                reason: gap.reason.to_string(),
                pid: gap.pid,
                caller: gap.caller.map(number),
                lib: gap.module.filter(|_| refused).map(lib_of),
            }
        });
        let unnamed = shown.unbound_oldest_pids.iter().map(|image| Unnamed {
            pid: image.pid_host,
            calls_at_least: image.calls_at_least,
            path: image.exe.path.clone(),
        });
        Said {
            rows: rows.collect(),
            modules: modules.collect(),
            gaps: gaps.collect(),
            unnamed: unnamed.collect(),
            ended_ns: shown.ended_ns,
            counted_until_ns: shown.counted_until_ns,
            counting_ended_ns: shown.counting_ended_ns,
            // inventory has no word for "nothing is missing".
            claims_complete: false,
        }
    }

    pub(super) fn text(&self) -> String {
        let verbose = crate::cli::TextVerbosity::Verbose;
        crate::inventory_present::render_snapshot_with_verbosity(&self.shown, verbose)
    }
}

fn lib_of(shown: &Presentation, files: &Files, module: ModuleId) -> usize {
    let module = shown.modules.iter().find(|one| one.id == module);
    let paths = &module.expect("the library of a row is shown").paths;
    let is_it = |lib: &usize| {
        files
            .path(*lib)
            .to_str()
            .is_some_and(|path| paths.iter().any(|one| one == path))
    };
    (0..usize::from(LIBS))
        .find(is_it)
        .expect("a library of this world")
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
            let written = decisions.write_jsonl(&mut lines, &Nameless, || false);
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
    // A refused file leaves the member gap the real doubt leaves: the users
    // lose their scans above, and the gap says which file was refused.
    let skipped = sights.iter().flat_map(|sight| {
        let Found::Maps { refused, .. } = &sight.found else {
            return Vec::new();
        };
        refused
            .iter()
            .enumerate()
            .filter(|(_, refused)| **refused)
            .map(|(lib, _)| PidGap {
                pid: Some(sight.pid),
                subject: files.path(lib).to_str().expect("a plain path").to_string(),
                reason: p11scope_providers::FileRefusal::StillChanging.text().into(),
                generic: false,
                repeats: 1,
            })
            .collect()
    });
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
        skipped: skipped.collect(),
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
        walks: Vec::new(),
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
