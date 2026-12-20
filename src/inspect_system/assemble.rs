//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::*;

/// Per-object admission: the plan's verdict for a pinned object, or the
/// bind loss for a scanned module that earned no comparable identity.
/// Every pinned verdict carries the scan-only note (no manifest input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdmissionRecord {
    Admitted {
        class: &'static str,
        endpoints: usize,
    },
    /// A prefix-admitted (or growth-kept) object: some endpoints
    /// attached, the rest disclosed in the gap reason with counts.
    /// Partially covered, never refused.
    Partial {
        class: &'static str,
        endpoints: usize,
        reason: String,
    },
    Refused {
        class: &'static str,
        reason: String,
        /// The merge-time refusal kind. Display branches on this, never on
        /// the reason wording; JSON still carries only the reason.
        kind: crate::plan::RefusalKind,
    },
    Unresolved {
        reasons: Vec<String>,
    },
}

impl AdmissionRecord {
    /// Whether modules with this verdict can carry a watch: only
    /// admitted and partial objects attach endpoints. Refused modules
    /// render refused whatever the mapping state, and unresolved ones
    /// read coverage-lost either way, so their mappers skip without
    /// flapping any edge (see `Capture::for_edge`).
    pub(crate) const fn feeds_watch(&self) -> bool {
        match self {
            Self::Admitted { .. } | Self::Partial { .. } => true,
            Self::Refused { .. } | Self::Unresolved { .. } => false,
        }
    }

    pub(crate) const fn state(&self) -> &'static str {
        match self {
            Self::Admitted { .. } => "admitted",
            Self::Partial { .. } => "partial",
            Self::Refused { .. } => "refused",
            Self::Unresolved { .. } => "unresolved",
        }
    }

    pub(crate) fn class(&self) -> Option<&'static str> {
        match self {
            Self::Admitted { class, .. }
            | Self::Partial { class, .. }
            | Self::Refused { class, .. } => Some(class),
            Self::Unresolved { .. } => None,
        }
    }

    pub(crate) fn reasons(&self) -> Vec<String> {
        match self {
            Self::Admitted { .. } => Vec::new(),
            Self::Partial { reason, .. } | Self::Refused { reason, .. } => {
                vec![reason.clone()]
            }
            Self::Unresolved { reasons } => reasons.clone(),
        }
    }
}

/// How one observation's mapping was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservationEvidence {
    /// A deep scan decoded the member: exports, tables, interfaces.
    DeepScan,
    /// C1b: the member's confirmed maps show the pinned object by exact
    /// `(device, inode)`; nothing in the member was decoded.
    MapsMatch,
}

impl ObservationEvidence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DeepScan => "deep_scan",
            Self::MapsMatch => "maps_match",
        }
    }
}

/// One member's decode of one object: the scan facts from that view, kept
/// per view because generations remap (addresses) and even file versions
/// (tables) can differ between two mappings of one object.
#[derive(Debug, Clone)]
pub(crate) struct Observation {
    pub pid: u32,
    pub path: String,
    pub exports: Vec<String>,
    pub tables: Vec<crate::discovery::scan::ScannedTable>,
    pub interfaces: Vec<crate::discovery::scan::ScannedInterface>,
    /// Scan evidence (F7b): this member's mappings of the object show
    /// duplicate executable file-offset coverage (a same-file
    /// double-load in this process).
    pub double_loaded: bool,
    /// How the mapping was established. A `MapsMatch` observation decodes
    /// nothing: its exports, tables, and interfaces stay empty.
    pub evidence: ObservationEvidence,
}

/// One catalog object: every pinned physical object the machine maps —
/// admitted or refused — plus every scanned module that earned no pin.
/// The identity block mirrors `ObjectSummary`'s fields; the admission
/// verdict beside it is the separate record the brief requires.
pub(crate) struct CatalogObject {
    pub path: String,
    pub key: p11scope_manifest::maps::ObjectKey,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub identity_source: Option<&'static str>,
    pub note: Option<String>,
    /// The pinned object is the witness-proven pre-copy-up side of its
    /// maps key: JSON renders `"layer": "pre_copy_up"`, verbose text
    /// `(file before copy-up)`.
    pub pre_copy_up: bool,
    /// `(pid, view)`: the deep-scan view that mapped it, or `None` for a
    /// member attributed by maps identity (no view was opened).
    pub mappings: Vec<(u32, Option<ProcessViewId>)>,
    pub observations: Vec<Observation>,
    pub admission: AdmissionRecord,
}

pub(crate) struct ProcessRecord {
    pub pid: u32,
    pub status: MemberStatus,
    pub work_disposition: MemberWorkDisposition,
    /// Work units this member's own turn spent: fair-share ordering and
    /// hog accrual charge the spender.
    pub own_work: u64,
    pub objects: Vec<usize>,
    /// The generation the member's mappings belong to (deep scans and
    /// maps matches); `None` when no read reached it.
    pub generation: Option<MemberGeneration>,
    pub complete_scan: Option<CompleteMemberScan>,
    /// Scan-local presentation only; never use this as event naming authority.
    pub application: InspectApplicationResult,
    /// Whether the member's scan reached its `--module` hint loop.
    /// Internal collapse input only; never rendered (schema-safe).
    pub hints_examined: bool,
}

/// A discovered relationship between catalog objects: two observations of
/// one path that are not one object, or one object observed under two
/// paths. Indices into `Catalog::objects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Relationship {
    SamePath {
        path: String,
        members: Vec<RelationshipMember>,
    },
    Alias {
        object: usize,
        sha256: Option<String>,
        paths: Vec<String>,
        pids: Vec<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelationshipMember {
    pub(super) object: usize,
    pub(super) sha256: Option<String>,
    pub(super) pids: Vec<u32>,
}

pub(crate) struct AdmissionSummary {
    pub uncorroborated_candidates: u64,
    pub module_ambiguous: usize,
    pub admitted: usize,
    pub partial: usize,
    pub refused: usize,
    pub unresolved: usize,
}

/// The assembled catalog: everything both renderers read. Built once from
/// the collection; rendering is pure over it.
pub(crate) struct Catalog {
    pub scan_status: &'static str,
    /// What the admission verdicts were lowered from: inventory's attach
    /// set takes it right after collection (so the aggregate pins and
    /// their fds do not outlive that step); rendering never reads it.
    pub lowering: Option<CatalogLowering>,
    pub enumerated: usize,
    pub selected: usize,
    /// Members a deep scan inventoried.
    pub scanned: usize,
    /// Members past the cap attributed by exact maps identity (C1b).
    pub maps_matched: usize,
    /// Members past the cap mapping a shared object no deep scan examined.
    pub unexamined: usize,
    /// Distinct shared objects (maps keys) no deep scan examined.
    pub unexamined_objects: usize,
    /// Members past the cap whose phase-1 maps snapshot was unavailable.
    pub snapshots_unavailable: usize,
    /// Attribution losses by category (each member once per category).
    pub attribution_losses: BTreeMap<AttributionLoss, usize>,
    pub cap: usize,
    pub scan_ms: u64,
    /// The collection's measured wall time in ms, stamped by the run
    /// entry around `collect`. Text-only (the header's `total`):
    /// command wall time is a presentation measurement, not an
    /// observation, so JSON carries no wall clock. `None` unmeasured.
    pub wall_ms: Option<u64>,
    pub processes: Vec<ProcessRecord>,
    pub objects: Vec<CatalogObject>,
    pub relationships: Vec<Relationship>,
    pub admission: AdmissionSummary,
    /// The admission rule this catalog's verdicts were lowered under:
    /// aimed captures admit first-come, unaimed ones keep the shared
    /// reserve. Stamped by [`assemble`] from its scope argument; the
    /// JSON `admission.scope` reports it verbatim.
    pub admission_scope: AdmissionScope,
    pub skipped: Vec<PidGap>,
    pub notes: Vec<PidGap>,
    pub explanation: Option<String>,
    /// Files skipped by `--exclude-module` during this collection, one
    /// record per (file, process). Consumers aggregate and report these;
    /// an exclusion that matched nothing is reported from the inputs.
    pub excluded: Vec<crate::discovery::scan::ExcludedRecord>,
    /// The `--exclude-module` inputs this collection ran with, drained
    /// from the same pass budget as `excluded`. Renderers report inputs
    /// that matched nothing from these, never silently.
    pub exclude_inputs: Vec<PathBuf>,
    /// Per-stage wall time of this collection (sweep, select, deep scan,
    /// confirm, assemble): the system-scale cost measurement. Never
    /// rendered in the catalog document; `P11SCOPE_STAGE_TIMINGS=1` prints
    /// it to stderr.
    pub stage_timings: StageTimings,
    /// Per-swept-pid (generation start-time, maps digest): the next pass's
    /// deep-scan skip priors. Internal capture memory, never rendered.
    pub sweep_digests: BTreeMap<u32, (Option<u64>, u64)>,
    /// Monotonic launch instant of this collection, stamped by the
    /// collection funnel at its entry. The demand-admission shield
    /// compares it against a caller's first-observed instant: a call
    /// observed strictly after the launch cannot prove the absence of
    /// a module this catalog did not see. `None` is unmeasured
    /// (legacy paths): no shield, old absence behavior. Internal
    /// capture memory, never rendered.
    pub collection_start_ns: Option<u64>,
}

/// The one scan-only lowering behind a catalog's admission verdicts: the
/// aggregate pins every reconciled module was bound against and the plan
/// built over them under the caller's policy. Plan object IDs index these
/// pins and nothing else. `modules` retains the reconciled scan
/// modules the plan was built from (DEMO-4): the coordinator stashes
/// them at absorb time so the no-manifest scan seal can mint over
/// current scanned tables instead of a creation-time snapshot.
pub(crate) struct CatalogLowering {
    pub plan: plan::AttachPlan,
    pub pins: PinnedObjects,
    pub modules: Vec<ReconciledModule>,
}

/// The aggregate pin set and every module bound against it: the pure half
/// of assembly, run before the confirmation reads so they see exactly the
/// objects (and hold exactly the fds) the catalog will report.
pub(super) struct Bound {
    pub(super) aggregate: PinnedObjects,
    pub(super) reconciled: Vec<(u32, ProcessViewId, ReconciledModule)>,
    pub(super) unresolved: Vec<(u32, ProcessViewId, ScannedModule, Vec<String>)>,
    pub(super) bind_gaps: Vec<PidGap>,
    pub(super) count_manifests: Vec<Manifest>,
}

/// Aggregate every view's pins and bind every module.
pub(super) fn bind_collection(collection: &mut Collection) -> Bound {
    // One aggregate pin set first: exact comparable identities merge and
    // equal raw keys with unequal full identity reject the group — the
    // same absorb semantics capture relies on.
    let mut aggregate = PinnedObjects::empty();
    let mut aggregate_lost = false;
    for member in &mut collection.members {
        let pins = std::mem::replace(&mut member.pins, PinnedObjects::empty());
        let losses = aggregate.absorb(pins);
        aggregate_lost |= !losses.is_empty();
        if !losses.is_empty() {
            member.complete_scan = None;
        }
        for skip in losses {
            member.gaps.push(PidGap::member(member.pid, skip));
        }
    }
    let (_collapsed, overlay_lost) = canonicalize_scanned_overlays(&mut aggregate);
    if aggregate_lost || !overlay_lost.is_empty() {
        for member in &mut collection.members {
            member.complete_scan = None;
        }
    }
    let mut bind_gaps: Vec<PidGap> = overlay_lost.into_iter().map(PidGap::scope).collect();

    // Bind each module on its own so every loss attributes to the pid
    // whose scan produced it. Binding is per-module independent (the
    // overlay collapse above is the only global step), so this equals one
    // batch bind with exact attribution. The bind is strict: an
    // uncorroborated table proves every entry is a function entry or the
    // entry is refused with a named gap, so inventory never attaches a
    // uprobe at a decoded-but-unproven offset.
    let mut reconciled: Vec<(u32, ProcessViewId, ReconciledModule)> = Vec::new();
    let mut unresolved: Vec<(u32, ProcessViewId, ScannedModule, Vec<String>)> = Vec::new();
    for member in &collection.members {
        for module in &member.modules {
            let (mut bound, lost) =
                bind_scanned_modules_strict(std::slice::from_ref(module), &mut aggregate);
            for skip in &lost {
                bind_gaps.push(PidGap::member(member.pid, skip.clone()));
            }
            match bound.pop() {
                Some(module) => reconciled.push((member.pid, member.view, module)),
                None => unresolved.push((
                    member.pid,
                    member.view,
                    module.clone(),
                    lost.into_iter().map(|skip| skip.reason).collect(),
                )),
            }
        }
    }
    let affected: BTreeSet<u32> = bind_gaps.iter().filter_map(|gap| gap.pid).collect();
    let global_loss = collection.cap_hit
        || collection.proc_list_failed
        || !collection.scope_gaps.is_empty()
        || bind_gaps.iter().any(|gap| gap.pid.is_none());
    for member in &mut collection.members {
        if global_loss || affected.contains(&member.pid) {
            member.complete_scan = None;
        }
    }
    Bound {
        aggregate,
        reconciled,
        unresolved,
        bind_gaps,
        count_manifests: Vec::new(),
    }
}

/// Actual document reads share the collection's byte and work allowance.
pub(super) struct CountManifestReader<'a> {
    pub(super) file: std::fs::File,
    pub(super) budget: &'a mut CaptureWorkBudget,
    pub(super) operation_bytes: u64,
}

impl std::io::Read for CountManifestReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.budget.spend(1).map_err(std::io::Error::other)?;
        let allowed = self.budget.allowed_io(self.operation_bytes, bytes.len());
        if allowed == 0 {
            return Err(std::io::Error::other(IO_CEILING_REASON));
        }
        let read = std::io::Read::read(&mut self.file, &mut bytes[..allowed])?;
        self.budget.record_io(read);
        self.operation_bytes = self.operation_bytes.saturating_add(read as u64);
        Ok(read)
    }
}

pub(super) fn read_count_manifest_file(
    path: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<Manifest> {
    let file = p11scope_manifest::identity::open_regular(path).map_err(anyhow::Error::msg)?;
    let length = file.metadata()?.len();
    let bytes = crate::manifest_input::read_bounded(
        CountManifestReader {
            file,
            budget,
            operation_bytes: 0,
        },
        length,
    )
    .map_err(anyhow::Error::msg)?;
    let text = String::from_utf8(bytes).context("manifest is not UTF-8")?;
    let manifest = parse_manifest_text(&text, path)?;
    ensure!(manifest.getters.is_empty(), INVENTORY_GETTER_REFUSAL);
    Ok(manifest)
}

/// `inventory` reads tables from file data and never hooks a getter, so
/// a manifest that names getters has nothing it could use there.
pub(crate) const INVENTORY_GETTER_REFUSAL: &str = "inventory does not hook table getters; a manifest that names getters is for profile, trace or run";

/// Count one manifest's pinnable objects without spending budget:
/// a plain bounded read plus the shared parser. Advisory only (the
/// reservation below): unreadable, over-allowance and invalid files
/// count zero and gap in the pin phase exactly as today. Read-only
/// on the pass budget — first-come ordering keeps scans ahead of
/// manifest reads, and the pin phase re-reads authoritatively.
pub(super) fn count_manifest_objects_for_reservation(
    path: &Path,
    budget: &CaptureWorkBudget,
) -> usize {
    // Pinned like the pin phase: the O_PATH open never blocks on a
    // FIFO, the regular-file check refuses one, and the fstat length
    // below names the same inode the bounded read consumes — no
    // pathname TOCTOU, no unbounded slurp on post-fstat growth.
    let Ok(file) = p11scope_manifest::identity::open_regular(path) else {
        return 0;
    };
    let len = file
        .metadata()
        .ok()
        .map(|metadata| metadata.len())
        .unwrap_or(u64::MAX);
    if len > crate::manifest_input::MAX_MANIFEST_BYTES {
        return 0;
    }
    // Mirror the pin-phase read gates read-only: a file that cannot
    // fit the remaining allowance (or the per-object cap) gaps there,
    // so it reserves nothing here.
    if len > budget.remaining_window_io().unwrap_or(0) || len > budget.limits().per_object_bytes {
        return 0;
    }
    let Ok(bytes) = crate::manifest_input::read_bounded(file, len) else {
        return 0;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return 0;
    };
    parse_manifest_text(&text, path)
        .map(|manifest| manifest.objects.len())
        .unwrap_or(0)
}

/// Hold one collector row per count-manifest object before member
/// pins take the table: member pins file through the same table, and
/// a full table would otherwise starve the Trusted manifest pins
/// below. The counts are advisory (the pin phase re-reads and gaps
/// authoritatively); the table is per-pass, so the reservation dies
/// with it — no release.
pub(super) fn reserve_count_manifest_rows(
    table: &mut HandleTable,
    paths: &[PathBuf],
    budget: &CaptureWorkBudget,
) {
    let mut rows = 0usize;
    for path in paths {
        rows = rows.saturating_add(count_manifest_objects_for_reservation(path, budget));
    }
    table.reserve_rows(rows);
}

/// Validate explicit count inputs while the collection still owns its read
/// allowance. Only an exact provider observed in this scope can contribute;
/// callbacks may live in other validated files. No table-completeness test
/// discards useful entries, and semantic/selection permissions stay elsewhere.
/// `prior_objects`/`prior_bytes` are already-retained capture-level pins
/// (packet 6.13 round-3, finding 3), charged against the shared
/// manifest+pre-arm object/byte budget.
pub(super) fn prepare_count_manifests(
    collection: &mut Collection,
    bound: &mut Bound,
    paths: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    table: &mut HandleTable,
    one_shot: bool,
) {
    for path in paths {
        let accepted = (|| -> Result<Manifest> {
            collection.budget.spend(1).map_err(anyhow::Error::msg)?;
            let mut manifest = read_count_manifest_file(path, &mut collection.budget)?;
            let units = manifest
                .objects
                .len()
                .saturating_add(manifest.provenance_objects.len())
                .saturating_add(
                    manifest
                        .surfaces
                        .iter()
                        .map(|surface| surface.functions.len())
                        .chain(
                            manifest
                                .selection_evidence
                                .tables
                                .iter()
                                .map(|table| table.functions.len()),
                        )
                        .sum::<usize>(),
                )
                .saturating_add(1);
            collection
                .budget
                .spend(units as u64)
                .map_err(anyhow::Error::msg)?;

            // Proc-root locators must bind to the same collected generation,
            // rather than a PID that happens to exist when its path is opened.
            let pids: BTreeSet<u32> = manifest
                .objects
                .iter()
                .filter_map(|object| {
                    object
                        .path
                        .strip_prefix("/proc/")?
                        .split_once("/root/")?
                        .0
                        .parse()
                        .ok()
                })
                .collect();
            let mut views = Vec::new();
            for pid in pids {
                collection
                    .budget
                    .spend(collection.members.len() as u64 + 1)
                    .map_err(anyhow::Error::msg)?;
                let member = collection
                    .members
                    .iter()
                    .find(|member| member.pid == pid)
                    .context("manifest locator is outside the collected scope")?;
                let generation = member
                    .generation
                    .as_ref()
                    .context("manifest locator generation unavailable")?;
                let view = ProcessView::open_with_budget(member.view, pid, &mut collection.budget)
                    .map_err(anyhow::Error::msg)?;
                ensure!(
                    generation.start_time.is_some()
                        && generation.exe.is_some()
                        && view.start_time() == generation.start_time
                        && read_exe_identity(pid) == generation.exe,
                    "manifest locator generation changed"
                );
                views.push(view);
            }
            // Manifest objects file into the run's table; the strict
            // refusal below turns any deferral into a scope gap (the
            // `count manifest refused` row), never the run's hard
            // error, unchanged. One-shot runs file the one-shot
            // reason: they never retry, so the stop names the
            // terminal wait instead of a next pass.
            let pinning = pin_count_manifest_objects_in_views_with_prior_and_table(
                &manifest,
                &views,
                &mut collection.budget,
                prior_objects,
                prior_bytes,
                &mut *table,
                count_manifest_reason(one_shot),
            )
            .map_err(|error| anyhow::anyhow!("manifest pinning refused: {:?}", error.problems()))?;
            ensure!(
                pinning.stale.is_empty(),
                "manifest object identity is stale"
            );
            // Never-stop partial pinning returns per-object skips; inspect
            // keeps its strict refusal here (no silent loss) until its own
            // partial lane (F-07) relaxes it.
            ensure!(
                pinning.skipped.is_empty(),
                "manifest object unavailable: {}",
                pinning
                    .skipped
                    .first()
                    .map_or("unknown", |skip| skip.reason.as_str())
            );
            ensure!(
                pinning.pins.check_unchanged() == Ok(true),
                "manifest object identity changed"
            );
            for view in &views {
                collection
                    .budget
                    .spend(collection.members.len() as u64 + 1)
                    .map_err(anyhow::Error::msg)?;
                let generation = collection
                    .members
                    .iter()
                    .find(|member| member.pid == view.pid())
                    .and_then(|member| member.generation.as_ref())
                    .unwrap();
                ensure!(
                    view.still_the_same() && read_exe_identity(view.pid()) == generation.exe,
                    "manifest locator generation changed during validation"
                );
            }
            let own = pinning
                .pins
                .id_for_path(&manifest.module_path)
                .context("manifest provider pin unavailable")?;
            collection
                .budget
                .spend(bound.reconciled.len() as u64 + 1)
                .map_err(anyhow::Error::msg)?;
            let matching: Vec<_> = bound
                .reconciled
                .iter()
                .filter(|(_, _, module)| {
                    bound
                        .aggregate
                        .exactly_matches(module.object, &pinning.pins, own)
                })
                .map(|(_, _, module)| &module.scanned)
                .collect();
            ensure!(
                !matching.is_empty(),
                "manifest provider is not exactly mapped in the collected scope"
            );
            retarget_to_pins(&mut manifest, &matching, &bound.aggregate, &pinning.pins);
            let clone_units = bound
                .aggregate
                .pinned()
                .map(|pin| pin.path.len().div_ceil(16).saturating_add(8) as u64)
                .sum::<u64>();
            collection
                .budget
                .spend(clone_units)
                .map_err(anyhow::Error::msg)?;
            let mut candidate = bound.aggregate.clone();
            ensure!(
                candidate.absorb(pinning.pins).is_empty(),
                "manifest pin union disagrees with the collection"
            );
            for object in &manifest.objects {
                if let Some((key, path)) = capture_manifest_object_key(&manifest, object.id) {
                    candidate.refile_split_manifest_alias(
                        key,
                        path,
                        &mut collection.budget,
                        &crate::discovery::identity::KernelSelfMappingProbe,
                    );
                }
            }
            collection.budget.spend(1).map_err(anyhow::Error::msg)?;
            bound.aggregate = candidate;
            Ok(manifest)
        })();
        match accepted {
            Ok(manifest) => bound.count_manifests.push(manifest),
            Err(error) => collection.scope_gaps.push(PidGap::scope(Skipped {
                subject: path.display().to_string(),
                reason: format!("count manifest refused: {error:#}"),
            })),
        }
    }
}

/// What C1b concluded for the unselected members, plus the objects whose
/// sweep matching was refused or dropped (their gaps).
pub(super) struct Attributed {
    pub(super) attribution: SweepAttribution,
    pub(super) refused: Vec<RefusedObject>,
    pub(super) changed: Vec<(PinnedObjectId, String)>,
}

/// C1b over the cap: index this pass's deep-scanned keys, confirm every
/// unselected phase-1 match through `probe` while `bound`'s pins are held,
/// then recheck each matched object once. `None` under the cap (no sweep).
pub(super) fn attribute_sweep(
    collection: &mut Collection,
    bound: &Bound,
    probe: &mut dyn MemberProbe,
    checks: &dyn ObjectChecks,
) -> Option<Attributed> {
    attribute_sweep_with(
        collection,
        bound,
        checks,
        |sweep, unavailable, selected, index, budget| {
            attribute_unselected(sweep, unavailable, selected, index, probe, budget)
        },
    )
}

pub(super) fn is_caller_range_counted(entry: &MapEntry) -> bool {
    #[cfg(test)]
    record_refused_scan_for_test();
    is_caller_range(entry)
}

/// Keep only refused objects an unselected process maps as a caller
/// would: executably (A6, the same rule as attribution). A refused
/// object is a loss only there; elsewhere it is not this pass's gap.
pub(super) fn retain_refused_to_unselected(
    refused: &mut Vec<RefusedObject>,
    sweep: &[(u32, Vec<MapEntry>)],
    selected: &BTreeSet<u32>,
) {
    if refused.is_empty() {
        return;
    }
    let unselected_keys: BTreeSet<ObjectKey> = sweep
        .iter()
        .filter(|(pid, _)| !selected.contains(pid))
        .flat_map(|(_, entries)| {
            entries
                .iter()
                .filter(|entry| is_caller_range_counted(entry))
        })
        .map(ObjectKey::of)
        .collect();
    refused.retain(|object| unselected_keys.contains(&object.key));
}

/// The shared sweep-attribution prefix: this pass's key index, the
/// selected set, and the refused objects filtered to unselected caller
/// keys. Both attribution paths and the auto/kernel proof gate build
/// exactly this, so the gate sees the plan attribution would run.
pub(super) fn sweep_proof_prefix(
    collection: &Collection,
    bound: &Bound,
    checks: &dyn ObjectChecks,
) -> (KnownKeyIndex, BTreeSet<u32>, Vec<RefusedObject>) {
    let modules = bound
        .reconciled
        .iter()
        .map(|(_, _, module)| (module.scanned.key, Some(module.object)))
        .chain(
            bound
                .unresolved
                .iter()
                .map(|(_, _, module, _)| (module.key, None)),
        );
    let match_keys = bound.aggregate.sweep_match_keys();
    // A deep scan examined its snapshot's keys only when it completed:
    // scanned with memory and no truncating loss of its own.
    let complete: BTreeSet<u32> = collection
        .members
        .iter()
        .filter(|member| {
            matches!(member.status, MemberStatus::Scanned)
                && !member
                    .gaps
                    .iter()
                    .any(|gap| scan_skip_truncates(&gap.reason))
        })
        .map(|member| member.pid)
        .collect();
    // Examined objects come from each complete deep scan's own maps read
    // (never the earlier sweep snapshot, which a later unload would make
    // stale), each with the proof another process needs for its key.
    let examined = collection
        .members
        .iter()
        .filter(|member| complete.contains(&member.pid))
        .flat_map(|member| member.examined.iter().copied());
    let (index, mut refused) = KnownKeyIndex::build(modules, &match_keys, examined, checks);
    let selected: BTreeSet<u32> = collection.selected.iter().copied().collect();
    retain_refused_to_unselected(&mut refused, &collection.sweep, &selected);
    (index, selected, refused)
}

/// Whether this pass holds a nonempty admitted proof plan: the cap hit
/// with an unselected, available sweep PID whose preparation is not
/// settled. Slots-independent: preparation consults the snapshot and
/// the index only, never installed anchors. No-proof passes load and
/// record nothing.
pub(super) fn sweep_has_proof_plan(collection: &Collection, bound: &Bound) -> bool {
    if !collection.cap_hit {
        return false;
    }
    let (index, selected, _) = sweep_proof_prefix(collection, bound, &bound.aggregate);
    collection.sweep.iter().any(|(pid, entries)| {
        !matches!(
            preparation_kind(
                *pid,
                entries,
                &collection.sweep_unavailable,
                &selected,
                &index
            ),
            PreparationKind::Settled
        )
    })
}

/// [`attribute_sweep`] with the attribution itself supplied: serial over
/// a probe, or sharded (C7 A5).
pub(super) fn attribute_sweep_with(
    collection: &mut Collection,
    bound: &Bound,
    checks: &dyn ObjectChecks,
    attribute: impl FnOnce(
        &[(u32, Vec<MapEntry>)],
        &BTreeSet<u32>,
        &BTreeSet<u32>,
        &KnownKeyIndex,
        &mut CaptureWorkBudget,
    ) -> SweepAttribution,
) -> Option<Attributed> {
    if !collection.cap_hit {
        return None;
    }
    let (index, selected, refused) = sweep_proof_prefix(collection, bound, checks);
    progress!(
        "p11scope: attributing {} unselected processes by maps identity...",
        collection.sweep.len().saturating_sub(selected.len())
    );
    let mut attribution = attribute(
        &collection.sweep,
        &collection.sweep_unavailable,
        &selected,
        &index,
        &mut collection.budget,
    );
    let changed = retain_unchanged(&mut attribution, checks);
    Some(Attributed {
        attribution,
        refused,
        changed,
    })
}

/// The capped-or-complete record's shared prefix: what was deep-scanned
/// and what was attributed by maps identity.
pub(super) fn coverage_prefix(total: usize, deep: usize, cap: usize, matched: usize) -> String {
    format!(
        "{total} processes in scope; {deep} deep-scanned by provider rarity (limit {cap}); \
         {matched} attributed to pinned provider objects by exact maps identity"
    )
}

/// One pid's "maps shared objects no deep scan examined" gap, for a
/// matched member or an unmatched process alike: either way the pid
/// stays listed in the text instead of folding into the "N other
/// processes" line, which may only cover pids with nothing unexamined.
pub(super) fn unexamined_maps_gap(pid: u32, count: usize) -> PidGap {
    PidGap::member(
        pid,
        Skipped {
            subject: "maps attribution".into(),
            reason: format!(
                "maps {count} shared object{} no deep scan examined this pass; {} may be \
                 an undiscovered provider",
                if count == 1 { "" } else { "s" },
                if count == 1 { "it" } else { "each" },
            ),
        },
    )
}

/// Whether a gap is one pid's "shared objects no deep scan examined this
/// pass" record (as opposed to the no-snapshot or scope-loss shapes): the
/// coordinator drops these for members whose unchanged maps make the
/// claim vacuous, and keeps every other maps gap.
pub(crate) fn is_unexamined_maps_gap(gap: &PidGap) -> bool {
    gap.pid.is_some()
        && gap.subject == "maps attribution"
        && gap.reason.starts_with("maps ")
        && gap.reason.contains("no deep scan examined this pass")
}

/// The sweep-refusal gap reason for an object sweep matching cannot use:
/// names where the object lives and why. A tmpfs mount whose options
/// could not be read is unproven, not non-unique, so it gets its own
/// wording instead of the filesystem-kind sentence. Pure so the per-kind
/// wording is unit-testable.
pub(super) fn refused_sweep_gap_reason(filesystem: &str) -> String {
    let place = if filesystem == crate::discovery::identity::TMPFS_UNRESOLVED_KIND {
        "a tmpfs mount whose options could not be read, so inode uniqueness is unproven".to_owned()
    } else {
        format!("a {filesystem} filesystem, whose inode numbers are not unique")
    };
    format!(
        "on {place}: processes past the deep-scan cap are never matched to it by device and \
         inode, so only deep scans attribute it"
    )
}

/// The GT-5 admission rule for a collected catalog, mirroring the engine: a
/// named process, or a capture the operator aimed with `--module`, admits
/// first-come; any other system capture admits in value order with a reserve
/// for late corroborated providers.
pub(super) fn collector_admission_scope(hints: &[PathBuf], pid_scope: bool) -> AdmissionScope {
    if pid_scope || !hints.is_empty() {
        AdmissionScope::Named
    } else {
        AdmissionScope::Shared
    }
}

/// Lower one plan over collected evidence and validated inputs, and project
/// the catalog records — deep-scanned and maps-matched members alike.
/// Pure: no `/proc` reads. The scope comes from
/// [`collector_admission_scope`]: aimed captures admit first-come, unaimed
/// system captures keep the shared reserve.
pub(super) fn assemble(
    mut collection: Collection,
    bound: Bound,
    attributed: Option<Attributed>,
    policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
) -> Catalog {
    // `--exclude-module` records ride the pass budget, which `Collection`
    // owns end to end; drain them before the moves below consume it.
    let excluded = collection.budget.excluded().to_vec();
    let exclude_inputs = collection.budget.excludes().to_vec();
    let Bound {
        aggregate,
        reconciled,
        unresolved,
        bind_gaps,
        mut count_manifests,
    } = bound;
    if attributed
        .as_ref()
        .is_some_and(|attributed| !attributed.changed.is_empty() || !attributed.refused.is_empty())
    {
        for member in &mut collection.members {
            member.complete_scan = None;
        }
    }

    // Inspect supplies scan evidence only. Inventory also supplies its validated
    // count manifests. Both lower once, before admission, with no history,
    // reserved slots, or attachment side effects.
    let inputs: Vec<ReconciledModule> = reconciled
        .iter()
        .map(|(_, _, module)| module.clone())
        .collect();
    let owners: Vec<(u32, ProcessViewId)> = reconciled
        .iter()
        .map(|(pid, view, _)| (*pid, *view))
        .collect();
    // Scoped collection may have removed members at its final permit cut.
    // Retained input pins alone never establish that a provider remains in it.
    count_manifests.retain(|manifest| {
        manifest
            .objects
            .iter()
            .find(|object| object.path == manifest.module_path)
            .and_then(|object| capture_manifest_object_key(manifest, object.id))
            .and_then(|(key, path)| aggregate.id_for_manifest(key, path))
            .is_some_and(|object| inputs.iter().any(|module| module.object == object))
    });
    let operators: BTreeSet<_> = count_manifests
        .iter()
        .filter_map(|manifest| {
            let own = manifest
                .objects
                .iter()
                .find(|object| object.path == manifest.module_path)?;
            let (key, path) = capture_manifest_object_key(manifest, own.id)?;
            aggregate.id_for_manifest(key, path)
        })
        .collect();
    let plan = plan::build_from_sources_for_policy_scoped(
        &inputs,
        &count_manifests,
        &aggregate,
        policy,
        admission_scope,
    );
    let refused: BTreeMap<PinnedObjectId, (&Skipped, crate::plan::RefusalKind)> = plan
        .refused_modules_typed()
        .map(|(object, skipped, kind)| (object, (skipped, kind)))
        .collect();
    let admitted: BTreeMap<PinnedObjectId, usize> = plan
        .modules
        .iter()
        .map(|module| {
            let endpoints = plan
                .slots
                .iter()
                .filter(|slot| plan.is_active(slot.index) && slot.module_ids.contains(&module.id))
                .count();
            (module.object, endpoints)
        })
        .collect();

    // Maps-matched members by the pinned object they were attributed to.
    let mut matched: BTreeMap<PinnedObjectId, Vec<(u32, &MatchedObject)>> = BTreeMap::new();
    if let Some(attributed) = &attributed {
        for member in &attributed.attribution.members {
            for object in &member.objects {
                matched
                    .entry(object.object)
                    .or_default()
                    .push((member.pid, object));
            }
        }
    }

    // Group observations by pinned object in first-seen order.
    let mut order: Vec<PinnedObjectId> = Vec::new();
    let mut groups: BTreeMap<PinnedObjectId, Vec<usize>> = BTreeMap::new();
    for (index, module) in inputs.iter().enumerate() {
        groups
            .entry(module.object)
            .or_insert_with(|| {
                order.push(module.object);
                Vec::new()
            })
            .push(index);
    }

    let mut objects: Vec<CatalogObject> = Vec::new();
    for object in order {
        let Some(members) = groups.get(&object) else {
            continue;
        };
        let group: Vec<ReconciledModule> =
            members.iter().map(|&index| inputs[index].clone()).collect();
        let class = if operators.contains(&object) {
            "operator"
        } else {
            plan::classify_scanned_object(&group).0
        };
        let Some(pin) = aggregate.summary(object) else {
            // Unreachable: every reconciled object resolves in the
            // aggregate it was bound against. Degrade to unresolved
            // records rather than panic if that ever stops holding.
            for &index in members {
                let (pid, view) = owners[index];
                objects.push(CatalogObject {
                    path: inputs[index].scanned.path.clone(),
                    key: inputs[index].scanned.key,
                    sha256: None,
                    build_id: None,
                    identity_source: None,
                    note: None,
                    pre_copy_up: false,
                    mappings: vec![(pid, Some(view))],
                    observations: vec![observation_of(pid, &inputs[index].scanned)],
                    admission: AdmissionRecord::Unresolved {
                        reasons: vec![
                            "pinned identity retired during aggregation; it was not attached"
                                .to_string(),
                        ],
                    },
                });
            }
            continue;
        };
        // A prefix-admitted (or growth-kept) object has both slots
        // in the plan and a gap record: it files as partial with its
        // attached count, never as refused. A partial-kind gap with no
        // plan slots is a shape the merge never emits; it stays a
        // whole refusal rather than inventing coverage.
        let admission = match (refused.get(&object), admitted.get(&object)) {
            (Some((skip, _)), Some(endpoints))
                if crate::plan::is_partial_coverage(&skip.reason) =>
            {
                AdmissionRecord::Partial {
                    class,
                    endpoints: *endpoints,
                    reason: skip.reason.clone(),
                }
            }
            (Some((skip, kind)), _) => AdmissionRecord::Refused {
                class,
                reason: skip.reason.clone(),
                kind: *kind,
            },
            (None, Some(endpoints)) => AdmissionRecord::Admitted {
                class,
                endpoints: *endpoints,
            },
            // Unreachable: the merge decides every group. Degrade rather
            // than panic, as above.
            (None, None) => AdmissionRecord::Unresolved {
                reasons: vec!["object reached no admission verdict".to_string()],
            },
        };
        let mut mappings: Vec<(u32, Option<ProcessViewId>)> = members
            .iter()
            .map(|&index| (owners[index].0, Some(owners[index].1)))
            .collect();
        let mut observations: Vec<Observation> = members
            .iter()
            .map(|&index| observation_of(owners[index].0, &inputs[index].scanned))
            .collect();
        for (pid, object) in matched.get(&object).into_iter().flatten() {
            mappings.push((*pid, None));
            observations.push(matched_observation(*pid, object));
        }
        mappings.sort();
        mappings.dedup();
        objects.push(CatalogObject {
            path: pin.path.to_string(),
            key: pin.key,
            sha256: Some(pin.sha256.to_string()),
            build_id: pin.build_id.map(str::to_string),
            identity_source: Some(pin.identity_source),
            note: pin.note.map(str::to_string),
            pre_copy_up: pin.pre_copy_up,
            mappings,
            observations,
            admission,
        });
    }
    // Unpinned modules stay separate records even when they share a path:
    // without a comparable identity there is no proof they are one
    // object, and merging them would be the guess the pin refused.
    for (pid, view, scanned, reasons) in unresolved {
        objects.push(CatalogObject {
            path: scanned.path.clone(),
            key: scanned.key,
            sha256: None,
            build_id: None,
            identity_source: None,
            note: None,
            pre_copy_up: false,
            mappings: vec![(pid, Some(view))],
            observations: vec![observation_of(pid, &scanned)],
            admission: AdmissionRecord::Unresolved { reasons },
        });
    }
    objects.sort_by(|left, right| {
        (
            &left.path,
            left.key.device.major,
            left.key.device.minor,
            left.key.inode,
            left.sha256.as_deref().unwrap_or(""),
        )
            .cmp(&(
                &right.path,
                right.key.device.major,
                right.key.device.minor,
                right.key.inode,
                right.sha256.as_deref().unwrap_or(""),
            ))
    });

    // Member → object index backlinks for the process table.
    let mut by_pid: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
    for (index, object) in objects.iter().enumerate() {
        for (pid, _) in &object.mappings {
            by_pid.entry(*pid).or_default().insert(index);
        }
    }
    let members_by_pid: BTreeMap<u32, &MemberResult> = collection
        .members
        .iter()
        .map(|member| (member.pid, member))
        .collect();
    let swept_by_pid: BTreeMap<u32, &SweptMember> = attributed
        .iter()
        .flat_map(|attributed| &attributed.attribution.members)
        .map(|member| (member.pid, member))
        .collect();
    let objects_of = |pid: &u32| {
        by_pid
            .get(pid)
            .map_or(Vec::new(), |set| set.iter().copied().collect())
    };
    let mut processes: Vec<ProcessRecord> = Vec::new();
    for pid in &collection.enumerated {
        let (status, objects, generation) = if let Some(member) = members_by_pid.get(pid) {
            (
                member.status.clone(),
                objects_of(pid),
                member.generation.clone(),
            )
        } else if let Some(swept) = swept_by_pid.get(pid) {
            (
                MemberStatus::MapsMatched,
                objects_of(pid),
                Some(MemberGeneration {
                    start_time: Some(swept.start_time),
                    exe: Some(swept.exe.clone()),
                }),
            )
        } else if attributed
            .as_ref()
            .is_some_and(|attributed| attributed.attribution.exited.contains(pid))
        {
            (MemberStatus::Exited, Vec::new(), None)
        } else {
            let loss = attributed.as_ref().and_then(|attributed| {
                attributed
                    .attribution
                    .member_losses
                    .get(pid)
                    .map(|(loss, detail)| format!("{}: {detail}", loss.label()))
            });
            (MemberStatus::NotSelected { loss }, Vec::new(), None)
        };
        processes.push(ProcessRecord {
            application: if let Some(member) = members_by_pid.get(pid) {
                member.application.clone()
            } else if let Some(swept) = swept_by_pid.get(pid) {
                application_from_confirmed_member(swept)
            } else {
                InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined)
            },
            complete_scan: members_by_pid
                .get(pid)
                .and_then(|member| member.complete_scan.clone()),
            hints_examined: members_by_pid
                .get(pid)
                .is_some_and(|member| member.hints_examined),
            work_disposition: members_by_pid
                .get(pid)
                .map_or(MemberWorkDisposition::NoBudgetStop, |member| {
                    member.work_disposition
                }),
            own_work: members_by_pid.get(pid).map_or(0, |member| member.own_work),
            pid: *pid,
            status,
            objects,
            generation,
        });
    }
    processes.sort_by_key(|process| process.pid);

    // Gaps: dedup exact repeats, collapse the generic unreadable-member
    // record to one pid-less entry (the engine's convention; per-pid
    // reasons live in the process table), then split verified absence
    // (notes) from real losses (skipped) on the scan's own vocabulary.
    // Bind gaps travel separately: they name refused entries, never
    // verified absence, so the split files them as losses without
    // consulting reason text.
    let mut gaps: Vec<PidGap> = std::mem::take(&mut collection.scope_gaps);
    for member in &collection.members {
        gaps.extend(member.gaps.iter().cloned());
    }
    let deep = collection.scanned();
    let matched_count = swept_by_pid.len();
    let (unexamined, unexamined_objects, unavailable, losses) = match &attributed {
        Some(attributed) => {
            let attribution = &attributed.attribution;
            (
                attribution.unexamined.len(),
                attribution.unexamined_keys(),
                attribution.unavailable,
                attribution.losses.clone(),
            )
        }
        None => (0, 0, 0, BTreeMap::new()),
    };
    let lost: usize = losses.values().sum();
    if let Some(attributed) = &attributed {
        for object in &attributed.refused {
            gaps.push(PidGap::scope(Skipped {
                subject: aggregate.summary(object.object).map_or_else(
                    || "maps attribution".to_string(),
                    |pin| pin.path.to_string(),
                ),
                reason: refused_sweep_gap_reason(object.filesystem),
            }));
        }
        for (object, reason) in &attributed.changed {
            gaps.push(PidGap::scope(Skipped {
                subject: aggregate.summary(*object).map_or_else(
                    || "maps attribution".to_string(),
                    |pin| pin.path.to_string(),
                ),
                reason: format!("{reason}; its maps attributions were dropped"),
            }));
        }
        // Every unselected pid with unexamined keys — matched member
        // or not — keeps its own gap, so only pids with nothing
        // unexamined can fold. The map holds exactly the nonzero
        // counts, members included, so this replaces the members loop
        // with identical text for members.
        for (pid, count) in &attributed.attribution.unexamined {
            gaps.push(unexamined_maps_gap(*pid, *count));
        }
        // Unselected pids whose phase-1 maps snapshot was unavailable:
        // nothing examined their mappings, so they stay listed too. A
        // selected pid keeps its own member record instead.
        let selected: BTreeSet<u32> = collection.selected.iter().copied().collect();
        for pid in collection.sweep_unavailable.difference(&selected) {
            gaps.push(PidGap::member(
                *pid,
                Skipped {
                    subject: "maps attribution".into(),
                    reason: "had no maps snapshot this pass; its mappings were never examined"
                        .into(),
                },
            ));
        }
        if lost > 0 {
            let parts: Vec<String> = losses
                .iter()
                .map(|(loss, count)| format!("{count} {}", loss.label()))
                .collect();
            gaps.push(PidGap::scope(Skipped {
                subject: "maps attribution".into(),
                reason: format!(
                    "processes mapping pinned provider objects were not attributed to them: {} \
                     (per-process reasons in the process table)",
                    parts.join(", ")
                ),
            }));
        }
    }
    // Discovery capped is a loss when the pass left anything uncovered:
    // a process mapping a shared object no deep scan examined, a process
    // with no maps snapshot, or a refused join (counted losses with
    // nothing unexamined — the loss-only shape). Otherwise the cap
    // bounded only how many processes were deep-scanned, and attribution
    // is complete. A losses-only pass must still file its coverage
    // record: without it an earlier pass's "attribution complete" note
    // stands stale and false (run75/sm1-254).
    let capped = collection.cap_hit && (unexamined > 0 || unavailable > 0 || lost > 0);
    let total = collection.enumerated.len();
    if capped {
        let mut reason = coverage_prefix(total, deep, collection.cap, matched_count);
        if unexamined > 0 {
            let _ = write!(
                reason,
                "; {unexamined} processes map {unexamined_objects} shared objects no deep scan \
                 examined and may use undiscovered providers"
            );
        }
        if unavailable > 0 {
            let _ = write!(
                reason,
                "; {unavailable} processes past the cap had no maps snapshot"
            );
        }
        if lost > 0 {
            let parts: Vec<String> = losses
                .iter()
                .map(|(loss, count)| format!("{count} {}", loss.label()))
                .collect();
            // Unique pids, not the per-category sum: one pid carrying two
            // loss categories counts once (hy4f F1). Every recorded loss
            // names its pid in member_losses, so a positive sum always
            // has pids behind it.
            let lost_pids = attributed
                .as_ref()
                .map_or(0, |a| a.attribution.member_losses.len());
            debug_assert!(lost_pids > 0);
            let _ = write!(
                reason,
                "; {lost_pids} processes were not attributed ({})",
                parts.join(", ")
            );
        }
        // Under confinement the cap is not what limited the pass: say how
        // many selected processes were unreadable instead of letting the
        // limit read as the cause. The named gap beside this one carries
        // the label and the fix.
        if gaps
            .iter()
            .any(|gap| gap.subject == crate::process_access::CHECK_NAME)
        {
            let unreadable = collection
                .members
                .iter()
                .filter(|member| matches!(member.status, MemberStatus::Unreadable { .. }))
                .count();
            if unreadable > 0 {
                let _ = write!(
                    reason,
                    "; {unreadable} selected processes were unreadable (permission denied) - the scan cap is not what limited this pass"
                );
            }
        }
        gaps.push(PidGap::scope(Skipped {
            subject: "discovery capped".into(),
            reason,
        }));
    }
    let (skipped, mut notes) = split_gaps(gaps, bind_gaps);
    // Kernel threads examined this pass: one counted note, never one gap
    // per thread.
    if let Some(note) = kernel_thread_absence_note(collection.budget.kernel_thread_absences()) {
        notes.push(note);
    }
    // Scope of the note below: this pass's live-enumerated set with no
    // counted loss. A process that exits before a pass enumerates it
    // leaves no member record, loss, or gap, so the note can hold while
    // a caller the operator knew about went unseen (lane
    // v072-live-misses, miss 1). Callers that need completeness over a
    // pre-registered set must reckon departure themselves, and only a
    // typed pre-enumeration record (not post-hoc liveness) proves a pid
    // was never observable; the C1b harness does so via its pre/post
    // probes plus a product-record veto (see
    // scripts/qualify_c1b_judge.py). The `lost == 0` conjunct is now
    // implied by `!capped` (a losses-only pass files its own capped
    // record above) and stays as defense in depth.
    let attribution_complete = collection.cap_hit && !capped && lost == 0;
    if attribution_complete {
        notes.push(PidGap {
            pid: None,
            subject: "discovery capped".into(),
            reason: format!(
                "attribution complete: {}; every other process maps only shared objects a deep \
                 scan examined",
                coverage_prefix(total, deep, collection.cap, matched_count)
            ),
            generic: false,
        });
    }

    let relationships = build_relationships(&objects);
    let admission = AdmissionSummary {
        uncorroborated_candidates: plan.uncorroborated_candidates,
        module_ambiguous: plan.module_ambiguous,
        admitted: objects
            .iter()
            .filter(|object| matches!(object.admission, AdmissionRecord::Admitted { .. }))
            .count(),
        partial: objects
            .iter()
            .filter(|object| matches!(object.admission, AdmissionRecord::Partial { .. }))
            .count(),
        refused: objects
            .iter()
            .filter(|object| matches!(object.admission, AdmissionRecord::Refused { .. }))
            .count(),
        unresolved: objects
            .iter()
            .filter(|object| matches!(object.admission, AdmissionRecord::Unresolved { .. }))
            .count(),
    };
    let scan_ms = collection.members.iter().map(|member| member.scan_ms).sum();
    // Complete: nothing lost and nothing unexamined. Over the cap that
    // needs every unselected process examined (by a deep scan's keys or a
    // confirmed maps match) and no attribution loss.
    let complete = (!collection.cap_hit || attribution_complete)
        && skipped.is_empty()
        && collection
            .members
            .iter()
            .all(|member| matches!(member.status, MemberStatus::Scanned));
    let explanation = if objects.is_empty() {
        Some(empty_explanation(&collection, matched_count, &skipped))
    } else {
        None
    };
    // Next pass's skip priors: this pass's sweep digests paired with
    // the start-times read beside them, covering every swept pid.
    let sweep_digests = pair_priors(&collection.digests, &collection.generations);
    Catalog {
        lowering: Some(CatalogLowering {
            plan,
            pins: aggregate,
            modules: inputs,
        }),
        scan_status: if complete { "complete" } else { "partial" },
        enumerated: collection.enumerated.len(),
        selected: collection.selected.len(),
        scanned: deep,
        maps_matched: matched_count,
        unexamined,
        unexamined_objects,
        snapshots_unavailable: unavailable,
        attribution_losses: losses,
        cap: collection.cap,
        scan_ms,
        wall_ms: None,
        processes,
        objects,
        relationships,
        admission,
        admission_scope,
        skipped,
        notes,
        explanation,
        excluded,
        exclude_inputs,
        stage_timings: StageTimings::new(),
        sweep_digests,
        // The funnels stamp the launch instant post-hoc (they own the
        // entry clock); assemble leaves it unmeasured.
        collection_start_ns: None,
    }
}

pub(super) fn observation_of(pid: u32, scanned: &ScannedModule) -> Observation {
    Observation {
        pid,
        path: scanned.path.clone(),
        exports: scanned.exports.clone(),
        tables: scanned.tables.clone(),
        interfaces: scanned.interfaces.clone(),
        double_loaded: scanned.double_loaded,
        evidence: ObservationEvidence::DeepScan,
    }
}

/// A maps-matched member's observation: the confirmed mapping only.
pub(super) fn matched_observation(pid: u32, matched: &MatchedObject) -> Observation {
    Observation {
        pid,
        path: matched.path.clone(),
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
        double_loaded: matched.double_loaded,
        evidence: ObservationEvidence::MapsMatch,
    }
}

/// Split gaps into real losses (`skipped`) and verified absence (`notes`)
/// on the scan's own truncating vocabulary, after deduping exact repeats
/// and collapsing the generic unreadable-member record to one pid-less
/// entry. Bind gaps are always losses — they name refused entries, never
/// verified absence — so they bypass the vocabulary check entirely and a
/// pathname containing the absence marker cannot reclassify them. Pure,
/// so the split is unit-testable.
pub(super) fn split_gaps(gaps: Vec<PidGap>, bind_gaps: Vec<PidGap>) -> (Vec<PidGap>, Vec<PidGap>) {
    let mut seen = BTreeSet::new();
    let mut generic_seen = false;
    let mut skipped = Vec::new();
    let mut notes = Vec::new();
    for mut gap in gaps {
        if gap.generic {
            if generic_seen {
                continue;
            }
            generic_seen = true;
            gap.pid = None;
        }
        if !seen.insert((gap.pid, gap.subject.clone(), gap.reason.clone())) {
            continue;
        }
        if scan_skip_truncates(&gap.reason) {
            skipped.push(gap);
        } else {
            notes.push(gap);
        }
    }
    for mut gap in bind_gaps {
        if gap.generic {
            if generic_seen {
                continue;
            }
            generic_seen = true;
            gap.pid = None;
        }
        if !seen.insert((gap.pid, gap.subject.clone(), gap.reason.clone())) {
            continue;
        }
        skipped.push(gap);
    }
    let by_gap = |left: &PidGap, right: &PidGap| {
        (left.pid.is_none(), left.pid, &left.subject, &left.reason).cmp(&(
            right.pid.is_none(),
            right.pid,
            &right.subject,
            &right.reason,
        ))
    };
    skipped.sort_by(by_gap);
    notes.sort_by(by_gap);
    (skipped, notes)
}

/// One pass-level note for processes examined and classified as kernel
/// threads with no user memory (verified absence, counted on the pass
/// budget), whether excluded before the deep-scan cap or classified by a
/// deep scan. `None` when none was classified, so deterministic runs see
/// no new record. A note, never a loss: kernel threads cannot load providers.
pub(super) fn kernel_thread_absence_note(absences: u64) -> Option<PidGap> {
    if absences == 0 {
        return None;
    }
    let reason = if absences == 1 {
        "1 process examined is a kernel thread with no user memory to scan".to_string()
    } else {
        format!("{absences} processes examined are kernel threads with no user memory to scan")
    };
    Some(PidGap::scope(Skipped {
        subject: "kernel threads".into(),
        reason,
    }))
}

/// Group catalog objects into discovered relationships: one path observed
/// as two objects that are not one, and one object observed under two
/// paths. Pure over the object list, so the grouping is unit-testable.
pub(super) fn build_relationships(objects: &[CatalogObject]) -> Vec<Relationship> {
    let mut relationships = Vec::new();
    // Same path, distinct objects: group by observation path (an object
    // observed under two spellings shares each of them), keep groups with
    // more than one distinct identity, where identity is the full physical
    // key plus the digest. An unpinned record carries its index as well:
    // no digest was proven, so each is distinct from everything,
    // including a second unpinned observation — unproven, never merged.
    let mut by_path: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, object) in objects.iter().enumerate() {
        let mut paths: Vec<&str> = object
            .observations
            .iter()
            .map(|observation| observation.path.as_str())
            .collect();
        paths.sort_unstable();
        paths.dedup();
        for path in paths {
            by_path.entry(path).or_default().push(index);
        }
    }
    for (path, members) in &by_path {
        if members.len() < 2 {
            continue;
        }
        let mut identities = BTreeSet::new();
        for &index in members {
            let object = &objects[index];
            identities.insert((
                object.key.device.major,
                object.key.device.minor,
                object.key.inode,
                object.sha256.clone(),
                object.sha256.is_none().then_some(index),
            ));
        }
        if identities.len() < 2 {
            continue;
        }
        relationships.push(Relationship::SamePath {
            path: path.to_string(),
            members: members
                .iter()
                .map(|&index| {
                    let mut pids: Vec<u32> = objects[index]
                        .mappings
                        .iter()
                        .map(|(pid, _)| *pid)
                        .collect();
                    pids.sort_unstable();
                    pids.dedup();
                    RelationshipMember {
                        object: index,
                        sha256: objects[index].sha256.clone(),
                        pids,
                    }
                })
                .collect(),
        });
    }
    // Aliases across views: one pinned object observed under distinct
    // path spellings (the absorb merged them on proven identity).
    for (index, object) in objects.iter().enumerate() {
        let mut paths: Vec<&str> = object
            .observations
            .iter()
            .map(|observation| observation.path.as_str())
            .collect();
        paths.sort_unstable();
        paths.dedup();
        if paths.len() < 2 {
            continue;
        }
        let mut pids: Vec<u32> = object.mappings.iter().map(|(pid, _)| *pid).collect();
        pids.sort_unstable();
        pids.dedup();
        relationships.push(Relationship::Alias {
            object: index,
            sha256: object.sha256.clone(),
            paths: paths.into_iter().map(str::to_string).collect(),
            pids,
        });
    }
    relationships
}

/// The empty-machine explanation (D2): what was scanned, which caps hit,
/// and where to look next. Rendered in both text and JSON.
pub(super) fn empty_explanation(
    collection: &Collection,
    matched: usize,
    skipped: &[PidGap],
) -> String {
    let unreadable = collection.unreadable();
    let exited = collection
        .members
        .iter()
        .filter(|member| matches!(member.status, MemberStatus::Exited))
        .count();
    let not_selected = collection
        .enumerated
        .len()
        .saturating_sub(collection.selected.len());
    let mut parts = vec![format!(
        "deep-scanned {} of {} enumerated processes ({unreadable} unreadable, {exited} exited \
         before scan, {not_selected} past the {} scan cap, {matched} of them attributed by maps \
         identity)",
        collection.scanned(),
        collection.enumerated.len(),
        collection.cap,
    )];
    if collection.cap_hit {
        parts.push(format!(
            "the scan cap hit: only {} of {} processes were deep-scanned; re-run with \
             --max-scan-pids <n> to cover more",
            collection.selected.len(),
            collection.enumerated.len(),
        ));
    }
    if !skipped.is_empty() {
        parts.push(format!(
            "{} gap{} listed under skipped",
            skipped.len(),
            if skipped.len() == 1 { "" } else { "s" }
        ));
    }
    let denied = collection.members.iter().any(|member| {
        matches!(&member.status, MemberStatus::Unreadable { reason }
            if reason.contains("Permission denied") || reason.contains("not permitted"))
    }) || collection
        .scope_gaps
        .iter()
        .any(|gap| gap.reason.contains("Permission denied"));
    // Under confinement sudo cannot help: the fix is the observer profile,
    // not privilege. The named gap beside this explanation carries the label.
    if skipped
        .iter()
        .any(|gap| gap.subject == crate::process_access::CHECK_NAME)
    {
        parts.push(format!(
            "some processes could not be read (permission denied); their modules are unknown, \
             not absent - {}",
            crate::process_access::FIX
        ));
    } else if denied {
        parts.push(
            "some processes could not be read (permission denied); their modules are unknown, \
             not absent - rerun with `sudo p11scope inspect --system` for full coverage"
                .to_string(),
        );
    }
    parts.push(
        "where next: load a PKCS#11 provider in a process, then re-run `p11scope inspect \
         --system`; `p11scope doctor` checks host readiness"
            .to_string(),
    );
    format!("No PKCS#11 modules discovered: {}", parts.join("; "))
}
