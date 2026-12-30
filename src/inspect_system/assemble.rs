//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system.rs
//! size-reason: one assembler: catalog records and the assembly from pins and scans.

use super::*;

mod count_manifests;
mod doubted_files;
mod observations;
mod sweep;
pub(crate) use count_manifests::INVENTORY_GETTER_REFUSAL;
#[cfg(test)]
pub(in crate::inspect_system) use count_manifests::{
    count_manifest_objects_for_reservation, read_count_manifest_file,
};
pub(in crate::inspect_system) use count_manifests::{
    prepare_count_manifests, reserve_count_manifest_rows,
};
pub(in crate::inspect_system) use observations::{
    build_relationships, empty_explanation, judged_observation, kernel_thread_absence_note,
    matched_observation, observation_of, split_gaps,
};
#[cfg(test)]
pub(in crate::inspect_system) use sweep::retain_refused_to_unselected;
pub(in crate::inspect_system) use sweep::{
    Attributed, attribute_sweep, attribute_sweep_with, collector_admission_scope, coverage_prefix,
    maps_seen, refused_sweep_gap_reason, sweep_has_proof_plan, sweep_proof_prefix,
    unexamined_maps_gap,
};
pub(crate) use sweep::{CoverageRow, coverage_row};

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
    /// The walk of each table as the plan of the hooks judges it. Empty when
    /// nothing proved more than the table itself says.
    pub walks: Vec<&'static str>,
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
    pub key: scopekit_procfs::maps::ObjectKey,
    /// The owner's identity for a pinned object; `None` for a scanned
    /// finding that earned no pin, which no identity can name.
    pub identity: Option<crate::discovery::identity::KernelFileIdentity>,
    /// Whether a scan mapped the object (evidence for the attach key,
    /// never identity); false beside `None` above.
    pub reported: bool,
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
    /// What this pass read of the memory maps. Never rendered.
    pub seen: crate::discovery::scan_pass::MapsSeen,
    /// [`Collection::unchanged`]: not scanned because nothing changed.
    pub unchanged: BTreeSet<u32>,
    /// [`Collection::stopped`]: the user's stop cut this scan. Never rendered.
    pub stopped: bool,
    /// Monotonic launch instant of this collection, stamped by the
    /// collection funnel at its entry. The demand-admission shield
    /// compares it against a caller's first-observed instant: a call
    /// observed strictly after the launch cannot prove the absence of
    /// a module this catalog did not see. `None` is unmeasured
    /// (legacy paths): no shield, old absence behavior. Internal
    /// capture memory, never rendered.
    pub collection_start_ns: Option<u64>,
    /// Monotonic instant when this collection had read everything: a
    /// program that started later is not in it. `None` is unmeasured.
    /// Never rendered.
    pub collection_end_ns: Option<u64>,
    /// When each scanned process was read. The files of the others were
    /// compared after `collection_start_ns`. Never rendered.
    pub read_ns: BTreeMap<u32, u64>,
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
    let mut programs = doubted_files::DoubtedPrograms::default();
    for member in &mut collection.members {
        let pins = std::mem::replace(&mut member.pins, PinnedObjects::empty());
        programs.note_files(member.pid, &pins);
        for skip in aggregate.absorb(pins) {
            programs.doubt(member.pid);
            member.gaps.push(PidGap::member(member.pid, skip));
        }
    }
    let mut bind_gaps: Vec<PidGap> = Vec::new();
    for (sha256, skip) in fold_newly_opened_by_bytes(&mut aggregate).1 {
        programs.doubt_files(&sha256);
        bind_gaps.push(PidGap::scope(skip));
    }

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
                programs.doubt(member.pid);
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
    if collection.cap_hit || collection.proc_list_failed || !collection.scope_gaps.is_empty() {
        for member in &collection.members {
            programs.doubt(member.pid);
        }
    }
    programs.withdraw_scans(&mut collection.members);
    Bound {
        aggregate,
        reconciled,
        unresolved,
        bind_gaps,
        count_manifests: Vec::new(),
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
    // One pass over the slots, not one per module.
    let mut endpoints = BTreeMap::new();
    for slot in plan.slots.iter().filter(|slot| plan.is_active(slot.index)) {
        for (index, id) in slot.module_ids.iter().enumerate() {
            if !slot.module_ids[..index].contains(id) {
                *endpoints.entry(*id).or_insert(0usize) += 1;
            }
        }
    }
    let admitted: BTreeMap<PinnedObjectId, usize> = plan
        .modules
        .iter()
        .map(|module| {
            let count = endpoints.get(&module.id).copied().unwrap_or(0);
            (module.object, count)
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
                    identity: None,
                    reported: false,
                    sha256: None,
                    build_id: None,
                    identity_source: None,
                    note: None,
                    pre_copy_up: false,
                    mappings: vec![(pid, Some(view))],
                    observations: vec![judged_observation(pid, &inputs[index])],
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
            .map(|&index| judged_observation(owners[index].0, &inputs[index]))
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
            identity: Some(pin.identity),
            reported: aggregate.was_reported(object),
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
            identity: None,
            reported: false,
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
            // An unchanged member keeps the generation its digest was
            // read beside, so it stays the same task across passes.
            let generation = collection
                .unchanged
                .contains(pid)
                .then(|| MemberGeneration {
                    start_time: collection.generations.get(pid).copied(),
                    exe: None,
                });
            (MemberStatus::NotSelected { loss }, Vec::new(), generation)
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
        // with identical text for members. After a stop that is nearly
        // every process, and the "discovery capped" row has their number.
        for (pid, count) in
            (attributed.attribution.unexamined.iter()).filter(|_| !collection.stopped)
        {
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
                reason: sweep::not_attributed(&parts.join(", ")),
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
            repeats: 1,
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
    let read_ns = (collection.members.iter())
        .filter_map(|member| Some((member.pid, member.read_ns?)))
        .collect();
    let sweep_digests = pair_priors(&collection.digests, &collection.generations);
    let seen = maps_seen(&collection, attributed.as_ref());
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
        seen,
        unchanged: collection.unchanged,
        stopped: collection.stopped,
        // The funnels stamp the launch instant post-hoc (they own the
        // entry clock); assemble leaves it unmeasured.
        collection_start_ns: None,
        collection_end_ns: None,
        read_ns,
    }
}
