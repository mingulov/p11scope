//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::discovery::caller_registry::NoteKind;
#[path = "prearm_identity.rs"]
mod prearm_identity;

/// Per-pid authority resolution with a native open attempt: the open is
/// the check, so the native path is attempted honestly on every pass
/// and the scan lane is a recorded fallback, not a compile-time fork.
pub(super) struct AuthorityResolver<'a, Pin> {
    pub(super) engine: &'a mut Engine,
    pub(super) owners: &'a mut NativeOwners,
    pub(super) guard: &'a mut dyn ImageGuard,
    pub(super) identity: &'a mut dyn NativeIdentity<Pin>,
    pub(super) native_failures: Vec<(u32, String)>,
    pub(super) scan_pinned: usize,
}

impl<Pin> AuthorityResolver<'_, Pin> {
    pub(super) fn resolve(&mut self, pid: u32) -> ImageAuthority {
        // An invalid expected image cannot be manufactured, so no numeric
        // filter remains: `Some` is a genuine open attempt.
        match self.identity.owner_image(pid) {
            Some(image) => match self
                .engine
                .open_inventory_owner(pid, image, &mut *self.guard)
            {
                Ok(owner) => {
                    self.owners.opened(pid, owner);
                    ImageAuthority::NativeExact { image }
                }
                Err(error) => {
                    self.native_failures.push((pid, format!("{error:#}")));
                    ImageAuthority::ScanPinned
                }
            },
            None => {
                self.scan_pinned += 1;
                ImageAuthority::ScanPinned
            }
        }
    }

    pub(super) fn finish(self) -> (Vec<(u32, String)>, usize) {
        (self.native_failures, self.scan_pinned)
    }
}

/// Incarnation agreement between a live caller record and a scan's
/// generation, fail-closed on unreadable sides: unknown (`None`)
/// proves nothing, so only two readable sides that agree resume
/// (L3-1). A transiently unreadable start time or exe keeps the
/// recovery wedged (gap-flushed) rather than staging growth for a
/// caller the scan never proved.
pub(super) fn scan_generation_proves_caller(
    record_start: Option<u64>,
    record_exe: Option<&ExeIdentity>,
    scan: &crate::inspect_system::MemberGeneration,
) -> bool {
    record_start.is_some()
        && record_start == scan.start_time
        && record_exe.is_some()
        && record_exe == scan.exe.as_ref()
}

/// The gap row of a library whose function list the scan did not read whole.
pub(super) const LIST_NOT_READ: &str = "calls may be missing: its function list was not fully read";

/// A place in a file holds one table: the longest reading of it counts, as in
/// the other commands, and a shorter one is not a second list.
fn list_not_read(object: &crate::inspect_system::CatalogObject) -> bool {
    let mut places: BTreeMap<_, (usize, bool)> = BTreeMap::new();
    let tables = object.observations.iter().flat_map(|seen| {
        let judged = |(index, table)| (table, seen.walks.get(index).copied());
        seen.tables.iter().enumerate().map(judged)
    });
    for (table, judged) in tables {
        let walk = judged.unwrap_or(table.walk);
        let read = crate::manifest_input::walk_read_the_table(walk);
        let at = (table.version, table.file_offset);
        let best = places.entry(at).or_insert((table.entries.len(), read));
        if table.entries.len() > best.0 {
            *best = (table.entries.len(), read);
        } else if table.entries.len() == best.0 {
            best.1 |= read;
        }
    }
    places.values().any(|(_, read)| !read)
}

const UNJUDGED_REASON: &str = "the inventory attach set did not judge this object (no comparable \
     pin or digest in this pass's lowering); it is not instrumented";

/// One natively committed module's registry record. Admission comes only
/// from the attach set's verdict for the same physical module; the
/// engine's own plan is never an admission source (it is lowered for the
/// native owner lane, not for what this run instruments). Unjudged reads
/// unresolved.
pub(super) fn native_module_info(
    engine: &Engine,
    module: &ReconciledModule,
    key: ModuleKey,
    verdict: Option<&AttachVerdict>,
) -> ModuleInfo {
    let (admission, endpoints, reasons) = attach_admission(verdict).unwrap_or_else(|| {
        (
            AdmissionState::Unresolved,
            None,
            vec![UNJUDGED_REASON.to_string()],
        )
    });
    let summary = engine.publish.pinned().summary(module.object);
    ModuleInfo {
        path: module.scanned.path.clone(),
        key,
        double_loaded: module.scanned.double_loaded,
        build_id: summary.and_then(|summary| summary.build_id.map(str::to_string)),
        identity_source: summary.map(|summary| summary.identity_source.to_string()),
        admission,
        admission_class: None,
        admission_endpoints: endpoints,
        admission_reasons: reasons,
    }
}

fn catalog_module_key(object: &crate::inspect_system::CatalogObject) -> ModuleKey {
    ModuleKey::physical(
        object.key.device.major,
        object.key.device.minor,
        object.key.inode,
        object.sha256.clone(),
        &object.path,
    )
}

/// One catalog object's registry record. `verdict` is the attach set's
/// Inventory verdict and is the admission source. An object the attach set
/// did not judge keeps the catalog's refusal or unresolved verdict (true:
/// nothing attaches), but never its `admitted` — that object is not
/// instrumented, so it reads unresolved.
pub(super) fn catalog_module_info(
    object: &crate::inspect_system::CatalogObject,
    verdict: Option<&AttachVerdict>,
) -> ModuleInfo {
    let (admission, endpoints, reasons) =
        attach_admission(verdict).unwrap_or_else(|| match object.admission.state() {
            "refused" => (AdmissionState::Refused, None, object.admission.reasons()),
            "admitted" => (
                AdmissionState::Unresolved,
                None,
                vec![UNJUDGED_REASON.to_string()],
            ),
            _ => {
                let mut reasons = object.admission.reasons();
                reasons.push(UNJUDGED_REASON.to_string());
                (AdmissionState::Unresolved, None, reasons)
            }
        });
    ModuleInfo {
        path: object.path.clone(),
        key: catalog_module_key(object),
        // Per-observation evidence: the projection loop below
        // overwrites this with the observing member's verdict.
        double_loaded: false,
        build_id: object.build_id.clone(),
        identity_source: object.identity_source.map(str::to_string),
        admission,
        // The catalog class describes its own lowering; without an attach-set
        // verdict it would contradict the `unresolved` admission above.
        admission_class: verdict.and(object.admission.class()).map(str::to_string),
        admission_endpoints: endpoints,
        admission_reasons: reasons,
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The pass after collection: absorb the lowering into the attach set,
    /// reconcile caller incarnations over every attributable member
    /// (deep-scanned or maps-matched), scan native owners, and project the
    /// catalog. Split from collection so scripted catalogs drive the same
    /// path (the workload harness).
    pub(crate) fn apply_catalog(
        &mut self,
        mut catalog: crate::inspect_system::Catalog,
        guard: &mut dyn ImageGuard,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        deadline_ns: u64,
        now_ns: u64,
    ) -> PassReport {
        // One shared teardown-deferral window for this catalog pass
        // (covering `scan_pass` too): the owner scans below inherit
        // the previous pass's spent budget without this reset.
        self.engine.begin_teardown_pass();
        self.note_look(now_ns);
        if self.stop.is_stopped() {
            return self.stopped_pass_report("a catalog pass");
        }
        if matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            return self.observe_empty_pass(
                guard,
                identity,
                "catalog without retained cgroup transaction authority was withheld",
                now_ns,
            );
        }
        let mut timings = std::mem::take(&mut catalog.stage_timings);
        self.note_scan_began(catalog.collection_start_ns);
        self.absorb_catalog_excluded(std::mem::take(&mut catalog.excluded));
        // Absorb at once: the aggregate pins and their fds drop here, never
        // living across reconcile or the native owner scans below.
        let absorb_start = crate::attach::monotonic_ns();
        let verdicts = self.absorb_lowering(catalog.lowering.take());
        // Mapper counts size uprobe-multi links (C5.11 review M1), from a
        // whole-system view only (review R4).
        self.attach_set.note_mappers(
            self.engine.sees_whole_system(),
            catalog
                .objects
                .iter()
                .map(|object| (&object.key, object.mappings.len())),
        );
        timings.span(
            crate::timing::StageKind::Plan,
            "absorb",
            absorb_start,
            crate::attach::monotonic_ns(),
        );
        // Maps-matched members register exactly like deep-scanned ones:
        // same authority resolution (native owners included), same
        // incarnation pin. Their projection joins the generation below.
        let observed: BTreeSet<u32> = catalog
            .processes
            .iter()
            .filter(|process| process.status.attributable())
            .map(|process| process.pid)
            .collect();
        // Unread members whose maps are the prior pass's were observed
        // too: by that comparison.
        let scanned = observed.len()
            + catalog
                .processes
                .iter()
                .filter(|process| super::newcomers::unchanged_unread(&catalog, process))
                .count();
        let maps_matched = catalog
            .processes
            .iter()
            .filter(|process| process.status == crate::inspect_system::MemberStatus::MapsMatched)
            .count();
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            owners: &mut self.native_owners,
            guard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let reconcile_start = crate::attach::monotonic_ns();
        // Admission detection runs per incarnation, after its
        // generation/liveness/executable/reuse validation: stale
        // native records order against when the incarnation was
        // actually detected, never the pass-start clock or a
        // sweep-start sample shared across admissions (F7a). On
        // clock-read failure the guard falls back explicitly (below),
        // never a silent pass-start stamp.
        let mut events = self.adapter.reconcile_detected(
            &observed,
            &mut |pid| resolver.resolve(pid),
            now_ns,
            &mut crate::attach::monotonic_ns,
        );
        if self.adapter.take_detection_clock_failed() {
            self.leader_exit.clocks_diverged(&mut self.binder);
        }
        let (native_failures, scan_pinned) = resolver.finish();
        self.apply_reconcile_events(&events, now_ns);
        self.record_authority_gaps(native_failures, scan_pinned);
        events.extend(self.revalidate_for_exec_coverage(identity, now_ns));
        timings.span(
            crate::timing::StageKind::Projection,
            "reconcile",
            reconcile_start,
            crate::attach::monotonic_ns(),
        );
        // Native scans for live native callers, through the core.
        let mut pending_refresh = Vec::new();
        let mut engine_changed = false;
        let native: Vec<(CallerId, ProcessViewId)> = self
            .native_owners
            .bound()
            .filter(|(caller, _)| {
                self.adapter
                    .record(*caller)
                    .is_some_and(|record| !record.retired)
            })
            .collect();
        for (caller, owner) in &native {
            match self.scan_owner(*owner, guard, deadline_ns, now_ns) {
                Ok(commit) => {
                    engine_changed |= commit.changed;
                    if commit.refresh_pending {
                        pending_refresh.push(*caller);
                    }
                    self.project_native_commit(*caller, *owner, &commit, &verdicts, now_ns);
                }
                Err(error) => {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(*caller),
                        module: None,
                        pid: self.adapter.record(*caller).map(|record| record.pid),
                        subject: "native inventory scan failed".into(),
                        reason: format!("{error:#}"),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        // Scan-lane projection for every inventoried member, including
        // native callers (the catalog carries admission verdicts the
        // registry needs either way).
        let project_start = crate::attach::monotonic_ns();
        self.project_catalog(&catalog, &verdicts, now_ns);
        timings.span(
            crate::timing::StageKind::Projection,
            "project",
            project_start,
            crate::attach::monotonic_ns(),
        );
        // Owners that never committed a complete receipt cannot back
        // absence claims: absences for their callers stay uncertain, and
        // the gap says so.
        for (caller, owner) in &native {
            match self.engine.inventory_last_complete(*owner) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(*caller),
                        module: None,
                        pid: self.adapter.record(*caller).map(|record| record.pid),
                        subject: "no complete inventory scan".into(),
                        reason: "only partial receipts committed for this owner; absences for its caller are uncertain"
                            .into(),
                        budget: None,
                        units: None,
                    });
                }
                Err(error) => {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(*caller),
                        module: None,
                        pid: self.adapter.record(*caller).map(|record| record.pid),
                        subject: "native owner lost".into(),
                        reason: format!("{error:#}"),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
        let native_callers = native.len();
        let pass = self.scan_pass.number();
        self.advance_pass_clock();
        // This pass's examined tasks seed the next pass's freshness
        // selection, so a rotated-out newcomer gets priority next time.
        self.note_applied_scan_tasks(&catalog);
        self.prune_departed_native_state(now_ns);
        // Release the collected catalog (objects, observations, processes)
        // on the reclaim worker: it was allocated on the collector
        // thread, and freeing it here would leave its arena's pages
        // resident. The handoff never waits (D3): a busy worker keeps
        // it in custody for the next pass.
        self.scan_pass.reclaim().hand_off(catalog);
        PassReport {
            pass,
            scanned,
            maps_matched,
            native_callers,
            scan_callers: observed.len().saturating_sub(native_callers),
            engine_changed,
            pending_refresh,
            events,
            timings,
        }
    }

    /// Names why a program that maps a watched file was not matched to it, if
    /// the sweep has no row about that. A missing proof on an overlay is over
    /// once a pass has looked at the program.
    pub(super) fn name_refused_match(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        process: &crate::inspect_system::ProcessRecord,
        caller: Option<CallerId>,
    ) {
        use crate::inspect_system::MemberStatus;
        let MemberStatus::NotSelected { loss: Some(loss) } = &process.status else {
            return;
        };
        let has_row = |gap: &crate::inspect_system::PidGap| {
            gap.pid == Some(process.pid) && gap.subject == "maps attribution"
        };
        if catalog.skipped.iter().any(has_row) {
            return;
        }
        let row = RegistryGap {
            caller,
            module: None,
            pid: Some(process.pid),
            subject: "maps attribution".into(),
            reason: loss.clone(),
            budget: None,
            units: None,
        };
        if AttributionLoss::named_by(loss).is_some_and(|loss| !loss.fails_the_pass()) {
            self.record_until_proven(row);
        } else {
            self.registry.record_gap(row);
        }
    }

    /// Project one catalog pass into the registry, per member: its
    /// mappings (deep-scanned or maps-matched) carrying the attach set's
    /// admission verdicts, its absences (authoritative only for a complete
    /// deep scan — never for a maps match), unscanned-member uncertainty,
    /// and the catalog gaps. A member projects only when the generation it
    /// was collected under joins the caller incarnation reconcile holds
    /// for its pid (start time, both present; and the exe identity), so a
    /// reused pid or a later exec never inherits mappings. Each caller's
    /// edges come from a per-caller range query, never a scan of all edges.
    pub(super) fn project_catalog(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        verdicts: &BTreeMap<AttachModuleKey, AttachVerdict>,
        now_ns: u64,
    ) {
        use crate::discovery::overlay_witness::UnprovenFile;
        use crate::inspect_system::{MemberStatus, ObservationEvidence};
        self.pairs.begin_catalog_pass();
        self.pairs
            .invalidate_memberships(self.attach_set.count_revision());
        let mut by_pid: BTreeMap<u32, Vec<(usize, usize)>> = BTreeMap::new();
        for (object_index, object) in catalog.objects.iter().enumerate() {
            for (observation_index, observation) in object.observations.iter().enumerate() {
                by_pid
                    .entry(observation.pid)
                    .or_default()
                    .push((object_index, observation_index));
            }
        }
        let mut join_losses: BTreeMap<AttributionLoss, usize> = BTreeMap::new();
        // A pass that bound no provider key while member maps are unchanged
        // proves nothing new: established edges are retained below (one
        // transient proof failure never discards them) and the pass's
        // vacuous unexamined gaps are not forwarded as new unknowns.
        let bound_provider_key = catalog
            .objects
            .iter()
            .any(|object| object.admission.feeds_watch());
        let mut retained: BTreeSet<u32> = BTreeSet::new();
        let mut retained_edges: usize = 0;
        // Members whose own scan a truncating gap cut short. The
        // catalog's `skipped` list holds exactly the truncating gaps
        // (scan vocabulary), each member gap with its pid.
        let cut_short: BTreeSet<u32> = catalog
            .skipped
            .iter()
            .filter(|gap| UnprovenFile::told_by(&gap.reason).is_none())
            .filter_map(|gap| gap.pid)
            .collect();
        let unproven: BTreeSet<_> = (catalog.skipped.iter())
            .filter(|gap| UnprovenFile::told_by(&gap.reason) == Some(UnprovenFile::NoAnswer))
            .filter_map(|gap| Some((gap.pid?, gap.subject.as_str())))
            .collect();
        let read = |key: &ModuleKey| {
            (catalog.objects.iter()).any(|object| catalog_module_key(object).same_file(key))
        };
        for process in &catalog.processes {
            let Some(caller) = self.adapter.live_id(process.pid) else {
                // Never admitted, but carrying a loss: a refused member
                // (pass-0 attribution refusal, never scanned) has no
                // caller row, so without this gap the miss is silent —
                // no row, no edge, no record. File its pid-keyed gap
                // with no caller endpoint, mirroring the admitted
                // demotion arm below; members the sweep already gapped
                // keep exactly their sweep gap.
                self.name_refused_match(catalog, process, None);
                continue;
            };
            // Unchanged and unread, with nothing mapped before this pass to
            // confirm or end: the prior verdict about it stands.
            if super::newcomers::unchanged_unread(catalog, process)
                && self.nothing_mapped_before(caller, catalog.collection_start_ns)
            {
                self.pairs.observe_unread(caller);
                continue;
            }
            // It waits for its turn in the cgroup and maps the files it mapped
            // when a pass looked at it: what that pass showed stands.
            let unchanged = self.stands_as_looked(catalog, process);
            if unchanged && !process.status.attributable() {
                self.semantic_tail.stands_unchanged(caller);
                self.pairs.observe_unread(caller);
                continue;
            }
            if !process.status.attributable() {
                // Live members only: an exited member's caller endpoint
                // has ended, so a kept `Mapped` edge would be
                // live-looking. Exits retire through the adapter's
                // reconcile, not the scan status; until then the
                // ordinary uncertain path below is the honest read.
                if !bound_provider_key
                    && !matches!(process.status, MemberStatus::Exited)
                    && self.maps_identity_unchanged(process.pid, catalog)
                    && self.registry.edges_of(caller).next().is_some()
                {
                    retained.insert(process.pid);
                    retained_edges += self
                        .registry
                        .edges_of(caller)
                        .filter(|edge| edge.mapping == MappingState::Mapped)
                        .count();
                    self.semantic_tail.physically_uncertain(caller);
                    self.pairs.observe_unknown_mappings(caller);
                    continue;
                }
                // A refused rematch with no sweep-filed per-pid record must
                // still be counted: without this gap the demotion below is
                // the only trace (an uncertain edge with no gap and no
                // loss row — the sm1-254/run75 silence). The member's own
                // loss names the refusal; members the sweep already
                // gapped keep exactly their sweep gap.
                self.name_refused_match(catalog, process, Some(caller));
                self.registry.note_member_unscanned(caller);
                self.semantic_tail.physically_uncertain(caller);
                self.pairs.observe_unknown_mappings(caller);
                continue;
            }
            let admitted = match self.admit_scanned(caller, process) {
                Ok(admitted) => admitted,
                Err(loss) => {
                    *join_losses.entry(loss).or_default() += 1;
                    #[cfg(test)]
                    self.note_join_refusal_for_test(caller, process, loss);
                    // The collected mappings belong to another generation or
                    // image: they neither confirm nor refute this caller's.
                    self.registry.note_member_unscanned(caller);
                    self.semantic_tail.physically_uncertain(caller);
                    self.pairs.observe_unknown_mappings(caller);
                    continue;
                }
            };
            if unchanged {
                self.semantic_tail.stands_unchanged(caller);
            }
            let mut retirement_admission_known = true;
            let mut deep_scanned = false;
            // One mapping note per observation (not per object path):
            // aliased objects are observed under several paths and the
            // registry accumulates every spelling.
            for &(object_index, observation_index) in by_pid.get(&process.pid).into_iter().flatten()
            {
                let object = &catalog.objects[object_index];
                let observation = &object.observations[observation_index];
                let attach_key = object.sha256.as_ref().map(|sha256| AttachModuleKey {
                    object: object.key,
                    sha256: sha256.clone(),
                });
                let verdict = attach_key.as_ref().and_then(|key| verdicts.get(key));
                retirement_admission_known &= !observation.double_loaded
                    && matches!(verdict, Some(AttachVerdict::Admitted { reasons, .. }) if reasons.is_empty());
                let mut info = catalog_module_info(object, verdict);
                info.path = observation.path.clone();
                info.double_loaded = observation.double_loaded;
                let key = info.key.clone();
                match observation.evidence {
                    ObservationEvidence::DeepScan => {
                        let is_unproven = unproven.contains(&(process.pid, &*observation.path));
                        let evidence = if is_unproven {
                            MappingEvidence::Unproven
                        } else {
                            MappingEvidence::DeepScan
                        };
                        (self.registry).note_admitted(admitted, info, evidence, now_ns);
                        deep_scanned = true;
                    }
                    ObservationEvidence::MapsMatch => {
                        self.registry.note_admitted(
                            admitted,
                            info,
                            MappingEvidence::MapsMatch,
                            now_ns,
                        );
                    }
                }
                self.stage_capture_coverage(
                    caller,
                    process.pid,
                    &key,
                    attach_key.as_ref(),
                    verdict,
                );
            }
            let scanned = matches!(process.status, MemberStatus::Scanned);
            // Only a complete deep scan makes absence authoritative: a
            // maps match decoded nothing, so its absences read uncertain.
            // Scanned alone is not enough: a scan cut short by a
            // truncating gap (a provider replaced mid-capture mints
            // none) or narrowed by `--module` hints carries no receipt,
            // and ending edges from it would report collected data
            // unloaded. The receipt is the absence-authority token, and
            // it gates absence only.
            let complete = scanned && process.complete_scan.is_some();
            // Member proof is separate from absence authority: a hinted
            // deep scan that ran to completion still proves the member,
            // so its edges never read "not scanned". A member cut short
            // by a truncating gap of its own (the replaced-file skip
            // among them) proves nothing; a diagnosed witness-unavailable
            // refusal cut nothing short and stays a per-caller note.
            if scanned && deep_scanned && !cut_short.contains(&process.pid) {
                // Complete same-custody caller/provider/full-image proof:
                // the generation join held above, the member image
                // scanned completely, and provider mappings re-observed.
                self.semantic_tail.scanned_completely(caller);
            }
            let shown: BTreeSet<ModuleKey> = process
                .objects
                .iter()
                .filter_map(|index| catalog.objects.get(*index))
                .map(catalog_module_key)
                .collect();
            let mut absent = false;
            for (module, mapping) in self
                .registry
                .edges_of(caller)
                .filter(|edge| {
                    matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain)
                })
                .map(|edge| (edge.module, edge.mapping))
                .collect::<Vec<_>>()
            {
                let shown = self.registry.module(module).is_some_and(|record| {
                    shown.contains(&record.key)
                            // Still mapped, in a file that no scan of this pass read.
                            || unchanged && mapping == MappingState::Mapped && !read(&record.key)
                });
                if !shown {
                    self.note_absent_mapping(
                        caller,
                        module,
                        complete,
                        now_ns,
                        // An unmeasured start may be older than any call.
                        catalog.collection_start_ns.unwrap_or(0),
                    );
                    if !complete {
                        self.semantic_tail.physically_uncertain(caller);
                    }
                    absent = complete && mapping == MappingState::Mapped;
                }
            }
            let complete_scan = process
                .complete_scan
                .as_ref()
                .filter(|receipt| {
                    retirement_admission_known
                        && matches!(process.status, MemberStatus::Scanned)
                        && process.generation.as_ref() == Some(receipt.generation())
                        && self.adapter.record(caller).is_some_and(|record| {
                            !record.retired
                                && record.start_time.is_some()
                                && record.start_time == receipt.generation().start_time
                                && record.exe.is_some()
                                && record.exe == receipt.generation().exe
                                && record.first_seen_ns <= receipt.started_ns()
                        })
                        && receipt.started_ns() > 0
                        && receipt.finished_ns() > receipt.started_ns()
                })
                .cloned();
            // This projection's mappings are staged above, unpublished: the
            // observation is judged against the publication that carries
            // them, never against the committed snapshot before it.
            if !self.pairs.observe_projected_mappings(
                caller,
                shown.into_iter().collect(),
                complete_scan,
                self.registry.published_revision(),
            ) {
                self.registry.record_gap(RegistryGap { caller: Some(caller), module: None, pid: Some(process.pid), subject: "current count ownership storage refused".into(), reason: "the bounded ownership observation could not be retained; historical evidence remains, current count eligibility is unknown".into(), budget: Some(BudgetRefusal { resource: "inventory_count_observations", limit: self.registry.limits().max_edges, requested: self.registry.limits().max_edges.saturating_add(1) }) , units: None, });
            }
            if absent && let Some(owner) = self.native_owners.owner_of(caller) {
                self.native_owners.mappings_changed(owner);
            }
        }
        if !join_losses.is_empty() {
            let parts: Vec<String> = join_losses
                .iter()
                .map(|(loss, count)| format!("{count} {}", loss.label()))
                .collect();
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "caller generation join refused".into(),
                reason: format!(
                    "members whose collected generation is not the admitted caller incarnation \
                     were not projected (their edges read uncertain): {}",
                    parts.join(", ")
                ),
                budget: None,
                units: None,
            });
        }
        let examining: BTreeSet<u32> = catalog
            .processes
            .iter()
            .filter(|process| process.hints_examined)
            .map(|process| process.pid)
            .collect();
        let object_paths: BTreeSet<&str> = catalog
            .objects
            .iter()
            .map(|object| object.path.as_str())
            .collect();
        // A cgroup pass takes its share of the members in turn, so passes
        // without a provider are its ordinary course, and nothing is lost.
        if !retained.is_empty() && !matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "transient pass retained established edges".into(),
                reason: format!(
                    "pass {} bound no provider key while {} members' maps were unchanged since \
                     the prior applied pass; their established edges were kept ({} mapped) and \
                     this pass proved nothing new",
                    self.scan_pass.number(),
                    retained.len(),
                    retained_edges,
                ),
                budget: None,
                units: None,
            });
        }
        // A function list that was not read to its end leaves functions
        // without hooks, as it does for the other commands.
        for object in catalog
            .objects
            .iter()
            .filter(|object| list_not_read(object))
        {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: object.path.clone(),
                reason: LIST_NOT_READ.to_string(),
                budget: None,
                units: None,
            });
        }
        let notes = collapse_hint_misses(&examining, &object_paths, &catalog.notes);
        // Vacuous unexamined gaps of a retained transient pass: every named
        // member was examined by the prior applied pass and has not changed,
        // so per-pid gaps for retained members drop, and the scope capped
        // loss drops only when every unexamined pid it summarizes was
        // retained and the pass carries no other maps loss.
        use crate::discovery::caller_registry::{GapClass, NoteKind};
        use crate::inspect_system::{CoverageRow, coverage_row};
        let unexamined_pids: BTreeSet<u32> = catalog
            .skipped
            .iter()
            .filter_map(|gap| match coverage_row(gap) {
                Some(CoverageRow::Unexamined(pid)) => Some(pid),
                _ => None,
            })
            .collect();
        let other_maps_loss = (catalog.skipped.iter()).any(|gap| {
            gap.subject == "maps attribution"
                && matches!(coverage_row(gap), None | Some(CoverageRow::Unproven))
        });
        // So is a claim about a member an earlier pass looked at.
        let vacuous: BTreeSet<u32> = (unexamined_pids.iter())
            .filter(|pid| retained.contains(pid) || self.looked_at(catalog, **pid))
            .copied()
            .collect();
        let capped_vacuous =
            !unexamined_pids.is_empty() && vacuous == unexamined_pids && !other_maps_loss;
        let mut staged_capped_loss = false;
        for gap in catalog.skipped.iter().chain(notes.iter()) {
            let says = coverage_row(gap);
            match says {
                Some(CoverageRow::Unexamined(pid)) if vacuous.contains(&pid) => continue,
                Some(CoverageRow::Capped) if capped_vacuous => continue,
                _ => {}
            }
            let row = RegistryGap {
                caller: gap.pid.and_then(|pid| self.adapter.live_id(pid)),
                module: None,
                pid: gap.pid,
                subject: gap.subject.clone(),
                reason: gap.reason.clone(),
                budget: None,
                units: None,
            };
            match says {
                // One pending-look row per pid: a later look retires it, so folded occurrences share it.
                Some(CoverageRow::Unexamined(_) | CoverageRow::Unproven) => {
                    self.record_until_looked(row);
                }
                // One pending-look scope marker per pass, retired the same way.
                Some(CoverageRow::Capped) => {
                    staged_capped_loss = true;
                    self.record_until_looked(row);
                }
                // Nothing is missing: a note, never a counted loss, and notes carry no repeats.
                Some(CoverageRow::Complete) => {
                    self.registry
                        .record_note(row, NoteKind::AttributionComplete);
                }
                None => self.registry.record_gap_repeated(row, gap.repeats),
            }
        }
        // A capped loss supersedes earlier completeness claims: an
        // "attribution complete" note standing beside a later capped-loss
        // row would falsely claim final completeness (run75/run17), so it
        // becomes a superseded one. Final completeness holds only when
        // every observed caller has its edge.
        if staged_capped_loss {
            let stale: Vec<RegistryGap> = (self.registry.gaps().iter())
                .zip(self.registry.gap_classes())
                .filter(|(_, class)| **class == GapClass::Note(NoteKind::AttributionComplete))
                .map(|(gap, _)| gap.clone())
                .collect();
            for gap in stale {
                self.registry.classify_gap(
                    gap,
                    crate::discovery::caller_registry::GapClass::Note(
                        crate::discovery::caller_registry::NoteKind::CoverageSuperseded,
                    ),
                );
            }
        }
    }

    /// Admission failures, one gap per pass and kind rather than one per
    /// pid per pass (C1b ruling 4): at system scale a full caller budget
    /// refuses every new caller every pass. A single failure keeps its
    /// exact per-pid record; several aggregate with a count — budget
    /// refusals carry the budget (the highest occupancy requested), pin
    /// failures name the first.
    fn record_admission_failures(&mut self, failed: &[(u32, &str, Option<BudgetRefusal>)]) {
        let (refused, unpinned): (Vec<_>, Vec<_>) =
            failed.iter().partition(|(_, _, budget)| budget.is_some());
        for group in [refused, unpinned] {
            match group.as_slice() {
                [] => {}
                [(pid, reason, budget)] => self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(*pid),
                    subject: "caller admission failed".into(),
                    reason: (*reason).to_string(),
                    budget: *budget,
                    units: None,
                }),
                [(first_pid, first_reason, _), ..] => {
                    let budget = group
                        .iter()
                        .filter_map(|(_, _, budget)| *budget)
                        .max_by_key(|budget| budget.requested);
                    let reason = match budget {
                        Some(budget) => format!(
                            "{} admissions refused this pass: caller budget exhausted: the \
                             registry retains at most {} callers; the admissions were refused",
                            group.len(),
                            budget.limit
                        ),
                        None => format!(
                            "{} pids could not be admitted this pass; first: pid {first_pid}: \
                             {first_reason}",
                            group.len()
                        ),
                    };
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "caller admission failed".into(),
                        reason,
                        budget,
                        units: None,
                    });
                }
            }
        }
    }

    /// Authority gaps: per-caller where a native open was attempted and
    /// failed (a real signal), once per run where no native identity
    /// exists at all (the scan lane).
    pub(super) fn record_authority_gaps(
        &mut self,
        native_failures: Vec<(u32, String)>,
        scan_pinned: usize,
    ) {
        for (pid, reason) in native_failures {
            self.registry.record_gap(RegistryGap {
                caller: self.adapter.live_id(pid),
                module: None,
                pid: Some(pid),
                subject: "native inventory owner unavailable".into(),
                reason: format!("{reason}; scan-lane incarnation by pidfd/start-time"),
                budget: None,
                units: None,
            });
        }
        if scan_pinned > 0 && self.coverage.say_scan_only_identity() {
            let row = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "exact image authority unavailable".into(),
                reason: "no BPF image identity; scan-lane incarnations by pidfd/start-time with exe-identity exec detection"
                    .into(),
                budget: None,
                units: None,
            };
            // Where the kernel counts, only the way a program is told apart
            // is weaker: less certain, not missing. A run that only scans
            // has no calls to show, and the row stays a loss.
            if self.coverage.capture().is_some() {
                self.registry.record_note(row, NoteKind::ScanIdentity);
            } else {
                self.registry.record_gap(row);
            }
        }
    }

    /// Stage retirements for reconciled events, bind freshly opened
    /// native owners to their callers, and gap admission failures. The
    /// workload harness reuses this after scripted reconciles so staged
    /// facts follow the same path as scanned ones.
    pub(crate) fn apply_reconcile_events(&mut self, events: &[CallerEvent], now_ns: u64) {
        // Forward recorded PID reuses first: every reconcile (scan,
        // scoped, or empty pass) funnels through here, so the binder
        // learns each turnover whether or not a successor admitted. PID
        // scope only: only the PID retained fallback consults the reuse
        // veto there, so other scopes never grow the reuse table. The
        // system-scope exit path relies on proven-interval containment
        // instead and never sees these turnovers.
        let reuses = self.adapter.take_pid_reuses();
        if matches!(self.engine.inputs.scope(), Scope::Pid(_)) {
            for (pid, at_ns) in reuses {
                self.binder.note_pid_reuse(pid, at_ns);
            }
        }
        let mut failed: Vec<(u32, &str, Option<BudgetRefusal>)> = Vec::new();
        for event in events {
            let id = match event {
                CallerEvent::Admitted { id }
                | CallerEvent::ExecRetired { new: id, .. }
                | CallerEvent::Reused { new: id, .. } => *id,
                CallerEvent::Exited { id, .. } | CallerEvent::Retired { id, .. } => {
                    self.retire_caller_in_registry(*id, now_ns);
                    continue;
                }
                CallerEvent::AdmitFailed {
                    pid,
                    reason,
                    budget,
                } => {
                    if self.native_owners.take_opened(*pid).is_some() {
                        // The native owner opened but the caller pin
                        // failed (an exit raced admission): no removal
                        // API exists, so the owner stays retained under
                        // the owner cap and the gap says so.
                        self.registry.record_gap(RegistryGap {
                            caller: None,
                            module: None,
                            pid: Some(*pid),
                            subject: "native owner without caller".into(),
                            reason: format!(
                                "the native owner opened but caller admission failed ({reason}); the owner stays retained"
                            ),
                            budget: None,
                            units: None,
                        });
                    }
                    failed.push((*pid, reason.as_str(), *budget));
                    self.engine.unseen.last_has_own_row(*pid);
                    continue;
                }
            };
            if let CallerEvent::ExecRetired { old, .. } | CallerEvent::Reused { old, .. } = event {
                self.retire_caller_in_registry(*old, now_ns);
            }
            let pid = self.adapter.record(id).map(|record| record.pid);
            if let Some(pid) = pid
                && let Some(owner) = self.native_owners.take_opened(pid)
            {
                self.native_owners.bind(id, owner);
            }
        }
        self.record_admission_failures(&failed);
    }
}
