//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render.rs

use super::*;
/// Which live-discovery strategy each exact bound context used (design §9.2).
/// Only `debug_state_every_hit` leaves no completeness gap.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct LoaderStrategies {
    pub debug_state_every_hit: u64,
    pub dlopen_return: u64,
    pub unavailable: u64,
}
/// One load kind's timing classification, per exact bound context (design
/// §9.2). With the empty compiled-in catalog (D3 amendment §3) the catalog
/// classes are never reachable: a context is `unproven` or `none`, both
/// gaps, unless an owned `run`'s pause held every one of its loader hits and
/// table publications until the probes were attached — `pause_protected`,
/// which needs no catalog and is not a gap.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct LoaderTiming {
    pub qualified_pre_constructor: u64,
    pub known_pre_relocation: u64,
    pub unproven: u64,
    pub none: u64,
    pub pause_protected: u64,
}
impl LoaderTiming {
    /// Every classification except `qualified_pre_constructor` and
    /// `pause_protected` is a gap.
    pub(super) fn gaps(&self) -> u64 {
        self.known_pre_relocation
            .saturating_add(self.unproven)
            .saturating_add(self.none)
    }
}
/// Whether an owned `run` could capture the child's initial provider set
/// before its first constructor ran (design §9.2).
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct InitialSetCapture {
    pub eligible: u64,
    pub none: u64,
    /// The owned child's initial set was held by its pause (see
    /// `LoaderTiming::pause_protected`); not a gap.
    pub pause_protected: u64,
}
/// The whole public live-loader surface: finite aggregate counts, never a
/// loader list, proof id, address, cookie, or process identity (design §9.2).
/// Always present in a Slice 1b-2 document, all-zero when nothing live ran.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct LoaderDiscovery {
    pub strategies: LoaderStrategies,
    pub dlopen_timing: LoaderTiming,
    pub initial_set_timing: LoaderTiming,
    pub initial_set_capture: InitialSetCapture,
    /// Scoped BPF debug-state hit counter, incremented before ring
    /// reservation. Never derived from received-record counts.
    pub hits: u64,
    /// Loader hits whose records resolved benignly: accepted, scan
    /// complete, no new provider module, no suspicious close — or
    /// pause-protected (the pause, not the scan, is the proof). A hit
    /// is exonerated only when its record is fully accounted; see
    /// `complete`. Never above `hits`: the checker refuses the report
    /// when it is.
    pub benign_hits: u64,
    /// The separate BPF counter for `_r_debug.r_state` reads. There is no
    /// second public copy of it.
    pub state_read_failures: u64,
}
impl LoaderDiscovery {
    /// True when nothing live discovery did leaves a completeness gap:
    /// only `debug_state_every_hit`, `qualified_pre_constructor`,
    /// `pause_protected`, and `initial_set_capture.eligible` /
    /// `.pause_protected` are neutral (design §9.2).
    ///
    /// A dlopen timing class is a gap only while a hit is unaccounted.
    /// Every hit of a bound context is counted before its record is
    /// reserved, so zero `hits` proves no load occurred during the
    /// capture: an armed loader that never fired cannot have missed a
    /// late provider's first call. A hit whose record resolved benignly
    /// (accepted, scan complete, no new provider, no suspicious close)
    /// loaded nothing the capture could have missed calls through, so
    /// fully benign hits do not gate exactness even with unproven
    /// timing. An unbound context counts nothing, so `unavailable`
    /// stays a gap on its own.
    pub(super) fn complete(&self) -> bool {
        self.strategies.dlopen_return == 0
            && self.strategies.unavailable == 0
            && (self.benign_hits == self.hits || self.dlopen_timing.gaps() == 0)
            && self.initial_set_timing.gaps() == 0
            && self.initial_set_capture.none == 0
            && self.state_read_failures == 0
    }
}
/// The render-ready facts the binary may see: everything the headings, the
/// final frame, and the JSON document are built from. Sanitized by
/// construction — no pins, process views, open files, timing keys, or
/// loader/pause identities cross this boundary (plan Task 8 Step 2). Most
/// fields are capture-lifetime history and never shrink once accepted;
/// `active_slots` is the one exception (owner decision U-14, 2026-09-23) —
/// see its own doc below.
#[derive(Debug, Clone, Default)]
pub struct CaptureFacts {
    pub(crate) discovery: DiscoveryEvidence,
    pub(crate) table_entries: usize,
    pub(crate) slots: usize,
    /// The plan's active-slot count right now, not capture-lifetime history:
    /// it reaches 0 for a scan-only `--pid` capture once the target has
    /// exited, and shrinks independently on a failed live attach or
    /// replacement, or a lost process generation. A manifest-attested object
    /// stays planned and active independently of any one process view, so a
    /// manifest-backed capture's exit does not drive it to 0. See
    /// `AttachPlan::active_slot_count`.
    pub(crate) active_slots: usize,
    pub(crate) attach_gap_ms: Option<u64>,
    pub(crate) loader_discovery: LoaderDiscovery,
    pub(crate) discovery_ring_loss: u64,
    pub(crate) discovery_state_failures: u64,
    pub(crate) discovery_read_failures: u64,
    pub(crate) discovery_truncated: u64,
    /// Raw per-ring cross-check inputs (kernel produced/dropped plus
    /// userspace consumed/queued). The report computes the accounts.
    pub(crate) ring_readings: crate::ring_accounting::RingReadings,
    /// The exit-ended subset of `discovery_truncated`: loader scans
    /// and loader rejects settled at a proven process exit. Not a
    /// fifth loss lane — K0 subtracts it from the total when it
    /// compares its window snapshots. In cgroup and system scopes a
    /// scope departure settles here too, but K0 refuses those scopes
    /// by name, so no consumer reads it there.
    pub(crate) exit_ended_truncations: u64,
    /// The exit-only total above, split by route for the K0 debug
    /// line: [deferred-scan ends, loader rejects, zero-state ends].
    /// Not serialized; the live cells parse it off stderr.
    pub(crate) exit_ended_by_route: [u64; 3],
    pub(crate) task_uprobe_link_losses: u64,
}
impl CaptureFacts {
    /// Everything discovery accepted over the whole capture, already sanitized.
    pub fn discovery(&self) -> &DiscoveryEvidence {
        &self.discovery
    }
    /// Function records decoded across every walked surface this capture saw.
    pub fn table_entries(&self) -> usize {
        self.table_entries
    }
    /// Attach slots allocated over the whole capture. Capture-lifetime
    /// history: it never shrinks, even once a target exits, an attach fails,
    /// or a generation is lost. See `active_slots` for what is active in the
    /// plan.
    pub fn slots(&self) -> usize {
        self.slots
    }
    /// The plan's active-slot count when this report is written (owner
    /// decision U-14) — not capture-lifetime history, and not a churn count.
    /// `slots - active_slots` mixes several causes (an ordinary target exit,
    /// a failed live attach or replacement, a lost generation) and must not
    /// be read as "N restarts". A scan-only `--pid` capture reports 0 once
    /// its target has exited; a manifest-attested object can stay planned
    /// and active independently of any one process view.
    pub fn active_slots(&self) -> usize {
        self.active_slots
    }

    pub fn attach_gap_ms(&self) -> Option<u64> {
        self.attach_gap_ms
    }

    pub fn loader_discovery(&self) -> LoaderDiscovery {
        self.loader_discovery
    }
    /// The four §9.1 discovery loss counters, in schema order.
    pub fn discovery_losses(&self) -> [u64; 4] {
        [
            self.discovery_ring_loss,
            self.discovery_state_failures,
            self.discovery_read_failures,
            self.discovery_truncated,
        ]
    }
    /// Raw per-ring cross-check inputs for the report's accounts.
    pub(crate) fn ring_readings(&self) -> crate::ring_accounting::RingReadings {
        self.ring_readings
    }
    /// Loader scans and loader rejects settled at a proven process
    /// exit: the exit-only subset of the truncation total. K0's
    /// window rule compares the total minus this count. In cgroup and
    /// system scopes a scope departure settles here too, but K0
    /// refuses those scopes by name, so no consumer reads it there.
    pub fn exit_ended_truncations(&self) -> u64 {
        self.exit_ended_truncations
    }
    /// The exit-only total above, split by route for the K0 debug
    /// line: [deferred-scan ends, loader rejects, zero-state ends].
    pub fn exit_ended_by_route(&self) -> [u64; 3] {
        self.exit_ended_by_route
    }
    /// Task-uprobe links that disappeared while their retained process group
    /// still had a live member, counted once per affected process view.
    pub fn task_uprobe_link_losses(&self) -> u64 {
        self.task_uprobe_link_losses
    }
    /// The one live-heading policy: every ordinary heading names the providers
    /// this capture accepted over its lifetime, never the currently active
    /// topology. A target that exited keeps its provider in the heading, so
    /// "no modules discovered" can never print beside retained historical
    /// calls; only a capture that never accepted a provider says it — and
    /// when refused providers were found, or the operator excluded files
    /// the report lists, the heading says none attached with those counts
    /// instead of contradicting the refusal or exclusion lines.
    /// The found count shares the stderr hint's classifier: a proxy
    /// closure still awaiting publication reads like nothing mapped
    /// yet, never as a found provider.
    pub fn heading(&self) -> String {
        let found = self
            .discovery
            .modules_skipped
            .iter()
            .filter(|skipped| crate::plan::skip_is_found_provider(&skipped.reason))
            .count();
        let excluded = self.discovery.excluded_modules.len();
        match self.discovery.modules.as_slice() {
            [] if found == 0 && excluded == 0 => "no modules discovered".to_string(),
            [] => {
                let mut parts = Vec::new();
                if found > 0 {
                    parts.push(format!("{found} found, refused"));
                }
                if excluded > 0 {
                    parts.push(format!("{excluded} excluded by you"));
                }
                format!("none attached ({})", parts.join("; "))
            }
            [only] => escape_controls(&only.path).into_owned(),
            [first, rest @ ..] => {
                format!("{} (+{} more)", escape_controls(&first.path), rest.len())
            }
        }
    }
}
/// How the classic session attached its static probes (DR-CLASSIC-PID0),
/// as the native inventory lane's `observation.attach` spells it.
/// Profile and metrics lanes (`evidence.attach_backend`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AttachBackendEvidence {
    /// The operator's `--attach-backend`: `auto`, `multi` or `singles`.
    pub selection: &'static str,
    /// Why `auto` runs per-offset links (a failed functional probe, or a
    /// uprobe-multi attach the kernel refused), else `None`.
    pub fallback: Option<String>,
    /// Under `--pid`, what keeps other processes out of the static probes
    /// besides the in-BPF PID guard: `kernel-pid+bpf` (uprobe-multi links
    /// name the target; the kernel pid filter was proven) or
    /// `perf-task+bpf` (per-offset links bound to the target's task);
    /// `None` under cgroup and system scope.
    pub scope_filter: Option<&'static str>,
}
impl Default for AttachBackendEvidence {
    fn default() -> Self {
        Self {
            selection: "auto",
            fallback: None,
            scope_filter: None,
        }
    }
}
/// Object-attribute capture availability: build scope, identical for
/// every capture of this binary. Stubbed (P0)
/// builds report `available: false` with the finite `not_enabled`
/// reason; FULL builds report `available: true`. Never gates the
/// verdict — P0 scope is complete when P0 facts are complete; this
/// disclaims attribute coverage instead of claiming it.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ObjectCaptureEvidence {
    /// Whether this build captures object attributes.
    pub available: bool,
    /// Finite machine reason when unavailable, else `None`.
    pub reason: Option<&'static str>,
}
impl ObjectCaptureEvidence {
    /// The one P0 unavailability reason: the stub feature compiled
    /// attribute capture out.
    pub const NOT_ENABLED: &'static str = "not_enabled";
    /// Structured status for a build flavor: `stubbed` names the probed
    /// byte state, true when the embedded object's attribute capture is stubbed.
    pub const fn for_build(stubbed: bool) -> Self {
        if stubbed {
            Self {
                available: false,
                reason: Some(Self::NOT_ENABLED),
            }
        } else {
            Self {
                available: true,
                reason: None,
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct InterfaceSelection {
    pub providers: Vec<SelectionProvider>,
    pub standard_exports: Vec<StandardExport>,
    pub inventory_surfaces: Vec<SelectionSurface>,
    pub tuples: Vec<SelectionTuple>,
    pub selection_truncated: bool,
}
impl InterfaceSelection {
    pub(crate) fn mark_descendant_gap(&mut self) {
        for provider in &mut self.providers {
            provider.coverage = match provider.coverage {
                "observed" => "observed_uncovered",
                "absent_covered" => "absent_uncovered",
                coverage => coverage,
            };
        }
    }
    /// Every selection fact that bounds what was observed: nothing
    /// truncated, every provider covered, every standard export resolved,
    /// and no successful selection of a table the inventory does not hold.
    pub(super) fn observation_complete(&self) -> bool {
        !self.selection_truncated
            && self
                .providers
                .iter()
                .all(|provider| matches!(provider.coverage, "observed" | "absent_covered"))
            && self.standard_exports.iter().all(|export| {
                matches!(
                    export.status,
                    "present" | "legacy_absent" | "required_absent"
                )
            })
            && self.tuples.iter().all(|tuple| {
                !(tuple.rv == 0
                    && tuple.result.is_some()
                    && tuple.inventory_matches.is_empty()
                    && tuple.authority == SelectionAuthority::None)
            })
    }
    /// `observation_complete` with the proven module-only carve: in
    /// module-only mode an unresolved standard export forgives exactly
    /// when its module record is pure-prearm (`sources == ["prearm"]`)
    /// and carries no filed unproven-coverage gap — no scan ran to
    /// resolve it, the same shape as the uncorroborated carve. Every
    /// other selection fact still gates.
    pub(super) fn observation_complete_for(&self, discovery: &DiscoveryEvidence) -> bool {
        if self.observation_complete() {
            return true;
        }
        if discovery.discovery_mode.as_deref() != Some("module-only") {
            return false;
        }
        let proven_pure_prearm = |index: u32| {
            discovery.modules.get(index as usize).is_some_and(|record| {
                record.sources == ["prearm"]
                    && !discovery.modules_skipped.iter().any(|skip| {
                        skip.name == record.path
                        && skip.reason
                            == crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON
                    })
            })
        };
        !self.selection_truncated
            && self
                .providers
                .iter()
                .all(|provider| matches!(provider.coverage, "observed" | "absent_covered"))
            && self.standard_exports.iter().all(|export| {
                matches!(
                    export.status,
                    "present" | "legacy_absent" | "required_absent"
                ) || proven_pure_prearm(export.module)
            })
            && self.tuples.iter().all(|tuple| {
                !(tuple.rv == 0
                    && tuple.result.is_some()
                    && tuple.inventory_matches.is_empty()
                    && tuple.authority == SelectionAuthority::None)
            })
    }
    /// A selection-only table was counted without inventory authority: its
    /// counts are exact, its semantic attribution is withheld.
    pub(super) fn has_count_only_authority(&self) -> bool {
        self.tuples
            .iter()
            .any(|tuple| tuple.authority == SelectionAuthority::SelectionCountOnly)
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SelectionProvider {
    pub module: u32,
    pub coverage: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StandardExport {
    pub module: u32,
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SelectionSurface {
    pub module: u32,
    pub ordinal: u16,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SelectionMatch {
    pub surface: u16,
    pub name_agrees: bool,
    pub version_agrees: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SelectionTuple {
    pub module: u32,
    pub request: SelectionRequest,
    pub rv: u64,
    /// Result `flags` publish only as a finite class (see
    /// [`selection_result_flags_class`]); request flags are a scalar argument.
    #[serde(serialize_with = "serialize_selection_result")]
    pub result: Option<SelectionRequest>,
    pub table_match: bool,
    pub inventory_matches: Vec<SelectionMatch>,
    pub authority: SelectionAuthority,
    pub count: u64,
}
/// The finite class of a returned interface flags word: `zero`,
/// `fork_safe` (exactly `CKF_INTERFACE_FORK_SAFE`), or `other`. The kernel
/// already reduces live results to this domain; the class is applied again
/// here so no path (live, offline helper, stale object) publishes the word.
pub fn selection_result_flags_class(flags: u64) -> &'static str {
    match flags {
        0 => "zero",
        cryptoki_sys::CKF_INTERFACE_FORK_SAFE => "fork_safe",
        _ => "other",
    }
}
pub(super) fn serialize_selection_result<S: serde::Serializer>(
    result: &Option<SelectionRequest>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct PublishedResult {
        name: p11scope_manifest::manifest::SelectionNameClass,
        version: p11scope_manifest::manifest::SelectionVersionClass,
        flags: &'static str,
    }
    result
        .as_ref()
        .map(|result| PublishedResult {
            name: result.name,
            version: result.version,
            flags: selection_result_flags_class(result.flags),
        })
        .serialize(serializer)
}
/// What discovery learned, carried into evidence (spec §4.8). Flattened into
/// `evidence`, so a consumer reads `evidence.authority`, `evidence.discovery[]`
/// and the counters as siblings of every other evidence field.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DiscoveryEvidence {
    /// How the objects behind every probe were authorized. `"hash-pinned"` is
    /// the only value this slice emits: pinned by fd, hashed once with SHA-256,
    /// and re-checked by `fstat` `(ino, size, ctime)` during the capture.
    pub authority: &'static str,
    #[serde(rename = "discovery")]
    pub modules: Vec<DiscoveredModule>,
    /// Manifests whose recorded targets differ from the ones the scan decoded
    /// in the same object; the union is attached (spec §4.12).
    #[serde(rename = "discovery_conflicts")]
    pub conflicts: u64,
    /// Manifest modules nothing corroborated: not mapped in scope, the scan
    /// could not run, or the scan decoded no table in them.
    #[serde(rename = "discovery_uncorroborated")]
    pub uncorroborated: u64,
    /// Heuristic tables decoded but not admitted: past the per-object
    /// evidence-ordered cap or past the remaining global budget. Informational
    /// — spilling lookalikes is correct admission, not a coverage gap — so it
    /// does not affect `completeness` on its own. Capture-lifetime evidence:
    /// the high-water mark across publications, so a spill a later live merge
    /// resolves stays reported (the plan's own counter is the current-state
    /// one that resolves).
    #[serde(rename = "discovery_uncorroborated_candidates")]
    pub uncorroborated_candidates: u64,
    /// Attach slots two modules both publish: counted, never attributed.
    pub module_ambiguous: u64,
    /// Modules the slot ceiling cut short, one record per module. A module
    /// new to the capture, or an attached one whose sources list none of its
    /// endpoints any more, is refused whole, never attached in part; one
    /// already attached whose growth did not fit keeps its endpoints and is
    /// listed as partially covered, its reason opening with `admitted module
    /// needs` (G-03) and stating the largest omission the capture saw for it,
    /// a lower bound that a later whole refusal supersedes.
    pub modules_skipped: Vec<SkippedOut>,
    /// Optional-manifest objects ignored only because one exact scan-opened
    /// replacement table covered every dropped claim. Numeric manifest/object
    /// ordinals and replacement identity are bounded and path/PID-free.
    pub manifest_object_fallbacks: Vec<ManifestObjectFallback>,
    /// `Some("ptrace")` when the memory scan could not run.
    pub scan_unavailable: Option<String>,
    pub scan_ms: u64,
    /// Discovery mode: `"module-only"` when the capture pinned exactly
    /// the operator-listed provider files and ran no process scan.
    /// Absent (never null) for ordinary scanning captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_mode: Option<String>,
    /// Files skipped by `--exclude-module`, one record per distinct file
    /// (device + inode) with the number of in-scope processes that mapped
    /// it. A declared operator choice, never a loss: excluded files get no
    /// probes and use no slots, and the rest of the capture can still be
    /// `exact`. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_modules: Vec<ExcludedOut>,
    /// `--exclude-module` inputs that matched no mapped file. Omitted when
    /// empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmatched_excludes: Vec<String>,
    /// Modules the operator declared as forwarding layers with
    /// `--forwarding-module`, matched to mapped files at evidence assembly.
    /// Renderer metadata like `admission_class`: absent from the schema;
    /// the JSON layer split travels in `functions[]` and `layer_totals`.
    #[serde(skip)]
    pub forwarding_declared: Vec<ModuleId>,
    /// `--forwarding-module` inputs that matched no mapped file, in
    /// operator order. Omitted when empty. A declared input that matched
    /// nothing must never silently do nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmatched_forwarding: Vec<String>,
    /// `--module` inputs that matched no mapped file, in operator
    /// order. Omitted when empty. Like `unmatched_forwarding`: a
    /// narrowing input that matched nothing must never print as a
    /// silent empty capture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmatched_modules: Vec<String>,
    /// 6.14 Option A exit-time mapping split, `None` unless extensive
    /// mode armed. Serde-skipped carrier: the profile lane and the
    /// terminal trace `EVIDENCE` hoist it to the top-level
    /// `gap_exit_mappings` key in `versioned_evidence`; the metrics
    /// lane hoists the hint splits but this split never arms there
    /// (no instance hooks), so the key stays absent. Stamped from
    /// live engine state on every `capture_facts()`.
    #[serde(skip)]
    pub gap_exit_mappings: Option<GapExitMappings>,
    /// Host-sized Detailed attach-slot ceiling, present only when the
    /// host-scaled STATS budget trimmed the compiled ceiling. Absent,
    /// never null, when the default loaded unchanged. Stamped from
    /// live engine state on every `capture_facts()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_sizing: Option<crate::capacity::SlotSizing>,
    /// Deep-scan selection over the cap (view-collapse fix1): the
    /// initial discovery pass's counted gap. `None` under the cap, so
    /// under-cap documents are byte-identical. Counts only, no
    /// identities: user processes seen (kernel threads excluded),
    /// deep-scanned views retained, unselected processes sharing an
    /// examined shape, and the configured scan cap. Stamped from live
    /// engine state on every `capture_facts()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_scan_selection: Option<DeepScanSelection>,
}
/// Deep-scan selection counts over the cap: what the initial pass
/// examined and what it left to same-shape sharing. All four are
/// counts from the already-observed sweep, never new reads.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct DeepScanSelection {
    /// User processes in scope at discovery (kernel threads excluded).
    pub processes: u64,
    /// Processes deep-scanned (retained views).
    pub deep_scanned: u64,
    /// Unselected processes sharing an examined same-shape view.
    pub shape_covered: u64,
    /// Configured deep-scan cap (`--max-scan-pids`, default 1024).
    pub scan_cap: u64,
}
/// 6.14 Option A exit-time split of the novel unmatched-exit
/// subpopulation: leaders for which the kernel recorded a localized
/// mapping of a watched provider file at some point while watched
/// (`mapped`; the cells persist across unmap and exec, so this never
/// means the file was still mapped at the exit instant) vs every
/// other shape (`unknown`). Nominally `pub` for the
/// `DiscoveryEvidence` carrier; only the two counts render.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GapExitMappings {
    pub mapped: u64,
    pub unknown: u64,
}
/// One `--exclude-module` hit for the report: the file's target-view path,
/// its fstat identity, and how many in-scope processes mapped it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExcludedOut {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub processes: usize,
}
/// Aggregate per-(pid, file) exclusion records into per-file report rows
/// plus the inputs that matched nothing. Files group by (device, inode);
/// processes counts distinct pids; rows sort by path for stable output.
/// Unmatched inputs keep operator order.
pub(crate) fn aggregate_excluded(
    records: &[ExcludedRecord],
    excludes: &[std::path::PathBuf],
) -> (Vec<ExcludedOut>, Vec<String>) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut by_file: BTreeMap<(u64, u64), (String, BTreeSet<u32>)> = BTreeMap::new();
    let mut matched: BTreeSet<&std::path::PathBuf> = BTreeSet::new();
    for record in records {
        matched.insert(&record.via);
        by_file
            .entry((record.dev, record.ino))
            .and_modify(|(_, pids)| {
                pids.insert(record.pid);
            })
            .or_insert_with(|| {
                let mut pids = BTreeSet::new();
                pids.insert(record.pid);
                (record.path.clone(), pids)
            });
    }
    let mut excluded: Vec<ExcludedOut> = by_file
        .into_iter()
        .map(|((dev, ino), (path, pids))| ExcludedOut {
            path,
            dev,
            ino,
            processes: pids.len(),
        })
        .collect();
    excluded.sort_by(|a, b| a.path.cmp(&b.path));
    let unmatched: Vec<String> = excludes
        .iter()
        .filter(|input| !matched.contains(*input))
        .map(|input| input.display().to_string())
        .collect();
    (excluded, unmatched)
}
/// Match `--forwarding-module` inputs against mapped modules at evidence
/// assembly. Each module is `(id, path, dev, ino)` with `dev` as
/// `(major, minor)`; `dev` is carried for shape stability and never
/// compared. A full path (contains `/`) matches the discovered
/// target-view path, corroborated by inode — fail closed, so an input
/// that no longer resolves matches nothing; a bare name matches every
/// file with that basename. Returns matched module ids (deduped, in
/// module order) plus the inputs that matched nothing. Bare names never
/// match by ELF soname here — the scan-time exclusion matcher owns
/// that; an unmatched soname is reported, not guessed. Generic over the
/// module-id type: the render lane keys by [`ModuleId`](crate::plan::ModuleId),
/// inventory by the caller registry's own id.
pub(crate) fn match_forwarding_inputs<Id: Copy + Ord>(
    declared: &[std::path::PathBuf],
    modules: &[(Id, String, (u64, u64), u64)],
) -> (Vec<Id>, Vec<String>) {
    match_forwarding_inputs_counted(declared, modules, || false)
        .expect("a never-abort scan always completes")
}
/// [`match_forwarding_inputs`] with pacing for fold planning: every
/// declaration costs one unit, every filesystem stat one I/O unit
/// and every module comparison one scan unit through `unit`, and a
/// true return aborts with `None` (the caller retries next pass).
/// With no declarations the match is empty without scanning.
pub(crate) fn match_forwarding_inputs_counted<Id: Copy + Ord>(
    declared: &[std::path::PathBuf],
    modules: &[(Id, String, (u64, u64), u64)],
    mut unit: impl FnMut() -> bool,
) -> Option<(Vec<Id>, Vec<String>)> {
    use std::collections::BTreeSet;
    use std::os::unix::ffi::OsStrExt as _;
    if declared.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    let mut matched: BTreeSet<Id> = BTreeSet::new();
    let mut unmatched: Vec<String> = Vec::new();
    for input in declared {
        // Every declaration costs a planning unit — even a bare name
        // against an empty module table, whose conversion and
        // bookkeeping would otherwise run without a stop check.
        if unit() {
            return None;
        }
        let text = input.as_os_str().as_bytes();
        let is_path = text.contains(&b'/');
        let mut hit = false;
        // A full path matches the discovered target-view path (mirroring
        // the scan-time --module hint gate, whose verbatim path match is
        // sufficient even for an unopenable hint), corroborated by inode,
        // and fails closed: a deletion or rotation between startup
        // validation and report time breaks the inode link and leaves the
        // declaration unmatched (named, never applied to the new file).
        // Device numbers are never compared: the module side renders a
        // maps/mountinfo device while the input side is an observer
        // fstat, and the two disagree for the same file (btrfs host:
        // st_dev 37 vs mount 0:35).
        let inode = if is_path {
            let stat = std::fs::metadata(input).ok().map(|meta| {
                use std::os::unix::fs::MetadataExt as _;
                meta.ino()
            });
            if unit() {
                return None;
            }
            stat
        } else {
            None
        };
        let input_string = input.display().to_string();
        for (id, path, _dev, ino) in modules {
            let same = if is_path {
                crate::discovery::identity::target_paths_equal(&input_string, path)
                    && inode.is_some_and(|file_ino| *ino == file_ino)
            } else {
                std::path::Path::new(path)
                    .file_name()
                    .is_some_and(|base| base == input.as_os_str())
            };
            if same {
                matched.insert(*id);
                hit = true;
            }
            if unit() {
                return None;
            }
        }
        if !hit {
            unmatched.push(input_string);
        }
    }
    let mut ordered: Vec<Id> = Vec::new();
    for (id, _, _, _) in modules {
        if matched.contains(id) {
            ordered.push(*id);
        }
        if unit() {
            return None;
        }
    }
    ordered.dedup();
    Some((ordered, unmatched))
}
/// Match `--module` inputs against discovered modules at evidence
/// assembly, mirroring the scan-time narrowing: a verbatim target-view
/// path match counts even when the observer cannot open the input (the
/// container case — `--module`, unlike `--forwarding-module`, takes no
/// startup existence check), and an observer-inode match covers aliases
/// (versioned `.so` links resolve to the same file). Either leg alone
/// suffices, exactly as the narrowing admits by path or inode; a rotated
/// same-spelling file still matched (rotation is an identity concern,
/// not a match concern). A module the scan published with the kernel's
/// ` (deleted)` suffix (a replaced file's still-mapped copy, admitted
/// by the narrowing's deleted leg) matches its hint too: the suffix
/// strips on the module side only, like
/// `stripped_deleted_hint_matches`. Returns the inputs that matched
/// nothing, in operator order. Modules share
/// [`match_forwarding_inputs`]'s key shape `(id, path, dev, ino)`; ids
/// and devices are never compared.
pub(crate) fn match_module_inputs<Id>(
    hints: &[std::path::PathBuf],
    modules: &[(Id, String, (u64, u64), u64)],
) -> Vec<String> {
    const DELETED_SUFFIX: &str = " (deleted)";
    let mut unmatched: Vec<String> = Vec::new();
    for input in hints {
        let input_string = input.display().to_string();
        let inode = std::fs::metadata(input).ok().map(|meta| {
            use std::os::unix::fs::MetadataExt as _;
            meta.ino()
        });
        let hit = modules.iter().any(|(_, path, _, ino)| {
            let stripped = path.strip_suffix(DELETED_SUFFIX).unwrap_or(path);
            crate::discovery::identity::target_paths_equal(&input_string, path)
                || crate::discovery::identity::target_paths_equal(&input_string, stripped)
                || inode.is_some_and(|file_ino| *ino == file_ino)
        });
        if !hit {
            unmatched.push(input_string);
        }
    }
    unmatched
}
impl Default for DiscoveryEvidence {
    fn default() -> Self {
        Self {
            authority: "hash-pinned",
            modules: Vec::new(),
            conflicts: 0,
            uncorroborated: 0,
            uncorroborated_candidates: 0,
            module_ambiguous: 0,
            modules_skipped: Vec::new(),
            manifest_object_fallbacks: Vec::new(),
            scan_unavailable: None,
            scan_ms: 0,
            discovery_mode: None,
            excluded_modules: Vec::new(),
            unmatched_excludes: Vec::new(),
            forwarding_declared: Vec::new(),
            unmatched_forwarding: Vec::new(),
            unmatched_modules: Vec::new(),
            gap_exit_mappings: None,
            slot_sizing: None,
            deep_scan_selection: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManifestObjectFallback {
    pub manifest: u32,
    pub object: u32,
    pub reason: &'static str,
    pub replacement: ManifestReplacement,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManifestReplacement {
    pub dev: (u64, u64),
    pub ino: u64,
    pub sha256: String,
}
/// One object this capture pinned. `path` is the pathname the source that found
/// it saw: for anything the memory scan found that is a path in the **target's**
/// mount namespace, which the observer may be unable to open and which may name
/// a different file — or none — on the host. The identity is `{dev, ino, sha256}`;
/// the path is a label.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ObjectSummary {
    pub dev: (u64, u64),
    pub ino: u64,
    /// `None` when nothing pinned this object, so no digest was ever taken —
    /// an absence, never an empty digest.
    pub sha256: Option<String>,
    pub path: String,
    pub build_id: Option<String>,
    /// `"mountinfo"` when the whole `{dev, ino}` was comparable against the
    /// mapping, `"stat"` when only the inode was, `"unpinned"` when this
    /// capture never pinned the object and compared nothing.
    pub identity_source: &'static str,
    /// Why `identity_source` is `"stat"` rather than `"mountinfo"`.
    pub note: Option<String>,
    /// Exact canonical ownership: `scan`, `manifest`, or both.
    pub sources: Vec<&'static str>,
}
/// Pre-arm watch state for one `--prearm-module` object (packet 6.13, merged
/// D1 contract R2-D1-4). Finite vocabulary, serialized snake_case; stdout and
/// docs say "armed (not yet mapped)" once armed, never "watched/observed"
/// for `pinned_unarmed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrearmWatchState {
    /// Pinned; required links, scope or feed not yet ready. A pin is custody,
    /// never coverage: absence of a mapping proves nothing about links.
    PinnedUnarmed,
    /// Links installed on the whole declared endpoint set; mapping not
    /// required. Partial attachment stays unarmed for the declared set.
    Armed,
    /// Armed, plus clean observation health and no observed use over the
    /// stated interval — over the declared proved set only.
    ArmedIdle,
    /// No proved offset, or attach/scope failure: arming is impossible.
    Unavailable,
    /// The watch ended; `until_ns`/`ended_by` say when and why.
    Ended,
}
/// Why a pre-arm watch ended (R2-D1-7). Set only when the end actually
/// happened — never a static policy datum — and set exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrearmWatchEnd {
    /// The unarmed wait discharged: the declared set fully attached, but no
    /// armed interval is claimable (the arm instant is unknown).
    Attached,
    /// The capture scope ended; the watch is cancelled with it.
    ScopeEnd,
    /// The operator stopped the capture.
    Stop,
    /// The retained object changed under its pin (see `changed`).
    ObjectChanged,
    /// Observation health regressed; the clean claim truncates at its last
    /// proven-clean bound.
    HealthLoss,
    /// Scope membership went uncertain; same truncation as health loss.
    ScopeUncertain,
}
/// The uncertainty bracket of a retained-object change (R2-D1-8,
/// `pinned_object_changed` in prose): the change landed after `last_ok_ns`
/// and at or before `detected_ns`. A bracket, never a point instant, from
/// per-object held-fd `(ino, size, ctime)` checks — never retargeted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PrearmObjectChange {
    pub last_ok_ns: u64,
    pub detected_ns: u64,
    pub previous_ino: u64,
}
/// The pre-arm watch interval on one discovery module record (R2-D1-4/5/7/8).
/// Discovery emits only this; `attached_at_ns`/`unobserved_windows` merge
/// later from real attach stamps at evidence assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PrearmWatch {
    /// The arm instant (declared set's links ready), `CLOCK_MONOTONIC`.
    /// Always emitted: null until armed. Never pin time.
    pub since_ns: Option<u64>,
    pub state: PrearmWatchState,
    /// Coverage-claim end, set exactly once at the first of scope end, stop,
    /// or truncation. No probe for this module attaches after it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_by: Option<PrearmWatchEnd>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<PrearmObjectChange>,
}
/// Why one interval went unobserved (R2-D1-5). Finite; every window carries
/// conservative outer bounds, never a missed-call estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnobservedReason {
    /// Before this module's probes attached: `[scope_start_ns, attached_at_ns]`.
    PreAttach,
    /// Generic provider discovered after scope start (outer bound starts at
    /// scope start: it may have existed and been called before discovery).
    LateDiscovery,
    /// Mapped but unattached endpoints outside the declared set.
    MappedUnattached,
    /// Observation health regressed over the tail interval.
    HealthLoss,
    /// Scope membership was uncertain over the tail interval.
    ScopeUncertain,
    /// Live counting cover was retired over the interval (a mid-capture
    /// global retirement detached attached counting probes with no
    /// same-apply reattach): calls in it were not observed. The paired
    /// `coverage_retired_slots` count names how many live slots went
    /// down; the window itself never estimates missed calls.
    CoverageRetired,
}
/// One explicitly unobserved interval on a discovery module record. Key
/// presence never proves exactness; only an explicitly empty list with an
/// R2-D1-6 proof behind it reads as exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnobservedWindow {
    pub start_ns: u64,
    pub end_ns: u64,
    pub reason: UnobservedReason,
}

/// Which side of a witness-proven copy-up pair a module row describes.
/// Absent (`None`) is the ordinary case: the row describes the mapped
/// file itself. Finite vocabulary, serialized snake_case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleLayer {
    /// The lower file's row: the merge path, the shared merge-view
    /// key, the lower file's own digest, and the stale-mapping calls.
    /// JSON `"layer": "pre_copy_up"`.
    PreCopyUp,
}

/// One endpoint's first attach (`evidence.discovery[].first_attach_points`):
/// the instant just before the endpoint's own first native attach call
/// (its return side; the attach batch's start when that round has no
/// usable clock; `null` when no clock could be read) and its completion
/// stamp, `CLOCK_MONOTONIC`, kept across replaced probes: the earliest
/// stamp at the endpoint's file offset over the declared endpoints plus
/// every plan slot of the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FirstAttachPoint {
    pub file_offset: u64,
    pub began_ns: Option<u64>,
    pub attached_ns: u64,
}

/// Who first loaded a learned provider file: the drain's reuse-immune
/// `/proc/<loader>/exe` read at first sight, or the finite reason it
/// could not be read, plus how many distinct loader processes were
/// observed opening the file before it staged. Exactly one of `exe` /
/// `exe_unknown_reason` is non-null. Learned modules only; absent on
/// the wire for every ordinary module. No PID number is carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirstLoadedBy {
    /// Loading program's executable path, lossy UTF-8 from the exe link.
    pub exe: Option<String>,
    /// Finite reason when `exe` is `None`, else `None`.
    pub exe_unknown_reason: Option<&'static str>,
    /// Distinct loader processes observed opening this file before it
    /// was staged for attach (saturating). Loads between staging and
    /// attach are covered by the unobserved window, not this count;
    /// the count is not a bound on missed calls.
    pub pre_attach_loads: u64,
}

/// One module discovery found, with everything known about how it was found.
/// Same path caveat as `ObjectSummary`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DiscoveredModule {
    /// Capture-local stable ownership ID. It is renderer metadata only and is
    /// deliberately absent from the public report schema.
    #[serde(skip)]
    pub id: ModuleId,
    /// The deciding admission class label, renderer metadata like `id`:
    /// `closure_array` marks a forwarding-layer candidate even when it was
    /// admitted whole with no gap (counter/broad policies); the split
    /// additionally needs an active attributed row and no refused backend.
    /// Absent from the schema; the JSON layer split travels in `functions[]`
    /// and `layer_totals` instead.
    #[serde(skip)]
    pub admission_class: Option<&'static str>,
    pub dev: (u64, u64),
    pub ino: u64,
    /// `None` when nothing pinned the module object itself.
    pub sha256: Option<String>,
    pub path: String,
    pub build_id: Option<String>,
    /// `Some` only for the witness-proven pre-copy-up lower file's row;
    /// absent on the wire for every ordinary module.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<ModuleLayer>,
    /// Every object this module's **planned slots** attach into — a forwarded
    /// entry lands in a dependency, not in the module that published it. An
    /// entry that never became a slot is in `skipped`, not here.
    pub objects: Vec<ObjectSummary>,
    /// `"scan"`, `"manifest"`, `"prearm"`, or a `+`-joined combination.
    pub sources: Vec<&'static str>,
    /// A second source described the same targets (spec §4.12).
    pub corroborated: bool,
    /// Which §4.12 outcome each source pairing produced, so an agreement and a
    /// conflict are never indistinguishable in the record. One entry per
    /// `--manifest` that named this object, so two manifests naming one object
    /// show both outcomes rather than the first hiding the second:
    /// `single_source` (nothing to corroborate against), `agreed`, `conflict`
    /// (both sources decoded targets and they differ), `scan_empty` (the scan
    /// pinned this object but decoded no table in it — the documented use of
    /// `--manifest`), `uncorroborated` (not mapped in scope, or no scan),
    /// `identity_mismatch` (a manifest naming this object was ignored: the
    /// mapped bytes are not the ones it records).
    pub corroboration: Vec<&'static str>,
    pub tables: Vec<TableSummary>,
    /// How many interfaces were seen — the most any one source saw, never the
    /// sum across sources. Never their names: those are bytes read out of the
    /// target and stay in `inspect` (spec §4.3, allowlist v1).
    pub interfaces: usize,
    /// This module's own unattachable entries, and why.
    pub skipped: Vec<SkippedOut>,
    /// Pre-arm watch interval (packet 6.13). `None` — and absent on the wire —
    /// for every module no `--prearm-module` named. Discovery emits only this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch: Option<PrearmWatch>,
    /// Per-module attach instant, `CLOCK_MONOTONIC`, merged at evidence
    /// assembly from real attach-complete stamps (never the once-only session
    /// stamp). Triple-state: absent before assembly, null when assembled
    /// with nothing attached, otherwise the max over the declared set's
    /// real stamps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attached_at_ns: Option<Option<u64>>,
    /// Explicit unobserved intervals, merged at evidence assembly. Absent
    /// means undisclosed (never-mapped pre-arm, unattached modules); an
    /// explicitly empty list reads as exact only with an R2-D1-6 proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unobserved_windows: Option<Vec<UnobservedWindow>>,
    /// Mid-capture retires of this module folded into its last
    /// `coverage_retired` window past the per-module window cap, merged at
    /// evidence assembly. Present (0 when nothing folded) exactly when the
    /// module has a counting-coverage retire window; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_retired_folded: Option<u64>,
    /// First complete attach instant, `CLOCK_MONOTONIC`, merged at evidence
    /// assembly: for each endpoint (the declared set under a watch, else
    /// every attach point of the module) the earliest real stamp over
    /// every slot the plan ever held for it, then the maximum over the
    /// endpoints. `attached_at_ns` reads the current slots, so a probe
    /// replaced mid-capture moves it later; this instant stays at the
    /// first attach. Calls after it are observed unless another disclosed
    /// window says otherwise, with one known exception: a mid-capture probe
    /// replacement can miss calls in its detach-reattach interval, which is
    /// not yet disclosed as a window (at most a `physical static probe gap`
    /// row, without times). Absent when any endpoint never attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_attached_at_ns: Option<u64>,
    /// The first attach of each endpoint that ever attached, by file
    /// offset: no call that entered before `began_ns` can be counted and
    /// every call that entered after `attached_ns` is counted unless a
    /// disclosed window says otherwise (or a later probe replacement's
    /// detach-reattach interval, not yet disclosed as a window, missed it).
    /// Absent when no endpoint attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_attach_points: Option<Vec<FirstAttachPoint>>,
    /// Who first loaded this file, learned modules only. `None` — and
    /// absent on the wire — for every module no learn event staged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_loaded_by: Option<FirstLoadedBy>,
}

/// One ring's cross-check account: the kernel's submitted (`produced`)
/// and refused (`dropped`) totals against userspace's drained (`consumed`)
/// total and the queued remainder. `still_queued`/`unexplained` are absent
/// exactly when the remainder is structurally unknowable (a live EVENTS
/// ring); a measured nonzero `unexplained` is loss the reserve-failure
/// counter never saw, reported as a named gap.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RingAccountEvidence {
    pub produced: u64,
    pub consumed: u64,
    pub dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub still_queued: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unexplained: Option<u64>,
}

/// Both rings' cross-check accounts. A ring is absent when it has no
/// counters in this build or mode (EVENTS under inventory or metrics,
/// which never drain it): unknown, never zero.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RingAccountingEvidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery: Option<RingAccountEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<RingAccountEvidence>,
}
impl RingAccountingEvidence {
    /// No ring has counters: the unknown account, for modes that drain
    /// no ring.
    pub fn unknown() -> Self {
        Self {
            discovery: None,
            events: None,
        }
    }

    /// Computes both rings' accounts from the facts' raw readings. The
    /// EVENTS reserve-failure total rides kernel evidence (the engine
    /// never sees that map), so the caller merges it here; every other
    /// input comes from the facts.
    pub(crate) fn from_readings(
        readings: &crate::ring_accounting::RingReadings,
        events_dropped: u64,
    ) -> Self {
        let mut readings = *readings;
        readings.events.dropped = events_dropped;
        let accounts = readings.accounts();
        let convert = |account: crate::ring_accounting::RingAccount| RingAccountEvidence {
            produced: account.produced,
            consumed: account.consumed,
            dropped: account.dropped,
            still_queued: account.still_queued,
            unexplained: account.unexplained,
        };
        Self {
            discovery: accounts.discovery.map(convert),
            events: accounts.events.map(convert),
        }
    }
}

/// Counts behind the "process exited during its memory re-scan" skip:
/// proven-exited processes whose failed re-scan owes a record, their
/// captured PKCS#11 calls (`None` when any one count is unknown), and a
/// bounded per-process list (pid order) with its overflow count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitRescanEvidence {
    pub processes: u64,
    pub calls: Option<u64>,
    pub list: Vec<ExitRescanEntry>,
    pub list_dropped: u64,
}
impl Default for ExitRescanEvidence {
    fn default() -> Self {
        Self {
            processes: 0,
            calls: Some(0),
            list: Vec::new(),
            list_dropped: 0,
        }
    }
}

/// One process of [`ExitRescanEvidence::list`]: pid and `/proc` start
/// time from the view's admission pin; an executable path only when one
/// was sampled at a memory scan start while the group was live — never
/// read from the exiting process, and never `comm` or a command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitRescanEntry {
    pub pid: u32,
    /// Clock ticks since boot, `null` when unreadable at admission.
    pub start_time: Option<u64>,
    /// The executable path sampled at a live scan start, or `null`.
    pub executable: Option<String>,
    /// Why `executable` is `null`; absent when it is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_unknown: Option<&'static str>,
    /// Captured PKCS#11 calls, `null` when the count is unknown.
    pub calls: Option<u64>,
    /// A provider mapping the process held had no attached table, its
    /// listing was incomplete, or it may have mapped one after its scan:
    /// `calls` may undercount.
    pub unscanned_mapping: bool,
}

/// Most entries `exit_rescan_list` publishes; the rest are counted in
/// `exit_rescan_list_dropped`.
pub(crate) const EXIT_RESCAN_LIST_LIMIT: usize = 16;
/// Default-text entries before "+N more" (`-v` shows every entry).
pub(super) const EXIT_RESCAN_CONCISE_LIMIT: usize = 3;
/// `executable_unknown`: the view never sampled its executable while
/// the group was live (its first scan already found it in its final exit).
pub(crate) const EXIT_RESCAN_EXECUTABLE_NOT_RETAINED: &str = "not_retained";
/// `executable_unknown`: every sample of `/proc/<pid>/exe` while the
/// group was live failed or lost its generation.
pub(crate) const EXIT_RESCAN_EXECUTABLE_UNREADABLE: &str = "unreadable";
/// The public reason of an exit-rescan record.
pub(crate) const EXIT_RESCAN_PUBLIC_REASON: &str = "process exited during its memory re-scan";
/// The public reason of a held process never proven exited by capture
/// end: it keeps the capture-wide memory latch, named.
pub(crate) const EXIT_RESCAN_UNPROVEN_PUBLIC_REASON: &str = "exit not proven at capture end";

/// Inserts the exit-rescan counts into an evidence object, only when a
/// record is owed (absent otherwise, so documents without one keep their
/// exact key set).
pub(super) fn insert_exit_rescan_counts(
    object: &mut serde_json::Map<String, serde_json::Value>,
    ev: &Evidence,
) {
    if ev.exit_rescans.processes == 0 {
        return;
    }
    object.insert(
        "exit_rescan_processes".into(),
        ev.exit_rescans.processes.into(),
    );
    object.insert(
        "exit_rescan_calls".into(),
        ev.exit_rescans
            .calls
            .map_or(serde_json::Value::Null, Into::into),
    );
    object.insert(
        "exit_rescan_list".into(),
        serde_json::to_value(&ev.exit_rescans.list).expect("exit-rescan list serializes"),
    );
    object.insert(
        "exit_rescan_list_dropped".into(),
        ev.exit_rescans.list_dropped.into(),
    );
}

/// One text line per listed process: `pid N (executable): K captured
/// calls`, the executable as its basename when known.
pub(super) fn exit_rescan_entry_line(entry: &ExitRescanEntry) -> String {
    let executable = entry
        .executable
        .as_deref()
        .map(|path| {
            std::path::Path::new(path).file_name().map_or_else(
                || path.to_string(),
                |name| name.to_string_lossy().into_owned(),
            )
        })
        .unwrap_or_else(|| "executable unknown".to_string());
    let calls = entry.calls.map_or_else(
        || "captured calls unknown".to_string(),
        |calls| format!("{calls} captured call{}", if calls == 1 { "" } else { "s" }),
    );
    let unscanned = if entry.unscanned_mapping {
        "; a provider mapping was not scanned"
    } else {
        ""
    };
    format!(
        "pid {} ({}): {calls}{unscanned}",
        entry.pid,
        escape_controls(&executable)
    )
}
pub(super) const DISCOVERY_SUBJECT: &str = "discovery subject";
/// Run-tree scope gaps file under this subject with finite reasons
/// (schema v3): the survivor count rides in
/// `evidence.run_tree_handed_back`, never in the reason.
/// Counting-coverage retirements file under this subject with one finite
/// reason (schema v3): the affected-slot count rides in
/// `evidence.coverage_retired_slots`, the interval in the record's
/// `coverage_retired` unobserved window, never in the reason.
pub(crate) const COVERAGE_RETIRED_SUBJECT: &str = "counting coverage";
pub(crate) const COVERAGE_RETIRED_REASON: &str =
    "counting probes were retired mid-capture; calls in the retire window were not observed";
