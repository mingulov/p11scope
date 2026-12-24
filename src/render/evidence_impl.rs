//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render.rs
//!
//! Verdict and gap-class methods on the evidence document. Lives outside the parent ratchet row; included via `mod`.

use super::{
    Evidence, GapClass, GapClasses, NULL_POINTER_REASON, StopQuiescence, VERDICT_ATTRIBUTION_ONLY,
    VERDICT_CLEAN_BUT_UNPROVEN, VERDICT_CLEAN_PROVEN, VERDICT_CONCRETE_GAP, ring_unexplained,
};

impl Evidence {
    /// Rows that counted something without a proven provider file.
    pub(super) fn counted_unresolved_slots(&self) -> usize {
        self.module_unresolved_counted_slots
            .unwrap_or(self.module_unresolved_slots)
    }

    /// COMPLETE only when nothing was lost: every planned probe attached,
    /// nothing was skipped, no aliasing ambiguity, no call left in flight,
    /// every surface was fully walked with a successful acquisition, no
    /// vendor interfaces were left undecoded, (profile mode) the ring
    /// buffer neither dropped nor emitted a malformed record, no template
    /// was truncated, no mechanism's parameter decode failed on every
    /// single observed call, and no pinned provider object changed.
    ///
    /// Discovery gates it too, and three of those conditions are the ones a
    /// gap-counting verdict gets wrong on its own: a capture that discovered no
    /// module, one that discovered a module but planned no slot in it (every
    /// ptrace-refused capture: `ScanOutcome::Unavailable` still names the
    /// objects, with no tables), and one whose scan could not read a target at
    /// all. Each has nothing to fail — no attach was attempted, no entry was
    /// skipped — and would otherwise report COMPLETE having observed nothing.
    /// `scan_unavailable` is only transitively covered by `slots` for `--pid`;
    /// a cgroup with one readable and one unreadable process needs its own.
    pub fn verdict(&mut self) {
        self.verdict_with_selection(true);
    }
    pub(crate) fn verdict_with_selection(&mut self, include_selection: bool) {
        let classes = self.gap_classes(include_selection);
        let clean = classes.observation.causes.is_empty()
            && classes.attribution.causes.is_empty()
            && classes.semantics.causes.is_empty();
        self.completeness = if clean { "COMPLETE" } else { "PARTIAL" };
        self.verdict_detail =
            if !classes.observation.causes.is_empty() || !classes.semantics.causes.is_empty() {
                VERDICT_CONCRETE_GAP
            } else if !classes.attribution.causes.is_empty() {
                VERDICT_ATTRIBUTION_ONLY
            } else if self.drain_proven {
                VERDICT_CLEAN_PROVEN
            } else {
                VERDICT_CLEAN_BUT_UNPROVEN
            };
        self.gap_classes = classes;
    }
    /// Every verdict gate, each in exactly one class (review answer (a)).
    /// `completeness` is `COMPLETE` only when all three cause lists are
    /// empty, so the gate stays exactly as strict as the single conjunction
    /// it replaces — except that a NULL-pointer skip is no longer a gate (a
    /// NULL entry cannot be called, so nothing is missed through it) and
    /// slow-sink drops gate only when stdout carried the data.
    ///
    /// Classes are sticky exactly like their counters: the pipeline never
    /// resets one, so a later clean tick cannot subtract a loss.
    /// Loader completeness with the proven module-only carve: when
    /// every module is a proven pure-prearm module (its own record
    /// carries the assembled empty `unobserved_windows` proof, no
    /// other source), the scan-dependent parts — loader hits and
    /// initial-set timing/capture — gate nothing: listed files
    /// attached before any hit could call them, and unlisted loads
    /// are outside the mode by operator choice. Proof is the
    /// positive on-record fact the gap filing consumes, never the
    /// absence of a gap row matched by path and reason text.
    /// Non-scan loader evidence failures (`dlopen_return`, unavailable
    /// strategies, `state_read_failures`) always gate.
    fn loader_discovery_complete(&self) -> bool {
        if self.loader_discovery.complete() {
            return true;
        }
        let loader = &self.loader_discovery;
        if loader.strategies.dlopen_return != 0
            || loader.strategies.unavailable != 0
            || loader.state_read_failures != 0
        {
            return false;
        }
        if self.discovery.discovery_mode.as_deref() != Some("module-only") {
            return false;
        }
        let mut proven_pure_prearm = false;
        for module in &self.discovery.modules {
            if module.sources != ["prearm"] {
                return false;
            }
            if !module
                .unobserved_windows
                .as_ref()
                .is_some_and(Vec::is_empty)
            {
                return false;
            }
            proven_pure_prearm = true;
        }
        proven_pure_prearm
    }
    pub(crate) fn gap_classes(&self, include_selection: bool) -> GapClasses {
        fn cause(causes: &mut Vec<&'static str>, name: &'static str, hit: bool) {
            if hit {
                causes.push(name);
            }
        }
        let mut observation = Vec::new();
        let o = &mut observation;
        cause(o, "discovery", self.discovery.modules.is_empty());
        cause(o, "slots", self.slots == 0);
        cause(
            o,
            "scan_unavailable",
            self.discovery.scan_unavailable.is_some(),
        );
        cause(
            o,
            "modules_skipped",
            !self.discovery.modules_skipped.is_empty(),
        );
        cause(o, "attach_failures", !self.attach_failures.is_empty());
        cause(o, "kept_hooks", !self.kept_hooks.is_empty());
        cause(
            o,
            "skipped",
            self.skipped
                .iter()
                .any(|skip| skip.reason != NULL_POINTER_REASON),
        );
        // F-9: an entry without its return cannot yet be told apart from a
        // lost return, so open calls stay an observation gap for now.
        cause(o, "in_flight_at_end", self.in_flight_at_end > 0);
        cause(
            o,
            "surfaces",
            self.surfaces
                .iter()
                .any(|s| s.walk != "full" || s.acquisition != "ok"),
        );
        cause(o, "vendor_interfaces", self.vendor_interfaces > 0);
        cause(
            o,
            "interface_list",
            self.interface_list.starts_with("error:"),
        );
        cause(o, "event_loss", self.event_loss > 0);
        cause(o, "coverage_retired_slots", self.coverage_retired_slots > 0);
        cause(o, "start_insert_failures", self.start_insert_failures > 0);
        cause(o, "unmatched_returns", self.unmatched_returns > 0);
        cause(o, "rv_update_failures", self.rv_update_failures > 0);
        cause(o, "cgroup_scope_failures", self.cgroup_scope_failures > 0);
        cause(o, "abi_refusals", self.abi_refusals > 0);
        cause(o, "nest_untracked", self.nest_untracked > 0);
        cause(o, "malformed_records", self.malformed_records > 0);
        cause(o, "provider_changed", self.provider_changed);
        // D1: a poisoned owner or refused identity/root accounting halts or
        // thins capture in the kernel; it is loss, never attribution.
        cause(o, "kernel_control", !self.kernel_control.complete());
        // DR-K8S-1/2: outside the initial PID namespace the kernel's PIDs
        // cannot be resolved through this observer's /proc, so every live
        // discovery keyed on them is unproven.
        cause(
            o,
            "pid_namespace",
            !self.pid_namespace.observer_is_initial(),
        );
        // M1: an initial observer reading another namespace's /proc
        // (`nsenter -m` without `-p`) resolves kernel PIDs no better.
        cause(
            o,
            "proc_namespace_mismatch",
            !self.pid_namespace.proc_is_own(),
        );
        // Live discovery (design §5.7, §9.1, §9.2).
        cause(
            o,
            "unprotected_live_windows",
            self.unprotected_live_windows > 0,
        );
        cause(o, "discovery_ring_loss", self.discovery_ring_loss > 0);
        cause(
            o,
            "discovery_ring_unexplained",
            ring_unexplained(&self.ring_accounting.discovery) > 0,
        );
        cause(
            o,
            "events_ring_unexplained",
            ring_unexplained(&self.ring_accounting.events) > 0,
        );
        cause(
            o,
            "discovery_state_failures",
            self.discovery_state_failures > 0,
        );
        cause(
            o,
            "discovery_read_failures",
            self.discovery_read_failures > 0,
        );
        cause(o, "discovery_truncated", self.discovery_truncated > 0);
        cause(
            o,
            "task_uprobe_link_losses",
            self.task_uprobe_link_losses > 0,
        );
        cause(o, "pause_partial", self.pause_partial > 0);
        cause(o, "pause_unavailable", self.pause_unavailable > 0);
        cause(o, "loader_discovery", !self.loader_discovery_complete());
        cause(
            o,
            "scheduling.terminal_drain_truncated",
            self.scheduling.terminal_drain_truncated,
        );
        cause(
            o,
            "scheduling.sink_dropped_bytes",
            self.stdout_data_sink && self.scheduling.sink_dropped_bytes > 0,
        );
        cause(o, "trace_truncated", self.trace_truncated);
        // v0.7.2 metrics disclosure: short-lived descendant gaps gate
        // every lane, metrics included — a run that lost short-lived
        // processes must not read as COMPLETE there either. Only
        // selection state (and rebuild gaps beside it) stays
        // selection-gated below.
        cause(o, "pid_descendant_gaps", self.pid_descendant_gaps > 0);
        if include_selection {
            cause(
                o,
                "interface_selection",
                !self
                    .interface_selection
                    .observation_complete_for(&self.discovery),
            );
            cause(o, "multi_rebuild_gaps", self.multi_rebuild_gaps > 0);
        }
        let mut attribution = Vec::new();
        let a = &mut attribution;
        cause(
            a,
            "semantic_unverified_slots",
            self.semantic_unverified_slots > 0,
        );
        cause(a, "aliased", !self.aliased.is_empty());
        cause(a, "module_ambiguous", self.discovery.module_ambiguous > 0);
        cause(
            a,
            "module_unresolved_slots",
            self.counted_unresolved_slots() > 0,
        );
        cause(
            a,
            "unregistered_mechanisms",
            self.unregistered_mechanisms > 0,
        );
        cause(a, "unpublished_mechanisms", self.unpublished_mechanisms > 0);
        cause(a, "discovery_conflicts", self.discovery.conflicts > 0);
        cause(
            a,
            "discovery_uncorroborated",
            self.discovery.uncorroborated > 0,
        );
        if include_selection {
            cause(
                a,
                "interface_selection.selection_count_only",
                self.interface_selection.has_count_only_authority(),
            );
        }
        let mut semantics = Vec::new();
        let s = &mut semantics;
        cause(
            s,
            "semantic_capture_failures",
            self.semantic_capture_failures > 0,
        );
        cause(s, "template_tail_failures", self.template_tail_failures > 0);
        cause(
            s,
            "process_tracking_failures",
            self.process_tracking_failures > 0,
        );
        cause(
            s,
            "process_tracking_evictions",
            self.process_tracking_evictions > 0,
        );
        cause(s, "state_reconciliations", self.state_reconciliations > 0);
        cause(
            s,
            "session_cancel_ambiguities",
            self.session_cancel_ambiguities > 0,
        );
        cause(
            s,
            "session_cancel_unknown_flags",
            self.session_cancel_unknown_flags > 0,
        );
        cause(
            s,
            "operation_state_imports",
            self.operation_state_imports > 0,
        );
        cause(s, "auth_state_ambiguities", self.auth_state_ambiguities > 0);
        cause(s, "async_target_failures", self.async_target_failures > 0);
        cause(s, "async_orphans", self.async_orphans > 0);
        cause(s, "async_duplicates", self.async_duplicates > 0);
        cause(s, "async_evictions", self.async_evictions > 0);
        cause(s, "fork_state_ambiguities", self.fork_state_ambiguities > 0);
        cause(s, "semantic_state_drops", self.semantic_state_drops > 0);
        cause(s, "mechanism_id_overflow", self.mechanism_id_overflow > 0);
        cause(s, "semantic_history_drops", self.semantic_history_drops > 0);
        cause(s, "pending_at_end", self.pending_at_end > 0);
        cause(s, "templates_truncated", self.templates_truncated);
        cause(
            s,
            "shape_decode_total_failures",
            self.shape_decode_total_failures > 0,
        );
        let semantics_status = if !semantics.is_empty() {
            "degraded"
        } else if self.slots == 0 || self.semantic_unverified_slots >= self.slots {
            "not_applicable"
        } else {
            "complete"
        };
        GapClasses {
            observation: GapClass {
                status: if observation.is_empty() {
                    "exact"
                } else {
                    "lossy"
                },
                causes: observation,
            },
            attribution: GapClass {
                status: if attribution.is_empty() {
                    "attested"
                } else {
                    "withheld"
                },
                causes: attribution,
            },
            semantics: GapClass {
                status: semantics_status,
                causes: semantics,
            },
            open_calls: self.in_flight_at_end,
            settlement: if self.drain_proven {
                "proven"
            } else {
                "unproven"
            },
            stdout_data_sink: self.stdout_data_sink,
        }
    }
    /// Terminal settlement after the last accounting has landed (F-4):
    /// recompute from every final counter, then seal. Callers run it after
    /// the final scheduling snapshot, never before.
    pub(crate) fn settle_terminal(&mut self, include_selection: bool) {
        self.verdict_with_selection(include_selection);
        self.mark_terminal_drain_unproven();
    }
    /// Records the terminal stop gate's outcome and derives the
    /// `drain_proven` latch from it — the latch's only setter. Run before
    /// the terminal seal: a post-Q flag or an unproven Q leaves the latch
    /// false, so the seal keeps PARTIAL.
    pub(crate) fn apply_stop_quiescence(&mut self, stop: StopQuiescence) {
        self.stop_quiescence = stop;
        self.drain_proven = stop.proves_drain();
    }

    /// A detached perf link stops new invocations but does not wait for BPF
    /// callbacks already executing on another CPU. Only the stop gate's
    /// proven quiescence closes that window, and that proof reaches the
    /// verdict as the `drain_proven` latch, never as this function's
    /// unconditional assignment: [`Evidence::apply_stop_quiescence`] sets
    /// the latch, and only then may a terminal COMPLETE survive the seal.
    /// Without it every terminal document stays PARTIAL, and clean-but-
    /// unproven and concrete-gap runs say which they are (SYSPLAN residual
    /// F-02). PARTIAL is split, never deleted.
    pub fn mark_terminal_drain_unproven(&mut self) {
        if self.drain_proven {
            return;
        }
        // A gap already names its story (`concrete_gap` or
        // `attribution_only`); only a clean run needs the unproven one.
        if self.completeness == "COMPLETE" {
            self.verdict_detail = VERDICT_CLEAN_BUT_UNPROVEN;
        }
        self.completeness = "PARTIAL";
    }
}
