//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics.rs

use super::*;

impl State {
    pub fn observe(&mut self, ev: &Event) {
        match ev.event_type {
            event_type::FORK => {
                self.fork_process(
                    ProcessKey::from_pid(pid_of(ev)),
                    ProcessKey::from_pid(ev.session as u32),
                );
                return;
            }
            event_type::FORK_INTO_CGROUP => return,
            _ => {}
        }
        let process = ProcessKey::from_pid(pid_of(ev));
        self.observe_process(process, ev);
    }

    /// Count-only CALL evidence without any handle/mechanism enrichment.
    pub(crate) fn reject_history(&mut self, ev: &Event) {
        self.evidence.semantic_history_drops =
            self.evidence.semantic_history_drops.saturating_add(1);
        if ev.event_type != event_type::CALL {
            return;
        }
        // E19: fuse admission probe + insert + update (3 lookups) into
        // probe + one insert-or-update (2). Admission still precedes
        // insertion; a refused cell counts nothing, as before.
        let is_new = !self.cgroups.contains_key(&ev.cgroup_id);
        if is_new {
            if self.admit(1) {
                let is_error = ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0;
                self.cgroups.insert(
                    ev.cgroup_id,
                    CgroupStat {
                        calls: 1,
                        errors: u64::from(is_error),
                        mechanisms: BTreeMap::new(),
                        unadmitted: 0,
                    },
                );
                self.note_cgroup_sighting(ev.cgroup_id);
            }
        } else if let Some(cg) = self.cgroups.get_mut(&ev.cgroup_id) {
            cg.calls = cg.calls.saturating_add(1);
            if ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0 {
                cg.errors = cg.errors.saturating_add(1);
            }
        }
    }

    /// Cgroup2 root for eager label retention. Production passes
    /// `/sys/fs/cgroup` once, before the capture loop; tests pass a
    /// fixture root.
    pub(crate) fn set_cgroup_label_root(&mut self, root: std::path::PathBuf) {
        self.cgroup_label_root = Some(root);
    }

    /// Raw relative path retained at `cgroup_id`'s first sighting, if
    /// a label root is set and the cgroup existed then. Report-time
    /// resolution prefers the live path; this is the fallback for
    /// cgroups removed before the report.
    pub(crate) fn retained_cgroup_path(&self, cgroup_id: u64) -> Option<String> {
        self.cgroup_label_root.as_ref()?;
        self.cgroup_retained_paths.get(&cgroup_id).cloned()
    }

    /// Count-only CALL evidence for an event whose process missed
    /// admission (including a zero identity cookie, a zero pid, a stale
    /// exec generation, a full history registry, or a closed generation):
    /// like [`State::reject_history`], plus the row's `unadmitted` mark
    /// for the per-pod missed grouping.
    /// Foreign-domain rejections keep using [`State::reject_history`];
    /// they are not admission misses.
    pub(crate) fn reject_unadmitted(&mut self, ev: &Event) {
        self.reject_history(ev);
        // Mark the row the rejection just counted (CALL only; a
        // refused cell has no row to mark).
        if ev.event_type == event_type::CALL
            && let Some(row) = self.cgroups.get_mut(&ev.cgroup_id)
        {
            row.unadmitted = row.unadmitted.saturating_add(1);
        }
    }

    /// Retain `cgroup_id`'s current path at first sighting within the
    /// current row lifetime, while its processes are alive. Best effort:
    /// without a label root nothing is retained; an unresolvable id
    /// retains nothing; an already retained id keeps its first path
    /// (first sighting wins, and report time prefers the live path
    /// anyway). Purges clear these with the rows.
    pub(super) fn note_cgroup_sighting(&mut self, cgroup_id: u64) {
        if self.cgroup_retained_paths.contains_key(&cgroup_id) {
            return;
        }
        let Some(root) = self.cgroup_label_root.clone() else {
            return;
        };
        if let Some(path) = crate::scope::label(&root, cgroup_id) {
            self.cgroup_retained_paths.insert(cgroup_id, path);
        }
    }

    /// Reduces one admitted CALL. Returns whether this call opened a
    /// session (moved the process's pseudonym counter): the caller
    /// stashes the new counter on the never-freed history task, so a
    /// later reopen reseeds from it instead of relabeling from `#1`.
    pub fn observe_process(&mut self, process: ProcessKey, ev: &Event) -> bool {
        if !self.accepts_domain(process.domain) {
            self.reject_history(ev);
            return false;
        }
        if !self.reduced_histories.contains(&process) && self.admit(1) {
            self.reduced_histories.insert(process);
        }
        let meta = self.slots.get(ev.slot as usize).and_then(Clone::clone);
        // E19: same fused cgroup admission as `reject_history` (2 lookups,
        // not 3). A refused cell skips counting but never gates the
        // semantic path below.
        let is_new_cgroup = !self.cgroups.contains_key(&ev.cgroup_id);
        if is_new_cgroup {
            if self.admit(1) {
                let is_error = ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0;
                self.cgroups.insert(
                    ev.cgroup_id,
                    CgroupStat {
                        calls: 1,
                        errors: u64::from(is_error),
                        mechanisms: BTreeMap::new(),
                        unadmitted: 0,
                    },
                );
                self.note_cgroup_sighting(ev.cgroup_id);
            }
        } else if let Some(cg) = self.cgroups.get_mut(&ev.cgroup_id) {
            cg.calls += 1;
            if ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0 {
                cg.errors += 1;
            }
        }
        let Some(meta) = meta else {
            // The hook is newer than the plan this reducer follows: what the
            // call used is not known, and that is said, not shown as nothing.
            self.evidence.semantic_capture_failures =
                self.evidence.semantic_capture_failures.saturating_add(1);
            return false;
        };
        if meta.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY {
            return false;
        }
        if self.belongs_to_earlier_run(process, ev, &meta) {
            self.observe_earlier_run(process, ev, &meta);
            return false;
        }

        if ev.session != SESSION_NONE
            && self
                .inherited_ambiguous
                .remove(&(process, meta.session(ev.session)))
        {
            self.release_keys(1);
            self.evidence.fork_state_ambiguities =
                self.evidence.fork_state_ambiguities.saturating_add(1);
        }
        if matches!(
            meta.semantics.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        ) {
            self.observe_async(process, ev);
            return false;
        }
        if ev.rv == CkRv::PENDING.0 {
            self.queue_pending(process, ev, meta);
            return false;
        }
        self.apply_completed(process, ev, &meta, false)
    }

    pub(super) fn apply_completed(
        &mut self,
        process: ProcessKey,
        ev: &Event,
        meta: &SlotMeta,
        was_pending: bool,
    ) -> bool {
        self.record_request(ev, meta, was_pending);
        if self.reconcile_conclusive(process, ev, meta) {
            return false;
        }
        let opened = self.apply_lifecycle(process, ev, meta);
        if meta.semantics.transition == transition::INITIALIZE {
            self.apply_init(process, ev, meta);
        } else if meta.semantics.direct == direct::NONE && meta.semantics.operations != 0 {
            self.apply_operations(process, ev, meta);
        }
        opened
    }

    /// What the call asked for, whatever state it met: its templates, its
    /// mechanism and the kind of login.
    pub(super) fn record_request(&mut self, ev: &Event, meta: &SlotMeta, was_pending: bool) {
        self.observe_templates(ev, meta);
        if (meta.semantics.transition == transition::INITIALIZE
            || meta.semantics.direct != direct::NONE)
            && (self.policy.uses_unsafe_decoders() || was_pending || ev.rv == CkRv::OK.0)
        {
            self.record_requested_mechanism(ev, meta);
        }
        if meta.semantics.lifecycle == lifecycle::LOGIN
            && ev.rv == CkRv::OK.0
            && ev.user_type != USER_TYPE_NONE
        {
            // E19: fused login admission (probe + entry, not probe +
            // insert + get_mut). Admission precedes insertion.
            let is_new = !self.logins.contains_key(&ev.user_type);
            if is_new && !self.admit(1) {
                // Refused cell counts nothing; fall through to lifecycle.
            } else {
                *self.logins.entry(ev.user_type).or_default() += 1;
            }
        }
    }

    pub(super) fn record_requested_mechanism(&mut self, ev: &Event, meta: &SlotMeta) {
        let MechanismCapture::Value(mechanism) = mechanism_capture(ev) else {
            return;
        };
        if !mechanism_publishable(meta.standard_layout, mechanism) {
            self.evidence.unregistered_standard_layout_mechanisms = self
                .evidence
                .unregistered_standard_layout_mechanisms
                .saturating_add(1);
            return;
        }
        // The per-id table cap precedes the shared budget: a new id past
        // 256 sheds here with its own named count, keeping no row and no
        // cgroup/module cell, instead of falling through to the generic
        // budget refusal below.
        if !self.mechanisms.contains_key(&mechanism) && self.mechanisms.len() >= MAX_MECHANISMS {
            self.evidence.mechanism_id_overflow =
                self.evidence.mechanism_id_overflow.saturating_add(1);
            return;
        }
        // E19: fuse the admission probe and the insert into one entry lookup.
        // Admission still precedes insertion; the `contains_key` decides the
        // budget before `entry` materializes the cell.
        let is_new = !self.mechanisms.contains_key(&mechanism);
        if is_new && !self.admit(1) {
            return;
        }
        let stat = self.mechanisms.entry(mechanism).or_default();
        stat.unregistered |= ev.capture & capture::MECHANISM_UNREGISTERED != 0;
        stat.attributed_standard_layout |= meta.standard_layout;
        stat.attributed_confirmed |= !meta.standard_layout;
        record_call(stat, ev);
        // E19: skip the `String` allocation when the operation name is
        // already recorded. `BTreeSet<String>::contains` borrows `&str`,
        // so the hot re-record path allocates nothing; output ordering
        // (BTreeSet) is unchanged.
        for (_, name) in operation_bits(meta.semantics.operations) {
            if !stat.ops.contains(name) {
                stat.ops.insert(name.to_owned());
            }
        }
        if let Some(name) = direct_name(meta.semantics.direct)
            && !stat.ops.contains(name)
        {
            stat.ops.insert(name.to_owned());
        }
        if self.policy.uses_unsafe_decoders() {
            let combo = (ev.shape, ev.p0, ev.p1, ev.p2);
            if ev.shape == shape::NONE {
                stat.init_no_shape += 1;
            } else if let Some(count) = stat.param_combos.get_mut(&combo) {
                *count += 1;
            } else {
                let _ = stat;
                if self.admit(1) {
                    self.mechanisms
                        .get_mut(&mechanism)
                        .unwrap()
                        .param_combos
                        .insert(combo, 1);
                }
            }
        }
        self.record_cgroup_mechanism(
            ev.cgroup_id,
            mechanism,
            ev.rv,
            ev.capture & capture::MECHANISM_UNREGISTERED != 0,
            meta.standard_layout,
            !meta.standard_layout,
        );
        self.record_module_mechanism(
            mechanism,
            meta.module,
            ev.rv,
            ev.capture & capture::MECHANISM_UNREGISTERED != 0,
            meta.standard_layout,
            !meta.standard_layout,
        );
    }
}
