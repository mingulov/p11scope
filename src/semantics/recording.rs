//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics.rs

use super::*;

impl State {
    pub(super) fn observe_templates(&mut self, ev: &Event, meta: &SlotMeta) {
        if !self.policy.uses_unsafe_decoders() {
            return;
        }
        if meta.semantics.template0_arg != p11scope_ebpf_common::ARG_NONE {
            self.record_template(
                ev.slot,
                0,
                if meta.semantics.template1_arg != p11scope_ebpf_common::ARG_NONE {
                    Some("public")
                } else {
                    None
                },
                meta,
                &ev.attr_types,
                ev.attr_count,
                ev.attr_total,
                ev.attr_bools,
                ev.attr_bools_seen,
            );
        }
        if meta.semantics.template1_arg != p11scope_ebpf_common::ARG_NONE {
            self.record_template(
                ev.slot,
                1,
                Some("private"),
                meta,
                &ev.attr_types1,
                ev.attr_count1,
                ev.attr_total1,
                ev.attr_bools1,
                ev.attr_bools_seen1,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_template(
        &mut self,
        slot: u32,
        index: u8,
        role: Option<&'static str>,
        meta: &SlotMeta,
        types: &[u64; p11scope_ebpf_common::MAX_ATTRS],
        count: u32,
        total: u32,
        bools: u32,
        bools_seen: u32,
    ) {
        let key = (slot, index);
        if !self.templates.contains_key(&key) {
            if !self.admit(1) {
                return;
            }
            self.templates.insert(
                key,
                TemplateStat {
                    names: meta.names.clone(),
                    aliased: meta.aliased,
                    role,
                    ..Default::default()
                },
            );
        }
        let missing: BTreeSet<u64> = types[..(count as usize).min(types.len())]
            .iter()
            .copied()
            .filter(|attr_type| !self.templates[&key].attr_types.contains(attr_type))
            .collect();
        let add_types = missing.is_empty() || self.admit(missing.len());
        let stat = self.templates.get_mut(&key).unwrap();
        if add_types {
            stat.attr_types.extend(missing);
        }
        stat.bools_true |= bools & bools_seen;
        stat.bools_false |= bools_seen & !bools;
        stat.truncated |= total > count;
    }

    pub(super) fn record_cgroup_mechanism(
        &mut self,
        cgroup_id: u64,
        mechanism: u64,
        rv: u64,
        unregistered: bool,
        from_standard_layout: bool,
        from_confirmed: bool,
    ) {
        let Some(cgroup) = self.cgroups.get(&cgroup_id) else {
            return;
        };
        let exists = cgroup.mechanisms.contains_key(&mechanism);
        if !exists && !self.admit(1) {
            return;
        }
        let stat = self
            .cgroups
            .get_mut(&cgroup_id)
            .unwrap()
            .mechanisms
            .entry(mechanism)
            .or_default();
        stat.unregistered |= unregistered;
        stat.attributed_standard_layout |= from_standard_layout;
        stat.attributed_confirmed |= from_confirmed;
        stat.calls += 1;
        if rv != CkRv::OK.0 && rv != CkRv::PENDING.0 {
            stat.errors += 1;
        }
    }

    /// Attribute one mechanism observation to its event's sole-owner
    /// module, inside the capture-wide row. Slots with no sole owner
    /// (`MODULE_UNRESOLVED`) count in the row but in no cell — a guess
    /// at a provider is never recorded. Each new cell takes one key
    /// from the shared state budget; a refused cell records nothing
    /// and counts the usual disclosed drop. The error rule mirrors
    /// [`record_call`] (any nonzero `rv`), which is observably the
    /// cgroup recorder's nonzero non-PENDING rule: PENDING diverts to
    /// the async queue upstream, so it never reaches any recorder and
    /// the cells partition the row exactly.
    pub(super) fn record_module_mechanism(
        &mut self,
        mechanism: u64,
        module: ModuleId,
        rv: u64,
        unregistered: bool,
        from_standard_layout: bool,
        from_confirmed: bool,
    ) {
        if module == MODULE_UNRESOLVED {
            return;
        }
        // The capture-wide row always exists at our call sites; without
        // a rendered row there is no breakdown to record into.
        let is_new = match self.mechanisms.get(&mechanism) {
            None => return,
            Some(stat) => !stat.by_module.contains_key(&module),
        };
        if is_new && !self.admit(1) {
            return;
        }
        if let Some(stat) = self.mechanisms.get_mut(&mechanism) {
            let cell = stat.by_module.entry(module).or_default();
            cell.unregistered |= unregistered;
            cell.attributed_standard_layout |= from_standard_layout;
            cell.attributed_confirmed |= from_confirmed;
            cell.calls += 1;
            if rv != 0 {
                cell.errors += 1;
            }
        }
    }
}
