//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/retire.rs

use super::*;

impl Session {
    /// Detaches all slot links selected by a finite retirement/replacement
    /// delta, rebuilding partially covered multi groups. Each detach attempt
    /// is made even if an earlier one failed; the report carries per-member
    /// rebuild evidence for the caller to apply.
    pub fn detach_slots(&mut self, slots: &[Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None, false)
    }

    /// Cleanup of an uncompleted new attachment is not coverage retirement.
    /// Healthy siblings actually detached by a partial Multi rebuild still
    /// retain their own physical retirement and reselection evidence.
    pub(crate) fn detach_failed_slots(&mut self, slots: &[Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None, true)
    }

    pub(crate) fn detach_ended_pid_slots(
        &mut self,
        slots: &[Slot],
        owner: &crate::process::ProcessView,
        ended: &EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, Some((owner, ended)), false)
    }

    pub(in crate::attach) fn detach_slots_with_ended(
        &mut self,
        slots: &[Slot],
        ended: Option<(&crate::process::ProcessView, &EndedPidRetirement)>,
        failed_cleanup: bool,
    ) -> Result<DetachOutcome> {
        let leave = self.book.may_leave()?;
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if let Some(banks) = &self.counter_banks {
            banks
                .validate_backend(self.setup.backend())
                .map_err(|_| anyhow!("private counter retirement backend mismatch"))?;
            if self.setup.backend() == AttachBackend::Multi {
                // A Counts group's original cookies and published routes stay
                // immutable. Whole fresh groups can roll back, but an existing
                // group's surviving members must never be detached/rebuilt.
                validate_counter_group_retirement(self.book.links(), &requested)?;
            }
        }
        let excluded = if failed_cleanup {
            requested.clone()
        } else {
            BTreeSet::new()
        };
        let Some(affected) = plan_group_rebuild(self.book.links(), &requested) else {
            self.book.invalidate(&requested);
            let detached = self.detach_links(
                &leave,
                |link| match link {
                    // A group link drops only with all its members.
                    RegisteredLink::MultiUProbe { slots, .. } => {
                        !slots.is_empty() && slots.iter().all(|slot| requested.contains(slot))
                    }
                    _ => link.slots().iter().any(|slot| requested.contains(slot)),
                },
                ended.map(|(owner, proof)| (owner, proof, slots)),
                &excluded,
            );
            self.book.drop_linkless();
            let outcome = detached.map(|()| DetachOutcome::default());
            if outcome.is_ok() {
                super::super::probes_single::clear_slot_objects(&mut self.ebpf, slots);
            }
            return outcome;
        };
        let outcome = self.rebuild_affected_groups(&requested, &affected, &excluded);
        if outcome.is_ok() {
            super::super::probes_single::clear_slot_objects(&mut self.ebpf, slots);
        }
        outcome
    }

    /// Explicit multi-group rebuild for a partially covered retirement:
    /// determine every affected member from retained facts, detach old
    /// entries before returns, then reattach surviving siblings returns
    /// before entries. A detach failure aborts before any reattach — a
    /// maybe-live old link must never overlap a replacement, and the
    /// failed members stay quarantined through the existing
    /// [`attachment_admission_for`] refusal. Reattach evidence is per member:
    /// only fully paired survivors count as multi-attached.
    pub(in crate::attach) fn rebuild_affected_groups(
        &mut self,
        requested: &BTreeSet<u32>,
        affected: &BTreeSet<u32>,
        excluded: &BTreeSet<u32>,
    ) -> Result<DetachOutcome> {
        // A group leaves as a whole and its healthy members come back. A
        // stopped session takes nothing in, so there nothing may leave: every
        // hook stays, those that should have gone too, and the report names
        // them, because they may still count. No detach was tried, so none
        // failed: the end of the session still closes them as usual. A slot
        // without a hook has none to keep.
        let may = match self.book.may_rebuild(self.mutation_stopped()) {
            Ok(may) => may,
            Err(refused) => {
                let kept: BTreeSet<u32> = requested
                    .iter()
                    .copied()
                    .filter(|slot| self.has_slot_link(*slot))
                    .collect();
                for slot in &kept {
                    self.detach.keep_hooks(*slot, &refused);
                }
                bail!("slots {kept:?} keep their hooks and may still count: {refused:#}");
            }
        };
        let mut survivors = Vec::new();
        let mut missing = Vec::new();
        for member in affected.difference(requested) {
            match self.book.retained().get(member) {
                Some(target) => survivors.push(target.clone()),
                None => missing.push(*member),
            }
        }
        // A′ rebuild rule: a survivor retained semantic over a set
        // count-only switch refuses its reattach instead of silently
        // running count-only. Downgraded (descriptor 0) survivors stay
        // admitted; objects without the switch skip the check like the
        // attach gate. Refused survivors join the rebuild failures
        // below; their links still detach with the group.
        let mut switch_refused: Vec<(u32, String)> = Vec::new();
        {
            let gate = crate::bpf_maps::count_only::switches::gate(&self.ebpf);
            if let Some(gate) = gate {
                for target in &survivors {
                    if target.slot.descriptor_index == 0 {
                        continue;
                    }
                    match gate.get(&target.slot.index, 0) {
                        Ok(0) => {}
                        Ok(_) => switch_refused.push((
                            target.slot.index,
                            format!(
                                "slot {} refused: count-only switch is set for a semantic reattach",
                                target.slot.index
                            ),
                        )),
                        Err(error) => switch_refused.push((
                            target.slot.index,
                            format!(
                                "slot {} refused: cannot read its count-only switch: {error:#}",
                                target.slot.index
                            ),
                        )),
                    }
                }
            }
        }
        if !switch_refused.is_empty() {
            let refused: BTreeSet<u32> = switch_refused.iter().map(|(index, _)| *index).collect();
            survivors.retain(|target| !refused.contains(&target.slot.index));
        }
        // Regroup and resolve program fds before the first link mutation:
        // a failure here leaves every old link untouched.
        let regrouped: Vec<Slot> = survivors.iter().map(|target| target.slot.clone()).collect();
        if !regrouped.is_empty() {
            self.require_return_probe_admission()?;
        }
        // Surviving siblings' hooks go live again here: the rebuild counts
        // as an attach for pause thread-birth dating.
        let _attach_window =
            (!regrouped.is_empty()).then(crate::discovery::pause::hook_attach_window);
        let mut hook_files = HookFiles::default();
        for target in &mut survivors {
            if let Some(held) = &target.held {
                let held = held.renewed();
                target.path = hook_files.add(held.hook_file().clone());
                target.held = Some(held);
            }
        }
        let targets: BTreeMap<u32, (PathBuf, ElfAbi)> = survivors
            .iter()
            .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
            .collect();
        let groups = group_static_slots_with_roots(
            &regrouped,
            self.setup.policy(),
            self.setup.flavor().unsafe_present,
            &targets,
            StaticRoots::Detailed,
            None,
            self.setup.journal(),
            self.setup.key_sizes(),
        )
        .expect("every selected Detailed target has retained pinned facts");
        let rebuilt_groups = affected_group_count(self.book.links(), affected);
        // Per-group returns (spec §8.6, like the multi path above):
        // rebuilt length groups need the length return FD, so collect
        // every group's own return program instead of one session-wide
        // name.
        let mut programs: BTreeSet<&'static str> =
            groups.iter().map(|group| group.entry_program).collect();
        programs.extend(groups.iter().map(|group| group.return_program));
        let mut prog_fds = BTreeMap::new();
        for program in programs {
            prog_fds.insert(program, multi_prog_fd(&mut self.ebpf, program)?);
        }
        self.book.invalidate(affected);
        let detached = self.detach_links(
            &may.out,
            |link| match link {
                RegisteredLink::MultiUProbe { slots, .. } => {
                    slots.iter().any(|slot| affected.contains(slot))
                }
                _ => link.slots().iter().any(|slot| requested.contains(slot)),
            },
            None,
            excluded,
        );
        self.book.select_rebuilt(&survivors);
        detached?;
        self.book.drop_linkless();
        let continuity_baseline = match static_attachment_baseline_with(
            self,
            Session::pid_attach_baseline,
            Session::mutation_stopped,
        ) {
            Ok(baseline) => baseline,
            Err(error) => {
                let report = refused_group_rebuild(
                    affected.difference(requested).copied(),
                    rebuilt_groups,
                    &error.to_string(),
                );
                self.attach.extend(report.rebuild_failures.iter().cloned());
                return Ok(report);
            }
        };
        let pid = multi_link_pid(self.setup.uprobe_scope());
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &groups,
            |_| monotonic_ns(),
            |program, path, slice, is_return| {
                let prog_fd = prog_fds
                    .get(program)
                    .copied()
                    .expect("every rebuilt side pre-resolved its program fd");
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                    hook_files.hook(path, || {
                        attach_group(prog_fd, pid, path, &offsets, &cookies, is_return)
                    })
                })
            },
            // Closing the owned fds detaches the rolled-back links.
            drop,
        );
        self.book.publish_kept(&may.back, bundles, &survivors);
        let AttachOutcome {
            successful,
            failures: mut rebuild_failures,
            completed: recompleted,
            continuity_rounds,
            exhausted: _,
            exhausted_slots: _,
            exhausted_enfile: _,
        } = outcome;
        self.book.seal_round(
            &continuity_rounds,
            continuity_baseline,
            self.pid_lifecycle
                .as_ref()
                .and_then(|tap| tap.facts().ok())
                .map(|facts| facts.fault_serial),
            successful,
        );
        for member in missing {
            rebuild_failures.push((
                member,
                format!(
                    "slot {member} was not reattached: \
                     no retained attach facts for a live group member"
                ),
            ));
        }
        for (index, reason) in switch_refused {
            rebuild_failures.push((index, reason));
        }
        self.attach.extend(rebuild_failures.iter().cloned());
        self.book.drop_linkless();
        Ok(DetachOutcome {
            pending: None,
            recompleted,
            rebuild_failures,
            rebuilt_groups,
        })
    }

    /// Detach every event/map producer while keeping the maps and ring reader
    /// available for a best-effort terminal drain and snapshot. Entry probes
    /// go first so fewer calls are stranded before the return probes are
    /// removed last. Kernel detach does not wait for callbacks already running
    /// on another CPU; callers must not claim that the terminal drain is final.
    pub fn detach_producers(&mut self) -> Result<()> {
        self.detach_producers_driven(|| false, &mut *crate::sink::bounded_stderr_writer())
    }
}
