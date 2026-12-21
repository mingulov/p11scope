//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/probes_single.rs

use super::*;

impl Session {
    /// Attaches a finite set of fresh slots and returns those whose return link
    /// could not be established. An entry is never attempted for such a slot.
    pub(crate) fn attach_targets(
        &mut self,
        targets: &[Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<crate::plan::AttachKey>,
    ) -> Result<TargetAttachResult> {
        // The call's entry instant: the fallback first-attach begin for a
        // slot whose own attach round has no usable clock
        // (`slot_attach_began`).
        let attach_began_ns = monotonic_ns();
        // No probe attaches after its watch's `until_ns` (packet 6.13,
        // R2-D1-7): ended-watch targets skip (with a stderr note each) so
        // the rest of the batch still attaches. The engine also deactivates
        // ended slots, so reaching here with one is the re-lowered-same-key
        // edge the key-based check exists for.
        let filtered: Vec<Slot>;
        let targets: &[Slot] = if ended.is_empty() {
            targets
        } else {
            filtered = targets
                .iter()
                .filter(|slot| {
                    if ended.contains(&crate::plan::AttachKey::of(slot)) {
                        eprintln!(
                            "p11scope: slot {} not attached: its pre-arm watch ended before this attach",
                            slot.index
                        );
                        false
                    } else {
                        true
                    }
                })
                .cloned()
                .collect();
            &filtered
        };
        if !targets.is_empty() {
            self.require_return_probe_admission()?;
        }
        // Provider hooks go live here: their completion dates pause thread
        // births, stamped on every return path.
        let _attach_window =
            (!targets.is_empty()).then(crate::discovery::pause::hook_attach_window);
        if self.native_retirement.collected_blocking() && targets.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if self
            .counter_banks
            .as_ref()
            .is_some_and(|banks| !banks.permits_link_stage(targets))
        {
            bail!("private counter links require their exact inactive bank transaction");
        }
        let mut requested = BTreeSet::new();
        if let Some(slot) = targets.iter().find(|slot| !requested.insert(slot.index)) {
            bail!("slot {} was requested for attachment twice", slot.index);
        }
        if let Some(slot) = targets.iter().find(|slot| self.has_slot_link(slot.index)) {
            bail!("slot {} already has an owned probe link", slot.index);
        }
        if !targets.is_empty() && self.mutation_stopped() {
            bail!("static attachment refused while Session is stopping or detached");
        }
        if !targets.is_empty() && self.native_retirement.blocking() {
            bail!(
                "static attachment refused while old global native ownership is pending or uncertain"
            );
        }
        if !targets.is_empty() && !self.deferred_group_slots.is_empty() {
            bail!("static attachment refused while a collected group deferral owns removals");
        }
        // A′ attach rule: a set count-only switch refuses a semantic
        // attach at that index; count-only (descriptor 0) stays
        // admitted, so a planner that never re-raises count-only slots
        // keeps working. Objects without the switch (Inventory,
        // counter) or with an unreadable one skip the check and keep
        // today's behavior; an unreadable cell for a present slot
        // refuses that slot, since a semantic attach over a set
        // switch would silently run count-only.
        let mut switch_refused: Vec<(u32, String)> = Vec::new();
        // Objects without the switch (Inventory, counter, today's
        // builds): the absent switch map stays open and the attach
        // keeps today's behavior. A wrong-shaped switch map stays open
        // too: the BPF cell read fails open (unset, so the probes run
        // the cookie descriptor) and skipping keeps userspace coherent
        // with what the probes run. Packet 2 owns this gate.
        let gate: Option<Array<_, u32>> = self
            .ebpf
            .map("SLOT_COUNT_ONLY")
            .and_then(|map| Array::try_from(map).ok());
        if let Some(gate) = gate {
            for slot in targets {
                if slot.descriptor_index == 0 {
                    continue;
                }
                match gate.get(&slot.index, 0) {
                    Ok(0) => {}
                    Ok(_) => switch_refused.push((
                        slot.index,
                        format!(
                            "slot {} refused: count-only switch is set for a semantic attach",
                            slot.index
                        ),
                    )),
                    Err(error) => switch_refused.push((
                        slot.index,
                        format!(
                            "slot {} refused: cannot read its count-only switch: {error:#}",
                            slot.index
                        ),
                    )),
                }
            }
        }
        let switch_targets: Vec<Slot>;
        let switch_failed: Vec<u32>;
        let targets: &[Slot] = if switch_refused.is_empty() {
            switch_failed = Vec::new();
            targets
        } else {
            switch_failed = switch_refused.iter().map(|(index, _)| *index).collect();
            let refused: BTreeSet<u32> = switch_failed.iter().copied().collect();
            self.attach_failures.extend(switch_refused);
            switch_targets = targets
                .iter()
                .filter(|slot| !refused.contains(&slot.index))
                .cloned()
                .collect();
            &switch_targets
        };
        self.pid_pairs.retarget_gap(targets, objects);
        self.global_retirements.select(targets, objects);
        // Quarantined indices fail per slot, with their reason, into the
        // same attach-failures evidence ordinary attach failures use, while
        // unrelated targets proceed; a global quarantine refuses the whole
        // batch, as before.
        let (admitted, quarantined) = partition_slots(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &targets.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        )?;
        let mut quarantined_failed: Vec<u32> = Vec::new();
        for index in &quarantined {
            let key = DetachQuarantine::Slot(*index);
            let reason = self
                .quarantine_reasons
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "unknown detach failure".to_string());
            self.attach_failures.push((
                *index,
                format!("slot {index} quarantined after detach failure: {reason}"),
            ));
            quarantined_failed.push(*index);
        }
        if admitted.is_empty() {
            quarantined_failed.extend(switch_failed);
            return Ok((quarantined_failed, Vec::new()));
        }
        let admitted_set: BTreeSet<u32> = admitted.into_iter().collect();
        let admitted_targets: Vec<Slot> = targets
            .iter()
            .filter(|slot| admitted_set.contains(&slot.index))
            .cloned()
            .collect();
        let targets: &[Slot] = &admitted_targets;
        let attach_targets: BTreeMap<_, _> = targets
            .iter()
            // By capture-local pinned ID only. There is deliberately no by-path
            // fallback: a target pathname can name a different object here.
            .map(|slot| {
                let path = objects
                    .attach_path_for(slot.object)
                    .map_err(anyhow::Error::msg)?;
                let abi = objects.abi_for(slot.object).ok_or_else(|| {
                    anyhow!("object {:?} has no retained target ABI", slot.object)
                })?;
                Ok((slot.index, (path, abi)))
            })
            .collect::<Result<_>>()?;
        let held_objects: BTreeMap<_, _> = targets
            .iter()
            .map(|slot| slot.object)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|object| (object, objects.retain_inventory_target(object).ok()))
            .collect();
        let prepared_targets: Vec<_> = targets
            .iter()
            .map(|slot| {
                let (path, abi) = &attach_targets[&slot.index];
                RetainedStaticTarget {
                    slot: slot.clone(),
                    path: path.clone(),
                    abi: *abi,
                    held: held_objects
                        .get(&slot.object)
                        .and_then(Option::as_ref)
                        .map(|target| target.share()),
                }
            })
            .collect();
        if self.native_selection.is_some() || self.counter_banks.is_some() {
            // Selected failure cleanup must retain the actual provider closure
            // even if the first endpoint side or a later multi leaf fails.
            for target in &prepared_targets {
                if target.held.is_none() {
                    bail!("selected provider target custody unavailable before attachment");
                }
            }
            for target in &prepared_targets {
                self.retained_static
                    .insert(target.slot.index, target.clone());
            }
        }
        let continuity_baseline = static_attachment_baseline_with(
            self,
            Session::pid_attach_baseline,
            Session::mutation_stopped,
        )?;
        // Ordering I1: watched-file keys and SLOT_FILE before any link.
        self.instance
            .prepare_targets(&mut self.ebpf, targets, objects);
        // Provider-object publication before any link: the first
        // entry already nests correctly. Fail-open per slot;
        // failures stay userspace-side (see `write_slot_objects`).
        let failures = write_slot_objects(&mut self.ebpf, targets, objects);
        self.slot_object_failures = self.slot_object_failures.saturating_add(failures);
        let scope = self.uprobe_scope;
        let roots = if self.counter_banks.is_some() {
            StaticRoots::CounterBanks
        } else {
            StaticRoots::Detailed
        };
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic = self.reexec_diagnostic();
        let counter_mode = self
            .counter_banks
            .as_ref()
            .map(|banks| banks.geometry_mode());
        let outcome = if self.backend == AttachBackend::Multi {
            self.attach_targets_multi(
                targets,
                &attach_targets,
                roots,
                self.journal,
                self.key_sizes,
            )?
        } else {
            let ebpf = &mut self.ebpf;
            let links = &mut self.links;
            let pairs = &mut self.pid_pairs;
            // Named once: both scheduler entries below share this link
            // I/O; only the selected roots differ.
            let abi_for = |slot: &Slot| {
                Ok(attach_targets
                    .get(&slot.index)
                    .expect("every selected target has retained pinned facts")
                    .1)
            };
            let attach = |program: &'static str, slot: &Slot, point: UProbeAttachPoint<'static>| {
                let prepared = (|| -> Result<pid_continuity::NativeAttempt<(), anyhow::Error>> {
                    let path = &attach_targets
                        .get(&slot.index)
                        .expect("every selected target has retained pinned facts")
                        .0;
                    let prog: &mut UProbe = ebpf
                        .program_mut(program)
                        .with_context(|| format!("program {program} missing from object"))?
                        .try_into()?;
                    #[cfg(feature = "h6-reexec-diagnostic")]
                    let diagnostic_span =
                        diagnostic
                            .as_ref()
                            .filter(|diag| diag.active())
                            .map(|diag| {
                                diag.begin(
                                    if program == "p11_return"
                                        || program == "p11_return_journal"
                                        || program == "p11_return_journal_length"
                                    {
                                        DiagnosticPhase::NativeReturn
                                    } else {
                                        DiagnosticPhase::NativeEntry
                                    },
                                    [
                                        Some(1),
                                        Some(u64::from(
                                            slot.names.iter().any(|name| name == "C_GetInfo"),
                                        )),
                                        None,
                                        None,
                                    ],
                                )
                            });
                    let attempt = pid_continuity::NativeAttempt::run(
                        pid_continuity::comparable_monotonic_ns,
                        || prog.attach([point], path, scope),
                    );
                    #[cfg(feature = "h6-reexec-diagnostic")]
                    if let Some(span) = diagnostic_span {
                        span.finish_result(&attempt.result);
                    }
                    let result = match attempt.result {
                        Ok(id) => {
                            links.push(RegisteredLink::UProbe {
                                program,
                                slot: slot.index,
                                id,
                                registration: pairs.register(),
                            });
                            Ok(())
                        }
                        Err(error) => Err(static_attach_error(program, slot, error)),
                    };
                    Ok(pid_continuity::NativeAttempt {
                        started_ns: attempt.started_ns,
                        result,
                    })
                })();
                prepared.unwrap_or_else(pid_continuity::NativeAttempt::not_attempted)
            };
            if self.journal {
                attach_targets_observed_with_roots_journal(
                    targets,
                    self.policy,
                    self.embedded_flavor.unsafe_present,
                    roots,
                    counter_mode,
                    true,
                    self.key_sizes,
                    abi_for,
                    attach,
                    |_| monotonic_ns(),
                )?
            } else {
                attach_targets_observed_with_roots(
                    targets,
                    self.policy,
                    self.embedded_flavor.unsafe_present,
                    roots,
                    counter_mode,
                    abi_for,
                    attach,
                    |_| monotonic_ns(),
                )?
            }
        };
        let AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted: _,
            exhausted_slots,
            exhausted_enfile: _,
        } = outcome;
        retain_from_successful(
            &mut self.retained_static,
            targets,
            &attach_targets,
            &successful,
        );
        for target in prepared_targets {
            if let Some(retained) = self.retained_static.get_mut(&target.slot.index) {
                retained.held = target.held;
            }
        }
        let current_sides = self.current_static_sides();
        self.pid_pairs.seal(
            &continuity_rounds,
            continuity_baseline,
            self.pid_lifecycle
                .as_ref()
                .and_then(|tap| tap.facts().ok())
                .map(|facts| facts.fault_serial),
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.global_retirements.seal(
            &continuity_rounds,
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.successful_static.extend(successful);
        let mut failed: Vec<_> = quarantined_failed;
        failed.extend(switch_failed);
        failed.extend(failures.iter().map(|(slot, _)| *slot));
        // Fix6 A3: exhaustion-unfinished slots wait for a retry — they
        // stay in `failed` (partial links still detach) but out of the
        // failure evidence (they never failed). Recorded per call, so a
        // later clean attach clears the set.
        self.attach_exhausted = exhausted_slots;
        self.attach_failures.extend(
            failures
                .into_iter()
                .filter(|(slot, _)| !self.attach_exhausted.contains(slot)),
        );
        reexec_diagnostic::observe!(self, |diag| {
            let sides = self.current_static_sides();
            let paired = self
                .retained_static
                .keys()
                .filter(|slot| {
                    sides.contains(&(**slot, ProbeSide::Entry))
                        && sides.contains(&(**slot, ProbeSide::Return))
                })
                .count();
            diag.note(
                DiagnosticPhase::AttachState,
                DiagnosticOutcome::Ok,
                [
                    Some(targets.len() as u64),
                    Some(failed.len() as u64),
                    Some(completed.len() as u64),
                    Some(paired as u64),
                ],
            );
        });
        #[cfg(test)]
        crate::first_use_probe::attached(&self.events_domain, targets, objects, &completed);
        // Retain the first real per-slot completion stamp per slot (packet
        // 6.13, R2-D1-5): per-provider evidence reads these.
        for (slot, stamp) in &completed {
            if let Some(stamp) = stamp {
                self.slot_attached_at.entry(*slot).or_insert(*stamp);
                if let Some(target) = targets.iter().find(|target| target.index == *slot) {
                    let began = slot_attach_began(&continuity_rounds, *slot, attach_began_ns);
                    self.key_first_attach
                        .entry(crate::plan::AttachKey::of(target))
                        .or_insert((began, *stamp));
                }
            }
        }
        Ok((failed, completed))
    }

    /// In-place count-only downgrade (A′): narrows semantic slots to
    /// count-only on their live links instead of detaching and
    /// reattaching. Each slot keeps its entry/return links on the same
    /// object and offset; only its `SLOT_COUNT_ONLY` cell flips 0->1,
    /// so calls in flight observe no detach/attach window. Every slot
    /// carries the preconditions (the map is present, the slot has a
    /// live link on the unchanged entry program, the retained target
    /// names the same attach key, the old descriptor is semantic and
    /// the new one is count-only); refused slots report their reason
    /// and take today's detach+replace path with its named physical
    /// gap. The switch is written as 1 and read back, and
    /// `retained_static` follows the new slot. Refusals that may
    /// leave the switch set dispute attested revalidation (see
    /// `count_only_disputed`). No link is detached,
    /// no link is attached, and `pid_pairs`/`global_retirements` are
    /// untouched: there is no physical gap to disclose.
    pub fn downgrade_in_place(&mut self, slots: &[Slot]) -> InPlaceDowngradeOutcome {
        let mut outcome = InPlaceDowngradeOutcome::default();
        // Unarmed sessions refuse before any map write: their BPF
        // entries never read the switch, so narrowing would silently
        // disagree with userspace metadata. The caller takes today's
        // detach+replace path instead.
        if !self.count_only_armed {
            for slot in slots {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::SwitchNotArmed));
            }
            return outcome;
        }
        let mut eligible: Vec<Slot> = Vec::new();
        for slot in slots {
            let Some(retained) = self.retained_static.get(&slot.index) else {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::NoRetainedTarget));
                continue;
            };
            if slot.descriptor_index != 0 {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::NewDescriptorNotCountOnly(slot.descriptor_index),
                ));
                continue;
            }
            // Descriptor 0 alone does not make a count-only slot: the
            // new slot's semantics must be COUNT_ONLY too, so
            // userspace metadata and the narrowed BPF slot agree.
            if slot.semantics != SlotSemantics::COUNT_ONLY {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::NewSemanticsNotCountOnly,
                ));
                continue;
            }
            if retained.slot.descriptor_index == 0 {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::OldDescriptorAlreadyCountOnly,
                ));
                continue;
            }
            if crate::plan::AttachKey::of(slot) != crate::plan::AttachKey::of(&retained.slot) {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::AttachKeyChanged));
                continue;
            }
            if !self.has_slot_link(slot.index) {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::NoLiveLink));
                continue;
            }
            // Entry program unchanged: the live entry link is the plain
            // endpoint (or its journal twin) and the count-only slot
            // resolves to the same program. Template/ia32 roots refuse:
            // an unsafe-decoder build takes today's path.
            if self.embedded_flavor.unsafe_present {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::UnsafeDecoderBuild));
                continue;
            }
            let expected_entry = if self.journal {
                journal::journal_entry_program_for_names(
                    slot.descriptor_index,
                    &slot.names,
                    self.key_sizes,
                )
            } else {
                "p11_entry"
            };
            let mut entry_programs = BTreeSet::new();
            for link in self.links.iter() {
                if !link.slots().contains(&slot.index) {
                    continue;
                }
                if let ProducerProgram::UProbe(program) = link.producer()
                    && program.starts_with("p11_entry")
                {
                    entry_programs.insert(program);
                }
            }
            if entry_programs.is_empty() {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::NoLiveEntryLink));
                continue;
            }
            if entry_programs.len() != 1 || !entry_programs.contains(expected_entry) {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::LiveEntryProgramMismatch {
                        expected: expected_entry,
                    },
                ));
                continue;
            }
            let resolved = downgrade_entry_program(
                self.journal,
                &slot.semantics,
                self.policy,
                self.embedded_flavor.unsafe_present,
                retained.abi,
                slot.descriptor_index,
                &slot.names,
                self.key_sizes,
            );
            if resolved != expected_entry {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::ResolvedEntryProgramMismatch {
                        resolved,
                        expected: expected_entry,
                    },
                ));
                continue;
            }
            eligible.push(slot.clone());
        }
        if eligible.is_empty() {
            return outcome;
        }
        let mut switch: Array<_, u32> = match self.ebpf.map_mut("SLOT_COUNT_ONLY") {
            Some(map) => match Array::try_from(map) {
                Ok(switch) => switch,
                Err(error) => {
                    for slot in &eligible {
                        outcome.refused.push((
                            slot.index,
                            InPlaceDowngradeRefusal::SwitchMapShape(format!("{error:#}")),
                        ));
                    }
                    return outcome;
                }
            },
            None => {
                for slot in &eligible {
                    outcome
                        .refused
                        .push((slot.index, InPlaceDowngradeRefusal::NoSwitchMap));
                }
                return outcome;
            }
        };
        for slot in &eligible {
            let current: u32 = match switch.get(&slot.index, 0) {
                Ok(current) => current,
                Err(error) => {
                    outcome.refused.push((
                        slot.index,
                        InPlaceDowngradeRefusal::SwitchRead(format!("{error:#}")),
                    ));
                    continue;
                }
            };
            // Narrowing-only: only 0->1 while the link is live. An
            // already set cell refuses back to today's path instead of
            // writing again.
            if current != 0 {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::SwitchAlreadySet));
                continue;
            }
            if let Err(error) = switch.set(slot.index, SLOT_COUNT_ONLY_SET, 0) {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::SwitchWrite(format!("{error:#}")),
                ));
                continue;
            }
            // The cell is written as 1 and read back: only an exact set
            // state commits the downgrade.
            let read: u32 = match switch.get(&slot.index, 0) {
                Ok(read) => read,
                Err(error) => {
                    outcome.refused.push((
                        slot.index,
                        InPlaceDowngradeRefusal::SwitchReadBack(format!("{error:#}")),
                    ));
                    continue;
                }
            };
            if read != SLOT_COUNT_ONLY_SET {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::SwitchReadBackMismatch(read),
                ));
                continue;
            }
            if let Some(retained) = self.retained_static.get_mut(&slot.index) {
                retained.slot = slot.clone();
            }
            outcome.downgraded.push(slot.index);
        }
        // A refused commit can leave cell=1 under the unchanged
        // semantic retained entry, identical to the plan slot: the
        // identical-entry fast path would hide it from the
        // switched-semantic refusal, so disputed slots stay named
        // until Packet 2's detach+replace re-establishes them.
        for (index, reason) in &outcome.refused {
            if reason.disputes_attestation() {
                self.count_only_disputed.insert(*index);
            }
        }
        outcome
    }
}
