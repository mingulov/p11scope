//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

pub(super) fn static_attachment_baseline_with<S>(
    state: &mut S,
    acquire: impl FnOnce(&mut S) -> Option<pid_continuity::AttachBaseline>,
    mutation_stopped: impl FnOnce(&S) -> bool,
) -> Result<Option<pid_continuity::AttachBaseline>> {
    let baseline = acquire(state);
    // The fresh read may have latched terminal poison after the caller's
    // earlier admission. Healthy unavailable proof still permits cold/global
    // attachment; explicit stop, terminal or detach state never does.
    if mutation_stopped(state) {
        bail!("static attachment refused while Session is stopping or detached");
    }
    Ok(baseline)
}

pub(crate) type StaticEndpoint = (u32, ProbeSide);

/// Strided form of the static-side membership test for one slot. Every
/// step costs at least one unit: a link skipped (not a wanted static
/// side, or no members left) costs one, and a wanted link costs one
/// per member slot compared. The walk stops early once both sides are
/// found, so a complete walk agrees with [`current_static_sides_from`].
pub(super) fn static_sides_stride_from(
    links: &[RegisteredLink],
    slot: u32,
    walk: &mut crate::semantic_capture::SidesWalk,
    units: usize,
) -> crate::semantic_capture::SidesStep {
    use crate::semantic_capture::SidesStep;
    let mut left = units;
    loop {
        if walk.entry && walk.ret {
            return SidesStep::Found;
        }
        let Some(link) = links.get(walk.link) else {
            return SidesStep::Missing;
        };
        if left == 0 {
            return SidesStep::More;
        }
        let side = match link.producer() {
            ProducerProgram::UProbe(program) => static_probe_side(program),
            _ => None,
        };
        let wanted = match side {
            Some(ProbeSide::Entry) => !walk.entry,
            Some(ProbeSide::Return) => !walk.ret,
            None => false,
        };
        let members = link.slots();
        if !wanted || walk.offset >= members.len() {
            left -= 1;
            walk.link += 1;
            walk.offset = 0;
            continue;
        }
        let take = left.min(members.len() - walk.offset);
        let found = members[walk.offset..walk.offset + take].contains(&slot);
        left -= take;
        walk.offset += take;
        if found {
            match side {
                Some(ProbeSide::Entry) => walk.entry = true,
                Some(ProbeSide::Return) => walk.ret = true,
                None => {}
            }
        }
        if found || walk.offset >= members.len() {
            walk.link += 1;
            walk.offset = 0;
        }
    }
}

pub(super) fn current_static_sides_from(links: &[RegisteredLink]) -> BTreeSet<StaticEndpoint> {
    links
        .iter()
        .flat_map(|link| {
            let side = match link.producer() {
                ProducerProgram::UProbe(program) => static_probe_side(program),
                _ => None,
            };
            link.slots()
                .iter()
                .filter_map(move |slot| side.map(|side| (*slot, side)))
        })
        .collect()
}

pub(super) fn entry_program(
    semantics: &SlotSemantics,
    policy: CapturePolicy,
    object_has_unsafe: bool,
    target_abi: ElfAbi,
) -> &'static str {
    if policy.uses_unsafe_decoders() && semantics.template1_arg != ARG_NONE {
        "p11_entry_template_pair"
    } else if policy.uses_unsafe_decoders()
        && semantics.semantic_flags & p11scope_ebpf_common::semantic_flags::TEMPLATE0_TYPES_ONLY
            != 0
    {
        "p11_entry_template_types"
    } else if policy.uses_unsafe_decoders() && semantics.template0_arg != ARG_NONE {
        "p11_entry_template"
    } else if object_has_unsafe && target_abi == ElfAbi::Ilp32 {
        "p11_entry_ia32"
    } else {
        "p11_entry"
    }
}

/// Journal-aware entry-program resolution for the in-place downgrade
/// (A′): a journal session's narrowed slot keeps `p11_entry_journal`,
/// never the plain program the non-journal resolver returns; every
/// other session resolves through the attach-time [`entry_program`].
/// Mirrors the attach-time grouping resolver.
#[allow(clippy::too_many_arguments)] // Same explicit grouping seam; the slot names join the descriptor for the length agreement.
pub(super) fn downgrade_entry_program(
    journal: bool,
    semantics: &SlotSemantics,
    policy: CapturePolicy,
    object_has_unsafe: bool,
    target_abi: ElfAbi,
    descriptor: u32,
    names: &[String],
    key_sizes: bool,
) -> &'static str {
    if journal {
        // In-place narrowing keeps the link: a length slot narrowed
        // under `--key-sizes` keeps its length entry (whose adapter
        // refuses the narrowed descriptor, so the call still counts
        // without length evidence), like the base pair elsewhere.
        // The length pair needs name agreement, like attach time.
        journal::journal_entry_program_for_names(descriptor, names, key_sizes)
    } else {
        entry_program(semantics, policy, object_has_unsafe, target_abi)
    }
}

/// The begin of one slot's attach in this call, for its first-attach
/// window: the first native attach call of the slot's own attach round
/// (its return side, before the entry that makes a call countable), the
/// earliest when it has several, else the call's entry instant.
pub(super) fn slot_attach_began(
    rounds: &[pid_continuity::AttachRound],
    slot: u32,
    batch_began: Option<u64>,
) -> Option<u64> {
    rounds
        .iter()
        .filter(|round| round.slots.contains(&slot))
        .filter_map(|round| round.started_ns)
        .min()
        .or(batch_began)
}

pub(super) type SlotCompletion = (u32, Option<u64>);

pub(super) type TargetAttachResult = (Vec<u32>, Vec<SlotCompletion>);

/// The set state of one `SLOT_COUNT_ONLY` cell: userspace only ever
/// writes 0->1 while the slot's link is live, and the BPF programs
/// treat any nonzero cell as count-only.
pub(super) const SLOT_COUNT_ONLY_SET: u32 = 1;

/// The cleared state of one `SLOT_COUNT_ONLY` cell: the sanctioned
/// detach+replace path writes it before the new link goes live, so a
/// downgraded slot index can return to semantic capture.
pub(super) const SLOT_COUNT_ONLY_CLEARED: u32 = 0;

pub(super) fn static_probe_side(program: &str) -> Option<ProbeSide> {
    match program {
        "p11_return"
        | "p11_counter_bank_return"
        | "p11_return_journal"
        | "p11_return_journal_length" => Some(ProbeSide::Return),
        "p11_entry"
        | "p11_entry_ia32"
        | "p11_entry_template"
        | "p11_entry_template_types"
        | "p11_entry_template_pair"
        | "p11_entry_journal"
        | "p11_entry_journal_length"
        | "p11_counter_bank_entry" => Some(ProbeSide::Entry),
        _ => None,
    }
}

pub(super) fn static_endpoint(program: &str, slot: u32) -> Option<StaticEndpoint> {
    static_probe_side(program).map(|side| (slot, side))
}

/// Keeps the static return-then-entry ordering intact while making the one
/// per-slot dependency explicit: no entry link exists unless its return link
/// was created first. The closures are the existing Aya lifecycle seam and
/// make the failure policy testable without a privileged attachment.
pub(super) fn slot_attach_point(slot: &Slot) -> UProbeAttachPoint<'static> {
    UProbeAttachPoint {
        location: UProbeAttachLocation::AbsoluteOffset(slot.file_offset),
        cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),
    }
}

pub(super) fn static_attach_error(
    program: &str,
    slot: &Slot,
    error: aya::programs::ProgramError,
) -> anyhow::Error {
    anyhow::Error::new(error).context(format!(
        "{program} at {}+{:#x}",
        slot.object_path, slot.file_offset
    ))
}

/// Ordinary/counter attach scheduling over injected link I/O, without a
/// journal selection: every caller through this entry stays on ordinary
/// roots. Production singles sessions and journal tests call
/// [`attach_targets_observed_with_roots_journal`] with the session's
/// journal selection instead.
#[allow(clippy::too_many_arguments)] // Same explicit seam as the journal entry below.
pub(super) fn attach_targets_observed_with_roots(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    roots: StaticRoots,
    expected_counter_mode: Option<CounterMode>,
    abi_for: impl FnMut(&Slot) -> Result<ElfAbi>,
    attach: impl FnMut(
        &'static str,
        &Slot,
        UProbeAttachPoint<'static>,
    ) -> pid_continuity::NativeAttempt<(), anyhow::Error>,
    completed_at: impl FnMut(&Slot) -> Option<u64>,
) -> Result<AttachOutcome> {
    attach_targets_observed_with_roots_journal(
        slots,
        policy,
        object_has_unsafe,
        roots,
        expected_counter_mode,
        false,
        false,
        abi_for,
        attach,
        completed_at,
    )
}

#[allow(clippy::too_many_arguments)]
// The prepared counter mode joins the existing explicit attach seam; bundling would churn both ends for no gain.
/// Singles journal link plan (spec §8.6): the (entry, return)
/// program pair per slot index. With the flag on, length endpoints
/// substitute the length pair at their already-linked sites (+0/+0
/// links); every other slot keeps the base pair in both modes. The
/// singles attach below consumes this plan; entry and return always
/// pair (a mixed plan is refused at grouping time for Multi and by
/// construction here).
pub(crate) fn singles_journal_link_plan(
    slots: &[Slot],
    key_sizes: bool,
) -> Vec<(u32, &'static str, &'static str)> {
    slots
        .iter()
        .map(|slot| {
            let entry = journal::journal_entry_program_for_names(
                slot.descriptor_index,
                &slot.names,
                key_sizes,
            );
            (slot.index, entry, journal::journal_return_program(entry))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)] // Same explicit seam as the non-journal entry above.
pub(super) fn attach_targets_observed_with_roots_journal(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    roots: StaticRoots,
    expected_counter_mode: Option<CounterMode>,
    journal: bool,
    key_sizes: bool,
    mut abi_for: impl FnMut(&Slot) -> Result<ElfAbi>,
    mut attach: impl FnMut(
        &'static str,
        &Slot,
        UProbeAttachPoint<'static>,
    ) -> pid_continuity::NativeAttempt<(), anyhow::Error>,
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
) -> Result<AttachOutcome> {
    // Resolve every retained target ABI before the first return attachment.
    // This keeps each return/entry pair bound to the same pinned object fact.
    let targets = slots
        .iter()
        .map(|slot| abi_for(slot).map(|abi| (slot, abi)))
        .collect::<Result<Vec<_>>>()?;
    if roots == StaticRoots::CounterBanks
        && (policy.counter_mode() != expected_counter_mode
            || object_has_unsafe
            || targets.iter().any(|(_, abi)| *abi != ElfAbi::Lp64))
    {
        bail!("private counter bank attachment requires the LP64 aggregate-only fixed pair");
    }
    let return_program = if roots == StaticRoots::CounterBanks {
        "p11_counter_bank_return"
    } else {
        "p11_return"
    };
    // Journal sessions reuse Detailed roots with the pair swapped: the
    // journal return overrides the pinned ordinary selection above. A
    // counter/journal combination is refused at preparation. With
    // `--key-sizes`, length slots substitute the length pair per slot
    // (spec §8.6); the plan below carries the per-slot pairs and both
    // loops consult it, so entry and return never mix.
    let return_program = if journal {
        "p11_return_journal"
    } else {
        return_program
    };
    let journal_plan: BTreeMap<u32, (&'static str, &'static str)> = if journal {
        singles_journal_link_plan(slots, key_sizes)
            .into_iter()
            .map(|(index, entry, ret)| (index, (entry, ret)))
            .collect()
    } else {
        BTreeMap::new()
    };
    let journal_slot = |slot: &Slot| -> (&'static str, &'static str) {
        journal_plan
            .get(&slot.index)
            .copied()
            .expect("every journal slot is planned")
    };
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut timings = BTreeMap::<u32, pid_continuity::RoundClock>::new();
    let mut return_attached = BTreeSet::new();
    // Exhaustion ends the run with one summary: links are retained, so no
    // later slot could succeed once the table is full.
    let exhausted =
        |slot: &Slot, successful: &BTreeSet<(u32, ProbeSide)>, error: &anyhow::Error| {
            let enfile = attach_chain_errno(error) == Some(libc::ENFILE);
            (
                slot.index,
                format!(
                    "fd table exhausted attaching slot {} ({} links attached); {}: {error:#}",
                    slot.index,
                    successful.len(),
                    exhaustion_remedy(enfile)
                ),
            )
        };
    // After the summary, fail every slot without a completed pair explicitly:
    // callers detach and deactivate exactly the failed indices, so an
    // unlisted slot would stay link-less or keep a return that can never pair.
    // Every such slot also joins the exhausted set for a next-tick retry.
    let fail_unfinished = |failures: &mut Vec<(u32, String)>,
                           completed: &[(u32, Option<u64>)],
                           exhausted_slots: &mut BTreeSet<u32>,
                           enfile: bool| {
        let mut settled: BTreeSet<u32> = failures.iter().map(|(slot, _)| *slot).collect();
        settled.extend(completed.iter().map(|(slot, _)| *slot));
        for (slot, _) in &targets {
            if settled.insert(slot.index) {
                failures.push(unfinished_after_exhaustion(slot.index, enfile));
                exhausted_slots.insert(slot.index);
            }
        }
    };
    for (slot, _) in &targets {
        let slot_return = if journal {
            journal_slot(slot).1
        } else {
            return_program
        };
        let attempt = attach(slot_return, slot, slot_attach_point(slot));
        timings
            .entry(slot.index)
            .or_default()
            .observe_call(attempt.started_ns);
        match attempt.result {
            Ok(()) => {
                successful.insert(
                    static_endpoint(slot_return, slot.index)
                        .expect("selected return program is a static endpoint"),
                );
                return_attached.insert(slot.index);
            }
            Err(error) => {
                if is_fd_exhaustion(&error) {
                    let enfile = attach_chain_errno(&error) == Some(libc::ENFILE);
                    failures.push(exhausted(slot, &successful, &error));
                    let mut exhausted_slots = BTreeSet::from([slot.index]);
                    fail_unfinished(&mut failures, &completed, &mut exhausted_slots, enfile);
                    return Ok(AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted: true,
                        exhausted_slots,
                        exhausted_enfile: enfile,
                    });
                }
                failures.push((slot.index, format!("{error:#}")));
            }
        }
    }

    let entry_programs: &[&str] = if journal {
        if key_sizes {
            &["p11_entry_journal", "p11_entry_journal_length"]
        } else {
            &["p11_entry_journal"]
        }
    } else if roots == StaticRoots::CounterBanks {
        &["p11_counter_bank_entry"]
    } else if object_has_unsafe {
        &[
            "p11_entry",
            "p11_entry_ia32",
            "p11_entry_template",
            "p11_entry_template_types",
            "p11_entry_template_pair",
        ]
    } else {
        &["p11_entry"]
    };
    for program in entry_programs {
        for (slot, abi) in &targets {
            if !return_attached.contains(&slot.index)
                || (!journal
                    && roots == StaticRoots::Detailed
                    && entry_program(&slot.semantics, policy, object_has_unsafe, *abi) != *program)
                || (journal && journal_slot(slot).0 != *program)
            {
                continue;
            }
            let attempt = attach(program, slot, slot_attach_point(slot));
            timings
                .entry(slot.index)
                .or_default()
                .observe_call(attempt.started_ns);
            match attempt.result {
                Ok(()) => {
                    successful.insert(
                        static_endpoint(program, slot.index)
                            .expect("selected entry program is a static endpoint"),
                    );
                    completed.push((slot.index, completed_at(slot)));
                    continuity_rounds.push(
                        timings
                            .remove(&slot.index)
                            .expect("return timing exists")
                            .finish(vec![slot.index]),
                    );
                }
                Err(error) => {
                    if is_fd_exhaustion(&error) {
                        let enfile = attach_chain_errno(&error) == Some(libc::ENFILE);
                        failures.push(exhausted(slot, &successful, &error));
                        let mut exhausted_slots = BTreeSet::from([slot.index]);
                        fail_unfinished(&mut failures, &completed, &mut exhausted_slots, enfile);
                        return Ok(AttachOutcome {
                            successful,
                            failures,
                            completed,
                            continuity_rounds,
                            exhausted: true,
                            exhausted_slots,
                            exhausted_enfile: enfile,
                        });
                    }
                    failures.push((slot.index, format!("{error:#}")));
                }
            }
        }
    }
    Ok(AttachOutcome {
        successful,
        failures,
        completed,
        continuity_rounds,
        exhausted: false,
        exhausted_slots: BTreeSet::new(),
        exhausted_enfile: false,
    })
}

/// Dense provider-object id for one slot's `SLOT_OBJECT` cell (v081
/// nesting suppression): `PinnedObjectId + 1`, so 0 stays unknown.
/// `PinnedObjectId`s are capture-monotonic and never reused, so two
/// live objects never share a cell value; `u32::MAX` wraps to
/// unknown (fail-open legacy for that object) instead of colliding.
pub(crate) fn slot_object_cell(object: PinnedObjectId) -> u32 {
    object.0.wrapping_add(1)
}

/// Record each target's provider object in `SLOT_OBJECT` before its
/// link goes live, so the first entry already nests correctly.
/// Sessions whose object carries no such map record nothing and
/// count exactly legacy. A failed cell warns on stderr and counts
/// legacy for that slot: a disclosed overcount beats hiding the
/// provider.
fn write_slot_objects(ebpf: &mut Ebpf, targets: &[Slot]) {
    let Some(map) = ebpf.map_mut("SLOT_OBJECT") else {
        return;
    };
    let Ok(mut cells) = Array::<_, u32>::try_from(map) else {
        return;
    };
    for slot in targets {
        let value = slot_object_cell(slot.object);
        let written = cells.set(slot.index, value, 0).is_ok()
            && matches!(cells.get(&slot.index, 0), Ok(read) if read == value);
        if !written {
            eprintln!(
                "p11scope: slot {} nesting untracked: cannot record its provider object; nested same-provider calls through it count legacy",
                slot.index
            );
        }
    }
}

/// Clear every replaced slot's count-only cell and read it back:
/// only an exact cleared state lets the new link go live. Returns
/// one named refusal per slot that did not clear; those slots must
/// not attach. Objects without the switch (Inventory, counter) or
/// with an unreadable shape clear nothing and refuse nothing: the
/// BPF cell read fails open (unset, so the probes run the cookie
/// descriptor), matching the attach gate.
pub(super) fn clear_count_only_switches(ebpf: &mut Ebpf, slots: &[Slot]) -> Vec<(u32, String)> {
    let Some(map) = ebpf.map_mut("SLOT_COUNT_ONLY") else {
        return Vec::new();
    };
    let Ok(mut switch) = Array::<_, u32>::try_from(map) else {
        return Vec::new();
    };
    let mut failed = Vec::new();
    for slot in slots {
        let cleared = (|| -> Result<()> {
            switch.set(slot.index, SLOT_COUNT_ONLY_CLEARED, 0)?;
            let read: u32 = switch.get(&slot.index, 0)?;
            anyhow::ensure!(
                read == SLOT_COUNT_ONLY_CLEARED,
                "read back {read}, expected cleared"
            );
            Ok(())
        })();
        if let Err(error) = cleared {
            failed.push((
                slot.index,
                format!(
                    "slot {} refused: cannot clear its count-only switch: {error:#}",
                    slot.index
                ),
            ));
        }
    }
    failed
}

impl Session {
    pub(super) fn current_static_sides(&self) -> BTreeSet<StaticEndpoint> {
        current_static_sides_from(&self.links)
    }

    /// Required slots whose `SLOT_COUNT_ONLY` cell reads set: the
    /// attested revalidation admits a retained slot narrowed to
    /// count-only exactly on these. Only slots whose retained entry
    /// differs from the plan slot pay the cell read: the sole
    /// in-tree writer always updates the retained entry with the
    /// switch, so no committed downgrade hides behind an identical
    /// entry. A set switch under an identical retained entry is also
    /// reachable through `downgrade_in_place`'s own refused commit —
    /// the write landed, the read-back failed or disagreed, and the
    /// retained entry stayed semantic — so refused slots are tracked
    /// in `count_only_disputed` and unioned below with zero extra
    /// cell reads; a retry reads already-set and stays disputed.
    /// Pure out-of-band writes (no in-session downgrade observed
    /// them) remain Packet 2 scope with the never-cleared switch. A
    /// missing/unreadable map reads as none set — no downgrade could
    /// have committed without it — and an unreadable cell keeps its
    /// strict equality check.
    pub(super) fn count_only_switched(&self, attached: &AttachedSemanticSet) -> BTreeSet<u32> {
        let mut switched = BTreeSet::new();
        let gate: Option<Array<_, u32>> = self
            .ebpf
            .map("SLOT_COUNT_ONLY")
            .and_then(|map| Array::try_from(map).ok());
        let Some(gate) = gate else {
            return switched;
        };
        let plan = attached.subset.plan();
        for required in attached.subset.required().values() {
            for index in required {
                let (Some(retained), Some(slot)) = (
                    self.retained_static.get(index),
                    plan.slots.get(*index as usize),
                ) else {
                    continue;
                };
                if retained.slot == *slot {
                    continue;
                }
                if gate.get(index, 0).is_ok_and(|cell| cell != 0) {
                    switched.insert(*index);
                }
            }
        }
        // Refused commits and observed set cells dispute attestation
        // without another map read: the identical-entry fast path
        // above never names them, but the I3 guard must still see
        // them.
        switched.extend(self.count_only_disputed.iter().copied());
        switched
    }

    pub(super) fn pid_attach_baseline(&mut self) -> Option<pid_continuity::AttachBaseline> {
        if !matches!(self.uprobe_scope, UProbeScope::OneProcess(_)) || self.mutation_stopped() {
            return None;
        }
        let loss = self.read_pid_health();
        let fault = self
            .pid_lifecycle
            .as_ref()
            .and_then(|tap| tap.facts().ok())
            .map(|facts| facts.fault_serial);
        let baseline = self.pid_pairs.prepare_baseline(loss, fault);
        if baseline.is_none()
            && let Some(tap) = &self.pid_lifecycle
        {
            tap.observe_failure();
        }
        baseline
    }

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
        // entry already nests correctly. Fail-open per slot (a
        // stderr note); see `write_slot_objects`.
        write_slot_objects(&mut self.ebpf, targets);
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

    /// Lifetime successful static endpoints (2 per fully-attached slot).
    pub fn attached_probes(&self) -> usize {
        self.successful_static.len()
    }

    /// True when static endpoints attached through multi group links.
    /// The backend is fixed at load, so this is exact: every static
    /// endpoint in the session shares it.
    pub fn static_multi_attached(&self) -> bool {
        self.backend == AttachBackend::Multi && !self.successful_static.is_empty()
    }
}
