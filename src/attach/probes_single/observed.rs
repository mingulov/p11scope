//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/probes_single.rs

use super::*;

/// Ordinary/counter attach scheduling over injected link I/O, without a
/// journal selection: every caller through this entry stays on ordinary
/// roots. Production singles sessions and journal tests call
/// [`attach_targets_observed_with_roots_journal`] with the session's
/// journal selection instead.
#[allow(clippy::too_many_arguments)] // Same explicit seam as the journal entry below.
pub(in crate::attach) fn attach_targets_observed_with_roots(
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
pub(in crate::attach) fn attach_targets_observed_with_roots_journal(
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

/// Clear every replaced slot's count-only cell and read it back:
/// only an exact cleared state lets the new link go live. Returns
/// one named refusal per slot that did not clear; those slots must
/// not attach. Objects without the switch (Inventory, counter) or
/// with an unreadable shape clear nothing and refuse nothing: the
/// BPF cell read fails open (unset, so the probes run the cookie
/// descriptor), matching the attach gate.
pub(in crate::attach) fn clear_count_only_switches(
    ebpf: &mut Ebpf,
    slots: &[Slot],
) -> Vec<(u32, String)> {
    let Some(map) = crate::bpf_maps::count_only::switches::map_mut(ebpf) else {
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
