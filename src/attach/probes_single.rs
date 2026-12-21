//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;
mod slot_objects;
#[cfg(test)]
pub(super) use slot_objects::slot_object_cell;
use slot_objects::write_slot_objects;
pub(super) use slot_objects::{clear_slot_objects, slot_attach_point};

pub(crate) use self::observed::*;

mod observed;
mod session_attach;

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
