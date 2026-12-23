//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/retire.rs

use super::*;

/// What one detach failure quarantines (ruling JK-22a): only the failed
/// link's own attach unit refuses future attachment, with its reason;
/// unrelated targets keep admitting. Unattributed failures (terminal
/// transfer, worker drive, diagnostic/raw/btf links) quarantine globally
/// and keep the previous session-wide refusal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DetachQuarantine {
    /// A static slot whose detach failed; refuses only that slot index.
    Slot(u32),
    /// A dynamic hook whose detach failed; refuses only that identity.
    /// The key omits program/ABI by design, so entry/return (and a loader
    /// hook with an identical tuple) share it; over-refusal only,
    /// fail-closed, never a double attach.
    Dynamic {
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    },
    /// An unattributed failure; refuses every future attachment.
    Global,
}

impl DetachQuarantine {
    /// The attach units one detached link quarantines when its detach
    /// fails. Static links quarantine their slots; dynamic links their
    /// hook identity; links with neither quarantine globally.
    pub(in crate::attach) fn of_link(link: &RegisteredLink) -> Vec<DetachQuarantine> {
        match link {
            RegisteredLink::UProbe { slot, .. } => vec![DetachQuarantine::Slot(*slot)],
            RegisteredLink::MultiUProbe { slots, .. } => slots
                .iter()
                .map(|slot| DetachQuarantine::Slot(*slot))
                .collect(),
            RegisteredLink::DynamicUProbe {
                context,
                object,
                file_offset,
                cookie,
                ..
            } => vec![DetachQuarantine::Dynamic {
                context: context.get(),
                object: *object,
                file_offset: *file_offset,
                cookie: *cookie,
            }],
            RegisteredLink::RawTracePoint { .. }
            | RegisteredLink::BtfTracePoint { .. }
            | RegisteredLink::DiagnosticUProbe { .. } => vec![DetachQuarantine::Global],
        }
    }
}

/// What one attach entry point proposes to add, for quarantine admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProposedAttachment {
    /// No addition (idempotent no-op); always admitted.
    None,
    /// Static slot indices (preflight, attach).
    Slots(Vec<u32>),
    /// One dynamic hook identity (loader, export).
    Dynamic {
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    },
    /// A diagnostic probe.
    Diagnostic,
}

/// Per-target admission over the detach quarantine: a proposal is refused
/// only when it touches a quarantined unit, naming the unit and the
/// recorded detach reason; unrelated targets are admitted. A global
/// quarantine refuses every addition, as before.
pub(crate) fn attachment_admission_for(
    quarantine: &BTreeSet<DetachQuarantine>,
    reasons: &BTreeMap<DetachQuarantine, String>,
    proposed: &ProposedAttachment,
) -> Result<()> {
    if matches!(proposed, ProposedAttachment::None) {
        return Ok(());
    }
    if quarantine.contains(&DetachQuarantine::Global) {
        bail!(
            "new producer attachment is refused after a detach bookkeeping failure; start a new session"
        );
    }
    let reason_of = |key: &DetachQuarantine| {
        reasons
            .get(key)
            .map(|reason| crate::render::escape_controls(reason).into_owned())
            .unwrap_or_else(|| "unknown detach failure".to_string())
    };
    match proposed {
        ProposedAttachment::None => Ok(()),
        ProposedAttachment::Slots(proposed) => {
            let hit: Vec<u32> = proposed
                .iter()
                .copied()
                .filter(|slot| quarantine.contains(&DetachQuarantine::Slot(*slot)))
                .collect();
            if let Some(first) = hit.first() {
                let slots = hit
                    .iter()
                    .map(|slot| format!("slot {slot}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "attachment refused: {slots} quarantined after detach failure: {}",
                    reason_of(&DetachQuarantine::Slot(*first))
                );
            }
            Ok(())
        }
        ProposedAttachment::Dynamic {
            context,
            object,
            file_offset,
            cookie,
        } => {
            let key = DetachQuarantine::Dynamic {
                context: *context,
                object: *object,
                file_offset: *file_offset,
                cookie: *cookie,
            };
            if quarantine.contains(&key) {
                bail!(
                    "attachment refused: dynamic hook (context {context}, object {}, \
                     offset {file_offset:#x}, cookie {cookie:#x}) quarantined after detach \
                     failure: {}",
                    object.0,
                    reason_of(&key)
                );
            }
            Ok(())
        }
        ProposedAttachment::Diagnostic => Ok(()),
    }
}

/// Quarantines attach units under one reason into owned collections (first
/// reason per unit wins). Shared by the record path and the unattributed
/// worker path; production `Session::quarantine_units` delegates here.
pub(in crate::attach) fn quarantine_units_into(
    quarantine: &mut BTreeSet<DetachQuarantine>,
    reasons: &mut BTreeMap<DetachQuarantine, String>,
    keys: Vec<DetachQuarantine>,
    reason: &str,
) {
    for key in keys {
        reasons
            .entry(key.clone())
            .or_insert_with(|| reason.to_string());
        quarantine.insert(key);
    }
}

/// Records one detach failure into owned quarantine collections: the message
/// plus the quarantined units. Production `Session::record_detach_failure`
/// delegates here; tests call this directly (no Session/BPF needed).
pub(in crate::attach) fn record_detach_quarantine(
    quarantine: &mut BTreeSet<DetachQuarantine>,
    reasons: &mut BTreeMap<DetachQuarantine, String>,
    failures: &mut Vec<String>,
    keys: Vec<DetachQuarantine>,
    message: String,
) {
    quarantine_units_into(quarantine, reasons, keys, &message);
    failures.push(message);
}

/// Partitions proposed slot indices by quarantine: quarantined indices are
/// returned separately for per-slot failure records while unrelated targets
/// proceed; a global quarantine refuses the whole batch, as before.
pub(in crate::attach) fn partition_slots(
    quarantine: &BTreeSet<DetachQuarantine>,
    reasons: &BTreeMap<DetachQuarantine, String>,
    proposed: &[u32],
) -> Result<(Vec<u32>, Vec<u32>)> {
    if proposed.is_empty() {
        attachment_admission_for(quarantine, reasons, &ProposedAttachment::None)?;
        return Ok((Vec::new(), Vec::new()));
    }
    if quarantine.contains(&DetachQuarantine::Global) {
        // Whole-batch, as before: reuse the exact global refusal.
        return attachment_admission_for(
            quarantine,
            reasons,
            &ProposedAttachment::Slots(proposed.to_vec()),
        )
        .map(|()| (Vec::new(), Vec::new()));
    }
    let mut admitted = Vec::new();
    let mut quarantined = Vec::new();
    for slot in proposed {
        if quarantine.contains(&DetachQuarantine::Slot(*slot)) {
            quarantined.push(*slot);
        } else {
            admitted.push(*slot);
        }
    }
    Ok((admitted, quarantined))
}

/// Whether the quarantine stops all future attachment: only a global
/// quarantine does (unattributed failures keep the session-wide refusal);
/// per-target Slot/Dynamic quarantines admit unrelated targets.
/// Retired slots whose probes are provably gone: `blocked` folds the
/// Multi-only, native-retirement and group-deferral gates (see
/// [`Session::revival_detached`]); a global detach quarantine clears
/// nothing, and the survivors need no covering link, no retained
/// static target and no per-slot quarantine. A quarantined slot never
/// re-clears: the next admission takes a fresh slot instead of looping
/// a refused re-attach.
pub(in crate::attach) fn revival_detached_from(
    links: &[RegisteredLink],
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    quarantine: &BTreeSet<DetachQuarantine>,
    blocked: bool,
    retired: &BTreeSet<usize>,
) -> BTreeSet<u32> {
    if blocked || quarantine.contains(&DetachQuarantine::Global) {
        return BTreeSet::new();
    }
    retired
        .iter()
        .filter_map(|position| {
            let slot = u32::try_from(*position).ok()?;
            if links_cover_slot(links, slot)
                || retained.contains_key(&slot)
                || quarantine.contains(&DetachQuarantine::Slot(slot))
            {
                return None;
            }
            Some(slot)
        })
        .collect()
}

/// Whether any START row names `slot`. Map or iteration failures read
/// as a match: finality needs proof, not absence of evidence.
pub(in crate::attach) fn start_rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
    let map = match crate::bpf_maps::call_starts::start::map(ebpf) {
        Some(map) => map,
        None => return true,
    };
    let starts: HashMap<_, p11scope_ebpf_common::StartKey, p11scope_ebpf_common::CallStart> =
        match HashMap::try_from(map) {
            Ok(starts) => starts,
            Err(_) => return true,
        };
    starts.iter().any(|entry| match entry {
        Ok((key, _)) => key.slot == slot,
        Err(_) => true,
    })
}

/// Whether any OBJECT_START row names `slot`. Values are opaque bytes
/// to the scan; failures read as a match, as for START.
pub(in crate::attach) fn object_start_rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
    let map = match crate::bpf_maps::call_starts::object_start::map(ebpf) {
        Some(map) => map,
        None => return true,
    };
    let starts: HashMap<
        _,
        p11scope_ebpf_common::StartKey,
        [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
    > = match HashMap::try_from(map) {
        Ok(starts) => starts,
        Err(_) => return true,
    };
    starts.iter().any(|entry| match entry {
        Ok((key, _)) => key.slot == slot,
        Err(_) => true,
    })
}

/// Detaches each concrete registered link in producer order. A program can
/// own many links (one per static or dynamic slot), so ordering the producers
/// is not enough: every individual link must receive one best-effort attempt.
/// Detach order shared by the test helper below and the production
/// selective-detach loop: entries before returns, lifecycle hooks with
/// the entries, raw tracepoints and instance hooks last.
pub(in crate::attach) fn detach_producer_order(producer: &ProducerProgram) -> u8 {
    match producer {
        ProducerProgram::UProbe("p11_entry" | "p11_counter_bank_entry") => 0,
        ProducerProgram::UProbe("p11_entry_ia32") => 1,
        ProducerProgram::UProbe("p11_entry_template") => 2,
        ProducerProgram::UProbe("p11_entry_template_types") => 3,
        ProducerProgram::UProbe("p11_entry_template_pair") => 4,
        ProducerProgram::BtfTracePoint("task_newtask") => 5,
        ProducerProgram::UProbe("p11_return" | "p11_counter_bank_return") => 6,
        ProducerProgram::RawTracePoint(_) => 8,
        ProducerProgram::InstanceHook(_) => 9,
        _ => 7,
    }
}
