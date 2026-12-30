//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Classify a swept member and attribute it.

use super::*;

/// How one snapshot's provider-candidate keys classify against the index.
#[derive(Default)]
pub(super) struct Classified<'a> {
    pub(super) matches: Vec<(ObjectKey, PinnedObjectId, Vec<&'a MapEntry>)>,
    pub(super) ineligible: Vec<(ObjectKey, AttributionLoss)>,
    pub(super) unexamined: BTreeSet<ObjectKey>,
    /// Examined keys whose ranges still need the `map_files` proof.
    pub(super) examined_pending: Vec<(ObjectKey, Vec<&'a MapEntry>)>,
}

impl Classified<'_> {
    /// The ranges of pending examined keys that need a stat, for an
    /// unpinned stat.
    pub(super) fn pending_ranges(&self, index: &KnownKeyIndex) -> Vec<(u64, u64)> {
        self.examined_pending
            .iter()
            .filter(|(key, _)| !index.key_is_identity(*key))
            .flat_map(|(_, group)| group.iter().map(|entry| (entry.start, entry.end)))
            .collect()
    }

    /// Settle the pending examined keys against `mapped`: a key whose
    /// every caller range ([`is_caller_range`]: its groups hold no other)
    /// stats to an identity a deep scan examined is examined;
    /// a key with a range that is no longer one mapping
    /// ([`RANGE_NOT_MAPPED`]) is returned (its mapping changed since the
    /// maps read: not a coverage gap); any other becomes unexamined.
    pub(super) fn settle_examined(
        &mut self,
        index: &KnownKeyIndex,
        mapped: &MappedIdentities,
    ) -> BTreeSet<ObjectKey> {
        let mut changed = BTreeSet::new();
        for (key, group) in std::mem::take(&mut self.examined_pending) {
            let proven = index.key_is_identity(key)
                || index.examined_identities(key).is_some_and(|files| {
                    group
                        .iter()
                        .all(|entry| match mapped.get(&(entry.start, entry.end)) {
                            Some(RangeProof::MapFiles(identity)) => files.contains(identity),
                            Some(RangeProof::Kernel(slot)) => index
                                .examined_slots
                                .get(&key)
                                .is_some_and(|slots| slots.contains(slot)),
                            _ => false,
                        })
                });
            if proven {
                continue;
            }
            if group.iter().any(|entry| {
                matches!(
                    mapped.get(&(entry.start, entry.end)),
                    Some(RangeProof::NotMapped)
                )
            }) {
                changed.insert(key);
            } else {
                self.unexamined.insert(key);
            }
        }
        changed
    }

    /// Whether any pending examined range read [`RANGE_NOT_MAPPED`].
    pub(super) fn pending_changed(&self, mapped: &MappedIdentities) -> bool {
        self.examined_pending.iter().any(|(_, group)| {
            group.iter().any(|entry| {
                matches!(
                    mapped.get(&(entry.start, entry.end)),
                    Some(RangeProof::NotMapped)
                )
            })
        })
    }
}

pub(super) fn classify_snapshot<'a>(
    index: &KnownKeyIndex,
    entries: &'a [MapEntry],
) -> Classified<'a> {
    let mut classified = Classified::default();
    for (key, group) in provider_groups(entries) {
        match index.classify(key) {
            KeyClass::Match(object) => classified.matches.push((key, object, group)),
            KeyClass::Ineligible(loss) => classified.ineligible.push((key, loss)),
            KeyClass::Examined => classified.examined_pending.push((key, group)),
            KeyClass::Unexamined => {
                classified.unexamined.insert(key);
            }
        }
    }
    classified
}

/// Whether every range of a matched group (its caller ranges: see
/// [`is_caller_range`]) is the held object's file. `overlay` marks a key
/// that needs the kernel proof: agreeing userspace identity still refuses
/// with the named loss (a stale overlay mapping keeps the fresh upper
/// `(dev, ino)`), and so does a ladder refusal marker.
pub(super) fn prove_match(
    expected: StatFileId,
    slots: Option<&BTreeSet<Slot>>,
    group: &[&MapEntry],
    mapped: &MappedIdentities,
    overlay: bool,
) -> Result<(), (AttributionLoss, String)> {
    // Without a proof on an overlay; another loss of the group goes before it.
    let mut unproven = None;
    for entry in group {
        match mapped.get(&(entry.start, entry.end)) {
            Some(RangeProof::MapFiles(identity)) if *identity == expected => {
                if overlay {
                    unproven.get_or_insert((
                        AttributionLoss::OverlayKernelUnavailable,
                        "a mapping matches the pinned object by userspace identity, but the \
                         key needs the kernel proof (overlayfs or an unproven filesystem): no \
                         userspace fallback"
                            .to_string(),
                    ));
                }
            }
            Some(RangeProof::Kernel(slot)) if slots.is_some_and(|slots| slots.contains(slot)) => {}
            Some(RangeProof::MapFiles(identity)) => {
                return Err((
                    AttributionLoss::IdentityMismatch,
                    format!(
                        "a mapping holds another file (st_dev {} st_ino {}, the pinned \
                         object is st_dev {} st_ino {}): a maps key collision",
                        identity.dev.word(),
                        identity.ino,
                        expected.dev.word(),
                        expected.ino
                    ),
                ));
            }
            Some(RangeProof::NotMapped) => {
                return Err((
                    AttributionLoss::MappingChanged,
                    "a mapping changed before its map_files entry was read".into(),
                ));
            }
            Some(RangeProof::Kernel(_)) | Some(RangeProof::KernelNone) => {
                return Err((
                    AttributionLoss::IdentityMismatch,
                    "a mapping does not prove the held object's anchor".into(),
                ));
            }
            Some(RangeProof::Unavailable(error)) => {
                return Err((
                    AttributionLoss::MapFilesUnavailable,
                    format!("the map_files identity of a mapping could not be read: {error}"),
                ));
            }
            Some(RangeProof::OverlayRefused) => {
                unproven.get_or_insert((
                    AttributionLoss::OverlayKernelUnavailable,
                    "a mapping needs the kernel proof (overlayfs or an unproven filesystem) \
                     and no kernel proof covered it"
                        .to_string(),
                ));
            }
            Some(RangeProof::WitnessDead) => {
                unproven.get_or_insert((
                    AttributionLoss::OverlayKernelUnavailable,
                    "a mapping needs the kernel proof (overlayfs or an unproven filesystem) \
                     and the kernel witness never answered"
                        .to_string(),
                ));
            }
            Some(RangeProof::AnotherFile) => {
                unproven.get_or_insert((
                    AttributionLoss::AnotherFile,
                    "the kernel says that a mapping is another file than the one with this \
                     number that was read"
                        .to_string(),
                ));
            }
            // The private witness session proved this range is the held
            // file in the kernel: joins like a sweep kernel proof.
            Some(RangeProof::Witnessed | RangeProof::WitnessedBelow) => {}
            None => {
                return Err((
                    AttributionLoss::MapFilesUnavailable,
                    "the map_files identity of a mapping was not read".into(),
                ));
            }
        }
    }
    unproven.map_or(Ok(()), Err)
}

pub(super) fn key_detail(key: ObjectKey) -> String {
    format!(
        "device {}:{} inode {}",
        key.device.major, key.device.minor, key.inode
    )
}

/// Whether `attribute_one` enforces the pre-work collection budget
/// gate. The serial executor confirms inside the call, so a stop means
/// the pid was never examined. The sharded driver confirms first and
/// replays the finished probe after, so its replays must classify on
/// merits: gating a replay would discard finished confirmations (and
/// cancelled/refused causes) as budget losses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributeGate {
    /// Gate before the probe runs; a stop files exactly one named
    /// `Budget` loss and runs nothing.
    PreWork,
    /// Classify the probe's finished answers; never consult the hook.
    Replay,
}

/// The stopped-before-work reason, shared by the serial gate and the
/// sharded admission gates so one pid reads the same everywhere.
pub(super) const UNREACHED_PID_REASON: &str =
    "the pass collection budget stopped before its mappings were examined";

/// One pid the pass never reached: exactly one named `Budget` loss, no
/// member, no unexamined keys (nothing was examined at all).
pub(crate) fn note_unreached_pid(out: &mut SweepAttribution, pid: u32) {
    let mut seen = BTreeSet::new();
    out.note_loss(
        pid,
        AttributionLoss::Budget,
        UNREACHED_PID_REASON.into(),
        &mut seen,
    );
}

/// The stopped-before-work confirmation the sharded admission gates
/// replay: the Lost branch files the named `Budget` loss (plus honest
/// unexamined keys from the phase-1 snapshot, which the serial gate
/// never classifies).
pub(crate) fn unreached_confirmation() -> Confirmation {
    Confirmation::Lost(AttributionLoss::Budget, UNREACHED_PID_REASON.into())
}

/// Attribute every unselected, swept process to this pass's pinned
/// objects. `sweep` is the phase-1 snapshot per pid (`unavailable` pids
/// carry an empty one); `selected` pids were deep-scanned and are never
/// attributed here.
pub(crate) fn attribute_unselected(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    probe: &mut dyn MemberProbe,
    budget: &mut CaptureWorkBudget,
) -> SweepAttribution {
    let mut out = SweepAttribution::default();
    let prove = index.map_files_keys();
    for (pid, phase_one) in sweep {
        // No loop-level budget break: `attribute_one` accounts every
        // pid it cannot reach as a named budget loss, so a stopped
        // budget never leaves an uncounted tail behind it.
        attribute_one(
            &mut out,
            *pid,
            phase_one,
            unavailable,
            selected,
            index,
            &prove,
            probe,
            budget,
            AttributeGate::PreWork,
        );
    }
    out
}

/// What the pinned-member entry did: attribution ran (read members
/// and losses from the attribution), or nothing ran because no
/// executable range names the pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedMemberOutcome {
    Attributed,
    PathAbsent,
}

/// One member's attribution against one required object named by its
/// retained manifest pin (demand path): selects candidate keys from
/// the pid's own phase-1 snapshot — executable caller ranges whose
/// usable path equals the pin's path or whose maps key is one of the
/// file's (it has one for each container that shares it) — builds the single-object [`KnownKeyIndex`]
/// over them, and runs [`attribute_one`] with empty
/// selected/unavailable sets and `prove` exactly those keys.
///
/// Selection is not proof: every candidate still passes the
/// confirmation re-read and `prove_match` against the retained fd's
/// identity (or the same identity-key shortcut the pass takes), so a
/// wrong candidate only costs proof work. The path disjunct covers
/// filesystems where the mapped device differs from the pin's
/// (btrfs); the key disjunct covers lexically different spellings of
/// the same file (symlinks). Both use the codebase's own comparators
/// ([`target_paths_equal`], [`ObjectKey`] equality).
///
/// No candidate key means the provider is absent from the fresh
/// snapshot: nothing is probed, nothing is filed, and the caller maps
/// [`PinnedMemberOutcome::PathAbsent`] to its unloaded vocabulary.
/// The budget gate is [`AttributeGate::PreWork`]: a collection stop
/// files one named `Budget` loss and runs nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_pinned_member(
    out: &mut SweepAttribution,
    pid: u32,
    phase_one: &[MapEntry],
    object: PinnedObjectId,
    pin_path: &str,
    pin_keys: &[ObjectKey],
    checks: &dyn ObjectChecks,
    probe: &mut dyn MemberProbe,
    budget: &mut CaptureWorkBudget,
) -> PinnedMemberOutcome {
    let mut candidates = BTreeSet::new();
    for entry in phase_one.iter().filter(|entry| is_caller_range(entry)) {
        let path_hit = entry
            .raw_path
            .as_deref()
            .is_some_and(|raw| match mapped_path(raw) {
                MappedPath::Usable(path) => path
                    .to_str()
                    .is_some_and(|path| target_paths_equal(path, pin_path)),
                MappedPath::Unusable { .. } => false,
            });
        if path_hit || pin_keys.contains(&ObjectKey::of(entry)) {
            candidates.insert(ObjectKey::of(entry));
        }
    }
    if candidates.is_empty() {
        return PinnedMemberOutcome::PathAbsent;
    }
    let index = KnownKeyIndex::single_object(candidates.iter().copied(), object, checks);
    attribute_one(
        out,
        pid,
        phase_one,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &candidates,
        probe,
        budget,
        AttributeGate::PreWork,
    );
    PinnedMemberOutcome::Attributed
}

/// One swept pid's attribution: [`attribute_unselected`]'s loop body. Its
/// only inputs beyond the pid's own phase-1 snapshot and the pass's index
/// are the probe's answers and the budget, so the sharded confirmation
/// (C7 A5) can run it once against a shard's recorded reads and again,
/// in pid order, against the capture budget. The [`AttributeGate`]
/// decides whether a collection stop short-circuits the probe (pre-work)
/// or the probe's finished answers classify on merits (replay).
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_one(
    out: &mut SweepAttribution,
    pid: u32,
    phase_one: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    probe: &mut dyn MemberProbe,
    budget: &mut CaptureWorkBudget,
    gate: AttributeGate,
) {
    if selected.contains(&pid) {
        return;
    }
    if unavailable.contains(&pid) {
        out.unavailable += 1;
        return;
    }
    if matches!(gate, AttributeGate::PreWork)
        && budget.has_collection_work()
        && !budget.poll_collection(phase_one.len() as u64 + 1)
    {
        // The pass stopped before this pid's turn: count it as a named
        // budget loss (its phase-1 snapshot was never examined), never
        // let it fall into the implicit examined-clean bucket a reached
        // pid with no matches lands in.
        note_unreached_pid(out, pid);
        return;
    }
    let mut seen = BTreeSet::new();
    let mut first = classify_snapshot(index, phase_one);
    // Ineligible known keys are attribution losses either way: the
    // process maps a provider object it cannot be attributed to.
    let note_ineligible = |out: &mut SweepAttribution,
                           seen: &mut BTreeSet<AttributionLoss>,
                           ineligible: &[(ObjectKey, AttributionLoss)]| {
        for (key, loss) in ineligible {
            out.note_loss(
                pid,
                *loss,
                format!(
                    "maps a known provider object ({}) that cannot be matched: {}",
                    key_detail(*key),
                    loss.label()
                ),
                seen,
            );
        }
    };
    // Usable phase-1 matches decide whether a confirmation is worth a
    // read. Without one, the phase-1 facts are the verdict: an unusable
    // (deleted) known mapping and any ineligible known key are named
    // losses, and unexamined keys are counted.
    let unusable: Vec<(ObjectKey, AttributionLoss)> = first
        .matches
        .iter()
        .filter_map(|(key, _, group)| usable_path(group).err().map(|loss| (*key, loss)))
        .collect();
    // No pin is needed to prove examined keys: a range that does not
    // stat to an examined identity only counts as unexamined. But a
    // range that is no longer one mapping means the snapshot is stale
    // (an unload, a remap or an exit since the sweep): only a re-read
    // can say which, so such a pid is confirmed like a match.
    let mut mapped = MappedIdentities::new();
    if unusable.len() == first.matches.len() {
        let ranges = first.pending_ranges(index);
        if !ranges.is_empty() {
            mapped = probe.stat_ranges(pid, &ranges, budget);
        }
    }
    if unusable.len() == first.matches.len() && !first.pending_changed(&mapped) {
        // A replayed failure still files: without this drain a Failed
        // confirmation carried for an Idle snapshot (e.g., a stopped
        // pid's admission refusal) would vanish as examined-clean.
        if let Some((loss, detail)) = probe.take_ready_loss() {
            out.note_loss(pid, loss, detail, &mut seen);
        }
        for (key, loss) in &unusable {
            out.note_loss(
                pid,
                *loss,
                format!(
                    "the mapping of {} is unusable for matching: {}",
                    key_detail(*key),
                    loss.label()
                ),
                &mut seen,
            );
        }
        note_ineligible(out, &mut seen, &first.ineligible);
        first.settle_examined(index, &mapped);
        out.note_unexamined(pid, &first.unexamined);
        return;
    }
    out.probed += 1;
    let read = match probe.confirm(pid, prove, budget) {
        Confirmation::Confirmed(read) => read,
        Confirmation::Exited => {
            out.exited.insert(pid);
            return;
        }
        Confirmation::Lost(loss, detail) => {
            out.note_loss(pid, loss, detail, &mut seen);
            // Nothing was proven: pending examined keys are unexamined.
            first.settle_examined(index, &MappedIdentities::new());
            out.note_unexamined(pid, &first.unexamined);
            return;
        }
    };
    let mut confirmed = classify_snapshot(index, &read.entries);
    for key in confirmed.settle_examined(index, &read.mapped) {
        out.note_loss(
            pid,
            AttributionLoss::MappingChanged,
            format!(
                "a confirmed range of {} was no longer one mapping when its map_files \
                 entry was read",
                key_detail(key)
            ),
            &mut seen,
        );
    }
    note_ineligible(out, &mut seen, &confirmed.ineligible);
    let mut objects = Vec::new();
    for (key, object, group) in &confirmed.matches {
        let proven = match index.match_identity(*key) {
            Some(_) if index.key_is_identity(*key) => Ok(()),
            Some(expected) => prove_match(
                expected,
                index.match_slots.get(key),
                group,
                &read.mapped,
                index.is_overlay_key(*key),
            ),
            None => Err((
                AttributionLoss::KeyRejected,
                "the key lost its proof".into(),
            )),
        };
        if let Err((loss, detail)) = proven {
            out.note_loss(
                pid,
                loss,
                format!("{}: {detail}", key_detail(*key)),
                &mut seen,
            );
            continue;
        }
        match usable_path(group) {
            Ok(path) => objects.push(MatchedObject {
                key: *key,
                object: index.proven_object(*key, *object, &read.mapped, group),
                path,
                double_loaded: duplicate_exec_coverage(group),
            }),
            Err(loss) => out.note_loss(
                pid,
                loss,
                format!(
                    "the confirmed mapping of {} is unusable for matching: {}",
                    key_detail(*key),
                    loss.label()
                ),
                &mut seen,
            ),
        }
    }
    out.note_unexamined(pid, &confirmed.unexamined);
    if objects.is_empty() {
        // Unloaded before the confirmation (no loss), or every known
        // mapping was unusable (already counted above).
        return;
    }
    out.members.push(SweptMember {
        pid,
        start_time: read.start_time,
        exe: read.exe,
        objects,
        unexamined: confirmed.unexamined.len(),
    });
}

/// The first snapshot decides preparation only; fresh confirmation maps
/// remain the sole source of a matched caller's facts.
pub(crate) enum PreparationKind {
    Settled,
    Idle(Vec<(u64, u64)>),
    Confirm,
}

pub(crate) fn preparation_kind(
    pid: u32,
    phase_one: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
) -> PreparationKind {
    if selected.contains(&pid) || unavailable.contains(&pid) {
        return PreparationKind::Settled;
    }
    let first = classify_snapshot(index, phase_one);
    if first
        .matches
        .iter()
        .any(|(_, _, group)| usable_path(group).is_ok())
    {
        PreparationKind::Confirm
    } else {
        let ranges = first.pending_ranges(index);
        if ranges.is_empty() {
            PreparationKind::Settled
        } else {
            PreparationKind::Idle(ranges)
        }
    }
}

pub(crate) fn idle_needs_promotion(
    index: &KnownKeyIndex,
    phase_one: &[MapEntry],
    mapped: &MappedIdentities,
) -> bool {
    classify_snapshot(index, phase_one).pending_changed(mapped)
}

/// Recheck every matched object once, after every confirmation read: a
/// changed (or unverifiable) object drops its sweep attributions, and a
/// member left with none becomes an `object_changed` loss. Returns the
/// dropped objects with the reason, for their gaps.
pub(crate) fn retain_unchanged(
    attribution: &mut SweepAttribution,
    checks: &dyn ObjectChecks,
) -> Vec<(PinnedObjectId, String)> {
    let objects: BTreeSet<PinnedObjectId> = attribution
        .members
        .iter()
        .flat_map(|member| member.objects.iter().map(|object| object.object))
        .collect();
    let mut dropped = Vec::new();
    for object in objects {
        match checks.unchanged(object) {
            Ok(true) => {}
            Ok(false) => dropped.push((
                object,
                "the pinned object changed after the confirmation reads".to_string(),
            )),
            Err(error) => dropped.push((
                object,
                format!("the pinned object could not be rechecked: {error}"),
            )),
        }
    }
    if dropped.is_empty() {
        return dropped;
    }
    let gone: BTreeSet<PinnedObjectId> = dropped.iter().map(|(object, _)| *object).collect();
    let members = std::mem::take(&mut attribution.members);
    for mut member in members {
        let before = member.objects.len();
        member
            .objects
            .retain(|object| !gone.contains(&object.object));
        if member.objects.len() < before {
            let mut seen: BTreeSet<AttributionLoss> = attribution
                .member_losses
                .get(&member.pid)
                .map(|(loss, _)| *loss)
                .into_iter()
                .collect();
            attribution.note_loss(
                member.pid,
                AttributionLoss::ObjectChanged,
                "a matched provider object changed after its confirmation".into(),
                &mut seen,
            );
        }
        if !member.objects.is_empty() {
            attribution.members.push(member);
        }
    }
    dropped
}

/// Whether `entry` is a range that makes its process a caller of the
/// object at its key, and so the only kind of range a key must prove
/// (owner ruling A6, 2026-10-05: exec-only proof ranges): a file-backed
/// provider-candidate mapping with the `x` permission. A key's
/// non-executable ranges are neither proved nor counted — not for a
/// matched key (attribution), not for an examined key (coverage) — so a
/// process mapping a provider only without `x` is not its caller, and a
/// maps-key collision on a data range cannot cost an edge whose executable
/// ranges are the held file.
///
/// This is the one rule for which ranges a key brings: phase-1 and
/// confirmed classification ([`provider_groups`]) and the confirmation's
/// proof reads ([`proof_ranges`]) both use it, and any other identity
/// backend must take its range set from the same place (I7).
pub(crate) fn is_caller_range(entry: &MapEntry) -> bool {
    is_provider_mapping(entry) && entry.permissions[2] == b'x'
}

/// The caller ranges ([`is_caller_range`]) of one snapshot by key, each key
/// once, with its entries in maps order (for the proof, double-load
/// evidence and the path). A key with no caller range has no group.
pub(super) fn provider_groups(entries: &[MapEntry]) -> BTreeMap<ObjectKey, Vec<&MapEntry>> {
    let mut groups: BTreeMap<ObjectKey, Vec<&MapEntry>> = BTreeMap::new();
    for entry in entries.iter().filter(|entry| is_caller_range(entry)) {
        groups.entry(ObjectKey::of(entry)).or_default().push(entry);
    }
    groups
}

/// The ranges whose `map_files` identity a confirmation reads: every
/// caller range ([`is_caller_range`]) under a key in `prove`, each once,
/// in maps order (the order the work budget is charged in).
pub(crate) fn proof_ranges(entries: &[MapEntry], prove: &BTreeSet<ObjectKey>) -> Vec<(u64, u64)> {
    let mut seen = BTreeSet::new();
    entries
        .iter()
        .filter(|entry| is_caller_range(entry) && prove.contains(&ObjectKey::of(entry)))
        .map(|entry| (entry.start, entry.end))
        .filter(|range| seen.insert(*range))
        .collect()
}

/// Whether a group's pathname can attribute: every caller range of the
/// object must carry a usable path. `Err(DeletedMapping)` for ` (deleted)`,
/// `Err(KeyRejected)` for any other unusable spelling.
pub(super) fn usable_path(group: &[&MapEntry]) -> Result<String, AttributionLoss> {
    let mut path = None;
    for entry in group {
        let Some(raw) = entry.raw_path.as_deref() else {
            return Err(AttributionLoss::KeyRejected);
        };
        match mapped_path(raw) {
            MappedPath::Usable(usable) => {
                path.get_or_insert_with(|| usable.display().to_string());
            }
            MappedPath::Unusable { reason } if reason == "deleted mapping" => {
                return Err(AttributionLoss::DeletedMapping);
            }
            MappedPath::Unusable { .. } => return Err(AttributionLoss::KeyRejected),
        }
    }
    path.ok_or(AttributionLoss::KeyRejected)
}

/// Whether a maps-read refusal is a capture ceiling or deadline (a
/// `budget` loss) rather than an unreadable process.
pub(crate) fn budget_refusal(reason: &str) -> bool {
    [
        IO_CEILING_REASON,
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        SCAN_CLOCK_REASON,
        MAPS_CEILING_REASON,
        MAPS_ENTRY_CEILING_REASON,
    ]
    .contains(&reason)
}
