//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

mod closing_generation;
mod exclusion;
mod known_plain;
mod stop_reasons;
mod view_entry;
pub(in crate::discovery::scan) use self::closing_generation::*;
pub(crate) use self::exclusion::*;
#[cfg(test)]
pub(in crate::discovery::scan) use self::known_plain::plain_rule;
use self::known_plain::{known_plain_files, note_plain_file};
pub(crate) use self::stop_reasons::*;
pub(crate) use self::view_entry::*;

/// Sub-stage wall time inside one member scan, accumulated per
/// thread only while `P11SCOPE_STAGE_TIMINGS=1` (the same gate as
/// the stage readout): [maps, open+key guard, held+range guard,
/// provider facts, snapshot reads, table/interface detection].
/// Busy-host diagnosis only; never rendered in any document.
pub(crate) mod substage {
    use std::cell::Cell;
    use std::time::Instant;

    thread_local! {
        static TOTALS: Cell<[u64; 6]> = const { Cell::new([0; 6]) };
        static ENABLED: Cell<Option<bool>> = const { Cell::new(None) };
    }

    pub(crate) fn enabled() -> bool {
        ENABLED.with(|flag| {
            flag.get().unwrap_or_else(|| {
                let on = crate::inspect_system::stage_timings_requested();
                flag.set(Some(on));
                on
            })
        })
    }

    pub(crate) fn add(bucket: usize, start: Instant) {
        if !enabled() {
            return;
        }
        TOTALS.with(|totals| {
            let mut values = totals.get();
            values[bucket] = values[bucket]
                .saturating_add(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
            totals.set(values);
        });
    }

    pub(crate) fn take() -> [u64; 6] {
        TOTALS.with(|totals| totals.replace([0; 6]))
    }
}

pub(super) fn scan_view_examined_mode(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
    mut custody: Option<(&mut super::kernel_identity::ExaminedCustody, u64)>,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    // First: consume the engine's held mark for this scan, so each mark
    // is taken exactly once, on every path (even the refusals below).
    // A held view is frozen mid-loader: its empty decode proves no absence.
    let view_held = budget.take_scan_view_held();
    if crate::run::capture_diagnostics_env_on() {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: decode-scan pid={} held={}",
            request.pid, view_held
        ));
    }
    if request.pid != view.pid() {
        return Err("scan request pid does not match its process view".into());
    }
    if !view.still_the_same() {
        return Err(exited_before_discovery(request.pid));
    }
    let started = Instant::now();
    let pid = request.pid;
    let refused_initial = |reason: String| {
        let mut skipped = vec![scan_skip(
            "capture discovery",
            format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: {reason}"),
        )];
        if capture_scan_reason(&reason) {
            skipped.push(scan_skip("capture discovery", reason));
        }
        (
            ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped,
                scan_ms: started.elapsed().as_millis() as u64,
            },
            Vec::new(),
            false,
            BTreeSet::new(),
        )
    };
    let sub_maps = Instant::now();
    let maps = match acquire_scan_maps(view, budget, io) {
        Ok(maps) => maps,
        Err(error) if error.empty_snapshot => match classify_empty_maps_snapshot(view, io) {
            Ok(EmptyMapsClass::KernelThread) => {
                budget.note_kernel_thread_absence();
                return Ok((
                    ScanOutcome::Scanned {
                        modules: Vec::new(),
                        skipped: Vec::new(),
                        scan_ms: started.elapsed().as_millis() as u64,
                    },
                    Vec::new(),
                    false,
                    BTreeSet::new(),
                ));
            }
            Ok(EmptyMapsClass::Refuse) => return Ok(refused_initial(error.reason)),
            // A zombie leader with one live survivor scans the
            // survivor's maps instead of exiting; every other
            // unproven shape keeps the exact existing error.
            Err(error) => match acquire_cold_survivor_maps(view, budget, io) {
                Some(maps) => maps,
                None => return Err(error),
            },
        },
        Err(error) => return Ok(refused_initial(error.reason)),
    };
    let map_index = match index_maps_or_refuse(&maps, budget) {
        Ok(index) => index,
        Err(reason) => return Ok(refused_initial(reason)),
    };
    // View-collapse fix4: this scan's own provider shape, read from the
    // same initial maps the candidate groups below come from — never a
    // caller-side pre-read, so churn between the sweep and this read
    // cannot credit a shape this scan never saw.
    let own_shape: BTreeSet<ObjectKey> = maps
        .iter()
        .filter(|entry| is_provider_mapping(entry))
        .map(ObjectKey::of)
        .collect();
    substage::add(0, sub_maps);
    let mut modules = Vec::new();
    let mut examined: Vec<ExaminedObject> = Vec::new();
    let mut dependencies = BTreeMap::new();
    let mut skipped = Vec::new();
    // Provider files visited but left with no decoded table because a
    // table-decode admission refused them: the counted remainder gap
    // below names them instead of leaving each file's no-table row to
    // imply its table is missing.
    let mut undecoded_ceiling_files = 0usize;
    let mut foreign_failures: Vec<ForeignOpenFailure> = Vec::new();
    // Group construction also consumes the capture's existing work allowance.
    if let Err(reason) = budget.spend(maps.len() as u64) {
        return Ok(refused_initial(reason.into()));
    }
    // The closing bracket's generation check is bought now, before the
    // scan's work can spend the allowance it would need; a refused
    // reservation stops the view before it acquires memory.
    let Some(mut closing) = ClosingGeneration::reserve(budget) else {
        let reason = budget.stopped_reason().unwrap_or(COLLECTION_STOP_REASON);
        return Ok(refused_initial(reason.into()));
    };
    // `/proc/<pid>/mem` is gated by PTRACE_MODE_ATTACH and Yama; losing it costs the
    // tables, never the object inventory (spec §4.1 step 3). Only an access refusal is
    // a ptrace refusal — a pid that died mid-scan gets its own label.
    let (mem, unavailable) = if scan_memory {
        let mem = match view.run_while_same(|| io.open_mem(view, budget)) {
            Ok(mem) => mem,
            Err(reason) => {
                return Ok(refused_initial(format!(
                    "{SCAN_GENERATION_CHANGED_REASON}: {reason}"
                )));
            }
        };
        // A mem open that proves the whole original process exited
        // takes the exited error path (the engine drops the view
        // silently, like a pid that exited before discovery) instead of
        // latching a global `scan_unavailable`: the ordinary end of a
        // process is never a memory-unreadable loss. The ruling's
        // per-class count for this silent path is owned by MT-EXIT-SCAN
        // and is not the exit ledger's descendant gaps. A short-lived
        // child exiting mid-scan — reaped (`ENOENT`), zombie (`ESRCH`),
        // or churning through the cold-filesystem exit states — must not
        // fail a never-mapped cell, while a live group's refusal stays
        // loud (the pin proves the group, never just its leader).
        if let Err(error) = &mem
            && mem_open_exited_for_view(view, pid, error, budget.effective_deadline_ns())
        {
            return Err(exited_before_discovery(pid));
        }
        let unavailable = mem.as_ref().err().map(|error| {
            let (class, publishes) = mem_unavailable(error);
            if class == "ptrace" {
                crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
            }
            if publishes {
                skipped.push(Skipped {
                    subject: mem_open_subject(pid),
                    reason: error.to_string(),
                });
            }
            class
        });
        (mem.ok(), unavailable)
    } else {
        (None, None)
    };

    let mut wanted = request.hooks.names();
    wanted.extend(standard_function_names());
    wanted.sort_unstable();
    wanted.dedup();
    let hint_ids: Vec<Option<(u64, u64)>> =
        request.hints.iter().map(|h| hint_identity(h)).collect();
    let mut hint_matched = vec![false; request.hints.len()];
    // `--exclude-module`: full paths resolve once to observer (device, inode)
    // (follow symlinks, like `--module`); bare names match by basename or ELF
    // soname below. Unresolvable paths match nothing (reported as unmatched
    // by the caller aggregating `budget.excluded()`).
    let exclude_paths: ExcludePaths = budget
        .excludes()
        .iter()
        .filter(|e| e.as_os_str().as_bytes().contains(&b'/'))
        .filter_map(|e| {
            std::fs::metadata(e)
                .ok()
                .map(|m| (e.clone(), m.dev(), m.ino()))
        })
        .collect();
    let exclude_names: ExcludeNames = budget
        .excludes()
        .iter()
        .filter(|e| !e.as_os_str().as_bytes().contains(&b'/'))
        .map(|e| (e.clone(), e.as_os_str().as_bytes().to_vec()))
        .collect();

    let groups = candidate_groups(&maps);
    // One mount-table read serves every object this scan opens (H-3).
    let mut mounts = crate::process::MountTableCache::default();
    // Oldest-unfinished-first: objects an earlier pass left unfinished
    // scan before new ones (stable otherwise), so small new objects
    // cannot starve them. Without unfinished cursors this keeps B-tree
    // order exactly.
    let ordered = budget.order_groups_for_resume(pid, view.start_time(), groups);
    // Staged decode-cursor writes, recorded after the bracket accepts
    // their modules (rejected decodes never ride the bundle).
    let mut pending_cursors: Vec<PendingCursor> = Vec::new();
    // The view's executable image, read once for cursor keys (an exec
    // keeps pid and start time, so the image disambiguates it). One
    // classification readlink per scanned view, like the existing
    // stat/exe classification reads; single-shot scans skip it.
    let mut view_exec: Option<Option<Vec<u8>>> = None;
    // Retire provably ineligible cursors at this scan's own lifecycle
    // boundaries (no new process I/O: the fresh maps and the view's
    // pinned generation prove all three): a reused pid drops its older
    // generations, and objects the maps no longer cover drop theirs.
    // Pids this scan never touches keep theirs until cap pressure or a
    // later scan retires them.
    if budget.resume_armed()
        && let Some(start_time) = view.start_time()
    {
        budget.drop_superseded_decode_cursors(pid, start_time);
        let mapped: BTreeSet<(Device, u64)> = maps
            .iter()
            .map(|entry| (entry.device, entry.inode))
            .collect();
        budget.drop_unmapped_decode_cursors(pid, start_time, &mapped);
    }
    // One mount-namespace plus one root comparison serve every pre-open
    // consult below. Charged: the comparisons are consult work even when
    // no group consults.
    let _ = budget.spend(1);
    let consult_same_mount_ns = preopen_same_mount_ns(view);
    let _ = budget.spend(1);
    let consult_same_root = preopen_same_root(view);
    // Hinted, excluded and custody-held runs need every file open.
    let known_plain = if custody.is_none()
        && request.hints.is_empty()
        && exclude_paths.is_empty()
        && exclude_names.is_empty()
        && !preopen_consult_forced()
    {
        known_plain_files(io, view, &ordered, request.hooks, budget)
    } else {
        BTreeMap::new()
    };
    // A provider object the first read could not open, identify, guard
    // or read: its listing below is then incomplete.
    let mut first_read_lost = false;
    for (key, group) in ordered {
        if budget.scan_stopped() {
            break;
        }
        if budget.check_deadline_now().is_some() {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(scan_skip("capture discovery", reason.into()));
            }
            break;
        }
        // A group with no `/`-rooted pathname (memfd, pseudo-path) is still a real
        // object: it is recorded as skipped rather than silently dropped.
        let named = group
            .iter()
            .find_map(|entry| match map_index.resolve(entry.start) {
                Resolved::File { path, raw_path, .. } => Some((path, raw_path)),
                _ => None,
            });
        let mut usable = match &named {
            Some((MappedPath::Usable(path), _)) => Some(path.clone()),
            _ => None,
        };
        // Path equality is the stronger evidence, so it wins when both hold.
        let matched: Vec<(usize, HintMatch)> = (0..request.hints.len())
            .filter_map(|index| {
                if usable.as_deref() == Some(request.hints[index].as_path()) {
                    Some((index, HintMatch::Path))
                } else if hint_ids[index].is_some_and(|(inode, _)| inode == key.inode) {
                    Some((index, HintMatch::Inode))
                } else {
                    None
                }
            })
            .collect();
        let hinted = !matched.is_empty();
        // A file replaced on disk still renders its old mappings as
        // "<path> (deleted)". A `--module` hint naming that path matches
        // the group, so the scan names the replaced-file gap below
        // instead of reporting the hint as not mapped. The group still
        // has no usable path, so it is never opened or attached.
        let deleted_hint_matched: Vec<usize> = match &named {
            Some((MappedPath::Unusable { reason }, raw_path)) if reason == "deleted mapping" => {
                stripped_deleted_hint_matches(raw_path, request.hints)
            }
            _ => Vec::new(),
        };
        // F5: the exclusion match is evaluated before the `--module` hint
        // filter, so a disjoint `--exclude-module` is recorded as excluded —
        // never misreported as "matched no mapped file" — even for mappings
        // the narrowing skips. A narrowed-out mapping stays silent on every
        // pre-exclusion failure (it was never examined) and skips the scan
        // body once exclusion has been evaluated; with no excludes the old
        // fast path skips it before any open.
        let narrowed_out = !request.hints.is_empty() && !hinted && deleted_hint_matched.is_empty();
        let excludes_present = !exclude_paths.is_empty() || !exclude_names.is_empty();
        if narrowed_out && !excludes_present {
            continue;
        }
        // Path equality in the target view already confirms the hint
        // here. An inode-only candidate confirms only after the gate
        // below accepts it, so an unopenable or refused alias still
        // owes its miss instead of masking it.
        for (index, kind) in &matched {
            if *kind == HintMatch::Path {
                hint_matched[*index] = true;
            }
        }
        // The stripped-path match above is the same verbatim evidence as
        // a Path match: the hint named this mapping.
        for index in &deleted_hint_matched {
            hint_matched[*index] = true;
        }
        let subject = match &named {
            Some((_, raw_path)) => String::from_utf8_lossy(raw_path).into_owned(),
            None => format!(
                "device {}:{} inode {}",
                key.device.major, key.device.minor, key.inode
            ),
        };
        // A file replaced on disk still runs its old bytes while
        // mapped: open the VMA's own file through `map_files` and
        // prove it like-for-like, so a replaced provider joins the
        // ordinary scan body below with its replaced marker still
        // published. Only a proven file joins; a served stranger
        // refuses by name, and an attempt that never produced a
        // provable file (notably an unprivileged EPERM) keeps the
        // exact replaced-file gap below — byte-identical degradation.
        let mut deleted_open: Option<OpenedMappedObject> = None;
        let mut deleted_published: Option<String> = None;
        // A memfd rendering (`/memfd:name (deleted)`) is anonymous
        // memory, never a replaced disk file: it keeps the
        // replaced-file gap below, with no `map_files` attempt.
        let memfd = named.as_ref().is_some_and(|(_, raw_path)| {
            raw_path
                .strip_suffix(b" (deleted)".as_slice())
                .is_some_and(|prefix| prefix.starts_with(b"/memfd:"))
        });
        if usable.is_none()
            && !narrowed_out
            && !memfd
            && let Some((MappedPath::Unusable { reason }, raw_path)) = &named
            && reason == "deleted mapping"
            && group.iter().any(|entry| entry.permissions[2] == b'x')
        {
            match map_files_open_proven(io, view, key, &group, budget, &mut mounts) {
                Ok(opened) => {
                    if let Some(prefix) = raw_path.strip_suffix(b" (deleted)".as_slice()) {
                        deleted_published = Some(subject.clone());
                        usable = Some(PathBuf::from(std::ffi::OsStr::from_bytes(prefix)));
                        deleted_open = Some(opened);
                    }
                }
                Err(MapFilesRefusal::Refused(reason)) => {
                    skipped.push(Skipped {
                        subject: subject.clone(),
                        reason,
                    });
                    first_read_lost = true;
                    continue;
                }
                // The scan-side open never waits: only the pin side does.
                Err(MapFilesRefusal::Unproven(_) | MapFilesRefusal::Wait(_)) => {}
            }
        }
        let Some(usable) = usable else {
            if !narrowed_out {
                // A deleted mapping with executable code still mapped is
                // a running copy the scan cannot open or identify — the
                // file on disk was replaced while running — so the skip
                // names the replaced file as loss, never "not loss".
                let reason = match named {
                    Some((MappedPath::Unusable { reason }, _))
                        if reason == "deleted mapping"
                            && group.iter().any(|entry| entry.permissions[2] == b'x') =>
                    {
                        // A running copy that may be a provider: the
                        // first read cannot list it.
                        first_read_lost = true;
                        REPLACED_PROVIDER_REASON.into()
                    }
                    Some((MappedPath::Unusable { reason }, _)) => reason,
                    _ => NO_ABSOLUTE_PATHNAME_REASON.into(),
                };
                skipped.push(Skipped { subject, reason });
            }
            continue;
        };
        if deleted_open.is_none()
            && let Some(known) = known_plain.get(&key)
        {
            examined.push(*known);
            continue;
        }
        let path = usable.display().to_string();
        // Pre-open consult: reuse proven facts for this exact generation
        // without opening it. A hit on a non-provider file synthesizes
        // the examined entry and skips the open, the guards and the
        // parse; anything else (including hook-bearing files, which
        // always re-prove) takes the full path below.
        let mut preopen_key: Option<PreopenFileKey> = None;
        // Hinted and excluded runs evaluate per-file attribution below
        // that needs the open file, so they keep the full path; the
        // consult only skips unhinted, unexcluded examinations.
        if preopen_call_site_eligible(
            deleted_open.is_some(),
            narrowed_out,
            custody.is_some(),
            request.hints.is_empty(),
            exclude_paths.is_empty(),
            exclude_names.is_empty(),
        ) {
            match preopen_consult(
                view,
                key,
                &group,
                &map_index,
                &usable,
                budget,
                consult_same_mount_ns,
                consult_same_root,
            ) {
                PreopenConsult::Skip => {}
                PreopenConsult::Miss(candidate) => {
                    preopen_key = Some(candidate);
                }
                PreopenConsult::Hit(facts, mapped) => {
                    let hit_has_hooks = facts
                        .exports
                        .iter()
                        .any(|(name, _)| request.hooks.abi(name).is_some());
                    if !hit_has_hooks {
                        examined.push(ExaminedObject {
                            key,
                            identity: mapped.identity,
                            key_is_identity: mapped
                                .key_is_identity(p11scope_manifest::identity::maps_file_key(key)),
                        });
                        continue;
                    }
                }
            }
        }
        let sub_open = Instant::now();
        // A joined replaced file is already open and proven above; every
        // other group opens in the target root (with the fallback).
        let (file, guard_exempt) = match deleted_open {
            Some(opened) => (opened.file, opened.guard_exempt),
            None => match io.open_mapped_object(view, &path, budget) {
                Ok(file) => (file, false),
                Err(failure) => {
                    match open_object_with_map_files_fallback(
                        io,
                        view,
                        failure,
                        key,
                        &group,
                        budget,
                        &mut mounts,
                    ) {
                        Ok(opened) => (opened.file, opened.guard_exempt),
                        Err(failure) => {
                            if !narrowed_out {
                                match failure.foreign_target_root {
                                    Some(root) => foreign_failures.push(ForeignOpenFailure {
                                        subject,
                                        reason: failure.reason,
                                        root,
                                    }),
                                    None => skipped.push(Skipped {
                                        subject,
                                        reason: failure.reason,
                                    }),
                                }
                                first_read_lost = true;
                            }
                            continue;
                        }
                    }
                }
            },
        };
        // Uncollapsed: the inner line is the pinned guard call.
        #[allow(clippy::collapsible_if)]
        if !guard_exempt {
            if let Err(reason) = opened_file_identity_guard(view, &file, key, &mut mounts, budget) {
                if !narrowed_out {
                    skipped.push(Skipped { subject, reason });
                }
                first_read_lost |= !narrowed_out;
                continue;
            }
        }
        substage::add(1, sub_open);
        let sub_guard = Instant::now();
        let held = budget
            .retained_mapped_identity(&file)
            .or_else(|| io.held_identity(&file));
        let mut scanned_identity = held.map(|held| held.identity);
        // The `MappedFile` the module below is built from: the opened
        // file's, or the proven lower file's after a copy-up join. Its
        // key-global proof decides shape credit (fix5 F1).
        let mut module_mapped = held;
        let guarded = match mapped_file_guard(io, view, held, key, &group, budget) {
            Ok(outcome) => outcome,
            Err(reason) => {
                if !narrowed_out {
                    skipped.push(Skipped { subject, reason });
                    first_read_lost = true;
                }
                continue;
            }
        };
        substage::add(2, sub_guard);
        // The attributed hint is also the operator-named signal the
        // planner reads; naming follows the narrowing exactly.
        let (mut named_hint, attributable, refusal) =
            attribute_module_hint(&matched, request.hints, &file, &mut hint_matched);
        if hinted && !attributable {
            skipped.push(Skipped {
                subject,
                reason: refusal
                    .unwrap_or_else(|| "no --module hint could be attributed here".into()),
            });
            first_read_lost = true;
            continue;
        }
        // Evaluated for narrowed-out mappings too (F5), which then skip
        // the scan body.
        match evaluate_excludes(
            &path,
            &file,
            hinted,
            &subject,
            pid,
            &exclude_paths,
            &exclude_names,
            budget,
        ) {
            ExcludeDecision::Keep => {}
            ExcludeDecision::Excluded => continue,
            ExcludeDecision::Contradiction(reason) => return Err(reason),
        }
        if narrowed_out {
            continue;
        }
        // The key's (device, inode) is the maps identity the guard
        // above validated against the opened file.
        let sub_facts = Instant::now();
        let mut facts = match provider_facts_for(&file, key, &wanted, budget) {
            Ok(facts) => facts,
            Err(reason) => {
                skipped.push(Skipped { subject, reason });
                first_read_lost = true;
                continue;
            }
        };
        // The decode-cursor file key for the winning file (re-pointed at
        // the proven lower file after a copy-up join below): `None`
        // scans fresh every pass, never worse than no cursor.
        let mut cursor_file_key = cursor_file_key_for(&file, key, budget);
        substage::add(3, sub_facts);
        let mut hook_exports: Vec<String> = facts
            .exports
            .iter()
            .filter(|(name, _)| request.hooks.abi(name).is_some())
            .map(|(name, _)| name.clone())
            .collect();
        let mut getter_object = hook_exports.is_empty() && budget.scans_getter_object(&file);
        if request.hints.is_empty() && hook_exports.is_empty() && !getter_object {
            // Opened, identified, and read: examined, and not a provider.
            if let Some(held) = held {
                note_plain_file(&file, key, &held, &facts, guarded, budget);
                offer_examined_file(&mut examined, &mut custody, key, held, file, budget);
            }
            // Warm the pre-open consult: proven non-provider facts under
            // the pre-open key. Overlay-unproven files resolve later via
            // the witness, so only cleanly guarded examinations store;
            // hook-bearing files never store (their hits fall through to
            // a fresh proof below).
            let read_ns = (facts.read_ns != 0).then_some(facts.read_ns);
            if let Some((candidate, read_ns)) = preopen_should_store(preopen_key, guarded, read_ns)
            {
                budget.note_preopen_facts(
                    candidate,
                    PreopenEntry {
                        facts: facts.clone(),
                        stored_ns: read_ns,
                    },
                );
            }
            continue;
        }
        let same_file_loads = duplicate_exec_load_count(&group);
        // A provider file the guard could not prove needs the kernel
        // witness before its row joins: one query over the group's first
        // witness-requiring range. A same-file verdict joins the held
        // file; an other-file verdict falls back to the mount-table
        // lower candidates (the copy-up shape), and anything else —
        // or no proven lower — refuses with the finite gap, never a
        // join, except an unavailable witness under scoped collection,
        // which degrades to publish-with-gap below. Files that prove
        // not to be providers (above) never spend witness work.
        let mut pre_copy_up: Option<u32> = None;
        // Scoped (cgroup) collection is userspace-only by design: the
        // kernel witness never runs there, so without a degrade step
        // every overlay provider would refuse and the inventory would
        // publish an empty view. An unavailable witness degrades to
        // publish-with-gap below (the named reason stands, PARTIAL
        // coverage downstream, no proof claimed); every decisive
        // refusal — proven another file, budget exhaustion, anchor
        // failure — keeps refusing, and unscoped scans keep
        // fail-closed too.
        let mut witness_unproven = false;
        if let (GuardOutcome::UnprovenOverlay { range }, Some(held)) = (guarded, held) {
            match witness_join_with_copyup(
                io,
                view,
                &file,
                &held,
                key,
                range,
                Path::new(&path),
                budget,
            ) {
                Err(reason) => {
                    if !(budget.has_collection_work() && witness_unavailable_refusal(&reason)) {
                        skipped.push(Skipped { subject, reason });
                        first_read_lost = true;
                        continue;
                    }
                    witness_unproven = true;
                    skipped.push(Skipped {
                        subject: subject.clone(),
                        reason,
                    });
                }
                Ok(CopyUpJoin::Held) => {}
                Ok(CopyUpJoin::LowerProven(proof)) => {
                    // The stale shape with a proven lower file: this
                    // process runs the lower bytes, so everything
                    // file-derived is re-derived from the proven lower
                    // file — upper offsets are never reused.
                    // The stale shape with a proven lower file re-derives
                    // everything file-derived from that file through the
                    // shared metered resolve on this scan's budget.
                    let lower_key = match lower_proven_key(&proof.file, budget) {
                        Ok(lower_key) => lower_key,
                        Err(reason) => {
                            skipped.push(Skipped { subject, reason });
                            first_read_lost = true;
                            continue;
                        }
                    };
                    let lower_facts =
                        match provider_facts_for(&proof.file, lower_key, &wanted, budget) {
                            Ok(lower_facts) => lower_facts,
                            Err(reason) => {
                                skipped.push(Skipped { subject, reason });
                                first_read_lost = true;
                                continue;
                            }
                        };
                    // The joined lower file is the object this module now
                    // describes: the cursor follows it too.
                    cursor_file_key = cursor_file_key_for(&proof.file, lower_key, budget);
                    let lower_hooks: Vec<String> = lower_facts
                        .exports
                        .iter()
                        .filter(|(name, _)| request.hooks.abi(name).is_some())
                        .map(|(name, _)| name.clone())
                        .collect();
                    // The joined lower file is the object this module now
                    // describes: the getter-object decision follows it, or
                    // the no-table remedy below would judge the upper file.
                    let lower_getter_object =
                        lower_hooks.is_empty() && budget.scans_getter_object(&proof.file);
                    if request.hints.is_empty() && lower_hooks.is_empty() && !lower_getter_object {
                        // Opened, identified, and read: examined, and not
                        // a provider.
                        offer_examined_file(
                            &mut examined,
                            &mut custody,
                            key,
                            proof.mapped,
                            proof.file,
                            budget,
                        );
                        continue;
                    }
                    let (lower_hint, lower_attributable, lower_refusal) = attribute_module_hint(
                        &matched,
                        request.hints,
                        &proof.file,
                        &mut hint_matched,
                    );
                    if hinted && !lower_attributable {
                        skipped.push(Skipped {
                            subject,
                            reason: lower_refusal.unwrap_or_else(|| {
                                "no --module hint could be attributed here".into()
                            }),
                        });
                        first_read_lost = true;
                        continue;
                    }
                    match evaluate_excludes(
                        &path,
                        &proof.file,
                        hinted,
                        &subject,
                        pid,
                        &exclude_paths,
                        &exclude_names,
                        budget,
                    ) {
                        ExcludeDecision::Keep => {}
                        ExcludeDecision::Excluded => continue,
                        ExcludeDecision::Contradiction(reason) => return Err(reason),
                    }
                    facts = lower_facts;
                    hook_exports = lower_hooks;
                    getter_object = lower_getter_object;
                    named_hint = lower_hint;
                    scanned_identity = Some(proof.mapped.identity);
                    module_mapped = Some(proof.mapped);
                    pre_copy_up = Some(proof.candidate);
                }
            }
        }
        let ElfExportFacts {
            abi,
            exports: _,
            definition_exports,
            getter_present,
            witness_fault,
            excluded_anchor_ranges,
            plain: _,
            read_ns: _,
        } = facts;
        let layout = target_layout(abi);
        // The operator-named signal is the narrowing's own attribution: the
        // first matched hint the alias gate accepted above. Recorded only;
        // the planner reads it for the operator-named closure exception.
        let module_hint = named_hint;
        let mut module = ScannedModule {
            // Fail closed: no attempt is claimed until the module
            // actually enters the memory-backed table sweep below
            // (metadata-only scans and mem-unavailable pushes never
            // get there). Only the sweep entry originates `true`.
            table_decode_attempted: false,
            // Fix5 F1: key-global proof for shape credit — without it a
            // same-key different file (Btrfs subvolumes) must not credit.
            key_is_identity: module_mapped.is_some_and(|mapped| {
                mapped.key_is_identity(p11scope_manifest::identity::maps_file_key(key))
            }),
            module_hint,
            mapped_identity: scanned_identity,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            double_loaded: same_file_loads >= 2,
            same_file_loads,
            pre_copy_up,
            // A joined replaced file publishes its replaced marker:
            // `-v`/JSON name the running copy this scan examined.
            path: deleted_published.unwrap_or(path),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(abi),
            exports: hook_exports,
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let dependency = dependencies.entry(key).or_insert_with(|| ScanDependencies {
            inventory: group.clone(),
            ..ScanDependencies::default()
        });
        // Per-module completeness for the sole-table gate: snapshot the
        // truncating signals before this module's tables scan. A module that
        // never scans (no mem, allowance exhausted, or stopped) keeps
        // `tables_scan_finished` false.
        let refusals_before_module = budget.refusal_counts();
        let stop_before_module = budget.stopped_reason();
        let skipped_before_module = skipped.len();
        let Some(mem) = &mem else {
            modules.push(module);
            continue;
        };

        // Tables live in readable data pages: r-- (.data.rel.ro after RELRO) and rw-.
        let data: Vec<&MapEntry> = group
            .iter()
            .filter(|entry| entry.permissions[0] == b'r' && entry.permissions[2] != b'x')
            .copied()
            .collect();
        // Resume: this object's installed decode cursor, validated
        // against the current process image, file pin, mapping layout
        // and dependency ranges. A miss scans fresh (and supersedes
        // older state for this object); a validated complete cursor
        // re-emits its decode at ~zero work; a validated partial
        // cursor resumes its sweeps from their frontiers.
        let cursor_key = match (view.start_time(), cursor_file_key) {
            (Some(start_time), Some(file)) => {
                // The executable image disambiguates an in-place exec
                // (same pid and start time, new address space); read
                // once per view, only for scans that resume. A refused
                // read leaves the object without a key this pass.
                let exec = if budget.resume_armed() {
                    if view_exec.is_none() {
                        view_exec = resume_view_exec(
                            budget,
                            |admit| view.metered_generation(admit),
                            |admit| io.exe_link(view, admit),
                        );
                    }
                    view_exec.clone()
                } else {
                    Some(None)
                };
                exec.map(|exec| DecodeCursorKey {
                    pid,
                    start_time,
                    file,
                    exec,
                })
            }
            _ => None,
        };
        let fingerprint: Vec<MappingFingerprintEntry> = data
            .iter()
            .map(|entry| MappingFingerprintEntry {
                start: entry.start,
                end: entry.end,
                file_offset: entry.file_offset,
                permissions: entry.permissions,
            })
            .collect();
        let mut resumed = cursor_key.clone().and_then(|key| {
            budget
                .decode_cursor(&key)
                .filter(|cursor| {
                    // Unvalidated rows (staged after a bracket that never
                    // ran) carry a possibly partial target map: matching it
                    // would bless omitted targets, so admission compares the
                    // fingerprint only and the use-time proof below
                    // re-collects targets from re-proven bytes.
                    cursor.fingerprint == fingerprint
                        && (!cursor.validated || cursor_targets_match(&cursor.targets, &map_index))
                })
                .cloned()
        });
        if cursor_key.is_some() && resumed.is_none() && budget.resume_armed() {
            // Reached and missed: the fresh scan below supersedes any
            // older state for this object (reused pid, rewritten file,
            // remapped layout, moved dependency, new image).
            budget.drop_stale_decode_cursors(pid, key.device, key.inode);
        }
        if let Some(cursor) = resumed.as_ref().filter(|cursor| cursor.validated) {
            // Replayed rows rejoin the bracket: re-retain their
            // dependency targets' current resolutions (proven identical
            // above), so the closing validation re-proves them against
            // its own snapshot exactly like freshly decoded rows.
            for target in &cursor.targets {
                if let Some(current) = map_index.containing(target.start) {
                    dependency.targets.insert(current.start, current);
                }
            }
        }
        if resumed.as_ref().is_some_and(|cursor| !cursor.validated) {
            // Use-time proof for unvalidated rows: re-read every cached
            // table's extent from current memory, re-decode and re-prove,
            // and re-collect targets from the re-proven bytes. A stale
            // refutation proof is invalidated (or rescanned beside
            // changed entries); a mid-pass flap the unrun bracket cannot
            // see fails here into a fresh rescan instead of poisoning
            // the resume.
            let mut proven = true;
            // A refused or unavailable read or re-proof checked no
            // bytes: the cursor stays installed and does not resume.
            let mut refused = false;
            let mut recollected = ScanDependencies {
                inventory: dependency.inventory.clone(),
                ..ScanDependencies::default()
            };
            let mut carried_tables: Vec<ScannedTable> = Vec::new();
            if let Some(cursor) = &resumed {
                carried_tables.reserve(cursor.cached_tables.len());
                for table in &cursor.cached_tables {
                    let extent = match reread_table_extent(layout, table, mem, budget) {
                        ReplayRead::Bytes(extent) => extent,
                        ReplayRead::Divergent => {
                            proven = false;
                            break;
                        }
                        ReplayRead::Unavailable | ReplayRead::Refused => {
                            refused = true;
                            break;
                        }
                    };
                    let carried =
                        match reprove_cached_table(layout, table, &extent, &map_index, budget) {
                            ReplayProof::Carried(carried) => carried,
                            ReplayProof::Divergent => {
                                proven = false;
                                break;
                            }
                            ReplayProof::Refused => {
                                refused = true;
                                break;
                            }
                        };
                    recollected.retain_tables(
                        std::slice::from_ref(&carried),
                        &extent,
                        carried.address,
                        layout,
                        &map_index,
                        budget,
                    );
                    carried_tables.push(carried);
                }
            }
            if !refused && recollected.refused.is_some() {
                // A refused target charge checked no span: the cursor
                // stays installed, like a refused read.
                refused = true;
            }
            if proven && recollected.invalid_span {
                proven = false;
            }
            if refused && budget.stopped_reason().is_none() {
                // A running pass: a fresh rescan would overwrite the
                // carried progress with its own unproven result, so the
                // object waits for a later pass, named.
                skipped.push(scan_skip(&module.path, REPLAY_UNPROVEN_REASON.into()));
                continue;
            }
            if refused {
                dependency.targets.clear();
                resumed = None;
            } else if proven {
                dependency.targets = std::mem::take(&mut recollected.targets);
                if let Some(cursor) = resumed.as_mut() {
                    cursor.cached_tables = carried_tables;
                }
            } else {
                budget.drop_stale_decode_cursors(pid, key.device, key.inode);
                dependency.targets.clear();
                resumed = None;
            }
        }
        if let Some(cursor) = resumed.as_ref().filter(|cursor| cursor.complete) {
            // Validated complete: re-emit the cached decode after
            // re-proving its bytes against current memory. Identity
            // (pin, fingerprint, dependencies, process generation)
            // cannot see a same-path exec or a writable-byte mutation
            // under an unchanged layout, so every cached table's full
            // declared extent is re-read from current memory and
            // re-decoded; a stale refutation proof is invalidated (or
            // rescanned beside changed entries), while any short read,
            // or decode divergence discards the cursor and rescans
            // fresh, while a refused read or stop keeps it installed
            // (no bytes were checked). The fingerprint proves the own layout
            // frozen and the use check above re-proved every dependency
            // range; the bracket below still re-validates the
            // re-retained targets and the generation before this
            // re-emit can publish.
            //
            // Residual (narrowed): a completed object with no tables
            // replays its absence on identity alone — there are no
            // rows to re-prove. Completion now implies a confirmed,
            // unheld empty (a held or first-sighting empty never
            // completes), so the replay trusts a twice-read absence; a
            // loader still relocating across both passes, and brand-new
            // runtime-built tables beside verified rows, stay out of
            // reach here. Both close with read-only/writable acquisition
            // split (writable ranges re-acquired every pass);
            // read-only bytes are pin-proven throughout.
            for table in &cursor.cached_tables {
                if let Some(file_offset) = table.file_offset {
                    budget.note_resumed_table_admitted(TableIdentity {
                        device: key.device,
                        inode: key.inode,
                        file_offset,
                        version_word: u64::from(table.version.0)
                            | (u64::from(table.version.1) << 8),
                        usable: table.decoded_slot_count(),
                    });
                }
            }
            let mut carried_tables: Vec<ScannedTable> =
                Vec::with_capacity(cursor.cached_tables.len());
            let mut replay_verified = true;
            let mut replay_refused = false;
            for table in &cursor.cached_tables {
                let extent = match reread_table_extent(layout, table, mem, budget) {
                    ReplayRead::Bytes(extent) => extent,
                    ReplayRead::Divergent => {
                        replay_verified = false;
                        break;
                    }
                    ReplayRead::Unavailable | ReplayRead::Refused => {
                        replay_refused = true;
                        break;
                    }
                };
                let carried = match reprove_cached_table(layout, table, &extent, &map_index, budget)
                {
                    ReplayProof::Carried(carried) => carried,
                    ReplayProof::Divergent => {
                        replay_verified = false;
                        break;
                    }
                    ReplayProof::Refused => {
                        replay_refused = true;
                        break;
                    }
                };
                carried_tables.push(carried);
            }
            if replay_refused && budget.stopped_reason().is_none() {
                // A running pass: keep the carried cursor and its rows;
                // the object waits for a later pass, named.
                skipped.push(scan_skip(&module.path, REPLAY_UNPROVEN_REASON.into()));
                continue;
            }
            if replay_refused {
                // A refused re-read checked no bytes: the cursor stays
                // installed and the fresh (stopped) path below runs.
                dependency.targets.clear();
                resumed = None;
            } else if !replay_verified {
                // Divergent bytes under a matching identity (same-path
                // exec, runtime mutation): the cursor is discarded and
                // the fresh scan below supersedes it. Stale re-retained
                // targets are cleared so they cannot poison the fresh
                // bracket.
                budget.drop_stale_decode_cursors(pid, key.device, key.inode);
                dependency.targets.clear();
                resumed = None;
            } else if let Some(cursor) = resumed.as_mut() {
                cursor.cached_tables = carried_tables;
            }
        }
        if let Some(cursor) = resumed.as_ref().filter(|cursor| cursor.complete) {
            // ATTEMPT-RESTORE: a validated complete cursor proves a past
            // memory-backed decode (only sweep-entered passes complete),
            // so the re-emit carries the attempt it replays.
            module.table_decode_attempted = true;
            module.tables = cursor.cached_tables.clone();
            module.interfaces = cursor.cached_interfaces.clone();
            for (index, interface) in module.interfaces.iter_mut().enumerate() {
                interface.index = index;
            }
            if module.tables.is_empty() && !(getter_object && !hinted) {
                // Proven empty on an earlier pass (validated unchanged
                // since): the absence row stands, like a fresh complete
                // scan's.
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: no_table_found_reason(&module.path, hinted),
                });
            }
            // Fully decoded (validated), regardless of pass stops: the
            // re-emit is complete even when the pass stopped elsewhere.
            // An unproven witness still withholds finished-ness.
            module.tables_scan_finished = !witness_unproven;
            // A completed decode proved unstopped on an earlier pass: the
            // replay carries it clear, witness or not.
            module.tables_decode_stopped = false;
            modules.push(module);
            continue;
        }
        // ATTEMPT-PRODUCER: past the mem gate and the replay branch,
        // this module enters the memory-backed table sweep with live
        // mem — the single site that originates a decode attempt
        // (even a zero-byte completion entered the sweep; the
        // large-empty twin pins that shape). Stops and refusals past
        // here still count as attempted; mem-absent pushes never
        // arrive.
        module.table_decode_attempted = true;
        // Decode frontiers: resume partial progress, else start fresh.
        let mut frontier_tables = SweepFrontier {
            snapshot: 0,
            word: 0,
        };
        let mut frontier_ifaces = SweepFrontier {
            snapshot: 0,
            word: 0,
        };
        let mut resume_anchors = None;
        let mut cached_tables = Vec::new();
        let mut cached_ifaces = Vec::new();
        // A resumed pass that owes its tables prefix a re-proof and
        // has finished advancing re-sweeps the TABLES sweep from word
        // zero: bytes its earlier passes read pre-proof are re-read now
        // that the layout has proven stable. Mid-advance passes keep
        // advancing (never stall for re-proof), so tight shapes converge
        // with one extra pass; the interface sweep is untouched by the
        // debt and keeps its resumed progress. The staged frontier below
        // keeps progress, so the re-sweep never moves a cursor backward.
        // Held passes don't reset: frozen bytes re-prove nothing.
        let mut tables_reproving: Option<SweepFrontier> = None;
        let mut progress_tables = frontier_tables;
        if let Some(cursor) = &resumed {
            frontier_tables = cursor.tables;
            frontier_ifaces = cursor.interfaces;
            resume_anchors = cursor.anchors.clone();
            cached_tables = cursor.cached_tables.clone();
            cached_ifaces = cursor.cached_interfaces.clone();
            progress_tables = frontier_tables;
            if let (Some(target), false) = (cursor.tables_reprove_below, view_held)
                && frontier_tables.snapshot >= data.len()
            {
                frontier_tables = SweepFrontier {
                    snapshot: 0,
                    word: 0,
                };
                tables_reproving = Some(target);
            }
        }
        // Cross-pass repeat recognition: the resumed sweeps re-examine
        // the read overlap, so cached rows re-decode there. Admit their
        // identities up front (bypassing the retained ceilings exactly
        // like in-pass repeats), so re-decoded cached rows stay free
        // and cannot starve genuinely new rows behind them. Rows
        // without a file identity skip this and re-admit normally.
        for table in &cached_tables {
            if let Some(file_offset) = table.file_offset {
                budget.note_resumed_table_admitted(TableIdentity {
                    device: key.device,
                    inode: key.inode,
                    file_offset,
                    version_word: u64::from(table.version.0) | (u64::from(table.version.1) << 8),
                    usable: table.decoded_slot_count(),
                });
            }
        }
        for interface in &cached_ifaces {
            let table = interface.table.and_then(|index| cached_tables.get(index));
            if let Some(table) = table
                && let Some(id) = observed_interface_identity(
                    table,
                    interface.name_class,
                    &interface.name_private,
                    interface.flags,
                    &map_index,
                    Some(view.id()),
                    budget,
                )
            {
                budget.note_resumed_interface_admitted(id);
            }
        }
        // v0.8.0: no whole-size gate on the data range. The chunked
        // mapping reads below enforce the allowances incrementally, so a
        // large data range degrades through the I/O ceiling's named gap
        // (one object still never aborts the scan).
        let sub_tables = Instant::now();
        // Snapshots fully swept by both sweeps are not re-read: their
        // tables are cached and their bytes were examined. The resumed
        // snapshot itself re-reads from the byte frontier minus one
        // max-table overlap, so candidates spanning the previous read's
        // end still decode; later snapshots read whole.
        let width = layout.word_bytes();
        // Word-aligned (rounded up): the continuation read and the sweep
        // below both step whole words from it.
        let resume_overlap = table_bytes(layout, 104)
            .unwrap_or(width.saturating_mul(105))
            .div_ceil(width)
            .saturating_mul(width);
        let read_from = frontier_tables.snapshot.min(frontier_ifaces.snapshot);
        let frontier_byte = |frontier: SweepFrontier, data_idx: usize| {
            (frontier.snapshot == data_idx).then(|| (frontier.word as usize).saturating_mul(width))
        };
        let mut snapshots: Vec<DataSnapshot> = Vec::with_capacity(data.len());
        let mut operation_bytes = 0u64;
        let mut io_exhausted = false;
        let mut data_stopped_short = false;
        for (data_idx, entry) in data.iter().enumerate() {
            if data_idx < read_from {
                continue;
            }
            let read_start = if data_idx == read_from {
                frontier_byte(frontier_tables, data_idx)
                    .into_iter()
                    .chain(frontier_byte(frontier_ifaces, data_idx))
                    .min()
                    .unwrap_or(0)
                    .saturating_sub(resume_overlap)
            } else {
                0
            };
            let (bytes, short, exhausted) =
                read_mapping_from(mem, entry, read_start, budget, &mut operation_bytes);
            // A zero-length read against a provably exited group names
            // the exit exactly: the mapping vanished with its process.
            // The byte counts stay — they say how much went
            // unexamined. The proof is whole-group only (see
            // `zero_read_names_exit`): an unproven group — a fallback
            // pin, a live member, an exhausted proof budget, a reused
            // pid — keeps the read wording.
            let short = match short {
                Some(reason)
                    if !exhausted
                        && reason.contains(ZERO_READ_CAUSE)
                        && zero_read_names_exit(view, budget.effective_deadline_ns()) =>
                {
                    Some(reason.replace(ZERO_READ_CAUSE, ZERO_READ_EXIT_CAUSE))
                }
                short => short,
            };
            // Bytes past a failed read were never examined; saying nothing here would
            // present a partial decode as a complete one.
            let short_here = short.is_some();
            if short_here {
                data_stopped_short = true;
            }
            if let Some(reason) = short {
                skipped.push(scan_skip(&module.path, reason));
            }
            // A stop already reported elsewhere still truncates this
            // snapshot: only bytes actually read were examined.
            let truncated = short_here || exhausted;
            let base = entry.start.saturating_add(read_start as u64);
            snapshots.push(DataSnapshot {
                index: data_idx,
                base,
                bytes,
                truncated,
                read_start,
            });
            if exhausted {
                io_exhausted = true;
                break;
            }
        }
        substage::add(4, sub_tables);
        let sub_tables = Instant::now();
        let mut new_tables = Vec::new();
        let mut swept_tables = 0u64;
        for shot in &snapshots {
            // Fully table-swept on earlier passes (read for the
            // interface sweep): skip without charges.
            if shot.index < frontier_tables.snapshot {
                continue;
            }
            // Anchors are table witnesses: only FUNC definitions may
            // anchor (an IFUNC offset names its resolver, ruling D
            // notwithstanding); presence rides `hook_exports` above.
            let evidence = ObjectExports {
                object: key,
                symbols: &definition_exports,
                getter_present,
                witness_fault,
            };
            let start_word = if shot.index == frontier_tables.snapshot {
                let (resume, start) = super::scan_pass::sweep_resume_words(
                    frontier_tables.word,
                    shot.read_start,
                    width,
                    (resume_overlap / width) as u64,
                );
                budget.set_table_resume(resume, resume_anchors.clone());
                start
            } else {
                0
            };
            let (tables, exhausted) = detect_tables_with_clock(
                layout,
                &shot.bytes,
                shot.base,
                &map_index,
                budget,
                Some(&evidence),
                &excluded_anchor_ranges,
                crate::attach::monotonic_ns,
            );
            let (swept, finished) = budget.take_table_swept();
            swept_tables += swept;
            if let Some(anchors) = budget.take_table_anchors_out() {
                resume_anchors = Some(anchors);
            }
            // Advance the frontier over fully examined words; a snapshot
            // left incomplete (a stop, a cardinality break, or a read
            // that stopped short of the mapping end) holds the frontier
            // at the first unread word. A resumed pass defers later
            // snapshots to the next pass, when the budget (and the
            // per-pass admission caps) are fresh; a single-shot pass
            // keeps the historical traversal and sweeps on without
            // moving the held frontier (its frontiers are unrecorded).
            let finished = finished && !shot.truncated;
            if shot.index == frontier_tables.snapshot {
                if finished {
                    frontier_tables.snapshot += 1;
                    frontier_tables.word = 0;
                } else {
                    frontier_tables.word = start_word.saturating_add(swept);
                }
            }
            dependency.retain_tables(&tables, &shot.bytes, shot.base, layout, &map_index, budget);
            // A resumed frontier word is re-examined (breaks exclude
            // it), so a repeat of a cached table decodes again: dedup
            // keeps each table once.
            for table in tables {
                if !cached_tables.contains(&table) && !new_tables.contains(&table) {
                    new_tables.push(table);
                }
            }
            skipped.extend(
                exhausted
                    .into_iter()
                    .map(|reason| scan_skip(&module.path, reason)),
            );
            if snapshot_defers_to_next_pass(finished, budget) {
                break;
            }
            if budget.scan_stopped() {
                break;
            }
        }
        module.interfaces = std::mem::take(&mut cached_ifaces);
        module.tables = merge_resumed_module_tables(
            std::mem::take(&mut cached_tables),
            new_tables,
            &mut module.interfaces,
            layout,
        );
        // A re-prove pass that recovered tables re-examines the interface
        // sweep from word zero: earlier passes walked those bytes with no
        // tables to link against, so only a re-walk with the recovered
        // tables links them. The sweep below stages its natural reach, so
        // a stopped re-examination resumes as an ordinary sweep (tables
        // run first, so their coverage never starves for this).
        if tables_reproving.is_some() && !module.tables.is_empty() {
            frontier_ifaces = SweepFrontier {
                snapshot: 0,
                word: 0,
            };
        }
        // Proof carried forward for an empty decode: a first sighting
        // owes re-proof of everything it read; a re-prove pass clears the
        // debt once it covers the owed prefix (a short re-sweep keeps it
        // — the same budget covers more without the first pass's prologue
        // work, so coverage is deterministic); a frozen pass re-owes
        // everything swept so far, since its bytes prove nothing.
        // Decoded tables prove their bytes outright, but a running
        // re-prove still owes its whole target: the tables may sit below
        // a stopped-short reach. An empty decode completes only once the
        // debt clears: never from a first sighting, never while held, and
        // never over a prefix some earlier pass read pre-proof. A
        // re-prove pass stages its resumed progress (not its re-swept
        // reach): the union of the just re-proven prefix with the
        // stably-read suffix is proven, so no re-advance is owed.
        // Unarmed finished-ness is the sole-gate input and still completes
        // (the engine's prompt rescan, not a cursor, revisits it there);
        // only the verified-absence row withholds there.
        let mut staged_tables = frontier_tables;
        if tables_reproving.is_some() {
            staged_tables = progress_tables;
        }
        let tables_reprove_below = if !module.tables.is_empty()
            && tables_reproving.is_none_or(|target| frontier_tables >= target)
        {
            None
        } else if resumed.is_none() {
            Some(frontier_tables)
        } else if view_held {
            match resumed
                .as_ref()
                .and_then(|cursor| cursor.tables_reprove_below)
            {
                Some(owed) => Some(owed.max(frontier_tables)),
                None => Some(frontier_tables),
            }
        } else if let Some(target) = tables_reproving {
            if frontier_tables >= target {
                None
            } else {
                Some(target)
            }
        } else {
            resumed
                .as_ref()
                .and_then(|cursor| cursor.tables_reprove_below)
        };
        let withhold_complete =
            budget.resume_armed() && (view_held || tables_reprove_below.is_some());
        let row_suppressed = view_held || withhold_complete;
        if budget.scan_stopped() {
            // Stage before leaving: the stop is exactly what the next
            // pass resumes from (no new interfaces: their sweep never
            // ran, but earlier passes' cached ones still re-emit above).
            // A stopped module is never complete. The bracket below
            // decides whether this staging records.
            // The interface sweep never ran here: carried hints ride
            // through unstaged-linking, plus anything recorded so far.
            let mut stopped_unlinked = resumed
                .as_ref()
                .map(|cursor| cursor.unlinked.clone())
                .unwrap_or_default();
            for address in budget.take_unlinked_triples() {
                if !stopped_unlinked.contains(&address) {
                    stopped_unlinked.push(address);
                }
            }
            // The interface sweep never ran on this path: its frontier
            // keeps whatever the resumed cursor carried. Tables stage
            // the re-prove progress (not the re-swept reach).
            pending_cursors.push(PendingCursor {
                key: cursor_key,
                module_key: key,
                fingerprint,
                tables: staged_tables,
                ifaces: frontier_ifaces,
                tables_reprove_below,
                anchors: resume_anchors.clone(),
                decoded_tables: module.tables.clone(),
                decoded_ifaces: module.interfaces.clone(),
                targets: dependency.targets.values().copied().cloned().collect(),
                swept_tables,
                swept_ifaces: 0,
                data_len: data.len(),
                complete: false,
                unlinked: stopped_unlinked,
            });
            if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
                undecoded_ceiling_files += 1;
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: undecoded_file_reason(budget),
                });
            }
            if crate::run::capture_diagnostics_env_on() {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: decode-staged module={:?} tables={} finished={} complete=false withheld={} row_suppressed={} stopped=true",
                    module.path,
                    module.tables.len(),
                    module.tables_scan_finished,
                    withhold_complete,
                    row_suppressed,
                ));
            }
            // A stopped module sets the decode stop verdict: the stop proves
            // no absence, so the backstop owes it no row.
            module.tables_decode_stopped = true;
            modules.push(module);
            break;
        }
        let mut new_ifaces = Vec::new();
        let mut swept_ifaces = 0u64;
        for shot in &snapshots {
            // Fully interface-swept on earlier passes: skip without
            // charges (the snapshot was read for the table sweep).
            if shot.index < frontier_ifaces.snapshot {
                continue;
            }
            let start_word = if shot.index == frontier_ifaces.snapshot {
                let (resume, start) = super::scan_pass::sweep_resume_words(
                    frontier_ifaces.word,
                    shot.read_start,
                    width,
                    (resume_overlap / width) as u64,
                );
                budget.set_iface_resume(resume);
                start
            } else {
                0
            };
            let (interfaces, exhausted) = scan_interfaces_for_layout(
                layout,
                &shot.bytes,
                shot.base,
                mem,
                &module.tables,
                &map_index,
                key,
                budget,
                &mut operation_bytes,
                Some(view.id()),
            );
            let (swept, finished) = budget.take_iface_swept();
            swept_ifaces += swept;
            // Like the table sweep: a truncated snapshot holds the
            // frontier at its first unread word; resumed passes defer
            // the rest, single-shot passes sweep on detached.
            let finished = finished && !shot.truncated;
            if shot.index == frontier_ifaces.snapshot {
                if finished {
                    frontier_ifaces.snapshot += 1;
                    frontier_ifaces.word = 0;
                } else {
                    frontier_ifaces.word = start_word.saturating_add(swept);
                }
            }
            // A resumed frontier word is re-examined, so a repeat of a
            // cached interface decodes again: dedup (index-blind; the
            // shared loop below re-indexes) keeps each interface once.
            // The cached rows already moved into `module.interfaces`
            // above, so that is the dedup baseline (the taken
            // `cached_ifaces` binding is empty from here on).
            for interface in interfaces {
                if !module
                    .interfaces
                    .iter()
                    .any(|known| same_interface(known, &interface))
                    && !new_ifaces
                        .iter()
                        .any(|known| same_interface(known, &interface))
                {
                    new_ifaces.push(interface);
                }
            }
            let interface_io_exhausted = exhausted.iter().any(|reason| reason == IO_CEILING_REASON);
            skipped.extend(
                exhausted
                    .into_iter()
                    .map(|reason| scan_skip(&module.path, reason)),
            );
            if snapshot_defers_to_next_pass(finished, budget) {
                break;
            }
            if interface_io_exhausted {
                io_exhausted = true;
                break;
            }
            if budget.scan_stopped() {
                break;
            }
        }
        module.interfaces.extend(new_ifaces);
        // Link carried triple hints against this pass's final tables:
        // triples an earlier pass examined before their table decoded
        // re-read from current memory and link now (or stay carried).
        // The sweep above and this step share the one admission rule.
        let mut triple_candidates = resumed
            .as_ref()
            .map(|cursor| cursor.unlinked.clone())
            .unwrap_or_default();
        for address in budget.take_unlinked_triples() {
            if !triple_candidates.contains(&address) {
                triple_candidates.push(address);
            }
        }
        let (unlinked_remaining, link_io_exhausted) = link_carried_triples(
            layout,
            mem,
            &module.tables,
            &mut module.interfaces,
            &map_index,
            key,
            budget,
            &mut operation_bytes,
            Some(view.id()),
            triple_candidates,
            &mut skipped,
            &module.path,
        );
        if link_io_exhausted {
            io_exhausted = true;
        }
        substage::add(5, sub_tables);
        for (index, interface) in module.interfaces.iter_mut().enumerate() {
            interface.index = index;
        }
        // A module that yielded nothing is owed an answer, whoever decided it was a
        // provider: an operator who named it with `--module`, or this scan itself,
        // which classified it by its exports and will report it in `discovery[]` and
        // `capture.modules[]` as a module the capture observed. Without this the
        // gap has nothing to show — no entry to skip, no attach to fail, no counter.
        // A ceiling-refused file gets the plain ceiling row instead: no
        // disappearance is proven, and the no-table manifest remedy cannot
        // help a ceiling. The row stays even when mapping reads exhausted
        // or the scan stopped mid-module — the counted gap below names the
        // file (data-always) — matching the stop-break site above. Only
        // the genuine no-table row needs an unstopped scan: a stop proves
        // no absence. It also needs a complete snapshot: when any data
        // mapping stopped short — zero bytes or a partial read followed
        // by a zero stop — the per-mapping partial rows above already name
        // each failure, and the no-table marker would claim a verified
        // absence from a truncated snapshot. A module with no data
        // mappings at all keeps its row — all zero bytes of its
        // file-backed data were examined. A multi-pass proof can
        // complete on a pass that reads nothing fresh (both frontiers
        // already at end, the debt cleared on an earlier stopped pass):
        // the cleared debt is the whole-region proof, so the row files
        // from the accumulated proof, not from fresh bytes. A first
        // sighting or frozen pass always owes its debt, so this arm
        // never fires unproven. A held or otherwise unconfirmed empty
        // decode files nothing yet: the absence is unverified, and the
        // later rescan (or the render backstop) names it instead.
        let snapshot_bytes: usize = snapshots.iter().map(|shot| shot.bytes.len()).sum();
        if module.tables.is_empty() {
            if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: undecoded_file_reason(budget),
                });
            } else if !io_exhausted
                && !budget.scan_stopped()
                && !(getter_object && !hinted)
                && !data_stopped_short
                && !row_suppressed
                && (data.is_empty() || snapshot_bytes > 0 || tables_reprove_below.is_none())
            {
                // A getter manifest's program object with no file-backed
                // table is no loss: its getter hooks publish a runtime
                // table, and an unreturned getter names its own cause.
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: no_table_found_reason(&module.path, hinted),
                });
            }
        }
        // The sole-table gate's "exactly one" needs a finished scan: no
        // truncating skip, I/O exhaustion, stop or refusal on this module.
        // The benign no-table skip above never truncates, so an empty module
        // from a complete scan still finishes (it refuses sole by count).
        let truncated = skipped[skipped_before_module..]
            .iter()
            .any(|skip| scan_skip_truncates(&skip.reason));
        let decode_finished = !io_exhausted
            && !truncated
            && budget.refusal_counts() == refusals_before_module
            && stop_before_module.is_none()
            && budget.stopped_reason().is_none();
        module.tables_scan_finished = decode_finished && !witness_unproven && !withhold_complete;
        // The table-gap backstop's exclusion verdict: the pre-withhold
        // stop above. An unproven (held, re-prove-debt) decode leaves it
        // clear — only a stop, exhaustion, short read or refusal sets
        // it, matching the no-table row's own exclusions.
        module.tables_decode_stopped = !decode_finished;
        // Stage this object's decode cursor: the next pass resumes from
        // these frontiers instead of restarting. Completeness is the
        // unstopped verdict just proved — full acquisition, decoding and
        // validation — never bare frontier arithmetic. An unavailable
        // witness is not unfinished decoding: no later pass decodes
        // more, the replay re-derives the witness gap on every pass and
        // withholds finished-ness there, so the cursor completes and the
        // view holds no scan in progress. The bracket below decides
        // whether this staging records.
        if crate::run::capture_diagnostics_env_on() {
            let _ = crate::sink::try_stderr_line(&format!(
                "p11scope: decode-staged module={:?} tables={} finished={} complete={} withheld={} row_suppressed={}",
                module.path,
                module.tables.len(),
                module.tables_scan_finished,
                decode_finished && !withhold_complete,
                withhold_complete,
                row_suppressed,
            ));
        }
        pending_cursors.push(PendingCursor {
            key: cursor_key,
            module_key: key,
            fingerprint,
            tables: staged_tables,
            ifaces: frontier_ifaces,
            tables_reprove_below,
            anchors: resume_anchors.clone(),
            decoded_tables: module.tables.clone(),
            decoded_ifaces: module.interfaces.clone(),
            targets: dependency.targets.values().copied().cloned().collect(),
            swept_tables,
            swept_ifaces,
            data_len: data.len(),
            complete: decode_finished && !withhold_complete,
            unlinked: unlinked_remaining,
        });
        if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
            undecoded_ceiling_files += 1;
        }
        modules.push(module);
    }

    // One named, counted gap for every visited provider file the table
    // ceiling left undecoded. Each such file already carries its plain
    // per-file ceiling row above; this summary names the remainder the
    // scan could not decode. Files never visited fall under the stop gap
    // instead — the scan cannot know whether they are providers.
    if undecoded_ceiling_files > 0 {
        skipped.push(scan_skip(
            UNDECODED_GAP_SUBJECT,
            undecoded_files_reason(undecoded_ceiling_files, budget),
        ));
    }

    skipped.extend(foreign_root_skips(foreign_failures));

    for (hint, matched) in request.hints.iter().zip(hint_matched) {
        if !matched {
            skipped.push(Skipped {
                subject: hint.display().to_string(),
                reason: HINT_NOT_MAPPED_REASON.into(),
            });
        }
    }

    // No pending module escapes until the second complete snapshot, dependency
    // comparisons and final generation check have all succeeded. A failed bracket
    // remains an explicit occurrence even when a later scan or manifest attaches.
    // The one exception is a non-work budget-starved bracket over a live
    // view (below): decoded modules publish with the failure named,
    // never silently dropped. A work-starved bracket clears instead.
    // Each module's check verdict, outside the closure so a later starved
    // step cannot throw a proven change away: `Some(false)` is a module
    // the check itself proved changed, `Some(true)` passed, `None` never
    // ran (the bracket starved first).
    // A mem open that failed as an exit keeps this first read's provider
    // listing for the engine's exit-rescan record: the same exit usually
    // fails the closing bracket below, which clears the modules. The
    // listing is complete only when no provider object was lost and no
    // work stop cut the read; otherwise the stash says unknown. Modules
    // a later bracket drops (or clears) stay listed: they were mapped.
    if unavailable == Some("gone") {
        let complete = !first_read_lost && !budget.scan_stopped();
        budget.exit_rescans_mut().stash_first_read(
            pid,
            complete.then(|| modules.iter().map(|module| module.key).collect()),
        );
    }
    let mut bracket_verdicts: Vec<Option<bool>> = vec![None; modules.len()];
    let validation = (|| {
        let maps_b = acquire_scan_maps(view, budget, io).map_err(|error| error.reason)?;
        let index_b = index_maps_or_refuse(&maps_b, budget)?;
        budget.spend(maps_b.len() as u64).map_err(str::to_owned)?;
        let groups_b = candidate_groups(&maps_b);
        let mut accepted = Vec::with_capacity(modules.len());
        for (index, module) in modules.iter().enumerate() {
            let verdict = dependencies[&module.key]
                .validate(module, &index_b, &groups_b, budget)
                .map_err(str::to_owned)?;
            bracket_verdicts[index] = Some(verdict);
            accepted.push(verdict);
        }
        if let Some(reason) = budget.stopped_now() {
            return Err(reason.into());
        }
        Ok::<_, String>(accepted)
    })();
    let generation = io.final_generation(view, budget);
    match (validation, generation) {
        (Ok(accepted), Ok(())) => {
            modules = modules
                .into_iter()
                .zip(accepted)
                .filter_map(|(module, accepted)| {
                    if accepted {
                        // Validated: the staged frontier and rows record.
                        record_pending_cursor(budget, &pending_cursors, &module.key);
                        Some(module)
                    } else {
                        // Proven mapping change: the candidate decode is
                        // discarded (rows and frontier alike), never
                        // carried as a resume point for shifted bytes.
                        skipped.push(scan_skip(&module.path, MAPPING_CHANGED_REASON.into()));
                        budget.drop_stale_decode_cursors(pid, module.key.device, module.key.inode);
                        None
                    }
                })
                .collect();
        }
        (validation, generation) => {
            if let Err(ref reason) = validation {
                skipped.push(scan_skip(
                    "capture discovery",
                    format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {reason}"),
                ));
            }
            if let Err(ref reason) = generation {
                skipped.push(scan_skip(
                    "capture discovery",
                    format!("{SCAN_GENERATION_CHANGED_REASON}: {reason}"),
                ));
            }
            // A budget-starved bracket other than a work-starved one keeps
            // what the scan decoded: the budget bought a full allowance
            // of decode work and only the re-validation ran dry, so the
            // decoded modules publish with the bracket failure named
            // above — never an empty view (owner data-always rule
            // 2026-11-09). A work-starved bracket clears instead: its
            // pins cannot succeed, so publishing would only feed the
            // fail-closed key rejection. The live pin must still hold
            // (a dead pin is a proven change). The keep needs EVERY
            // failing half to name a kept budget reason: a passed half
            // beside a starved half keeps, but one starved half never
            // overrides a genuine failure in the other (a proven mapping
            // change, an unreadable maps snapshot, a lost generation, a
            // truncated maps ceiling, a work-starved half). This arm
            // always has at least one Err, so no separate sticky-stop
            // check is needed: a stop both halves agree on keeps,
            // anything else clears. The check's own failure reasons are
            // read, not the sticky stop: DetailedLegacy IO exhaustion
            // names its ceiling without setting one.
            // Absence evidence always needs the full bracket.
            let resource_starved = validation
                .as_ref()
                .err()
                .is_none_or(|reason| bracket_keep_exhaustion(reason))
                && generation
                    .as_ref()
                    .err()
                    .is_none_or(|reason| bracket_keep_exhaustion(reason));
            if resource_starved
                && closing.verdict(|admit| view.metered_generation(admit))
                    == GenerationProof::Current
            {
                // A module the check PROVED changed is dropped with its
                // mapping-changed row, like the healthy arm; only passed
                // and never-validated modules keep. Kept modules never
                // claim a finished tables scan: the sole-complete-table
                // grant needs the full check. Staging follows the
                // verdict: proved mappings ride validated for count-only
                // resume, while a module the check never validated rides
                // unvalidated — its rows and frontiers accumulate across
                // starved passes (a restart would livelock under tight
                // recurring budgets), and the next use re-proves their
                // bytes and re-collects their targets instead of
                // replaying, so a mid-pass flap the unrun check cannot
                // see cannot poison the resume.
                let mut kept = Vec::with_capacity(modules.len());
                for (mut module, verdict) in modules.into_iter().zip(bracket_verdicts) {
                    if verdict == Some(false) {
                        skipped.push(scan_skip(&module.path, MAPPING_CHANGED_REASON.into()));
                        budget.drop_stale_decode_cursors(pid, module.key.device, module.key.inode);
                    } else {
                        module.tables_scan_finished = false;
                        record_pending_cursor_uncompleted(
                            budget,
                            &pending_cursors,
                            &module.key,
                            verdict == Some(true),
                        );
                        kept.push(module);
                    }
                }
                modules = kept;
            } else {
                // A work-starved bracket over a live view clears its
                // publication (flood contract) but still stages its
                // frontiers and rows unvalidated: without the staging,
                // an object larger than one pass would restart every
                // pass and never converge. Staging follows the verdict
                // like the keep arm. Anything else clears with no
                // staging (unproven bytes are not a resume point); a
                // proven generation loss or death additionally retires
                // the pid's carried cursors at this proved lifecycle
                // boundary.
                let budget_starved = validation
                    .as_ref()
                    .err()
                    .is_none_or(|reason| bracket_budget_exhaustion(reason))
                    && generation
                        .as_ref()
                        .err()
                        .is_none_or(|reason| bracket_budget_exhaustion(reason));
                if budget_starved
                    && closing.verdict(|admit| view.metered_generation(admit))
                        == GenerationProof::Current
                {
                    for (index, module) in modules.iter().enumerate() {
                        let verdict = bracket_verdicts.get(index).copied().flatten();
                        record_pending_cursor_uncompleted(
                            budget,
                            &pending_cursors,
                            &module.key,
                            verdict == Some(true),
                        );
                    }
                }
                modules.clear();
                // Pid-wide retirement needs a proved exit or reuse; a
                // failed check that proves nothing (a denied namespace
                // read, a poll error) keeps the carried cursors.
                if budget.resume_armed()
                    && closing.verdict(|admit| view.metered_generation(admit))
                        == GenerationProof::Changed
                {
                    budget.drop_decode_cursors_for_pid(pid);
                }
            }
            examined.clear();
        }
    }

    // Resume view state: while this view holds unfinished cursors, name
    // the in-progress gap once (done/total) and drop the raw pass-budget
    // stops it continues. Every sticky-stop reader (take sites, spend
    // failures, bracket compositions) would otherwise republish the
    // exhausted wording; a pass budget reached mid-pass is a
    // continuation, never an exhausted final. Views without unfinished
    // cursors keep every gap verbatim, so a stall stays loud.
    if let Some((subject, reason)) =
        continued_view_gap(&mut skipped, budget, pid, view.start_time())
    {
        skipped.push(Skipped { subject, reason });
    }

    let outcome = match unavailable {
        None => ScanOutcome::Scanned {
            modules,
            skipped,
            scan_ms: started.elapsed().as_millis() as u64,
        },
        Some(reason) => ScanOutcome::Unavailable {
            reason,
            modules,
            skipped,
        },
    };
    Ok((outcome, examined, true, own_shape))
}

mod entry;
pub(super) use self::entry::scan_process_view_with_io;
pub(crate) use self::entry::scan_process_view_without_memory;
