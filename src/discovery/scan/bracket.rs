//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan.rs

use super::*;

mod closing_check;
mod closing_generation;
mod exclusion;
mod known_plain;
mod module_decode;
mod saved_cursor;
mod stop_reasons;
pub(crate) mod substage;
mod view_entry;
use self::closing_check::close_bracket;
pub(in crate::discovery::scan) use self::closing_generation::*;
pub(crate) use self::exclusion::*;
#[cfg(test)]
pub(in crate::discovery::scan) use self::known_plain::plain_rule;
use self::known_plain::{known_plain_files, note_plain_file};
use self::module_decode::decode_module_tables;
use self::saved_cursor::{SavedCursor, take_saved_cursor};
pub(crate) use self::stop_reasons::*;
pub(crate) use self::view_entry::*;
use crate::discovery::module_input;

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
    let started = crate::clock::now();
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
                scan_ms: crate::clock::elapsed(&started).as_millis() as u64,
            },
            Vec::new(),
            false,
            BTreeSet::new(),
        )
    };
    let sub_maps = crate::clock::now();
    let maps = match acquire_scan_maps(view, budget, io) {
        Ok(maps) => maps,
        Err(error) if error.empty_snapshot => match classify_empty_maps_snapshot(view, io) {
            Ok(EmptyMapsClass::KernelThread) => {
                budget.note_kernel_thread_absence();
                return Ok((
                    ScanOutcome::Scanned {
                        modules: Vec::new(),
                        skipped: Vec::new(),
                        scan_ms: crate::clock::elapsed(&started).as_millis() as u64,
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
    let Some(closing) = ClosingGeneration::reserve(budget) else {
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
    let hint_names: Vec<_> = request
        .hints
        .iter()
        .map(|h| module_input::names(h))
        .collect();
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
        // Another file of a hint's name: said if the hint stays unused.
        if let Some(mapped) = &usable {
            for (hint, names) in request.hints.iter().zip(&hint_names) {
                if mapped != hint
                    && mapped
                        .file_name()
                        .is_some_and(|n| names.iter().any(|x| x == n))
                {
                    budget.module_sightings().same_name(hint, mapped, pid);
                }
            }
        }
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
            scopekit_procfs::maps::deleted_name(raw_path)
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
                    if let Some(prefix) = scopekit_procfs::maps::deleted_name(raw_path) {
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
                            key_is_identity: mapped.key_is_identity(key),
                        });
                        continue;
                    }
                }
            }
        }
        let sub_open = crate::clock::now();
        // A joined replaced file is already open and proven above; every
        // other group opens in the target root (with the fallback).
        let (mut file, guard_exempt) = match deleted_open {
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
        let sub_guard = crate::clock::now();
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
        let sub_facts = crate::clock::now();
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
                    file = proof.file;
                }
            }
        }
        let abi = facts.abi;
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
            key_is_identity: module_mapped.is_some_and(|mapped| mapped.key_is_identity(key)),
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

        // Tables live in readable data pages: r-- (.data.rel.ro after RELRO)
        // and rw-, and for some files beside the code. That comes last: it is
        // the least likely place, and the largest.
        let (code, mut data): (Vec<&MapEntry>, Vec<&MapEntry>) = (group.iter().copied())
            .filter(|entry| entry.permissions[0] == b'r')
            .partition(|entry| entry.permissions[2] == b'x');
        if !code.is_empty() && scopekit_elf::code_may_hold_addresses(&file) {
            data.extend(code);
        }
        let (cursor_key, fingerprint, resumed) = match take_saved_cursor(
            view,
            budget,
            io,
            pid,
            key,
            cursor_file_key,
            &mut view_exec,
            &data,
            &map_index,
            dependency,
            layout,
            mem,
            &mut module,
            &mut skipped,
            hinted,
            getter_object,
            witness_unproven,
        ) {
            SavedCursor::Wait => continue,
            SavedCursor::Replayed => {
                modules.push(module);
                continue;
            }
            SavedCursor::Decode {
                key,
                fingerprint,
                resumed,
            } => (key, fingerprint, resumed),
        };
        let stopped = decode_module_tables(
            view,
            view_held,
            budget,
            key,
            &file,
            &facts,
            layout,
            mem,
            &group,
            &data,
            &map_index,
            dependency,
            &mut module,
            cursor_key,
            fingerprint,
            resumed,
            hinted,
            getter_object,
            witness_unproven,
            refusals_before_module,
            stop_before_module,
            skipped_before_module,
            &mut skipped,
            &mut pending_cursors,
            &mut undecoded_ceiling_files,
        );
        modules.push(module);
        if stopped {
            break;
        }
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
        if matched {
            budget.module_sightings().used(hint);
        } else {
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
    let modules = close_bracket(
        pid,
        view,
        budget,
        io,
        closing,
        modules,
        &dependencies,
        &pending_cursors,
        &mut skipped,
        &mut examined,
    );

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
            scan_ms: crate::clock::elapsed(&started).as_millis() as u64,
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
