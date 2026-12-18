//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

/// v0.8.0: the manifest/pre-arm batch byte allowance as an
/// incremental progress budget. `spent` seeds with already-retained
/// bytes; each read debits what it actually moves and refuses past the
/// cap with the batch's named gap — never an upfront size refusal.
/// Returns the bytes this read may take.
pub(super) fn batch_byte_allowance(spent: u64, wanted: usize) -> Result<usize, String> {
    let allowed = MAX_TOTAL_OBJECT_BYTES.saturating_sub(spent);
    let allowed = allowed.min(wanted as u64);
    if allowed == 0 && wanted != 0 {
        return Err(format!(
            "manifest and pre-arm objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit"
        ));
    }
    Ok(allowed as usize)
}

/// Inspect-lane variant of `pin_count_manifest_objects_in_views_with_prior`:
/// manifest objects file rows into the run's own table. The collector
/// passes [`DeferredReason::CountManifest`] (or its one-shot sibling
/// for one-shot runs) for its operator-supplied manifest (the manifest
/// chain only refuses trusted/learned/count inputs); the caller's
/// strict `skipped.is_empty()` refusal turns any deferral into a scope
/// gap (the `count manifest refused` row), never the run's hard error.
pub(crate) fn pin_count_manifest_objects_in_views_with_prior_and_table(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    prior_objects: usize,
    prior_bytes: u64,
    table: &mut HandleTable,
    reason: DeferredReason,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_with_read_policy(
        m,
        views,
        budget,
        &KernelSelfMappingProbe,
        true,
        prior_objects,
        prior_bytes,
        Filing::Acquire(table, reason),
    )
}

/// Reads one whole-file-hash chunk with cross-pass resume (owner 2c):
/// bytes below the owner's charged offset for this file re-read free
/// (already paid in an earlier pass, page-cache hot); bytes at and
/// above it charge the window, and the batch when the caller passes
/// one. Notes progress past the consumed edge; the caller drops the
/// entry on completion. A `None` key reads everything charged: files
/// whose inode numbers cannot name one file never resume, like the
/// inspected-file cache above them.
pub(super) fn read_hash_chunk_with_resume(
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
    budget: &mut CaptureWorkBudget,
    resume_key: Option<InspectedFileKey>,
    batch_spent: Option<&mut u64>,
) -> std::io::Result<usize> {
    #[cfg(test)]
    RESUME_READS.set(RESUME_READS.get() + 1);
    if let Some(reason) = budget.check_deadline_now() {
        return Err(std::io::Error::other(reason));
    }
    let consumed = resume_key
        .as_ref()
        .map_or(0, |key| budget.pass_owner_ref().hash_resume_offset(key));
    let (prefix, _) =
        crate::discovery::scan_pass::ScanPassOwner::hash_read_split(consumed, offset, bytes.len());
    let mut done = 0usize;
    if prefix > 0 {
        let read = file.read_at(&mut bytes[..prefix], offset)?;
        done += read;
        if read < prefix {
            return Ok(done);
        }
    }
    if done == bytes.len() {
        return Ok(done);
    }
    let suffix_offset = offset + done as u64;
    let suffix = &mut bytes[done..];
    let batch_allowed = batch_spent
        .as_deref()
        .map(|spent| batch_byte_allowance(*spent, suffix.len()));
    let capture_allowed = budget.allowed_capture_io(suffix.len());
    let allowed = match &batch_allowed {
        Some(Ok(batch)) => capture_allowed.min(*batch),
        Some(Err(_)) => 0,
        None => capture_allowed,
    };
    if allowed == 0 {
        if let Some(Err(reason)) = batch_allowed {
            return Err(std::io::Error::other(reason));
        }
        return Err(std::io::Error::other(IO_CEILING_REASON));
    }
    let read = file.read_at(&mut suffix[..allowed], suffix_offset)?;
    budget.record_io(read);
    if let Some(spent) = batch_spent {
        *spent = spent.saturating_add(read as u64);
    }
    if let Some(key) = resume_key {
        budget
            .pass_owner()
            .note_hash_resume(key, suffix_offset + read as u64);
    }
    Ok(done + read)
}

pub(super) fn inspect_count_manifest_file(
    file: &std::fs::File,
    before: Pin,
    mapping: MappingFileKey,
    budget: &mut CaptureWorkBudget,
    batch_spent: &mut u64,
) -> Result<InspectedObject, String> {
    budget.spend(1).map_err(str::to_owned)?;
    let key = object_key(mapping);
    let cache_key = InspectedFileKey::for_open_file(file, key.device, key.inode, before)?;
    // On filesystems without unique inode numbers the key cannot name one
    // file, so the inspection is never cached there: always read, never store.
    let cacheable = file_inodes_are_unique(file);
    if cacheable && let Some(inspected) = budget.inspected_file(&cache_key) {
        if pin_of(file)? == before {
            return Ok(inspected);
        }
        return Err("file changed while its cached identity was checked".into());
    }
    // v0.8.0: no per-object size gate here; the chunked reads below
    // enforce the capture allowances and the batch allowance
    // incrementally. Identity hashing charges the window only: a
    // partial digest is never trusted, so the per-object allowance must
    // not refuse a large provider the window still admits. Bytes
    // charged in earlier passes re-read free (owner resume offset).
    let inspected = inspect_file_with_reader_exporting(
        file,
        |file, bytes, offset| {
            read_hash_chunk_with_resume(
                file,
                bytes,
                offset,
                &mut *budget,
                cacheable.then_some(cache_key),
                Some(&mut *batch_spent),
            )
        },
        &standard_function_names(),
    )?;
    budget.pass_owner().drop_hash_resume(&cache_key);
    if pin_of(file)? != before {
        return Err("file changed while it was being identified".into());
    }
    if cacheable {
        budget.note_inspected_file(cache_key, inspected.clone());
    }
    Ok(inspected)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pin_manifest_objects_with_read_policy(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
    meter_identity: bool,
    prior_objects: usize,
    prior_bytes: u64,
    mut filing: Filing<'_>,
) -> Result<ManifestPinning, ManifestPinError> {
    let structural = validate_structure(m);
    if !structural.is_empty() {
        return Err(ManifestPinError::Invalid(structural));
    }
    // Shared capture-level budget (packet 6.13 round-3, finding 3): this
    // manifest's objects charge against already-retained pins (pre-arm in
    // inventory; nothing yet on the run path, where pre-arm charges the
    // other way instead). The object check runs before any open, so an
    // over-budget manifest refuses without touching its files.
    if prior_objects.saturating_add(m.objects.len()) > MAX_OBJECTS {
        return Err(ManifestPinError::Fatal(vec![format!(
            "manifest and pre-arm objects total more than the {MAX_OBJECTS}-object limit"
        )]));
    }

    let mut skipped: Vec<Skipped> = Vec::new();
    let mut stale = Vec::new();
    let mut pinned = Vec::new();
    // v0.8.0: the batch byte allowance is enforced incrementally as
    // identify reads stream (see `batch_byte_allowance`), never as an
    // upfront size refusal; `prior_bytes` seeds that spend below.
    for object in &m.objects {
        let path = Path::new(&object.path);
        let retained = match retained_view_for_manifest_locator(&object.path, views) {
            Ok(retained) => retained,
            Err(binding_error) => {
                // Preserve the actionable permission diagnostic for an inaccessible
                // locator, but never open or accept an unbound proc-root object.
                // Never-stop: one bad object becomes a gap, siblings continue.
                let detail = match path.try_exists() {
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                        format!("cannot inspect the file locator now ({error})")
                    }
                    _ => binding_error,
                };
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!("manifest object unavailable: {detail}"),
                });
                continue;
            }
        };
        let (opened, mountinfo) = match retained {
            Some(view) => {
                match view
                    .open_then_mountinfo(|_| Ok::<_, String>(open_manifest_locator(path)), budget)
                {
                    Ok((opened, mountinfo)) => (opened, Some(mountinfo)),
                    Err(error) => {
                        skipped.push(Skipped {
                            subject: object.path.clone(),
                            reason: format!("manifest object unavailable: {error}"),
                        });
                        continue;
                    }
                }
            }
            None => (open_manifest_locator(path), None),
        };
        let file = match opened {
            ManifestLocatorOpen::Opened(file) => file,
            ManifestLocatorOpen::Stale => {
                stale.push(StaleManifestObject {
                    object: object.id,
                    path: object.path.clone(),
                    reason: ManifestStaleReason::OpenStale,
                    diagnostic: format!(
                        "{}: the manifest object locator no longer resolves",
                        object.path
                    ),
                });
                continue;
            }
            ManifestLocatorOpen::Fatal(error) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!("manifest object unavailable: {error}"),
                });
                continue;
            }
        };
        let mountinfo = match mountinfo {
            Some(mountinfo) => Some(mountinfo),
            None => {
                let table = match std::fs::File::open("/proc/self/mountinfo")
                    .map_err(|error| format!("cannot open observer mount table: {error}"))
                    .and_then(|table| read_mountinfo(table, budget))
                {
                    Ok(table) => table,
                    Err(error) => {
                        skipped.push(Skipped {
                            subject: object.path.clone(),
                            reason: format!("manifest object unavailable: {error}"),
                        });
                        continue;
                    }
                };
                Some(table)
            }
        };
        let pin = match pin_of(&file) {
            Ok(pin) => pin,
            Err(error) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!("manifest object unavailable: {error}"),
                });
                continue;
            }
        };
        pinned.push((object, file, pin, mountinfo));
    }

    let mut opened = BTreeMap::new();
    let mut batch_spent = prior_bytes;
    for (object, file, pin, mountinfo) in pinned {
        let count_mapping = if meter_identity {
            match identity_of_manifest(&file, mountinfo.as_deref(), budget) {
                Ok(mapping) => Some(mapping),
                Err(error) => {
                    skipped.push(Skipped {
                        subject: object.path.clone(),
                        reason: format!("manifest object unavailable: {error}"),
                    });
                    continue;
                }
            }
        } else {
            None
        };
        let inspected = match if let Some(mapping) = count_mapping {
            inspect_count_manifest_file(&file, pin, mapping, budget, &mut batch_spent)
        } else {
            inspect_file_with_reader_exporting(
                &file,
                |file, bytes, offset| {
                    let allowed = batch_byte_allowance(batch_spent, bytes.len())
                        .map_err(std::io::Error::other)?;
                    let read = file.read_at(&mut bytes[..allowed], offset)?;
                    batch_spent = batch_spent.saturating_add(read as u64);
                    Ok(read)
                },
                &standard_function_names(),
            )
        } {
            Ok(inspected) => inspected,
            Err(error) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!(
                        "manifest object unavailable: cannot identify the file now ({error})"
                    ),
                });
                continue;
            }
        };
        // The pin was taken before the bytes were hashed; a write that lands
        // during the hash must not become the baseline the capture trusts.
        // The clock read precedes the verification it timestamps, so the
        // pin-time `last_ok_ns` can only understate the proven-ok instant.
        let verified_ns = crate::attach::monotonic_ns();
        match pin_of(&file) {
            Ok(after) if after == pin => {}
            Ok(_) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: "manifest object unavailable: file changed while it was being identified - retry".into(),
                });
                continue;
            }
            Err(error) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!("manifest object unavailable: {error}"),
                });
                continue;
            }
        }
        // One gap per object, not per function: count the bad offsets and
        // name the first, so a 67-function manifest with all offsets bad
        // records one skip, not 67.
        let mut bad_offsets = 0usize;
        let mut first_bad: Option<(String, u64)> = None;
        let surface_functions = m.surfaces.iter().flat_map(|surface| &surface.functions);
        let selection_functions = m
            .selection_evidence
            .tables
            .iter()
            .flat_map(|table| &table.functions);
        // Getters are code locations exactly like function records: the
        // same executable-segment proof pins them to the identified file.
        let getter_records = m
            .getters
            .iter()
            .map(|getter| (&getter.name, &getter.resolution));
        for (name, resolution) in surface_functions
            .chain(selection_functions)
            .map(|function| (&function.name, &function.resolution))
            .chain(getter_records)
        {
            let Resolution::Resolved {
                object: target,
                file_offset,
            } = *resolution
            else {
                continue;
            };
            if target == object.id && !inspected.contains_executable_offset(file_offset) {
                bad_offsets += 1;
                if first_bad.is_none() {
                    first_bad = Some((name.clone(), file_offset));
                }
            }
        }
        if let Some((name, file_offset)) = first_bad {
            skipped.push(Skipped {
                subject: object.path.clone(),
                reason: format!(
                    "manifest object unavailable: {bad_offsets} function or getter offset(s) outside every executable ELF segment, first {name}+{file_offset:#x}"
                ),
            });
            continue;
        }
        let mapping = match count_mapping
            .map(Ok)
            .unwrap_or_else(|| identity_of_manifest(&file, mountinfo.as_deref(), budget))
        {
            Ok(mapping) => mapping,
            Err(error) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!("manifest object unavailable: {error}"),
                });
                continue;
            }
        };
        let key = object_key(mapping);
        let Some(raw) = RawObjectInstance::manifest(key, object.path.clone()) else {
            skipped.push(Skipped {
                subject: object.path.clone(),
                reason: "manifest object unavailable: object path cannot be normalized".into(),
            });
            continue;
        };
        let held = meter_identity
            .then(|| budget.retained_mapped_identity(&file))
            .flatten();
        let mut entry = match ProvedEntry::prove(
            file,
            pin,
            object.path.clone(),
            &inspected,
            raw,
            mapping,
            held,
            verified_ns,
        ) {
            Ok(proved) => match file_proved_pin(proved, &mut filing) {
                Ok(entry) => entry,
                Err(reason) => {
                    skipped.push(Skipped {
                        subject: object.path.clone(),
                        reason: trusted_refusal_gap(reason).into(),
                    });
                    continue;
                }
            },
            Err(error) => {
                skipped.push(Skipped {
                    subject: object.path.clone(),
                    reason: format!("manifest object unavailable: {error}"),
                });
                continue;
            }
        };
        if inspected.identity.kind != object.identity.kind
            || inspected.identity.value != object.identity.value
            || inspected.identity.sha256 != object.identity.sha256
        {
            stale.push(StaleManifestObject {
                object: object.id,
                path: object.path.clone(),
                reason: ManifestStaleReason::IdentityMismatch,
                diagnostic: format!(
                    "{}: identity changed since discovery (manifest {:?} {} sha256 {}, current {:?} {} sha256 {}) - re-run `p11scope-discover`",
                    object.path,
                    object.identity.kind,
                    object.identity.value.as_deref().unwrap_or("-"),
                    object.identity.sha256.as_deref().unwrap_or("-"),
                    inspected.identity.kind,
                    inspected.identity.value.as_deref().unwrap_or("-"),
                    inspected.identity.sha256.as_deref().unwrap_or("-"),
                ),
            });
            drop(entry);
            continue;
        }
        // A pre-6.8 overlay fd renders in maps at a different key than
        // the mount table resolves; record the kernel rendering of this
        // exact held fd on the entry so the provider proof matches it.
        // An inconclusive probe latches the named unproven note instead:
        // the fd key stays primary, and no caller stays unbound silently.
        // Never a second manifest raw: the one-manifest-raw-per-path
        // invariant behind `id_for_path` holds.
        match if held.is_some() {
            SelfMappedFallback::Agrees
        } else {
            self_mapped_fallback_detailed(&entry.file, key, budget, probe)
        } {
            SelfMappedFallback::Split(probed) => {
                entry.probed_maps_key = Some(probed);
            }
            SelfMappedFallback::Agrees => {}
            SelfMappedFallback::Inconclusive => {
                entry.probed_maps_unproven = true;
            }
        }
        opened.insert(object.id, (entry, inspected));
    }

    let mut result = PinnedObjects::empty();
    for (entry, _) in opened.into_values() {
        let path = entry.path.clone();
        let mut insert_skipped = Vec::new();
        if result.insert_entry(entry, &mut insert_skipped).is_none() {
            skipped.extend(insert_skipped.into_iter().map(|skip| Skipped {
                subject: path.clone(),
                reason: format!("manifest object unavailable: {}", skip.reason),
            }));
        }
    }
    Ok(ManifestPinning {
        pins: result,
        stale,
        skipped,
    })
}

/// Strict compatibility API for callers that have no scan fallback context.
pub fn pin_manifest_objects(m: &Manifest) -> Result<PinnedObjects, Vec<String>> {
    match pin_manifest_objects_deferred(m) {
        Ok(result) if result.stale.is_empty() && result.skipped.is_empty() => Ok(result.pins),
        Ok(result) => Err(result
            .stale
            .into_iter()
            .map(|stale| stale.diagnostic().to_string())
            .chain(
                result
                    .skipped
                    .into_iter()
                    .map(|skip| format!("{}: {}", skip.subject, skip.reason)),
            )
            .collect()),
        Err(error) => Err(error.problems().to_vec()),
    }
}

#[cfg(test)]
thread_local! {
    static RESUME_READS:std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn resume_reads_for_test() -> u64 {
    RESUME_READS.get()
}

#[cfg(test)]
pub(crate) fn manifest_read_for_test(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
    batch: &mut u64,
) -> (InspectedFileKey, Result<InspectedObject, String>) {
    let mapping = p11scope_manifest::identity::mapping_file_key(file).unwrap();
    let pin = pin_of(file).unwrap();
    let key = object_key(mapping);
    (
        InspectedFileKey::for_open_file(file, key.device, key.inode, pin).unwrap(),
        inspect_count_manifest_file(file, pin, mapping, budget, batch),
    )
}
