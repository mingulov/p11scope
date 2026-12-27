//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

/// Reads one observer mount table for prearm pinning, chaining the
/// test synthetic suffix when the injector armed one. Production
/// reads the file directly.
pub(super) fn read_mountinfo_for_prearm<R: std::io::Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
) -> Result<String, String> {
    #[cfg(test)]
    if let Some(append_bytes) = prearm_pin_test::take_mountinfo_append() {
        // No `Read` import: `R: std::io::Read` resolves `chain`
        // through the generic bound alone.
        let synthetic = synthetic_mountinfo_append(append_bytes);
        return read_mountinfo(reader.chain(synthetic.as_bytes()), budget)
            .map_err(|error| error.to_string());
    }
    read_mountinfo(reader, budget).map_err(|error| error.to_string())
}

/// Prefix of every prearm-worker refusal reason
/// (`prearm object unavailable: <detail>`).
pub(crate) const PREARM_UNAVAILABLE_PREFIX: &str = "prearm object unavailable:";

/// Whether a skip reason is a prearm-worker refusal: the family
/// [`learned_pin_stage`] classifies and the learned staging reports on
/// the operator channel. The bare public label (no detail) is not one.
pub(crate) fn is_prearm_unavailable_reason(reason: &str) -> bool {
    reason.starts_with(PREARM_UNAVAILABLE_PREFIX)
}

/// Finite pipeline stage of one learned-pin prearm refusal, for the
/// operator channel. The public skip folds every
/// `prearm object unavailable: <detail>` into one label; this maps the
/// detail back to the stage that refused it, so a host-cell
/// `$cell.stderr` names the cause class the folded skip hides. Unknown
/// details map to `other` with their full text preserved at the call
/// site — new causes stay visible, never silent. Batch deadline and
/// clock stops have no arm: learned staging runs outside the discovery
/// batches that install a deadline, so they cannot fire here; if that
/// ever changes they surface as `other` with their full text.
pub(crate) fn learned_pin_stage(reason: &str) -> &'static str {
    let detail = reason
        .strip_prefix(PREARM_UNAVAILABLE_PREFIX)
        .map_or(reason, str::trim_start);
    // Allowance refusals first: they arrive wrapped in the mountinfo
    // and identify legs.
    if detail.contains(WORK_CEILING_REASON)
        || detail.contains(IO_CEILING_REASON)
        || detail.contains("total more than the")
    {
        return "budget";
    }
    if detail.starts_with("file changed while it was being identified") {
        return "bracket";
    }
    if detail.starts_with("cannot identify the file now") {
        return "identify";
    }
    if detail.starts_with("mapping identity unavailable") {
        return "identity";
    }
    if detail.starts_with("object path cannot be normalized") {
        return "normalize";
    }
    if detail.contains("mount table") {
        return "mountinfo";
    }
    if detail.starts_with("the pre-arm file locator no longer resolves")
        || detail.starts_with("no exact retained process view exists")
        || detail.contains("manifest locators must use canonical")
        || detail.starts_with("fstat failed")
        || detail.contains("cannot inspect the file locator now")
        || detail.contains("cannot open the file now")
        || detail == "--prearm-module paths must be absolute"
    {
        return "open";
    }
    if detail.starts_with("fstatfs failed while classifying overlayfs") {
        return "prove";
    }
    "other"
}

/// One `--prearm-module` path resolved and pinned (packet 6.13, R2-D1-1/2).
/// The pin itself lives in [`PrearmPinning::pins`] under a pre-arm raw; this
/// records the R2-D1-2(b) provenance split the plan lowers.
#[derive(Debug, Clone)]
pub(crate) struct PrearmPinnedInput {
    /// Normalized operator spelling: messages, raws and plan pieces. Never
    /// attach identity (attach uses the retained fd only).
    pub(crate) path: String,
    /// Where the file that the operator named was opened: with `--pid` below
    /// the root of that process. None for a file that a program loaded.
    pub(crate) opened_at: Option<PathBuf>,
    pub(crate) led_elsewhere: LedElsewhere,
    /// See [`PrearmPinRequest::changed_copy`].
    pub(crate) changed_copy: bool,
    pub(crate) key: ObjectKey,
    /// Standard-name `.dynsym` definitions proved executable in held bytes.
    pub(crate) proved: Vec<(String, u64)>,
    /// Standard-name exports not proved executable: disclosed as skipped.
    pub(crate) non_executable: Vec<(String, u64)>,
}

/// Every `--prearm-module` pin of one capture: the pin union plus the
/// per-path provenance splits, in flag order.
#[derive(Debug)]
pub(crate) struct PrearmPinning {
    pub(crate) pins: PinnedObjects,
    pub(crate) inputs: Vec<PrearmPinnedInput>,
    /// Per-path pin failures that must not abort siblings: each bad path
    /// becomes one gap (PARTIAL) while good pins continue. Whole-budget
    /// refusals stay `Err`.
    pub(crate) skipped: Vec<Skipped>,
}

/// Pre-arm pinning refuses whole only on whole-input failures (shared
/// object budget); one bad path gaps that path (PARTIAL), never the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PrearmPinError {
    Fatal(Vec<String>),
}

impl PrearmPinError {
    pub(crate) fn problems(&self) -> &[String] {
        match self {
            Self::Fatal(problems) => problems,
        }
    }
}

/// Pins `--prearm-module` paths through the existing worker discipline
/// (packet 6.13, R2-D1-1/2/3): open-first, `(ino, size, ctime)` bracket,
/// whole-file hash, attach via `/proc/self/fd/N` only. Value resolution is
/// manifest-locator resolution through retained views — an explicit
/// canonical `/proc/<pid>/root/...` locator binds to that retained view;
/// otherwise `--pid` resolves against the named view's root and every
/// other scope against the observer root — never bounded-JSON manifest
/// reads, never a pathname at attach. Paths must be absolute; one bad
/// path fails all-or-nothing. Object and byte accounting is shared with
/// the already-pinned manifest inputs (`prior_objects`/`prior_bytes`
/// against the same 512-object/512-MiB caps); admission caps are unchanged
/// and no new knobs are added.
/// One pre-arm pin request: the filesystem path to open plus the
/// spelling the record carries. Operator pins open and record the same
/// spelling; learned files open a held fd (`/proc/self/fd/N`) and record
/// the readlink display path. Identity always comes from the opened
/// file; the display is messages and records only, never identity.
#[derive(Debug, Clone)]
pub(crate) struct PrearmPinRequest {
    pub(super) open: PathBuf,
    pub(super) display: String,
    /// The loading process's pinned incarnation for a learned file,
    /// when the drain captured one: staging resolves the held fd's
    /// mount through this process's mount table while the pin still
    /// verifies, when the observer's table does not name it (a
    /// provider loaded from a private mount namespace). Operator pins
    /// carry `None` (observer or view table by scope); run-learned
    /// files carry `None` too (observer table, unchanged — the loader
    /// fallback is drain-only by scope).
    pub(super) loader_pid: Option<LoaderPid>,
    pub(super) named_by_operator: bool,
    pub(super) changed_copy: bool,
}

impl PrearmPinRequest {
    /// Opens and records one spelling (operator pins).
    pub(crate) fn path(path: PathBuf) -> Self {
        Self {
            display: path.to_string_lossy().into_owned(),
            open: path,
            loader_pid: None,
            named_by_operator: true,
            changed_copy: false,
        }
    }

    /// Opens `open`, records `display` (learned files: the held fd plus
    /// the readlink spelling), resolving a foreign mount through the
    /// pinned loader's table while the pin verifies, when the
    /// observer's table misses it.
    pub(crate) fn open_with_display(
        open: PathBuf,
        display: String,
        loader_pid: Option<LoaderPid>,
    ) -> Self {
        Self {
            open,
            display,
            loader_pid,
            named_by_operator: false,
            changed_copy: false,
        }
    }

    /// The kernel said at a stop whether this is a copy that a container made of
    /// a file known by the same numbers and path. Then the text that is shown
    /// tells the two apart; nothing is decided by that text.
    pub(crate) fn changed_copy(mut self, is_copy: bool) -> Self {
        self.changed_copy = is_copy;
        if is_copy {
            self.display.push_str(" (changed copy)");
        }
        self
    }
}

/// [`pin_prearm_objects_in_views_with_budget`] with the filing
/// destination for each proven pin (C2 trusted inputs, Phase 0).
pub(crate) fn pin_prearm_objects_in_views_with_budget_and_filing(
    paths: &[PathBuf],
    views: &[ProcessView],
    named_pid: Option<u32>,
    prior_objects: usize,
    prior_bytes: u64,
    budget: &mut CaptureWorkBudget,
    filing: Filing<'_>,
) -> Result<PrearmPinning, PrearmPinError> {
    let requests: Vec<PrearmPinRequest> =
        paths.iter().cloned().map(PrearmPinRequest::path).collect();
    pin_prearm_requests_in_views_with_budget(
        &requests,
        views,
        named_pid,
        prior_objects,
        prior_bytes,
        budget,
        filing,
    )
}

/// Pins pre-arm requests: same worker discipline as
/// [`pin_prearm_objects_in_views_with_budget`], except each request opens
/// its `open` path and records its `display` spelling.
/// One worker-proven pre-arm object: the owned proven file plus its
/// pre-split provenance input. Filing turns it into a retained entry.
pub(crate) struct PrearmProvedObject {
    pub(crate) proved: ProvedEntry,
    pub(crate) input: PrearmPinnedInput,
}

/// Prove-phase output for pre-arm pinning filed outside the pin
/// site (C4): every object proven, none filed, skips kept.
pub(crate) struct PrearmProvedPinning {
    pub(crate) proved: Vec<PrearmProvedObject>,
    pub(crate) skipped: Vec<Skipped>,
}

/// Prove every pre-arm request without filing: open, identify,
/// hash, bracket, stamp the self-mapping proof and split the
/// provenance input. Holds one owned fd per proven object until
/// the caller files (bounded by the 512-object budget check);
/// pre-arm lists are operator-curated and tiny in practice.
pub(super) fn prove_prearm_requests_in_views(
    requests: &[PrearmPinRequest],
    views: &[ProcessView],
    named_pid: Option<u32>,
    prior_objects: usize,
    prior_bytes: u64,
    budget: &mut CaptureWorkBudget,
) -> Result<PrearmProvedPinning, PrearmPinError> {
    let mut skipped: Vec<Skipped> = Vec::new();
    if prior_objects.saturating_add(requests.len()) > MAX_OBJECTS {
        return Err(PrearmPinError::Fatal(vec![format!(
            "manifest and pre-arm objects total more than the {MAX_OBJECTS}-object limit"
        )]));
    }
    // Phase 1: resolve and open every path; one bad path becomes a gap
    // while good paths continue (never-stop). v0.8.0: the batch byte
    // allowance is enforced incrementally as identify reads stream
    // (see `batch_byte_allowance`), never as an upfront size refusal;
    // `prior_bytes` seeds that spend in phase 2.
    let mut opened = Vec::new();
    for request in requests {
        let spelling = request.open.to_string_lossy().into_owned();
        let display = request.display.clone();
        let loader_pid = request.loader_pid;
        let changed_copy = request.changed_copy;
        if normalize_target_path(&spelling).is_none() {
            skipped.push(Skipped {
                subject: display.clone(),
                reason: "prearm object unavailable: --prearm-module paths must be absolute".into(),
            });
            continue;
        }
        enum PrearmRoot<'a> {
            NamedView {
                view: &'a ProcessView,
                open: PathBuf,
            },
            Observer {
                open: PathBuf,
            },
        }
        let root = match retained_view_for_manifest_locator(&spelling, views) {
            Ok(Some(view)) => PrearmRoot::NamedView {
                view,
                open: request.open.clone(),
            },
            Ok(None) => match named_pid {
                Some(pid) => match views.iter().find(|view| view.pid() == pid) {
                    Some(view) => PrearmRoot::NamedView {
                        view,
                        open: PathBuf::from(format!("/proc/{pid}/root"))
                            .join(spelling.trim_start_matches('/')),
                    },
                    None => {
                        skipped.push(Skipped {
                            subject: display.clone(),
                            reason: format!(
                                "prearm object unavailable: no exact retained process view exists for pid {pid}"
                            ),
                        });
                        continue;
                    }
                },
                None => PrearmRoot::Observer {
                    open: request.open.clone(),
                },
            },
            Err(binding_error) => {
                skipped.push(Skipped {
                    subject: display.clone(),
                    reason: format!("prearm object unavailable: {binding_error}"),
                });
                continue;
            }
        };
        let opened_at = match &root {
            PrearmRoot::NamedView { open, .. } | PrearmRoot::Observer { open } => open.clone(),
        };
        let opened_at = request.named_by_operator.then_some(opened_at);
        let (located, mountinfo) = match root {
            PrearmRoot::NamedView { view, open } => {
                match view
                    .open_then_mountinfo(|_| Ok::<_, String>(open_manifest_locator(&open)), budget)
                {
                    Ok((located, mountinfo)) => (located, Some(mountinfo)),
                    Err(error) => {
                        skipped.push(Skipped {
                            subject: display.clone(),
                            reason: format!("prearm object unavailable: {error}"),
                        });
                        continue;
                    }
                }
            }
            PrearmRoot::Observer { open } => (open_manifest_locator(&open), None),
        };
        let file = match located {
            ManifestLocatorOpen::Opened(file) => file,
            ManifestLocatorOpen::Stale => {
                skipped.push(Skipped {
                    subject: display.clone(),
                    reason:
                        "prearm object unavailable: the pre-arm file locator no longer resolves"
                            .into(),
                });
                continue;
            }
            ManifestLocatorOpen::Fatal(error) => {
                skipped.push(Skipped {
                    subject: display.clone(),
                    reason: format!("prearm object unavailable: {error}"),
                });
                continue;
            }
        };
        let mountinfo = match mountinfo {
            Some(mountinfo) => Some(mountinfo),
            None => {
                let table = match std::fs::File::open("/proc/self/mountinfo")
                    .map_err(|error| format!("cannot open observer mount table: {error}"))
                    .and_then(|table| read_mountinfo_for_prearm(table, budget))
                {
                    Ok(table) => table,
                    Err(error) => {
                        skipped.push(Skipped {
                            subject: display.clone(),
                            reason: format!("prearm object unavailable: {error}"),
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
                    subject: display.clone(),
                    reason: format!("prearm object unavailable: {error}"),
                });
                continue;
            }
        };
        opened.push((
            display,
            opened_at,
            file,
            pin,
            mountinfo,
            loader_pid,
            changed_copy,
        ));
    }

    // Phase 2: identify, hash, bracket and prove every opened object.
    let mut proved_objects = Vec::new();
    let mut batch_spent = prior_bytes;
    for (spelling, opened_at, file, pin, mountinfo, loader_pid, changed_copy) in opened {
        let inspected = match inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| {
                let allowed = batch_byte_allowance(batch_spent, bytes.len())
                    .map_err(std::io::Error::other)?;
                let read = file.read_at(&mut bytes[..allowed], offset)?;
                batch_spent = batch_spent.saturating_add(read as u64);
                Ok(read)
            },
            &standard_function_names(),
        ) {
            Ok(inspected) => inspected,
            Err(error) => {
                skipped.push(Skipped {
                    subject: spelling.clone(),
                    reason: format!(
                        "prearm object unavailable: cannot identify the file now ({error})"
                    ),
                });
                continue;
            }
        };
        // The pin was taken before the bytes were hashed; a write that lands
        // during the hash must not become the baseline the capture trusts.
        // The clock read precedes the verification it timestamps.
        let verified_ns = crate::attach::monotonic_ns();
        // Test-only: drive the real file-changed race once (mtime bump
        // between the pins, no budget touched). Production never sets it.
        #[cfg(test)]
        if crate::discovery::identity::prearm_pin_test::take_injected_file_change()
            && let Ok(mtime) = file.metadata().and_then(|md| md.modified())
        {
            let bumped = mtime + std::time::Duration::from_secs(2);
            let _ = file.set_modified(bumped);
        }
        match pin_of(&file) {
            Ok(after) if after == pin => {}
            Ok(_) => {
                skipped.push(Skipped {
                    subject: spelling.clone(),
                    reason: "prearm object unavailable: file changed while it was being identified - retry"
                        .into(),
                });
                continue;
            }
            Err(error) => {
                skipped.push(Skipped {
                    subject: spelling.clone(),
                    reason: format!("prearm object unavailable: {error}"),
                });
                continue;
            }
        }
        let mapping =
            match identity_with_loader_fallback(&file, mountinfo.as_deref(), loader_pid, budget) {
                Ok(mapping) => mapping,
                Err(error) => {
                    skipped.push(Skipped {
                        subject: spelling.clone(),
                        reason: format!("prearm object unavailable: {error}"),
                    });
                    continue;
                }
            };
        let key = object_key(mapping);
        let Some(raw) = RawObjectInstance::prearm(key, spelling.clone()) else {
            skipped.push(Skipped {
                subject: spelling.clone(),
                reason: "prearm object unavailable: object path cannot be normalized".into(),
            });
            continue;
        };
        let input_path = raw.path.clone();
        // Read once here, as for manifest objects.
        let held = self_mapped_file(&file).ok();
        let mut proved = match ProvedEntry::prove(
            file,
            pin,
            spelling.clone(),
            &inspected,
            raw,
            mapping,
            held,
            verified_ns,
        ) {
            Ok(proved) => proved,
            Err(error) => {
                skipped.push(Skipped {
                    subject: spelling.clone(),
                    reason: format!("prearm object unavailable: {error}"),
                });
                continue;
            }
        };
        // Same pin-time self-mapping proof as manifest objects, stamped
        // before filing (the C4 split files later, without reopening):
        // record how the kernel renders this exact held fd when it
        // differs (pre-6.8 overlay split), or latch the unproven note
        // when inconclusive. Same fd, same key as the filed entry
        // below, so the outcome is identical either way.
        //
        // Test-only: when the padded overlay injector armed a probe,
        // the proof runs down the scripted overlay branch with padded
        // maps input instead of the kernel branch. Production always
        // takes the kernel branch.
        #[cfg(test)]
        let fallback = match prearm_pin_test::take_overlay_maps_padding() {
            Some(padding_bytes) => self_mapped_fallback_detailed(
                &proved.file,
                key,
                budget,
                &PaddedOverlayProbe { padding_bytes },
            ),
            None => {
                self_mapped_fallback_detailed(&proved.file, key, budget, &KernelSelfMappingProbe)
            }
        };
        #[cfg(not(test))]
        let fallback =
            self_mapped_fallback_detailed(&proved.file, key, budget, &KernelSelfMappingProbe);
        match fallback {
            SelfMappedFallback::Split(probed) => {
                proved.meta.probed_maps_key = Some(probed);
            }
            SelfMappedFallback::Agrees => {}
            SelfMappedFallback::Inconclusive => {
                proved.meta.probed_maps_unproven = true;
            }
        }
        // R2-D1-2(b): only defined exports proved executable in held bytes
        // lower pre-mapping; the rest wait for scan corroboration. Ruling
        // (c): only `STT_FUNC` definitions qualify — an IFUNC entry's
        // offset names its resolver, never a pre-arm attach target (its
        // presence still counts through `exports`, ruling D).
        let mut proved_exports = Vec::new();
        let mut non_executable = Vec::new();
        for (name, offset) in &inspected.definition_exports {
            if inspected.contains_executable_offset(*offset) {
                proved_exports.push((name.clone(), *offset));
            } else {
                non_executable.push((name.clone(), *offset));
            }
        }
        proved_objects.push(PrearmProvedObject {
            proved,
            input: PrearmPinnedInput {
                path: input_path,
                opened_at,
                led_elsewhere: LedElsewhere::No,
                changed_copy,
                key,
                proved: proved_exports,
                non_executable,
            },
        });
    }
    Ok(PrearmProvedPinning {
        proved: proved_objects,
        skipped,
    })
}

/// File proved pre-arm objects: acquire each through `filing`,
/// insert, and collect inputs; refusals and insert conflicts become
/// per-object gaps while good pins continue.
pub(super) fn file_prearm_proved_objects(
    proved: PrearmProvedPinning,
    filing: &mut Filing,
) -> PrearmPinning {
    let PrearmProvedPinning {
        proved,
        mut skipped,
    } = proved;
    let mut pins = PinnedObjects::empty();
    let mut inputs = Vec::new();
    for object in proved {
        // The operator spelling the gaps name (the input path is
        // the normalized form, carried on the input below).
        let spelling = object.proved.meta.path.clone();
        let entry = match file_proved_pin(object.proved, filing) {
            Ok(entry) => entry,
            Err(reason) => {
                skipped.push(Skipped {
                    subject: spelling,
                    reason: trusted_refusal_gap(reason).into(),
                });
                continue;
            }
        };
        let mut insert_skipped = Vec::new();
        if object.input.changed_copy {
            pins.proven_copies.insert(entry.raw.clone());
        }
        if pins.insert_entry(entry, &mut insert_skipped).is_none() {
            skipped.extend(insert_skipped.into_iter().map(|skip| Skipped {
                subject: spelling.clone(),
                reason: format!("prearm object unavailable: {}", skip.reason),
            }));
            continue;
        }
        inputs.push(object.input);
    }
    PrearmPinning {
        pins,
        inputs,
        skipped,
    }
}

/// File proved pre-arm objects through `rows`, acquiring each: the C4
/// filing half of [`pin_prearm_proved_in_views_with_budget`].
pub(crate) fn file_prearm_proved(proved: PrearmProvedPinning, rows: RowFiler<'_>) -> PrearmPinning {
    file_prearm_proved_objects(proved, &mut Filing::Acquire(rows, DeferredReason::Trusted))
}

/// [`pin_prearm_objects_in_views_with_budget`] split for filing outside
/// the pin site (C4): prove every object without filing. The caller
/// files the result through [`file_prearm_proved`].
pub(crate) fn pin_prearm_proved_in_views_with_budget(
    paths: &[PathBuf],
    views: &[ProcessView],
    named_pid: Option<u32>,
    prior_objects: usize,
    prior_bytes: u64,
    budget: &mut CaptureWorkBudget,
) -> Result<PrearmProvedPinning, PrearmPinError> {
    let requests: Vec<PrearmPinRequest> =
        paths.iter().cloned().map(PrearmPinRequest::path).collect();
    prove_prearm_requests_in_views(
        &requests,
        views,
        named_pid,
        prior_objects,
        prior_bytes,
        budget,
    )
}

pub(crate) fn pin_prearm_requests_in_views_with_budget(
    requests: &[PrearmPinRequest],
    views: &[ProcessView],
    named_pid: Option<u32>,
    prior_objects: usize,
    prior_bytes: u64,
    budget: &mut CaptureWorkBudget,
    mut filing: Filing<'_>,
) -> Result<PrearmPinning, PrearmPinError> {
    let proved = prove_prearm_requests_in_views(
        requests,
        views,
        named_pid,
        prior_objects,
        prior_bytes,
        budget,
    )?;
    Ok(file_prearm_proved_objects(proved, &mut filing))
}

#[cfg(test)]
mod ifunc_tests;
