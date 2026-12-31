//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RequiredTarget {
    pub(super) object: PinnedObjectId,
    pub(super) file_offset: u64,
    pub(super) name: String,
}

/// How many processes of a `--cgroup` discovery scans.
///
/// ponytail: the capture byte budget already bounds work; this flat cap also bounds
/// `/proc` inventory overhead for cgroups containing thousands of processes.
/// Shared with `inspect --system` as the default `--max-scan-pids`.
/// 1024 by the 2026-11-12 guard round: the raised cap stays
/// now that the fd wall is fixed at the cause (startup rlimit raise plus a
/// fixed reserve, so file learning stays available at 1k identity). The
/// 512 choice is superseded; 2048 still needs a clean TTC re-measure
/// on the reference host (one 8.66 s sample over the +3 s gate on the
/// old binary) and stays
/// behind `--max-scan-pids`. The unmatched-leader-exit event buffer
/// shares this bound (kept at 1024 with the raise).
pub(crate) const MAX_SCAN_PIDS: usize = 1024;

/// The subject of a skip still unattached at capture end.
pub(crate) const UNPAID_SKIP_SUBJECT: &str = "live export hook";

/// The reason of a skip still unattached at capture end (KI-54): calls
/// through the hooks it skipped were not counted.
pub(crate) const UNPAID_SKIP_REASON: &str =
    "export hooks skipped while additions were closed were not attached again before capture end";

/// What the discovery pass learned besides the plan itself — everything
/// `discovery_evidence` needs that the plan does not already carry.
#[derive(Debug, Clone, Default)]
pub(super) struct DiscoveryCounters {
    /// Manifest modules the scan contradicted; the union is attached (spec §4.12).
    pub(super) conflicts: u64,
    /// Manifest modules nothing corroborated by the time the plan was built.
    pub(super) uncorroborated: u64,
    /// `Some("ptrace")` when the memory scan could not read a target's memory.
    pub(super) scan_unavailable: Option<&'static str>,
    pub(super) scan_ms: u64,
    /// Manifest objects ignored, and why — evidence, never silence.
    pub(super) notes: Vec<String>,
    /// Objects discovery saw but could not use at all: a mapping with no usable
    /// pathname, exports it could not read, one over the byte caps, a snapshot
    /// that ended early. Whole modules, not entries — the module they belong to
    /// publishes no table, so nothing else in the plan records the loss.
    pub(super) object_skips: Vec<Skipped>,
    /// The typed cause of every pin wait this scan filed, in scan order
    /// (N1): the defer-whole tail names these instead of guessing from
    /// the fd-exhaustion text. One entry per [`PIN_WAIT_SUBJECT`]
    /// gap the pin loop filed; waits are never excused as
    /// ending-refusals, so the two stay aligned.
    ///
    /// [`PIN_WAIT_SUBJECT`]: crate::discovery::identity::PIN_WAIT_SUBJECT
    pub(super) pin_wait_causes: Vec<WaitCause>,
    /// Which §4.12 outcome each corroborated module got, so `discovery[]` can
    /// tell an agreement from a conflict instead of publishing a counter with
    /// nothing to explain it.
    pub(super) corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    /// Stale manifest objects replaced only by exact scan-opened objects.
    pub(super) manifest_fallbacks: Vec<ManifestFallback>,
    /// Task 3.2 (S1): per-class stderr-noise accumulator. Buffered during the
    /// scan, reported once as summaries, then cleared so live accumulation
    /// starts fresh.
    pub(super) noise: DiscoveryNoiseAggregator,
    /// Skips this scan dropped because its group was already ending at
    /// scan start. Nonzero means the scan saw less than a live scan would
    /// have, so it cannot settle work owed from before the group ended.
    pub(super) ending_suppressed_skips: u64,
    /// The scanned program could use no file without hooks: neither its end nor
    /// a file that it was just loading cost a call.
    pub(super) of_held_program: bool,
}

impl DiscoveryCounters {
    /// The notes, on stderr. Called as soon as they are complete rather than from
    /// `report`, because every bail between the two would otherwise swallow them —
    /// and a note is most useful exactly when discovery is about to fail. The same
    /// facts reach the report as `evidence.discovery[].corroboration`.
    pub(super) fn report_notes(&self) {
        for note in &self.notes {
            eprintln!("p11scope: {note}");
        }
    }

    /// What discovery ended up with, on stderr, before the capture starts.
    /// The unreadable-scan warning always prints; the statistics line is
    /// diagnostics, behind verbose text or the opt-in switch.
    pub(super) fn report(&self, plan: &plan::AttachPlan) {
        if let Some(reason) = self.scan_unavailable {
            eprintln!(
                "p11scope: the memory scan could not read the target ({reason}); any \
                 --manifest offsets are attached uncorroborated"
            );
        }
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: discovery: {} module(s), {} attach slot(s), scan {}ms, \
                 conflicts {}, uncorroborated {}",
                plan.modules.len(),
                plan.slots.len(),
                self.scan_ms,
                self.conflicts,
                self.uncorroborated,
            );
        }
    }
}

/// Which of spec §4.12's outcomes one `--manifest` gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Corroboration {
    /// Not mapped in scope, or the scan could not run: its offsets stand alone.
    Uncorroborated,
    /// Mapped, and the scan found exactly the same {object, offset} set.
    Agreed,
    /// Mapped, but the two sets differ: attach the union and count a conflict.
    Conflict,
    /// Mapped and identity-matched, but the scan decoded no table in it at all —
    /// the documented primary use of `--manifest` (offsets for a provider the
    /// scan cannot read), not two sources contradicting each other. Attached
    /// exactly like `Conflict`, reported as uncorroborated rather than as a
    /// disagreement: there is no rival set to disagree with.
    ScanEmpty,
    /// Mapped with bytes the manifest did not record: ignore this manifest.
    IdentityMismatch,
}

/// Replaces every `{device, inode}` a manifest *recorded* with the identity of the
/// object this capture actually *pinned* for it: the scan's pin of the module it
/// corroborated when there is one, this manifest's own pin otherwise.
///
/// A recorded pair is an identity from another host, another mount or another boot —
/// it is not an identity in this capture's namespace, and it must never be used as
/// one. Two things break if it is:
///
///  - plan lowering resolves a recorded pair to a capture-local pin, so a pair that
///    happens to equal an *unrelated* live pin (inode reuse after a rebuild is enough)
///    would select that file's ID;
///  - the union of §4.12 lands in two slots on one address, double-counting every
///    call, whenever the scan and the manifest name one object differently.
///
/// After this pass every manifest key lowers to the intended capture-local pin ID;
/// `attach.rs` resolves only that ID, with no key or path fallback.
pub(crate) fn retarget_to_pins(
    m: &mut Manifest,
    scanned: &[&ScannedModule],
    scan_pins: &PinnedObjects,
    own_pins: &PinnedObjects,
) {
    // Only exact opened objects named by the matched scan views. Digest equality
    // cannot choose among two ordinary byte-identical files.
    #[expect(
        clippy::disallowed_fields,
        reason = "the pins are asked with the numbers of the scan"
    )]
    let seen: BTreeSet<PinnedObjectId> = scanned
        .iter()
        .flat_map(|module| {
            std::iter::once((module.key, module.path.as_str()))
                .chain(
                    module
                        .tables
                        .iter()
                        .flat_map(|table| &table.entries)
                        .map(|entry| (entry.object, entry.object_path.as_str())),
                )
                .filter_map(|(key, path)| scan_pins.id_for_scanned(module, key, path))
        })
        .collect();
    // Driven from `objects[]`, because that is what was pinned: `pin_manifest_objects`
    // opens `ObjectRecord.path` and files the pin under it, so the own-pin lookup below
    // is an exact match rather than a second guess at which record describes which
    // file. `plan::provenance_of` then says which provenance record the plan will read
    // that object's identity from — the same relation, so the record rewritten here is
    // always the record read there.
    #[expect(
        clippy::disallowed_fields,
        reason = "a manifest names a file by its numbers"
    )]
    let updates: Vec<(usize, ObjectKey)> = m
        .objects
        .iter()
        .filter_map(|object| {
            let own = own_pins.id_for_path(&object.path)?;
            let summary = seen
                .iter()
                .copied()
                .find(|scan| scan_pins.is_same_file(*scan, own_pins, own))
                .and_then(|scan| scan_pins.summary(scan))
                .or_else(|| own_pins.summary(own))?;
            Some((plan::provenance_of(m, object)?, summary.key))
        })
        .collect();
    for (index, key) in updates {
        let provenance = &mut m.provenance_objects[index];
        provenance.device_major = key.device.major;
        provenance.device_minor = key.device.minor;
        provenance.inode = key.inode;
    }
}

/// Enumerates the processes in `scope`. Shared with `inspect --system`,
/// which walks the same membership with scan-only semantics.
pub(crate) fn scope_pids(scope: &Scope) -> (Vec<u32>, Vec<Skipped>) {
    // Whole-machine scope: every numeric /proc entry is a thread-group ID
    // (threads live under /proc/<pid>/task, never top-level). No cgroup path
    // is consulted; the caller's scan cap still bounds discovery.
    if matches!(scope, Scope::System) {
        let mut pids = Vec::new();
        let mut lost = Vec::new();
        match std::fs::read_dir("/proc") {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(error) => {
                            lost.push(Skipped {
                                subject: scope_label(scope),
                                reason: format!(
                                    "a /proc entry could not be read ({error}); membership absence is not authoritative"
                                ),
                            });
                            continue;
                        }
                    };
                    if let Some(pid) = entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse::<u32>().ok())
                    {
                        pids.push(pid);
                    }
                }
            }
            Err(error) => lost.push(Skipped {
                subject: scope_label(scope),
                reason: format!("/proc could not be listed ({error}); no process was discovered"),
            }),
        }
        pids.sort_unstable();
        pids.dedup();
        return (pids, lost);
    }
    let (path, io_root) = match scope {
        Scope::Pid(pid) => return (vec![*pid], Vec::new()),
        Scope::Cgroup { path, dir, .. } => (
            path.as_path(),
            PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())),
        ),
        Scope::System => unreachable!("system scope returns above"),
    };
    let mut pids = Vec::new();
    let mut lost = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let dir = io_root.join(&relative);
        let label_dir = path.join(&relative);
        match std::fs::read_to_string(dir.join("cgroup.procs")) {
            Ok(text) => {
                // A member outside this observer's PID namespace is
                // listed as 0: loud, never a pid to scan. Pid 0 reads
                // as provably dead downstream, so passing it through
                // would silence invisibility into a fake clean walk.
                let mut invisible = 0usize;
                pids.extend(
                    text.lines()
                        .filter_map(|line| match line.trim().parse::<u32>() {
                            Ok(0) => {
                                invisible += 1;
                                None
                            }
                            Ok(pid) => Some(pid),
                            Err(_) => None,
                        }),
                );
                if invisible > 0 {
                    lost.push(
                        skip_dedup::DeferralReason::InvisibleMembers { invisible }
                            .skipped(&label_dir.display().to_string()),
                    );
                }
            }
            // Absent is not unreadable: a directory in the tree that is not a
            // cgroup has no `cgroup.procs` and hides nothing. Anything else —
            // permission, I/O — means processes exist here that were never listed.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => lost.push(Skipped {
                subject: label_dir.display().to_string(),
                reason: format!(
                    "cgroup.procs could not be read ({error}); no process of this cgroup \
                     was scanned"
                ),
            }),
        }
        match std::fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(error) => {
                            lost.push(Skipped {
                                subject: label_dir.display().to_string(),
                                reason: format!(
                                    "a cgroup directory entry could not be read ({error}); membership absence is not authoritative"
                                ),
                            });
                            continue;
                        }
                    };
                    let relative_entry = relative.join(entry.file_name());
                    match entry.file_type() {
                        Ok(kind) if kind.is_dir() => stack.push(relative_entry),
                        Ok(_) => {}
                        Err(error) => lost.push(Skipped {
                            subject: path.join(&relative_entry).display().to_string(),
                            reason: format!(
                                "a cgroup directory entry type could not be read ({error}); membership absence is not authoritative"
                            ),
                        }),
                    }
                }
            }
            // Gone, not hidden — the same rule as above, and the container
            // cgroups this walks churn constantly. A cgroup is only removable
            // once it is empty, so a directory that vanished between its
            // parent's listing and this read held no process to lose.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => lost.push(Skipped {
                subject: label_dir.display().to_string(),
                reason: format!(
                    "the cgroup directory could not be listed ({error}); any process \
                     below it was never discovered"
                ),
            }),
        }
    }
    pids.sort_unstable();
    pids.dedup();
    (pids, lost)
}

/// What a scope-wide loss is filed under: the cgroup path, the pid, or the
/// whole machine.
/// The skip subject naming a scope. Shared with `inspect --system`.
pub(crate) fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::Pid(pid) => format!("pid {pid}"),
        Scope::Cgroup { path, .. } => path.display().to_string(),
        Scope::System => "system".to_string(),
    }
}
