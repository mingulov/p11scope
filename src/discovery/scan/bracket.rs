//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

/// Shell-quote a module path for the suggested discover command, so
/// the line stays copy-pasteable when the path carries spaces or shell
/// metacharacters. Paths of letters, digits, `/`, `_`, `-` and `.`
/// pass through byte-identical; anything else is single-quoted with
/// embedded quotes escaped.
pub(super) fn shell_quote_module_path(module_path: &str) -> String {
    let safe = !module_path.is_empty()
        && module_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if safe {
        return module_path.to_string();
    }
    let mut quoted = String::with_capacity(module_path.len() + 2);
    quoted.push('\'');
    let mut first = true;
    for part in module_path.split('\'') {
        if !first {
            quoted.push_str("'\\''");
        }
        first = false;
        quoted.push_str(part);
    }
    quoted.push('\'');
    quoted
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveInventoryWindow {
    pub(crate) token: WindowToken,
    pub(crate) limits: InventoryWindowLimits,
    pub(crate) deadline_ns: u64,
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) decoded_tables: usize,
    pub(crate) decoded_entries: usize,
    pub(crate) interfaces: usize,
    pub(crate) stop_reason: Option<&'static str>,
}

/// One `--exclude-module` hit: a mapped file the scan skipped by operator
/// choice, never a loss. The identity is the opened file's fstat
/// (device + inode), comparable across views; the path is the target-view
/// label for display; `via` is the exclusion input that matched it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExcludedRecord {
    pub pid: u32,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub via: PathBuf,
}

/// File-backed mappings grouped by object, keeping groups that carry code.
pub(crate) fn candidate_groups(maps: &[MapEntry]) -> BTreeMap<ObjectKey, Vec<&MapEntry>> {
    let mut groups: BTreeMap<ObjectKey, Vec<&MapEntry>> = BTreeMap::new();
    for entry in maps.iter().filter(|entry| entry.inode != 0) {
        groups.entry(ObjectKey::of(entry)).or_default().push(entry);
    }
    groups.retain(|_, group| group.iter().any(|entry| entry.permissions[2] == b'x'));
    groups
}

/// A mapping that can carry a PKCS#11 provider: a mapped file whose path
/// names a shared object. Pure so phase-1 selection can group pids without
/// decoding anything. Note the deliberate gap against [`candidate_groups`]:
/// a data-only `.so` mapping is a shape member here but offers no group
/// there, so a scan of a data-only representative proves nothing — shape
/// coverage must withhold, never assume, such members.
pub(crate) fn is_provider_mapping(entry: &MapEntry) -> bool {
    entry.inode != 0
        && entry
            .raw_path
            .as_ref()
            .is_some_and(|path| path.windows(3).any(|window| window == b".so"))
}

/// Duplicate executable file-offset coverage within one candidate
/// group (F7b): two executable mappings covering a shared file
/// offset at different addresses. One loader load maps each segment
/// once, so a duplicate evidences a second load of the same file in
/// this process — notably a `dlmopen` private-namespace
/// double-load, whose objects own distinct PKCS#11 session
/// namespaces under one file identity. uprobes attach by (path,
/// file offset), so calls from the two instances are
/// unattributable; the registry fails such edges closed (unknown
/// semantics + a named gap) rather than joining them. Data-only
/// duplicates are not evidence (no call surface attaches there),
/// and neither are disjoint ranges; same-address pairs are the one
/// mapping, never a duplicate.
pub(crate) fn duplicate_exec_coverage(group: &[&MapEntry]) -> bool {
    duplicate_exec_load_count(group) >= 2
}

/// How many same-file loads `group` evidences: the maximum number of
/// executable mappings at distinct addresses covering one shared file
/// offset. One load maps each offset once; a `dlmopen`
/// private-namespace second load maps the same executable file range
/// at a second address, a third load at a third address, and so on.
/// Data-only duplicates are not evidence (no call surface attaches
/// there), disjoint ranges never share an offset, and same-address
/// pairs are the one mapping, never a duplicate. At least 1: a module
/// row evidences one load.
pub(crate) fn duplicate_exec_load_count(group: &[&MapEntry]) -> u32 {
    let exec: Vec<&&MapEntry> = group
        .iter()
        .filter(|entry| entry.permissions[2] == b'x')
        .collect();
    let mut loads = 1u32;
    for probe in &exec {
        let mut addresses: Vec<u64> = Vec::new();
        for other in &exec {
            let other_len = other.end.saturating_sub(other.start);
            let other_end = other.file_offset.saturating_add(other_len);
            if other.file_offset <= probe.file_offset
                && probe.file_offset < other_end
                && !addresses.contains(&other.start)
            {
                addresses.push(other.start);
            }
        }
        loads = loads.max(addresses.len() as u32);
    }
    loads
}

/// `--exclude-module` path inputs resolved to file identity: the operator
/// input plus the device and inode it resolved to.
pub(crate) type ExcludePaths = Vec<(PathBuf, u64, u64)>;

/// `--exclude-module` bare-name inputs: the operator input plus its match
/// bytes (basename or ELF soname).
pub(crate) type ExcludeNames = Vec<(PathBuf, Vec<u8>)>;

/// Which `--exclude-module` input matches this opened mapped file, if any.
/// Exact-file paths match by fstat identity (both sides opened files, never
/// maps vs fstat, so a different file at the same path in another mount
/// namespace is NOT excluded); bare names match by basename or ELF soname
/// read from this handle. Returns the matching input for the report.
pub(crate) fn exclude_match(
    path: &str,
    file: &File,
    exclude_paths: &ExcludePaths,
    exclude_names: &ExcludeNames,
) -> Option<PathBuf> {
    if let Ok(metadata) = file.metadata() {
        let identity = (metadata.dev(), metadata.ino());
        if let Some((input, _, _)) = exclude_paths
            .iter()
            .find(|(_, dev, ino)| (*dev, *ino) == identity)
        {
            return Some(input.clone());
        }
    }
    if exclude_names.is_empty() {
        return None;
    }
    if let Some(base) = Path::new(path).file_name()
        && let Some((input, _)) = exclude_names
            .iter()
            .find(|(_, name)| *name == base.as_bytes())
    {
        return Some(input.clone());
    }
    // Soname from the pinned handle only (allowlist-v3 Row B pattern: exact
    // equality against pinned-file metadata, discarded after classification,
    // never published).
    let mut charge = 0u64;
    if let Ok(parsed) = read_elf_needed(file, &mut charge, 0)
        && let Some(soname) = parsed.soname
        && let Some((input, _)) = exclude_names.iter().find(|(_, name)| *name == soname)
    {
        return Some(input.clone());
    }
    None
}

/// PA-5 I3: which `--exclude-module` input conflicts with this startup
/// `--prearm-module` or manifest-attested path, if any. Opens the file and
/// reuses [`exclude_match`] (identity, resolved basename, soname), so a
/// pre-armed provider matching an exclusion is refused at startup (exit 2),
/// never silently coexisting with it. Unopenable paths yield no conflict
/// here; discovery reports them precisely.
pub(crate) fn startup_exclude_conflict(
    include: &std::path::Path,
    excludes: &[PathBuf],
) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    if excludes.is_empty() {
        return None;
    }
    let file = std::fs::File::open(include).ok()?;
    let exclude_paths: ExcludePaths = excludes
        .iter()
        .filter(|e| e.as_os_str().as_bytes().contains(&b'/'))
        .filter_map(|e| {
            std::fs::metadata(e)
                .ok()
                .map(|m| (e.clone(), m.dev(), m.ino()))
        })
        .collect();
    let exclude_names: ExcludeNames = excludes
        .iter()
        .filter(|e| !e.as_os_str().as_bytes().contains(&b'/'))
        .map(|e| (e.clone(), e.as_os_str().as_bytes().to_vec()))
        .collect();
    // Resolved basename: follow symlinks so a prearm via `p11-kit-proxy.so`
    // (a symlink to `libp11-kit.so.0.4.8`) matches by its real name or soname.
    let resolved = std::fs::canonicalize(include).unwrap_or_else(|_| include.to_path_buf());
    let path_str = resolved.to_str()?;
    exclude_match(path_str, &file, &exclude_paths, &exclude_names)
}

/// Units one closing generation probe can need: on the fallback pin the
/// `/proc/<pid>/stat` open, its close, a record read and the end-of-file
/// read, then a pid probe after a failed read (a pidfd poll needs one).
pub(super) const CLOSING_GENERATION_UNITS: u64 = 5;

/// The closing bracket's generation check, bought before the scan's own
/// work: [`CLOSING_GENERATION_UNITS`] admitted units reserved when the
/// view's scan starts, spent by at most one metered probe whose verdict
/// the keep, staging and retirement decisions of a failed bracket share
/// (a stopped pass admits nothing new, yet staging a starved bracket
/// needs the live pin). A probe that runs out of reserved units, fails
/// or proves nothing is [`GenerationProof::Unknown`]: it neither keeps,
/// stages nor retires, so the carried cursor stays as it was.
pub(super) struct ClosingGeneration {
    pub(super) units: u64,
    pub(super) verdict: Option<GenerationProof>,
}

impl ClosingGeneration {
    /// Reserve the probe's units; `None` when the pass refuses them (the
    /// view then stops before acquiring its memory).
    pub(super) fn reserve(budget: &mut CaptureWorkBudget) -> Option<Self> {
        for _ in 0..CLOSING_GENERATION_UNITS {
            if !budget.admit_resume_syscall() {
                return None;
            }
        }
        Some(Self {
            units: CLOSING_GENERATION_UNITS,
            verdict: None,
        })
    }

    pub(super) fn verdict(
        &mut self,
        probe: impl FnOnce(&mut dyn FnMut() -> bool) -> Option<GenerationProof>,
    ) -> GenerationProof {
        if let Some(verdict) = self.verdict {
            return verdict;
        }
        let units = &mut self.units;
        let verdict = probe(&mut || {
            if *units == 0 {
                return false;
            }
            *units -= 1;
            true
        })
        .unwrap_or(GenerationProof::Unknown);
        self.verdict = Some(verdict);
        verdict
    }
}

/// The view's executable image for a resumable cursor key, read inside
/// a generation bracket of metered calls: a generation probe, one
/// bounded `/proc/<pid>/exe` readlink, and a second probe, each issuing
/// only admitted native calls. Only a bracket whose probes both prove
/// the original process current and whose link reads whole yields a
/// key, `Some(Some(image))`. `None` gives the object no cursor key this
/// pass, so its carried cursor is neither used nor retired: a refused
/// admission, a probe that proved a change or proved nothing, or a
/// failed (`ENOENT` included) or possibly truncated link.
pub(super) fn resume_view_exec(
    budget: &mut CaptureWorkBudget,
    mut generation: impl FnMut(&mut dyn FnMut() -> bool) -> Option<GenerationProof>,
    read: impl FnOnce(&mut dyn FnMut() -> bool) -> Option<LinkRead>,
) -> Option<Option<Vec<u8>>> {
    let mut admit = || budget.admit_resume_syscall();
    if generation(&mut admit)? != GenerationProof::Current {
        return None;
    }
    let image = match read(&mut admit)? {
        LinkRead::Target(image) => Some(image),
        LinkRead::Unknown => return None,
    };
    if generation(&mut admit)? != GenerationProof::Current {
        return None;
    }
    Some(image)
}

/// Attribute `--module` hints to one opened file: the first matched
/// hint the alias gate accepts, whether any attributed, and the
/// carried refusal. Corroborates an inode-only match before attributing
/// the object to the hint; each accepted inode candidate confirms its
/// hint (path gates are free, so only inode candidates repeat their
/// hint open — the helper above stops at the first acceptance).
pub(super) fn attribute_module_hint(
    matched: &[(usize, HintMatch)],
    hints: &[PathBuf],
    file: &File,
    hint_matched: &mut [bool],
) -> (Option<PathBuf>, bool, Option<String>) {
    let (named_hint, refusal) = first_attributable_hint(matched, hints, file);
    let attributable = named_hint.is_some();
    if attributable {
        for (index, kind) in matched {
            if *kind == HintMatch::Inode && hint_gate(*kind, &hints[*index], file).is_ok() {
                hint_matched[*index] = true;
            }
        }
    }
    (named_hint, attributable, refusal)
}

/// What `--exclude-module` decided for one opened file.
pub(super) enum ExcludeDecision {
    Keep,
    Excluded,
    Contradiction(String),
}

/// Evaluate `--exclude-module` for one opened file: excluded files get
/// no probes and use no slots; they are recorded, never silent. A file
/// both hinted (`--module`) and excluded is an operator contradiction,
/// refused here with a named error before any attach.
#[allow(clippy::too_many_arguments)] // One call per effective file; the group-loop state has no narrower bundle.
pub(super) fn evaluate_excludes(
    path: &str,
    file: &File,
    hinted: bool,
    subject: &str,
    pid: u32,
    exclude_paths: &ExcludePaths,
    exclude_names: &ExcludeNames,
    budget: &mut CaptureWorkBudget,
) -> ExcludeDecision {
    if exclude_paths.is_empty() && exclude_names.is_empty() {
        return ExcludeDecision::Keep;
    }
    let Some(matched) = exclude_match(path, file, exclude_paths, exclude_names) else {
        return ExcludeDecision::Keep;
    };
    if hinted {
        return ExcludeDecision::Contradiction(format!(
            "{subject} is both named by --module and matched by --exclude-module {}; refusing a module that is both included and excluded",
            matched.display()
        ));
    }
    if let Ok(metadata) = file.metadata() {
        budget.push_excluded(ExcludedRecord {
            pid,
            path: path.to_string(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            via: matched,
        });
    }
    ExcludeDecision::Excluded
}

/// Record one opened, identified, and read file as examined (not a
/// provider) and offer it to the anchor census. Shared by the opened
/// file and the proven lower file after a copy-up join.
pub(super) fn offer_examined_file(
    examined: &mut Vec<ExaminedObject>,
    custody: &mut Option<(&mut crate::discovery::kernel_identity::ExaminedCustody, u64)>,
    key: ObjectKey,
    mapped: MappedFile,
    file: File,
    budget: &mut CaptureWorkBudget,
) {
    examined.push(ExaminedObject {
        key,
        identity: mapped.identity,
        key_is_identity: mapped.key_is_identity(key),
    });
    if let Some((custody, scan)) = custody {
        // The census includes this actual File and all current
        // scan/admitted FDs. Enclosing stop/deadline checks refuse
        // a count that completes after the collection has stopped.
        if budget.check_deadline_now().is_none() && budget.poll_collection(1) {
            custody.offer(*scan, *examined.last().expect("just examined"), file);
            if budget.check_deadline_now().is_some() || !budget.poll_collection(0) {
                custody.close();
            }
        } else {
            custody.close();
            custody.offer(*scan, *examined.last().expect("just examined"), file);
        }
    }
}

pub(super) fn scan_skip(subject: &str, reason: String) -> Skipped {
    Skipped {
        subject: if capture_scan_reason(&reason) {
            "capture discovery".into()
        } else {
            subject.into()
        },
        reason,
    }
}

/// Whether a scan skip marks its scan bounded/incomplete at the
/// scan-to-live-candidate boundary. Only verified absence is benign: a fully
/// examined module with no table, a hint verified absent from the maps, and
/// groups unpinnable by construction (unpinnable objects can never be
/// attached modules, so their non-observation carries no absence signal
/// either way). Every ceiling, stop, refusal and partial read truncates,
/// and unknown future reasons fail closed — an unrecognized omission
/// retains coverage rather than retiring it.
///
/// The unusable-path reasons are `p11scope_manifest::maps` vocabulary (see
/// `mapped_path`); a test below pins them so a drift fails loudly instead
/// of silently stalling retirement. `deleted mapping` is deliberately
/// absent: a deleted mapping may still carry executable code, so it
/// truncates (fail closed) like any other unproven omission.
pub(crate) fn scan_skip_truncates(reason: &str) -> bool {
    !(reason.contains(NO_TABLE_FOUND_MARKER)
        || reason == HINT_NOT_MAPPED_REASON
        || reason == NO_ABSOLUTE_PATHNAME_REASON
        || reason == "ambiguous \\012 pathname"
        || reason == "non-UTF-8 pathname")
}

/// A visited module left with no decoded table because a table-decode
/// admission refused it: table refusals grew while it was scanned and
/// no table survived. Partially decoded modules do not count — their
/// decoded tables publish, and the ceiling gap covers the shortfall.
pub(super) fn module_refused_undecoded(
    module: &ScannedModule,
    refusals_before: (u64, u64),
    refusals_after: (u64, u64),
) -> bool {
    module.tables.is_empty() && refusals_after.0 > refusals_before.0
}

/// Deadline poll spacing of the RX coverage walk, in range×mapping
/// visits (each visit also charges one work unit).
pub(super) const RX_COVERAGE_POLL_VISITS: u64 = 64;

/// One readable executable piece of a described RX file range: the
/// memory and file interval it covers. Fixed-size and heap-free
/// (`Copy`): an admitted overlap costs one charged visit and this
/// record, never an owned mapping clone (no pathname copy, no `Vec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RxPiece {
    pub(super) mem_start: u64,
    pub(super) mem_end: u64,
    pub(super) file_start: u64,
    pub(super) file_end: u64,
}

/// Described RX file ranges resolved to readable executable mapping
/// pieces: `pieces` holds the canonical cover of every range (one
/// record per merged snapshot, see [`rx_range_coverage`]);
/// `complete` holds only when one piece covers every byte of every
/// range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RxCoverage {
    pub(super) pieces: Vec<RxPiece>,
    pub(super) complete: bool,
}

/// Resolve described RX file ranges to their readable executable
/// mappings, per byte range: every range×mapping visit charges one
/// work unit (the only admission, so every retained piece is paid for
/// before it is allocated) and the deadline is polled at the first
/// visit and every [`RX_COVERAGE_POLL_VISITS`] after, like the decode
/// sweeps (a stopped scan refuses at the first visit: the charge
/// reports the latched stop).
///
/// The overlaps become a canonical cover in file order: exact repeats
/// and file-contained pieces collapse, and pieces adjacent in BOTH
/// file and memory merge into one logical snapshot, so a table
/// straddling a contiguous mapping split is decoded whole. Any other
/// junction keeps separate pieces, and a range is `complete` only when
/// ONE piece covers it end to end: the union of unrelated pieces is
/// not examination, because a table could straddle the junction. An
/// unmapped remainder anywhere in a range (start, middle, end), or an
/// empty or inverted range, leaves `complete` false too — the caller
/// files the named gap. `None` means the budget stopped the walk (its
/// stop row is pushed once).
pub(super) fn rx_range_coverage(
    rx_data_ranges: &[(u64, u64)],
    group: &[&MapEntry],
    budget: &mut CaptureWorkBudget,
    skipped: &mut Vec<Skipped>,
    module_path: &str,
    mut now: impl FnMut() -> Option<u64>,
) -> Option<RxCoverage> {
    let mut pieces = Vec::new();
    let mut complete = true;
    let mut visits = 0u64;
    let stop = |budget: &mut CaptureWorkBudget, skipped: &mut Vec<Skipped>| {
        if let Some(reason) = budget.take_scan_stop_reason() {
            skipped.push(scan_skip(module_path, reason.into()));
        }
    };
    for &(start, end) in rx_data_ranges {
        if start >= end {
            complete = false;
            continue;
        }
        // (file start, file end, mapping index): compact, and the visit
        // charge above is the only admission, so the list never holds
        // more records than charged visits.
        let mut overlaps: Vec<(u64, u64, usize)> = Vec::new();
        for (index, entry) in group.iter().enumerate() {
            if visits.is_multiple_of(RX_COVERAGE_POLL_VISITS)
                && budget.has_deadline()
                && budget.check_deadline(now()).is_some()
            {
                stop(budget, skipped);
                return None;
            }
            visits += 1;
            if !budget.charge(1) {
                stop(budget, skipped);
                return None;
            }
            if entry.permissions[0] != b'r' || entry.permissions[2] != b'x' {
                continue;
            }
            let mapping_len = entry.end.saturating_sub(entry.start);
            let map_file_end = entry.file_offset.saturating_add(mapping_len);
            let overlap_start = start.max(entry.file_offset);
            let overlap_end = end.min(map_file_end);
            if overlap_start >= overlap_end {
                continue;
            }
            overlaps.push((overlap_start, overlap_end, index));
        }
        overlaps.sort_unstable();
        // Canonical cover, file order: exact repeats and file-contained
        // pieces collapse, and pieces adjacent in both file and memory
        // merge into one snapshot. Only a merge keeps the memory run
        // honest: a piece is dropped only when the retained read already
        // covers its file bytes.
        let mut merged: Vec<RxPiece> = Vec::new();
        for (file_start, file_end, index) in overlaps {
            let entry = group[index];
            // In bounds: `file_end - file_offset` never exceeds the
            // mapping length, so the piece ends at or before
            // `entry.end` (saturation never engages).
            let mem_start = entry.start.saturating_add(file_start - entry.file_offset);
            let mem_end = entry.start.saturating_add(file_end - entry.file_offset);
            let piece = RxPiece {
                mem_start,
                mem_end,
                file_start,
                file_end,
            };
            match merged.last_mut() {
                Some(last)
                    if piece.file_start == last.file_end && piece.mem_start == last.mem_end =>
                {
                    last.file_end = piece.file_end;
                    last.mem_end = piece.mem_end;
                }
                Some(last) if piece.file_end <= last.file_end => {}
                _ => merged.push(piece),
            }
        }
        if !merged
            .iter()
            .any(|piece| piece.file_start <= start && piece.file_end >= end)
        {
            complete = false;
        }
        pieces.extend(merged);
    }
    Some(RxCoverage { pieces, complete })
}

/// Bytes to skip at the front of a snapshot read at `base` so its
/// sweep walks the absolute word lattice (multiples of `width`), like
/// the data sweep over page-aligned mappings: a table at an aligned
/// address is found whatever the described range's own start.
pub(super) fn rx_lattice_pad(base: u64, width: usize) -> usize {
    let width = width.max(1) as u64;
    ((width - base % width) % width) as usize
}

/// The table phase of an RX examination: the aligned bytes each
/// readable piece yielded (kept for the interface phase) and whether
/// every described byte has been examined so far.
pub(super) struct RxExamination {
    snapshots: Vec<(u64, Vec<u8>)>,
    fully_examined: bool,
}

/// Examine described RX data ranges with the mapping reader, table
/// phase: for a `HoldsData` module, resolve each file range to its
/// covering executable mappings per byte range
/// ([`rx_range_coverage`]), read each merged piece with the same
/// bounded reader as other data mappings (`read_address_range`), and decode
/// tables from the bytes with the same sweep on the same absolute
/// word lattice. Runs after the data table sweep (so RX bytes never
/// starve it) and before every interface sweep, so the data and RX
/// interface sweeps both see the final table set: a triple on either
/// side links a table first found on the other, in one-shot and
/// resumed passes alike. Decoded tables join the module's (deduped
/// like sweep rows); short reads file the same per-mapping rows as
/// data shorts. Fails closed everywhere: a stopped scan, an uncovered
/// byte, a short read, a length mismatch, or any decode-stop row
/// withholds. Outside cursor frontiers (ranges re-examine whole each
/// pass): the sweep's foreign resume state is drained, never
/// consumed, and RX sweep progress is never staged.
#[allow(clippy::too_many_arguments)]
fn examine_rx_tables<'a>(
    mem: &impl ScanMemory,
    group: &[&MapEntry],
    rx_data_ranges: &[(u64, u64)],
    layout: LinuxLayout,
    evidence: &ObjectExports<'_>,
    excluded_anchor_ranges: &[(u64, u64)],
    map_index: &MapIndex<'a>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    module_path: &str,
    tables: &mut Vec<ScannedTable>,
    dependency: &mut ScanDependencies<'a>,
    skipped: &mut Vec<Skipped>,
    io_exhausted: &mut bool,
) -> RxExamination {
    let mut fully_examined = true;
    let mut snapshots = Vec::new();
    let width = layout.word_bytes();
    // One range at a time: the cover of a range is dropped after its
    // pieces are read, so retained pieces never outgrow one range's
    // mapping count (each piece already paid for by its visit charge).
    'ranges: for &range in rx_data_ranges {
        let Some(coverage) = rx_range_coverage(
            std::slice::from_ref(&range),
            group,
            budget,
            skipped,
            module_path,
            crate::attach::monotonic_ns,
        ) else {
            return RxExamination {
                snapshots,
                fully_examined: false,
            };
        };
        if !coverage.complete {
            fully_examined = false;
        }
        for piece in &coverage.pieces {
            debug_assert_eq!(
                piece.mem_end - piece.mem_start,
                piece.file_end - piece.file_start,
                "a piece reads exactly its file interval"
            );
            let rows_before = skipped.len();
            let (mut bytes, short, exhausted) = read_address_range(
                mem,
                piece.mem_start,
                piece.mem_end,
                0,
                budget,
                operation_bytes,
            );
            let short = match short {
                Some(reason)
                    if !exhausted
                        && reason.contains(ZERO_READ_CAUSE)
                        && zero_read_names_exit(view) =>
                {
                    Some(reason.replace(ZERO_READ_CAUSE, ZERO_READ_EXIT_CAUSE))
                }
                short => short,
            };
            if let Some(reason) = short {
                skipped.push(scan_skip(module_path, reason));
            }
            let want = (piece.mem_end - piece.mem_start) as usize;
            if bytes.len() != want {
                // A length mismatch without a row would present a
                // partial decode as examined: fail closed.
                fully_examined = false;
            }
            // The absolute lattice: drop the unaligned head (it cannot
            // start an aligned word), sweep from the first aligned word.
            let pad = rx_lattice_pad(piece.mem_start, width).min(bytes.len());
            bytes.drain(..pad);
            let base = piece.mem_start.saturating_add(pad as u64);
            if !bytes.is_empty() {
                // Foreign resume state belongs to data snapshots, not
                // to this range: drain it so the RX sweep starts at
                // word zero, and drain the RX progress after so none
                // leaks into cursor frontiers or the next object.
                let _ = budget.take_table_resume();
                let (found, decode_rows) = detect_tables_with_clock(
                    layout,
                    &bytes,
                    base,
                    map_index,
                    budget,
                    Some(evidence),
                    excluded_anchor_ranges,
                    crate::attach::monotonic_ns,
                );
                // The sweep's own completion record: a stop (even one whose
                // row an earlier site already filed) or an early refusal
                // leaves it unfinished, which withholds.
                let (_, table_sweep_finished) = budget.take_table_swept();
                if !table_sweep_finished {
                    fully_examined = false;
                }
                let _ = budget.take_table_anchors_out();
                dependency.retain_tables(&found, &bytes, base, layout, map_index, budget);
                for table in found {
                    if !tables.contains(&table) {
                        tables.push(table);
                    }
                }
                skipped.extend(
                    decode_rows
                        .into_iter()
                        .map(|reason| scan_skip(module_path, reason)),
                );
                snapshots.push((base, bytes));
            }
            if skipped.len() != rows_before {
                // Any new row — a short read or a decode stop —
                // withholds: the range was not fully examined.
                fully_examined = false;
            }
            if exhausted {
                // The read stopped short: later pieces would only be read
                // to be decoded against a stopped budget (the data sweep
                // breaks on the same signal). The row above already names
                // the shortfall; the range stays unexamined.
                *io_exhausted = true;
                fully_examined = false;
                break 'ranges;
            }
        }
    }
    RxExamination {
        snapshots,
        fully_examined,
    }
}

/// Examine described RX data ranges, interface phase: sweep the
/// bytes the table phase read for interface triples against the
/// module's final table set (data and RX), after the data interface
/// sweep and before the module's carried-triple link step, so the
/// unlinked hints this sweep records stay in the channel that link
/// step drains (never leaking to the next object). New interfaces
/// join the module's (deduped like sweep rows). Returns whether every
/// described byte was fully examined: every sweep finished (its own
/// completion record) and filed no new row; only then may the scan
/// withhold the not-scanned RX gap.
#[allow(clippy::too_many_arguments)]
fn examine_rx_interfaces(
    examination: RxExamination,
    mem: &impl ScanMemory,
    layout: LinuxLayout,
    tables: &[ScannedTable],
    map_index: &MapIndex<'_>,
    key: ObjectKey,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    module_path: &str,
    interfaces: &mut Vec<ScannedInterface>,
    skipped: &mut Vec<Skipped>,
    io_exhausted: &mut bool,
) -> bool {
    let RxExamination {
        snapshots,
        mut fully_examined,
    } = examination;
    for (base, bytes) in &snapshots {
        let rows_before = skipped.len();
        let _ = budget.take_iface_resume();
        let (ifaces, iface_rows) = scan_interfaces_for_layout(
            layout,
            bytes,
            *base,
            mem,
            tables,
            map_index,
            key,
            budget,
            operation_bytes,
            Some(view.id()),
        );
        // Completion record, as in the table phase: a stop already
        // reported by the data interface sweep files no second row,
        // but leaves this sweep unfinished, which withholds.
        let (_, iface_sweep_finished) = budget.take_iface_swept();
        if !iface_sweep_finished {
            fully_examined = false;
        }
        for interface in ifaces {
            if !interfaces
                .iter()
                .any(|known| same_interface(known, &interface))
            {
                interfaces.push(interface);
            }
        }
        if iface_rows.iter().any(|reason| reason == IO_CEILING_REASON) {
            *io_exhausted = true;
        }
        skipped.extend(
            iface_rows
                .into_iter()
                .map(|reason| scan_skip(module_path, reason)),
        );
        if skipped.len() != rows_before {
            fully_examined = false;
        }
    }
    fully_examined
}

/// The ceiling that refused table decodes: the discovery-window
/// allowance under the Inventory policy, else the exhausted retained
/// budget (file keys, runtime keys, or both — a runtime-keys refusal
/// is never named a table-key refusal), else the capture-wide
/// candidate ceiling. Shared by the counted remainder gap and the
/// per-file rows so the two name one cause.
pub(super) fn undecoded_cause(budget: &CaptureWorkBudget) -> &'static str {
    if matches!(budget.stopped_reason(), Some(TABLE_WINDOW_CEILING_REASON)) {
        "discovery window table decode allowance reached"
    } else if let Some(limits) = budget.pass_owner_ref().inventory_limits() {
        let files_saturated = budget.admitted_tables.len() >= limits.retained.table_keys;
        let runtime_saturated =
            budget.admitted_runtime_tables.len() >= limits.retained.runtime_keys;
        match (files_saturated, runtime_saturated) {
            (false, true) => "retained runtime-key budget reached",
            (true, true) => "retained table and runtime-key budgets reached",
            _ => "retained table-key budget reached",
        }
    } else {
        "table decode ceiling reached"
    }
}

/// Subject of the counted undecoded gap: the decode stage that refused
/// the files — deliberately not `capture discovery`, which the empty-plan
/// classifier reads as "discovery stopped early" even when the bracket
/// passed and nothing stopped. The classifier skips this subject: each
/// counted file already carries its own per-file ceiling row.
pub(crate) const UNDECODED_GAP_SUBJECT: &str = "table decode";

/// The counted remainder gap for provider files a table-decode ceiling
/// left with no decoded table.
pub(super) fn undecoded_files_reason(count: usize, budget: &CaptureWorkBudget) -> String {
    let cause = undecoded_cause(budget);
    if count == 1 {
        format!("1 provider file was not decoded: {cause}")
    } else {
        format!("{count} provider files were not decoded: {cause}")
    }
}

/// Plain per-file row for a visited provider file a table-decode
/// ceiling left undecoded. No disappearance is claimed and no manifest
/// remedy is offered — a manifest cannot help a ceiling; the file was
/// simply not decoded, and the counted remainder gap carries the total.
/// Truncating: a refused file is bounded evidence, never verified
/// absence (the no-table marker stays out of this string).
pub(super) fn undecoded_file_reason(budget: &CaptureWorkBudget) -> String {
    format!("provider file was not decoded: {}", undecoded_cause(budget))
}

pub(super) fn scan_stopped_before_view(started: Instant, reason: &'static str) -> ScanOutcome {
    ScanOutcome::Scanned {
        modules: Vec::new(),
        skipped: vec![
            scan_skip(
                "capture discovery",
                format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: process view construction stopped"),
            ),
            scan_skip("capture discovery", reason.into()),
        ],
        scan_ms: started.elapsed().as_millis() as u64,
    }
}

pub(crate) const MAPPING_CHANGED_REASON: &str =
    "memory scan refused: mapping changed during acquisition";

/// A resumed object whose cached rows could not be re-read or
/// re-admitted on a running pass: its carried progress is kept.
pub(super) const REPLAY_UNPROVEN_REASON: &str = "resume replay could not re-read or re-admit its cached rows; the carried progress is kept and the object rescans on a later pass";

pub(super) const FINAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: final mapping validation unavailable";

pub(super) const INITIAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: initial mapping validation unavailable";

pub(super) const SCAN_GENERATION_CHANGED_REASON: &str =
    "memory scan refused: process generation changed during acquisition";

/// The budget stop a gap reason carries, by exact provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStopKind {
    /// [`WORK_CEILING_REASON`]: the pass's work allowance tripped.
    WorkCeiling,
    /// [`SCAN_DEADLINE_REASON`]: the pass's deadline tripped.
    Deadline,
    /// [`IO_CEILING_REASON`]: the pass's attempted-I/O window tripped.
    IoCeiling,
    /// [`COLLECTION_STOP_REASON`]: the cgroup collection stopped or its
    /// shared allowance ran out.
    CollectionStop,
}

/// Producer-owned refusal prefixes that wrap a budget stop as
/// `{prefix}: {stop}`: initial/final mapping validation and generation
/// change during a scan.
pub(super) const SCAN_STOP_REFUSAL_PREFIXES: [&str; 3] = [
    INITIAL_MAPS_UNAVAILABLE_REASON,
    FINAL_MAPS_UNAVAILABLE_REASON,
    SCAN_GENERATION_CHANGED_REASON,
];

/// The pin-time mount-table read failure for `pid`: the one producer of
/// this wording (`process::read_view_mountinfo`) and the classifier
/// below both use it, so a budget stop met while pinning keeps an exact,
/// pid-bound provenance.
pub(crate) fn mount_table_read_reason(pid: u32, detail: &str) -> String {
    format!("cannot read pid {pid}'s mount table: {detail}")
}

/// The pid and detail of a [`mount_table_read_reason`] row.
pub(crate) fn parse_mount_table_read_reason(reason: &str) -> Option<(u32, &str)> {
    let rest = reason.strip_prefix("cannot read pid ")?;
    let (pid, detail) = rest.split_once("'s mount table: ")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((pid.parse().ok()?, detail))
}

pub(super) fn bare_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// A mount-table-wrapped stop detail (binding ruling 17:58): the work
/// and collection stops like the bare shape, plus the deadline and I/O
/// stops, which classify ONLY here. Bare or refusal-wrapped deadline
/// and I/O rows keep their long-standing treatment (never dropped by
/// the continuation filters); the mount-table wrapper names the exact
/// read that stopped, so its healable stops continue like work stops.
pub(super) fn mount_table_wrapped_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        SCAN_DEADLINE_REASON => Some(ScanStopKind::Deadline),
        IO_CEILING_REASON => Some(ScanStopKind::IoCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// The single stop-provenance owner: which budget stop, if any, `reason`
/// carries. Matches the exact bare sentence, `{refusal prefix}: {stop}`
/// for a producer-owned scan refusal (work and collection stops only),
/// or the pin-time mount-table wrapper with the exact stop detail —
/// for `pid` only, when given (another process's wrapped stop is not
/// this member's stop). The wrapper additionally classifies deadline
/// and I/O stops; the bare and refusal shapes never do. Never a
/// substring match: producer advice embeds shell-quoted module
/// pathnames, and a path containing the sentence must not classify as a
/// budget stop. Every consumer (the scanner and member continuation
/// filters, the presentation fold) asks this one function.
pub(crate) fn scan_stop_kind(reason: &str, pid: Option<u32>) -> Option<ScanStopKind> {
    if let Some(kind) = bare_scan_stop(reason) {
        return Some(kind);
    }
    for prefix in SCAN_STOP_REFUSAL_PREFIXES {
        if let Some(detail) = reason
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix(": "))
        {
            return bare_scan_stop(detail);
        }
    }
    let (owner, detail) = parse_mount_table_read_reason(reason)?;
    if pid.is_some_and(|pid| pid != owner) {
        return None;
    }
    mount_table_wrapped_scan_stop(detail)
}

/// Whether `reason` is a genuine scan work-ceiling stop under
/// [`scan_stop_kind`]'s provenance rule, from any process.
pub(crate) fn is_work_ceiling_stop(reason: &str) -> bool {
    scan_stop_kind(reason, None) == Some(ScanStopKind::WorkCeiling)
}

/// Enumerates and pins the current module/export surface while deliberately
/// postponing target-memory table reads. The maps-A/maps-B and final-generation
/// bracket remains authoritative for the inventory returned here.
pub(crate) fn scan_process_view_without_memory(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> Result<ScanOutcome, String> {
    let result =
        scan_process_view_with_io_mode(request, view, budget, &mut ProcScanIo::new(), false);
    #[cfg(test)]
    crate::first_use_probe::scan_returned(view, false, budget, &result);
    result
}

pub(super) fn scan_process_view_with_io(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<ScanOutcome, String> {
    scan_process_view_with_io_mode(request, view, budget, io, true)
}

/// [`scan_process_view`] plus the objects this scan examined: opened,
/// identified, and found to export nothing wanted, read from this scan's
/// own maps snapshot (never an earlier sweep's). Empty when the scan's
/// final bracket failed. C1b uses them to call a key examined. The flag
/// reports whether the scan reached its `--module` hint loop; kernel
/// threads and refused-initial scans never do. The trailing shape is the
/// provider `.so`-set of this scan's own initial maps snapshot, for
/// view-collapse shape coverage (empty unless the scan read its maps).
pub(crate) fn scan_process_view_examined(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    let result = scan_view_with_examined(request, view, budget, &mut ProcScanIo::new(), true);
    #[cfg(test)]
    {
        let probe = result
            .as_ref()
            .map(|(outcome, _, _, _)| outcome.clone())
            .map_err(Clone::clone);
        crate::first_use_probe::scan_returned(view, true, budget, &probe);
    }
    result
}

pub(super) fn scan_process_view_with_io_mode(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
) -> Result<ScanOutcome, String> {
    scan_view_with_examined(request, view, budget, io, scan_memory)
        .map(|(outcome, _, _, _)| outcome)
}

/// Opt-in inventory identity scan. Custody receives the already opened file,
/// never a pathname to reconstruct after the scan has completed.
#[allow(dead_code)]
pub(crate) fn scan_process_view_held(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    custody: &mut super::kernel_identity::ExaminedCustody,
    scan: u64,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    scan_view_with_custody(
        request,
        view,
        budget,
        &mut ProcScanIo::new(),
        true,
        custody,
        scan,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_view_with_custody(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
    custody: &mut super::kernel_identity::ExaminedCustody,
    scan: u64,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    let result = scan_view_examined_mode(
        request,
        view,
        budget,
        io,
        scan_memory,
        Some((&mut *custody, scan)),
    );
    if !result
        .as_ref()
        .is_ok_and(|(outcome, _, _, _)| outcome.mapping_scan_completed())
        || budget.stopped_reason().is_some()
    {
        custody.discard_scan(scan);
    }
    result
}

pub(super) fn scan_view_with_examined(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    scan_view_examined_mode(request, view, budget, io, scan_memory, None)
}

/// Indices of `--module` hints naming a still-mapped copy of a replaced
/// file: the kernel renders the group's raw path as "<path> (deleted)",
/// so the suffix is stripped before the verbatim comparison. The stripped
/// bytes are compared as `OsStr`, never through `str`: a deleted mapping
/// is classified before the UTF-8 check, so non-UTF-8 hints match here.
/// Empty when the raw path carries no parseable hint spelling.
pub(super) fn stripped_deleted_hint_matches(raw_path: &[u8], hints: &[PathBuf]) -> Vec<usize> {
    let Some(prefix) = raw_path.strip_suffix(b" (deleted)".as_slice()) else {
        return Vec::new();
    };
    let stripped = std::ffi::OsStr::from_bytes(prefix);
    hints
        .iter()
        .enumerate()
        .filter_map(|(index, hint)| {
            if hint.as_os_str() == stripped {
                Some(index)
            } else {
                None
            }
        })
        .collect()
}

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
            && mem_open_exited_for_view(view, pid, error)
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
                Err(MapFilesRefusal::Unproven(_)) => {}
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
                offer_examined_file(&mut examined, &mut custody, key, held, file, budget);
            }
            // Warm the pre-open consult: proven non-provider facts under
            // the pre-open key. Overlay-unproven files resolve later via
            // the witness, so only cleanly guarded examinations store;
            // hook-bearing files never store (their hits fall through to
            // a fresh proof below).
            if let Some((candidate, now_ns)) =
                preopen_should_store(preopen_key, guarded, crate::attach::monotonic_ns())
            {
                budget.note_preopen_facts(
                    candidate,
                    PreopenEntry {
                        facts: facts.clone(),
                        stored_ns: now_ns,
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
            exports,
            getter_present,
            witness_fault,
            rx_segment_proof,
            rx_data_ranges,
            excluded_anchor_ranges,
        } = facts;
        let layout = target_layout(abi);
        // The operator-named signal is the narrowing's own attribution: the
        // first matched hint the alias gate accepted above. Recorded only;
        // the planner reads it for the operator-named closure exception.
        let module_hint = named_hint;
        let mut module = ScannedModule {
            rx_examined: false,
            // Fail closed: no attempt is claimed until the module
            // actually enters the memory-backed table sweep below
            // (metadata-only scans and mem-unavailable pushes never
            // get there). Only the sweep entry originates `true`.
            table_decode_attempted: false,
            // File-derived RX evidence, carried for the scan rows below
            // and the render backstop: metadata-only pushes keep this
            // proof but file no rows (never decoded — see the attempt
            // comment above).
            rx_segment_proof,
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
        // The cursor's layout identity: the data mappings the sweeps
        // read, plus — for an object whose described RX data the scan
        // examines — every executable mapping, since the staged
        // `rx_examined` flag proves those ranges against that layout
        // only. An RX-only remap then misses here and re-examines
        // fresh instead of replaying a stale examination (frontiers
        // index `data` snapshots, never fingerprint entries).
        let rx_examinable =
            rx_segment_proof == RxSegmentProof::HoldsData && !rx_data_ranges.is_empty();
        let fingerprint: Vec<MappingFingerprintEntry> = data
            .iter()
            .copied()
            .chain(
                group
                    .iter()
                    .copied()
                    .filter(|entry| rx_examinable && entry.permissions[2] == b'x'),
            )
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
                // scan's — unless the file's RX bytes were never
                // examined, which files the gap instead. The cursor's
                // own examination flag decides: the staging pass
                // examined or it did not.
                let rx_gap = rx_segment_proof.needs_rx_gap() && !cursor.rx_examined;
                let reason = if rx_gap {
                    rx_gap_reason(rx_segment_proof, &module.path, hinted)
                } else {
                    no_table_found_reason(&module.path, hinted)
                };
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason,
                });
            }
            // Fully decoded (validated), regardless of pass stops: the
            // re-emit is complete even when the pass stopped elsewhere.
            // An unproven witness still withholds finished-ness — as
            // does unscanned RX evidence, which no complete cursor may
            // ever claim (a cursor that complete-staged beside a gap
            // row fails closed to stopped here).
            let rx_gap = rx_segment_proof.needs_rx_gap() && !cursor.rx_examined;
            module.tables_scan_finished = !witness_unproven && !rx_gap;
            // A completed decode proved unstopped on an earlier pass: the
            // replay carries it clear, witness or not — unless RX bytes
            // went unexamined, which stops the re-emit like the scan's
            // own truncating row would.
            module.tables_decode_stopped = rx_gap;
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
                        && zero_read_names_exit(view) =>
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
            let evidence = ObjectExports {
                object: key,
                symbols: &exports,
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
                // The stopped path never reaches the RX examination
                // below: fail closed, the next pass re-examines.
                rx_examined: false,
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
        // Described RX data (a `.rodata` or note the file places in an
        // executable LOAD, as Fedora's separate-code link does with the
        // build-id note): examine it with the mapping reader after the
        // data table sweep, so a provider the sweep fully examined
        // keeps no gap. The table phase runs here, before every
        // interface sweep, so data and RX triples both see the final
        // table set; the interface phase runs after the data interface
        // sweep (below). Only `HoldsData` carries ranges; every other
        // verdict keeps the gap below (`Unproven` claims cannot be read
        // at all). An empty range list withholds: `HoldsData` without
        // ranges proves nothing examinable (the detector withholds
        // them beside poisoned or undescribed RX bytes).
        let rx_examination = if rx_examinable {
            let evidence = ObjectExports {
                object: key,
                symbols: &exports,
                getter_present,
                witness_fault,
            };
            Some(examine_rx_tables(
                mem,
                &group,
                &rx_data_ranges,
                layout,
                &evidence,
                &excluded_anchor_ranges,
                &map_index,
                view,
                budget,
                &mut operation_bytes,
                &module.path,
                &mut module.tables,
                &mut *dependency,
                &mut skipped,
                &mut io_exhausted,
            ))
        } else {
            None
        };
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
        // Interface phase of the described-RX examination (table phase
        // before the data interface sweep): after the data interface
        // sweep and before the link step below, so the RX sweep's
        // unlinked hints join this module's link step.
        let rx_fully_examined = match rx_examination {
            Some(examination) => examine_rx_interfaces(
                examination,
                mem,
                layout,
                &module.tables,
                &map_index,
                key,
                view,
                budget,
                &mut operation_bytes,
                &module.path,
                &mut module.interfaces,
                &mut skipped,
                &mut io_exhausted,
            ),
            None => false,
        };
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
        // Not-scanned RX evidence is independent of the decoded-table
        // count and of the empty-row suppression below: the sweep reads
        // non-executable mappings only, so executable bytes the file
        // proves (or fails to disprove) hold data are unexamined —
        // unless the examination above read and decoded every
        // described range — whether zero, one, or many tables decoded,
        // and whether the empty row is held for a later pass. Only
        // refused-undecoded modules (never examined) and unhinted
        // getter objects (the suite's examined-but-unclaimed promise)
        // file no RX row here.
        let rx_gap_due = rx_segment_proof.needs_rx_gap()
            && !rx_fully_examined
            && !(getter_object && !hinted)
            && !module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts());
        if module.tables.is_empty() {
            if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: undecoded_file_reason(budget),
                });
            } else if rx_gap_due {
                // An executable segment holding file-backed data the
                // sweep never examines (`.rodata` in the executable LOAD
                // on the default aarch64 link), or executable bytes the
                // file could not prove code-only: absence over the swept
                // mappings proves nothing there, so the module files a
                // named coverage gap instead of the benign
                // verified-absence row. The gap reason truncates (fail
                // closed), withholding `tables_scan_finished`.
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: rx_gap_reason(rx_segment_proof, &module.path, hinted),
                });
            } else if !io_exhausted
                && !budget.scan_stopped()
                && !(getter_object && !hinted)
                && !data_stopped_short
                && !row_suppressed
                && (data.is_empty() || snapshot_bytes > 0 || tables_reprove_below.is_none())
            {
                // A getter manifest's program object with no
                // file-backed table is no loss: its getter hooks
                // publish a runtime table, and an unreturned getter
                // names its own cause.
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: no_table_found_reason(&module.path, hinted),
                });
            }
        } else if rx_gap_due {
            // Decoded tables publish, but the file-backed table surface
            // stays unproven: a const table in unscanned RX bytes would
            // be invisible, so the gap files beside the tables and the
            // truncating reason below withholds `tables_scan_finished`
            // (the "exactly one table" proof) for this object.
            skipped.push(Skipped {
                subject: module.path.clone(),
                reason: rx_gap_reason(rx_segment_proof, &module.path, hinted),
            });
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
            rx_examined: rx_fully_examined,
        });
        if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
            undecoded_ceiling_files += 1;
        }
        // The RX examination verdict rides the module for the render
        // backstop: an examined RX surface is never owed a "not
        // scanned" row, whatever the empty-row suppression did.
        module.rx_examined = rx_fully_examined;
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
