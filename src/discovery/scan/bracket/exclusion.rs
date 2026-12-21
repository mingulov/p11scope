//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/bracket.rs
//!
//! Module path quoting, provider checks and exclusion decisions.

use super::*;

/// Shell-quote a module path for the suggested discover command, so
/// the line stays copy-pasteable when the path carries spaces or shell
/// metacharacters. Paths of letters, digits, `/`, `_`, `-` and `.`
/// pass through byte-identical; anything else is single-quoted with
/// embedded quotes escaped.
pub(in crate::discovery::scan) fn shell_quote_module_path(module_path: &str) -> String {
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

/// What `--exclude-module` decided for one opened file.
pub(in crate::discovery::scan) enum ExcludeDecision {
    Keep,
    Excluded,
    Contradiction(String),
}

/// Evaluate `--exclude-module` for one opened file: excluded files get
/// no probes and use no slots; they are recorded, never silent. A file
/// both hinted (`--module`) and excluded is an operator contradiction,
/// refused here with a named error before any attach.
#[allow(clippy::too_many_arguments)] // One call per effective file; the group-loop state has no narrower bundle.
pub(in crate::discovery::scan) fn evaluate_excludes(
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
pub(in crate::discovery::scan) fn offer_examined_file(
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
