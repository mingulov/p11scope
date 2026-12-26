//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! `p11scope inspect --pid N`: renders a completed memory scan as text or JSON.
//! No pause, no capture, and zero PKCS #11 calls (spec §4.6) — reads
//! `/proc` plus the short-lived kernel identity witness (BPF) for
//! overlay/9p original-file proofs, so
//! it works unprivileged against a same-uid target and answers "which providers
//! does this process actually use". Interface names are shown here on purpose:
//! `inspect` is a discovery tool, not capture output (spec §4.3).

use crate::discovery::handle_table::{DeferredReason, HandleTable};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::{PinnedObjects, pin_scanned_view_objects_with_table};
use crate::discovery::scan::ScannedInterface;
use crate::discovery::scan::{
    CaptureWorkBudget, ScanOutcome, ScanRequest, ScannedModule, Skipped, scan_process_view,
};
use crate::inspect_identity::{
    InspectApplicationResult, InspectIdentityUnknown, InspectImageReader, ProcessViewImageReader,
    application_detail, application_executable, application_json, application_label,
    begin_application, finish_application,
};
use crate::process::{ProcessView, ProcessViewId};
use anyhow::Result;
use std::fmt::Write as _;
use std::path::PathBuf;

const DOC_ID: &str = "p11scope/inspect/v1";

/// Writes `lines`, naming each run of consecutive identical lines once with
/// its count (`  (×N identical)`). A proxy such as p11-kit carries dozens of
/// identical closure tables; the text keeps their order and count while
/// `--json` still lists every table.
pub(crate) fn push_collapsed_lines(out: &mut String, lines: impl IntoIterator<Item = String>) {
    let mut run: Option<(String, usize)> = None;
    let flush = |out: &mut String, run: Option<(String, usize)>| {
        if let Some((line, count)) = run {
            if count > 1 {
                let _ = writeln!(out, "{line}  (x{count} identical)");
            } else {
                let _ = writeln!(out, "{line}");
            }
        }
    };
    for line in lines {
        match &mut run {
            Some((previous, count)) if *previous == line => *count += 1,
            _ => flush(out, run.replace((line, 1))),
        }
    }
    flush(out, run);
}

/// The scan's refusal when it could not take the target's mapping snapshot
/// at all (`/proc/<pid>/maps` unreadable, empty, or unparseable). No module
/// inventory exists behind it, so `inspect` must not render it as a scan
/// that found nothing (HIGH-2).
const INITIAL_MAPS_REFUSAL: &str = "memory scan refused: initial mapping validation unavailable";

/// Renders a completed scan. Pure: takes the scan result and the pinned identities,
/// returns the text — so the layout is unit-testable without a target process.
/// Renders at the run-scoped verbosity; see [`render_text_with_verbosity`].
pub fn render_text(pid: u32, outcome: &ScanOutcome, pinned: &PinnedObjects) -> String {
    render_text_with_verbosity(pid, outcome, pinned, crate::cli::text_verbosity())
}

/// [`render_text`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps the header, one line per provider, folded
/// skips, coverage and the `-v` hint; verbose is the full per-table
/// listing; quiet keeps the header and coverage only.
pub fn render_text_with_verbosity(
    pid: u32,
    outcome: &ScanOutcome,
    pinned: &PinnedObjects,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    render_text_with_application(
        pid,
        outcome,
        pinned,
        &InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        &[],
        &[],
        verbosity,
    )
}

fn render_text_with_application(
    pid: u32,
    outcome: &ScanOutcome,
    pinned: &PinnedObjects,
    application: &InspectApplicationResult,
    excluded: &[crate::render::ExcludedOut],
    unmatched: &[String],
    verbosity: crate::cli::TextVerbosity,
) -> String {
    use crate::cli::TextVerbosity;
    let verbose = verbosity == TextVerbosity::Verbose;
    let quiet = verbosity == TextVerbosity::Quiet;
    let modules = outcome.modules();
    let word = if modules.len() == 1 {
        "provider file"
    } else {
        "provider files"
    };
    let mut out = String::new();
    let _ = writeln!(out, "{}", application_label(application, pid));
    // Verbose keeps the full image identity; concise names the executable
    // only; quiet keeps the header label alone.
    if verbose && let Some(detail) = application_detail(application) {
        out.push_str(&detail);
    } else if !quiet && let Some(exe) = application_executable(application) {
        out.push_str(&exe);
    }
    let _ = write!(out, "pid {pid} - {} {word} mapped", modules.len());
    match outcome {
        ScanOutcome::Scanned { scan_ms, .. } => {
            if verbose {
                let _ = writeln!(out, " (scan {scan_ms}ms)");
            } else {
                out.push('\n');
            }
        }
        ScanOutcome::Unavailable { reason, .. } => {
            out.push('\n');
            // Concise states the cause once, in the coverage line below;
            // the full paragraph stays verbose-only.
            if verbose {
                if *reason == "ptrace" {
                    let _ = writeln!(
                        out,
                        "table scan unavailable: /proc/{pid}/mem is not readable (ptrace)."
                    );
                    let _ = writeln!(
                        out,
                        "  Same-uid targets need kernel.yama.ptrace_scope=0 or the target to be a \
                         descendant;"
                    );
                    let _ = writeln!(
                        out,
                        "  otherwise CAP_SYS_PTRACE. Provider files below come from /proc/{pid}/maps and \
                         .dynsym only."
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "table scan unavailable: {reason}. Provider files below come from /proc/{pid}/maps \
                         and .dynsym only."
                    );
                }
            }
        }
    }
    out.push_str("Mapped provider files only; activity was not captured by inspect.\n\n");

    if verbose {
        for module in modules {
            render_module(&mut out, module, pinned);
            out.push('\n');
        }
    } else if !quiet {
        for module in modules {
            render_module_summary(&mut out, module);
        }
        if !modules.is_empty() {
            out.push('\n');
        }
    }

    if verbose {
        for skipped in outcome.skipped() {
            let _ = writeln!(
                out,
                "skipped: {} - {}",
                crate::render::escape_controls(&skipped.subject),
                crate::render::escape_controls(&skipped.reason)
            );
        }
    } else if !quiet {
        // When the scan itself was refused, its mem skip duplicates the
        // coverage line; concise states the cause once.
        let skips: Vec<Skipped> = match outcome {
            ScanOutcome::Unavailable { .. } => {
                let mem = format!("/proc/{pid}/mem");
                outcome
                    .skipped()
                    .iter()
                    .filter(|skip| skip.subject != mem)
                    .cloned()
                    .collect()
            }
            _ => outcome.skipped().to_vec(),
        };
        render_folded_skips(&mut out, &skips);
    }
    if !excluded.is_empty() {
        if excluded.len() == 1 {
            let _ = writeln!(out, "Excluded by you (1 file):");
        } else {
            let _ = writeln!(out, "Excluded by you ({} files):", excluded.len());
        }
        for item in excluded {
            let processes = if item.processes == 1 {
                "1 process mapped it".to_string()
            } else {
                format!("{} processes mapped it", item.processes)
            };
            let _ = writeln!(
                out,
                "  {}: excluded by you (device {} inode {}, {processes}); calls into this file were not observed",
                crate::render::escape_controls(&item.path),
                item.dev,
                item.ino,
            );
        }
    }
    if !unmatched.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched exclusions ({}): {}",
            unmatched.len(),
            unmatched
                .iter()
                .map(|input| crate::render::escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    render_coverage(&mut out, outcome);
    if verbosity == crate::cli::TextVerbosity::Concise {
        let _ = writeln!(out, "{}", crate::cli::VERBOSE_HINT);
    }
    out
}

/// One concise line per provider: path plus the walked-function total.
/// `entries` already excludes NULL slots (`null_entries` are separate
/// evidence, never entries — see `ScannedTable`), so both verbosities
/// count `entries.len()`; verbose annotates the NULLs beside the same
/// total.
fn render_module_summary(out: &mut String, module: &ScannedModule) {
    let functions: usize = module.tables.iter().map(|table| table.entries.len()).sum();
    let tables = module.tables.len();
    // No walked tables means the module was listed from maps only, never
    // deep-scanned: say so instead of "0 functions", which reads as
    // "has no functions".
    if tables == 0 {
        let _ = writeln!(
            out,
            "module  {} - contents unknown (not deep-scanned)",
            crate::render::escape_controls(&module.path),
        );
        return;
    }
    let _ = writeln!(
        out,
        "module  {} - {functions} function{} ({} table{})",
        crate::render::escape_controls(&module.path),
        if functions == 1 { "" } else { "s" },
        tables,
        if tables == 1 { "" } else { "s" },
    );
}

/// Concise skips: a lone skip verbatim, repeated reasons folded with a
/// count; `--json` lists each.
fn render_folded_skips(out: &mut String, skipped: &[Skipped]) {
    if skipped.len() == 1 {
        let _ = writeln!(
            out,
            "skipped: {} - {}",
            crate::render::escape_controls(&skipped[0].subject),
            crate::render::escape_controls(&skipped[0].reason)
        );
        return;
    }
    let mut groups: Vec<(&str, usize)> = Vec::new();
    for skip in skipped {
        match groups.iter_mut().find(|(reason, _)| *reason == skip.reason) {
            Some((_, count)) => *count += 1,
            None => groups.push((skip.reason.as_str(), 1)),
        }
    }
    for (reason, count) in groups {
        let _ = writeln!(
            out,
            "skipped: {count} item{} could not be read - {} (--json lists each)",
            if count == 1 { "" } else { "s" },
            crate::render::escape_controls(reason)
        );
    }
}

/// The coverage parts shared by pid and system inspect: a library
/// walked only in part reads "partial" in both, even with no skips.
/// A `known_prefix` walk covered the known legacy functions and says
/// nothing about newer ones, so its tables count here.
pub(crate) fn coverage_parts(
    skipped: usize,
    partial_tables: usize,
    scan_incomplete: bool,
) -> Vec<String> {
    let mut parts = Vec::new();
    if skipped > 0 {
        parts.push(format!(
            "{} item{} skipped",
            skipped,
            if skipped == 1 { "" } else { "s" },
        ));
    }
    if partial_tables > 0 {
        parts.push(format!(
            "{} table{} only partly walked",
            partial_tables,
            if partial_tables == 1 { "" } else { "s" },
        ));
    }
    if scan_incomplete {
        parts.push("scan incomplete".to_string());
    }
    parts
}

/// One coverage status line: complete only when the scan finished,
/// nothing was skipped, and every table was fully walked. A
/// `known_prefix` walk covered the known legacy functions and says
/// nothing about newer ones, so it downgrades to partial even with no
/// skips.
fn render_coverage(out: &mut String, outcome: &ScanOutcome) {
    match outcome {
        ScanOutcome::Unavailable { reason, .. } => {
            // Concise states the refused-scan cause once, here: the
            // paragraph and mem skip above stay verbose-only.
            if *reason == "ptrace" {
                let _ = writeln!(
                    out,
                    "coverage: partial - cannot read process memory (it needs CAP_SYS_PTRACE); \
                     providers listed from its memory map only"
                );
            } else {
                let _ = writeln!(
                    out,
                    "coverage: partial - target memory unreadable ({}); providers listed \
                     from its memory map only",
                    crate::render::escape_controls(reason)
                );
            }
        }
        ScanOutcome::Scanned {
            modules, skipped, ..
        } => {
            let partial_tables = modules
                .iter()
                .flat_map(|module| &module.tables)
                .filter(|table| table.walk != "full")
                .count();
            let parts = coverage_parts(skipped.len(), partial_tables, false);
            if parts.is_empty() {
                let _ = writeln!(out, "coverage: complete");
                return;
            }
            let _ = writeln!(
                out,
                "coverage: partial - {} (--json lists each)",
                parts.join(", "),
            );
        }
    }
}

/// The table-walk outcome in words, not codes: a full walk covered
/// every slot, a known-prefix walk covered the known legacy functions
/// and says nothing about newer ones (JSON keeps `walk` and
/// `version`). Shared by pid and system inspect.
pub(crate) fn table_walk_words(walk: &str, count: usize) -> String {
    let noun = if count == 1 { "function" } else { "functions" };
    if walk == "full" {
        format!("{count} {noun} (fully walked)")
    } else {
        format!("{count} known {noun} (newer functions unknown)")
    }
}

/// The pin whose identity a scanned module row reports: under a
/// witness-proven copy-up pair one maps key names two pins, so the row
/// takes the pin whose pre-copy-up side matches the module's. A row
/// whose own side is unpinned reads unknown — never the opposite
/// layer's digest. Single-pin keys keep resolving through the exact
/// side match, since a lone pin and its row agree on the side.
fn pin_for_module<'a>(
    module: &ScannedModule,
    pinned: &'a PinnedObjects,
) -> Option<crate::discovery::identity::PinnedSummary<'a>> {
    let want_pre = module.pre_copy_up.is_some();
    pinned
        .pinned()
        .filter(|p| p.key == module.key)
        .find(|p| p.pre_copy_up == want_pre)
}

/// One `interface` line of a module's listing; `table` is the version of the
/// table it points at, when that table was read.
pub(crate) fn interface_line(interface: &ScannedInterface, table: Option<(u8, u8)>) -> String {
    let name = interface
        .name_lossy
        .as_deref()
        .unwrap_or(match interface.name_class {
            "null" => "(null)",
            "unreadable" => "(unreadable)",
            _ => "(unknown)",
        });
    let name = name.escape_default();
    let target = table.map_or("-".to_string(), |(major, minor)| format!("{major}.{minor}"));
    format!(
        "interface  [{}] \"{name}\"  flags {:#x}  -> table {target}",
        interface.index, interface.flags
    )
}

fn render_module(out: &mut String, module: &ScannedModule, pinned: &PinnedObjects) {
    let _ = writeln!(
        out,
        "module  {}{}",
        crate::render::escape_controls(&module.path),
        if module.pre_copy_up.is_some() {
            " (file before copy-up)"
        } else {
            ""
        },
    );

    let pin = pin_for_module(module, pinned);
    let sha256 = pin.map_or("-", |p| p.sha256);
    let build_id = pin.and_then(|p| p.build_id).unwrap_or("-");
    let _ = writeln!(
        out,
        "  identity   sha256 {sha256}  build-id {build_id}  dev {}:{}  ino {}",
        module.key.device.major, module.key.device.minor, module.key.inode
    );

    let _ = writeln!(out, "  exports    {}", module.exports.join(", "));

    let table_lines = module.tables.iter().map(|table| {
        let count = table.entries.len();
        let nulls = if table.null_entries.is_empty() {
            String::new()
        } else {
            format!("  (NULL: {})", table.null_entries.join(", "))
        };
        let coverage = table_walk_words(table.walk, count);
        format!(
            "  table      {}.{}, {coverage}{nulls}",
            table.version.0, table.version.1
        )
    });
    push_collapsed_lines(out, table_lines);

    for interface in &module.interfaces {
        let table = interface
            .table
            .and_then(|index| module.tables.get(index))
            .map(|table| table.version);
        let _ = writeln!(out, "  {}", interface_line(interface, table));
    }

    // Table entries whose slot pointer resolved into a different mapped object —
    // real evidence about what this module actually pulls in at runtime.
    let mut others: Vec<(&str, usize)> = Vec::new();
    for entry in module.tables.iter().flat_map(|table| &table.entries) {
        if entry.object_path == module.path {
            continue;
        }
        match others
            .iter_mut()
            .find(|(path, _)| *path == entry.object_path)
        {
            Some((_, count)) => *count += 1,
            None => others.push((&entry.object_path, 1)),
        }
    }
    if !others.is_empty() {
        let parts: Vec<String> = others
            .iter()
            .map(|(path, count)| format!("{} ({count})", crate::render::escape_controls(path)))
            .collect();
        let _ = writeln!(out, "  entries in other objects: {}", parts.join(", "));
    }
}

/// Renders a completed scan as JSON. Document id: `p11scope/inspect/v1`.
pub fn render_json(pid: u32, outcome: &ScanOutcome, pinned: &PinnedObjects) -> serde_json::Value {
    render_json_with_application(
        pid,
        outcome,
        pinned,
        &InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        &[],
        &[],
    )
}

fn render_json_with_application(
    pid: u32,
    outcome: &ScanOutcome,
    pinned: &PinnedObjects,
    application: &InspectApplicationResult,
    excluded: &[crate::render::ExcludedOut],
    unmatched: &[String],
) -> serde_json::Value {
    let scan = match outcome {
        ScanOutcome::Scanned { scan_ms, .. } => {
            serde_json::json!({ "status": "scanned", "scan_ms": scan_ms })
        }
        ScanOutcome::Unavailable { reason, .. } => {
            serde_json::json!({ "status": "unavailable", "reason": reason })
        }
    };
    let modules: Vec<serde_json::Value> = outcome
        .modules()
        .iter()
        .map(|module| module_json(module, pinned))
        .collect();
    let skipped: Vec<serde_json::Value> = outcome
        .skipped()
        .iter()
        .map(|s| serde_json::json!({ "subject": s.subject, "reason": s.reason }))
        .collect();
    let mut application = application_json(application);
    let mut document = serde_json::json!({
        "schema": DOC_ID,
        "pid": pid,
        "application": application["application"].take(),
        "application_status": application["application_status"].take(),
        "scan": scan,
        "modules": modules,
        "skipped": skipped,
    });
    if !excluded.is_empty() {
        document["excluded_modules"] = serde_json::to_value(excluded).unwrap_or_default();
    }
    if !unmatched.is_empty() {
        document["unmatched_excludes"] = serde_json::to_value(unmatched).unwrap_or_default();
    }
    document
}

fn module_json(module: &ScannedModule, pinned: &PinnedObjects) -> serde_json::Value {
    let pin = pin_for_module(module, pinned);
    let identity = serde_json::json!({
        "sha256": pin.map(|p| p.sha256),
        "build_id": pin.and_then(|p| p.build_id),
        "identity_source": pin.map(|p| p.identity_source),
        "note": pin.and_then(|p| p.note),
    });
    let tables: Vec<serde_json::Value> = module
        .tables
        .iter()
        .map(|table| {
            serde_json::json!({
                "version": format!("{}.{}", table.version.0, table.version.1),
                "walk": table.walk,
                "entries": table.entries.len(),
                "null_entries": table.null_entries,
                "address": format!("{:#x}", table.address),
            })
        })
        .collect();
    let interfaces: Vec<serde_json::Value> = module
        .interfaces
        .iter()
        .map(|interface| {
            serde_json::json!({
                "index": interface.index,
                "name_class": interface.name_class,
                "name": interface.name_lossy,
                "flags": interface.flags,
                "table": interface.table,
            })
        })
        .collect();
    let mut row = serde_json::json!({
        "path": module.path,
        "device": { "major": module.key.device.major, "minor": module.key.device.minor },
        "inode": module.key.inode,
        "identity": identity,
        "exports": module.exports,
        "tables": tables,
        "interfaces": interfaces,
    });
    // The finite copy-up marker travels only on the lower file's row;
    // ordinary rows keep their exact key set.
    if module.pre_copy_up.is_some() {
        row["layer"] = serde_json::json!("pre_copy_up");
    }
    row
}

/// Combines a scan's own skips with the ones pinning turned up — pinning skips
/// must not be dropped on the floor (a scan-visible module the observer could
/// not pin is exactly the kind of gap `inspect` exists to surface).
fn with_extra_skips(outcome: ScanOutcome, extra: Vec<Skipped>) -> ScanOutcome {
    if extra.is_empty() {
        return outcome;
    }
    match outcome {
        ScanOutcome::Scanned {
            modules,
            mut skipped,
            scan_ms,
        } => {
            skipped.extend(extra);
            ScanOutcome::Scanned {
                modules,
                skipped,
                scan_ms,
            }
        }
        ScanOutcome::Unavailable {
            reason,
            modules,
            mut skipped,
        } => {
            skipped.extend(extra);
            ScanOutcome::Unavailable {
                reason,
                modules,
                skipped,
            }
        }
    }
}

fn scan_and_pin_retained_with<C, S, P>(
    context: &mut C,
    mut still_the_same: impl FnMut(&mut C) -> bool,
    scan: impl FnOnce(&mut C) -> Result<S, String>,
    pin: impl FnOnce(&mut C, &S) -> Result<P, String>,
) -> Result<(S, P), String> {
    if !still_the_same(context) {
        return Err("process generation changed before inspect".into());
    }
    let scanned = scan(context)?;
    if !still_the_same(context) {
        return Err("process generation changed while inspect was scanning".into());
    }
    let pinned = pin(context, &scanned)?;
    if !still_the_same(context) {
        return Err("process generation changed while inspect was pinning".into());
    }
    Ok((scanned, pinned))
}

// Both samples use this same retained context. Application validation does
// not alter the physical scan's result, provider pins or refusal semantics.
fn scan_and_pin_application_with<C: InspectImageReader, P>(
    context: &mut C,
    still_the_same: impl FnMut(&mut C) -> bool,
    scan: impl FnOnce(&mut C) -> Result<ScanOutcome, String>,
    pin: impl FnOnce(&mut C, &ScanOutcome) -> Result<P, String>,
) -> Result<(ScanOutcome, P, InspectApplicationResult), String> {
    let pending = begin_application(context);
    let (scanned, pinned) = scan_and_pin_retained_with(context, still_the_same, scan, pin)?;
    let application = if scanned.mapping_scan_completed() {
        finish_application(pending, context)
    } else {
        InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined)
    };
    Ok((scanned, pinned, application))
}

impl InspectImageReader for (ProcessViewImageReader<'_>, CaptureWorkBudget) {
    fn exe_identity(&mut self) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        self.0.exe_identity()
    }
    fn start_time(&mut self) -> Option<u64> {
        self.0.start_time()
    }
    fn still_same(&mut self) -> bool {
        self.0.still_same()
    }
    fn validate_generation(&mut self) -> Result<(), InspectIdentityUnknown> {
        self.0.validate_generation()
    }
}

/// `p11scope inspect` — scans, pins, prints. Exit code: 0 when the scan ran
/// (even with zero modules), 1 when the target could not be read at all.
/// `--pid` retains scan-local application presentation; `--system`
/// catalogs every process on the machine (see `inspect_system`).
pub fn run(
    scope: crate::cli::InspectScope,
    hints: &[PathBuf],
    excludes: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
) -> Result<i32> {
    match scope {
        crate::cli::InspectScope::Pid(pid) => run_with_writer(
            pid,
            hints,
            excludes,
            hooks,
            json,
            &mut std::io::stdout().lock(),
        ),
        crate::cli::InspectScope::System => {
            crate::inspect_system::run(hints, excludes, hooks, json, max_scan_pids)
        }
    }
}

fn run_with_writer(
    pid: u32,
    hints: &[PathBuf],
    excludes: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    run_with_view(
        pid,
        hints,
        excludes,
        hooks,
        json,
        out,
        ProcessView::open(ProcessViewId::ALONE, pid),
    )
}

fn run_with_view(
    pid: u32,
    hints: &[PathBuf],
    excludes: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    out: &mut dyn std::io::Write,
    view: Result<ProcessView, String>,
) -> Result<i32> {
    let view = match view {
        Ok(view) => view,
        Err(reason) => {
            // A pid with no live process fails with the one operator line;
            // anything else keeps the cause-naming hard error below.
            if crate::process::look(pid).is_free() {
                return Err(crate::process::MissingNamedProcess { pid }.into());
            }
            return Err(unreadable_target_error(pid, &reason));
        }
    };
    let mut budget = CaptureWorkBudget::default();
    budget.set_excludes(excludes.to_vec());
    let mut context = (ProcessViewImageReader::new(&view), budget);
    // The inspect lane owns its table for the run: same cap as a
    // capture, no shared state with one. A full table stops the pin
    // with the shared budget-stop gap; the run never retries.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    let result = scan_and_pin_application_with(
        &mut context,
        |context| context.0.view().still_the_same(),
        |context| {
            scan_process_view(
                &ScanRequest { pid, hints, hooks },
                context.0.view(),
                &mut context.1,
            )
        },
        |context, outcome| {
            pin_scanned_view_objects_with_table(
                context.0.view(),
                outcome.modules(),
                &mut context.1,
                None,
                handles.filer(),
                DeferredReason::Inspect,
            )
        },
    );
    progress!("p11scope: {}", handles.diagnostic_line());
    let (excluded, unmatched) =
        crate::render::aggregate_excluded(context.1.excluded(), context.1.excludes());
    emit_application_diagnosis(pid, json, out, result, &excluded, &unmatched)
}

/// Renders a finished — or failed — diagnosis to `out`. Pure over the
/// diagnosis result, so both branches are unit-testable. A soft failure
/// (the target changed mid-scan or mid-pin) still exits 1, but with
/// `--json` it prints a machine-readable failure document instead of
/// breaking the JSON stream with a text line (F-20). Hard failures (the
/// view never opened) never reach here: they return `Err`, which `main`
/// reports on stderr with stdout left empty.
#[cfg(test)]
fn emit_diagnosis(
    pid: u32,
    json: bool,
    out: &mut dyn std::io::Write,
    result: Result<(ScanOutcome, (PinnedObjects, Vec<Skipped>)), String>,
) -> Result<i32> {
    emit_application_diagnosis(
        pid,
        json,
        out,
        result.map(|(outcome, pins)| {
            (
                outcome,
                pins,
                InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
            )
        }),
        &[],
        &[],
    )
}

type ApplicationDiagnosis = (
    ScanOutcome,
    (PinnedObjects, Vec<Skipped>),
    InspectApplicationResult,
);

fn emit_application_diagnosis(
    pid: u32,
    json: bool,
    out: &mut dyn std::io::Write,
    result: Result<ApplicationDiagnosis, String>,
    excluded: &[crate::render::ExcludedOut],
    unmatched: &[String],
) -> Result<i32> {
    let (outcome, (pinned, pin_skips), application) = match result {
        Ok(result) => result,
        Err(error) => {
            if json {
                let document = serde_json::to_string_pretty(&failure_json(pid, &error))?;
                writeln!(out, "{document}")?;
            } else {
                writeln!(out, "p11scope: cannot inspect pid {pid}: {error}")?;
            }
            return Ok(1);
        }
    };
    if let Some(reason) = unreadable_mappings(&outcome) {
        return Err(unreadable_target_error(
            pid,
            &format!("cannot read /proc/{pid}/maps ({reason})"),
        ));
    }
    let outcome = with_extra_skips(outcome, pin_skips);

    if json {
        let document = serde_json::to_string_pretty(&render_json_with_application(
            pid,
            &outcome,
            &pinned,
            &application,
            excluded,
            unmatched,
        ))?;
        writeln!(out, "{document}")?;
    } else {
        write!(
            out,
            "{}",
            render_text_with_application(
                pid,
                &outcome,
                &pinned,
                &application,
                excluded,
                unmatched,
                crate::cli::text_verbosity(),
            )
        )?;
    }
    Ok(0)
}

/// The cause, when the scan could not read the target's mappings at all:
/// no module was found and the initial mapping snapshot was refused.
fn unreadable_mappings(outcome: &ScanOutcome) -> Option<&str> {
    if !outcome.modules().is_empty() {
        return None;
    }
    outcome.skipped().iter().find_map(|skipped| {
        let rest = skipped.reason.strip_prefix(INITIAL_MAPS_REFUSAL)?;
        Some(rest.strip_prefix(": ").unwrap_or(rest))
    })
}

/// "The target could not be read at all" (docs/usage.md, exit codes): a hard
/// error, so `main` prints one stderr line and stdout stays empty. A
/// permission refusal names the fix even when opening the retained view
/// fails before the mapping scan (for example, reading its mount namespace).
fn unreadable_target_error(pid: u32, reason: &str) -> anyhow::Error {
    let denied = reason.contains("Permission denied") || reason.contains("not permitted");
    let fix = if denied {
        format!(
            "; its modules are unknown, not absent. {}",
            crate::caps::Rights::current().read_fix(
                &crate::caps::current_binary(),
                &format!("inspect --pid {pid}")
            )
        )
    } else {
        "; its modules are unknown, not absent".to_string()
    };
    anyhow::anyhow!("{reason}{fix}")
}

/// The machine-readable soft-failure document: the success schema with
/// `scan.status` failed and the reason, no modules. A failed inspect
/// must neither break `| jq` nor validate as a successful one.
fn failure_json(pid: u32, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": DOC_ID,
        "pid": pid,
        "application": null,
        "application_status": "not_examined",
        "scan": { "status": "failed", "reason": reason },
        "modules": [],
        "skipped": [],
    })
}

#[cfg(test)]
mod tests;
