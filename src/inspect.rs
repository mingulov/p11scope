//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
                    "coverage: partial - cannot read process memory without root (sudo); \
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
            if skipped.is_empty() && partial_tables == 0 {
                let _ = writeln!(out, "coverage: complete");
                return;
            }
            let mut parts = Vec::new();
            if !skipped.is_empty() {
                parts.push(format!(
                    "{} item{} skipped",
                    skipped.len(),
                    if skipped.len() == 1 { "" } else { "s" },
                ));
            }
            if partial_tables > 0 {
                parts.push(format!(
                    "{} table{} only partly walked",
                    partial_tables,
                    if partial_tables == 1 { "" } else { "s" },
                ));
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
        let name = interface
            .name_lossy
            .as_deref()
            .unwrap_or(match interface.name_class {
                "null" => "(null)",
                "unreadable" => "(unreadable)",
                _ => "(unknown)",
            });
        let name = name.escape_default();
        let target = interface
            .table
            .and_then(|index| module.tables.get(index))
            .map_or("-".to_string(), |t| {
                format!("{}.{}", t.version.0, t.version.1)
            });
        let _ = writeln!(
            out,
            "  interface  [{}] \"{name}\"  flags {:#x}  -> table {target}",
            interface.index, interface.flags
        );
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
        ProcessView::open(ProcessViewId(0), pid),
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
            if crate::process::generation_gone(pid) {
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
                &mut handles,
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
            "; its modules are unknown, not absent. A process owned by another user needs \
             root: run `sudo p11scope inspect --pid {pid}`"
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
mod tests {
    use super::*;
    use crate::discovery::identity::pin_scanned_view_objects;
    use crate::discovery::scan::{
        ScannedEntry, ScannedInterface, ScannedModule, ScannedTable, Skipped,
    };
    use p11scope_manifest::maps::{Device, ObjectKey};

    fn key(inode: u64) -> ObjectKey {
        ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode,
        }
    }

    fn copyup_module(key: ObjectKey, pre: Option<u32>) -> ScannedModule {
        ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: pre,
            view: crate::process::ProcessViewId(0),
            mount_namespace: crate::process::MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/merge/provider.so".into(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    /// One maps key naming a witness-proven copy-up pair: the plain
    /// upper pin plus the lower pin marked proven, both filed under
    /// the merge path like production.
    fn copyup_pair_pins(upper: &std::path::Path, lower: &std::path::Path) -> PinnedObjects {
        use crate::discovery::identity::test_fixture::{
            mark_pre_copy_up, real_scan_pin, repath_single_pin,
        };
        let mut pins = PinnedObjects::empty();
        assert!(
            pins.absorb(real_scan_pin(upper, None, 1, "sha-u"))
                .is_empty()
        );
        let key = pins.pinned().next().unwrap().key;
        let mut lower_pins = real_scan_pin(lower, Some(key), 1, "sha-l");
        mark_pre_copy_up(&mut lower_pins);
        repath_single_pin(&mut lower_pins, upper.to_str().unwrap());
        assert!(pins.absorb(lower_pins).is_empty());
        assert_eq!(pins.pinned().count(), 2);
        pins
    }

    /// Each scanned module row reports its own side's identity under a
    /// pair key: the pre-copy-up row the lower digest, the plain row
    /// the upper — never the first pin filed.
    #[test]
    fn inspect_pin_lookup_prefers_the_matching_pre_side() {
        let dir = tempfile::tempdir().unwrap();
        let upper = dir.path().join("upper.so");
        let lower = dir.path().join("lower.so");
        std::fs::write(&upper, b"upper").unwrap();
        std::fs::write(&lower, b"lower").unwrap();
        let pins = copyup_pair_pins(&upper, &lower);
        let key = pins.pinned().next().unwrap().key;
        let pre = pin_for_module(&copyup_module(key, Some(0)), &pins).unwrap();
        assert_eq!(pre.sha256, "sha-l");
        assert!(pre.pre_copy_up);
        let plain = pin_for_module(&copyup_module(key, None), &pins).unwrap();
        assert_eq!(plain.sha256, "sha-u");
        assert!(!plain.pre_copy_up);
    }

    /// The inspect JSON row for a pre-copy-up module carries the finite
    /// marker with the lower identity; ordinary rows keep their exact
    /// key set.
    #[test]
    fn inspect_json_marks_only_the_pre_copy_up_row() {
        let dir = tempfile::tempdir().unwrap();
        let upper = dir.path().join("upper.so");
        let lower = dir.path().join("lower.so");
        std::fs::write(&upper, b"upper").unwrap();
        std::fs::write(&lower, b"lower").unwrap();
        let pins = copyup_pair_pins(&upper, &lower);
        let key = pins.pinned().next().unwrap().key;
        let marked = module_json(&copyup_module(key, Some(0)), &pins);
        assert_eq!(marked["layer"], "pre_copy_up", "{marked}");
        assert_eq!(marked["identity"]["sha256"], "sha-l", "{marked}");
        let plain = module_json(&copyup_module(key, None), &pins);
        assert!(
            plain.get("layer").is_none(),
            "ordinary rows carry no layer key: {plain}"
        );
        assert_eq!(plain["identity"]["sha256"], "sha-u", "{plain}");
    }

    /// A one-sided pin gap under a copy-up pair key never publishes the
    /// opposite layer's digest as this row's identity: the lower row
    /// with only the upper pin held reads unknown (null), not "sha-u".
    #[test]
    fn inspect_json_leaves_one_sided_copy_up_identity_unknown() {
        use crate::discovery::identity::test_fixture::real_scan_pin;
        let dir = tempfile::tempdir().unwrap();
        let upper = dir.path().join("upper.so");
        std::fs::write(&upper, b"upper").unwrap();
        let pins = real_scan_pin(&upper, None, 1, "sha-u");
        assert_eq!(pins.pinned().count(), 1);
        let key = pins.pinned().next().unwrap().key;
        assert!(
            !pins.pinned().next().unwrap().pre_copy_up,
            "fixture must hold only the upper side"
        );
        let lower_row = module_json(&copyup_module(key, Some(0)), &pins);
        assert_eq!(lower_row["layer"], "pre_copy_up", "{lower_row}");
        assert!(
            lower_row["identity"]["sha256"].is_null(),
            "a lower row without its own pin must not publish the upper digest: {lower_row}"
        );
    }

    /// The text twin of the JSON case above: the lower row with only
    /// the upper pin held renders its identity unknown ("-"), not
    /// the upper digest.
    #[test]
    fn inspect_text_leaves_one_sided_copy_up_identity_unknown() {
        use crate::discovery::identity::test_fixture::real_scan_pin;
        let dir = tempfile::tempdir().unwrap();
        let upper = dir.path().join("upper.so");
        std::fs::write(&upper, b"upper").unwrap();
        let pins = real_scan_pin(&upper, None, 1, "sha-u");
        let key = pins.pinned().next().unwrap().key;
        let mut out = String::new();
        render_module(&mut out, &copyup_module(key, Some(0)), &pins);
        assert!(
            out.contains("sha256 -"),
            "a lower row without its own pin reads unknown: {out}"
        );
        assert!(
            !out.contains("sha-u"),
            "the upper digest must not leak into the lower row: {out}"
        );
    }

    /// Verbose inspect text marks the lower file's row; the concise
    /// one-line-per-provider summary shows the same counts unmarked.
    #[test]
    fn inspect_verbose_text_marks_the_file_before_copy_up() {
        let outcome = ScanOutcome::Scanned {
            modules: vec![copyup_module(key(11), Some(0))],
            skipped: Vec::new(),
            scan_ms: 1,
        };
        let verbose = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose.contains("module  /merge/provider.so (file before copy-up)"),
            "{verbose}"
        );
        let concise = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            !concise.contains("file before copy-up"),
            "concise stays unmarked: {concise}"
        );
        assert!(
            concise.contains("/merge/provider.so"),
            "concise keeps the provider line: {concise}"
        );
    }

    /// F-20: a soft diagnosis failure (the target changed mid-scan or
    /// mid-pin) with `--json` prints a machine-readable failure document
    /// on stdout and exits 1 — never a text line that breaks `| jq`.
    #[test]
    fn soft_diagnosis_failure_with_json_prints_a_failure_document() {
        let mut stdout = Vec::new();
        let code = emit_diagnosis(
            4242,
            true,
            &mut stdout,
            Err("process generation changed while inspect was scanning".into()),
        )
        .unwrap();
        assert_eq!(code, 1);
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["schema"], DOC_ID);
        assert_eq!(document["pid"], 4242);
        assert_eq!(document["scan"]["status"], "failed");
        assert_eq!(
            document["scan"]["reason"],
            "process generation changed while inspect was scanning"
        );
        assert_eq!(document["modules"], serde_json::json!([]));
        assert_eq!(document["skipped"], serde_json::json!([]));
    }

    /// HIGH-2: when the scan could not read the target's mappings at all
    /// (another user's process: `/proc/<pid>/maps` is EACCES), inspect knows
    /// nothing about its modules. That is the documented hard error — one
    /// stderr line naming the cause (and a permission fix when applicable),
    /// empty stdout, exit 1 — never
    /// "0 provider files mapped" with `scan.status: scanned` and exit 0.
    #[test]
    fn unreadable_target_mappings_are_a_hard_error_not_zero_modules() {
        for (reason, permission_guidance) in [
            ("Permission denied (os error 13)", true),
            ("reversed or overlapping /proc/<pid>/maps intervals", false),
        ] {
            let unreadable = || {
                Ok((
                    ScanOutcome::Scanned {
                        modules: Vec::new(),
                        skipped: vec![Skipped {
                            subject: "capture discovery".into(),
                            reason: format!(
                                "memory scan refused: initial mapping validation unavailable: {reason}"
                            ),
                        }],
                        scan_ms: 0,
                    },
                    (PinnedObjects::empty(), Vec::new()),
                ))
            };
            for json in [false, true] {
                let mut stdout = Vec::new();
                let result = emit_diagnosis(1379, json, &mut stdout, unreadable());
                assert!(
                    stdout.is_empty(),
                    "json={json}: {}",
                    String::from_utf8_lossy(&stdout)
                );
                let error = format!("{:#}", result.expect_err("an unreadable target must fail"));
                assert!(error.contains("/proc/1379/maps"), "{error}");
                assert!(error.contains(reason), "{error}");
                if permission_guidance {
                    assert!(
                        error.contains("sudo p11scope inspect --pid 1379"),
                        "{error}"
                    );
                } else {
                    assert!(!error.contains("sudo "), "{error}");
                }
                assert!(error.contains("unknown, not absent"), "{error}");
                assert!(!error.contains("0 PKCS#11 modules"), "{error}");
            }
        }
    }

    #[test]
    fn unreadable_process_namespace_is_a_hard_error_with_guidance() {
        let reason = "cannot identify process mount namespace: Permission denied (os error 13)";
        // A live pid: the seam simulates a namespace failure after the view
        // opened, while a pid with no live process takes the missing line.
        let pid = std::process::id();
        let sudo = format!("sudo p11scope inspect --pid {pid}");
        for json in [false, true] {
            let mut stdout = Vec::new();
            let error = run_with_view(
                pid,
                &[],
                &[],
                &HookRegistry::builtin(),
                json,
                &mut stdout,
                Err(reason.into()),
            )
            .expect_err("an unreadable namespace must fail")
            .to_string();
            assert!(stdout.is_empty(), "json={json}: {stdout:?}");
            assert!(error.contains(reason), "{error}");
            assert!(error.contains(&sudo), "{error}");
            assert!(error.contains("unknown, not absent"), "{error}");
            assert!(
                !error.contains("/maps"),
                "the namespace lookup failed: {error}"
            );
        }
    }

    /// The scan's refusal wording is what `inspect` keys on; if the scan
    /// ever renames it, this fails instead of silently reporting 0 modules.
    #[test]
    fn the_initial_maps_refusal_prefix_matches_the_scan() {
        let scan = crate::test_support::split_sources::read("src/discovery/scan.rs");
        assert!(
            scan.contains(&format!("\"{INITIAL_MAPS_REFUSAL}\"")),
            "src/discovery/scan.rs no longer emits {INITIAL_MAPS_REFUSAL:?}"
        );
    }

    /// A same-uid target whose `mem` is refused still has an inventory from
    /// maps: that stays a success (`status: unavailable`, exit 0).
    #[test]
    fn a_readable_inventory_without_memory_is_not_an_unreadable_target() {
        let outcome = ScanOutcome::Unavailable {
            reason: "ptrace",
            modules: Vec::new(),
            skipped: Vec::new(),
        };
        assert_eq!(unreadable_mappings(&outcome), None);
        let mut stdout = Vec::new();
        let code = emit_diagnosis(
            4242,
            true,
            &mut stdout,
            Ok((outcome, (PinnedObjects::empty(), Vec::new()))),
        )
        .unwrap();
        assert_eq!(code, 0);
    }

    /// The text contract is unchanged: same line, same exit code.
    #[test]
    fn soft_diagnosis_failure_without_json_keeps_the_text_line() {
        let mut stdout = Vec::new();
        let code = emit_diagnosis(
            4242,
            false,
            &mut stdout,
            Err("process generation changed while inspect was pinning".into()),
        )
        .unwrap();
        assert_eq!(code, 1);
        assert_eq!(
            String::from_utf8(stdout).unwrap(),
            "p11scope: cannot inspect pid 4242: process generation changed while inspect was \
             pinning\n"
        );
    }

    /// A writer that fails every write with a distinctive error, so a
    /// report-write failure is attributable to the writer, never the
    /// scan.
    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected report-write failure"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Exit-1 derivation: after a successful scan, a report-write
    /// failure exits 1 even though the target was read — the help
    /// line must name report writing beside target reading.
    #[test]
    fn successful_scan_with_failing_writer_fails_the_command() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let error = run_with_writer(
            child.id(),
            &[],
            &[],
            &HookRegistry::builtin(),
            true,
            &mut FailingWriter,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("injected report-write failure"),
            "the scan must succeed so the writer failure surfaces: {error:#}"
        );
    }

    /// Hard errors never reach the diagnosis renderer: a pid that names
    /// nothing fails before a single byte is written, so stdout stays
    /// empty and `main` reports the error on stderr instead.
    #[test]
    fn hard_errors_write_nothing_to_stdout() {
        let mut stdout = Vec::new();
        let error = run_with_writer(
            u32::MAX,
            &[],
            &[],
            &HookRegistry::builtin(),
            true,
            &mut stdout,
        )
        .unwrap_err();
        assert!(stdout.is_empty(), "hard errors must not touch stdout");
        assert!(!format!("{error:#}").is_empty());
    }

    /// The full success wiring through the writer with a stable real target.
    /// A pidfd fixes process generation, not mappings: parallel libtest threads
    /// can remap this process between reads of the streamed procfs maps file.
    #[test]
    fn successful_inspect_writes_a_parseable_success_document() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let mut stdout = Vec::new();
        let pid = child.id();
        let code =
            run_with_writer(pid, &[], &[], &HookRegistry::builtin(), true, &mut stdout).unwrap();
        assert_eq!(code, 0);
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["schema"], DOC_ID);
        assert_eq!(document["pid"], pid);
        assert!(
            document["scan"]["status"] == "scanned" || document["scan"]["status"] == "unavailable",
            "unexpected success status: {}",
            document["scan"]["status"]
        );
    }

    /// Mutation caught: reopening the PID for pinning, omitting the check between
    /// scan and pin, or rendering after the final check fails would mix generations.
    #[test]
    fn inspect_uses_one_generation_through_its_final_target_operation() {
        struct Lifecycle {
            checks: usize,
            events: Vec<&'static str>,
        }
        let mut changed_after_scan = Lifecycle {
            checks: 0,
            events: Vec::new(),
        };
        let result = scan_and_pin_retained_with(
            &mut changed_after_scan,
            |state| {
                state.checks += 1;
                state.checks < 2
            },
            |state| {
                state.events.push("scan");
                Ok(17)
            },
            |state, _| {
                state.events.push("pin");
                Ok(23)
            },
        );
        if result.is_ok() {
            changed_after_scan.events.push("render");
        }

        assert!(result.is_err(), "the post-scan mismatch must fail inspect");
        assert_eq!(changed_after_scan.events, ["scan"]);
        assert_eq!(
            changed_after_scan.checks, 2,
            "scan has a pre/post generation check"
        );

        let mut changed_after_pin = Lifecycle {
            checks: 0,
            events: Vec::new(),
        };
        let result = scan_and_pin_retained_with(
            &mut changed_after_pin,
            |state| {
                state.checks += 1;
                state.checks < 3
            },
            |state| {
                state.events.push("scan");
                Ok(17)
            },
            |state, _| {
                state.events.push("pin");
                Ok(23)
            },
        );
        if result.is_ok() {
            changed_after_pin.events.push("render");
        }
        assert!(result.is_err(), "the post-pin mismatch must fail inspect");
        assert_eq!(changed_after_pin.events, ["scan", "pin"]);
        assert_eq!(
            changed_after_pin.checks, 3,
            "pin has a final generation check before render"
        );
    }

    fn sample() -> ScanOutcome {
        ScanOutcome::Scanned {
            modules: vec![ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: crate::process::ProcessViewId(0),
                mount_namespace: crate::process::MountNamespaceId {
                    device: 1,
                    inode: 1,
                },
                key: key(11),
                path: "/usr/lib/softhsm/libsofthsm2.so".into(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
                exports: vec!["C_GetFunctionList".into(), "C_GetInterfaceList".into()],
                tables: vec![ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries: vec![ScannedEntry {
                        name: "C_Initialize",
                        object: key(11),
                        object_path: "/usr/lib/softhsm/libsofthsm2.so".into(),
                        file_offset: 0x1234,
                    }],
                    null_entries: vec!["C_GetFunctionStatus"],
                    unpinned: vec![],
                    address: 0x7f0000001000,
                    file_offset: Some(0),
                    live_return: false,
                    manifest_supported: false,
                    extension_impossible: false,
                }],
                interfaces: vec![ScannedInterface {
                    index: 0,
                    name_class: "exact_standard",
                    name_lossy: Some("PKCS 11".into()),
                    name_private: Some(b"PKCS 11".to_vec()),
                    flags: 0,
                    table: Some(0),
                }],
            }],
            skipped: vec![],
            scan_ms: 3,
        }
    }

    #[test]
    fn text_and_json_list_excluded_modules_and_unmatched_inputs() {
        let application = InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined);
        let excluded = vec![crate::render::ExcludedOut {
            path: "/opt/libp11-kit.so.0.4.8".into(),
            dev: 42,
            ino: 1001,
            processes: 2,
        }];
        let unmatched = vec!["nope.so".to_string()];
        let out = render_text_with_application(
            4242,
            &sample(),
            &PinnedObjects::empty(),
            &application,
            &excluded,
            &unmatched,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("Excluded by you (1 file):"), "{out}");
        assert!(
            out.contains("/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 2 processes mapped it)"),
            "{out}"
        );
        assert!(out.contains("Unmatched exclusions (1): nope.so"), "{out}");
        let value = render_json_with_application(
            4242,
            &sample(),
            &PinnedObjects::empty(),
            &application,
            &excluded,
            &unmatched,
        );
        assert_eq!(
            value["excluded_modules"][0]["path"],
            "/opt/libp11-kit.so.0.4.8"
        );
        assert_eq!(value["unmatched_excludes"][0], "nope.so");
    }

    #[test]
    fn text_names_the_module_version_counts_and_null_entries() {
        let out = render_text_with_verbosity(
            4242,
            &sample(),
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("pid 4242"), "{out}");
        assert!(out.contains("/usr/lib/softhsm/libsofthsm2.so"), "{out}");
        assert!(out.contains("2.40"), "{out}");
        assert!(out.contains("1 function (fully walked)"), "{out}");
        assert!(
            out.contains("C_GetFunctionStatus"),
            "NULL slots are evidence: {out}"
        );
        assert!(
            out.contains("PKCS 11"),
            "inspect may show interface names: {out}"
        );
    }

    /// Consecutive identical tables (a proxy's closure array) print once
    /// with their count; a different table between them breaks the run.
    #[test]
    fn text_collapses_consecutive_identical_tables() {
        let mut outcome = sample();
        let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
            unreachable!()
        };
        let base = modules[0].tables[0].clone();
        let mut other = base.clone();
        other.version = (3, 2);
        modules[0].tables = vec![
            base.clone(),
            base.clone(),
            base.clone(),
            other,
            base.clone(),
        ];
        modules[0].interfaces.clear();

        let out = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        let lines: Vec<&str> = out
            .lines()
            .filter(|line| line.trim_start().starts_with("table "))
            .collect();
        assert_eq!(
            lines,
            [
                "  table      2.40, 1 function (fully walked)  (NULL: C_GetFunctionStatus)  (x3 identical)",
                "  table      3.2, 1 function (fully walked)  (NULL: C_GetFunctionStatus)",
                "  table      2.40, 1 function (fully walked)  (NULL: C_GetFunctionStatus)",
            ],
            "{out}"
        );
    }

    #[test]
    fn text_escapes_interface_name_quotes_and_ascii_controls() {
        let mut outcome = sample();
        let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
            unreachable!()
        };
        modules[0].interfaces[0].name_lossy = Some("quote\"\\\n\r\t\u{1b}".into());

        let out = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains(r#""quote\"\\\n\r\t\u{1b}""#), "{out:?}");
        assert!(
            !out.contains("quote\"\\\n"),
            "raw controls reached text output: {out:?}"
        );
    }

    #[test]
    fn text_escapes_module_path_controls_while_json_preserves_them() {
        const HOSTILE: &str = "/opt/p\u{1b}[2Jevil\r.so";
        let mut outcome = sample();
        let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
            unreachable!()
        };
        modules[0].path = HOSTILE.into();

        let text = render_text(4242, &outcome, &PinnedObjects::empty());
        assert!(
            !text.contains('\u{1b}') && !text.contains('\r'),
            "raw controls reached text: {text:?}"
        );
        assert!(text.contains(r"\u{1b}[2Jevil\r"), "{text:?}");

        let json = render_json(4242, &outcome, &PinnedObjects::empty());
        assert_eq!(
            json["modules"][0]["path"], HOSTILE,
            "JSON keeps original bytes"
        );
        assert!(
            serde_json::to_string(&json).unwrap().contains(r"\u001b"),
            "serde escapes on the wire"
        );
    }

    #[test]
    fn an_unavailable_scan_still_lists_the_modules_and_says_why() {
        let outcome = ScanOutcome::Unavailable {
            reason: "ptrace",
            modules: vec![ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: crate::process::ProcessViewId(0),
                mount_namespace: crate::process::MountNamespaceId {
                    device: 1,
                    inode: 1,
                },
                key: key(11),
                path: "/usr/lib/softhsm/libsofthsm2.so".into(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
                exports: vec!["C_GetFunctionList".into()],
                tables: vec![],
                interfaces: vec![],
            }],
            skipped: vec![],
        };
        // Concise states the refused-scan cause once, in coverage; the
        // full paragraph stays verbose-only.
        let concise = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            concise.contains("libsofthsm2.so"),
            "modules are known without mem: {concise}"
        );
        assert!(
            concise.contains("cannot read process memory without root (sudo)"),
            "concise names the cause once: {concise}"
        );
        assert!(
            !concise.contains("table scan unavailable"),
            "concise keeps no paragraph: {concise}"
        );
        let verbose = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose.contains("ptrace"),
            "the reason must be named: {verbose}"
        );
        assert!(
            verbose.contains("CAP_SYS_PTRACE") || verbose.contains("ptrace_scope"),
            "say what would fix it: {verbose}"
        );
    }

    #[test]
    fn json_is_stable_and_carries_the_document_id() {
        let value = render_json(4242, &sample(), &PinnedObjects::empty());
        assert_eq!(value["schema"], "p11scope/inspect/v1");
        assert_eq!(value["pid"], 4242);
        assert_eq!(
            value["modules"][0]["path"],
            "/usr/lib/softhsm/libsofthsm2.so"
        );
        assert_eq!(value["modules"][0]["tables"][0]["version"], "2.40");
        assert_eq!(value["modules"][0]["tables"][0]["entries"], 1);
    }
    struct ImageStage {
        image: Option<crate::discovery::caller_registry::ExeIdentity>,
        start: Option<u64>,
        alive: bool,
    }
    impl ImageStage {
        fn new() -> Self {
            Self {
                image: Some(crate::discovery::caller_registry::ExeIdentity {
                    dev: 2,
                    ino: 3,
                    mtime_secs: 4,
                    mtime_nanos: 5,
                    path: Some("/opt/alpha/python3".into()),
                }),
                start: Some(101),
                alive: true,
            }
        }
    }
    impl InspectImageReader for ImageStage {
        fn exe_identity(&mut self) -> Option<crate::discovery::caller_registry::ExeIdentity> {
            self.image.clone()
        }
        fn start_time(&mut self) -> Option<u64> {
            self.start
        }
        fn still_same(&mut self) -> bool {
            self.alive
        }
    }
    fn staged_diagnosis(
        state: &mut ImageStage,
        before_scan: impl FnOnce(&mut ImageStage),
        during_pin: impl FnOnce(&mut ImageStage),
    ) -> (serde_json::Value, String) {
        let result = scan_and_pin_application_with(
            state,
            |state| state.alive,
            |state| {
                before_scan(state);
                Ok(sample())
            },
            |state, _| {
                during_pin(state);
                Ok((PinnedObjects::empty(), Vec::new()))
            },
        )
        .unwrap();
        let mut json = Vec::new();
        let mut text = Vec::new();
        let (outcome, pins, application) = result;
        assert_eq!(
            emit_application_diagnosis(
                4242,
                true,
                &mut json,
                Ok((
                    outcome.clone(),
                    (PinnedObjects::empty(), Vec::new()),
                    application.clone()
                )),
                &[],
                &[]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            emit_application_diagnosis(
                4242,
                false,
                &mut text,
                Ok((outcome, pins, application)),
                &[],
                &[]
            )
            .unwrap(),
            0
        );
        (
            serde_json::from_slice(&json).unwrap(),
            String::from_utf8(text).unwrap(),
        )
    }
    fn assert_changed(json: &serde_json::Value, text: &str) {
        assert!(json["application"].is_null());
        assert_eq!(json["application_status"], "changed");
        assert!(text.starts_with("Unknown executable (PID 4242)"), "{text}");
        assert!(!text.contains("/opt/alpha/python3"));
        assert_eq!(
            json["modules"][0]["path"],
            "/usr/lib/softhsm/libsofthsm2.so"
        );
        assert!(text.contains("libsofthsm2.so"));
    }

    // Mutations caught: sampling only after scan, finishing before provider pin,
    // ignoring live-pidfd exec, or discarding modules when naming is rejected.
    #[test]
    fn pid_inspect_exec_before_scan_with_live_pin_is_unknown() {
        let (json, text) = staged_diagnosis(
            &mut ImageStage::new(),
            |s| {
                s.image.as_mut().unwrap().path = Some("/opt/beta/java".into());
                s.image.as_mut().unwrap().ino = 88;
            },
            |_| {},
        );
        assert_changed(&json, &text);
    }
    #[test]
    fn pid_inspect_exec_during_pin_is_unknown() {
        let (json, text) = staged_diagnosis(
            &mut ImageStage::new(),
            |_| {},
            |s| {
                s.image.as_mut().unwrap().path = Some("/opt/beta/java".into());
                s.image.as_mut().unwrap().ino = 88;
            },
        );
        assert_changed(&json, &text);
    }
    #[test]
    fn pid_inspect_final_exe_unreadable_is_unknown() {
        let (json, text) = staged_diagnosis(&mut ImageStage::new(), |_| {}, |s| s.image = None);
        assert!(json["application"].is_null());
        assert_eq!(json["application_status"], "unavailable");
        assert!(text.starts_with("Unknown executable (PID 4242)"));
        assert_eq!(json["modules"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn pid_inspect_unchanged_executable_is_named() {
        let (json, text) = staged_diagnosis(&mut ImageStage::new(), |_| {}, |_| {});
        assert_eq!(json["application_status"], "observed");
        assert_eq!(json["application"]["path"], "/opt/alpha/python3");
        assert_eq!(json["application"]["start_time"], 101);
        assert!(text.starts_with("python3 (PID 4242)"), "{text}");
        assert!(text.contains("/opt/alpha/python3"));
    }
    #[test]
    fn inspect_mapping_is_not_usage() {
        let (json, text) = staged_diagnosis(&mut ImageStage::new(), |_| {}, |_| {});
        assert!(
            text.contains("activity was not captured by inspect"),
            "{text}"
        );
        assert!(json.get("calls").is_none());
        assert!(json["modules"][0].get("entries_observed").is_none());
        assert_eq!(json["modules"][0]["tables"][0]["entries"], 1);
    }
    #[test]
    fn pid_inspect_os_reader_names_the_owned_process() {
        // Parallel libtest threads can remap this test process while /proc
        // streams its maps. The stopped owned child has a stable image/maps.
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let mut bytes = Vec::new();
        run_with_writer(pid, &[], &[], &HookRegistry::builtin(), true, &mut bytes).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let expected = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(json["application_status"], "observed");
        assert_eq!(json["application"]["path"], expected);
        assert_eq!(
            json["application"]["start_time"],
            crate::process::process_start_time(pid).unwrap()
        );
    }

    #[test]
    fn pid_inspect_initial_exe_unreadable_is_never_repaired() {
        let mut state = ImageStage::new();
        state.image = None;
        let (json, text) =
            staged_diagnosis(&mut state, |s| s.image = ImageStage::new().image, |_| {});
        assert!(json["application"].is_null());
        assert_eq!(json["application_status"], "unavailable");
        assert!(text.starts_with("Unknown executable (PID 4242)"));
    }
    #[test]
    fn pid_inspect_unavailable_memory_preserves_named_mapping() {
        let mut state = ImageStage::new();
        let result = scan_and_pin_application_with(
            &mut state,
            |s| s.alive,
            |_| {
                Ok(ScanOutcome::Unavailable {
                    reason: "ptrace",
                    modules: sample().modules().to_vec(),
                    skipped: Vec::new(),
                })
            },
            |_, _| Ok((PinnedObjects::empty(), Vec::new())),
        );
        let mut bytes = Vec::new();
        assert_eq!(
            emit_application_diagnosis(4242, true, &mut bytes, result, &[], &[]).unwrap(),
            0
        );
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["scan"]["status"], "unavailable");
        assert_eq!(json["application_status"], "observed");
        assert_eq!(json["application"]["path"], "/opt/alpha/python3");
        assert_eq!(json["modules"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn pid_inspect_same_path_distinct_provider_inodes_remain_separate() {
        let mut state = ImageStage::new();
        let mut outcome = sample();
        if let ScanOutcome::Scanned { modules, .. } = &mut outcome {
            let mut second = modules[0].clone();
            second.key = key(22);
            modules.push(second);
        }
        let result = scan_and_pin_application_with(
            &mut state,
            |s| s.alive,
            |_| Ok(outcome),
            |_, _| Ok((PinnedObjects::empty(), Vec::new())),
        );
        let mut bytes = Vec::new();
        assert_eq!(
            emit_application_diagnosis(4242, true, &mut bytes, result, &[], &[]).unwrap(),
            0
        );
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["application_status"], "observed");
        assert_eq!(json["modules"].as_array().unwrap().len(), 2);
        assert_eq!(json["modules"][0]["inode"], 11);
        assert_eq!(json["modules"][1]["inode"], 22);
        assert_eq!(json["modules"][0]["path"], json["modules"][1]["path"]);
    }

    #[test]
    fn pid_inspect_final_mapping_failure_with_stable_exe_withholds_identity() {
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        for read_failure in [false, true] {
            let mut context = (
                ProcessViewImageReader::new(&view),
                CaptureWorkBudget::default(),
            );
            let (outcome, (pins, skips), application) = scan_and_pin_application_with(
                &mut context,
                |context| context.0.view().still_the_same(),
                |context| {
                    Ok(crate::discovery::scan::final_maps_refusal_for_test(
                        context.0.view(),
                        &mut context.1,
                        read_failure,
                    ))
                },
                |context, outcome| {
                    pin_scanned_view_objects(context.0.view(), outcome.modules(), &mut context.1)
                },
            )
            .unwrap();
            assert!(view.still_the_same());
            assert!(outcome.modules().is_empty());
            assert!(
                outcome
                    .skipped()
                    .iter()
                    .any(|gap| gap.reason.contains("final mapping validation unavailable"))
            );
            let mut json = Vec::new();
            let mut text = Vec::new();
            assert_eq!(
                emit_application_diagnosis(
                    view.pid(),
                    true,
                    &mut json,
                    Ok((
                        outcome.clone(),
                        (PinnedObjects::empty(), skips.clone()),
                        application.clone(),
                    )),
                    &[],
                    &[]
                )
                .unwrap(),
                0
            );
            assert_eq!(
                emit_application_diagnosis(
                    view.pid(),
                    false,
                    &mut text,
                    Ok((outcome, (pins, skips), application)),
                    &[],
                    &[]
                )
                .unwrap(),
                0
            );
            let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
            let text = String::from_utf8(text).unwrap();
            assert_eq!(json["application_status"], "not_examined");
            assert!(json["application"].is_null());
            assert!(text.starts_with(&format!("Unknown executable (PID {})", view.pid())));
            assert!(text.contains("final mapping validation unavailable"));
        }
    }

    #[test]
    fn pid_inspect_completed_empty_scans_retain_observed_identity() {
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        for outcome in [
            ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: Vec::new(),
                scan_ms: 0,
            },
            ScanOutcome::Unavailable {
                reason: "ptrace",
                modules: Vec::new(),
                skipped: Vec::new(),
            },
        ] {
            let mut context = (
                ProcessViewImageReader::new(&view),
                CaptureWorkBudget::default(),
            );
            let (_, _, application) = scan_and_pin_application_with(
                &mut context,
                |context| context.0.view().still_the_same(),
                |_| Ok(outcome),
                |context, outcome| {
                    pin_scanned_view_objects(context.0.view(), outcome.modules(), &mut context.1)
                },
            )
            .unwrap();
            let json = application_json(&application);
            assert_eq!(json["application_status"], "observed");
            assert_eq!(
                json["application"]["path"],
                crate::discovery::caller_registry::read_exe_identity(view.pid())
                    .unwrap()
                    .path
                    .unwrap()
            );
        }
    }

    /// CLI-1: concise pid-inspect keeps the header, one line per
    /// provider, folded skips, a coverage line and the `-v` hint.
    #[test]
    fn concise_pid_inspect_keeps_providers_coverage_and_hint() {
        let ScanOutcome::Scanned {
            modules, scan_ms, ..
        } = sample()
        else {
            panic!("sample is a completed scan");
        };
        let outcome = ScanOutcome::Scanned {
            modules,
            skipped: vec![
                Skipped {
                    subject: "object A".into(),
                    reason: "gone".into(),
                },
                Skipped {
                    subject: "object B".into(),
                    reason: "gone".into(),
                },
            ],
            scan_ms,
        };
        let out = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("1 provider file mapped"), "{out}");
        assert!(out.contains("/usr/lib/softhsm/libsofthsm2.so"), "{out}");
        assert!(out.contains("coverage: partial"), "{out}");
        assert!(!out.contains("identity   sha256"), "{out}");
        assert!(!out.contains("interface  ["), "{out}");
        assert!(!out.contains("skipped: object A"), "{out}");
        assert!(
            out.contains("skipped: 2 items could not be read - gone (--json lists each)"),
            "{out}"
        );
        assert!(out.contains(crate::cli::VERBOSE_HINT), "{out}");
    }

    /// CLI-1: pid-inspect skip groups use the singular for a count of
    /// one (two skips, two reasons, two "1 item" lines).
    #[test]
    fn concise_pid_inspect_skip_groups_use_singular_for_one() {
        let ScanOutcome::Scanned {
            modules, scan_ms, ..
        } = sample()
        else {
            panic!("sample is a completed scan");
        };
        let outcome = ScanOutcome::Scanned {
            modules,
            skipped: vec![
                Skipped {
                    subject: "object A".into(),
                    reason: "gone".into(),
                },
                Skipped {
                    subject: "object B".into(),
                    reason: "moved".into(),
                },
            ],
            scan_ms,
        };
        let out = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            out.contains("skipped: 1 item could not be read - gone (--json lists each)"),
            "{out}"
        );
        assert!(
            out.contains("skipped: 1 item could not be read - moved (--json lists each)"),
            "{out}"
        );
        assert!(!out.contains("1 items"), "{out}");
    }

    /// CLI-1: verbose pid-inspect keeps the full per-table listing.
    #[test]
    fn verbose_pid_inspect_keeps_full_per_table_detail() {
        let out = render_text_with_verbosity(
            4242,
            &sample(),
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("identity   sha256"), "{out}");
        assert!(out.contains("table      2.40"), "{out}");
        assert!(out.contains("interface  ["), "{out}");
        assert!(out.contains("coverage: complete"), "{out}");
        assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
    }

    /// CLI-1: quiet pid-inspect is the header and coverage only.
    #[test]
    fn quiet_pid_inspect_keeps_header_and_coverage_only() {
        let out = render_text_with_verbosity(
            4242,
            &sample(),
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Quiet,
        );
        assert!(out.contains("1 provider file mapped"), "{out}");
        assert!(out.contains("coverage: complete"), "{out}");
        assert!(!out.contains("/usr/lib/softhsm/libsofthsm2.so"), "{out}");
        assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
    }

    /// F6: concise and verbose agree on function counts (NULL slots are
    /// evidence, not functions, and `entries` already excludes them —
    /// see `ScannedTable` docs). Both report 1 function for the sample
    /// (1 entry + 1 NULL), with the NULL still annotated in verbose.
    #[test]
    fn pid_inspect_concise_and_verbose_agree_on_function_counts() {
        let outcome = sample();
        let concise = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        let verbose = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            concise.contains("1 function (1 table)"),
            "concise undercounts NULLs twice: {concise}"
        );
        assert!(!concise.contains("0 functions"), "{concise}");
        assert!(verbose.contains("1 function (fully walked)"), "{verbose}");
        assert!(
            verbose.contains("(NULL: C_GetFunctionStatus)"),
            "NULL annotation kept: {verbose}"
        );
    }

    /// Item 30: concise shows the executable path but not the image
    /// identity line; quiet shows neither; verbose shows both.
    #[test]
    fn concise_and_quiet_hide_image_identity_line() {
        let application = InspectApplicationResult::Observed(
            crate::inspect_identity::validated_for_test("/bin/tool", 47, 9134),
        );
        for (verbosity, want_exe, want_image) in [
            (crate::cli::TextVerbosity::Concise, true, false),
            (crate::cli::TextVerbosity::Quiet, false, false),
            (crate::cli::TextVerbosity::Verbose, true, true),
        ] {
            let out = render_text_with_application(
                4242,
                &sample(),
                &PinnedObjects::empty(),
                &application,
                &[],
                &[],
                verbosity,
            );
            assert_eq!(
                out.contains("executable  /bin/tool"),
                want_exe,
                "{verbosity:?}: {out}"
            );
            assert_eq!(
                out.contains("image       dev"),
                want_image,
                "{verbosity:?}: {out}"
            );
            assert_eq!(
                out.contains("start-time"),
                want_image,
                "{verbosity:?}: {out}"
            );
        }
    }

    /// Item 30: concise states an unreadable-memory cause once, in the
    /// coverage line; verbose keeps the paragraph, the mem skip and
    /// coverage.
    #[test]
    fn concise_unavailable_states_cause_once_in_coverage() {
        let outcome = ScanOutcome::Unavailable {
            reason: "ptrace",
            modules: vec![],
            skipped: vec![Skipped {
                subject: "/proc/4242/mem".into(),
                reason: "Permission denied (os error 13)".into(),
            }],
        };
        let concise = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            concise.contains(
                "coverage: partial - cannot read process memory without root (sudo); \
                 providers listed from its memory map only"
            ),
            "{concise}"
        );
        assert!(!concise.contains("table scan unavailable"), "{concise}");
        assert!(!concise.contains("skipped: /proc/4242/mem"), "{concise}");
        let verbose = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(verbose.contains("table scan unavailable"), "{verbose}");
        assert!(verbose.contains("skipped: /proc/4242/mem"), "{verbose}");
        assert!(verbose.contains("coverage: partial"), "{verbose}");
    }

    /// Item 30: a module with no walked tables reads as unscanned, not as
    /// having no functions.
    #[test]
    fn concise_module_without_tables_reads_unscanned() {
        let outcome = ScanOutcome::Unavailable {
            reason: "ptrace",
            modules: vec![ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: crate::process::ProcessViewId(0),
                mount_namespace: crate::process::MountNamespaceId {
                    device: 1,
                    inode: 1,
                },
                key: key(11),
                path: "/usr/lib/softhsm/libsofthsm2.so".into(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: None,
                exports: vec!["C_GetFunctionList".into()],
                tables: vec![],
                interfaces: vec![],
            }],
            skipped: vec![],
        };
        let concise = render_text_with_verbosity(
            4242,
            &outcome,
            &PinnedObjects::empty(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(!concise.contains("0 functions (0 tables)"), "{concise}");
        assert!(concise.contains("not deep-scanned"), "{concise}");
    }

    /// F6: a `known_prefix` walk (newer functions unknown) downgrades
    /// coverage to partial, even with no skips.
    #[test]
    fn pid_inspect_partial_walk_downgrades_coverage_to_partial() {
        let mut outcome = sample();
        let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
            panic!("sample is a completed scan");
        };
        modules[0].tables[0].walk = "known_prefix";
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ] {
            let out =
                render_text_with_verbosity(4242, &outcome, &PinnedObjects::empty(), verbosity);
            assert!(
                out.contains("coverage: partial"),
                "{verbosity:?} hides a partial walk: {out}"
            );
            assert!(
                out.contains("only partly walked"),
                "{verbosity:?} names no walk reason: {out}"
            );
            assert!(!out.contains("coverage: complete"), "{verbosity:?}: {out}");
        }
    }
}
