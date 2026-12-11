//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::*;

pub(super) const DOC_ID: &str = "p11scope/inspect-system/v1";

/// The controller ruling, carried on every admission verdict and on the
/// plan recap: the catalog reports admission computed WITHOUT manifest
/// input, so an object whose admission could differ with a manifest says
/// so plainly instead of reading as a capture promise.
pub(crate) const SCAN_ONLY_NOTE: &str =
    "scan-only admission: manifest corroboration was not consulted";
/// The same disclaimer in TEXT words: names below come from the files
/// themselves. JSON keeps [`SCAN_ONLY_NOTE`] verbatim.
pub(super) const TEXT_SCAN_ONLY_NOTE: &str =
    "scan only: names below come from the files themselves";
pub(crate) const COUNT_MANIFEST_NOTE: &str =
    "count admission includes explicit manifest targets validated against the mapped provider";

/// Renders the catalog as JSON. Document id:
/// `p11scope/inspect-system/v1`. The catalog records carry structure only
/// — identities, mappings, decoded tables, admission verdicts — and never
/// observed-call fields (pinned by `catalog_json_has_no_observed_call_fields`).
pub(super) fn render_json(catalog: &Catalog) -> serde_json::Value {
    let processes: Vec<serde_json::Value> = catalog
        .processes
        .iter()
        .map(|process| {
            let mut record = serde_json::json!({
                "pid": process.pid,
                "source": "proc-enumeration",
                "status": process.status.label(),
                "objects": process.objects,
            });
            let application = application_json(&process.application);
            record["application"] = application["application"].clone();
            record["application_status"] = application["application_status"].clone();
            if let Some(reason) = process.status.reason() {
                record["reason"] = serde_json::Value::String(reason.to_string());
            }
            record
        })
        .collect();
    let objects: Vec<serde_json::Value> = catalog.objects.iter().map(object_json).collect();
    let relationships: Vec<serde_json::Value> = catalog
        .relationships
        .iter()
        .map(|relationship| match relationship {
            Relationship::SamePath { path, members } => serde_json::json!({
                "kind": "same_path",
                "path": path,
                "members": members
                    .iter()
                    .map(|member| serde_json::json!({
                        "object": member.object,
                        "sha256": member.sha256,
                        "pids": member.pids,
                    }))
                    .collect::<Vec<_>>(),
            }),
            Relationship::Alias {
                object,
                sha256,
                paths,
                pids,
            } => serde_json::json!({
                "kind": "alias",
                "object": object,
                "sha256": sha256,
                "paths": paths,
                "pids": pids,
            }),
        })
        .collect();
    let gap_json = |gap: &PidGap| {
        serde_json::json!({
            "pid": gap.pid,
            "subject": gap.subject,
            "reason": gap.reason,
        })
    };
    let losses: serde_json::Map<String, serde_json::Value> = AttributionLoss::ALL
        .iter()
        .map(|loss| {
            (
                loss.label().to_string(),
                serde_json::Value::from(catalog.attribution_losses.get(loss).copied().unwrap_or(0)),
            )
        })
        .collect();
    let mut document = serde_json::json!({
        "schema": DOC_ID,
        "scope": "system",
        "scan": {
            "status": catalog.scan_status,
            "enumerated": catalog.enumerated,
            "limit": catalog.cap,
            "selected": catalog.selected,
            "deep_scanned": catalog.scanned,
            "maps_matched": catalog.maps_matched,
            "unexamined": catalog.unexamined,
            "unexamined_objects": catalog.unexamined_objects,
            "snapshots_unavailable": catalog.snapshots_unavailable,
            "attribution_losses": losses,
            "scan_ms": catalog.scan_ms,
        },
        "processes": processes,
        "objects": objects,
        "relationships": relationships,
        "admission": {
            "policy": "detailed",
            "scope": match catalog.admission_scope {
                AdmissionScope::Named => "named",
                AdmissionScope::Shared => "shared",
            },
            "scan_only": true,
            "note": SCAN_ONLY_NOTE,
            "uncorroborated_candidates": catalog.admission.uncorroborated_candidates,
            "module_ambiguous": catalog.admission.module_ambiguous,
            "admitted": catalog.admission.admitted,
            "partial": catalog.admission.partial,
            "refused": catalog.admission.refused,
            "unresolved": catalog.admission.unresolved,
        },
        "skipped": catalog.skipped.iter().map(gap_json).collect::<Vec<_>>(),
        "notes": catalog.notes.iter().map(gap_json).collect::<Vec<_>>(),
        // F3 (review): the same PID-numbering disclosure as capture evidence
        // and inventory; every PID here is read through /proc.
        "pid_namespace": crate::pidns::PidNamespaceEvidence::of(crate::pidns::numbering()),
    });
    if let Some(explanation) = &catalog.explanation {
        document["explanation"] = serde_json::Value::String(explanation.clone());
    }
    // Additive (v0.6.0): files skipped by `--exclude-module`, a declared
    // operator choice, never a loss. Omitted when empty.
    let (excluded_modules, unmatched_excludes) =
        crate::render::aggregate_excluded(&catalog.excluded, &catalog.exclude_inputs);
    if !excluded_modules.is_empty() {
        document["excluded_modules"] = serde_json::to_value(&excluded_modules).unwrap_or_default();
    }
    if !unmatched_excludes.is_empty() {
        document["unmatched_excludes"] =
            serde_json::to_value(&unmatched_excludes).unwrap_or_default();
    }
    document
}

pub(super) fn object_json(object: &CatalogObject) -> serde_json::Value {
    let observations: Vec<serde_json::Value> = object
        .observations
        .iter()
        .map(|observation| {
            let tables: Vec<serde_json::Value> = observation
                .tables
                .iter()
                .map(|table| {
                    serde_json::json!({
                        "version": format!("{}.{}", table.version.0, table.version.1),
                        "walk": table.walk,
                        "entries": table.entries.len(),
                        "null_entries": table.null_entries,
                        "unpinned": table
                            .unpinned
                            .iter()
                            .map(|skip| serde_json::json!({
                                "subject": skip.subject,
                                "reason": skip.reason,
                            }))
                            .collect::<Vec<_>>(),
                        "address": format!("{:#x}", table.address),
                    })
                })
                .collect();
            let interfaces: Vec<serde_json::Value> = observation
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
            serde_json::json!({
                "pid": observation.pid,
                "path": observation.path,
                "evidence": observation.evidence.label(),
                "exports": observation.exports,
                "tables": tables,
                "interfaces": interfaces,
            })
        })
        .collect();
    let mut admission = match &object.admission {
        AdmissionRecord::Admitted { class, endpoints } => serde_json::json!({
            "class": class,
            "endpoints": endpoints,
            "scan_only": true,
            "note": SCAN_ONLY_NOTE,
        }),
        AdmissionRecord::Partial {
            class,
            endpoints,
            reason,
        } => serde_json::json!({
            "class": class,
            "endpoints": endpoints,
            "reason": reason,
            "scan_only": true,
            "note": SCAN_ONLY_NOTE,
        }),
        AdmissionRecord::Refused { class, reason, .. } => serde_json::json!({
            "class": class,
            "reason": reason,
            "scan_only": true,
            "note": SCAN_ONLY_NOTE,
        }),
        AdmissionRecord::Unresolved { reasons } => serde_json::json!({
            "reasons": reasons,
        }),
    };
    admission["state"] = serde_json::Value::String(object.admission.state().to_string());
    let mut row = serde_json::json!({
        "path": object.path,
        "device": {
            "major": object.key.device.major,
            "minor": object.key.device.minor,
        },
        "inode": object.key.inode,
        "identity": {
            "sha256": object.sha256,
            "build_id": object.build_id,
            "identity_source": object.identity_source,
            "note": object.note,
        },
        "mappings": object
            .mappings
            .iter()
            .map(|(pid, view)| serde_json::json!({ "pid": pid, "view": view.map(|view| view.0) }))
            .collect::<Vec<_>>(),
        "observations": observations,
        "admission": admission,
    });
    // The finite copy-up marker travels only on the lower file's row;
    // ordinary rows keep their exact key set.
    if object.pre_copy_up {
        row["layer"] = serde_json::json!("pre_copy_up");
    }
    row
}

/// Renders the catalog as human-readable text: the same facts as the JSON
/// (identities, states, totals, gaps) in pid-inspect's layout. Plain
/// stdout; pager design is not this command's job.
/// Renders at the run-scoped verbosity; see [`render_text_with_verbosity`].
pub(super) fn render_text(catalog: &Catalog) -> String {
    render_text_with_verbosity(catalog, crate::cli::text_verbosity())
}

/// [`render_text`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps the header, one short block per provider,
/// folded skips, coverage and the `-v` hint; verbose is the full
/// per-table listing; quiet keeps the header and coverage only.
pub(super) fn render_text_with_verbosity(
    catalog: &Catalog,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    use crate::cli::TextVerbosity;
    let verbose = verbosity == TextVerbosity::Verbose;
    let mut out = String::new();
    let files = if catalog.objects.len() == 1 {
        "provider file"
    } else {
        "provider files"
    };
    // The scan split in words, counted from the same process table the
    // `processes:` line below summarizes — so "checked in detail" is one
    // count in both places. Memory-unreadable members are named
    // separately, never folded into the deep-scanned total.
    let checked = catalog
        .processes
        .iter()
        .filter(|process| matches!(process.status, MemberStatus::Scanned))
        .count();
    let matched = catalog
        .processes
        .iter()
        .filter(|process| matches!(process.status, MemberStatus::MapsMatched))
        .count();
    let mem_unreadable = catalog
        .processes
        .iter()
        .filter(|process| matches!(process.status, MemberStatus::MemoryUnavailable { .. }))
        .count();
    let found = catalog.processes.len();
    let detail = if matched == 0 && mem_unreadable == 0 && checked == found {
        format!("all {found} checked in detail")
    } else if mem_unreadable == 0 {
        format!("{checked} checked in detail, {matched} matched from maps, of {found} found")
    } else {
        format!(
            "{checked} checked in detail, {matched} matched from maps, {mem_unreadable} memory \
             unreadable, of {found} found"
        )
    };
    // The measured wall total sits beside the deep-scan sum when the
    // run entry stamped one; unmeasured catalogs keep today's header.
    let wall = catalog.wall_ms.map(|ms| {
        if ms < 1000 {
            format!("; total {ms} ms")
        } else {
            format!("; total {:.1} s", ms as f64 / 1000.0)
        }
    });
    let _ = writeln!(
        out,
        "system - {} {files} mapped in {} processes ({detail}; cap {}; deep scans {} ms{}; {})",
        catalog.objects.len(),
        catalog.processes.len(),
        catalog.cap,
        catalog.scan_ms,
        wall.as_deref().unwrap_or_default(),
        catalog.scan_status,
    );
    out.push_str(
        "Mapped provider files are scan evidence; activity was not captured by inspect.\n",
    );
    out.push('\n');
    if verbosity == TextVerbosity::Quiet {
        render_excluded(&mut out, catalog);
        if let Some(explanation) = &catalog.explanation {
            let _ = writeln!(out, "{explanation}");
        }
        render_coverage(&mut out, catalog);
        return out;
    }
    let processes: BTreeMap<u32, &ProcessRecord> = catalog
        .processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();
    for (index, object) in catalog.objects.iter().enumerate() {
        render_object(&mut out, index, object, &processes, verbosity);
        out.push('\n');
    }
    if verbose && !catalog.relationships.is_empty() {
        out.push_str("relationships:\n");
        for relationship in &catalog.relationships {
            match relationship {
                Relationship::SamePath { path, members } => {
                    let parts: Vec<String> = members
                        .iter()
                        .map(|member| {
                            let pids: Vec<String> =
                                member.pids.iter().map(|pid| pid.to_string()).collect();
                            format!(
                                "object[{}] sha256 {} (pid {})",
                                member.object,
                                member.sha256.as_deref().unwrap_or("-"),
                                pids.join(",")
                            )
                        })
                        .collect();
                    let _ = writeln!(
                        out,
                        "  same path {}: {}",
                        crate::render::escape_controls(path),
                        parts.join("; ")
                    );
                }
                Relationship::Alias {
                    object,
                    paths,
                    pids,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "  alias object[{object}] (pid {}): {}",
                        pids.iter()
                            .map(|pid| pid.to_string())
                            .collect::<Vec<_>>()
                            .join(","),
                        paths
                            .iter()
                            .map(|path| crate::render::escape_controls(path))
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                }
            }
        }
        out.push('\n');
    }
    render_process_summary(&mut out, catalog, verbosity);
    render_gaps(&mut out, "skipped", &catalog.skipped, verbose);
    render_gaps(&mut out, "notes", &catalog.notes, verbose);
    render_excluded(&mut out, catalog);
    if let Some(explanation) = &catalog.explanation {
        let _ = writeln!(out, "{explanation}");
    }
    render_coverage(&mut out, catalog);
    if verbosity == crate::cli::TextVerbosity::Concise {
        let _ = writeln!(out, "{}", crate::cli::VERBOSE_HINT);
    }
    out
}

/// One coverage status line: complete only when collection finished
/// and nothing was skipped.
pub(super) fn render_coverage(out: &mut String, catalog: &Catalog) {
    let mut parts: Vec<String> = Vec::new();
    if !catalog.skipped.is_empty() {
        parts.push(format!(
            "{} item{} skipped",
            catalog.skipped.len(),
            if catalog.skipped.len() == 1 { "" } else { "s" }
        ));
    }
    if catalog.scan_status != "complete" {
        parts.push("scan incomplete".to_string());
    }
    if parts.is_empty() {
        let _ = writeln!(out, "coverage: complete");
    } else {
        let _ = writeln!(
            out,
            "coverage: partial - {} (--json has every item)",
            parts.join("; ")
        );
    }
}

/// Whether a planner refusal is a probe-budget refusal: the module needs
/// more attach slots than remain. Concise folds these to one plain line;
/// verbose and JSON keep the full demand.
pub(super) fn is_capacity_refusal(reason: &str) -> bool {
    reason.contains("attach slots are available")
}

pub(super) fn render_object(
    out: &mut String,
    index: usize,
    object: &CatalogObject,
    processes: &BTreeMap<u32, &ProcessRecord>,
    verbosity: crate::cli::TextVerbosity,
) {
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    // Concise names the provider file like pid-inspect; the `object[N]`
    // index stays verbose-only for cross-references.
    if verbose {
        let _ = writeln!(
            out,
            "object[{index}]  {}{}",
            crate::render::escape_controls(&object.path),
            if object.pre_copy_up {
                " (file before copy-up)"
            } else {
                ""
            },
        );
    } else {
        let _ = writeln!(
            out,
            "module  {}",
            crate::render::escape_controls(&object.path)
        );
    }
    if verbose {
        let _ = writeln!(
            out,
            "  identity   sha256 {}  build-id {}  dev {}:{}  ino {}",
            object.sha256.as_deref().unwrap_or("-"),
            object.build_id.as_deref().unwrap_or("-"),
            object.key.device.major,
            object.key.device.minor,
            object.key.inode,
        );
    }
    let mappings: Vec<String> = object
        .mappings
        .iter()
        .map(|(pid, view)| {
            let unknown = InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined);
            let application = processes
                .get(pid)
                .map_or(&unknown, |process| &process.application);
            let label = application_label(application, *pid);
            match view {
                Some(view) if verbose => format!("{label} (view {})", view.0),
                // Concise names the process; the internal view id stays
                // verbose-only (JSON keeps every process).
                Some(_) => label,
                None => format!("{label} (maps match)"),
            }
        })
        .collect();
    if verbose || mappings.len() <= 3 {
        let _ = writeln!(out, "  mapped by  {}", mappings.join(", "));
    } else {
        let _ = writeln!(
            out,
            "  mapped by  {}, and {} more (--json lists every process)",
            mappings[..3].join(", "),
            mappings.len() - 3,
        );
    }
    match &object.admission {
        AdmissionRecord::Admitted { class, endpoints } => {
            // Inspect watches nothing: say what a capture aimed at this
            // file would watch. Concise has no per-table listing below,
            // so the scan-only note stays verbose-only. A zero-endpoint
            // record qualifies rather than predicts: an unscanned
            // module deep-scans on capture (admitting its real
            // functions), while a genuinely empty table admits nothing,
            // and this renderer cannot tell them apart.
            if *endpoints == 0 {
                if verbose {
                    let _ = writeln!(
                        out,
                        "  admission  0 functions admitted from this scan (class {class}; \
                         {TEXT_SCAN_ONLY_NOTE})"
                    );
                } else {
                    let _ = writeln!(out, "  admission  0 functions admitted from this scan");
                }
            } else {
                let noun = if *endpoints == 1 {
                    "function"
                } else {
                    "functions"
                };
                if verbose {
                    let _ = writeln!(
                        out,
                        "  admission  profile/run would watch {endpoints} {noun} (class {class}; \
                         {TEXT_SCAN_ONLY_NOTE})"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  admission  profile/run would watch {endpoints} {noun}"
                    );
                }
            }
        }
        AdmissionRecord::Partial { class, reason, .. } => {
            // The reason already carries the attached-vs-needed
            // counts; the line mirrors the refused shape.
            if verbose {
                let _ = writeln!(
                    out,
                    "  admission  partial ({class}): {} [{SCAN_ONLY_NOTE}]",
                    crate::render::escape_controls(reason),
                );
            } else {
                let _ = writeln!(
                    out,
                    "  admission  partial: {} [{SCAN_ONLY_NOTE}]",
                    crate::render::escape_controls(reason),
                );
            }
        }
        AdmissionRecord::Refused {
            class,
            reason,
            kind,
        } => {
            if *kind == crate::plan::RefusalKind::AwaitingPublication {
                // By-design refusal: the proxy alone admits nothing until
                // its providers publish. One plain line; verbose pairs
                // the machine class, JSON keeps the full planner reason.
                let proxy = if std::path::Path::new(&object.path)
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().contains("p11-kit"))
                {
                    "p11-kit proxy"
                } else {
                    "proxy closure array"
                };
                if verbose {
                    let _ = writeln!(
                        out,
                        "  admission  refused ({class}): {proxy} not attached by design; the providers \
                         it forwards to attach when they load (--json shows the full reason)"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  admission  refused (proxy): {proxy} not attached by design; the providers \
                         it forwards to attach when they load"
                    );
                }
            } else if verbose {
                let _ = writeln!(
                    out,
                    "  admission  refused ({class}): {} [{SCAN_ONLY_NOTE}]",
                    crate::render::escape_controls(reason),
                );
            } else if is_capacity_refusal(reason) {
                // A budget refusal names its demand in full under -v and
                // JSON; concise keeps the plain budget line with the fix.
                let _ = writeln!(
                    out,
                    "  admission  refused: too many functions for the remaining probe \
                     budget; name it with --module to capture it alone"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  admission  refused: {} [{SCAN_ONLY_NOTE}]",
                    crate::render::escape_controls(reason),
                );
            }
        }
        AdmissionRecord::Unresolved { reasons } => {
            for reason in reasons {
                let _ = writeln!(
                    out,
                    "  admission  undecided: {}",
                    crate::render::escape_controls(reason),
                );
            }
        }
    }
    if !verbose {
        // Concise stops here: identity, per-process observations and
        // interfaces are verbose-only.
        return;
    }
    for observation in &object.observations {
        if observation.evidence == ObservationEvidence::MapsMatch {
            let _ = writeln!(
                out,
                "  observed   pid {}: maps match at {} (not decoded)",
                observation.pid,
                crate::render::escape_controls(&observation.path),
            );
            continue;
        }
        let _ = writeln!(
            out,
            "  observed   pid {}: exports {}",
            observation.pid,
            if observation.exports.is_empty() {
                "-".to_string()
            } else {
                observation.exports.join(", ")
            },
        );
        let table_lines = observation.tables.iter().map(|table| {
            let count = table.entries.len();
            let nulls = if table.null_entries.is_empty() {
                String::new()
            } else {
                format!("  (NULL: {})", table.null_entries.join(", "))
            };
            let unpinned = if table.unpinned.is_empty() {
                String::new()
            } else {
                format!("  (unpinned: {})", table.unpinned.len())
            };
            format!(
                "    table      {}.{}, {}{nulls}{unpinned}",
                table.version.0,
                table.version.1,
                crate::inspect::table_walk_words(table.walk, count)
            )
        });
        crate::inspect::push_collapsed_lines(out, table_lines);
        for interface in &observation.interfaces {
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
                .and_then(|index| observation.tables.get(index))
                .map_or("-".to_string(), |table| {
                    format!("{}.{}", table.version.0, table.version.1)
                });
            let _ = writeln!(
                out,
                "    interface  [{}] \"{name}\"  flags {:#x}  -> table {target}",
                interface.index, interface.flags
            );
        }
    }
}

/// One member status in plain words (text only; JSON keeps the
/// label). Unknown labels pass through verbatim.
pub(super) fn member_status_words(status: &str) -> &str {
    match status {
        "scanned" => "checked in detail",
        "maps_matched" => "matched from maps",
        "exited" => "exited",
        "memory_unavailable" => "memory unreadable",
        "unreadable" => "unreadable",
        "not_selected" => "past the scan cap",
        other => other,
    }
}

pub(super) fn render_process_summary(
    out: &mut String,
    catalog: &Catalog,
    verbosity: crate::cli::TextVerbosity,
) {
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for process in &catalog.processes {
        *counts.entry(process.status.label()).or_default() += 1;
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(status, count)| {
            let plain = member_status_words(status);
            if verbose && plain != *status {
                format!("{count} {plain} ({status})")
            } else {
                format!("{count} {plain}")
            }
        })
        .collect();
    let _ = writeln!(out, "processes: {}", parts.join(", "));
    let mut unlisted = 0usize;
    let mut unlisted_scanned = 0usize;
    let mut unlisted_past_cap = 0usize;
    let mut unlisted_exited = 0usize;
    let with_gaps: BTreeSet<u32> = catalog
        .skipped
        .iter()
        .chain(catalog.notes.iter())
        .filter_map(|gap| gap.pid)
        .collect();
    for process in &catalog.processes {
        // Kernel threads and other processes with nothing to report are
        // counted below; listing each would bury the few that matter. A
        // process with an object, a reason or its own gap record
        // (skipped or note) is always listed in verbose text, so the
        // folded line may only claim no object was found or attributed,
        // never that a folded process maps none. Concise text folds
        // every process: the `processes:` line above carries the status
        // split, mapped-by previews name callers, and --json lists each.
        if process.objects.is_empty()
            && process.status.reason().is_none()
            && !with_gaps.contains(&process.pid)
            && matches!(
                process.status,
                MemberStatus::Scanned | MemberStatus::NotSelected { .. } | MemberStatus::Exited
            )
        {
            unlisted += 1;
            match process.status {
                MemberStatus::Scanned => unlisted_scanned += 1,
                MemberStatus::NotSelected { .. } => unlisted_past_cap += 1,
                MemberStatus::Exited => unlisted_exited += 1,
                _ => {}
            }
            continue;
        }
        if !verbose {
            unlisted += 1;
            continue;
        }
        let objects = process
            .objects
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "  {} - {}; objects [{}]",
            application_label(&process.application, process.pid),
            process.status.label(),
            objects,
        );
        if let Some(detail) = application_detail(&process.application) {
            out.push_str(&detail);
        }
        if let Some(reason) = process.status.reason() {
            let _ = writeln!(
                out,
                "  reason      {}",
                crate::render::escape_controls(reason)
            );
        }
    }
    if unlisted > 0 {
        if verbose {
            let _ = writeln!(
                out,
                "  {unlisted} other {} not listed: no PKCS#11 object found or attributed \
                 ({unlisted_scanned} checked in detail, {unlisted_past_cap} past the scan cap, \
                 {unlisted_exited} exited); --json lists every process",
                if unlisted == 1 {
                    "process is"
                } else {
                    "processes are"
                },
            );
        } else {
            let _ = writeln!(
                out,
                "  {unlisted} {} not listed individually; --json lists every process",
                if unlisted == 1 {
                    "process is"
                } else {
                    "processes are"
                },
            );
        }
    }
    render_admission_summary(out, catalog, verbose);
}

/// The admission totals in the JSON-aligned verdict terms
/// (admitted/partial/refused/unresolved), the
/// unconfirmed-function count with its ordinary-scan gloss, and the
/// scan-only disclaimer. Verbose pairs the machine counters.
pub(super) fn render_admission_summary(out: &mut String, catalog: &Catalog, verbose: bool) {
    let uncorroborated = catalog.admission.uncorroborated_candidates;
    let ambiguous = catalog.admission.module_ambiguous;
    let mut parts: Vec<String> = Vec::new();
    if uncorroborated > 0 || verbose {
        let mut part =
            format!("{uncorroborated} possible functions not yet confirmed from a second source");
        if verbose {
            part.push_str(" (uncorroborated_candidates)");
        } else {
            part.push_str("; this is normal for a scan");
        }
        parts.push(part);
    }
    if ambiguous > 0 || verbose {
        let mut part = format!("{ambiguous} functions claimed by two providers");
        if verbose {
            part.push_str(" (module_ambiguous)");
        }
        parts.push(part);
    }
    parts.push(TEXT_SCAN_ONLY_NOTE.to_string());
    let _ = writeln!(
        out,
        "admission: {} admitted, {} partial, {} refused, {} unresolved ({})",
        catalog.admission.admitted,
        catalog.admission.partial,
        catalog.admission.refused,
        catalog.admission.unresolved,
        parts.join("; "),
    );
}

/// Whether a skip reason is an unexamined-maps gap (`unexamined_maps_gap`):
/// per-pid shared-object counts that would split concise groups by number.
pub(super) fn is_unexamined_maps_reason(reason: &str) -> bool {
    reason.starts_with("maps ")
        && reason.contains("shared object")
        && reason.contains("no deep scan examined")
}

/// Skipped records and notes in text. Verbose lists every record —
/// the full per-gap detail `-v` promises. Concise folds member records
/// by reason — a lone record keeps its pid and subject, a repeated
/// reason folds to one counted line — then scope-level records print
/// verbatim (the split already deduped them). JSON keeps every record;
/// see `render_json`.
pub(super) fn render_gaps(out: &mut String, title: &str, gaps: &[PidGap], verbose: bool) {
    if verbose {
        for gap in gaps {
            match gap.pid {
                Some(pid) => {
                    let _ = writeln!(
                        out,
                        "{title}: pid {pid} {} - {}",
                        crate::render::escape_controls(&gap.subject),
                        crate::render::escape_controls(&gap.reason)
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "{title}: {} - {}",
                        crate::render::escape_controls(&gap.subject),
                        crate::render::escape_controls(&gap.reason)
                    );
                }
            }
        }
        return;
    }
    // Plain folds first: reasons with per-record numbers
    // (unexamined-maps counts) fold by kind with a process count,
    // instead of splitting one group per number.
    let mut plain_maps: Vec<&PidGap> = Vec::new();
    let mut rest: Vec<&PidGap> = Vec::new();
    for gap in gaps.iter().filter(|gap| gap.pid.is_some()) {
        if is_unexamined_maps_reason(&gap.reason) {
            plain_maps.push(gap);
        } else {
            rest.push(gap);
        }
    }
    if !plain_maps.is_empty() {
        let processes: BTreeSet<u32> = plain_maps.iter().filter_map(|gap| gap.pid).collect();
        let count = processes.len();
        let noun = if count == 1 { "process" } else { "processes" };
        let verb = if count == 1 { "maps" } else { "map" };
        let _ = writeln!(
            out,
            "{title}: {count} {noun} {verb} libraries that were not deep-scanned (may hide \
             providers) (--json lists each)",
        );
    }
    let mut by_reason: BTreeMap<&str, Vec<&PidGap>> = BTreeMap::new();
    for gap in rest {
        by_reason.entry(gap.reason.as_str()).or_default().push(gap);
    }
    for (reason, group) in &by_reason {
        if group.len() == 1 {
            let gap = group[0];
            let _ = writeln!(
                out,
                "{title}: pid {} {} - {}",
                gap.pid.expect("member gap carries its pid"),
                crate::render::escape_controls(&gap.subject),
                crate::render::escape_controls(&gap.reason),
            );
            continue;
        }
        let processes: BTreeSet<u32> = group.iter().filter_map(|gap| gap.pid).collect();
        let _ = writeln!(
            out,
            "{title} ({} gap{} in {} process{}): {} (--json lists each)",
            group.len(),
            if group.len() == 1 { "" } else { "s" },
            processes.len(),
            if processes.len() == 1 { "" } else { "es" },
            crate::render::escape_controls(reason),
        );
    }
    for gap in gaps.iter().filter(|gap| gap.pid.is_none()) {
        let _ = writeln!(
            out,
            "{title}: {} - {}",
            crate::render::escape_controls(&gap.subject),
            crate::render::escape_controls(&gap.reason)
        );
    }
}

/// Files skipped by `--exclude-module`, never silent: each with its path,
/// identity, and mapping process count, plus any inputs that matched
/// nothing. Same wording as `inspect --pid` and inventory.
pub(super) fn render_excluded(out: &mut String, catalog: &Catalog) {
    let (excluded, unmatched) =
        crate::render::aggregate_excluded(&catalog.excluded, &catalog.exclude_inputs);
    if !excluded.is_empty() {
        if excluded.len() == 1 {
            let _ = writeln!(out, "Excluded by you (1 file):");
        } else {
            let _ = writeln!(out, "Excluded by you ({} files):", excluded.len());
        }
        for item in &excluded {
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
}
