//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system/render.rs

use super::*;

pub(in crate::inspect_system) fn render_object(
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
pub(in crate::inspect_system) fn member_status_words(status: &str) -> &str {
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
