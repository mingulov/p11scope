//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/doctor.rs

use super::*;
use scopekit_procfs::maps_read::read_maps_bytes;

/// The executable a `--pid` target offers for the loader rows. The rows
/// are per-target checks: without `--pid` there is no target to assess
/// and they read not applicable (see [`live_discovery_checks`]), never
/// a warning about the observer's own (possibly static) binary.
pub(super) fn loader_sample_exes(pid: u32) -> Vec<String> {
    vec![format!("/proc/{pid}/exe")]
}

/// The loader facts behind a sample list: the first sample that offers
/// one. No sample is an unbound loader, as before.
pub(super) fn loader_facts_from(samples: &[String]) -> (bool, bool, bool) {
    samples
        .iter()
        .find_map(|sample| loader_sample_at(sample))
        .unwrap_or((false, false, false))
}

/// One loader sample: the `(bound, hook, state)` triple for the
/// executable at `exe`, or `None` when it offers no loader to assess
/// (unreadable, unparseable, statically linked with no `PT_INTERP`,
/// or a prefix proof that cannot show one). A dynamic executable
/// whose loader cannot be bound is `Some` of the negative
/// classification, never `None` — and a loader miss under a partial
/// proof is doubt (unbound), never absence.
pub(super) fn loader_sample_at(exe: &str) -> Option<(bool, bool, bool)> {
    let unbound = (false, false, false);
    let Ok(file) = std::fs::File::open(exe) else {
        return None;
    };
    // The flag is irrelevant here: a miss and a doubt both offer no
    // sample, so both collapse to `None` exactly as before.
    // Prefix-only is safe for this sampler: only the interpreter
    // (program headers, always inside the prefix) is read from the
    // target snapshot, while the loader itself (ld.so) is small and
    // takes the whole arm. A huge target whose prefix will not parse
    // yields no sample — honest, never a negative.
    // No pass budget here: each open's own meter bounds its proof.
    let read = |file: &std::fs::File| {
        scopekit_elf::ProofMeter::tallied(|m| scopekit_elf::ElfSnapshot::read_bounded(file, m)).0
    };
    let Ok((snapshot, _)) = read(&file) else {
        return None;
    };
    let interpreter = snapshot.interpreter()?;
    let interpreter = PathBuf::from(std::ffi::OsString::from(
        String::from_utf8_lossy(interpreter).into_owned(),
    ));
    let Ok(loader) = std::fs::File::open(&interpreter) else {
        return Some(unbound);
    };
    let Ok((loader, loader_authoritative)) = read(&loader) else {
        return Some(unbound);
    };
    // A found symbol is a sound positive from real bytes; a miss or
    // a parse failure under whole bytes keeps the legacy negative
    // classification, while the same under a partial proof is doubt.
    let hook = match loader.defined_symbol("_dl_debug_state") {
        Ok(Some(hook)) => loader.is_executable_offset(hook.file_offset),
        Ok(None) if loader_authoritative => false,
        Err(_) if loader_authoritative => false,
        _ => return Some(unbound),
    };
    let state_bytes = match loader.abi() {
        scopekit_elf::ElfAbi::Lp64 => 28,
        scopekit_elf::ElfAbi::Ilp32 => 16,
    };
    let state = match loader.defined_symbol_virtual_address("_r_debug", state_bytes) {
        Ok(Some(_)) => true,
        Ok(None) if loader_authoritative => false,
        Err(_) if loader_authoritative => false,
        _ => return Some(unbound),
    };
    Some((true, hook, state))
}

/// The eight finite live-discovery classifications of design §10.1. Each
/// detail is exactly one word from its frozen vocabulary, never the identity
/// or the proof behind it. The three loader rows are per-target checks:
/// without `--pid` they read not applicable (like the other target rows),
/// never a warning.
pub(super) fn live_discovery_checks(pid: Option<u32>, capture_lane: bool) -> Vec<Check> {
    let target = pid.map(loader_facts);
    let finite = |ok: bool, yes: &str, no: &str| {
        if ok {
            Status::Ok(yes.to_string())
        } else {
            // A degraded live lane is a warning: it makes complete timing
            // unavailable without making every capture lane fatal (§10.1).
            Status::Warn(no.to_string())
        }
    };
    let per_target = |yes: &str, no: &str, ok: bool| match target {
        Some(_) if ok => Status::Ok(yes.to_string()),
        Some(_) => Status::Warn(no.to_string()),
        None => Status::NotApplicable("no --pid".to_string()),
    };
    let (bound, hook, state) = target.unwrap_or((false, false, false));
    // The compiled-in timing catalog is exactly empty (D3 amendment §3),
    // so no context can reach `qualified_pre_constructor`/
    // `known_pre_relocation`: both timing rows read as build limits.
    let timing = || Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into());
    vec![
        Check {
            name: "target loader build".into(),
            status: per_target("bound", "unbound", bound),
        },
        Check {
            name: "debug-state hook".into(),
            status: per_target("available", "unavailable", hook),
        },
        Check {
            name: "loader timing (initial_set)".into(),
            status: timing(),
        },
        Check {
            name: "loader timing (dlopen)".into(),
            status: timing(),
        },
        Check {
            name: "loader-state live read".into(),
            status: per_target("available", "unavailable", state),
        },
        Check {
            // Bounded `bpf_probe_read_user` in the current task: it needs the
            // same program load the capture lane needs, and nothing more.
            name: "live export reads".into(),
            status: finite(capture_lane, "available", "unavailable"),
        },
        Check {
            // Never eligible while the catalog is empty: attach-first closure
            // cannot prove the observed event was the first relevant one.
            name: "run initial-set capture".into(),
            status: Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into()),
        },
        Check {
            name: "pause".into(),
            status: Status::Ok(format!(
                "auto default; never|always explicit; {} arm here",
                if capture_lane { "can" } else { "cannot" }
            )),
        },
    ]
}

pub(super) fn own_libc_path() -> Result<PathBuf, String> {
    let bytes = read_maps_bytes("/proc/self/maps").map_err(|e| format!("/proc/self/maps: {e}"))?;
    libc_path_in_maps(&bytes)
        .ok_or_else(|| "no executable libc.so mapping in /proc/self/maps".to_string())
}

/// The executable `libc.so` mapping in one maps snapshot, if the observer
/// maps libc at all. A statically linked observer maps none — that is a
/// build fact, not a failure, and the self-probe falls back to the entry
/// point below instead of reporting it as one.
pub(super) fn libc_path_in_maps(bytes: &[u8]) -> Option<PathBuf> {
    let entries = scopekit_procfs::maps::parse_maps(bytes).ok()?;
    entries.into_iter().find_map(|entry| {
        if entry.permissions[2] != b'x' {
            return None;
        }
        let raw = entry.raw_path?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        text.contains("libc.so").then(|| PathBuf::from(text))
    })
}

/// Where the self-probe attaches: the observer's own libc (dynamic builds)
/// at `getpid`, else an offset in its own text through the self-exe link
/// (static builds, which map no libc). Either site only proves attach
/// works — the probe is dropped immediately without ever firing.
/// Where p11scope runs in a container, that file may be one that this kernel
/// cannot take a hook off safely; then it is a function in memory.
pub(crate) fn self_probe_anchor() -> Result<(PathBuf, u64)> {
    crate::attach::host_btf::tell_whether_links_keep_their_file();
    let (path, offset) = own_file_anchor()?;
    let own_code = scopekit_uprobe_multi::OwnCode::instead_of(&path)
        .with_context(|| format!("looking at {}", path.display()))?;
    Ok(own_code.map_or((path, offset), |code| (code.path(), 0)))
}

fn own_file_anchor() -> Result<(PathBuf, u64)> {
    if let Ok(libc) = own_libc_path() {
        let file =
            std::fs::File::open(&libc).with_context(|| format!("open {}", libc.display()))?;
        // A found offset is a sound translation from validated
        // headers; a miss under a partial proof is unproven, never
        // "not exported". Prefix-only is safe here: the target is the
        // observer's own small libc (whole arm), and the unproven arm
        // below stays as loud doubt for any larger future shape.
        // One own-libc open, no pass budget: the meter's spend is tallied.
        let (offset, authoritative) = scopekit_elf::ProofMeter::tallied(|m| {
            scopekit_elf::symbol_file_offset_bounded(&file, "getpid", m)
        })
        .0
        .map_err(anyhow::Error::msg)?;
        match (offset, authoritative) {
            (Some(offset), _) => return Ok((libc, offset)),
            (None, true) => {
                return Err(anyhow::anyhow!("getpid not exported by {}", libc.display()));
            }
            (None, false) => {
                return Err(anyhow::anyhow!(
                    "getpid unproven in {} (prefix proof only)",
                    libc.display()
                ));
            }
        }
    }
    let maps = read_maps_bytes("/proc/self/maps").context("/proc/self/maps")?;
    static_probe_anchor(&maps, self_probe_anchor as *const () as usize as u64)
}

/// The static-build fallback behind [`self_probe_anchor`]: an executable
/// offset in the observer's own text, since no libc is mapped. `maps` is
/// this process's `/proc/self/maps` snapshot and `address` an address in
/// its own executable text. No path check is done: callers must not pass
/// foreign addresses. The offset comes from the mappings, opening
/// no file: the installed binary may be execute-only (751/711), when even
/// `/proc/self/exe` opens EACCES without CAP_DAC_READ_SEARCH. The kernel
/// resolves the magic link at attach time, as the pid-filter probe
/// already relies on.
pub(super) fn static_probe_anchor(maps: &[u8], address: u64) -> Result<(PathBuf, u64)> {
    let entries =
        scopekit_procfs::maps::parse_maps(maps).map_err(|error| anyhow::anyhow!(error))?;
    let offset = entries
        .into_iter()
        .find_map(|entry| {
            (entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&address))
                .then(|| entry.file_offset + (address - entry.start))
        })
        .ok_or_else(|| anyhow::anyhow!("no executable mapping contains the self-probe anchor"))?;
    Ok((PathBuf::from("/proc/self/exe"), offset))
}

/// Pure seam for the five independent facts behind `R`. Capability bits and
/// path spellings are intentionally absent: every fact is an observed target
/// operation against one retained process generation.
pub fn target_readability_proven<E>(
    operations: impl IntoIterator<Item = std::result::Result<(), E>>,
) -> bool {
    operations.into_iter().all(|result| result.is_ok())
}
