//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/doctor.rs

use super::*;
use crate::process::Life;
use scopekit_procfs::cgroup::{cgroup_v2_path, read_cgroup_path};
use scopekit_procfs::maps_read::{MapsReadError, read_maps_file};

pub(super) fn assess_target_readability(pid: u32) -> Result<usize, &'static str> {
    use scopekit_procfs::maps::{MapIndex, MappedPath, ObjectKey, Resolved};

    let view = crate::process::ProcessView::open(crate::process::ProcessViewId::ALONE, pid)
        .map_err(|_| "generation unavailable")?;
    let root = format!("/proc/{pid}/root");
    // Whether it ended or could not be told are two different answers.
    let lost = || match view.life() {
        Life::Ended(_) => "the process ended during the check",
        _ => "could not tell whether the process had ended during the check",
    };
    let maps_opened = view
        .run_while_same(|| read_maps_file(format!("/proc/{pid}/maps")))
        .map_err(|_| lost())
        .and_then(|result| {
            result.map_err(|error| match error {
                MapsReadError::Malformed(_) => "maps invalid",
                _ => "maps unavailable",
            })
        });
    let entries = maps_opened.as_ref().map_err(|reason| *reason)?;
    let index = MapIndex::new(entries).map_err(|_| "maps invalid")?;
    let mem_opened = view
        .run_while_same(|| std::fs::File::open(format!("/proc/{pid}/mem")))
        .map_err(|_| lost())
        .and_then(|result| result.map_err(|_| "mem unavailable"));
    let _mem = mem_opened.as_ref().map_err(|reason| *reason)?;
    let root_opened = view
        .run_while_same(|| std::fs::File::open(&root))
        .map_err(|_| lost())
        .and_then(|result| result.map_err(|_| "root unavailable"));
    let _root = root_opened.as_ref().map_err(|reason| *reason)?;

    let mut executable_objects = BTreeMap::<ObjectKey, PathBuf>::new();
    for entry in index
        .entries()
        .iter()
        .filter(|entry| entry.permissions[2] == b'x' && entry.inode != 0)
    {
        match index.resolve(entry.start) {
            Resolved::File {
                path: MappedPath::Usable(path),
                device,
                inode,
                ..
            } => {
                executable_objects
                    .entry(ObjectKey { device, inode })
                    .or_insert(path);
            }
            Resolved::File { .. } | Resolved::Anonymous | Resolved::Unmapped => {
                return Err("executable identity unavailable");
            }
        }
    }

    let hooks = crate::discovery::hooks::HookRegistry::builtin();
    let wanted = hooks.names();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let provider_identities_opened = (|| {
        let mut providers = 0usize;
        for (expected, path) in executable_objects {
            let target_path = Path::new(&root).join(
                path.strip_prefix("/")
                    .map_err(|_| "executable identity unavailable")?,
            );
            let (file, actual) =
                crate::discovery::identity::open_view_object(&view, &target_path, &mut budget)
                    .map_err(|_| "executable identity unavailable")?;
            // On pre-6.8 kernels an overlayfs fd and its mappings legitimately
            // carry different keys (overlay vs backing device); the
            // self-mapping probe asks the kernel how it renders this exact fd
            // before refusing.
            if !crate::discovery::identity::opened_file_matches_maps(
                &file,
                actual,
                expected,
                &mut budget,
                &scopekit_identity::file::probe::KernelSelfMappingProbe,
            ) {
                return Err("executable identity mismatch");
            }
            // Found exports are hash-resolved positives, and a miss
            // cleared only over agreeing views. `read_export_facts`
            // proves small files whole and large files from ranged
            // tables in bounded passes, so `Ok` is always a complete
            // proof: empty skips a non-provider, non-empty counts one.
            // Only `Err` is unreadable (doubt) — a large provider is
            // never refused for its size.
            // The open's one meter is charged to the pass on every arm.
            // The charge's refusal is left to the budget's latch: this
            // proof is already complete, and the latched stop refuses the
            // next object's open, which ends the check as unavailable.
            let (result, _) = scopekit_elf::ProofMeter::run(&mut budget, |m| {
                scopekit_elf::read_export_facts(&file, &wanted, m)
            });
            let (_, exports, charged) = result.map_err(|_| "executable identity unreadable")?;
            budget.record_io(usize::try_from(charged).unwrap_or(usize::MAX));
            if !exports.is_empty() {
                providers += 1;
            }
        }
        Ok(providers)
    })();
    let providers = *provider_identities_opened
        .as_ref()
        .map_err(|reason| *reason)?;
    let generation_stable = view.still_the_same().then_some(()).ok_or_else(lost);
    if !target_readability_proven([
        generation_stable.as_ref().map(|_| ()).map_err(|_| ()),
        maps_opened.as_ref().map(|_| ()).map_err(|_| ()),
        mem_opened.as_ref().map(|_| ()).map_err(|_| ()),
        root_opened.as_ref().map(|_| ()).map_err(|_| ()),
        provider_identities_opened
            .as_ref()
            .map(|_| ())
            .map_err(|_| ()),
    ]) {
        return Err(lost());
    }
    Ok(providers)
}

pub(super) fn target_readability_check(pid: u32) -> Check {
    let status = match assess_target_readability(pid) {
        Ok(providers) => Status::Ok(format!(
            "stable generation; maps/mem/root and {providers} provider identities opened"
        )),
        Err(reason) => Status::Fail(reason.to_string()),
    };
    Check {
        name: "target readability".to_string(),
        status,
    }
}

pub(super) fn short_errno(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EACCES) => "EACCES".to_string(),
        Some(libc::EPERM) => "EPERM".to_string(),
        Some(libc::ESRCH) => "ESRCH".to_string(),
        Some(libc::ENOENT) => "ENOENT".to_string(),
        _ => error.to_string(),
    }
}

pub(super) fn proc_maps_check(pid: u32) -> Check {
    let name = format!("/proc/{pid}/maps");
    let status = match std::fs::File::open(&name) {
        Ok(_) => Status::Ok(String::new()),
        Err(e) => Status::Fail(format!(
            "{} - module discovery unavailable for this target",
            short_errno(&e)
        )),
    };
    Check { name, status }
}

pub(super) fn proc_mem_check(pid: u32) -> Check {
    let name = format!("/proc/{pid}/mem");
    let status = match std::fs::File::open(&name) {
        Ok(_) => Status::Ok(String::new()),
        Err(e) => Status::Fail(format!(
            "{} - memory scan unavailable for this target",
            short_errno(&e)
        )),
    };
    Check { name, status }
}

/// Unified hierarchy ⟺ the root `cgroup.controllers` file exists (a v2
/// mount) and our own `/proc/self/cgroup` carries the unified `0::/` entry.
/// BPF cgroup attach is v2-only at the kernel level, so anything else fails
/// loudly here instead of surfacing a raw attach error later.
pub(super) fn unified_hierarchy(controllers: &Path, self_cgroup: &Path) -> bool {
    let controllers_present = std::fs::metadata(controllers).is_ok_and(|meta| meta.is_file());
    let self_unified = read_cgroup_path(self_cgroup)
        .is_ok_and(|text| cgroup_v2_path(&text).is_some_and(|path| path.starts_with('/')));
    controllers_present && self_unified
}

pub(super) fn cgroup_version_check_at(controllers: &Path, self_cgroup: &Path) -> Check {
    let status = if unified_hierarchy(controllers, self_cgroup) {
        Status::Ok("unified (cgroup v2)".to_string())
    } else {
        Status::Fail(
            "cgroup v2 required: no unified hierarchy (need \
             /sys/fs/cgroup/cgroup.controllers and a 0::/ self entry)"
                .to_string(),
        )
    };
    Check {
        name: "cgroup version".to_string(),
        status,
    }
}

pub(super) fn cgroup_check(cgroup: &Path) -> Check {
    if !unified_hierarchy(
        Path::new("/sys/fs/cgroup/cgroup.controllers"),
        Path::new("/proc/self/cgroup"),
    ) {
        return Check {
            name: "cgroup path".to_string(),
            status: Status::Fail(
                "cgroup v2 required: no unified hierarchy for --cgroup attach".to_string(),
            ),
        };
    }
    // The same acceptance rule a capture applies (M-3), so doctor and
    // capture never disagree about a `--cgroup` path.
    if let Err(error) = crate::scope::capture_cgroup(cgroup) {
        return Check {
            name: "cgroup path".to_string(),
            status: Status::Fail(format!("{error:#}")),
        };
    }
    let status = match std::fs::metadata(cgroup) {
        Ok(meta) if meta.is_dir() => {
            let procs = cgroup.join("cgroup.procs");
            match std::fs::metadata(&procs) {
                Ok(_) => Status::Ok(String::new()),
                Err(e) => Status::Fail(format!("{}: {e}", procs.display())),
            }
        }
        Ok(_) => Status::Fail(format!("{}: not a directory", cgroup.display())),
        Err(e) => Status::Fail(format!("{}: {e}", cgroup.display())),
    };
    Check {
        name: "cgroup path".to_string(),
        status,
    }
}
