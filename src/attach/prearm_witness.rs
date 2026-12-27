//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Pre-arm mapping-instant witness (WU-13 P-C phase 2): short-lived startup
//! object proving no scope member had the pinned provider mapped between
//! scope start and attach-complete.

pub(crate) use self::btf_protos::*;
pub(crate) use self::finalize::*;
pub(crate) use self::live_backend::*;
pub(crate) use self::startup::*;

mod btf_protos;
mod finalize;
mod live_backend;
mod startup;
pub(crate) static WITNESS_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-prearm-witness"));

pub(crate) const PROGRAM_UNMAP: &str = "p11_pw_unmap";
pub(crate) const PROGRAM_DEPART_EXIT: &str = "p11_pw_depart_exit";
pub(crate) const PROGRAM_DEPART_EXEC: &str = "p11_pw_depart_exec";
pub(crate) const PROGRAM_DEPART: &str = "p11_pw_depart";
pub(crate) const PROGRAM_TORN: &str = "p11_pw_torn";
pub(crate) const PROGRAM_MIGRATE: &str = "p11_pw_migrate";
pub(crate) const PROGRAM_WALK: &str = "p11_pw_walk";

/// ABI mirrors of `crates/ebpf/native/prearm_witness.h`. Sizes are pinned by
/// the object-shape test below; change both together.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwCfg {
    pub active: u32,
    pub scope_kind: u32,
    pub target_tgid: u32,
    pub calib_tid: u32,
    pub cgroup_id: u64,
    pub calib_index: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwWatchedKey {
    pub s_dev: u64,
    pub i_ino: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwCalibSlot {
    pub hits: u64,
    pub s_dev: u64,
    pub i_ino: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PwState {
    pub busy: u64,
    pub seq: u64,
    pub latch_slots: u64,
    pub torn_slots: u64,
    pub found_slots: u64,
    pub migrations: u64,
    pub pending_in: u64,
    pub pending_out: u64,
    pub faults: u64,
    pub stuck: u64,
    pub walk_end: u64,
    pub walk_runs: u64,
    pub walk_vmas: u64,
}

const _: () = assert!(size_of::<PwCfg>() == 32);
const _: () = assert!(size_of::<PwWatchedKey>() == 16);
const _: () = assert!(size_of::<PwCalibSlot>() == 24);
const _: () = assert!(size_of::<PwState>() == 104);

// SAFETY: repr(C) with only integer fields; all bit patterns valid.
unsafe impl aya::Pod for PwCfg {}
unsafe impl aya::Pod for PwWatchedKey {}
unsafe impl aya::Pod for PwCalibSlot {}
unsafe impl aya::Pod for PwState {}

/// Load error for the witness object.
#[derive(Debug)]
pub(crate) enum LoadError {
    /// A required program is missing from the object.
    MissingProgram(&'static str),
    /// aya failed to load (includes unparseable bytes).
    Aya(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::MissingProgram(name) => write!(f, "witness program missing: {name}"),
            LoadError::Aya(detail) => write!(f, "witness load failed: {detail}"),
        }
    }
}

impl std::error::Error for LoadError {}

/// A loaded witness object with verified programs. The departure family
/// (exit/exec pair vs single) is resolved by the caller (P2-3); this loader
/// verifies the five family-independent programs plus whichever depart
/// programs the caller names.
pub(crate) struct StrictWitness {
    pub ebpf: crate::bpf_maps::Ebpf,
}

/// Programs to verify at load: the family-independent set plus the
/// caller's departure programs. The migrate program loads only for
/// `--cgroup` (spec §4.4).
pub(crate) fn witness_load_names(
    depart_programs: &[&'static str],
    need_migrate: bool,
) -> Vec<&'static str> {
    let mut names = vec![PROGRAM_UNMAP, PROGRAM_TORN, PROGRAM_WALK];
    if need_migrate {
        names.push(PROGRAM_MIGRATE);
    }
    names.extend(depart_programs.iter().copied());
    names
}

/// Strict load: maps plus the named programs, with CO-RE relocated against
/// readable `btf`. Every named program must verify; a missing target fails
/// here (no silent skip).
pub(crate) fn load_witness_programs(
    btf: &aya::Btf,
    depart_programs: &[&'static str],
    need_migrate: bool,
) -> Result<StrictWitness, LoadError> {
    let mut loader = aya::EbpfLoader::new();
    loader.btf(Some(btf));
    let mut ebpf = crate::bpf_maps::Ebpf::load(&mut loader, WITNESS_OBJECT)
        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
    for name in witness_load_names(depart_programs, need_migrate) {
        let program = ebpf
            .program_mut(name)
            .ok_or(LoadError::MissingProgram(name))?;
        crate::run::load_held(|| -> Result<(), LoadError> {
            match name {
                PROGRAM_WALK => {
                    let program: &mut aya::programs::Iter =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load(crate::attach::identity_iter::ITER_TYPE_TASK_VMA, btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                PROGRAM_TORN => {
                    let program: &mut aya::programs::FExit =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load("exit_mmap", btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                PROGRAM_UNMAP => {
                    let program: &mut aya::programs::FEntry =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load("uprobe_munmap", btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                PROGRAM_MIGRATE => {
                    let program: &mut aya::programs::FEntry =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load("cgroup_migrate", btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                PROGRAM_DEPART_EXIT => {
                    let program: &mut aya::programs::FEntry =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load("exit_mm_release", btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                PROGRAM_DEPART_EXEC => {
                    let program: &mut aya::programs::FEntry =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load("exec_mm_release", btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                PROGRAM_DEPART => {
                    let program: &mut aya::programs::FEntry =
                        program
                            .try_into()
                            .map_err(|error: aya::programs::ProgramError| {
                                LoadError::Aya(format!("{error:#}"))
                            })?;
                    program
                        .load("mm_exit_exec_release", btf)
                        .map_err(|error| LoadError::Aya(format!("{error:#}")))?;
                }
                _ => return Err(LoadError::MissingProgram(name)),
            }
            Ok(())
        })?;
    }
    Ok(StrictWitness { ebpf })
}

/// Why the witness is unavailable (keeps today's output).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unavailable {
    Btf(String),
    Lto(String),
    Ftrace(String),
    Pidns(String),
    TooManyFiles,
    /// A calibration step refused: per-file calibration (mmap, calib
    /// slot read, identity match) or the departure calibration. Kept
    /// separate from BTF problems so the diagnostic names the step —
    /// an observer in its own mount namespace fails here when its
    /// mount table cannot resolve the layer files, fail closed.
    Calibration(String),
}

impl Unavailable {
    /// Reason class for the §6.1 diagnostic line (no values).
    pub(crate) fn class(&self) -> &'static str {
        match self {
            Unavailable::Btf(_) => "btf",
            Unavailable::Lto(_) => "lto",
            Unavailable::Ftrace(_) => "ftrace",
            Unavailable::Pidns(_) => "pidns",
            Unavailable::TooManyFiles => "too-many-files",
            Unavailable::Calibration(_) => "calibration",
        }
    }
}

/// Test seam: an observer fired between the witness `open()` and its
/// fstat in `start_with`, so unprivileged twins can mutate the file in
/// that window (the live copy-up the pre-open pin refuses). Production
/// builds fire nothing.
#[cfg(test)]
pub(crate) mod open_race_test {
    use std::cell::RefCell;

    type Observer = Box<dyn FnMut(&std::path::Path)>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
    }

    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.with(|observer| observer.replace(self.0.take()));
        }
    }

    pub(crate) fn observe<T>(
        observer: impl FnMut(&std::path::Path) + 'static,
        run: impl FnOnce() -> T,
    ) -> T {
        let previous = OBSERVER.with(|current| current.replace(Some(Box::new(observer))));
        let _restore = Restore(previous);
        run()
    }

    pub(super) fn fired(path: &std::path::Path) {
        OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow_mut().as_mut() {
                observer(path);
            }
        });
    }
}

#[cfg(test)]
#[path = "prearm_witness_tests.rs"]
mod prearm_witness_tests;

#[cfg(test)]
mod tests;
