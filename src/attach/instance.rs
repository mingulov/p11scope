//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Task 3 Stage A: the Session side of the load-instance continuity witness.
//!
//! - Loads the four native continuity hooks (`uprobe_mmap`, `uprobe_munmap`,
//!   `copy_vma` (fixed-slot through the 5-argument shape, `bpf_get_func_ret`
//!   on the 6/7-argument shapes), and the exec-release hook:
//!   `exec_mm_release` through 7.2, `exec_mmap` from 7.3) before deferred
//!   policy freezes, and attaches
//!   them after all freezes and mandatory lifecycle links. Any
//!   load or attach failure leaves the capture running with instance routing
//!   **refused** and a named reason; it never degrades the proof. An LTO
//!   kernel — or one whose LTO status is unverifiable — is refused before
//!   any attach, since inlined hook-target copies escape fentry (B2).
//! - Keeps ordering I1 per pinned provider file: hooks attached, then the
//!   file's kernel key is *calibrated* (the observer maps one page of the
//!   pinned fd and the hook records the `vm_file->f_inode` identity it saw),
//!   then `WATCHED_FILES` is inserted, then `SLOT_FILE` for each endpoint,
//!   and only then the endpoint links. A refused calibration leaves the
//!   endpoint unmapped, so its calls stamp `NO_FILE` and never route.
//! - Exposes the bracketed readers the userspace router needs (process
//!   record through a pidfd, global/fault/sticky cells, image cookie) and the
//!   hook programs' run/miss statistics.

use super::{BpfMapElementAttr, StaticRoots, bpf_map_element_syscall};
use crate::attach::bpf_sys::{BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM, BPF_NOEXIST};
use crate::bpf_maps::Ebpf;
use crate::discovery::identity::{PinnedObjectId, PinnedObjects, RetainedInventoryTarget};
use crate::discovery::instances::MappedFileIdentity;
use crate::plan::Slot;
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use aya::Btf;
use aya::maps::{Array, HashMap, MapData, MapType};
use aya::programs::fentry::FEntryLinkId;
use aya::programs::fexit::FExitLinkId;
use aya::programs::{FEntry, FExit};
use p11scope_ebpf_common::{
    InstanceCalib, InstanceCounters, InstanceFileKey, InstanceRecord, JournalAdmissionControl,
    instance,
};
use scopekit_procfs::maps::{Device, ObjectKey};
use std::collections::BTreeMap;
use std::fs::File;
use std::mem::size_of_val;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::path::{Path, PathBuf};

pub(crate) use self::birth_rows::*;
pub(super) use self::btf_proto::*;
pub(crate) use self::checked_events::*;
#[cfg(test)]
pub(crate) use self::hook_health::audit_skips_for_test;
pub(super) use self::hook_health::*;
pub(super) use self::lto::*;
pub(crate) use self::maps::*;
pub(crate) use self::programs::*;
pub(crate) use self::tracking::*;

mod birth_rows;
mod btf_proto;
mod checked_events;
mod hook_health;
mod lto;
mod maps;
pub(crate) use maps::{fetch_add_mmapped_attach, raise_mmapped_fault};
mod programs;
mod tracking;

#[cfg(test)]
mod fault_raise_tests;

const _: () = assert!(std::mem::offset_of!(ProgInfoPrefix, run_time_ns) == 192);
const _: () = assert!(std::mem::offset_of!(ProgInfoPrefix, recursion_misses) == 208);

#[cfg(test)]
mod tests;
