//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C1b: attribute callers independently of the deep-scan cap.
//!
//! Over `--max-scan-pids`, discovery deep-scans one representative per
//! provider group. Every other process used to be dropped. This module
//! attributes those unselected processes to provider objects a deep scan
//! already pinned this pass, using only their phase-1 maps snapshot and a
//! confirmation read — never a decode, a digest, or a new identity:
//!
//! - A key matches only by exact `(device, inode)` equality with a key a
//!   deep scan bound, this pass, to exactly one pinned, non-rejected
//!   object (`PinnedObjects::sweep_match_keys`). Overlay-collapsed and
//!   alias keys never match; neither does a key on a filesystem whose
//!   inode numbers are not unique (FUSE, network filesystems, tmpfs
//!   mounted `inode32` or whose mount cannot be resolved).
//! - Each phase-1 match is confirmed while the aggregate pins (and their
//!   fds) are held: a pidfd/start-time pin, the exe identity read before
//!   and after, a maps re-read, and `still_the_same()`. Only the
//!   confirmation snapshot attributes.
//! - A maps key is not one file (btrfs renders one device for every
//!   subvolume while inode numbers repeat across them), and `fstat` of the
//!   held fd is not comparable with maps (btrfs anon devices; pre-6.8
//!   overlayfs installs the backing file in the VMA). So every matched
//!   range must have the same kernel `vm_file` as the held object, both
//!   read through `map_files` — the target's range, read while the pin
//!   holds, and a self-mapping of the held fd (see
//!   `identity::StatFileId` for why each side uses what). A different
//!   file is an `identity_mismatch` loss; an unprovable one (no
//!   `CAP_SYS_ADMIN`/`CAP_CHECKPOINT_RESTORE`) a `map_files_unavailable`
//!   loss. "Examined" keys need the same proof to count as examined.
//! - Only executable ranges make a caller (owner ruling A6, exec-only
//!   proof ranges): a key's non-executable ranges are neither proved nor
//!   counted, for matched and examined keys alike, so a process that maps
//!   a provider only without `x` (a scanner reading the file, `ld.so`'s
//!   first `r--` mapping) is not a caller and costs no proof. Every range
//!   selection goes through [`is_caller_range`].
//! - ` (deleted)` (and otherwise unusable) mapping paths never match.
//! - After the confirmations, each matched object is rechecked once
//!   (`object_unchanged`); a changed object drops its sweep attributions.
//!
//! Every loss is explicit and counted by category; nothing is silent. The
//! module is pure over its inputs: `/proc` access goes through
//! [`MemberProbe`], so the decisions are unit-testable.
//!
//! Privacy (allowlist-v1, "filesystem mapping names/metadata"): this reads
//! only maps, a pidfd, the start time, exe metadata, and the
//! `(st_dev, st_ino)` of mapped provider-candidate ranges — metadata, never
//! file contents. Paths come only from matched provider mappings.

use crate::discovery::caller_registry::{ColdMint, ExeIdentity};
use crate::discovery::identity::{ExaminedObject, PinnedObjectId, target_paths_equal};
use crate::discovery::proof_stats::{ProofStatPool, RangeStat, stat_batch};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan::{
    CaptureWorkBudget, IO_CEILING_REASON, MAPS_CEILING_REASON, MAPS_ENTRY_CEILING_REASON,
    SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON, WORK_CEILING_REASON, duplicate_exec_coverage,
    is_provider_mapping,
};
use scopekit_hostenv::lease::{FdLease, IoResources, ReservationOwner};
use scopekit_identity::file::keys::StatFileId;
use scopekit_identity::file::map_files::MapFilesDir;
use scopekit_identity::file::mapped::MappedFile;
use scopekit_procfs::maps::{MapEntry, MappedPath, ObjectKey, mapped_path};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

mod attribute;
mod confirm_io;
mod confirmation;
mod fd_census;
mod known_keys;
mod member_probe;
mod os_confirm_io;
mod reservation;
pub(crate) use self::attribute::*;
pub(crate) use self::confirm_io::*;
pub(crate) use self::confirmation::*;
pub(crate) use self::fd_census::*;
pub(crate) use self::known_keys::*;
pub(crate) use self::member_probe::*;
pub(crate) use self::os_confirm_io::*;
pub(crate) use self::reservation::*;

#[cfg(test)]
#[path = "sweep_attribution_tests.rs"]
mod tests;
