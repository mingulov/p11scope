//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! File keys and proofs: the typed `(device, inode)` identities, the
//! `(device, inode, size, ctime)` change detector, the filesystem allowlist on
//! which a maps key is an identity, the `map_files` bridge that proves
//! a mapped range is a held file, and the self-mapping probe.
//!
//! - Module [`keys`][]: [`StatFileId`](keys::StatFileId),
//!   [`KernelFileId`](keys::KernelFileId): the fstat identity and the
//!   kernel/BPF identity. The third domain, the key of a maps row, is
//!   `scopekit_procfs::maps::ObjectKey`. No equality across them.
//! - Module [`kernel_exe`][]:
//!   [`KernelExeId`](kernel_exe::KernelExeId), the numbers the kernel
//!   records for a started program, from the record or from the file.
//! - Module [`mount_key`][]: the row key of an opened file from the
//!   mount table.
//! - Module [`rows`][]: [`row_hint`](rows::row_hint) and
//!   [`row_means`](rows::row_means): a maps row against an opened file.
//! - Module [`change`][]: [`Stamp`](change::Stamp), "as it was when I
//!   looked", and its device-less part [`Pin`](change::Pin).
//! - Module [`allowlist`][]: the table of file systems.
//! - Module [`opened`][]: [`OpenedFile`](opened::OpenedFile): are two opened
//!   files one file.
//! - Module [`mapped`][]: [`MappedFile`](mapped::MappedFile): a held
//!   fd's self-mapped `vm_file` plus the bridge
//!   ([`key_is_identity`](mapped::MappedFile::key_is_identity)).
//! - Module [`map_files`][]: [`MapFilesDir`](map_files::MapFilesDir),
//!   the `map_files` stat readers, and the self-mapping proof.
//! - Module [`guard`][]: the per-range proof verdicts shared by the
//!   scan-side guard and the pin-side fallback.
//! - Module [`probe`][]: the [`SelfMappingProbe`](probe::SelfMappingProbe)
//!   trait, the kernel probe, and the split-identity seams.

pub mod allowlist;
pub mod change;
pub mod guard;
pub mod kernel_exe;
pub mod keys;
pub mod map_files;
pub mod mapped;
pub mod mount_key;
pub mod opened;
pub mod probe;
pub mod reading;
pub mod rows;

pub use change::Stamp;
pub use kernel_exe::KernelExeId;
pub use keys::{KernelFileId, StatFileId};
pub use opened::{OpenedFile, Sameness};
