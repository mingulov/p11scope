//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! File keys and proofs: the typed `(device, inode)` identities, the
//! `(ino, size, ctime)` change detector, the filesystem allowlist on
//! which a maps key is an identity, the `map_files` bridge that proves
//! a mapped range is a held file, and the self-mapping probe.
//!
//! Build-beside port: the application keeps its current code until the
//! switch-over lane moves call sites one by one. Behaviour parity
//! rules: every port keeps the existing bounds, refusals and outcomes;
//! the only deliberate deltas are listed in `CALLERS.md`, everything
//! else is pinned by a differential test (`tests/`).
//!
//! - Module [`keys`][]: [`StatFileId`](keys::StatFileId),
//!   [`KernelFileId`](keys::KernelFileId),
//!   [`MapsFileKey`](keys::MapsFileKey). One file, three domains: the
//!   fstat identity, the kernel/BPF identity, and the maps-rendered
//!   identity. No equality across them.
//! - Module [`change`][]: the [`Pin`](change::Pin) change detector.
//! - Module [`allowlist`][]:
//!   [`KEY_IS_IDENTITY_FILESYSTEMS`](allowlist::KEY_IS_IDENTITY_FILESYSTEMS)
//!   and the pure filesystem gate.
//! - Module [`mapped`][]: [`MappedFile`](mapped::MappedFile): a held
//!   fd's self-mapped `vm_file` plus the bridge
//!   ([`key_is_identity`](mapped::MappedFile::key_is_identity)).
//! - Module [`map_files`][]: [`MapFilesDir`](map_files::MapFilesDir),
//!   the `map_files` stat readers, and the self-mapping proof.
//! - Module [`guard`][]: the per-range proof verdicts shared by the
//!   scan-side guard and the pin-side fallback.
//! - Module [`probe`][]: the [`SelfMappingProbe`](probe::SelfMappingProbe)
//!   trait, the kernel probe, and the split-identity seams.
//!
//! Every `(u64, u64)` key comparison in the app becomes one of the
//! three key types at the switch; until then the crate has no callers
//! and ships zero bytes.

pub mod allowlist;
pub mod change;
pub mod guard;
pub mod keys;
pub mod map_files;
pub mod mapped;
pub mod probe;

pub use keys::{KernelFileId, MapsFileKey, StatFileId};
