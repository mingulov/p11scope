//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Stable capture-local caller ID. Minted monotonically per incarnation,
/// never reused — not after exit, exec, or PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CallerId(pub u32);

impl CallerId {
    /// Public label: `c0`, `c1`, … — stable for the capture.
    pub(crate) fn label(self) -> String {
        format!("c{}", self.0)
    }
}

/// Stable capture-local module ID. Minted monotonically per distinct
/// physical module instance, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ModuleId(pub u32);

impl ModuleId {
    /// Public label: `m0`, `m1`, … — stable for the capture.
    pub(crate) fn label(self) -> String {
        format!("m{}", self.0)
    }
}

/// Executable image identity for exec detection within one pinned
/// generation: the device, inode, and mtime of `/proc/<pid>/exe`. This is
/// a change detector only — generation identity is the pin plus
/// start-time. A mismatch retires the incarnation (a conservative split),
/// never merges two images. `path` is for display and no part of the
/// identity: the link text of a running program changes when its file is
/// deleted or replaced, or a folder above it is renamed. An exec of the
/// same file is invisible here; the native exec witness sees it. The
/// inventory and inspect drop the kernel's deleted marker from the path;
/// a trace shows the link text as it was first read.
#[derive(Debug, Clone)]
pub(crate) struct ExeIdentity {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub path: Option<String>,
}

/// The longest link the kernel gives. Only a name that is no UTF-8 can be
/// longer once it is text.
pub(crate) const REFUSED_LINK_LIMIT: usize = libc::PATH_MAX as usize;

impl ExeIdentity {
    /// Whether both were read from one executable image.
    pub(crate) fn same_image(&self, other: &Self) -> bool {
        (self.dev, self.ino, self.mtime_secs, self.mtime_nanos)
            == (other.dev, other.ino, other.mtime_secs, other.mtime_nanos)
            && (!self.file_refused() || self.path == other.path)
    }

    /// Whether both are one file that got another time in between, as from
    /// `touch`. A new file can have the number of a deleted one, so this alone
    /// does not prove that the program is the same.
    pub(crate) fn only_time_differs(&self, other: &Self) -> bool {
        (self.dev, self.ino) == (other.dev, other.ino)
            && !self.file_refused()
            && !self.same_image(other)
    }

    /// The image of a program whose file the kernel refuses even to root, as
    /// on a user's own FUSE mount: every AppImage. Only the link text tells
    /// two of them apart. It is compared here and shown nowhere, see
    /// [`Self::shown`]. A text over [`REFUSED_LINK_LIMIT`] proves nothing.
    pub(crate) fn of_refused_file(link: String) -> Option<Self> {
        let link = Self::display_path(link).into_boxed_str().into_string();
        (link.len() <= REFUSED_LINK_LIMIT).then_some(Self {
            dev: 0,
            ino: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
            path: Some(link),
        })
    }

    fn file_refused(&self) -> bool {
        self.dev == 0 && self.ino == 0
    }

    /// What a report, a gap, a label or a log may tell: nothing where the
    /// file was refused.
    pub(crate) fn shown(&self) -> Option<&Self> {
        (!self.file_refused()).then_some(self)
    }

    /// The `exe` object of the inventory documents; `path` as the caller
    /// bounds it.
    pub(crate) fn report_json(&self, path: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "dev": self.dev,
            "ino": self.ino,
            "mtime_secs": self.mtime_secs,
            "mtime_nanos": self.mtime_nanos,
            "path": path,
        })
    }

    /// A `/proc/<pid>/exe` link text without the marker the kernel appends
    /// once the file has no name left.
    pub(crate) fn display_path(mut link: String) -> String {
        if let Some(name) = scopekit_procfs::maps::deleted_name_str(&link) {
            link.truncate(name.len());
        }
        link
    }
}

/// Equality is [`ExeIdentity::same_image`], so that every comparison, also
/// of the records that hold one, decides an exec the same way.
impl PartialEq for ExeIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.same_image(other)
    }
}

impl Eq for ExeIdentity {}

/// One launcher-chain ancestor: one (pid, start-time) generation and its
/// executable basename. Chains run nearest first. The `label` hook stays
/// `None` in this lane; the app-identity lane fills interpreter labels
/// without touching capture. `exe_gap` carries the named reason when the
/// exe link could not be pinned to the statted generation (`None` exactly
/// when `exe` is `Some`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherAncestor {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub exe: Option<String>,
    pub label: Option<String>,
    pub exe_gap: Option<&'static str>,
}

/// Why a launcher chain stops before a root: a named gap, never a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherGap {
    pub subject: &'static str,
    pub reason: String,
}

/// Where a launcher chain came from: a real ancestor chain, an
/// init-type immediate parent (init, user manager, container init —
/// neither "launched by a service manager" nor "reparented" is claimed),
/// or a read gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LauncherOrigin {
    Chain,
    InitParent,
    Gap,
}

impl LauncherOrigin {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::InitParent => "init_parent",
            Self::Gap => "gap",
        }
    }
}

/// One captured launcher chain: the raw ancestors (never init, the user
/// manager, a container init or a proven-reused generation), the stop
/// gap, and the origin/unit pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapturedLauncherChain {
    pub ancestors: Vec<LauncherAncestor>,
    pub gap: Option<LauncherGap>,
    pub origin: LauncherOrigin,
    pub unit: Option<String>,
}

/// How many ancestors the walk keeps (nearest first).
pub(crate) const LAUNCHER_CHAIN_DEPTH: usize = 4;
/// Gap subject for every launcher-chain stop.
pub(crate) const LAUNCHER_GAP_SUBJECT: &str = "caller parent chain";
/// The parent exited before the ancestor read, or the live generation is
/// provably not the original parent (it started after its child).
pub(crate) const LAUNCHER_GAP_EXITED: &str = "launcher exited before read";
/// A stat-readable ancestor's exe link could not be read (no ptrace read
/// access, or the generation turned over under the read).
pub(crate) const LAUNCHER_GAP_EXE_UNREADABLE: &str = "launcher exe unreadable";
/// The parent's `/proc` entry was unreadable though it looks alive.
pub(crate) const LAUNCHER_GAP_HIDEPID: &str = "launcher hidden by /proc hidepid";
/// The walk kept [`LAUNCHER_CHAIN_DEPTH`] ancestors with more above.
pub(crate) const LAUNCHER_GAP_TRUNCATED: &str = "parent chain truncated after 4 ancestors";
/// Cgroup-transaction commits sample no parentage (zero post-sample reads).
pub(crate) const LAUNCHER_GAP_CGROUP_DEFERRED: &str =
    "parent chain not sampled in cgroup transaction";

/// Which authority backs a caller incarnation's image reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageAuthority {
    /// Opaque expected native image (the native lifecycle adapter),
    /// installed only after a successful guarded owner opening.
    NativeExact { image: BoundImage },
    /// pidfd/start-time pin with exe-identity exec detection. Exact for
    /// lifetime (reuse-proof); exec detection is a best-effort change
    /// detector, and any uncertainty retires rather than merges.
    ScanPinned,
}

impl ImageAuthority {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NativeExact { .. } => "native_exact",
            Self::ScanPinned => "scan_pinned",
        }
    }
}

/// Lifecycle of one caller incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerLifecycle {
    Mapped,
    Exited,
    ExecRetired,
    Unknown,
}

impl CallerLifecycle {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Exited => "exited",
            Self::ExecRetired => "exec_retired",
            Self::Unknown => "unknown",
        }
    }
}
