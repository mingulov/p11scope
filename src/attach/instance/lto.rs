//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/instance.rs

use super::*;

/// Test-only Stage A measurement toggle (Task 1d): `P11SCOPE_T3A_DISABLE_HOOKS`
/// set to exactly `1` refuses the hooks with a named reason, so the ABBA
/// overhead gate (`scripts/bench-stagea-overhead.sh`) can compare with and
/// without the hooks on one binary. Anything else, including unset, attaches
/// as usual; default paths are behavior-identical.
pub(super) const DISABLE_HOOKS_ENV: &str = "P11SCOPE_T3A_DISABLE_HOOKS";

/// Pure predicate over the toggle value: only exactly `1` disables.
pub(super) fn hooks_disabled_by_env_value(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value == "1")
}

pub(super) fn hooks_disabled_by_env() -> bool {
    hooks_disabled_by_env_value(crate::env_switches::var_os(DISABLE_HOOKS_ENV).as_deref())
}

/// Pure LTO predicate over one kernel-config text (B2): any enabled
/// `CONFIG_LTO_*` selection other than `CONFIG_LTO_NONE` means an LTO
/// kernel, whose inlined hook-target copies escape fentry. Arch capability
/// lines (`CONFIG_ARCH_SUPPORTS_LTO_*`) and `# ... is not set` comments
/// never match; a config without LTO lines predates LTO and is LTO-off.
pub(in crate::attach) fn lto_enabled_in_config(config: &str) -> bool {
    config.lines().any(|line| {
        let line = line.trim();
        line.starts_with("CONFIG_LTO") && line != "CONFIG_LTO_NONE=y" && line.ends_with("=y")
    })
}

/// Decode one `/proc/config.gz` payload (IKCONFIG_PROC): the kernel's own
/// config for the RUNNING kernel, gzip-compressed. Bounded (4 MiB in,
/// 8 MiB out); anything larger, non-gzip or undecodable is an error and
/// the caller falls through to the next source, never assuming LTO-off.
pub(super) fn decode_proc_config_gz(bytes: &[u8]) -> Result<String, String> {
    use std::io::Read as _;
    const MAX_COMPRESSED: usize = 4 * 1024 * 1024;
    const MAX_DECOMPRESSED: u64 = 8 * 1024 * 1024;
    if bytes.len() > MAX_COMPRESSED {
        return Err(format!(
            "compressed config exceeds {} bytes",
            MAX_COMPRESSED
        ));
    }
    if bytes.len() < 2 || bytes[0] != 0x1f || bytes[1] != 0x8b {
        return Err("not a gzip stream (bad magic)".to_string());
    }
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut text = String::new();
    decoder
        .take(MAX_DECOMPRESSED + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("gzip decode failed: {error}"))?;
    if text.len() as u64 > MAX_DECOMPRESSED {
        return Err(format!(
            "decompressed config exceeds {MAX_DECOMPRESSED} bytes"
        ));
    }
    Ok(text)
}

/// Whether the `/lib/modules/{release}/build` tree provably names the
/// RUNNING release: either `include/config/kernel.release` trims to it or
/// `include/generated/utsrelease.h` defines exactly it. A missing or
/// mismatched proof means the tree's `.config` is untrusted for this
/// kernel and must not decide in either direction.
pub(super) fn modules_build_matches_release(
    release: &str,
    kernel_release_path: &Path,
    utsrelease_path: &Path,
) -> bool {
    if let Ok(stamped) = std::fs::read_to_string(kernel_release_path)
        && stamped.trim() == release
    {
        return true;
    }
    if let Ok(header) = std::fs::read_to_string(utsrelease_path) {
        for line in header.lines() {
            if let Some(rest) = line.trim().strip_prefix("#define UTS_RELEASE") {
                let rest = rest.trim();
                if rest.len() >= 2
                    && rest.starts_with('"')
                    && rest.ends_with('"')
                    && &rest[1..rest.len() - 1] == release
                {
                    return true;
                }
            }
        }
    }
    false
}

/// The four config paths one filesystem root offers for a release: the
/// distro `/boot/config-{release}` file and the modules build tree's
/// `.config` with its two release stamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::attach) struct LtoConfigRoot {
    pub(in crate::attach) boot: PathBuf,
    pub(in crate::attach) modules_config: PathBuf,
    pub(in crate::attach) kernel_release: PathBuf,
    pub(in crate::attach) utsrelease: PathBuf,
}

impl LtoConfigRoot {
    /// The paths for `release` under `root` (`/` on the host; the init
    /// task's root `/proc/1/root` reaches the host's `/boot` from a
    /// container that shares the host pid namespace).
    pub(in crate::attach) fn under(root: &Path, release: &str) -> Self {
        let modules_base = root.join(format!("lib/modules/{release}/build"));
        Self {
            boot: root.join(format!("boot/config-{release}")),
            modules_config: modules_base.join(".config"),
            kernel_release: modules_base.join("include/config/kernel.release"),
            utsrelease: modules_base.join("include/generated/utsrelease.h"),
        }
    }
}

/// Ordered LTO verdict for one release over explicit paths (the test seam;
/// production passes the RUNNING release's real paths). First verifiable
/// source in order decides: the running kernel's own `/proc/config.gz`,
/// then `/boot/config-{release}`, then the modules `.config` only with a
/// release proof. Nothing verifiable refuses with every attempt named;
/// LTO-off is never assumed.
pub(super) fn lto_refusal_for_release(
    release: &str,
    boot_path: &Path,
    proc_gz_path: &Path,
    modules_config_path: &Path,
    kernel_release_path: &Path,
    utsrelease_path: &Path,
) -> Option<String> {
    lto_refusal_for_roots(
        release,
        proc_gz_path,
        &[LtoConfigRoot {
            boot: boot_path.to_path_buf(),
            modules_config: modules_config_path.to_path_buf(),
            kernel_release: kernel_release_path.to_path_buf(),
            utsrelease: utsrelease_path.to_path_buf(),
        }],
    )
}

/// The LTO verdict over the running kernel's own `/proc/config.gz`, then
/// each root's sources in order (`/boot` file, then the release-proven
/// modules `.config`). The first verifiable source decides; nothing
/// verifiable refuses with every attempt named. LTO-off is never assumed.
pub(super) fn lto_refusal_for_roots(
    release: &str,
    proc_gz_path: &Path,
    roots: &[LtoConfigRoot],
) -> Option<String> {
    lto_verdict_for_roots(release, proc_gz_path, roots).map(|refusal| refusal.reason)
}

/// A refused LTO preflight: the finite cause and the named detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::attach) struct LtoRefusal {
    pub(in crate::attach) cause: InstanceHooksCause,
    pub(in crate::attach) reason: String,
}

/// [`lto_refusal_for_roots`] with its typed cause: an LTO-enabling config
/// is [`InstanceHooksCause::LtoKernel`], no verifiable source is
/// [`InstanceHooksCause::KernelConfigUnreadable`].
pub(super) fn lto_verdict_for_roots(
    release: &str,
    proc_gz_path: &Path,
    roots: &[LtoConfigRoot],
) -> Option<LtoRefusal> {
    let lto_on = |path: &Path| LtoRefusal {
        cause: InstanceHooksCause::LtoKernel,
        reason: format!(
            "instance continuity hooks refused: LTO kernel ({} enables CONFIG_LTO_*; inlined hook-target copies escape fentry)",
            path.display()
        ),
    };
    let mut failures = Vec::new();
    match std::fs::read(proc_gz_path) {
        Ok(bytes) => match decode_proc_config_gz(&bytes) {
            Ok(config) => {
                return lto_enabled_in_config(&config).then(|| lto_on(proc_gz_path));
            }
            Err(error) => failures.push(format!("{}: {error}", proc_gz_path.display())),
        },
        Err(error) => failures.push(format!("{}: {error}", proc_gz_path.display())),
    }
    for root in roots {
        match std::fs::read_to_string(&root.boot) {
            Ok(config) => {
                return lto_enabled_in_config(&config).then(|| lto_on(&root.boot));
            }
            Err(error) => failures.push(format!("{}: {error}", root.boot.display())),
        }
        if !modules_build_matches_release(release, &root.kernel_release, &root.utsrelease) {
            failures.push(format!(
                "{}: build does not provably match running release {release}",
                root.modules_config.display()
            ));
            continue;
        }
        match std::fs::read_to_string(&root.modules_config) {
            Ok(config) => {
                return lto_enabled_in_config(&config).then(|| lto_on(&root.modules_config));
            }
            Err(error) => {
                failures.push(format!("{}: {error}", root.modules_config.display()));
            }
        }
    }
    Some(LtoRefusal {
        cause: InstanceHooksCause::KernelConfigUnreadable,
        reason: format!(
            "{LTO_UNVERIFIABLE_PREFIX} (no verifiable kernel config for release {release}: {})",
            failures.join("; ")
        ),
    })
}

/// The refusal prefix of an unverifiable LTO status (one producer).
pub(in crate::attach) const LTO_UNVERIFIABLE_PREFIX: &str =
    "instance continuity hooks refused: LTO status unverifiable";

/// The config roots production consults, in order: this process's own
/// root, then always the init task's root. Equal root directories do not
/// prove equal views: a private mount namespace shares the root inode yet
/// can mount over `/boot` and `/lib/modules`, so the init root is never
/// skipped (re-reading one small file on a plain host is the only cost). In a
/// container that shares the host pid namespace (`docker run --pid=host`,
/// a hostPID pod) the init task is the host's, so its `/boot` is the
/// host's distro config for the running release even though the image
/// carries no `/boot`. Reading it needs only the ptrace-read and
/// search access the observer already holds; when that access is missing
/// the reads fail and are named like any other source.
pub(super) fn lto_config_roots(
    release: &str,
    own_root: &Path,
    init_root: &Path,
) -> Vec<LtoConfigRoot> {
    vec![
        LtoConfigRoot::under(own_root, release),
        LtoConfigRoot::under(init_root, release),
    ]
}

/// Kernel LTO preflight (B2): refuses the hooks on LTO kernels, and on
/// kernels whose LTO status is unverifiable, with a named reason each.
/// Reads the RUNNING release's config from the first verifiable source in
/// order: the running kernel's own `/proc/config.gz` (IKCONFIG_PROC;
/// gzip via flate2's pure-Rust backend), then the distro
/// `/boot/config-{release}` (absent on Arch/NixOS), then
/// `/lib/modules/{release}/build/.config` only when the build tree
/// provably names the running release; the last two first under this
/// process's root, then under the init task's root (the host's, from a
/// container sharing the host pid namespace; see [`lto_config_roots`]).
/// Nothing verifiable refuses; LTO-off is never assumed. A kallsyms ThinLTO
/// (`.llvm.`) signal is deliberately unused: presence implies LTO but
/// absence does not imply non-LTO (full LTO, restricted kallsyms), so it
/// is unsound in the allow direction. Stage 5 per-cell preflight
/// re-verifies LTO status on every matrix cell (DR-T3A-2); relaxing the
/// unverifiable arm needs an owner decision.
pub(in crate::attach) fn lto_refusal() -> Option<String> {
    lto_verdict().map(|refusal| refusal.reason)
}

/// [`lto_refusal`] with its typed cause (the instance-hook preparation
/// records the cause; the startup witness keeps the text).
pub(in crate::attach) fn lto_verdict() -> Option<LtoRefusal> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|release| release.trim().to_owned())
        .unwrap_or_default();
    if release.is_empty() {
        return Some(LtoRefusal {
            cause: InstanceHooksCause::ReleaseUnreadable,
            reason: "instance continuity hooks refused: cannot read the running kernel release"
                .to_string(),
        });
    }
    lto_verdict_for_roots(
        &release,
        Path::new("/proc/config.gz"),
        &lto_config_roots(&release, Path::new("/"), Path::new("/proc/1/root")),
    )
}
