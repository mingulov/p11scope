//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Content-addressed staging for the BPF crate sources, fail-closed.
//!
//! Cargo feeds the absolute path of a path dependency that lives outside
//! its dependent's directory into `-C metadata` (symbol disambiguators)
//! and into an LLVM block-placement decision (the stash/relay 8-byte
//! layout flip). Checkouts at different absolute paths therefore build
//! byte-different BPF objects from identical inputs. Staging both BPF
//! crates at a fixed absolute path derived only from their content
//! removes the checkout path from the build inputs: identical content
//! always builds at the identical path on every host.
//!
//! Trust model: the stage root is a shared persistent directory whose
//! content is compiled into privileged BPF objects, so nothing about it
//! is trusted. The root chain is opened component by component with
//! `O_NOFOLLOW|O_DIRECTORY` and every directory at or below the root
//! must be owned by the current euid with no group/other permission
//! bits; anything else is a typed refusal, never a silent build. A
//! staged tree is used only when its fresh content hash equals both its
//! directory name and the source hash; on a mismatch it is rebuilt, and
//! a failed rebuild refuses. A copy may publish only when its hash
//! equals the source snapshot whose digest lock is held; an intervening
//! source edit must retry from a new snapshot.
//! Builders lease a verified stage under a shared per-digest `flock`
//! while compiling; publication and pruning hold that lock exclusively.
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    fs::{DirBuilder, File},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Component, Path, PathBuf},
    process::Command,
};

/// Fixed staging root, identical on every build host. This must not be
/// derived from the checkout, the target dir, or TMPDIR: any of those
/// would reintroduce the checkout path into the staged location.
/// Override with [`STAGE_ROOT_ENV`] for a private root; every builder
/// whose objects must agree has to use the same root.
pub const STAGE_ROOT: &str = "/var/tmp/p11scope-bpf-stage";

/// Opt-in override for a private stage root (documented in
/// `docs/development.md`). Must be absolute; it is verified exactly
/// like the default root.
pub const STAGE_ROOT_ENV: &str = "P11SCOPE_BPF_STAGE_ROOT";

/// BPF workspace crates that the inner build reads, mirrored from
/// `crates/`. Both must be staged: the `ebpf -> ../ebpf-common`
/// dependency edge is the outside-the-directory path edge that makes
/// the build checkout-sensitive.
const STAGED_CRATES: &[&str] = &["ebpf", "ebpf-common"];

/// Digest entries pruned when older than this (by mtime) and not the
/// digest the current build uses.
const PRUNE_AGE: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);

/// Abandoned temporary copies pruned when older than this. A live copy
/// finishes in seconds, so only entries this old can belong to a dead
/// builder.
const TMP_PRUNE_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Why a staged directory cannot be used. Every variant names the path
/// and the reason; root failures also name the override.
#[derive(Debug, PartialEq, Eq)]
pub enum StageError {
    /// The stage root cannot be created or entered (missing parent,
    /// permissions, ...). Preflight failure: fix the directory or set
    /// [`STAGE_ROOT_ENV`] to a private root.
    RootUnusable { root: String, reason: String },
    /// A component of the verified chain is a symlink, or a directory
    /// at/below the root is not euid-owned or carries group/other
    /// permission bits. Never built from; never silently repaired.
    RootUntrusted { path: String, reason: String },
    /// A staged tree failed verification and could not be rebuilt.
    PublishFailed { path: String, reason: String },
    /// A BPF source crate is missing or unreadable.
    SourceUnreadable { path: String, reason: String },
    /// The source tree contains a symlink. Links are refused outright:
    /// an absolute or escaping link would make the staged build read
    /// host-dependent content the address does not cover.
    SourceSymlink { path: String },
    /// The inner toolchain sysroot could not be determined.
    SysrootFailed { reason: String },
    /// Neither `CARGO_HOME` nor `HOME` names the cargo home, so the
    /// registry-source remap cannot be built.
    CargoHomeUnknown,
    /// The per-digest lock could not be taken.
    LockFailed { path: String, reason: String },
}

impl std::fmt::Display for StageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StageError::RootUnusable { root, reason } => write!(
                formatter,
                "BPF stage root {root} is unusable: {reason}; fix the directory or set \
                 {STAGE_ROOT_ENV} to a private root with the same value on every agreeing builder"
            ),
            StageError::RootUntrusted { path, reason } => write!(
                formatter,
                "refusing to stage BPF sources under {path}: {reason}; the stage root and every \
                 directory below it must be owned by the current user with no group/other \
                 permission bits and no symlinked components (override: {STAGE_ROOT_ENV})"
            ),
            StageError::PublishFailed { path, reason } => write!(
                formatter,
                "cannot publish verified BPF sources at {path}: {reason}"
            ),
            StageError::SourceUnreadable { path, reason } => {
                write!(formatter, "cannot stage BPF sources from {path}: {reason}")
            }
            StageError::SourceSymlink { path } => write!(
                formatter,
                "refusing to stage BPF sources: symlink {path} (links are not staged)"
            ),
            StageError::SysrootFailed { reason } => {
                write!(
                    formatter,
                    "cannot determine the BPF rustc sysroot: {reason}"
                )
            }
            StageError::CargoHomeUnknown => write!(
                formatter,
                "cannot determine the cargo home: neither CARGO_HOME nor HOME is set"
            ),
            StageError::LockFailed { path, reason } => {
                write!(formatter, "cannot lock BPF stage {path}: {reason}")
            }
        }
    }
}

/// Why a directory fails the ownership check. Pure predicate over
/// observed metadata, unit-tested without privileges.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnershipRefusal {
    /// `st_uid` is neither the current euid nor, above the stage root,
    /// irrelevant: above the root only the non-symlink rule applies.
    /// Below the root any foreign owner refuses.
    ForeignOwner { uid: u32 },
    /// Group or other permission bits are set.
    GroupOrWorldAccessible { mode: u32 },
}

impl std::fmt::Display for OwnershipRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnershipRefusal::ForeignOwner { uid } => {
                write!(formatter, "owned by uid {uid}, not by the current user")
            }
            OwnershipRefusal::GroupOrWorldAccessible { mode } => write!(
                formatter,
                "mode {mode:04o} carries group/other permission bits"
            ),
        }
    }
}

/// The ownership rule for directories at or below the stage root:
/// euid-owned, no group/other bits. Returns the refusal, if any.
pub fn ownership_refusal(uid: u32, euid: u32, mode: u32) -> Option<OwnershipRefusal> {
    if uid != euid {
        return Some(OwnershipRefusal::ForeignOwner { uid });
    }
    if mode & 0o077 != 0 {
        return Some(OwnershipRefusal::GroupOrWorldAccessible { mode });
    }
    None
}

// Linux UAPI values (<fcntl.h>, <sys/file.h>, <errno.h>). The open
// flags differ per architecture: x86 numbers O_DIRECTORY/O_NOFOLLOW
// as 0200000/0400000 while AArch64 overrides them to 040000/0100000
// in its arch `<asm/fcntl.h>`, so each supported host selects its own
// pair. Staging with the wrong pair fails closed (openat EINVAL on
// AArch64); hosts without proven values refuse to compile rather
// than stage with guessed constants.
const AT_FDCWD: c_int = -100;
const O_RDONLY: c_int = 0;
#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: c_int = 0o200000;
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: c_int = 0o400000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: c_int = 0o40000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: c_int = 0o100000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("bpf_stage open flags are proven only for x86_64 and aarch64 Linux hosts");
const O_CLOEXEC: c_int = 0o2000000;
const LOCK_SH: c_int = 1;
const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;

use std::ffi::{c_char, c_int, c_uint};

unsafe extern "C" {
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, mode: c_uint) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn geteuid() -> c_uint;
}

fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments and only returns the caller's
    // effective uid.
    unsafe { geteuid() }
}

fn os_error_reason(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{error} (errno {code})"),
        None => error.to_string(),
    }
}

/// Open one path component relative to an open parent directory,
/// refusing symlinks. Returns the open directory otherwise.
fn open_component(parent: &File, name: &OsStr, display: &Path) -> Result<File, StageError> {
    let bytes = CString::new(name.as_bytes()).map_err(|_| StageError::RootUntrusted {
        path: display.display().to_string(),
        reason: "path component contains a NUL byte".to_string(),
    })?;
    // SAFETY: `bytes` is a live NUL-terminated pathname, `parent` is an
    // open directory fd, and the flags only read the entry. O_NOFOLLOW
    // makes a trailing symlink fail instead of resolving.
    let fd = unsafe {
        openat(
            parent.as_raw_fd(),
            bytes.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW,
            0,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        // Name the actual defect: a symlinked component refuses as a
        // symlink even where the kernel reports ENOTDIR (O_DIRECTORY on
        // a trailing link), and a non-directory refuses as one.
        if let Ok(meta) = std::fs::symlink_metadata(display) {
            if meta.file_type().is_symlink() {
                return Err(StageError::RootUntrusted {
                    path: display.display().to_string(),
                    reason: "symlinked component".to_string(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(StageError::RootUntrusted {
                    path: display.display().to_string(),
                    reason: "not a directory".to_string(),
                });
            }
        }
        let reason = match error.raw_os_error() {
            Some(code) if code == ENOENT => "no such directory".to_string(),
            Some(code) if code == EACCES => "permission denied".to_string(),
            _ => os_error_reason(&error),
        };
        return Err(StageError::RootUntrusted {
            path: display.display().to_string(),
            reason,
        });
    }
    // SAFETY: `fd` is a fresh open file description from the `openat`
    // above, owned by this `File` from here on.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open every component of `path` from `/`, refusing symlinks anywhere.
/// Components strictly above `root` only need to open (non-symlink
/// directories owned by the host); `root` itself and everything below
/// it must additionally be euid-owned with no group/other bits.
fn open_verified_chain(root: &Path, path: &Path, euid: u32) -> Result<File, StageError> {
    let mut current = open_component_at_cwd(Path::new("/"), Path::new("/"))?;
    let mut prefix = PathBuf::from("/");
    let mut components = path.components().peekable();
    match components.next() {
        Some(Component::RootDir) => {}
        _ => {
            return Err(StageError::RootUnusable {
                root: root.display().to_string(),
                reason: "stage root must be absolute".to_string(),
            });
        }
    }
    for component in components {
        let name = component.as_os_str();
        prefix.push(name);
        current = open_component(&current, name, &prefix)?;
        if prefix == root || prefix.starts_with(root) {
            let metadata = current
                .metadata()
                .map_err(|error| StageError::RootUntrusted {
                    path: prefix.display().to_string(),
                    reason: os_error_reason(&error),
                })?;
            if !metadata.is_dir() {
                return Err(StageError::RootUntrusted {
                    path: prefix.display().to_string(),
                    reason: "not a directory".to_string(),
                });
            }
            if let Some(refusal) = ownership_refusal(metadata.uid(), euid, metadata.mode()) {
                return Err(StageError::RootUntrusted {
                    path: prefix.display().to_string(),
                    reason: refusal.to_string(),
                });
            }
        }
    }
    Ok(current)
}

fn open_component_at_cwd(name: &Path, display: &Path) -> Result<File, StageError> {
    let bytes =
        CString::new(name.as_os_str().as_bytes()).map_err(|_| StageError::RootUntrusted {
            path: display.display().to_string(),
            reason: "path contains a NUL byte".to_string(),
        })?;
    // SAFETY: as in `open_component`, against AT_FDCWD.
    let fd = unsafe {
        openat(
            AT_FDCWD,
            bytes.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW,
            0,
        )
    };
    if fd < 0 {
        return Err(StageError::RootUntrusted {
            path: display.display().to_string(),
            reason: os_error_reason(&io::Error::last_os_error()),
        });
    }
    // SAFETY: fresh fd, transferred to the `File`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Resolve the stage root: the documented override when set and
/// absolute, else the fixed default.
fn resolve_stage_root() -> Result<PathBuf, StageError> {
    match std::env::var_os(STAGE_ROOT_ENV) {
        Some(value) if !value.is_empty() => {
            let root = PathBuf::from(value);
            if !root.is_absolute() {
                return Err(StageError::RootUnusable {
                    root: root.display().to_string(),
                    reason: format!("{STAGE_ROOT_ENV} must be absolute"),
                });
            }
            Ok(root)
        }
        _ => Ok(PathBuf::from(STAGE_ROOT)),
    }
}

/// Create the root with mode 0700 when missing, then verify the whole
/// chain. Refuses; never repairs, never proceeds past a failed check.
fn ensure_verified_root(root: &Path, euid: u32) -> Result<(), StageError> {
    match DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(StageError::RootUnusable {
                root: root.display().to_string(),
                reason: os_error_reason(&error),
            });
        }
    }
    open_verified_chain(root, root, euid).map(|_| ())
}

/// What a tree walk can report besides bytes.
#[derive(Debug)]
enum TreeError {
    Io(String),
    Symlink(PathBuf),
    Unsupported(PathBuf),
}

/// Hash the staged trees: sorted relative paths, entry kinds, and file
/// bytes. Skips in-source `target` directories, which are build outputs,
/// never inputs. Refuses symlinks: see [`StageError::SourceSymlink`].
fn hash_sources(manifest_dir: &Path) -> Result<String, StageError> {
    let mut hasher = Sha256::new();
    for crate_name in STAGED_CRATES {
        let root = manifest_dir.join("crates").join(crate_name);
        let file_type = std::fs::symlink_metadata(&root)
            .map_err(|error| StageError::SourceUnreadable {
                path: root.display().to_string(),
                reason: os_error_reason(&error),
            })?
            .file_type();
        if file_type.is_symlink() {
            return Err(StageError::SourceSymlink {
                path: root.display().to_string(),
            });
        }
        if !file_type.is_dir() {
            return Err(StageError::SourceUnreadable {
                path: root.display().to_string(),
                reason: "not a directory".to_string(),
            });
        }
        hash_crate_tree(&mut hasher, crate_name, &root).map_err(|error| match error {
            TreeError::Symlink(path) => StageError::SourceSymlink {
                path: path.display().to_string(),
            },
            TreeError::Io(reason) => StageError::SourceUnreadable {
                path: reason.clone(),
                reason: format!("unreadable staging entry: {reason}"),
            },
            TreeError::Unsupported(path) => StageError::SourceUnreadable {
                path: path.display().to_string(),
                reason: "unsupported staging entry".to_string(),
            },
        })?;
    }
    Ok(hex_digest(&hasher))
}

/// Hash one staged crate: its name (domain separation so `ebpf` and
/// `ebpf-common` files cannot alias) followed by its sorted tree.
/// Publish, verify and address derivation all share this function, so a
/// directory name always equals the hash of the bytes it holds.
fn hash_crate_tree(hasher: &mut Sha256, crate_name: &str, root: &Path) -> Result<(), TreeError> {
    hasher.update(crate_name.as_bytes());
    hasher.update([0]);
    hash_tree(hasher, root, root)
}

fn hex_digest(hasher: &Sha256) -> String {
    hasher
        .clone()
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Check every staged entry: no symlinks, euid-owned, no group/other
/// permission bits. Directories named `target` are skipped like the
/// hasher skips them.
fn verify_tree_modes(dir: &Path, euid: u32) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|error| format!("listing {}: {error}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|error| format!("listing {}: {error}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() && entry.file_name() == "target" {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| format!("stating {}: {error}", path.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("staged symlink {}", path.display()));
        }
        if let Some(refusal) = ownership_refusal(metadata.uid(), euid, metadata.mode()) {
            return Err(format!("{}: {refusal}", path.display()));
        }
        if metadata.file_type().is_dir() {
            verify_tree_modes(&path, euid)?;
        }
    }
    Ok(())
}

fn hash_tree(hasher: &mut Sha256, root: &Path, dir: &Path) -> Result<(), TreeError> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|error| TreeError::Io(format!("listing {}: {error}", dir.display())))?
        .collect::<Result<_, _>>()
        .map_err(|error| TreeError::Io(format!("listing {}: {error}", dir.display())))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| TreeError::Io(format!("staging escaped {}", root.display())))?;
        if path.is_dir() && !path.is_symlink() {
            if entry.file_name() == "target" {
                continue;
            }
            hasher.update([0x64]);
            hasher.update(rel.display().to_string().as_bytes());
            hasher.update([0]);
            hash_tree(hasher, root, &path)?;
        } else if path.is_symlink() {
            return Err(TreeError::Symlink(path));
        } else if path.is_file() {
            hasher.update([0x66]);
            hasher.update(rel.display().to_string().as_bytes());
            hasher.update([0]);
            let bytes = std::fs::read(&path)
                .map_err(|error| TreeError::Io(format!("reading {}: {error}", path.display())))?;
            hasher.update(&bytes);
            hasher.update([0]);
        } else {
            return Err(TreeError::Unsupported(path));
        }
    }
    Ok(())
}

/// Verify a staged directory: reachable through a verified chain,
/// euid-owned with clean modes, and hashing to `expected`.
fn verify_stage(stage: &Path, root: &Path, expected: &str, euid: u32) -> Result<(), String> {
    open_verified_chain(root, stage, euid)
        .map(|_| ())
        .map_err(|error| error.to_string())?;
    // The stage holds exactly the staged crates: anything else (a
    // planted file, a leftover) is a mismatch, never silently kept.
    let mut names: Vec<_> = std::fs::read_dir(stage)
        .map_err(|error| format!("listing staged tree: {error}"))?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()
        .map_err(|error| format!("listing staged tree: {error}"))?;
    names.sort();
    let expected_names: Vec<String> = STAGED_CRATES.iter().map(|name| name.to_string()).collect();
    if names != expected_names {
        return Err(format!(
            "staged tree holds {names:?}, expected {expected_names:?}"
        ));
    }
    // Every entry is euid-owned with no group/other bits. Modes are not
    // compilation inputs, but an unowned or group-writable staged file
    // is never used: it rebuilds from source instead.
    verify_tree_modes(stage, euid)?;
    let mut hasher = Sha256::new();
    for crate_name in STAGED_CRATES {
        hash_crate_tree(&mut hasher, crate_name, &stage.join(crate_name))
            .map_err(|error| format!("unhashable staged tree: {error:?}"))?;
    }
    let actual = hex_digest(&hasher);
    if actual != expected {
        return Err(format!(
            "content hash {actual} does not match address {}",
            stage.display()
        ));
    }
    Ok(())
}

/// Take a shared reader lease or an exclusive publication/pruning lock.
/// The file stays open for the entire protected operation and is never
/// unlinked, so even blocked waiters see the same lock inode.
fn lock_digest(root: &Path, digest: &str, operation: c_int) -> Result<File, StageError> {
    let path = root.join(format!(".lock-{digest}"));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|error| StageError::LockFailed {
            path: path.display().to_string(),
            reason: os_error_reason(&error),
        })?;
    // SAFETY: flock only changes the lock on this owned descriptor.
    let held = unsafe { flock(file.as_raw_fd(), operation) } == 0;
    if !held {
        return Err(StageError::LockFailed {
            path: path.display().to_string(),
            reason: os_error_reason(&io::Error::last_os_error()),
        });
    }
    Ok(file)
}

/// Copy both trees into a process-unique temporary directory, verify
/// the copy against the locked source snapshot, and publish atomically.
fn publish_stage(
    manifest_dir: &Path,
    root: &Path,
    expected: &str,
    euid: u32,
) -> Result<PathBuf, StageError> {
    let tmp = root.join(format!(
        ".tmp-{euid}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0)
    ));
    let result = (|| {
        // The private temp dir is created mode 0700 up front:
        // `create_dir_all` inside the copy would leave it at 0755,
        // and the rename publishes the temp dir as the stage.
        DirBuilder::new()
            .mode(0o700)
            .create(&tmp)
            .map_err(|error| StageError::PublishFailed {
                path: tmp.display().to_string(),
                reason: os_error_reason(&error),
            })?;
        for crate_name in STAGED_CRATES {
            copy_tree(
                &manifest_dir.join("crates").join(crate_name),
                &tmp.join(crate_name),
            )?;
        }
        let mut hasher = Sha256::new();
        for crate_name in STAGED_CRATES {
            hash_crate_tree(&mut hasher, crate_name, &tmp.join(crate_name)).map_err(|error| {
                StageError::PublishFailed {
                    path: tmp.display().to_string(),
                    reason: format!("cannot hash staged copy: {error:?}"),
                }
            })?;
        }
        let actual = hex_digest(&hasher);
        let dest = root.join(expected);
        if actual != expected {
            return Err(StageError::PublishFailed {
                path: dest.display().to_string(),
                reason: "source changed during staging; retry from a fresh snapshot".to_string(),
            });
        }
        if dest.exists() {
            // Another builder published these exact bytes first (or
            // tampered with the address). Use it only on exact match;
            // never delete another builder's directory.
            verify_stage(&dest, root, expected, euid).map_err(|reason| {
                StageError::PublishFailed {
                    path: dest.display().to_string(),
                    reason,
                }
            })?;
            remove_dir_not_found(&tmp);
            return Ok(dest);
        }
        std::fs::rename(&tmp, &dest).map_err(|error| StageError::PublishFailed {
            path: dest.display().to_string(),
            reason: os_error_reason(&error),
        })?;
        Ok(dest)
    })();
    if result.is_err() {
        remove_dir_not_found(&tmp);
    }
    result
}

fn remove_dir_not_found(path: &Path) {
    if let Err(error) = std::fs::remove_dir_all(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        let _ = error;
    }
}

/// Copy a tree with normalized modes (directories 0700, files 0600)
/// and no symlinks: links are refused, never followed, never recreated.
fn copy_tree(source: &Path, dest: &Path) -> Result<(), StageError> {
    // Stage into a fresh directory: any leftover temporary copy from a
    // killed builder is removed first so stale files can never survive.
    if dest.is_dir() {
        std::fs::remove_dir_all(dest).map_err(|error| StageError::PublishFailed {
            path: dest.display().to_string(),
            reason: os_error_reason(&error),
        })?;
    }
    let mut stack = vec![(source.to_path_buf(), dest.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        let file_type = std::fs::symlink_metadata(&from)
            .map_err(|error| StageError::SourceUnreadable {
                path: from.display().to_string(),
                reason: os_error_reason(&error),
            })?
            .file_type();
        if file_type.is_symlink() {
            return Err(StageError::SourceSymlink {
                path: from.display().to_string(),
            });
        }
        if file_type.is_dir() {
            if from != *source && from.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            std::fs::create_dir_all(&to).map_err(|error| StageError::PublishFailed {
                path: to.display().to_string(),
                reason: os_error_reason(&error),
            })?;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o700)).map_err(
                |error| StageError::PublishFailed {
                    path: to.display().to_string(),
                    reason: os_error_reason(&error),
                },
            )?;
            let mut entries: Vec<_> = std::fs::read_dir(&from)
                .map_err(|error| StageError::SourceUnreadable {
                    path: from.display().to_string(),
                    reason: os_error_reason(&error),
                })?
                .collect::<Result<_, _>>()
                .map_err(|error| StageError::SourceUnreadable {
                    path: from.display().to_string(),
                    reason: os_error_reason(&error),
                })?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                stack.push((entry.path(), to.join(entry.file_name())));
            }
        } else if file_type.is_file() {
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent).map_err(|error| StageError::PublishFailed {
                    path: parent.display().to_string(),
                    reason: os_error_reason(&error),
                })?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                    |error| StageError::PublishFailed {
                        path: parent.display().to_string(),
                        reason: os_error_reason(&error),
                    },
                )?;
            }
            std::fs::copy(&from, &to).map_err(|error| StageError::PublishFailed {
                path: to.display().to_string(),
                reason: os_error_reason(&error),
            })?;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).map_err(
                |error| StageError::PublishFailed {
                    path: to.display().to_string(),
                    reason: os_error_reason(&error),
                },
            )?;
        } else {
            return Err(StageError::SourceUnreadable {
                path: from.display().to_string(),
                reason: "unsupported staging entry".to_string(),
            });
        }
    }
    Ok(())
}

/// Best-effort pruning of digest directories older than [`PRUNE_AGE`]
/// (never the digest in use) and abandoned temporary copies older than
/// [`TMP_PRUNE_AGE`]. Only entries owned by the current euid go; a
/// digest whose lock is held is skipped. All errors are ignored.
fn prune_old_stages(root: &Path, current: &Path, euid: u32) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let old_enough = |path: &Path, age: std::time::Duration| {
        std::fs::symlink_metadata(path)
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .is_some_and(|modified| {
                now.duration_since(modified)
                    .is_ok_and(|elapsed| elapsed >= age)
            })
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().map(|name| name.to_string_lossy()) else {
            continue;
        };
        if path == current {
            continue;
        }
        let is_digest = name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit());
        let is_own_tmp = name.starts_with(".tmp-") && name.starts_with(&format!(".tmp-{euid}-"));
        if is_digest && old_enough(&path, PRUNE_AGE) {
            // Recheck age and ownership under the exclusive lock, and
            // hold it across the removal. Never remove the token itself.
            if let Ok(_lock) = lock_digest(root, &name, LOCK_EX | LOCK_NB)
                && old_enough(&path, PRUNE_AGE)
                && owned_by(&path, euid)
            {
                remove_dir_not_found(&path);
            }
        } else if is_own_tmp && old_enough(&path, TMP_PRUNE_AGE) && owned_by(&path, euid) {
            remove_dir_not_found(&path);
        }
    }
}

fn owned_by(path: &Path, euid: u32) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.uid() == euid && !metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// Prefix remaps that keep host-specific absolute paths out of the BPF
/// objects' DWARF without touching codegen. The staged sources remap to
/// the `/p11scope/crates` tree so debug info reads as if built from a
/// checkout at `/p11scope`; the checkout itself (the inner build's
/// working directory), the cargo home (registry sources) and the actual
/// inner toolchain sysroot remap away any residual references. The
/// sysroot is queried from the rustc that will compile the BPF crates,
/// never guessed from home directories.
pub fn remap_prefixes(
    stage: &Path,
    manifest_dir: &Path,
) -> Result<Vec<(String, String)>, StageError> {
    Ok(vec![
        (stage.display().to_string(), "/p11scope/crates".to_string()),
        (manifest_dir.display().to_string(), "/p11scope".to_string()),
        (
            cargo_home()?.display().to_string(),
            "/p11scope/cargo".to_string(),
        ),
        (
            inner_sysroot()?.display().to_string(),
            "/p11scope/sysroot".to_string(),
        ),
    ])
}

fn cargo_home() -> Result<PathBuf, StageError> {
    if let Some(home) = std::env::var_os("CARGO_HOME") {
        return Ok(PathBuf::from(home));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".cargo"));
    }
    Err(StageError::CargoHomeUnknown)
}

/// Query `--print sysroot` from the exact rustc the inner BPF build
/// uses: the prepared binary when set, else the pinned nightly through
/// rustup. A build that cannot name its sysroot refuses rather than
/// leaking its absolute path into the objects.
fn inner_sysroot() -> Result<PathBuf, StageError> {
    let output = match std::env::var_os("P11SCOPE_PREPARED_BPF_RUSTC") {
        Some(rustc) => Command::new(rustc).args(["--print", "sysroot"]).output(),
        None => Command::new("rustup")
            .args(["run", "nightly-2026-05-20", "rustc", "--print", "sysroot"])
            .output(),
    }
    .map_err(|error| StageError::SysrootFailed {
        reason: os_error_reason(&error),
    })?;
    if !output.status.success() {
        return Err(StageError::SysrootFailed {
            reason: format!(
                "rustc --print sysroot exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    let sysroot = String::from_utf8(output.stdout).map_err(|error| StageError::SysrootFailed {
        reason: format!("sysroot output is not UTF-8: {error}"),
    })?;
    let path = PathBuf::from(sysroot.trim());
    if !path.is_absolute() {
        return Err(StageError::SysrootFailed {
            reason: format!("sysroot is not absolute: {}", path.display()),
        });
    }
    Ok(path)
}

/// A verified stage whose files cannot be pruned while this lease lives.
#[derive(Debug)]
pub struct StageLease {
    path: PathBuf,
    _lock: File,
}

impl StageLease {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Stage both crates at a fixed content address so `../ebpf-common`
/// resolves inside the snapshot. Hold the returned lease until all
/// compiler subprocesses have finished using the sources.
pub fn stage_bpf_sources(manifest_dir: &Path) -> Result<StageLease, StageError> {
    let root = resolve_stage_root()?;
    stage_with_root(manifest_dir, &root)
}

/// [`stage_bpf_sources`] with an injected root for tests.
pub fn stage_with_root(manifest_dir: &Path, root: &Path) -> Result<StageLease, StageError> {
    let euid = euid();
    ensure_verified_root(root, euid)?;
    let digest = hash_sources(manifest_dir)?;
    let stage = root.join(&digest);
    let mut lease = lock_digest(root, &digest, LOCK_SH)?;
    if verify_stage(&stage, root, &digest, euid).is_err() {
        drop(lease);
        {
            let _writer = lock_digest(root, &digest, LOCK_EX)?;
            // Another writer may already have published while we waited.
            if let Err(reason) = verify_stage(&stage, root, &digest, euid) {
                if stage.exists() {
                    println!("cargo:warning=rebuilding mismatched BPF stage {reason}");
                    remove_dir_not_found(&stage);
                }
                publish_stage(manifest_dir, root, &digest, euid)?;
                if let Err(reason) = verify_stage(&stage, root, &digest, euid) {
                    remove_dir_not_found(&stage);
                    return Err(StageError::PublishFailed {
                        path: stage.display().to_string(),
                        reason: format!("rebuilt stage failed verification: {reason}"),
                    });
                }
            }
        }
        // Exclusive-to-shared conversion is not atomic. Verify again
        // only after reacquiring the lease that stays with the reader.
        lease = lock_digest(root, &digest, LOCK_SH)?;
        verify_stage(&stage, root, &digest, euid).map_err(|reason| StageError::PublishFailed {
            path: stage.display().to_string(),
            reason: format!("stage changed before acquiring reader lease: {reason}"),
        })?;
    }
    prune_old_stages(root, &stage, euid);
    Ok(StageLease {
        path: stage,
        _lock: lease,
    })
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn euid_fixture() -> u32 {
        // Any fixed non-root uid works as "self" for the predicate.
        1000
    }

    #[test]
    fn clean_euid_directory_passes() {
        assert_eq!(ownership_refusal(1000, euid_fixture(), 0o700), None);
        assert_eq!(ownership_refusal(1000, euid_fixture(), 0o600), None);
        assert_eq!(ownership_refusal(1000, euid_fixture(), 0o000), None);
    }

    #[test]
    fn foreign_owner_refuses() {
        assert_eq!(
            ownership_refusal(1001, euid_fixture(), 0o700),
            Some(OwnershipRefusal::ForeignOwner { uid: 1001 })
        );
        // Root-owned entries are foreign to an unprivileged builder too.
        assert_eq!(
            ownership_refusal(0, euid_fixture(), 0o700),
            Some(OwnershipRefusal::ForeignOwner { uid: 0 })
        );
    }

    #[test]
    fn group_or_world_bits_refuse() {
        for mode in [0o770, 0o750, 0o705, 0o744, 0o701, 0o710, 0o777, 0o775] {
            assert_eq!(
                ownership_refusal(1000, euid_fixture(), mode),
                Some(OwnershipRefusal::GroupOrWorldAccessible { mode }),
                "mode {mode:04o} must refuse"
            );
        }
    }

    #[test]
    fn foreign_euid_refuses_through_fd_walk() {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let dir = std::env::temp_dir().join(format!(
            "bpf-stage-euid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("probe dir");
        let real = std::fs::metadata(&dir).expect("stat probe dir").uid();
        // Our own identity verifies through the real openat/fstat walk.
        open_verified_chain(&dir, &dir, real).expect("own root verifies");
        // Any other identity refuses, exercising the same syscalls.
        let foreign = real.wrapping_add(1);
        match open_verified_chain(&dir, &dir, foreign) {
            Err(StageError::RootUntrusted { reason, .. }) => {
                assert!(reason.contains("not by the current user"), "{reason}");
            }
            other => panic!("foreign euid must refuse, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn copy_different_from_locked_source_snapshot_is_not_published() {
        let source = tempfile::tempdir().expect("source parent");
        for name in STAGED_CRATES {
            let crate_path = source.path().join("crates").join(name);
            std::fs::create_dir_all(&crate_path).expect("crate tree");
            std::fs::write(crate_path.join("Cargo.toml"), "# source snapshot\n")
                .expect("initial source");
        }
        let root = tempfile::tempdir().expect("private stage");
        let digest = hash_sources(source.path()).expect("capture source snapshot");
        let _lock =
            lock_digest(root.path(), &digest, LOCK_EX).expect("hold snapshot's digest lock");
        std::fs::write(
            source.path().join("crates/ebpf/Cargo.toml"),
            "# newer bytes\n",
        )
        .expect("edit after snapshot");
        assert!(
            publish_stage(source.path(), root.path(), &digest, euid()).is_err(),
            "only materialization of the digest whose lock is held may publish"
        );
        assert_eq!(
            std::fs::read_dir(root.path()).unwrap().count(),
            1,
            "refused copy leaves only the digest token"
        );
    }

    #[test]
    fn kernel_constants_match_host_libc() {
        // The hand-rolled UAPI values must equal the building host's
        // own headers: x86 and AArch64 assign different numbers to
        // O_DIRECTORY and O_NOFOLLOW, and staging with the wrong pair
        // fails closed (openat EINVAL on AArch64).
        assert_eq!(O_RDONLY, libc::O_RDONLY);
        assert_eq!(O_DIRECTORY, libc::O_DIRECTORY);
        assert_eq!(O_NOFOLLOW, libc::O_NOFOLLOW);
        assert_eq!(O_CLOEXEC, libc::O_CLOEXEC);
        assert_eq!(AT_FDCWD, libc::AT_FDCWD);
        assert_eq!(LOCK_SH, libc::LOCK_SH);
        assert_eq!(LOCK_EX, libc::LOCK_EX);
        assert_eq!(LOCK_NB, libc::LOCK_NB);
        assert_eq!(ENOENT, libc::ENOENT);
        assert_eq!(EACCES, libc::EACCES);
    }

    #[test]
    fn stage_errors_name_path_and_reason() {
        let error = StageError::RootUntrusted {
            path: "/var/tmp/p11scope-bpf-stage".to_string(),
            reason: "owned by uid 1, not by the current user".to_string(),
        };
        let text = error.to_string();
        assert!(text.contains("/var/tmp/p11scope-bpf-stage"), "{text}");
        assert!(text.contains("owned by uid 1"), "{text}");
        assert!(text.contains(STAGE_ROOT_ENV), "{text}");
    }
}
