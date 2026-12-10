//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// One passwd row an account-drop path consumes: the account name, home
/// directory, login shell, and ids. Values come from the account database,
/// never from the environment — the child-environment rule that values
/// are never read still holds, because nothing here reads env values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PasswdRecord {
    pub(super) name: OsString,
    pub(super) home: OsString,
    pub(super) shell: OsString,
    pub(super) uid: libc::uid_t,
    pub(super) gid: libc::gid_t,
}

/// The target account's session as an account-drop path restores it:
/// passwd identity plus the supplementary group list (mirroring initgroups,
/// so the primary group is included) and the runtime directory, but only
/// when that directory is provably the account's own. Both the sudo-drop
/// path (the invoker) and `--user` (the named account) restore this shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InvokerAccount {
    pub(super) user: OsString,
    pub(super) home: OsString,
    pub(super) shell: OsString,
    pub(super) groups: Vec<libc::gid_t>,
    pub(super) xdg_runtime_dir: Option<OsString>,
}

/// Account-database probes for target-account resolution, injectable for
/// tests: `passwd` reads one passwd row by uid, `passwd_by_name` by name,
/// `grouplist` reads the initgroups list for a name, `dir_owner` reports
/// `(is_dir, owner)` for a path. Production passes the real database;
/// behavior is identical.
pub(super) struct InvokerProbes<'a> {
    pub(super) passwd: &'a dyn Fn(libc::uid_t) -> Option<PasswdRecord>,
    pub(super) passwd_by_name: &'a dyn Fn(&OsStr) -> Option<PasswdRecord>,
    pub(super) grouplist: &'a dyn Fn(&OsStr, libc::gid_t) -> Option<Vec<libc::gid_t>>,
    pub(super) dir_owner: &'a dyn Fn(&Path) -> Option<(bool, libc::uid_t)>,
}

/// What `setgroups` accepts on Linux (`NGROUPS_MAX`); a longer resolved
/// list is refused in the parent with the plain groups message rather
/// than failing inside the fork child.
pub(super) const MAX_SUPPLEMENTARY_GROUPS: usize = 65536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChildIdentity {
    pub(super) uid: libc::uid_t,
    pub(super) gid: libc::gid_t,
    pub(super) sudo_drop: Option<InvokerAccount>,
    pub(super) run_as: Option<InvokerAccount>,
}

impl ChildIdentity {
    /// The restored account session, if either account-drop path selected
    /// one: at most one of `sudo_drop` and `run_as` is ever set, because
    /// an explicit `--user` replaces the sudo default.
    pub(super) fn restored(&self) -> Option<&InvokerAccount> {
        self.sudo_drop.as_ref().or(self.run_as.as_ref())
    }

    #[cfg(test)]
    pub(super) fn for_invoker() -> io::Result<Self> {
        Self::for_run_selection(None)
    }

    /// The owned child's identity: an explicit `--user` resolves that
    /// account, otherwise the default (under sudo the invoker with its
    /// restored session, otherwise the observer itself).
    pub(super) fn for_run_selection(user: Option<&OsStr>) -> io::Result<Self> {
        let mut uids = [0; 3];
        let mut gids = [0; 3];
        // SAFETY: each call receives three valid output pointers.
        if unsafe { libc::getresuid(&mut uids[0], &mut uids[1], &mut uids[2]) } != 0
            || unsafe { libc::getresgid(&mut gids[0], &mut gids[1], &mut gids[2]) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Self::for_run_selection_with(
            uids,
            gids,
            std::env::var_os("SUDO_UID").as_deref(),
            std::env::var_os("SUDO_GID").as_deref(),
            user,
            &InvokerProbes {
                passwd: &production_passwd_lookup,
                passwd_by_name: &production_passwd_by_name,
                grouplist: &production_group_lookup,
                dir_owner: &production_dir_owner,
            },
        )
    }

    #[cfg(test)]
    pub(super) fn for_invoker_with(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        sudo_uid: Option<&OsStr>,
        sudo_gid: Option<&OsStr>,
        probes: &InvokerProbes,
    ) -> io::Result<Self> {
        Self::for_run_selection_with(uids, gids, sudo_uid, sudo_gid, None, probes)
    }

    pub(super) fn for_run_selection_with(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        sudo_uid: Option<&OsStr>,
        sudo_gid: Option<&OsStr>,
        user: Option<&OsStr>,
        probes: &InvokerProbes,
    ) -> io::Result<Self> {
        if let Some(user) = user {
            return Self::for_explicit_user(uids, gids, user, probes);
        }
        let selected = Self::from_ids(uids, gids, sudo_uid, sudo_gid)?;
        let sudo_drop = if selected.sudo_drop {
            Some(resolve_invoker_account_with(
                selected.uid,
                selected.gid,
                probes,
            )?)
        } else {
            None
        };
        Ok(Self {
            uid: selected.uid,
            gid: selected.gid,
            sudo_drop,
            run_as: None,
        })
    }

    /// The `--user` selection (owner decision RUN-USER, like `strace -u`):
    /// the named account with its groups and home environment, resolved
    /// here in the parent. Needs root; `--user root` stays root on purpose.
    /// A set-id observer is refused exactly like the default path refuses
    /// it, before the root check.
    pub(super) fn for_explicit_user(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        user: &OsStr,
        probes: &InvokerProbes,
    ) -> io::Result<Self> {
        if uids != [uids[1]; 3] || gids != [gids[1]; 3] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing owned child with set-id observer credentials",
            ));
        }
        if uids[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "--user needs root (sudo)",
            ));
        }
        let display = crate::render::escape_controls(&user.to_string_lossy()).into_owned();
        let unknown = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("--user {display}: unknown account"),
            )
        };
        // An all-digit value names a uid; anything else names an account.
        // Linux argv cannot carry NUL, but the lookup treats one as unknown
        // rather than truncating the name.
        let bytes = std::os::unix::ffi::OsStrExt::as_bytes(user);
        let record = if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) {
            // Like `from_ids`, uid 2^32-1 is no account: `setresuid(-1)`
            // would be a silent no-change, so refuse before any lookup.
            let uid: libc::uid_t = bytes
                .iter()
                .fold(0u64, |acc, digit| {
                    acc.saturating_mul(10)
                        .saturating_add(u64::from(digit - b'0'))
                })
                .try_into()
                .map_err(|_| unknown())
                .and_then(|uid: libc::uid_t| {
                    (uid != u32::MAX).then_some(uid).ok_or_else(unknown)
                })?;
            (probes.passwd)(uid).filter(|record| record.uid == uid)
        } else {
            (probes.passwd_by_name)(user)
        };
        // M3: gid 2^32-1 is no account either (like uid MAX, setresgid(-1)
        // would be a silent no-change).
        let record = record
            .filter(|record| {
                !record.name.is_empty() && record.uid != u32::MAX && record.gid != u32::MAX
            })
            .ok_or_else(unknown)?;
        // M4: only "root" and "0" may resolve to uid 0; any other spelling
        // naming uid 0 (an alias, "00", "000") refuses as unknown.
        if record.uid == 0 && bytes != b"root" && bytes != b"0" {
            return Err(unknown());
        }
        let session = finish_account_session(record.uid, &record, probes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("--user {display}: cannot resolve supplementary groups"),
            )
        })?;
        Ok(Self {
            uid: record.uid,
            gid: record.gid,
            sudo_drop: None,
            run_as: Some(session),
        })
    }

    pub(super) fn from_ids(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        sudo_uid: Option<&OsStr>,
        sudo_gid: Option<&OsStr>,
    ) -> io::Result<SelectedIdentity> {
        if uids != [uids[1]; 3] || gids != [gids[1]; 3] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing owned child with set-id observer credentials",
            ));
        }
        if uids[1] != 0 {
            if gids[1] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing owned child with root group credentials",
                ));
            }
            return Ok(SelectedIdentity {
                uid: uids[1],
                gid: gids[1],
                sudo_drop: false,
            });
        }
        let parse = |name: &str, value: Option<&OsStr>| -> io::Result<u32> {
            let value = value
                .filter(|value| {
                    !value.as_bytes().is_empty() && value.as_bytes().iter().all(u8::is_ascii_digit)
                })
                .and_then(|value| value.to_str())
                .and_then(|value| value.parse().ok())
                .filter(|value| *value != 0 && *value != u32::MAX)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("root observer requires a valid non-root {name}"),
                    )
                })?;
            Ok(value)
        };
        Ok(SelectedIdentity {
            uid: parse("SUDO_UID", sudo_uid)?,
            gid: parse("SUDO_GID", sudo_gid)?,
            sudo_drop: true,
        })
    }
}

/// Resolves the sudo-drop target account in the parent, before the fork;
/// the child only applies the resolved list through raw syscalls (name
/// service calls are not async-signal-safe). The passwd row must exist
/// and name `gid` as its primary group (message unchanged), and the
/// initgroups list must resolve to a non-empty settable list. An
/// unresolvable account refuses with a plain message before anything is
/// forked, attached, or released.
pub(super) fn resolve_invoker_account_with(
    uid: libc::uid_t,
    gid: libc::gid_t,
    probes: &InvokerProbes,
) -> io::Result<InvokerAccount> {
    // M2: the row must name the requested uid, not just a non-empty name.
    let record = (probes.passwd)(uid).filter(|record| !record.name.is_empty() && record.uid == uid);
    let Some(record) = record else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SUDO_UID/SUDO_GID do not name one existing account",
        ));
    };
    if record.gid != gid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SUDO_UID/SUDO_GID do not name one existing account",
        ));
    }
    finish_account_session(uid, &record, probes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot resolve supplementary groups for the sudo invoker",
        )
    })
}

/// The initgroups list plus the provable runtime directory for a resolved
/// passwd row, shared by the sudo-drop and `--user` paths. `None` names a
/// group list that cannot be applied (unresolvable, empty, or past the
/// kernel limit); each caller phrases that refusal for its own selection.
/// An unprovable runtime dir is skipped, never a refusal.
pub(super) fn finish_account_session(
    uid: libc::uid_t,
    record: &PasswdRecord,
    probes: &InvokerProbes,
) -> Option<InvokerAccount> {
    let mut groups = (probes.grouplist)(&record.name, record.gid).unwrap_or_default();
    groups.sort_unstable();
    groups.dedup();
    if groups.is_empty() || groups.len() > MAX_SUPPLEMENTARY_GROUPS {
        return None;
    }
    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    let xdg_runtime_dir = match (probes.dir_owner)(&runtime_dir) {
        Some((true, owner)) if owner == uid => Some(runtime_dir.into_os_string()),
        _ => None,
    };
    Some(InvokerAccount {
        user: record.name.clone(),
        home: record.home.clone(),
        shell: record.shell.clone(),
        groups,
        xdg_runtime_dir,
    })
}

/// The `--user` preflight `main` runs before `run_owned` does anything:
/// needs root, a non-set-id observer, and a resolvable account with a
/// settable group list. On success the spawn resolves the same selection
/// again; a database change in between still refuses at the spawn, with
/// the same plain message but the spawn's exit status.
pub fn check_run_user(user: &OsStr) -> Result<(), String> {
    ChildIdentity::for_run_selection(Some(user))
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Copies one passwd string field out of the `getpwuid_r` buffer.
pub(super) unsafe fn passwd_field(value: *mut libc::c_char) -> Option<OsString> {
    if value.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees a live NUL-terminated string.
    let bytes = unsafe { std::ffi::CStr::from_ptr(value) }.to_bytes();
    Some(OsStr::from_bytes(bytes).to_os_string())
}

pub(super) fn production_passwd_lookup(uid: libc::uid_t) -> Option<PasswdRecord> {
    passwd_lookup(|account, buffer, len, result| {
        // SAFETY: account, buffer, and result are valid writable storage for getpwuid_r.
        unsafe { libc::getpwuid_r(uid, account, buffer, len, result) }
    })
}

/// One passwd row by account name, for `--user`, via `getpwnam_r`. A name
/// that cannot reach the lookup (an embedded NUL, impossible from argv)
/// resolves to no account rather than a truncated one.
pub(super) fn production_passwd_by_name(user: &OsStr) -> Option<PasswdRecord> {
    let name = CString::new(user.as_bytes()).ok()?;
    passwd_lookup(|account, buffer, len, result| {
        // SAFETY: account, buffer, and result are valid writable storage
        // for getpwnam_r; name is NUL-terminated.
        unsafe { libc::getpwnam_r(name.as_ptr(), account, buffer, len, result) }
    })
}

/// One passwd row through a reentrant lookup, growing the buffer on
/// `ERANGE` up to 1 MiB. Returns `None` on any lookup failure.
pub(super) fn passwd_lookup(
    fill: impl Fn(*mut libc::passwd, *mut libc::c_char, usize, *mut *mut libc::passwd) -> libc::c_int,
) -> Option<PasswdRecord> {
    let mut capacity = 16 * 1024;
    loop {
        let mut account = unsafe { std::mem::zeroed::<libc::passwd>() };
        let mut result = std::ptr::null_mut();
        let mut buffer = vec![0; capacity];
        let status = fill(
            &mut account,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        );
        if status == libc::ERANGE {
            capacity *= 2;
            if capacity > 1024 * 1024 {
                return None;
            }
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: on success the pointers name NUL-terminated strings owned by `buffer`.
        return Some(PasswdRecord {
            name: unsafe { passwd_field(account.pw_name) }?,
            home: unsafe { passwd_field(account.pw_dir) }?,
            shell: unsafe { passwd_field(account.pw_shell) }?,
            uid: account.pw_uid,
            gid: account.pw_gid,
        });
    }
}

/// The initgroups list for `user` with primary group `gid`, mirroring
/// what a direct login would set: `getgrouplist` includes `gid` itself.
pub(super) fn production_group_lookup(user: &OsStr, gid: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let name = CString::new(user.as_bytes()).ok()?;
    let mut capacity: usize = 16;
    loop {
        let mut groups = vec![0 as libc::gid_t; capacity];
        let mut count = capacity as libc::c_int;
        // SAFETY: name is NUL-terminated; groups and count are valid writable storage.
        let status =
            unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut count) };
        if status == -1 {
            let needed = usize::try_from(count).unwrap_or(0);
            if needed <= capacity || needed > MAX_SUPPLEMENTARY_GROUPS {
                return None;
            }
            capacity = needed;
            continue;
        }
        groups.truncate(usize::try_from(count).unwrap_or(0).min(groups.len()));
        return Some(groups);
    }
}

pub(super) fn production_dir_owner(path: &Path) -> Option<(bool, libc::uid_t)> {
    // M1: the runtime dir proves only under a trusted /run/user (root-owned,
    // not group/other-writable, not a symlink); a symlink at the target is
    // not a dir (lstat, never stat).
    if !runtime_dir_parent_trusted(Path::new("/run/user")) {
        return None;
    }
    let metadata = std::fs::symlink_metadata(path).ok()?;
    Some((metadata.is_dir(), metadata.uid()))
}

/// Whether a `/run/user`-style parent may vouch for a runtime dir: a real
/// dir (not a symlink), owned by root, not group/other-writable.
pub(super) fn runtime_dir_parent_trusted(parent: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    if metadata.uid() != 0 {
        return false;
    }
    metadata.mode() & 0o022 == 0
}

/// Whether `run` withholds an environment variable from its owned child.
/// The child otherwise inherits the observer's environment unchanged, so the
/// workload behaves exactly as without p11scope. Only p11scope's own control
/// inputs are withheld, by name (values are never inspected here):
/// - `SUDO_*`: the whole sudo namespace (`SUDO_UID`/`SUDO_GID` consumed as
///   the default target-account selection, plus `SUDO_USER`,
///   `SUDO_COMMAND`, `SUDO_HOME`, `SUDO_TTY`, and any future addition).
///   They describe the observer's launch, not the workload; a bare
///   execution has none, so keeping any of them would mislead the child.
/// - `P11SCOPE_*`: p11scope's own control namespace (observer and test
///   controls); never workload input, and passing them on would confuse a
///   nested p11scope run.
pub(super) fn child_env_controlled(name: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = name.as_bytes();
    bytes.starts_with(b"SUDO_") || bytes.starts_with(b"P11SCOPE_")
}

/// The owned child's environment: the observer's variables unchanged,
/// except [`child_env_controlled`]. Names are matched; values pass
/// through opaquely and are never read or logged.
pub(super) fn child_environment(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> io::Result<Vec<CString>> {
    variables
        .into_iter()
        .filter(|(name, _)| !child_env_controlled(name))
        .map(|(name, value)| {
            let mut entry = name.into_vec();
            entry.push(b'=');
            entry.extend(value.into_vec());
            CString::new(entry).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "environment contains NUL")
            })
        })
        .collect()
}

/// The one stderr line naming variables withheld from the owned child,
/// or `None` when nothing was withheld. Names only, sorted and escaped;
/// values are never included (environment values are never captured).
pub(super) fn child_env_removal_notice(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Option<String> {
    let mut removed: Vec<String> = variables
        .into_iter()
        .filter(|(name, _)| child_env_controlled(name))
        .map(|(name, _)| crate::render::escape_controls(&name.to_string_lossy()).into_owned())
        .collect();
    removed.sort();
    removed.dedup();
    if removed.is_empty() {
        return None;
    }
    Some(format!(
        "p11scope: run: removed {} environment variable{} from the child: {}",
        removed.len(),
        if removed.len() == 1 { "" } else { "s" },
        removed.join(", ")
    ))
}

/// The `-v` removal notice for a spawn: `Some` only when verbose and a
/// controlled variable was actually withheld. Without `-v` the spawn
/// stays quiet even when variables were removed.
pub(super) fn verbose_removal_notice(
    verbose: bool,
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Option<String> {
    verbose
        .then(|| child_env_removal_notice(variables))
        .flatten()
}

/// The sudo-drop environment overrides: `USER`/`LOGNAME` always, `HOME`
/// and `SHELL` from the invoker's passwd row when the row names them,
/// `XDG_RUNTIME_DIR` when the runtime directory is provably the
/// invoker's own. Names and values alike come from the account database
/// and these fixed override names — never from reading the inherited
/// environment's values. An empty passwd field leaves the inherited
/// value alone rather than writing an empty one.
pub(super) fn drop_env_overrides(drop: &InvokerAccount) -> Vec<(OsString, OsString)> {
    let mut overrides = Vec::with_capacity(5);
    overrides.push((OsString::from("USER"), drop.user.clone()));
    overrides.push((OsString::from("LOGNAME"), drop.user.clone()));
    if !drop.home.is_empty() {
        overrides.push((OsString::from("HOME"), drop.home.clone()));
    }
    if !drop.shell.is_empty() {
        overrides.push((OsString::from("SHELL"), drop.shell.clone()));
    }
    if let Some(dir) = &drop.xdg_runtime_dir {
        overrides.push((OsString::from("XDG_RUNTIME_DIR"), dir.clone()));
    }
    overrides
}

/// Drops `MAIL` from an already-filtered child environment. The account
/// database names no mailbox, so on an account-drop path the inherited
/// value (under sudo, root's mailbox) would misdescribe the new account;
/// without a drop the inherited value already describes the child and is
/// kept. Name-matched; the value is never read.
pub(super) fn strip_drop_mail(environment: &mut Vec<CString>) {
    environment.retain(|entry| {
        entry
            .to_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .is_none_or(|name| name != b"MAIL")
    });
}

/// Drops an inherited `XDG_RUNTIME_DIR` from an already-filtered child
/// environment on every account-drop path, before the overrides re-add
/// only a provable directory. The inherited value names the observer's
/// runtime dir (under sudo, root's `/run/user/0`), which would misdescribe
/// the new account; without a drop the inherited value already describes
/// the child and is kept. Name-matched; the value is never read.
pub(super) fn strip_drop_xdg_runtime_dir(environment: &mut Vec<CString>) {
    environment.retain(|entry| {
        entry
            .to_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .is_none_or(|name| name != b"XDG_RUNTIME_DIR")
    });
}

/// Applies account-drop overrides to an already-filtered child environment:
/// every entry naming an overridden variable is replaced by the
/// account-database value. An empty override list changes nothing, so
/// the non-drop path keeps byte-identical passthrough.
pub(super) fn apply_env_overrides(
    environment: &mut Vec<CString>,
    overrides: &[(OsString, OsString)],
) -> io::Result<()> {
    if overrides.is_empty() {
        return Ok(());
    }
    environment.retain(|entry| {
        let name = entry
            .to_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .unwrap_or_default();
        !overrides.iter().any(|(key, _)| key.as_bytes() == name)
    });
    for (name, value) in overrides {
        let mut entry = name.clone().into_vec();
        entry.push(b'=');
        entry.extend(value.clone().into_vec());
        environment.push(CString::new(entry).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment override contains NUL",
            )
        })?);
    }
    Ok(())
}

/// The one `-v` line naming the sudo-drop identity. Plain text, one
/// line, stderr only: the command spelling is the operator's own argv
/// and the user is the passwd name, never `SUDO_USER`, with its uid.
/// Both are escaped, so a hostile argv or account name cannot inject a
/// terminal escape.
pub(super) fn sudo_drop_notice(program: &OsStr, user: &OsStr, uid: libc::uid_t) -> String {
    format!(
        "running {} as {} (uid {}) (groups and home restored)",
        crate::render::escape_controls(&program.to_string_lossy()),
        crate::render::escape_controls(&user.to_string_lossy()),
        uid
    )
}

/// The one `-v` line naming the `--user` identity: the requested account
/// with its uid, likewise escaped and stderr-only.
pub(super) fn run_as_notice(program: &OsStr, user: &OsStr, uid: libc::uid_t) -> String {
    format!(
        "running {} as {} (uid {})",
        crate::render::escape_controls(&program.to_string_lossy()),
        crate::render::escape_controls(&user.to_string_lossy()),
        uid
    )
}

#[repr(C)]
pub(super) struct CapHeader {
    pub(super) version: u32,
    pub(super) pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct CapData {
    pub(super) effective: u32,
    pub(super) permitted: u32,
    pub(super) inheritable: u32,
}

pub(super) unsafe fn last_errno() -> i32 {
    // SAFETY: errno storage is thread-local and readable in this post-fork thread.
    unsafe { *libc::__errno_location() }
}

/// Closes every descriptor from 3 up except `keep`, then marks the kept ones
/// close-on-exec, in a fork child before it can block (DR-RUN-FD).
///
/// Close-on-exec alone is not enough before the exec. A child waiting behind
/// its release barrier, or stopped there, never execs, and until it does it
/// pins whatever the parent had open at the fork: in particular the handoff
/// pipes of a sibling another thread was spawning at that moment. That
/// sibling's exec EOF then never arrives, and its release runs into the
/// deadline although its command is already running.
///
/// Async-signal-safe: stack data and raw syscalls only. Keep entries below 3
/// are ignored: stdio is never closed, and Rust std reopens /dev/null on any
/// closed fd 0-2 at startup, so a keep below 3 can only name stdio itself.
pub(super) unsafe fn close_inherited_descriptors<const N: usize>(
    mut keep: [i32; N],
    use_close_range: bool,
) -> std::result::Result<(), i32> {
    // Insertion sort: N is tiny and this runs after fork.
    for index in 1..N {
        let mut at = index;
        while at > 0 && keep[at - 1] > keep[at] {
            keep.swap(at - 1, at);
            at -= 1;
        }
    }
    let mut closer = GapCloser {
        use_close_range,
        enum_dir: ENUM_DIR_UNOPENED,
    };
    let mut first = 3u32;
    for fd in keep {
        let Ok(fd) = u32::try_from(fd) else {
            continue;
        };
        if fd < first {
            continue;
        }
        if fd > first {
            unsafe { closer.close(first, fd - 1, &keep) }?;
        }
        first = fd + 1;
    }
    unsafe { closer.close(first, u32::MAX, &keep) }?;
    for fd in keep {
        if fd > 2 && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(unsafe { last_errno() });
        }
    }
    // The enumeration handle is this close's own tool, not a kept pipe: the
    // pre-exec child must not hold it at its barrier.
    if closer.enum_dir > 2 {
        unsafe { libc::close(closer.enum_dir) };
    }
    Ok(())
}

/// `GapCloser::enum_dir` before the fallback first needs it.
pub(super) const ENUM_DIR_UNOPENED: i32 = -2;

/// The closer's per-run state, on the fork child's stack. `close_range` is
/// tried until it is refused; from then on every gap uses the fallback, so a
/// later `close_range` success can never close the enumeration handle. That
/// handle opens only on the first refusal: the common path costs no
/// `/proc` lookup per spawn.
pub(super) struct GapCloser {
    pub(super) use_close_range: bool,
    /// The child's own `/proc/self/fd` handle: `ENUM_DIR_UNOPENED` until the
    /// fallback first runs, then the handle or -1 (unavailable: each gap
    /// degrades to the bounded sweep).
    pub(super) enum_dir: i32,
}

impl GapCloser {
    /// Closes `first..=last`. A fork child has a private descriptor table, so
    /// plain `close_range` (no CLOSE_RANGE_UNSHARE) closes exactly this
    /// child's copies. Where `close_range` is unavailable (ENOSYS before
    /// Linux 5.9) or denied (a seccomp policy answering EPERM), close exactly
    /// the enumerated open descriptors in range: a bounded sweep to the soft
    /// RLIMIT_NOFILE would miss inheritable descriptors above the current
    /// limit (opened before the limit was lowered) and leak them into the
    /// workload. Only when `/proc` is unavailable, sweep one by one to the
    /// hard limit. Async-signal-safe: raw syscalls and stack data only.
    pub(super) unsafe fn close(
        &mut self,
        first: u32,
        last: u32,
        keep: &[i32],
    ) -> std::result::Result<(), i32> {
        if self.use_close_range {
            if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) } == 0 {
                return Ok(());
            }
            let errno = unsafe { last_errno() };
            if errno != libc::ENOSYS && errno != libc::EPERM {
                return Err(errno);
            }
            self.use_close_range = false;
        }
        if self.enum_dir == ENUM_DIR_UNOPENED {
            self.enum_dir = unsafe { open_own_fd_enumeration(keep) };
        }
        if unsafe { close_enumerated_range(first, last, self.enum_dir) } {
            return Ok(());
        }
        unsafe { close_sweep_range(first, last) }
    }
}

/// Opens the fork child's own `/proc/self/fd` for the fallback enumeration.
/// Runs in the child: a pre-fork handle would view the parent's live table,
/// which churns under parallelism and diverges as this child closes, so
/// entries would be missed. When the table is dense under a lowered
/// RLIMIT_NOFILE and no free number exists (EMFILE), closes one sacrificial
/// non-keep descriptor below the soft limit — doomed anyway — to free a
/// number first. Async-signal-safe: raw syscalls and stack data only, no
/// allocation. Returns -1 when `/proc` is unavailable or no number can be
/// freed, in which case the fallback degrades to the bounded sweep.
pub(super) unsafe fn open_own_fd_enumeration(keep: &[i32]) -> i32 {
    // "/proc/self/fd" with its NUL, passed to raw open without allocation.
    const SELF_FD: &[u8; 14] = b"/proc/self/fd\0";
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: raw open of a static path; O_CLOEXEC so the handle never
    // survives an untimely exec.
    let dir = unsafe { libc::open(SELF_FD.as_ptr().cast(), flags) };
    if dir >= 0 {
        return dir;
    }
    if unsafe { last_errno() } != libc::EMFILE {
        return -1;
    }
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut limit,
        )
    } != 0
    {
        return -1;
    }
    // EMFILE means every number below the soft limit is open, so a victim
    // is found within a handful of probes (or every one is a keep, and
    // there is honestly no room).
    let soft = limit.rlim_cur.min(1 << 20) as u32;
    let mut victim = 3u32;
    while victim < soft {
        if !keep.contains(&(victim as i32)) {
            // SAFETY: fcntl probe of one number, then its close.
            if unsafe { libc::fcntl(victim as i32, libc::F_GETFD) } >= 0 {
                unsafe { libc::close(victim as i32) };
                break;
            }
        }
        victim += 1;
    }
    if victim >= soft {
        return -1;
    }
    // SAFETY: as above; the freed number below the soft limit is taken.
    let dir = unsafe { libc::open(SELF_FD.as_ptr().cast(), flags) };
    if dir >= 0 { dir } else { -1 }
}

/// Closes exactly the open descriptors in `first..=last` but `enum_dir`
/// itself, listed from the child's own `/proc/self/fd` handle with raw
/// `getdents64` into a stack buffer (the way glibc's closefrom does it).
/// Async-signal-safe: raw syscalls and stack data only, no allocation.
/// Collects the whole in-range set before closing anything. procfs positions
/// this directory by descriptor number, so closing mid-scan would not skip
/// entries there; collecting first just keeps the scan independent of that
/// filesystem detail, at the price of a bounded set. Returns false on any
/// enumeration error or an overfull set (more than 8192 in range), so the
/// caller falls back to the bounded sweep.
pub(super) unsafe fn close_enumerated_range(first: u32, last: u32, enum_dir: i32) -> bool {
    if enum_dir < 0 {
        return false;
    }
    // Rewind: every gap scans the handle from the start (a previous gap left
    // it at EOF). A failed rewind degrades to the bounded sweep.
    // SAFETY: lseek on the live enumeration handle with constant arguments.
    if unsafe { libc::lseek(enum_dir, 0, libc::SEEK_SET) } != 0 {
        return false;
    }
    let mut listed = [0u32; 8192];
    let mut count = 0usize;
    let mut entries = [0u8; 4096];
    loop {
        // SAFETY: getdents64 fills the stack buffer; enum_dir is the live
        // child-owned handle, never closed before this scan.
        let filled = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                enum_dir,
                entries.as_mut_ptr(),
                entries.len(),
            )
        };
        if filled == 0 {
            break;
        }
        if filled < 0 {
            return false;
        }
        let filled = filled as usize;
        let mut at = 0;
        while at + 19 < filled {
            // linux_dirent64: d_ino u64, d_off i64, d_reclen u16 at 16,
            // d_type u8 at 18, NUL-terminated d_name at 19. Plain byte
            // reads: the stack buffer is only 1-aligned.
            let reclen = u16::from_ne_bytes([entries[at + 16], entries[at + 17]]) as usize;
            if reclen == 0 {
                return false;
            }
            let name = at + 19;
            let limit = at.saturating_add(reclen).min(filled);
            let mut end = name;
            while end < limit && entries[end] != 0 {
                end += 1;
            }
            if end < limit {
                let mut fd = 0u64;
                let mut digits = 0u32;
                for byte in &entries[name..end] {
                    // Non-numeric names (`.`, `..`) never name a descriptor.
                    if !byte.is_ascii_digit() {
                        digits = 0;
                        break;
                    }
                    fd = fd
                        .saturating_mul(10)
                        .saturating_add(u64::from(*byte - b'0'));
                    if fd > u64::from(u32::MAX) {
                        digits = 0;
                        break;
                    }
                    digits += 1;
                }
                if digits > 0 {
                    let fd = fd as u32;
                    if fd >= first && fd <= last && fd != enum_dir as u32 {
                        if count == listed.len() {
                            return false;
                        }
                        listed[count] = fd;
                        count += 1;
                    }
                }
            }
            at = at.saturating_add(reclen);
        }
        // Well-formed batches tile exactly; a short batch is malformed.
        if at != filled {
            return false;
        }
    }
    for listed in &listed[..count] {
        // Each number was listed exactly once above; Linux close never
        // needs a retry.
        unsafe { libc::close(*listed as i32) };
    }
    true
}

/// Sweeps `first..=last` closed one descriptor at a time, up to the hard
/// RLIMIT_NOFILE capped at 2^20 (fs.nr_open). Last resort when `/proc` is
/// unavailable: the hard limit still bounds every number the process could
/// hold below fs.nr_open, but not an inheritable descriptor above it (only
/// the enumeration reaches those). Async-signal-safe.
pub(super) unsafe fn close_sweep_range(first: u32, last: u32) -> std::result::Result<(), i32> {
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut limit,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let end = limit.rlim_max.min(1 << 20) as u32;
    let mut fd = first;
    while fd < end && fd <= last {
        // EBADF for a free slot is expected; Linux close never needs a retry.
        unsafe { libc::close(fd as i32) };
        fd += 1;
    }
    Ok(())
}

pub(super) unsafe fn harden_owned_child(identity: &ChildIdentity) -> std::result::Result<(), i32> {
    if unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if let Some(drop) = identity.restored() {
        // Before setresgid/setresuid: only root may change the group list.
        // The list was resolved in the parent (name service calls are not
        // async-signal-safe); the child only applies it.
        if unsafe { libc::syscall(libc::SYS_setgroups, drop.groups.len(), drop.groups.as_ptr()) }
            != 0
        {
            return Err(unsafe { last_errno() });
        }
    }
    if unsafe {
        libc::syscall(
            libc::SYS_setresgid,
            identity.gid,
            identity.gid,
            identity.gid,
        )
    } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_setresuid,
                identity.uid,
                identity.uid,
                identity.uid,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let mut uids = [0; 3];
    let mut gids = [0; 3];
    let mut actual_caps = [CapData {
        effective: u32::MAX,
        permitted: u32::MAX,
        inheritable: u32::MAX,
    }; 2];
    if unsafe {
        libc::syscall(
            libc::SYS_getresuid,
            uids.as_mut_ptr(),
            uids.as_mut_ptr().add(1),
            uids.as_mut_ptr().add(2),
        )
    } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_getresgid,
                gids.as_mut_ptr(),
                gids.as_mut_ptr().add(1),
                gids.as_mut_ptr().add(2),
            )
        } != 0
        || unsafe { libc::syscall(libc::SYS_capget, &mut header, actual_caps.as_mut_ptr()) } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if uids != [identity.uid; 3]
        || gids != [identity.gid; 3]
        || !unsafe { child_groups_match(identity) }
        || actual_caps
            .iter()
            .any(|caps| caps.effective != 0 || caps.permitted != 0 || caps.inheritable != 0)
        || unsafe { libc::syscall(libc::SYS_prctl, libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
    {
        return Err(libc::EPERM);
    }
    Ok(())
}

/// Proves the child runs with the intended group list. The non-drop
/// child keeps whatever it inherited, so there is nothing to prove;
/// the account-dropped child must show exactly the restored list. The
/// count check is unbounded; the exact sorted compare runs when the
/// list fits a small stack buffer (beyond that the count stands alone).
/// The parent sorts the expected list; the child sorts its readback the
/// same way. Async-signal-safe: stack data and raw syscalls only —
/// `identity` is read-only mapped memory, never a lock.
pub(super) unsafe fn child_groups_match(identity: &ChildIdentity) -> bool {
    const STACK_GROUPS: usize = 128;
    let Some(drop) = identity.restored() else {
        return true;
    };
    let expected = drop.groups.as_slice();
    // SAFETY: raw getgroups syscalls; the stack buffer is valid writable storage.
    let count = unsafe { libc::syscall(libc::SYS_getgroups, 0, std::ptr::null::<libc::gid_t>()) };
    if count < 0 || usize::try_from(count).unwrap_or(usize::MAX) != expected.len() {
        return false;
    }
    if expected.len() > STACK_GROUPS {
        return true;
    }
    let mut actual = [0 as libc::gid_t; STACK_GROUPS];
    let read = unsafe { libc::syscall(libc::SYS_getgroups, expected.len(), actual.as_mut_ptr()) };
    if read < 0 || usize::try_from(read).unwrap_or(usize::MAX) != expected.len() {
        return false;
    }
    let actual = &mut actual[..expected.len()];
    for index in 1..actual.len() {
        let mut at = index;
        while at > 0 && actual[at - 1] > actual[at] {
            actual.swap(at - 1, at);
            at -= 1;
        }
    }
    let actual: &[libc::gid_t] = actual;
    actual == expected
}

#[cfg(test)]
thread_local! {
    /// Runs once in the parent right after the next fork on this thread,
    /// while the new child's handoff pipe ends are still open here: the
    /// window in which a concurrent sibling fork inherits them.
    pub(super) static AFTER_FORK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The production parent-death signal for an owned child: SIGCONT. When
/// the observer dies — exit, abort, SIGKILL, panic — the kernel delivers
/// it to the child: a child the pause holds stopped resumes, and a
/// running child never notices (SIGCONT to an unstopped process is a
/// no-op). Never a killing signal: the observed program outlives its
/// observer. No parent-pid check: if the observer were already gone,
/// nothing could have stopped this child, so a lost resume is
/// impossible. Applied first thing in the fork child and again after the
/// identity change, which may clear it. Test builds overwrite this with
/// the SIGKILL arm below unless they opt out with
/// [`spawn_with_production_parent_death`].
pub(super) unsafe fn arm_parent_death_continue() -> std::result::Result<(), i32> {
    // SAFETY: raw prctl syscall only; async-signal-safe after fork.
    if unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGCONT,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    Ok(())
}

/// Test builds only: tie an owned fork child's life to the test thread that
/// forked it. A test binary killed without unwinding (a harness `timeout`,
/// SIGINT, SIGKILL, an abort) runs no `Drop`, and an owned child leads its
/// own session, so nothing else ends it: a running pre-exec child still
/// exits on release-pipe EOF, but one a test left stopped (SIGSTOP) or a
/// released command lives on, adopted by init (DR-LEAKED-STOPPED-HOLD).
/// SIGKILL is the parent-death signal because it also ends a stopped child.
/// Applied first thing in the fork child and again after the identity
/// change, which may clear it, in both cases after the production SIGCONT
/// arm above so the test arm wins. A parent that
/// already died before the prctl is caught by the parent-pid check, and a
/// probe that observes production parent-death behaviour
/// opts out with [`spawn_with_production_parent_death`].
#[cfg(test)]
pub(super) unsafe fn die_with_test_parent(parent: libc::pid_t) -> std::result::Result<(), i32> {
    // SAFETY: raw prctl/getppid syscalls only; async-signal-safe after fork.
    if unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if unsafe { libc::getppid() } != parent {
        unsafe { libc::_exit(127) };
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Whether the next `OwnedChild::spawn` on this thread ties the child
    /// to this thread's life ([`die_with_test_parent`]). On by default in
    /// test builds.
    pub(super) static TEST_PARENT_DEATH_SIGNAL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(true) };
}

/// Spawns as a release build does, without the test-only parent-death
/// signal: for probes that observe what happens to an owned child when the
/// observer itself dies.
#[cfg(test)]
pub(crate) fn spawn_with_production_parent_death(
    program: OsString,
    args: Vec<OsString>,
) -> io::Result<OwnedChild> {
    TEST_PARENT_DEATH_SIGNAL.with(|on| on.set(false));
    let spawned = OwnedChild::spawn(program, args);
    TEST_PARENT_DEATH_SIGNAL.with(|on| on.set(true));
    spawned
}

#[cfg(test)]
pub(super) fn run_after_fork_hook() {
    if let Some(hook) = AFTER_FORK_HOOK.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

// Class guard (test builds only): set while the current test
// thread holds `ActualSignalTestGuard`.
#[cfg(test)]
thread_local! {
    pub(super) static SIGNAL_TEST_HOLDING: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
