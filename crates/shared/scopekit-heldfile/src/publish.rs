//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Publishing a finished temporary file over a name in a held directory.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;

/// Why nothing was published.
#[derive(Debug)]
pub enum PublishError<E> {
    /// The caller's check of the final name said no.
    Refused(E),
    Rename(io::Error),
}

/// The name now holds the file. A directory sync that the filesystem cannot
/// honour does not undo that.
#[derive(Debug)]
pub struct Published {
    pub directory_synced: bool,
}

/// Renames `temp_name` to `final_name` inside `directory`, then syncs the
/// directory. `check_final` refuses a name that must not be replaced and
/// says whether anything is there. An absent name is claimed with
/// `RENAME_NOREPLACE`; a filesystem without it, or a name that appeared
/// since, is checked again before the plain rename.
pub fn publish<E>(
    directory: &File,
    temp_name: &CStr,
    final_name: &CStr,
    mut check_final: impl FnMut() -> Result<bool, E>,
) -> Result<Published, PublishError<E>> {
    let present = check_final().map_err(PublishError::Refused)?;
    let claimed = !present
        && match renameat_noreplace(directory, temp_name, directory, final_name) {
            Ok(()) => true,
            Err(error) if matches!(error.raw_os_error(), Some(libc::EEXIST | libc::EINVAL)) => {
                check_final().map_err(PublishError::Refused)?;
                false
            }
            Err(error) => return Err(PublishError::Rename(error)),
        };
    if !claimed {
        renameat(directory, temp_name, directory, final_name).map_err(PublishError::Rename)?;
    }
    Ok(Published {
        directory_synced: directory.sync_all().is_ok(),
    })
}

pub fn renameat(
    old_directory: &File,
    old_name: &CStr,
    new_directory: &File,
    new_name: &CStr,
) -> io::Result<()> {
    // SAFETY: both names are NUL-terminated and outlive the call.
    let result = unsafe {
        libc::renameat(
            old_directory.as_raw_fd(),
            old_name.as_ptr(),
            new_directory.as_raw_fd(),
            new_name.as_ptr(),
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `renameat2(..., RENAME_NOREPLACE)` through the raw syscall, so a libc
/// without the wrapper (older musl) still links. EEXIST when the new name
/// exists; EINVAL when the filesystem does not support the flag.
pub fn renameat_noreplace(
    old_directory: &File,
    old_name: &CStr,
    new_directory: &File,
    new_name: &CStr,
) -> io::Result<()> {
    // SAFETY: both names are NUL-terminated and outlive the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_directory.as_raw_fd(),
            old_name.as_ptr(),
            new_directory.as_raw_fd(),
            new_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishing_syncs_the_directory_and_a_refusal_keeps_the_temp() {
        let dir = std::env::temp_dir().join(format!("heldfile-publish-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let directory = File::open(&dir).unwrap();
        std::fs::write(dir.join("temp"), b"new").unwrap();
        let refused = publish(&directory, c"temp", c"final", || Err::<bool, _>("no"));
        assert!(matches!(refused, Err(PublishError::Refused("no"))));
        assert!(dir.join("temp").exists() && !dir.join("final").exists());
        let published = publish(&directory, c"temp", c"final", || Ok::<_, ()>(false)).unwrap();
        assert!(published.directory_synced);
        assert_eq!(std::fs::read(dir.join("final")).unwrap(), b"new");
        std::fs::remove_file(dir.join("final")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
