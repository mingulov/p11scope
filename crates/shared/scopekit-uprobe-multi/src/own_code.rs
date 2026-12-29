//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A function in memory for the self tests, for when the program's own file is
//! one that must not be linked: p11scope runs in a container itself.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::OnceLock;

/// Returns its argument. It begins with an instruction that the kernel need not
/// run out of line.
#[cfg(target_arch = "x86_64")]
const CODE: [u8; 5] = [0x90, 0x48, 0x89, 0xf8, 0xc3];
#[cfg(target_arch = "aarch64")]
const CODE: [u8; 8] = [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];

const NAME: &std::ffi::CStr = c"p11scope-self-test";

/// Whether a process shows this function as `path` in its maps. It is no library,
/// so whoever looks for libraries leaves it out.
pub fn is_own_code(path: &[u8]) -> bool {
    path.strip_prefix(b"/memfd:")
        .and_then(|name| name.strip_suffix(b" (deleted)"))
        .is_some_and(|name| name == NAME.to_bytes())
}

/// The function, mapped as a program maps its own code. It stays for as long as
/// the process: children call it as well.
#[derive(Debug)]
pub struct OwnCode {
    file: File,
    function: extern "C" fn(u64) -> u64,
}

impl OwnCode {
    /// The function to test on, if `path` must not be linked on this kernel.
    pub fn instead_of(path: &Path) -> io::Result<Option<&'static Self>> {
        if !crate::is_unsafe_to_link(path)? {
            return Ok(None);
        }
        Self::shared().map(Some)
    }

    fn shared() -> io::Result<&'static Self> {
        static SHARED: OnceLock<OwnCode> = OnceLock::new();
        if let Some(code) = SHARED.get() {
            return Ok(code);
        }
        let code = Self::new()?;
        Ok(SHARED.get_or_init(|| code))
    }

    fn new() -> io::Result<Self> {
        const MFD_NOEXEC_SEAL: libc::c_uint = 8;
        // SAFETY: a string that ends with NUL. Kernels before 6.3 do not know
        // the second flag, later ones ask for a decision about it.
        let fd = unsafe {
            match libc::memfd_create(NAME.as_ptr(), libc::MFD_CLOEXEC | MFD_NOEXEC_SEAL) {
                -1 => libc::memfd_create(NAME.as_ptr(), libc::MFD_CLOEXEC),
                fd => fd,
            }
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor that nobody else owns.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(&CODE)?;
        // SAFETY: a new mapping at an address that the kernel chooses.
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                CODE.len(),
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let start = NonNull::new(start).expect("a mapping is not at zero");
        // SAFETY: the bytes of `CODE` are such a function, and the mapping stays.
        let function =
            unsafe { std::mem::transmute::<NonNull<c_void>, extern "C" fn(u64) -> u64>(start) };
        Ok(Self { file, function })
    }

    /// The path to link. The function is at offset 0.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    pub fn function(&self) -> extern "C" fn(u64) -> u64 {
        self.function
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_function_runs_and_is_what_the_path_shows() {
        let code = OwnCode::shared().unwrap();
        assert_eq!(std::hint::black_box(code.function())(7), 7);
        assert_eq!(std::fs::read(code.path()).unwrap(), CODE);
        assert!(!crate::is_unsafe_to_link(&code.path()).unwrap());
        let shown = |maps: &[u8]| {
            let paths = maps
                .split(|byte| *byte == b'\n')
                .filter_map(|line| Some(&line[line.iter().position(|byte| *byte == b'/')?..]));
            paths.filter(|path| is_own_code(path)).count()
        };
        assert_eq!(shown(&std::fs::read("/proc/self/maps").unwrap()), 1);
        assert_eq!(shown(b"1-2 r-xp 0 00:01 7 /memfd:other (deleted)\n"), 0);
    }
}
