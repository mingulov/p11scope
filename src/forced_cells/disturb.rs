//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Faults forced on a running capture. Nothing here knows what the disturbed
//! program calls. A moving mapping is part of the program itself:
//! `tests/fixtures/forced/move-mapping.h`.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context as _;

use crate::attach::bpf_sys::{BPF_OBJ_GET_INFO_BY_FD, bpf_raw};

/// Compile a fixture of `tests/fixtures/forced` into `into`.
pub(super) fn compile(source: &str, into: &Path, name: &str, arguments: &[&str]) -> PathBuf {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/forced");
    let output = into.join(name);
    // `-I tests/fixtures` serves the shared `pkcs11-types.h` the client
    // includes; same-directory quoted headers still resolve first.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let built = Command::new("cc")
        .args(["-O1", "-Wall", "-fno-ipa-icf"])
        .arg("-I")
        .arg(&root)
        .arg(fixtures.join(source))
        .arg("-o")
        .arg(&output)
        .args(arguments)
        .output()
        .expect("run cc");
    assert!(
        built.status.success(),
        "{source} did not compile: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    output
}

/// What happens to a library file that a running program has mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Change {
    /// A second name for the same file, taken away again later.
    HardLink,
    Chmod,
    Touch,
    /// The same bytes in a new file under the old name, as a reinstalled
    /// package leaves it.
    ReplaceSame,
    /// Another build in a new file under the old name: a package update.
    ReplaceOther,
    /// Other bytes in the same file, of the same size.
    Rewrite,
}

impl Change {
    /// Whether programs started afterwards get another file.
    pub(super) fn makes_a_new_file(self) -> bool {
        matches!(self, Self::ReplaceSame | Self::ReplaceOther)
    }
}

/// Another build of a library that behaves the same: one section has another
/// name, which nothing loads.
fn other_build(bytes: &mut [u8]) {
    let name = b"shstrtab\0";
    let at = bytes
        .windows(name.len())
        .rposition(|window| window == name)
        .expect("the library names its sections");
    bytes[at] = b'X';
}

pub(super) fn change(path: &Path, change: Change) {
    let second = path.with_extension("second");
    let replace = |edit: fn(&mut [u8])| {
        let mut bytes = std::fs::read(path)?;
        edit(&mut bytes);
        std::fs::write(&second, bytes)?;
        std::fs::set_permissions(&second, std::fs::metadata(path)?.permissions())?;
        std::fs::rename(&second, path)
    };
    match change {
        Change::HardLink => std::fs::hard_link(path, &second),
        Change::Chmod => std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)),
        // The program itself: it opens the file for writing, but does not wait.
        Change::Touch => Command::new("touch").arg(path).status().map(|status| {
            assert!(status.success(), "touch: {status}");
        }),
        Change::ReplaceSame => replace(|_| {}),
        Change::ReplaceOther => replace(other_build),
        Change::Rewrite => std::fs::read(path).and_then(|mut bytes| {
            use std::os::unix::fs::FileExt as _;
            let old = bytes.clone();
            other_build(&mut bytes);
            let at = (0..old.len()).find(|&at| old[at] != bytes[at]);
            let at = at.expect("one byte differs");
            let file = std::fs::File::options().write(true).open(path)?;
            file.write_all_at(&bytes[at..=at], at as u64)
        }),
    }
    .unwrap_or_else(|error| panic!("{change:?} of {}: {error}", path.display()));
}

/// The second half of a change that has one.
pub(super) fn change_back(path: &Path, change: Change) {
    if change == Change::HardLink {
        std::fs::remove_file(path.with_extension("second")).expect("remove the second name");
    }
}

/// Short programs started over and over on two CPUs, some of them by
/// real-time starters whose every wake interrupts a start in progress. A
/// kernel hook on a program start is then entered again while it runs, and
/// the kernel skips that run.
pub(super) struct ProgramStarts {
    starter: PathBuf,
}

impl ProgramStarts {
    pub(super) fn compile(into: &Path) -> Self {
        Self {
            starter: compile("start-burst.c", into, "start-burst", &[]),
        }
    }

    pub(super) fn burst(&self, milliseconds: u32) {
        let starter = |number: u32, pause_us: &str, priority: &str| {
            Command::new(&self.starter)
                .arg("/bin/true")
                .arg(milliseconds.to_string())
                .arg(pause_us)
                .arg((number % 2).to_string())
                .arg(priority)
                .spawn()
                .expect("spawn a program starter")
        };
        let mut running: Vec<_> = (0..12).map(|number| starter(number, "0", "0")).collect();
        running.extend((0..4).map(|number| starter(number, "300", "1")));
        for mut child in running {
            assert!(child.wait().expect("wait for a starter").success());
        }
    }
}

/// How often the kernel skipped a run of the loaded BPF programs whose name
/// starts with `prefix`; `None` when none is loaded. The kernel keeps the
/// first 15 characters of a name.
pub(super) fn hook_skips(prefix: &str) -> Option<u64> {
    #[repr(C)]
    #[derive(Default)]
    struct ById {
        id: u32,
        next_id: u32,
        open_flags: u32,
    }
    #[repr(C)]
    struct ByFd {
        fd: u32,
        info_len: u32,
        info: u64,
    }
    const GET_NEXT_ID: u32 = 11;
    const GET_FD_BY_ID: u32 = 13;
    let call = |command: u32, attr: *mut u8, size: usize| {
        // SAFETY: each attr below is the live prefix of its command.
        unsafe { bpf_raw(command, attr.cast_const(), size) }
    };
    let mut ids = ById::default();
    let mut skips = None;
    while call(GET_NEXT_ID, (&raw mut ids).cast(), size_of::<ById>()) == 0 {
        ids.id = ids.next_id;
        // The kernel refuses this command unless all but the id is zero.
        let mut wanted = ById {
            id: ids.id,
            ..ById::default()
        };
        let fd = call(GET_FD_BY_ID, (&raw mut wanted).cast(), size_of::<ById>());
        if fd < 0 {
            continue;
        }
        // SAFETY: the kernel has just handed this descriptor over.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        // `struct bpf_prog_info` up to `recursion_misses`, at byte 208; the
        // name is at byte 64.
        let mut info = [0_u64; 27];
        let mut by_fd = ByFd {
            fd: fd.as_raw_fd() as u32,
            info_len: size_of_val(&info) as u32,
            info: info.as_mut_ptr() as u64,
        };
        if call(
            BPF_OBJ_GET_INFO_BY_FD,
            (&raw mut by_fd).cast(),
            size_of::<ByFd>(),
        ) != 0
        {
            continue;
        }
        let name: Vec<u8> = info[8..10]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect();
        if name.starts_with(prefix.as_bytes()) {
            *skips.get_or_insert(0) += info[26];
        }
    }
    skips
}

/// The kernel's preemption modes, with the present one in brackets. An
/// unreadable file is an error that names the path, never a silent excuse.
pub(crate) fn kernel_preempt_modes() -> anyhow::Result<String> {
    read_preempt_modes_from(Path::new("/sys/kernel/debug/sched/preempt"))
}

fn read_preempt_modes_from(path: &Path) -> anyhow::Result<String> {
    std::fs::read_to_string(path).with_context(|| {
        format!(
            "cannot read kernel preemption modes from {}",
            path.display()
        )
    })
}

/// Ends the cell as "not tested here" on a kernel that never interrupts its own
/// code: a program start is then not entered again while a hook on it runs, so
/// the kernel has no reason to skip the hook. Distributions choose that mode for
/// many kernels before 7.0; `preempt=full` at boot changes it. Only a readable
/// file that names such a mode excuses the cell. A kernel locked down by Secure
/// Boot does not show it; the cell then tries, and without its fault it is
/// recorded as not run.
pub(super) fn needs_a_kernel_that_interrupts_itself() {
    let modes = match kernel_preempt_modes() {
        Ok(modes) => modes,
        Err(error) => {
            eprintln!("trying without knowing the kernel's mode: {error:#}");
            return;
        }
    };
    if never_interrupts_itself(&modes) {
        // On a line of its own: the test's name stands before the first output.
        println!("\nP11SCOPE_CELL_NOT_TESTED=kernel-does-not-interrupt-itself");
        panic!(
            "not tested here: the kernel does not interrupt its own code (preempt: {}), so it \
             never skips the hook",
            modes.trim()
        );
    }
}

/// The kernel lists its modes, with the present one in brackets.
fn never_interrupts_itself(modes: &str) -> bool {
    modes
        .split_whitespace()
        .any(|mode| mode == "(none)" || mode == "(voluntary)")
}

#[test]
fn only_a_mode_without_interruption_excuses_a_cell() {
    assert!(never_interrupts_itself("none (voluntary) full \n"));
    assert!(never_interrupts_itself("(none) voluntary full \n"));
    assert!(!never_interrupts_itself("none voluntary (full) \n"));
    assert!(!never_interrupts_itself("none voluntary full (lazy) \n"));
    assert!(!never_interrupts_itself(""));
}

#[test]
fn an_unreadable_preempt_file_is_an_error_that_names_it() {
    let missing = std::env::temp_dir().join("p11scope-no-such-preempt-modes");
    assert!(
        !missing.exists(),
        "the probe path must stay missing: {}",
        missing.display()
    );
    let error = read_preempt_modes_from(&missing).expect_err("a missing preempt file must error");
    assert!(
        format!("{error:#}").contains(&*missing.to_string_lossy()),
        "the error names the path: {error:#}"
    );
}

#[test]
fn a_readable_preempt_file_reports_its_modes() {
    let folder = tempfile::tempdir().expect("tempdir");
    let path = folder.path().join("preempt");
    std::fs::write(&path, "none voluntary (full)\n").expect("write the modes");
    assert_eq!(
        read_preempt_modes_from(&path).expect("a readable file"),
        "none voluntary (full)\n"
    );
}

/// Nothing was wrong, but the fault did not happen, so nothing was judged.
#[derive(Debug)]
pub(super) struct NotForced(pub(super) &'static str);

/// How often a cell tries to force its fault. A try can miss it, and
/// three misses in a row were seen on a hosted runner and in a guest.
const TRIES: u32 = 8;

/// Try until the fault happened. Only its absence is worth another try: any
/// other failure panics in `attempt` and is red at once. A cell that never got
/// its fault is recorded by the runner as not run, never as passed.
pub(super) fn until_forced<T>(mut attempt: impl FnMut() -> Result<T, NotForced>) -> T {
    let mut last = "";
    for number in 1..=TRIES {
        match attempt() {
            Ok(judged) => {
                eprintln!("forced at try {number} of {TRIES}");
                return judged;
            }
            Err(NotForced(why)) => {
                eprintln!("try {number} of {TRIES}, not forced: {why}");
                last = why;
            }
        }
    }
    println!("P11SCOPE_CELL_NOT_RUN=not-forced");
    panic!("NOT RUN, the fault could not be forced in {TRIES} tries: {last}");
}

#[test]
fn only_a_fault_that_did_not_happen_is_tried_again() {
    let mut left = 2;
    let judged = until_forced(|| {
        left -= 1;
        if left == 0 {
            Ok("judged")
        } else {
            Err(NotForced("no luck"))
        }
    });
    assert_eq!((judged, left), ("judged", 0));
    let tries_until_red = |attempt: fn() -> Result<(), NotForced>| {
        let mut tries = 0;
        let red = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            until_forced(|| {
                tries += 1;
                attempt()
            })
        }));
        (tries, red.is_err())
    };
    assert_eq!(tries_until_red(|| Err(NotForced("no luck"))), (TRIES, true));
    assert_eq!(tries_until_red(|| panic!("a call is lost")), (1, true));
}
