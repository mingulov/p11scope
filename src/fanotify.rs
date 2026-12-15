//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Kernel file-open learning (learn-file lane, C2-FD): a fanotify drain
//! watches every open on every real filesystem, proves at most once per
//! file whether the opened bytes export a PKCS#11 entry point, and hands
//! provider-positive files — already held open, so the exact bytes survive
//! the loading process — to the engine for pin/prove/attach through the
//! existing pre-arm path. No BPF changes, no alive window, no vendor or
//! path lists. Event fds, pidfds and readlink strings of files that fail
//! the provider test never leave this module.

use crate::process::LoaderPid;
use crate::process::metered_io;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};

/// Per-capture cap on staged learned files (spike C2 plan): beyond it the
/// engine refuses loudly with the aggregate cap gap, never silently.
pub(crate) const LEARNED_FILES_PER_CAPTURE_CAP: usize = 32;

/// Bound on the drain's per-file decision cache: negatives past the cap are
/// forgotten (a re-check is just work), staged providers never are. Sized
/// for a busy desktop's working set of distinct opened files (a build
/// tree, a mail store, a package cache): a cap below that set clears the
/// negatives every few thousand opens and turns every repeat open back
/// into a full check, which is what lets the finite kernel queue
/// overflow under ordinary churn. One entry is a 40-byte key plus a bool.
pub(crate) const LEARN_CACHE_CAP: usize = 65536;

/// Channel depth between the drain thread and the engine: the drain blocks
/// past it, so overload degrades to kernel queue overflow (a named gap),
/// never to silent loss.
const LEARN_CHANNEL_DEPTH: usize = 64;

/// Bound on learner workers that open mounts: the arming mark pass and
/// the end-of-capture drain join each wait at most this long. A hung
/// mount (unreachable NFS/CIFS, dead FUSE) must never wedge the start
/// before `capturing:` or the report at the end. On timeout the worker
/// is detached and the loss is reported so the engine files the named
/// overflow/unavailable gap.
const LEARN_WORKER_BOUND: std::time::Duration = std::time::Duration::from_secs(1);

/// Runs `work` on a named helper thread, waiting at most `bound` for
/// it: `Some` when it finishes in time, `None` on timeout (the helper
/// handle is dropped, which detaches the thread, so it finishes on
/// its own holding only its own fds — and the caller never blocks
/// past the bound), on spawn failure, or on panic. The arming mark
/// pass uses this so a hung mount cannot wedge the start; the end
/// join applies the same bound through the drain's done channel below.
fn run_with_bound<T: Send + 'static>(
    name: &str,
    bound: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    let helper = std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let _ = tx.send(work());
        });
    let helper = match helper {
        Ok(helper) => helper,
        Err(_) => return None,
    };
    match rx.recv_timeout(bound) {
        Ok(value) => {
            let _ = helper.join();
            Some(value)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = helper.join();
            None
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            // Dropping the handle detaches the helper; forgetting it
            // would leave the thread joinable (leaked) instead.
            drop(helper);
            None
        }
    }
}

/// How many open bytes prove (or refuse) ELF identity before the bounded
/// export parse runs.
const ELF_MAGIC_LEN: usize = 64;

/// `fanotify_event_metadata` is 24 bytes; libc exposes the struct but no
/// length constant, so the parser uses its size directly.
const FANOTIFY_META_LEN: usize = std::mem::size_of::<libc::fanotify_event_metadata>();
/// `FANOTIFY_METADATA_VERSION` (libc exposes no constant): every record
/// the parser accepts carries it.
const FANOTIFY_METADATA_VERSION: u8 = 3;

/// One provider file the drain proved on held bytes: the open fd pins the
/// exact inode across process death, rename and delete, so the engine's
/// pin opens `/proc/self/fd/N` and never re-resolves a pathname.
pub(crate) struct LearnedCandidate {
    /// Held `O_RDONLY` event fd. Pins the file; the pin worker opens
    /// `/proc/self/fd/N` while this is alive.
    pub(crate) file: std::fs::File,
    /// `st_dev`/`st_ino` of the held fd: the kernel identity of the file
    /// that was actually opened. Display only travels beside it.
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    /// Readlink of the event fd at first sight: display spelling only,
    /// never opened, never identity.
    pub(crate) display_path: String,
    /// `/proc/<loader>/exe` at first sight, or the finite reason below.
    pub(crate) loader_exe: Option<String>,
    pub(crate) loader_unknown_reason: Option<&'static str>,
    /// The loading process's pinned incarnation at first sight,
    /// captured from the event pidfd while it provably still lived
    /// (pid, start time, mount namespace). Staging resolves the held
    /// fd's mount through this process's mount table only while the
    /// pin still verifies — exit, PID reuse or a namespace move
    /// refuses with the named gap instead of consulting another
    /// process's table. `None` when the loader was already gone (the
    /// metadata pid still tallies the load, but never authorizes a
    /// lookup), and always `None` for run-learned files, which keep
    /// proving through the observer table: the loader fallback is
    /// drain-only by scope, so a run-learned file on a foreign mount
    /// still skips with the named missing-mount reason instead of
    /// healing.
    pub(crate) loader_pid: Option<LoaderPid>,
    /// Synthesized by owned-run scan learning (E1) rather than the
    /// fanotify drain: the proving mapper is a transient descendant,
    /// so transient scan coverage does not exempt the file from
    /// staging (the drain's exemption assumes a stable mapper).
    pub(crate) run_learned: bool,
    /// The proving view was still retained when the proof was taken:
    /// a run-learned file from a retained prover over a scan-covered
    /// key stages silently (ordinary discovery already observes its
    /// calls), while a transient prover's staging still owes the
    /// first-use row. Always false for drain candidates.
    pub(crate) proving_retained: bool,
}

/// Drain-to-engine messages. `Load` tallies post-send opens so the staged
/// note counts the missed runs; it carries no fd and no path.
pub(crate) enum LearnMsg {
    Candidate(LearnedCandidate),
    Load {
        dev: u64,
        ino: u64,
        pid: u32,
    },
    /// A proof stayed unproven on a file that sat still under it:
    /// the engine files one gap row per fixed name plus the
    /// aggregate count. Sent once per generation (with the doubt
    /// park); carries the fixed name only, never a path or bytes.
    ProofGap {
        reason: p11scope_manifest::identity::ProofGapReason,
    },
    QueueOverflow,
    /// A mark pass left a visible filesystem uncovered (for example a
    /// newly mounted filesystem after the post-setup capability shed
    /// took `CAP_SYS_ADMIN`): learning is degraded there, filed once
    /// as a named gap while the capture continues (data-always).
    Unavailable,
}

/// Why the drain could not start: the capture keeps today's gaps (and a
/// `-v` line), never a fatal.
#[derive(Debug)]
pub(crate) struct LearnAbsent {
    pub(crate) reason: String,
}

/// Finite reason when the loading program's exe link could not be read
/// (it usually already exited).
pub(crate) const LOADER_EXE_UNREADABLE_REASON: &str = "loader exe link unreadable";

/// Operator off switch for file learning: exactly
/// `P11SCOPE_DISABLE_FILE_LEARNING=1` disables the fanotify drain (the
/// capture keeps ordinary discovery and files the disabled-learning
/// gap). Capture-visible in `evidence.p11scope_env`.
pub(crate) const DISABLE_FILE_LEARNING_ENV: &str = "P11SCOPE_DISABLE_FILE_LEARNING";

/// Whether an off-switch value disables learning: exactly `"1"`, like
/// the other `P11SCOPE_*` switches. Pure so tests never mutate the
/// process environment.
pub(crate) fn file_learning_disabled(value: Option<&str>) -> bool {
    value == Some("1")
}

/// The off switch as set in this process's environment.
pub(crate) fn file_learning_disabled_from_env() -> bool {
    file_learning_disabled(std::env::var(DISABLE_FILE_LEARNING_ENV).ok().as_deref())
}

/// Whether two mount-namespace link texts prove different namespaces:
/// both must have read and differ. An unreadable link proves nothing
/// (an unprivileged observer cannot read `/proc/1/ns/mnt`), so it
/// never files a false scope gap.
pub(crate) fn mount_namespaces_differ(self_ns: Option<&str>, init_ns: Option<&str>) -> bool {
    matches!((self_ns, init_ns), (Some(a), Some(b)) if a != b)
}

/// Whether the observer's mount namespace differs from pid 1's (for
/// example a `--pid=host` container, or the host watching rootless
/// podman): filesystem marks are placed from `/proc/self/mountinfo`
/// only, so filesystems outside this namespace are never marked and
/// their providers are never learned. The caller files the named
/// mount-namespace learning gap; learning still runs in-namespace.
pub(crate) fn observer_mount_namespace_differs_from_init() -> bool {
    let read = |path: &str| {
        std::fs::read_link(path)
            .ok()
            .map(|target| target.to_string_lossy().into_owned())
    };
    mount_namespaces_differ(
        read("/proc/self/ns/mnt").as_deref(),
        read("/proc/1/ns/mnt").as_deref(),
    )
}

/// Kernel identity of the opened file behind a held fd.
#[cfg(test)]
pub(crate) fn file_identity(file: &std::fs::File) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    Ok((meta.dev(), meta.ino()))
}

/// Check-once generation key: an in-place rewrite is a new generation and
/// is re-checked, so a file first seen mid-write is not negative forever.
/// Mirrors the pin bracket (`ino`, `size`, `ctime`) plus the device.
pub(crate) type FileGeneration = (u64, u64, u64, i64, i64);

/// `(st_dev, st_ino, size, ctime seconds, ctime nanoseconds)` of a held fd.
pub(crate) fn file_generation(file: &std::fs::File) -> Result<FileGeneration, String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    Ok((
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.ctime(),
        meta.ctime_nsec(),
    ))
}

/// The one provider test, over held bytes only: ELF magic, then the shared
/// bounded export parse, then the entry-point predicate below. No vendor
/// or path list, no execution.
///
/// Returns `Ok(false)` only for certain negatives (not a regular file,
/// not ELF, no entry-point export). I/O failures return `Err`: the
/// caller must NOT cache them (a transient stall retries on the next
/// open). Never blocks: the fd is non-blocking and every read is
/// bounded, so a fifo or a stalled pseudo-file cannot wedge the drain.
#[cfg(test)]
pub(crate) fn check_elf_provider(file: &std::fs::File) -> Result<bool, String> {
    let proved = p11scope_manifest::elf::ProofMeter::tallied(|m| {
        prove_with_loader(file, || (None, None), m)
    });
    Ok(proved.0?.is_some())
}

/// A loader's program, or the finite reason it is unknown.
pub(crate) type LoaderNaming = (Option<String>, Option<&'static str>);

/// The provider test with loader naming in the middle: the cheap byte
/// tests (file type, ELF magic, the export-name prefilter) run first, so
/// the overwhelming majority of opens — data files, non-provider
/// libraries — are refused without touching procfs; only an ELF that may
/// export an entry point names its loader, and it does so before the
/// full export parse spends time a one-shot loader does not have.
/// The full parse is bounded: files past the retention are proven
/// from their leading prefix, and a found entry point stays a sound
/// positive from real bytes. `Ok(None)` is a certain negative (whole
/// proof, no entry point); `Ok(Some(loader))` a proved provider with
/// whatever `name_loader` returned; `Err` an I/O failure or an
/// unproven partial proof, which the caller parks only when the file
/// sat still under it (a racing file retries on the next open).
/// The proof spends from the open's `meter` (its owner charges it on
/// every outcome, so per-event proof work never mints a free
/// allowance).
pub(crate) fn prove_with_loader(
    file: &std::fs::File,
    name_loader: impl FnOnce() -> LoaderNaming,
    meter: &mut p11scope_manifest::elf::ProofMeter,
) -> Result<Option<LoaderNaming>, String> {
    use std::os::unix::fs::FileExt;
    let file_type = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?
        .file_type();
    if !file_type.is_file() {
        return Ok(None);
    }
    // SAFETY: fcntl on our own event fd; preserves existing flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let mut magic = [0u8; ELF_MAGIC_LEN];
    let read = file
        .read_at(&mut magic, 0)
        .map_err(|error| format!("magic read failed: {error}"))?;
    if read < 4 || magic[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Ok(None);
    }
    if !elf_may_export_entry_points_metered(file, meter)? {
        return Ok(None);
    }
    let loader = name_loader();
    let bounded = p11scope_manifest::identity::inspect_file_with_reader_bounded(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &crate::discovery::scan::standard_function_names(),
        meter,
    )
    .map_err(|error| format!("identify failed: {error}"))?;
    // Authority gates both verdicts: a section-walk positive over
    // disagreeing views is a decoy, not a provider — doubt it like a
    // negative, never trust it before the agreement bit.
    if bounded.exports_authoritative {
        if exports_entry_point(&bounded.inspected.exports) {
            return Ok(Some(loader));
        }
        return Ok(None);
    }
    Err(format!(
        "identify failed: {}",
        bounded
            .partial_reason()
            .unwrap_or_else(|| "exports proof is partial".to_string())
    ))
}

/// Whether an export list proves a PKCS#11 provider: an entry-point
/// name, exact or version-suffixed (`C_GetFunctionList@@NSS_3.4`).
/// No vendor or path list is consulted.
pub(crate) fn exports_entry_point(exports: &[(String, u64)]) -> bool {
    const ENTRY_POINTS: [&str; 3] = ["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"];
    exports.iter().any(|(name, _)| {
        ENTRY_POINTS.iter().any(|entry| {
            name == entry
                || name
                    .strip_prefix(entry)
                    .is_some_and(|rest| rest.starts_with('@'))
        })
    })
}

/// Cheap sound pre-test before the whole-file parse: walks the ELF
/// header, program headers and `PT_DYNAMIC` (bounded preads) to find
/// the dynamic string table, and searches it for a PKCS#11
/// entry-point name. Every byte read and every table or symbol step
/// spends from the open's `meter`, the same account the full parse
/// uses; a refused step doubts. `Ok(false)` only when the table is found, holds
/// no name, and every symbol the hash tables reach names a string
/// inside it (an export needs its name there, so none can exist);
/// every parse doubt or I/O failure returns `Ok(true)`/`Err` and falls
/// through to the full authoritative parse, never a false negative.
fn elf_may_export_entry_points_metered(
    file: &std::fs::File,
    meter: &mut p11scope_manifest::elf::ProofMeter,
) -> Result<bool, String> {
    use std::os::unix::fs::FileExt as _;
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset| file.read_at(bytes, offset);
    elf_may_export_entry_points_with(file, &mut reader, meter)
}

/// [`elf_may_export_entry_points_metered`] on a fresh tally (tests).
#[cfg(test)]
fn elf_may_export_entry_points(file: &std::fs::File) -> Result<bool, String> {
    p11scope_manifest::elf::ProofMeter::tallied(|meter| {
        elf_may_export_entry_points_metered(file, meter)
    })
    .0
}

/// One pre-filter read through `reader`, its moved bytes charged.
fn metered_read(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut p11scope_manifest::elf::ProofMeter,
    bytes: &mut [u8],
    offset: u64,
) -> std::io::Result<usize> {
    let got = reader(file, bytes, offset)?;
    meter.charge_bytes(got as u64);
    Ok(got)
}

fn elf_may_export_entry_points_with(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut p11scope_manifest::elf::ProofMeter,
) -> Result<bool, String> {
    const EHDR_64: usize = 64;
    const PHDR_64: usize = 56;
    const DYNAMIC_ENTRY: usize = 16;
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const DT_HASH: i64 = 4;
    const DT_STRTAB: i64 = 5;
    const DT_SYMTAB: i64 = 6;
    const DT_STRSZ: i64 = 10;
    const DT_GNU_HASH: i64 = 0x6fff_fef5;
    const MAX_PHNUM: usize = 64;
    // Real program entries are 56 bytes (64-bit); anything wider
    // falls through to the full parse instead of sizing one read.
    const MAX_PHENTSIZE: usize = 256;
    const MAX_DYNAMIC: usize = 64;
    const MAX_STRTAB: usize = 1024 * 1024;
    let mut ehdr = [0u8; EHDR_64];
    if metered_read(file, reader, meter, &mut ehdr, 0).map_err(|error| format!("ehdr: {error}"))?
        < EHDR_64
    {
        return Ok(true);
    }
    if ehdr[0..4] != [0x7f, b'E', b'L', b'F'] || ehdr[4] != 2 || ehdr[5] != 1 {
        return Ok(true);
    }
    let word =
        |at: usize| -> u64 { u64::from_le_bytes(ehdr[at..at + 8].try_into().unwrap_or([0; 8])) };
    let half = |at: usize| -> usize {
        u16::from_le_bytes(ehdr[at..at + 2].try_into().unwrap_or([0; 2])) as usize
    };
    // Relocatable objects and core dumps can never be loaded as a
    // provider: certain negatives. Without this arm every `.o` a build
    // opens (thousands per minute on a busy host) fell through to the
    // full inspect and the single drain thread fell minutes behind.
    let e_type = half(0x10);
    if e_type == 1 || e_type == 4 {
        return Ok(false);
    }
    let (phoff, phentsize, phnum) = (word(0x20), half(0x36), half(0x38));
    if !(PHDR_64..=MAX_PHENTSIZE).contains(&phentsize) || phnum == 0 || phnum > MAX_PHNUM {
        return Ok(true);
    }
    // One bounded read for all program headers (the drain runs this on
    // every distinct ELF a busy system opens; per-header reads cost
    // more than the parse).
    let mut phdrs = vec![0u8; phnum * phentsize];
    if metered_read(file, reader, meter, &mut phdrs, phoff)
        .map_err(|error| format!("phdr: {error}"))?
        < phdrs.len()
    {
        return Ok(true);
    }
    let mut segments = Vec::new();
    let (mut dynamic, mut dynamics) = (None, 0);
    for index in 0..phnum {
        let phdr = &phdrs[index * phentsize..index * phentsize + PHDR_64];
        let field = |at: usize| -> u64 {
            u64::from_le_bytes(phdr[at..at + 8].try_into().unwrap_or([0; 8]))
        };
        let tag = u32::from_le_bytes(phdr[0..4].try_into().unwrap_or([0; 4]));
        if tag == PT_LOAD {
            segments.push(p11scope_manifest::elf::LoadSegment {
                vaddr: field(0x10),
                offset: field(0x08),
                filesz: field(0x20),
                memsz: field(0x28),
                executable: phdr[4] & 1 != 0,
            });
        } else if tag == PT_DYNAMIC {
            dynamics += 1;
            dynamic.get_or_insert((field(0x08), field(0x10), field(0x20)));
        }
    }
    let Some((dyn_offset, dyn_vaddr, dyn_size)) = dynamic else {
        return Ok(false);
    };
    if dyn_size as usize > MAX_DYNAMIC * DYNAMIC_ENTRY {
        return Ok(true);
    }
    // Every read below stands for loader memory, so it translates
    // through the one loader view: an overlapping (page-rounded) or
    // wrapping layout, a second `PT_DYNAMIC` (glibc keeps the last),
    // or a dynamic array the loader does not read at `p_offset`,
    // doubts (the full parse decides), never a certain negative.
    let loader = p11scope_manifest::elf::LoaderView::new(segments).dynamic_segments(dynamics);
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_offset, dyn_size) {
        return Ok(true);
    }
    let (mut strtab, mut strsz) = (None, None);
    let mut tables = SymbolTables::default();
    // One bounded read for the whole dynamic array, like the phdrs.
    let mut dynamics = vec![0u8; dyn_size as usize];
    if metered_read(file, reader, meter, &mut dynamics, dyn_offset)
        .map_err(|error| format!("dynamic: {error}"))?
        < dynamics.len()
    {
        return Ok(true);
    }
    let mut saw_null = false;
    for index in 0..MAX_DYNAMIC {
        let Some(entry) = dynamics.get(index * DYNAMIC_ENTRY..(index + 1) * DYNAMIC_ENTRY) else {
            break;
        };
        let tag = i64::from_le_bytes(entry[0..8].try_into().unwrap_or([0; 8]));
        let value = u64::from_le_bytes(entry[8..16].try_into().unwrap_or([0; 8]));
        if tag == 0 {
            saw_null = true;
            break;
        }
        if tag == DT_STRTAB {
            strtab = Some(value);
        } else if tag == DT_STRSZ {
            strsz = Some(value);
        } else if tag == DT_SYMTAB {
            tables.symtab = Some(value);
        } else if tag == DT_HASH {
            tables.sysv_hash = Some(value);
        } else if tag == DT_GNU_HASH {
            tables.gnu_hash = Some(value);
        }
    }
    // No terminator inside the bytes read: the loader maps the whole
    // image and uses entries past the bounded window, so any tags the
    // window did see may be decoys a later entry overrides — doubt
    // before interpreting any tag, whether or not both string-table
    // tags were found.
    if !saw_null {
        return Ok(true);
    }
    let Some(strtab) = strtab else {
        // A terminated window with no string table is a certain
        // negative: the loader saw the same whole table and found no
        // names to resolve.
        return Ok(false);
    };
    // The loader never reads `DT_STRSZ`: without it the names it
    // compares have no declared bound, so doubt.
    let Some(strsz) = strsz else {
        return Ok(true);
    };
    if strsz == 0 || strsz as usize > MAX_STRTAB {
        return Ok(true);
    }
    // The loader's whole `[DT_STRTAB, + DT_STRSZ)` through one load.
    let Some(strtab_offset) = loader.file_offset(strtab, strsz) else {
        return Ok(true);
    };
    let mut names = vec![0u8; strsz as usize];
    if metered_read(file, reader, meter, &mut names, strtab_offset)
        .map_err(|error| format!("strtab: {error}"))?
        != strsz as usize
    {
        return Ok(true);
    }
    // The span is scanned once, here, and consumed: the symbol walk
    // below sees only the facts, never the bytes, so it cannot rescan.
    let Some(span) = name_span::NameSpan::scan(names, meter) else {
        return Ok(true);
    };
    if span.holds_entry_name() {
        return Ok(true);
    }
    // No entry name in the declared span is a negative only when every
    // name the loader can compare ends inside it: the loader never
    // checks `st_name` against `DT_STRSZ`, so a name past it resolves.
    names_confined(file, reader, meter, &loader, tables, &span).map(|confined| !confined)
}

/// The declared string table's facts, computed by one bounded pass
/// that consumes the bytes. Its own module, so nothing outside it can
/// reach the span: the symbol walk is linear by construction.
mod name_span {
    const ENTRY_NAMES: [&[u8]; 3] = [
        b"C_GetFunctionList",
        b"C_GetInterface",
        b"C_GetInterfaceList",
    ];

    /// What the pre-filter knows about the declared string table.
    pub(super) struct NameSpan {
        entry_name: bool,
        last_nul: Option<usize>,
    }

    #[cfg(test)]
    thread_local! {
        /// Span elements the construction's iterators yielded on this
        /// thread (test-only, independent of the meter).
        pub(super) static SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// One inspected span element (a 5-byte window forward, a byte
    /// backward): counted in tests, nothing in a build.
    #[inline(always)]
    fn tick<T>(_: &T) {
        #[cfg(test)]
        SCANNED.with(|scanned| scanned.set(scanned.get() + 1));
    }

    impl NameSpan {
        /// Spends one step, then scans `names` forward once for an
        /// entry name and backward once for its last NUL. `None` when
        /// the step is refused (doubt).
        pub(super) fn scan(
            names: Vec<u8>,
            meter: &mut p11scope_manifest::elf::ProofMeter,
        ) -> Option<Self> {
            if !meter.spend_steps(1) {
                return None;
            }
            let entry_name = entry_scan(&names);
            let last_nul = names.iter().inspect(tick).rposition(|byte| *byte == 0);
            Some(Self {
                entry_name,
                last_nul,
            })
        }

        pub(super) fn holds_entry_name(&self) -> bool {
            self.entry_name
        }

        /// Whether a name starting at `offset` is NUL-terminated inside
        /// the span: a NUL sits in `[offset, len)` iff `offset <= last_nul`.
        pub(super) fn terminates(&self, offset: usize) -> bool {
            self.last_nul.is_some_and(|last| offset <= last)
        }
    }

    /// Suffix-shared string tables store `C_GetFunctionList` inside a
    /// longer token (`PrefixC_GetFunctionList`): search at any offset,
    /// requiring only the trailing delimiter (NUL or the version `@`).
    /// A longer name that merely contains an entry name mid-word still
    /// passes this pre-test and is refused by the full parse; the
    /// pre-test must never refuse a real provider. One pass over the
    /// shared `C_Get` prefix: the drain runs this on every distinct
    /// ELF a busy system opens, so per-name rescans are too slow.
    fn entry_scan(names: &[u8]) -> bool {
        let mut start = 0;
        while start + 5 <= names.len() {
            let Some(relative) = names[start..]
                .windows(5)
                .inspect(tick)
                .position(|window| window == b"C_Get")
            else {
                break;
            };
            let at = start + relative;
            for entry in ENTRY_NAMES {
                if names[at..].starts_with(entry)
                    && matches!(names.get(at + entry.len()), None | Some(0) | Some(b'@'))
                {
                    return true;
                }
            }
            start = at + 1;
        }
        false
    }
}

/// The dynamic symbol and hash tables the loader looks names up in.
#[derive(Clone, Copy, Default)]
struct SymbolTables {
    symtab: Option<u64>,
    sysv_hash: Option<u64>,
    gnu_hash: Option<u64>,
}

/// Whether every symbol the loader's hash tables can reach names a
/// string NUL-terminated inside `names` (the declared string table).
/// A missing table, an untranslatable or short read, a hash value
/// outside its table, a bound crossed or a refused step answers
/// `false` (doubt). Every present table is checked, whichever one a
/// loader prefers. Linear: `span` holds only the precomputed last NUL,
/// so each symbol is one comparison. Each read's length is capped
/// before it is issued and its moved bytes are charged when it
/// returns; every table word, GNU bucket, chain word and symbol spends
/// one step after the cap check and before the read it pays for.
fn names_confined(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut p11scope_manifest::elf::ProofMeter,
    loader: &p11scope_manifest::elf::LoaderView,
    tables: SymbolTables,
    span: &name_span::NameSpan,
) -> Result<bool, String> {
    // `Elf64_Sym`: the loader ignores `DT_SYMENT`.
    const SYMBOL: u64 = 24;
    const MAX_SYMBOLS: u64 = 1 << 17;
    const MAX_CHAIN_RUN: u64 = 1024;
    // Every read (tables and symbols) fits `MAX_SYMBOLS` symbols; a
    // spend is only made for a read that fits, so an oversized table
    // doubts without exhausting the meter.
    let fits = |len: u64| len <= MAX_SYMBOLS * SYMBOL;
    let mut read = |meter: &mut p11scope_manifest::elf::ProofMeter,
                    vaddr: u64,
                    len: u64|
     -> Result<Option<Vec<u8>>, String> {
        if len > MAX_SYMBOLS * SYMBOL {
            return Ok(None);
        }
        let Some(offset) = loader.file_offset(vaddr, len) else {
            return Ok(None);
        };
        let mut bytes = vec![0u8; len as usize];
        let got = metered_read(file, reader, meter, &mut bytes, offset)
            .map_err(|error| format!("symbols: {error}"))?;
        Ok((got == bytes.len()).then_some(bytes))
    };
    let word = |bytes: &[u8], index: u64| {
        let at = index as usize * 4;
        u64::from(u32::from_le_bytes(
            bytes[at..at + 4].try_into().unwrap_or([0; 4]),
        ))
    };
    let Some(symtab) = tables.symtab else {
        return Ok(false);
    };
    if tables.sysv_hash.is_none() && tables.gnu_hash.is_none() {
        return Ok(false);
    }
    let mut count = 0;
    if let Some(hash) = tables.sysv_hash {
        let Some(head) = read(meter, hash, 8)? else {
            return Ok(false);
        };
        let (nbucket, nchain) = (word(&head, 0), word(&head, 1));
        // Buckets and chains hold symbol indices (0 ends a chain); the
        // loader follows them unchecked, so each must stay below `nchain`.
        let words = nbucket + nchain;
        if !fits(words * 4) || !meter.spend_steps(words) {
            return Ok(false);
        }
        let Some(table) = read(meter, hash.saturating_add(8), words * 4)? else {
            return Ok(false);
        };
        let outside = |value: u64| value != 0 && value >= nchain;
        if (0..words).any(|index| outside(word(&table, index))) {
            return Ok(false);
        }
        count = nchain;
    }
    if let Some(hash) = tables.gnu_hash {
        let Some(head) = read(meter, hash, 16)? else {
            return Ok(false);
        };
        let (nbuckets, symoffset, bloom) = (word(&head, 0), word(&head, 1), word(&head, 2));
        let buckets_at = hash.saturating_add(16 + bloom * 8);
        if !fits(nbuckets * 4) || !meter.spend_steps(nbuckets) {
            return Ok(false);
        }
        let Some(buckets) = read(meter, buckets_at, nbuckets * 4)? else {
            return Ok(false);
        };
        // A nonzero bucket below `symoffset` indexes before the chain
        // array: doubt, like the authoritative parse.
        let starts = (0..nbuckets).map(|index| word(&buckets, index));
        if starts.clone().any(|start| start != 0 && start < symoffset) {
            return Ok(false);
        }
        // Chains run contiguously to an end bit, so the last bucket's
        // run ends past every symbol any bucket reaches.
        if let Some(start) = starts.max().filter(|last| *last != 0) {
            let chain_at = buckets_at.saturating_add(nbuckets * 4);
            let mut index = start;
            loop {
                if index - start >= MAX_CHAIN_RUN || !meter.spend_steps(1) {
                    return Ok(false);
                }
                let at = chain_at.saturating_add((index - symoffset) * 4);
                let Some(value) = read(meter, at, 4)? else {
                    return Ok(false);
                };
                if word(&value, 0) & 1 == 1 {
                    break;
                }
                index += 1;
            }
            count = count.max(index + 1);
        }
    }
    if count == 0 {
        // No symbol is reachable, so no name can resolve.
        return Ok(true);
    }
    if !fits(count * SYMBOL) || !meter.spend_steps(count) {
        return Ok(false);
    }
    let Some(symbols) = read(meter, symtab, count * SYMBOL)? else {
        return Ok(false);
    };
    let (symbols, _) = symbols.as_chunks::<{ SYMBOL as usize }>();
    Ok(symbols.iter().all(|symbol| {
        span.terminates(u32::from_le_bytes([symbol[0], symbol[1], symbol[2], symbol[3]]) as usize)
    }))
}

/// Display spelling for a held event fd: its readlink at this instant.
pub(crate) fn display_path_for(file: &std::fs::File) -> Option<String> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

/// Names a program from a bare pid. On its own this binds nothing:
/// production naming goes through `loader_exe_for_pidfd`, which
/// brackets this read with pidfd liveness so a recycled pid is never
/// named. A dead loader resolves to the one finite reason.
pub(crate) fn resolve_loader_exe(pid: u32) -> (Option<String>, Option<&'static str>) {
    if pid == 0 {
        return (None, Some(LOADER_EXE_UNREADABLE_REASON));
    }
    match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) => (Some(path.to_string_lossy().into_owned()), None),
        Err(_) => (None, Some(LOADER_EXE_UNREADABLE_REASON)),
    }
}

/// Parked stable doubts per generation, so a persistently unprovable
/// file (a decoy layout, a truncated table) is examined once per
/// generation instead of re-read on every open. Doubts are rare next
/// to decisions, so the park is small.
pub(crate) const LEARN_DOUBT_CAP: usize = 4096;
/// Parked gap reasons name the outcome, never file bytes; truncate
/// defensively so the park's memory stays bounded whatever an OS
/// error string carries.
pub(crate) const LEARN_DOUBT_REASON_CHARS: usize = 512;
/// Unsettled proofs per file before the churn files its gap: one or
/// two mid-proof moves are a transient race (an install landing
/// mid-capture) that the next open settles silently; three wasted
/// proofs prove churn worth naming. Filing never seals: retrying
/// continues, and a later settle still proves.
pub(crate) const LEARN_UNSETTLED_STRIKES: u8 = 3;

/// Per-generation drain decision: each file generation is proved at most
/// once. Keys identity only; paths never enter the cache.
#[derive(Debug, Default)]
pub(crate) struct LearnCache {
    decided: HashMap<FileGeneration, bool>,
    doubted: HashMap<FileGeneration, String>,
    unstable: HashMap<(u64, u64), u8>,
}

impl LearnCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.decided.len() + self.doubted.len()
    }

    /// Whether this generation still needs its one check.
    pub(crate) fn needs_check(&self, generation: FileGeneration) -> bool {
        !self.decided.contains_key(&generation)
    }

    pub(crate) fn note_decided(&mut self, generation: FileGeneration, provider: bool) {
        // A settled verdict ends the churn episode: later moves
        // strike fresh instead of inheriting stale ones.
        self.unstable.remove(&(generation.0, generation.1));
        self.decided.insert(generation, provider);
        if self.decided.len() > LEARN_CACHE_CAP {
            self.decided.retain(|_, proved| *proved);
            // A provider storm must not grow this without bound either:
            // forgetting a proved file only re-sends its candidate,
            // which the engine dedupes by pinned identity.
            if self.decided.len() > LEARN_CACHE_CAP {
                self.decided.clear();
                self.decided.insert(generation, provider);
            }
        }
    }

    pub(crate) fn decided_provider(&self, generation: FileGeneration) -> Option<bool> {
        self.decided.get(&generation).copied()
    }

    /// Parks a stable doubt: the generation proved unprovable and had
    /// not moved when re-checked after the proof, so the same bytes
    /// would doubt again. Forgetting a doubt only re-examines once,
    /// never wrongly, so pressure drops the whole park. A parked
    /// doubt never clears and never suppresses kernel events: a new
    /// generation still reports and still proves.
    pub(crate) fn note_doubted(&mut self, generation: FileGeneration, reason: &str) {
        self.unstable.remove(&(generation.0, generation.1));
        let reason: String = reason.chars().take(LEARN_DOUBT_REASON_CHARS).collect();
        self.doubted.insert(generation, reason);
        if self.doubted.len() > LEARN_DOUBT_CAP {
            let reason = self
                .doubted
                .remove(&generation)
                .unwrap_or_else(|| "exports proof is partial".to_string());
            self.doubted.clear();
            self.doubted.insert(generation, reason);
        }
    }

    pub(crate) fn doubted_reason(&self, generation: FileGeneration) -> Option<&str> {
        self.doubted.get(&generation).map(String::as_str)
    }

    /// Records one unsettled proof for the file: it moved under its
    /// proof, so no verdict was acted on. Returns whether this
    /// strike newly reaches [`LEARN_UNSETTLED_STRIKES`] — the caller
    /// files the churn's one gap then. Strikes saturate instead of
    /// refiling; a settled verdict clears them (see `note_decided`
    /// and `note_doubted`). Pressure drops tracking like the doubt
    /// park: forgetting strikes only delays a gap, never a verdict.
    pub(crate) fn strike_unstable(&mut self, identity: (u64, u64)) -> bool {
        let prev = self.unstable.get(&identity).copied().unwrap_or(0);
        let next = prev.saturating_add(1).min(LEARN_UNSETTLED_STRIKES);
        self.unstable.insert(identity, next);
        if self.unstable.len() > LEARN_DOUBT_CAP {
            self.unstable.clear();
            self.unstable.insert(identity, next);
        }
        next == LEARN_UNSETTLED_STRIKES && prev != LEARN_UNSETTLED_STRIKES
    }
}

/// Whether a re-stat after a proof still names the same bytes: length
/// plus ctime, the parts a racing writer cannot preserve (an open fd
/// pins device and inode already). Mirrors the ignore-mark re-check.
pub(crate) fn generation_unchanged(before: FileGeneration, after: FileGeneration) -> bool {
    before.2 == after.2 && before.3 == after.3 && before.4 == after.4
}

/// Pseudo filesystems that never hold providers and are never marked.
/// Anything else is attempted; per-mount failures (overlayfs/9p
/// `EOPNOTSUPP`, racing unmounts) are tolerated, never fatal.
/// `autofs` is skipped as well: opening the trigger would mount (and,
/// re-opened every 30 s, keep mounted) NAS shares, and a dead server
/// would hang the pass. A share already mounted still shows through
/// its own real filesystem entry, which is marked.
const PSEUDO_FS: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "debugfs",
    "tracefs",
    "bpf",
    "securityfs",
    "configfs",
    "fusectl",
    "selinuxfs",
    "nsfs",
    "binfmt_misc",
    "mqueue",
    "devpts",
    "devtmpfs",
    "sockfs",
    "pipefs",
    "anon_inodefs",
    "autofs",
];

/// One mount's kernel identity: its mount id plus its filesystem
/// device (`major:minor` from mountinfo). Mark coverage keys on
/// this, never on the mount-point path: a filesystem mounted at a
/// path an earlier mount occupied is a different identity, and the
/// earlier mount's mark died with its unmounted superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MountIdentity {
    mount_id: u64,
    dev_major: u32,
    dev_minor: u32,
}

/// One visible mount a mark pass must cover: the point is only the
/// locator handed to `fanotify_mark`; the identity decides coverage.
/// `None` when the mountinfo identity fields do not parse — such a
/// mount can be marked but its coverage cannot be retained, so a
/// failed mark counts it uncovered (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountToMark {
    point: std::path::PathBuf,
    identity: Option<MountIdentity>,
}

/// One mark attempt: the mount the held open resolved to, and the
/// mount actually marked when the syscall succeeded. A failed add
/// keeps its resolved identity so the evaluator can credit a path
/// that still reaches an already-marked filesystem (an unchanged
/// shadow after the capability shed) instead of filing a false gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MarkOutcome {
    resolved: Option<MountIdentity>,
    marked: Option<MountIdentity>,
}

/// Mounts to mark, parsed from `/proc/self/mountinfo` text: field 1
/// is the mount id, field 3 the filesystem device, field 5 the mount
/// point, and the field after `" - "` is the fstype. Malformed lines
/// are skipped; escapes (`\040` etc.) are decoded. Paths stay
/// byte-exact (`PathBuf`): a lossy string could miss a mark. A point
/// mounted over keeps the last (topmost) entry, which is where the
/// path resolves — and a pseudo overmount (an `autofs` trigger over a
/// real path) removes the lower same-path locator instead of leaving
/// it behind: overmount replacement wins over the pseudo skip, so the
/// hidden path never reaches the mark pass. Real entries mounted
/// later at descendant paths are still visible and are kept; entries
/// the trigger already hides are dropped with the lower mount.
pub(crate) fn mounts_for_marks(mountinfo: &str) -> Vec<MountToMark> {
    // A point-to-index map keeps the overmount lookup O(1) amortized
    // per line: a dense table holds thousands of mounts and the arming
    // pass runs under a one-second bound, so the per-line scan it
    // replaces would eat the whole budget on parsing alone. Same result
    // in the same order — overmounts still update in place — only the
    // lookup is faster. Each trigger removal that actually drops mounts
    // still rebuilds the index over the survivors, so a pathological
    // table with O(n) removing triggers stays O(n²); ordinary tables
    // (a handful of triggers) parse in linear time, and v0.7.1 was
    // quadratic on every dense table either way.
    let mut mounts: Vec<MountToMark> = Vec::new();
    let mut index: HashMap<std::path::PathBuf, usize> = HashMap::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(sep) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        if fields.len() < 5 || fields.len() <= sep + 1 {
            continue;
        }
        let point = unescape_mountinfo(fields[4]);
        if point.as_os_str().is_empty() {
            continue;
        }
        if PSEUDO_FS.contains(&fields[sep + 1]) {
            // What the trigger covers is hidden: drop the lower
            // same-path locator and any descendant locators mounted
            // before it, so neither reaches the mark pass (opening
            // such a path would open the trigger). Marking through a
            // real cover is harmless — the mark lands on the coverer
            // and is credited there — but an `autofs` trigger must
            // never be opened at all.
            let before = mounts.len();
            mounts.retain(|mount| !mount.point.starts_with(&point));
            if mounts.len() != before {
                index.clear();
                for (at, mount) in mounts.iter().enumerate() {
                    index.insert(mount.point.clone(), at);
                }
            }
            continue;
        }
        let identity = parse_mount_identity(fields[0], fields[2]);
        if let Some(&at) = index.get(&point) {
            mounts[at].identity = identity;
            continue;
        }
        index.insert(point.clone(), mounts.len());
        mounts.push(MountToMark { point, identity });
    }
    mounts
}

/// Parses one mountinfo identity pair (`mount id`, `major:minor`).
fn parse_mount_identity(mount_id: &str, dev: &str) -> Option<MountIdentity> {
    let (major, minor) = dev.split_once(':')?;
    Some(MountIdentity {
        mount_id: mount_id.parse().ok()?,
        dev_major: major.parse().ok()?,
        dev_minor: minor.parse().ok()?,
    })
}

/// Decodes mountinfo octal escapes in a mount-point field, byte-exact.
fn unescape_mountinfo(field: &str) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut out = Vec::with_capacity(field.len());
    let bytes = field.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1].is_ascii_digit()
            && bytes[index + 2].is_ascii_digit()
            && bytes[index + 3].is_ascii_digit()
        {
            let value = (bytes[index + 1] - b'0') * 64
                + (bytes[index + 2] - b'0') * 8
                + (bytes[index + 3] - b'0');
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    std::path::PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// One parsed fanotify record: the event fd, the reuse-immune pidfd info,
/// and whether the queue overflowed. The metadata pid is carried for the
/// self-skip only (our own pid cannot be reused while we live); every
/// attribution uses the pidfd-derived pid.
pub(crate) struct ParsedFanotifyEvent {
    pub fd: i32,
    pub pid: i32,
    pub pidfd: Option<i32>,
    pub overflow: bool,
    /// Total record length: the drain advances by this many bytes.
    pub total_len: usize,
}

/// Parses one record at the buffer start. Pure over bytes: fds are parsed,
/// never touched.
pub(crate) fn parse_fanotify_event(buf: &[u8]) -> Result<ParsedFanotifyEvent, String> {
    if buf.len() < FANOTIFY_META_LEN {
        return Err("short fanotify buffer".to_string());
    }
    let event_len = u32::from_ne_bytes(
        buf[0..4]
            .try_into()
            .map_err(|_| "short length".to_string())?,
    ) as usize;
    if event_len < FANOTIFY_META_LEN || buf.len() < event_len {
        return Err("short fanotify event".to_string());
    }
    if buf[4] != FANOTIFY_METADATA_VERSION {
        return Err("unknown fanotify version".to_string());
    }
    let mask = u64::from_ne_bytes(
        buf[8..16]
            .try_into()
            .map_err(|_| "short mask".to_string())?,
    );
    let fd = i32::from_ne_bytes(buf[16..20].try_into().map_err(|_| "short fd".to_string())?);
    let pid = i32::from_ne_bytes(
        buf[20..24]
            .try_into()
            .map_err(|_| "short pid".to_string())?,
    );
    if mask & libc::FAN_Q_OVERFLOW != 0 {
        return Ok(ParsedFanotifyEvent {
            fd,
            pid,
            pidfd: None,
            overflow: true,
            total_len: event_len,
        });
    }
    let mut pidfd = None;
    let mut offset = FANOTIFY_META_LEN;
    while offset + 4 <= event_len {
        let info_type = buf[offset];
        let info_len = u16::from_ne_bytes(
            buf[offset + 2..offset + 4]
                .try_into()
                .map_err(|_| "short info".to_string())?,
        ) as usize;
        if info_len < 4 || offset + info_len > event_len {
            break;
        }
        if info_type == libc::FAN_EVENT_INFO_TYPE_PIDFD && info_len >= 8 {
            pidfd = Some(i32::from_ne_bytes(
                buf[offset + 4..offset + 8]
                    .try_into()
                    .map_err(|_| "short pidfd".to_string())?,
            ));
        }
        offset += info_len;
    }
    Ok(ParsedFanotifyEvent {
        fd,
        pid,
        pidfd,
        overflow: false,
        total_len: event_len,
    })
}

/// Best-effort close of every kernel-installed fd in the unread tail
/// of an already-read buffer (records at `offset..len`): closing the
/// fanotify group does not close fds the kernel already returned, so
/// an early drain exit would otherwise leak the tail's event fds and
/// pidfds. Pure length-field walking; a malformed length stops it.
fn close_unread_tail(buf: &[u8], mut offset: usize, len: usize) {
    while offset + FANOTIFY_META_LEN <= len {
        let event_len =
            u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap_or([0; 4])) as usize;
        if event_len < FANOTIFY_META_LEN || offset + event_len > len {
            break;
        }
        // SAFETY: close(2) on kernel-returned fds parsed from the
        // record; negative values are not fds. Each record is walked
        // once, so no fd is closed twice.
        let fd = i32::from_ne_bytes(buf[offset + 16..offset + 20].try_into().unwrap_or([0; 4]));
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
        if let Ok(event) = parse_fanotify_event(&buf[offset..offset + event_len])
            && let Some(pidfd) = event.pidfd
            && pidfd >= 0
        {
            unsafe { libc::close(pidfd) };
        }
        offset += event_len;
    }
}

/// Counts the parseable records at the buffer start: pure
/// length-field walking, no fd touched. Stops at the first malformed
/// record. The tail and the shed owe events, not bytes, so this is
/// what their snapshots are accounted against.
fn count_parsed_records(buf: &[u8]) -> usize {
    let mut count = 0usize;
    let mut offset = 0usize;
    while offset < buf.len() {
        match parse_fanotify_event(&buf[offset..]) {
            Ok(event) => {
                count += 1;
                offset += event.total_len;
            }
            Err(_) => break,
        }
    }
    count
}

/// Sets `FD_CLOEXEC` explicitly on a kernel-handed fd: the group is
/// created with `FAN_CLOEXEC`, but event and pid fds must not rely on
/// propagation through the observer's own `Command::spawn`s (the
/// discover helper) on every supported kernel. One syscall:
/// `FD_CLOEXEC` is the only fd flag, so no read-modify-write is needed.
fn set_cloexec(fd: std::os::unix::io::RawFd) {
    // SAFETY: fcntl on a live owned fd; failure only loses the flag.
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
}

/// Whether the task a pidfd pins has exited: a pidfd becomes readable
/// exactly when its task terminates.
fn pidfd_exited(pidfd: BorrowedFd<'_>) -> bool {
    let mut polled = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: libc poll on one valid fd with a zero timeout.
    let ready = unsafe { libc::poll(&mut polled, 1, 0) };
    ready > 0 && polled.revents & libc::POLLIN != 0
}

/// Names the loading program through a live pidfd, bracketed: the pid
/// comes from the pidfd's fdinfo, the exe link is read only while the
/// pinned task provably still lives, and both are re-checked after
/// the read, so an exited-and-recycled pid can never be named. The
/// read happens mid-proof: after the cheap byte tests admit the file,
/// before the full export parse. A loader
/// that already exited — or exec'd a different program between the
/// open and this read, which no pidfd can exclude — resolves to the
/// finite unknown or the current image; callers and docs state the
/// field as the still-live loader's program at learn time. The borrowed
/// form serves both drain-owned pidfds and proving view pins.
pub(crate) fn loader_exe_for_pidfd(
    pidfd: BorrowedFd<'_>,
) -> (Option<String>, Option<&'static str>) {
    let unknown = (None, Some(LOADER_EXE_UNREADABLE_REASON));
    if pidfd_exited(pidfd) {
        return unknown;
    }
    let Some(pid) = pid_of_pidfd(pidfd) else {
        return unknown;
    };
    let (exe, _) = resolve_loader_exe(pid);
    let Some(exe) = exe else {
        return unknown;
    };
    if pidfd_exited(pidfd) || pid_of_pidfd(pidfd) != Some(pid) {
        return unknown;
    }
    (Some(exe), None)
}

/// Runs the arming mark pass on a bounded helper: `Some` with the
/// marked group when it finishes in time, `None` on timeout. On
/// timeout the helper is detached holding the group, so the owner
/// stops its further marks through a shared cancel flag and removes
/// the marks it already placed: a duplicate of the group names the
/// same group, and flushing the filesystem marks through it (the
/// startup `CAP_SYS_ADMIN` grant is still held here) plus draining
/// the events queued before the flush down to `EAGAIN` (closing their
/// fds, releasing their mount pins) leaves the detached group with
/// nothing queued behind it — no unbounded kernel queue, no pinned
/// mounts — before the duplicate is closed. The `mark` closure
/// receives the group and the cancel flag; production drives the
/// pre-shed slices, tests inject a stalled pass.
fn arm_with_bound<T: Send + 'static>(
    group: OwnedFd,
    mark: impl FnOnce(&OwnedFd, &AtomicBool) -> T + Send + 'static,
) -> Option<(OwnedFd, T)> {
    let dup = group.try_clone().ok();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_helper = Arc::clone(&cancel);
    let pass = run_with_bound("p11scope-learn-mark", LEARN_WORKER_BOUND, move || {
        let outcome = mark(&group, &cancel_helper);
        (group, outcome)
    });
    let Some(result) = pass else {
        cancel.store(true, Ordering::Release);
        if let Some(dup) = dup {
            flush_filesystem_marks(dup.as_raw_fd());
            drain_group_closing_to_eagain(dup.as_raw_fd());
        }
        return None;
    };
    drop(dup);
    Some(result)
}

/// Reads a group down to `EAGAIN`, closing every event's fds: after
/// the arming-timeout flush, the events queued before the flush still
/// pin their mounts until the hung helper exits — draining them
/// through the duplicate releases the pins now instead of waiting.
/// The group is non-blocking, so an empty queue ends the drain. A read
/// error other than `EAGAIN`/`EINTR` (a device-node `EBUSY`, whose head
/// was consumed) continues past the head instead of pinning the rest of
/// the queue behind it, bounded so a persistently failing fd cannot
/// spin forever.
fn drain_group_closing_to_eagain(raw: std::os::unix::io::RawFd) {
    let mut buf = [0u8; 64 * 1024];
    let mut consecutive_errors = 0usize;
    loop {
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        let got = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if got < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(errno) if errno == libc::EINTR => continue,
                Some(errno) if errno == libc::EAGAIN => return,
                _ => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors > 1024 {
                        return;
                    }
                    continue;
                }
            }
        }
        consecutive_errors = 0;
        if got == 0 {
            return;
        }
        close_unread_tail(&buf, 0, got as usize);
    }
}

/// The drain thread with its exit signal: the handle joins only after
/// the done channel fires (or breaks on panic), so the end join can
/// wait with the worker bound and detach a hung drain instead of
/// hanging the report. Bundled so a thread never exists without its
/// signal.
struct LearnerThread {
    handle: std::thread::JoinHandle<()>,
    done: Receiver<()>,
}

/// The drain thread handle, owned by the engine. Drop signals shutdown and
/// joins bounded (a hung drain is detached at the worker bound, never
/// waited on past it).
pub(crate) struct FileLearner {
    state: Arc<LearnShutdownState>,
    thread: Option<LearnerThread>,
    /// The armed learner held between arming and `begin_drain`: the
    /// reader thread spawns post-shed so it never retains the transient
    /// startup `CAP_SYS_ADMIN` (capabilities are per-thread). `None`
    /// once the drain runs.
    pending: Option<PendingArming>,
}

/// The armed learner between `start()` and `begin_drain`: the group,
/// the drain channel, the startup mark coverage, whether the startup
/// pass left a visible filesystem uncovered (filed as the finite
/// unavailable-learning gap once the drain runs), where the startup
/// pass stopped offering mounts (the first re-mark resumes after it),
/// this kernel's measured `FIONREAD` bytes per event (which the
/// drain's tail and shed divide their snapshots by), and whether that
/// unit was exactly measured (`true`) or fell back (`false`).
struct PendingArming {
    group: OwnedFd,
    tx: SyncSender<LearnMsg>,
    covered: BTreeSet<MountIdentity>,
    initial_gap_owed: bool,
    remark_cursor: Option<std::path::PathBuf>,
    fionread_unit: usize,
    fionread_exact: bool,
}

/// Opens the fanotify group for learning: the kernel queue is
/// unlimited (`FAN_UNLIMITED_QUEUE`, which the startup grant allows)
/// so the events queued between arming and the post-shed drain start
/// — the whole BPF setup — and short bursts never overflow the
/// default 16384-event queue on a busy host. A kernel that refuses
/// the flag falls back to the finite queue, whose overflow is the
/// same named gap.
fn open_learn_group() -> Result<OwnedFd, LearnAbsent> {
    let flags =
        libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_PIDFD;
    // `O_CLOEXEC` in the event flags makes the kernel install every
    // event fd close-on-exec at read time (pidfds always are), so
    // the hot path needs no extra fcntl. `O_NONBLOCK` keeps the
    // read itself from blocking: the kernel opens each event's file
    // inside `read(2)`, and a FIFO opened read-only without it
    // waits for a writer, stalling the whole drain until one comes.
    let event_flags = libc::O_RDONLY as u32
        | libc::O_LARGEFILE as u32
        | libc::O_CLOEXEC as u32
        | libc::O_NONBLOCK as u32;
    // SAFETY: libc call with flag constants only; the return is
    // checked before any use.
    let mut fd = unsafe { libc::fanotify_init(flags | libc::FAN_UNLIMITED_QUEUE, event_flags) };
    if fd < 0 {
        // SAFETY: as above.
        fd = unsafe { libc::fanotify_init(flags, event_flags) };
    }
    if fd < 0 {
        return Err(LearnAbsent {
            reason: format!("fanotify_init failed: {}", std::io::Error::last_os_error()),
        });
    }
    // SAFETY: fanotify_init returned an owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The live mount table the production startup arming reads, as an
/// owned path for the bounded helper thread. Extracted so the leaf is
/// pinned: pointing production startup anywhere else fails
/// `learn_production_startup_leaves_select_live_inputs`.
fn production_mountinfo_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/proc/self/mountinfo")
}

/// One startup mark step that honors cancellation: once the arming
/// helper is cancelled (its owner timed out and detached it), no
/// further mark is attempted — not even opening the mount point — so
/// a detached helper stops dirtying the group. Otherwise the mount is
/// marked through the group as usual.
fn cancel_aware_mark(
    cancel: &AtomicBool,
    group: &OwnedFd,
    point: &std::path::Path,
    mounts: &[MountToMark],
) -> MarkOutcome {
    if cancel.load(Ordering::Acquire) {
        return MarkOutcome {
            resolved: None,
            marked: None,
        };
    }
    try_mark_filesystem(group, point, mounts)
}

/// Starts file learning with injected leaves: the group opener, the
/// FIONREAD measurer, the mount-table path, and the per-mount mark
/// step (which receives the group and the cancel flag).
/// Production [`FileLearner::start`] injects the real fanotify leaves.
/// The unprivileged composition twin injects a dummy group, a fixture
/// table, and pure marks, and drives this real composition — open,
/// measure, bounded arming drive, empty-coverage refusal, adoption —
/// asserting multi-slice adoption with cursor and gap preserved.
/// Bypassing the drive, dropping the adoption, or mis-threading
/// cancel fails `learn_startup_arming_composition_drives_fixture`.
fn startup_arming(
    opener: impl FnOnce() -> Result<OwnedFd, LearnAbsent>,
    measurer: impl FnOnce(&OwnedFd) -> (usize, bool),
    mountinfo: std::path::PathBuf,
    mut mark: impl FnMut(&OwnedFd, &AtomicBool, &std::path::Path, &[MountToMark]) -> MarkOutcome
    + Send
    + 'static,
) -> Result<(FileLearner, Receiver<LearnMsg>, StartupDriveOutcome), LearnAbsent> {
    // The bound moves to user space: the drain sheds a backlog
    // past `LEARN_BACKLOG_CAP_BYTES` as a named overflow, and no
    // drain step blocks on a mount.
    let group = opener()?;
    // The FIONREAD unit before any filesystem mark exists: the
    // probe inode is the only marked object, so one open queues
    // exactly one event and the snapshot is the unit.
    let (fionread_unit, fionread_exact) = measurer(&group);
    // The mark pass opens every visible mount: on a hung mount
    // (unreachable NFS/CIFS, dead FUSE) an open can block
    // indefinitely, which would wedge `--system` start before
    // `capturing:`. Run it on a helper under the worker bound; on
    // timeout the helper is detached (its marks are flushed
    // through a duplicate while the startup grant is still held,
    // it places no further marks once cancelled, and it closes
    // the group when the hang clears) and learning is unavailable
    // — a named gap, never a hung start. The helper drives
    // repeated charged slices pre-shed over one table snapshot
    // until the rotation wraps, so a large-but-under-cap table
    // keeps the coverage v0.7.1 kept; the post-shed periodic only
    // retains.
    let pass = arm_with_bound(group, move |group, cancel| {
        drive_startup_slices(
            &mountinfo,
            |point, mounts| mark(group, cancel, point, mounts),
            || cancel.load(Ordering::Acquire),
        )
    });
    let Some((group, drive)) = pass else {
        return Err(LearnAbsent {
            reason: "mark pass did not finish within the hung-mount bound".to_string(),
        });
    };
    let covered_len = drive.outcome.covered.len();
    let uncovered = drive.outcome.uncovered;
    // An identity-less fallback mount that marked successfully
    // leaves the retained set empty with nothing uncovered: that
    // is still a working learner, re-decided at the next pass.
    if drive.outcome.covered.is_empty() && uncovered > 0 {
        return Err(LearnAbsent {
            reason: format!("no filesystem could be marked ({uncovered} skipped)"),
        });
    }
    if crate::run::capture_diagnostics_on() {
        eprintln!(
            "p11scope: file learning active: {covered_len} filesystems marked ({uncovered} skipped), FIONREAD unit {fionread_unit} B/event",
        );
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(LEARN_CHANNEL_DEPTH);
    let state = Arc::new(LearnShutdownState::default());
    let pending =
        pending_arming_from_drive(group, tx, drive.clone(), fionread_unit, fionread_exact);
    Ok((
        FileLearner {
            state,
            thread: None,
            pending: Some(pending),
        },
        rx,
        drive,
    ))
}

impl FileLearner {
    /// Opens the fanotify group and marks every real filesystem
    /// (both need the startup `CAP_SYS_ADMIN` grant), but does not
    /// spawn the reader: call `begin_drain` after the post-setup
    /// capability shed. Without the grant (or fanotify at all) this
    /// returns `LearnAbsent` and the capture keeps today's gaps,
    /// never a fatal. This is dependency injection only; the arming
    /// composition it runs is [`startup_arming`].
    pub(crate) fn start() -> Result<(Self, Receiver<LearnMsg>), LearnAbsent> {
        startup_arming(
            open_learn_group,
            measure_fionread_unit,
            production_mountinfo_path(),
            |group, cancel, point, mounts| cancel_aware_mark(cancel, group, point, mounts),
        )
        .map(|(learner, channel, _)| (learner, channel))
    }

    /// Spawns the reader thread with the caller's current capability
    /// sets (post-shed). Idempotent. Re-marking from the drain may
    /// fail without `CAP_SYS_ADMIN`; retained initial marks keep
    /// delivering, but a visible filesystem that was never covered
    /// files the finite unavailable-learning gap (data-always: the
    /// capture continues and says so), whatever traffic older
    /// filesystems produce.
    pub(crate) fn begin_drain(&mut self) -> Result<(), LearnAbsent> {
        self.begin_drain_with(drain_loop)
    }

    /// [`begin_drain`] with the drain body injected: production passes
    /// [`drain_loop`]; the unprivileged handoff twin passes a recorder
    /// and drives this real composition — take pending, split the
    /// arming, spawn — with a dummy group, asserting the drain receives
    /// the exact covered set, cursor, gap, and FIONREAD unit. Dropping
    /// or zeroing any handoff field fails
    /// `learn_begin_drain_handoff_reaches_drain`.
    fn begin_drain_with(
        &mut self,
        drain: impl FnOnce(
            OwnedFd,
            SyncSender<LearnMsg>,
            Arc<LearnShutdownState>,
            RemarkState,
            FionreadUnit,
            DrainDeps,
        ) + Send
        + 'static,
    ) -> Result<(), LearnAbsent> {
        if self.thread.is_some() {
            return Ok(());
        }
        let Some(arming) = self.pending.take() else {
            return Ok(());
        };
        let worker_state = Arc::clone(&self.state);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (group, tx, remark, fionread) = drain_args_from_pending(arming);
        match std::thread::Builder::new()
            .name("p11scope-learn".to_string())
            .spawn(move || {
                drain(
                    group,
                    tx,
                    worker_state,
                    remark,
                    fionread,
                    production_drain_deps(),
                );
                let _ = done_tx.send(());
            }) {
            Ok(thread) => {
                self.thread = Some(LearnerThread {
                    handle: thread,
                    done: done_rx,
                });
                Ok(())
            }
            Err(error) => Err(LearnAbsent {
                reason: format!("learn thread spawn failed: {error}"),
            }),
        }
    }

    /// Stops the drain and joins it, reporting whether a tail was lost:
    /// an unsent message or unread queue contents at shutdown, a drain
    /// thread that panicked, or a join that hit the worker bound. A
    /// drain stuck in a hung mark open (hard NFS, dead FUSE) is
    /// detached at the bound — its handle is dropped, holding only its
    /// own fds and sender, exiting on its own once the hang clears —
    /// and counts as lost. The engine files that loss loudly (the
    /// overflow aggregate). Bounded: the report is never blocked.
    pub(crate) fn shutdown_and_join(&mut self) -> bool {
        self.shutdown_and_join_pumping(|| {})
    }

    /// `shutdown_and_join` with the engine's channel pump: the drain
    /// decides the events queued at the stop and may send their
    /// candidates and load tallies, so the caller keeps receiving
    /// (`pump`) while it waits for the drain to exit, instead of
    /// leaving those sends stuck behind a full channel.
    pub(crate) fn shutdown_and_join_pumping(&mut self, mut pump: impl FnMut()) -> bool {
        self.state.shutdown.store(true, Ordering::Release);
        // Record when the stop landed (first stop wins): the tail
        // deadline anchors to it, so the tail fits inside the join
        // bound however late the drain notices the stop.
        if let Ok(mut stop) = self.state.stop.lock()
            && stop.is_none()
        {
            *stop = Some(std::time::Instant::now());
        }
        // A never-begun learner holds the only sender: drop it so the
        // channel closes terminally instead of dangling.
        self.pending = None;
        let mut lost = self.state.lost_tail.load(Ordering::Acquire);
        let mut had_thread = false;
        if let Some(worker) = self.thread.take() {
            had_thread = true;
            // A panic breaks the channel (the sender drops unsent), so
            // a disconnect also means the thread is gone and the join
            // below reaps it without blocking.
            let deadline = std::time::Instant::now() + LEARN_WORKER_BOUND;
            let exited = loop {
                pump();
                let now = std::time::Instant::now();
                if now >= deadline {
                    break false;
                }
                let step = (deadline - now).min(std::time::Duration::from_millis(5));
                match worker.done.recv_timeout(step) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break true,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            };
            if exited {
                if worker.handle.join().is_err() {
                    self.state.note_unexpected_exit_once();
                    lost = true;
                }
            } else {
                // Dropping the handle detaches the drain; forgetting
                // it would leave the thread joinable (leaked) instead.
                // The timeout itself is a loss source, counted here:
                // the detached drain may never exit to count it.
                drop(worker.handle);
                self.state.loss_join_timeout.fetch_add(1, Ordering::Relaxed);
                lost = true;
            }
        }
        // The final learner line, after the join so post-drain bumps
        // (panic, join timeout) appear on it. The drain stored its last
        // counters at every tick and at exit; a drain that never ran
        // prints nothing.
        if had_thread && crate::run::capture_diagnostics_on() {
            print_final_telemetry(&self.state);
        }
        lost || self.state.lost_tail.load(Ordering::Acquire)
    }

    /// Attributes the engine's unexpected-disconnect path to the `other`
    /// telemetry counter, once per learner together with the join panic:
    /// both observe the same drain death, but the next
    /// `learned_event_loss` traces to a single source.
    pub(crate) fn note_other_loss(&self) {
        self.state.note_unexpected_exit_once();
    }
}

impl Drop for FileLearner {
    fn drop(&mut self) {
        let _ = self.shutdown_and_join();
    }
}

/// Bound on the retained covered-filesystem set: the mount table it
/// mirrors is itself size-capped below, and the set never retains a
/// mount point the current table no longer shows.
const MARK_COVERAGE_CAP: usize = 8192;

/// Decides filesystem-mark coverage for one (re-)mark pass: each
/// visible mount is offered to `mark` by its point; a success covers
/// the path it resolved through, whether that is the snapshot mount
/// itself (a direct hit) or a shadowing mount the open resolved to
/// instead (a file bind's underlying filesystem, an overmount that
/// landed after the snapshot, a triggered automount: opens at the
/// path hit the marked filesystem either way). A failure still
/// covers the path when the snapshot mount carries a retained mark
/// from an earlier pass on the *same mount identity*, or when the
/// failed add resolved to an already-marked identity (an unchanged
/// shadow after the capability shed: the startup mark on the
/// resolving mount survives the shed and keeps delivering). A
/// failure that resolved to an unmarked identity, or never resolved
/// at all, counts as uncovered. The next covered set retains exactly
/// the mounts actually marked plus the retained snapshot mounts
/// still visible — never a shadowed snapshot identity, so a
/// shadowing mount that goes away leaves the reappeared snapshot
/// honestly uncovered. A remount or a replacement filesystem at an
/// already covered path carries a new mount id, so it never inherits
/// the dead mount's coverage. Coverage therefore comes from this
/// retained-identity set alone — traffic on older filesystems can
/// never stand in for a filesystem whose mark failed.
///
/// Charging (INV-2): one credit per mount offered to `mark`, admitted
/// first; retained mounts re-cover for free and consume nothing. The
/// first refusal stops offering — the loop still walks the rest, so
/// the unattempted remainder is counted uncovered (never silent) and
/// retained mounts past the stop keep their coverage — and the pass
/// reports `spent` with `resume_after` set to the last mount offered,
/// so the next pass continues the rotation after it instead of
/// re-spending its budget on the same head. A pass that visits every
/// mount without a refusal resets `resume_after` to `None`. A stale
/// cursor (its mount left the table) restarts the rotation from the
/// head. Returns the typed [`MarkPassOutcome`]; a nonzero uncovered
/// count owes the finite unavailable-learning gap.
pub(crate) fn evaluate_mark_coverage(
    previously_covered: &BTreeSet<MountIdentity>,
    visible: &[MountToMark],
    mut mark: impl FnMut(&std::path::Path) -> MarkOutcome,
    admit: &mut dyn FnMut() -> bool,
    resume_after: Option<&std::path::Path>,
) -> MarkPassOutcome {
    // Each entry is judged by its own mark outcome alone, so one
    // pass over the snapshot cannot credit the wrong mount however
    // the table is ordered. The callback reports the mount the held
    // open resolved to alongside the mount actually marked, both
    // derived from the held descriptor — never the snapshot's
    // say-so. A successful mark covers its path even when the open
    // resolved to a different mount than the snapshot; a failed add
    // covers its path only when it resolved to an already-marked
    // identity, whether retained from an earlier pass or marked
    // earlier in this same pass.
    let mut covered = BTreeSet::new();
    let mut uncovered = 0usize;
    let mut attempted = 0usize;
    let mut spent = false;
    let mut resume = resume_after.map(|point| point.to_path_buf());
    // The rotation resumes after the cursor's mount; a stale cursor
    // restarts from the head. Mounts before the head keep retained
    // coverage for free and count uncovered otherwise — this pass
    // offers them nothing, and the rotation revisits them.
    let start_at = resume_after
        .and_then(|point| visible.iter().position(|mount| mount.point == point))
        .map(|at| at + 1)
        .unwrap_or(0);
    for (index, mount) in visible.iter().enumerate() {
        if index < start_at {
            if let Some(identity) = mount.identity
                && previously_covered.contains(&identity)
                && covered.len() < MARK_COVERAGE_CAP
            {
                covered.insert(identity);
            } else {
                uncovered += 1;
            }
            continue;
        }
        if let Some(identity) = mount.identity
            && previously_covered.contains(&identity)
            && covered.len() < MARK_COVERAGE_CAP
        {
            covered.insert(identity);
            continue;
        }
        if !spent {
            spent = !admit();
        }
        if spent {
            uncovered += 1;
            continue;
        }
        attempted += 1;
        resume = Some(mount.point.clone());
        let outcome = mark(&mount.point);
        if let Some(marked) = outcome.marked
            && covered.len() < MARK_COVERAGE_CAP
        {
            covered.insert(marked);
            continue;
        }
        if outcome.marked.is_none()
            && let Some(resolved) = outcome.resolved
            && covered.len() < MARK_COVERAGE_CAP
            && (previously_covered.contains(&resolved) || covered.contains(&resolved))
        {
            covered.insert(resolved);
            continue;
        }
        uncovered += 1;
    }
    if !spent {
        resume = None;
    }
    MarkPassOutcome {
        covered,
        uncovered,
        attempted,
        spent,
        resume_after: resume,
        table_gap: false,
    }
}

/// Cap on the mount-table bytes one mark pass retains: a 50k-mount
/// table is about 7 MiB, and the pass must never hold it all. Bytes
/// past the cap are unseen mounts, never silently covered.
const MOUNTINFO_CAP: usize = 1024 * 1024;

/// One table chunk read: a full capped table costs 16 admitted reads.
const MOUNTINFO_CHUNK_BYTES: usize = 64 * 1024;

/// One mark pass's credit allowance (INV-2): the table read plus one
/// credit per mount attempt. A busy home PC shows hundreds of mounts;
/// the allowance covers those with wide margin and bounds a
/// pathological table to one bounded pass, resumed by later passes.
const MARK_PASS_BUDGET: usize = 4096;

/// How one mark pass obtained its mount table. Anything but
/// [`MountTableOutcome::Complete`] owes the table gap: the pass marks
/// what it parsed and counts the unseen remainder uncovered, never
/// `/`-only full coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MountTableOutcome {
    /// The whole table parsed.
    Complete,
    /// Only a prefix parsed (the read cap hit, or an admission
    /// refused mid-read): the rest of the table is unseen.
    Truncated,
    /// Nothing usable parsed (unreadable, or zero mounts): the pass
    /// marks the `/` fallback blind.
    Unreadable,
}

/// One mount-table read: the mounts the pass covers plus how the read
/// went. Checked by exact equality: the mounts parsed and the outcome
/// decide the pass's gap honestly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountTableRead {
    pub mounts: Vec<MountToMark>,
    pub outcome: MountTableOutcome,
}

/// The typed outcome of one mark pass, checked by exact equality:
/// the next covered set, how many visible filesystems it leaves
/// uncovered (a nonzero count owes the finite unavailable-learning
/// gap), how many mounts it attempted, whether the budget refused
/// mid-pass (then `resume_after` continues the rotation on the next
/// pass and the unattempted remainder is counted, never silent), and
/// whether the mount table itself owed the gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MarkPassOutcome {
    pub covered: BTreeSet<MountIdentity>,
    pub uncovered: usize,
    pub attempted: usize,
    pub spent: bool,
    pub resume_after: Option<std::path::PathBuf>,
    pub table_gap: bool,
}

/// The mounts a mark pass must cover, from the observer's mount
/// table at `mountinfo` (production: `/proc/self/mountinfo`; tests
/// pass a fixture): a metered chunked read holding at most
/// `cap_bytes` plus one chunk. The open (with its close) and each
/// chunk read are admitted first; a refusal truncates the read
/// instead of failing it, so every refusal path means bytes unseen.
/// The in-memory parse of the retained bytes is bounded, syscall-free
/// work and takes no credit. An unreadable table, or one that parses
/// to zero mounts, falls back to `/` alone with
/// [`MountTableOutcome::Unreadable`]: the mark is blind and the
/// unseen table owes the gap.
fn read_mount_table(
    mountinfo: &std::path::Path,
    cap_bytes: usize,
    admit: &mut dyn FnMut() -> bool,
) -> MountTableRead {
    let fallback = || MountTableRead {
        mounts: vec![MountToMark {
            point: std::path::PathBuf::from("/"),
            identity: None,
        }],
        outcome: MountTableOutcome::Unreadable,
    };
    let Some(path) = mountinfo.to_str() else {
        return fallback();
    };
    let mut file = match metered_io::MeteredFile::open(path, admit) {
        None => {
            return MountTableRead {
                mounts: fallback().mounts,
                outcome: MountTableOutcome::Truncated,
            };
        }
        Some(Err(_)) => return fallback(),
        Some(Ok(file)) => file,
    };
    let mut kept = Vec::new();
    let mut chunk = vec![0u8; MOUNTINFO_CHUNK_BYTES];
    loop {
        if kept.len() >= cap_bytes {
            // At the cap: one single-byte probe decides whether the
            // table continues. More bytes (or an unprovable end, on
            // refusal or error) truncate; a clean end completes.
            let probe = file.read(&mut chunk[..1], admit);
            match probe {
                Some(Ok(0)) => return finish_mount_table(kept, MountTableOutcome::Complete),
                _ => return finish_mount_prefix(kept),
            }
        }
        let count = match file.read(&mut chunk, admit) {
            None => return finish_mount_prefix(kept),
            Some(Err(_)) => return finish_mount_prefix(kept),
            Some(Ok(0)) => return finish_mount_table(kept, MountTableOutcome::Complete),
            Some(Ok(count)) => count,
        };
        let room = cap_bytes.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..count.min(room)]);
        if count > room {
            // The chunk itself ran past the cap: the table continues.
            return finish_mount_prefix(kept);
        }
    }
}

/// Parses kept table bytes read to a clean end: every byte parses
/// (even a final line without its newline, as at end of file), and an
/// empty parse coerces to [`MountTableOutcome::Unreadable`] — an empty
/// table proves no mounts, so the `/` fallback is blind.
fn finish_mount_table(kept: Vec<u8>, outcome: MountTableOutcome) -> MountTableRead {
    let Ok(text) = String::from_utf8(kept) else {
        return MountTableRead {
            mounts: vec![MountToMark {
                point: std::path::PathBuf::from("/"),
                identity: None,
            }],
            outcome: MountTableOutcome::Unreadable,
        };
    };
    let mounts = mounts_for_marks(&text);
    if mounts.is_empty() {
        return MountTableRead {
            mounts: vec![MountToMark {
                point: std::path::PathBuf::from("/"),
                identity: None,
            }],
            outcome: MountTableOutcome::Unreadable,
        };
    }
    MountTableRead { mounts, outcome }
}

/// Parses a truncated table prefix: only complete lines (through the
/// last newline) parse; the partial tail belongs to the unseen
/// remainder. Zero complete lines fall back to `/`, still truncated.
fn finish_mount_prefix(kept: Vec<u8>) -> MountTableRead {
    let end = kept
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|at| at + 1)
        .unwrap_or(0);
    let mut read = finish_mount_table(kept[..end].to_vec(), MountTableOutcome::Truncated);
    if read.outcome == MountTableOutcome::Unreadable {
        // Zero complete lines: the read stopped early, not cleanly.
        read.outcome = MountTableOutcome::Truncated;
    }
    read
}

/// The mount identity of a held descriptor: its fdinfo mount id
/// keys into the pass snapshot for the snapshot device, so a mark
/// placed through this descriptor is credited to the mount actually
/// marked. The table device wins over the fd's own because btrfs
/// reports a per-subvolume anonymous device from fstat while
/// mountinfo carries the shared superblock device — comparing fd
/// devices would leave every subvolume mount falsely uncovered. A
/// mount id absent from the snapshot (an automount the open itself
/// triggered, an overmount that landed after the snapshot) falls
/// back to the fd's own device: the mark went somewhere real, and
/// the fallback credits that mount instead of silence. `None` only
/// when the mount id cannot be read at all.
fn mount_identity_of_fd(fd: &OwnedFd, mounts: &[MountToMark]) -> Option<MountIdentity> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    let mount_id = text.lines().find_map(|line| {
        line.strip_prefix("mnt_id:")
            .and_then(|value| value.trim().parse().ok())
    })?;
    if let Some(identity) = mounts
        .iter()
        .filter_map(|mount| mount.identity)
        .find(|identity| identity.mount_id == mount_id)
    {
        return Some(identity);
    }
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return None;
    }
    Some(MountIdentity {
        mount_id,
        dev_major: libc::major(stat.st_dev),
        dev_minor: libc::minor(stat.st_dev),
    })
}

/// Opens a mount point for a filesystem mark: a real `O_RDONLY`
/// directory handle, never `O_PATH` (the kernel rejects
/// `FAN_MARK_FILESYSTEM` through an `O_PATH` fd with `EBADF` —
/// probed, not just read from the man page — so `O_PATH` cannot
/// carry the mark even though it would avoid automount triggers).
/// Automount triggers are avoided by skipping the `autofs` fstype
/// instead: the trigger is never opened at all. `O_DIRECTORY |
/// O_NOFOLLOW` bind the handle to the directory itself, so the mark
/// and its identity credit cannot slide onto a non-directory or
/// through a trailing symlink. `None` (an unopenable mount point) is
/// a named gap, never silent coverage.
fn open_mount_for_mark(point: &std::path::Path) -> Option<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(point.as_os_str().as_bytes()).ok()?;
    // SAFETY: libc call; the NUL-terminated path is valid.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a fresh owned descriptor from the open above.
    Some(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Opens a file bind mount for a filesystem mark. The type is probed
/// first through an `O_PATH | O_NOFOLLOW | O_CLOEXEC` fd, which never
/// opens the object itself (no device side effects, no automount
/// trigger — open(2)): only a regular file proceeds. A device bind
/// (`/dev/watchdog`, a tty), fifo, socket or symlink is never opened
/// `O_RDONLY` — opening a watchdog arms it, opening a tty without
/// `O_NOCTTY` can take a controlling terminal — and is skipped
/// instead (the uncovered count files the named gap, never silent
/// coverage). The read-only handle reopens the type-checked probe
/// through its own `/proc/self/fd/N` link and never re-resolves the
/// pathname, so an ancestor swapped for a device between the probe
/// and the open cannot redirect it: a device is never opened, not
/// merely refused afterwards. The handle carries `O_NONBLOCK` and
/// `O_NOCTTY`, never `O_PATH` (the kernel rejects
/// `FAN_MARK_FILESYSTEM` through an `O_PATH` fd with `EBADF`) and
/// never `O_DIRECTORY` (a file bind refuses it with `ENOTDIR`); it
/// carries no `O_NOFOLLOW` because the fd link resolves to the held
/// object itself (`O_NOFOLLOW` would refuse that link with `ELOOP`) —
/// symlink refusal lives at the probe, which stats a symlink as
/// `S_IFLNK`. The final fd is re-statted and identity-checked
/// against the probe, so it is provably the same regular file. The
/// mark covers the file's filesystem — the same superblock its own
/// mount entry marks — so the bind needs no separate filesystem of
/// its own.
fn open_file_for_mark(point: &std::path::Path) -> Option<OwnedFd> {
    open_file_for_mark_impl(point, || {}, |_| {})
}

/// Test seam: `on_readable_open` observes the file type (`S_IFMT` bits)
/// of every successful read-only reopen, including opens the final
/// identity check later refuses, so the device-safety tests prove a
/// device is never opened — not merely refused afterwards. A failed
/// post-open fstat reports `0` (unknown type, fail-closed). Production
/// passes a no-op.
#[cfg(test)]
fn open_file_for_mark_with_readable_observer(
    point: &std::path::Path,
    on_readable_open: impl FnMut(u32),
) -> Option<OwnedFd> {
    open_file_for_mark_impl(point, || {}, on_readable_open)
}

/// Test seam combining both hooks for the ancestor-swap twin.
#[cfg(test)]
fn open_file_for_mark_with_hooks(
    point: &std::path::Path,
    pre_reopen: impl FnOnce(),
    on_readable_open: impl FnMut(u32),
) -> Option<OwnedFd> {
    open_file_for_mark_impl(point, pre_reopen, on_readable_open)
}

fn open_file_for_mark_impl(
    point: &std::path::Path,
    pre_reopen: impl FnOnce(),
    mut on_readable_open: impl FnMut(u32),
) -> Option<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(point.as_os_str().as_bytes()).ok()?;
    // SAFETY: libc call; the NUL-terminated path is valid.
    let probe = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if probe < 0 {
        return None;
    }
    // SAFETY: `probe` is a fresh owned descriptor from the open above.
    let probe = unsafe { OwnedFd::from_raw_fd(probe) };
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(probe.as_raw_fd(), &mut stat) } != 0 {
        return None;
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return None;
    }
    let (probed_dev, probed_ino) = (stat.st_dev, stat.st_ino);
    pre_reopen();
    // The type-checked descriptor itself is the open path: the
    // read-only handle reopens the held probe through its own
    // `/proc/self/fd/N` link, following the repo's held-FD practice,
    // and never re-resolves the original pathname — an ancestor
    // replaced in between cannot redirect it onto a device. No
    // `O_NOFOLLOW` here: the fd link is traversed by the kernel to
    // the held object itself, and `O_NOFOLLOW` would refuse it with
    // `ELOOP` (probed, not just read from the man page).
    let fd_path = std::ffi::CString::new(format!("/proc/self/fd/{}", probe.as_raw_fd())).ok()?;
    // SAFETY: libc call; the NUL-terminated fd link is valid, and the
    // probe is alive for this whole call so the link cannot dangle.
    let raw = unsafe {
        libc::open(
            fd_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a fresh owned descriptor from the open above.
    let held = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut final_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(held.as_raw_fd(), &mut final_stat) } != 0 {
        on_readable_open(0);
        return None;
    }
    on_readable_open(final_stat.st_mode & libc::S_IFMT);
    if final_stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || (final_stat.st_dev, final_stat.st_ino) != (probed_dev, probed_ino)
    {
        return None;
    }
    Some(held)
}

/// Adds one filesystem mark through a held descriptor for the
/// mount point (the NULL-pathname fd form), returning the mount the
/// held open resolved to alongside the mount actually marked, both
/// read from that same descriptor against the pass snapshot.
/// Directories mark through the directory handle; file bind mounts
/// (a file where the snapshot shows a mount point) mark through a
/// file handle, covering the file's filesystem. The resolved
/// identity is reported even when the kernel refuses the add (for
/// example without `CAP_SYS_ADMIN` after the capability shed), so a
/// path that still reaches an already-marked filesystem stays
/// covered; an unresolvable open (for example an `O_RDONLY` open
/// refused with `EACCES`) or an unreadable identity marks nothing
/// and resolves to nothing: an uncredited mark is a named gap,
/// never silent coverage. Marking the held object — not re-resolving
/// the pathname inside the syscall — is what binds the credit to
/// the mount actually marked when an overmount races the mountinfo
/// snapshot.
fn try_mark_filesystem(
    group: &OwnedFd,
    point: &std::path::Path,
    mounts: &[MountToMark],
) -> MarkOutcome {
    try_mark_filesystem_with(point, mounts, |held| {
        // SAFETY: libc call; the group and held descriptors are valid,
        // and a NULL pathname marks the held descriptor's object.
        0 == unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_OPEN,
                held,
                std::ptr::null(),
            )
        }
    })
}

/// The periodic re-mark's mark step over the shared group: locks it
/// only around the `fanotify_mark` call, so a helper hung in a mount
/// open holds no group reference. After drain exit took the group,
/// every mark is refused (that pass result is unadopted anyway).
/// Poison is benign: the guarded value carries no invariant, so a
/// panicked helper never wedges a later pass.
fn try_mark_filesystem_shared(
    shared: &Arc<Mutex<Option<OwnedFd>>>,
    point: &std::path::Path,
    mounts: &[MountToMark],
) -> MarkOutcome {
    try_mark_filesystem_with(point, mounts, |held| {
        let guard = shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(group) = guard.as_ref() else {
            return false;
        };
        // SAFETY: as above; the guard keeps the group alive across it.
        0 == unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_OPEN,
                held,
                std::ptr::null(),
            )
        }
    })
}

/// Marks one mount point's filesystem through a held descriptor (see
/// `try_mark_filesystem`): opens and resolves first, then marks
/// through `mark`, which receives the held descriptor and reports
/// whether the kernel took the mark.
fn try_mark_filesystem_with(
    point: &std::path::Path,
    mounts: &[MountToMark],
    mark: impl FnOnce(std::os::unix::io::RawFd) -> bool,
) -> MarkOutcome {
    let Some(held) = open_mount_for_mark(point).or_else(|| open_file_for_mark(point)) else {
        return MarkOutcome {
            resolved: None,
            marked: None,
        };
    };
    let resolved = mount_identity_of_fd(&held, mounts);
    let marked = if mark(held.as_raw_fd()) {
        resolved
    } else {
        None
    };
    MarkOutcome { resolved, marked }
}

/// One (re-)mark pass over the visible filesystems, retaining the
/// coverage earlier passes established: reads the mount table at
/// `mountinfo` (production: `/proc/self/mountinfo`) on the pass
/// budget, offers each mount to `mark` (which also sees the pass
/// snapshot for identity credit), and files the table gap when the
/// table read did not complete — the unseen remainder counts
/// uncovered, never `/`-only full coverage. Returns the typed
/// [`MarkPassOutcome`]. The arming pass cancels through its own
/// `mark` adapter (a cancelled pass places no further marks, so a
/// detached arming helper stops dirtying the group once the owner
/// gives up on it); the periodic re-mark runs to completion through
/// the shared group instead, and drain exit takes the group rather
/// than waiting for it.
fn mark_visible_filesystems(
    mountinfo: &std::path::Path,
    previously_covered: &BTreeSet<MountIdentity>,
    resume_after: Option<&std::path::Path>,
    admit: &mut dyn FnMut() -> bool,
    mut mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
) -> MarkPassOutcome {
    let table = read_mount_table(mountinfo, MOUNTINFO_CAP, admit);
    let mut outcome = evaluate_mark_coverage(
        previously_covered,
        &table.mounts,
        |point| mark(point, &table.mounts),
        admit,
        resume_after,
    );
    if table.outcome != MountTableOutcome::Complete {
        outcome.uncovered += 1;
        outcome.table_gap = true;
    }
    outcome
}

/// One mark pass's [`MARK_PASS_BUDGET`] allowance as an admission
/// closure: production passes spend this and resume on the next pass.
fn pass_budget() -> impl FnMut() -> bool {
    let mut remaining = MARK_PASS_BUDGET;
    move || {
        if remaining == 0 {
            false
        } else {
            remaining -= 1;
            true
        }
    }
}

/// One production mark slice with the finite [`MARK_PASS_BUDGET`]
/// allowance: the owner of the periodic re-mark's read-and-mark pass
/// (the table is re-read each period because mounts change across
/// periods). The startup arming instead reads once and rotates over
/// the snapshot through [`drive_startup_slices`]. Production and the
/// wiring twins share this; replacing its budget with unlimited fails
/// `learn_production_mark_slice_is_finite_and_exact`.
fn production_mark_slice(
    mountinfo: &std::path::Path,
    previously_covered: &BTreeSet<MountIdentity>,
    resume_after: Option<&std::path::Path>,
    mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
) -> MarkPassOutcome {
    let mut budget = pass_budget();
    mark_visible_filesystems(
        mountinfo,
        previously_covered,
        resume_after,
        &mut budget,
        mark,
    )
}

/// The typed outcome of the pre-shed startup arming: the final
/// [`MarkPassOutcome`] plus how many charged slices it spent. Checked
/// by exact equality: the slice count proves each slice was finite
/// (an unlimited budget would finish in one), the final outcome proves
/// the rotation completed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupDriveOutcome {
    outcome: MarkPassOutcome,
    slices: usize,
}

/// Drives the pre-shed startup arming to completion over a single
/// mount-table snapshot: the table is read once (charged to the first
/// slice's budget — exactly one render of the table), then charged
/// mark slices with fresh production budgets rotate over that fixed
/// snapshot, threading the resume cursor, until the rotation wraps
/// (`spent == false`) or `should_stop` fires between slices. There is
/// no fixed slice cap: every slice that spends advances the cursor
/// past the mounts it offered, so on a fixed snapshot the rotation
/// always completes; the existing worker bound plus cancel bounds the
/// wall time. The total attempted is summed and the table gap is
/// decided once from the single read. Native work matches an
/// unbounded single pass (one table read, every parsed mount offered
/// once), so coverage matches it too — while every slice stays within
/// its own allowance. The startup grant is still held here, so every
/// slice can place marks; the post-shed periodic only retains.
/// Production `start()` and the shed twin share this; dropping the
/// cursor, stopping after a fixed count, or using an unlimited budget
/// fails `learn_startup_shed_resume_keeps_full_coverage_like_v071`,
/// `learn_dense_under_cap_table_completes_startup_rotation` and
/// `learn_startup_drive_threads_cursor_across_slices`.
fn drive_startup_slices(
    mountinfo: &std::path::Path,
    mut mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
    mut should_stop: impl FnMut() -> bool,
) -> StartupDriveOutcome {
    let mut budget = pass_budget();
    let table = read_mount_table(mountinfo, MOUNTINFO_CAP, &mut budget);
    let table_gap = table.outcome != MountTableOutcome::Complete;
    let gap_unit = usize::from(table_gap);
    let mut covered = BTreeSet::new();
    let mut cursor: Option<std::path::PathBuf> = None;
    let mut total_attempted = 0usize;
    let mut slices = 0usize;
    loop {
        let outcome = evaluate_mark_coverage(
            &covered,
            &table.mounts,
            |point| mark(point, &table.mounts),
            &mut budget,
            cursor.as_deref(),
        );
        slices += 1;
        total_attempted += outcome.attempted;
        covered = outcome.covered;
        if !outcome.spent {
            return StartupDriveOutcome {
                outcome: MarkPassOutcome {
                    covered,
                    uncovered: outcome.uncovered + gap_unit,
                    attempted: total_attempted,
                    spent: false,
                    resume_after: None,
                    table_gap,
                },
                slices,
            };
        }
        cursor = outcome.resume_after;
        let uncovered = outcome.uncovered;
        if should_stop() {
            return StartupDriveOutcome {
                outcome: MarkPassOutcome {
                    covered,
                    uncovered: uncovered + gap_unit,
                    attempted: total_attempted,
                    spent: true,
                    resume_after: cursor,
                    table_gap,
                },
                slices,
            };
        }
        budget = pass_budget();
    }
}

/// Builds the pending arming from a driven startup outcome: the
/// covered set, whether the final uncovered count owes the finite
/// unavailable-learning gap, and where the first periodic re-mark
/// resumes. Production `start()` and the wiring twin share this;
/// dropping the cursor or the gap fails
/// `learn_startup_adoption_preserves_cursor_and_gap`.
fn pending_arming_from_drive(
    group: OwnedFd,
    tx: SyncSender<LearnMsg>,
    drive: StartupDriveOutcome,
    fionread_unit: usize,
    fionread_exact: bool,
) -> PendingArming {
    PendingArming {
        group,
        tx,
        covered: drive.outcome.covered,
        initial_gap_owed: drive.outcome.uncovered > 0,
        remark_cursor: drive.outcome.resume_after,
        fionread_unit,
        fionread_exact,
    }
}

/// This kernel's measured `FIONREAD` bytes per event (which the
/// drain's tail and shed divide their snapshots by), and whether that
/// unit was exactly measured (`true`) or fell back (`false`). Bundled
/// so the drain takes a context, not eight loose arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FionreadUnit {
    bytes: usize,
    exact: bool,
}

/// The drain's mark-coverage state: the retained covered set, where
/// the next periodic re-mark resumes, and whether a gap is already
/// owed. The single owner for the periodic cursor threading;
/// production drain and twins share its methods. Dropping the cursor,
/// forgetting the gap, or spending an unlimited budget fails
/// `learn_remark_state_*`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemarkState {
    covered: BTreeSet<MountIdentity>,
    cursor: Option<std::path::PathBuf>,
    gap_owed: bool,
}

impl RemarkState {
    /// The initial periodic state from a pending arming: the startup
    /// covered set, the startup cursor, and the startup gap. Used by
    /// `drain_args_from_pending`; dropping any field fails
    /// `learn_drain_handoff_preserves_cursor`.
    fn from_pending(pending: &PendingArming) -> Self {
        Self {
            covered: pending.covered.clone(),
            cursor: pending.remark_cursor.clone(),
            gap_owed: pending.initial_gap_owed,
        }
    }

    /// Adopts a landed re-mark result: the next covered set, the next
    /// resume cursor, and the gap OR-ed (once owed, always owed). Both
    /// drain adopt sites share this.
    fn adopt(&mut self, outcome: MarkPassOutcome) {
        self.covered = outcome.covered;
        self.cursor = outcome.resume_after;
        self.gap_owed = self.gap_owed || outcome.uncovered > 0;
    }

    /// Records a re-mark that could not start (spawn failure) or was
    /// still pending from the previous period: coverage unproven,
    /// which files the unavailable-learning gap.
    fn note_spawn_failure(&mut self) {
        self.gap_owed = true;
    }

    /// Where the next periodic pass resumes, if anywhere.
    fn resume_for_next(&self) -> Option<&std::path::Path> {
        self.cursor.as_deref()
    }

    /// One periodic slice for an explicit previous set (the spawn's
    /// snapshot): the shared production allowance, resuming after the
    /// state's cursor. Production periodic and the wiring twin share
    /// this; an unlimited budget or a reset cursor fails
    /// `learn_remark_state_slice_uses_cursor_and_finite_budget`.
    fn run_slice_for_prev(
        &self,
        mountinfo: &std::path::Path,
        prev: &BTreeSet<MountIdentity>,
        mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
    ) -> MarkPassOutcome {
        production_mark_slice(mountinfo, prev, self.resume_for_next(), mark)
    }
}

/// Splits a pending arming into the drain's owned inputs: the group,
/// the channel, the initial remark state, and the FIONREAD unit.
/// Production `begin_drain` and the handoff twin share this; dropping
/// the cursor fails `learn_drain_handoff_preserves_cursor`.
fn drain_args_from_pending(
    pending: PendingArming,
) -> (OwnedFd, SyncSender<LearnMsg>, RemarkState, FionreadUnit) {
    let remark = RemarkState::from_pending(&pending);
    let PendingArming {
        group,
        tx,
        fionread_unit,
        fionread_exact,
        ..
    } = pending;
    let fionread = FionreadUnit {
        bytes: fionread_unit,
        exact: fionread_exact,
    };
    (group, tx, remark, fionread)
}

/// One periodic re-mark job, boxed so the spawner behind it is
/// injectable: production runs it on a detached helper, the drain
/// twins run or script it synchronously.
type BoxedRemarkJob =
    Box<dyn FnOnce(Arc<Mutex<Option<OwnedFd>>>, BTreeSet<MountIdentity>) -> MarkPassOutcome + Send>;

/// Starts one re-mark job unless a pass is already pending (then it
/// starts nothing and reports false, which files the gap). Production
/// passes [`production_remark_spawner`]; the drain twins pass scripted
/// spawners that run the real job and feed scripted outcomes.
type RemarkSpawner = dyn Fn(
        &Arc<Mutex<Option<OwnedFd>>>,
        &BTreeSet<MountIdentity>,
        &mut Option<Receiver<MarkPassOutcome>>,
        BoxedRemarkJob,
    ) -> bool
    + Send;

/// The production spawner: the real detached helper behind the
/// injected-spawner seam.
fn production_remark_spawner(
    shared: &Arc<Mutex<Option<OwnedFd>>>,
    previous: &BTreeSet<MountIdentity>,
    pending: &mut Option<Receiver<MarkPassOutcome>>,
    job: BoxedRemarkJob,
) -> bool {
    spawn_remark_pass(shared, previous, pending, job)
}

/// Knobs the drain loop takes from its caller: the re-mark spawner,
/// the mount-table path each periodic pass reads, the re-mark period,
/// and the event-poll timeout. Production injects
/// [`production_drain_deps`]; the unprivileged drain twins inject a
/// scripted spawner, a fixture table, and short cadences, and drive
/// the real [`drain_loop`].
struct DrainDeps {
    spawner: Box<RemarkSpawner>,
    mountinfo: std::path::PathBuf,
    remark_period: std::time::Duration,
    poll_timeout_ms: i32,
}

/// The production drain knobs: the real detached spawner, the live
/// mount table, a re-mark period every 30 s, 200 ms event polls.
fn production_drain_deps() -> DrainDeps {
    DrainDeps {
        spawner: Box::new(production_remark_spawner),
        mountinfo: std::path::PathBuf::from("/proc/self/mountinfo"),
        remark_period: std::time::Duration::from_secs(30),
        poll_timeout_ms: 200,
    }
}

/// Reads the `Pid:` of a pidfd from its fdinfo: the pid belongs to the
/// pinned task, so it cannot name a reused process. A dead task reads
/// `Pid: -1`, which fails the `u32` parse and yields `None`: callers
/// must treat that as "loader already gone", never as a skip.
fn pid_of_pidfd(pidfd: BorrowedFd<'_>) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Pid:") {
            return value.trim().parse().ok();
        }
    }
    None
}

/// The tally pid for one event: the reuse-immune pidfd pid when the
/// loader is still alive, else the metadata pid the kernel captured at
/// event time. The metadata fallback is lower-bound-correct for counts
/// (a dead pid is still a real missed run; reuse can only merge two
/// runs into one tally entry) but must never name an executable.
fn tally_pid(event: &ParsedFanotifyEvent, pidfd: Option<&OwnedFd>) -> Option<u32> {
    if let Some(pid) = pidfd.map(|fd| fd.as_fd()).and_then(pid_of_pidfd) {
        return Some(pid);
    }
    u32::try_from(event.pid).ok().filter(|pid| *pid > 0)
}

/// Captures the loading process's mount pin from the event pidfd: the
/// reuse-immune pid plus its start time and mount namespace, bracketed
/// by pidfd liveness exactly like [`loader_exe_for_pidfd`], so a
/// recycled pid is never pinned. `None` when the loader is already
/// gone or any proof read fails — the candidate then proves through
/// the observer table only, and a foreign mount refuses with the
/// named gap instead of healing through an unproven table.
fn capture_loader_mount_pin(pidfd: BorrowedFd<'_>) -> Option<LoaderPid> {
    if pidfd_exited(pidfd) {
        return None;
    }
    let pid = pid_of_pidfd(pidfd)?;
    let start_time = crate::process::process_start_time(pid).ok()?;
    let mount_namespace = crate::process::mount_namespace_id(pid).ok()?;
    if pidfd_exited(pidfd) || pid_of_pidfd(pidfd) != Some(pid) {
        return None;
    }
    Some(LoaderPid::new(pid, start_time, mount_namespace))
}

/// Shutdown coordination between the learner handle and the drain
/// thread: `shutdown` stops the loop, `lost_tail` records an
/// unsent/unread tail so the engine files loss loudly instead of
/// dropping it silently at the boundary, and `stop` records when the
/// stop landed so the tail deadline is anchored to the stop — not to
/// whenever the drain notices it — and always fits inside the join
/// bound. The `loss_*` counters attribute every learning loss to its
/// source for the `-v` telemetry line: counts only, never paths, pids
/// or file bytes. `other` covers the residual sources — parse errors,
/// `FIONREAD` failures, drain exits after failed sends or poll errors,
/// drain panics, and engine disconnects — so the next
/// `learned_event_loss` can be traced. `final_stats` carries the
/// drain's last counters to the join for the final telemetry line (the
/// drain stores at every tick and at exit; the join prints after
/// reaping, so post-drain bumps appear). `unexpected_exit_filed` makes
/// the panic/disconnect `other` bump once-only: both the join and the
/// engine observe the same death, but the telemetry counts it once.
#[derive(Debug, Default)]
struct LearnShutdownState {
    shutdown: AtomicBool,
    lost_tail: AtomicBool,
    stop: std::sync::Mutex<Option<std::time::Instant>>,
    loss_shed: std::sync::atomic::AtomicU64,
    loss_tail_deadline: std::sync::atomic::AtomicU64,
    loss_read_error: std::sync::atomic::AtomicU64,
    loss_send_deadline: std::sync::atomic::AtomicU64,
    loss_join_timeout: std::sync::atomic::AtomicU64,
    loss_other: std::sync::atomic::AtomicU64,
    final_stats: std::sync::Mutex<DrainStats>,
    unexpected_exit_filed: AtomicBool,
}

impl LearnShutdownState {
    /// Attributes one unexpected drain death (panic or disconnect) to
    /// `other`, once per learner: the join and the engine both observe
    /// the same death, but only the first files it.
    fn note_unexpected_exit_once(&self) {
        if !self.unexpected_exit_filed.swap(true, Ordering::AcqRel) {
            self.loss_other.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Sends one message, waiting past a full channel in 1 ms steps so a
/// shutdown (or a dropped receiver) always breaks the wait within the
/// tail bound: a blocking send here could wedge the engine's drop on a
/// full channel. Returns false when the drain must exit; a message
/// still unsent at the bound marks the lost tail.
fn send_learn(tx: &SyncSender<LearnMsg>, state: &Arc<LearnShutdownState>, msg: LearnMsg) -> bool {
    send_learn_in(tx, state, msg, SendWindow::Live)
}

/// When a send may still wait for channel room: during the capture
/// until shutdown, during the end-of-capture tail drain until its
/// deadline (the engine pumps the channel while it waits for the join).
#[derive(Clone, Copy)]
enum SendWindow {
    Live,
    Final(std::time::Instant),
}

fn send_learn_in(
    tx: &SyncSender<LearnMsg>,
    state: &Arc<LearnShutdownState>,
    mut msg: LearnMsg,
    mut window: SendWindow,
) -> bool {
    loop {
        // A live send caught by the stop keeps its message: the engine
        // pumps the channel while it waits for the join, so the send
        // gets the tail drain's bound — anchored to the stop, like the
        // tail itself — instead of dropping at once.
        if matches!(window, SendWindow::Live) && state.shutdown.load(Ordering::Acquire) {
            window = SendWindow::Final(tail_deadline_from(state));
        }
        let closed = match window {
            SendWindow::Live => false,
            SendWindow::Final(deadline) => std::time::Instant::now() >= deadline,
        };
        if closed {
            state.lost_tail.store(true, Ordering::Release);
            state.loss_send_deadline.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                msg = returned;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return false,
        }
    }
}

/// How long the end-of-capture tail drain may run: it must finish
/// inside the engine's join bound, so a tail it cannot finish is
/// reported as lost before the join gives up on the thread.
const FINAL_DRAIN_BOUND: std::time::Duration = std::time::Duration::from_millis(750);

/// The end-of-capture tail deadline: the recorded stop instant plus
/// the final drain bound, so the tail fits inside the engine's join
/// bound however late the drain notices the stop. Falls back to now
/// plus the bound when no stop was recorded (a bare tail drain in
/// tests) or the lock is poisoned.
fn tail_deadline_from(state: &LearnShutdownState) -> std::time::Instant {
    let stop = state.stop.lock().ok().and_then(|guard| *guard);
    stop.map(|at| at + FINAL_DRAIN_BOUND)
        .unwrap_or_else(|| std::time::Instant::now() + FINAL_DRAIN_BOUND)
}

/// Drain counters for the periodic `-v` telemetry line: counts only,
/// never paths, pids or file bytes.
#[derive(Default, Clone, Copy, Debug)]
struct DrainStats {
    events: u64,
    checked: u64,
    proved: u64,
    sent_candidates: u64,
    sent_loads: u64,
    overflows: u64,
    unreadable: u64,
    doubted: u64,
    doubted_hits: u64,
    /// Every open's proof spend, charged by [`p11scope_manifest::elf::ProofMeter::run`] on
    /// each outcome and printed with the telemetry. Each open's own
    /// meter bounds its proof; the drain has no pass budget to stop.
    proof: p11scope_manifest::elf::ProofSpend,
}

/// The drain's per-event state: the decision cache, the counters and
/// the channel to the engine.
struct DrainCtx<'a> {
    group: std::os::unix::io::RawFd,
    tx: &'a SyncSender<LearnMsg>,
    state: &'a Arc<LearnShutdownState>,
    self_pid: u32,
    /// This kernel's `FIONREAD` bytes per event, measured once in
    /// `start()`: the tail and the shed owe `snapshot / unit` events.
    /// 24 before upstream `68615158c12d`, 32 after.
    fionread_unit: usize,
    /// Whether the unit above was exactly measured (`true`) or fell back
    /// to the header (`false`): with an exact unit the snapshot divides
    /// evenly, so leftover owed with an empty queue is a lease-blocked
    /// head, not over-count.
    fionread_exact: bool,
    cache: LearnCache,
    stats: DrainStats,
    /// Inode ignore marks placed so far (bounded by
    /// `LEARN_IGNORE_MARK_CAP`).
    ignore_marks: usize,
    /// Generations already ignore-marked since the last flush: each is
    /// marked at most once per flush period, so the counter above
    /// counts live marks, not mark calls.
    marked_this_period: HashSet<FileGeneration>,
}

/// Bound on the kernel-side ignore marks the drain places on files it
/// proved negative: the marks count against the user's fanotify mark
/// limit, which other root watchers share. Past the cap repeat opens
/// are still decided through the user-space cache, only without the
/// kernel filter.
const LEARN_IGNORE_MARK_CAP: usize = 16384;

/// Asks the kernel to stop queueing opens of one file the drain proved
/// is not a provider: an inode ignore mark (`FAN_MARK_IGNORED_MASK`)
/// suppresses the filesystem mark's `FAN_OPEN` for exactly that inode.
/// Without `FAN_MARK_IGNORED_SURV_MODIFY` the kernel clears the ignore
/// on the file's next modification, so rewritten bytes are re-proved on
/// their next open. The mark is evictable (`FAN_MARK_EVICTABLE`): it
/// never pins the inode, and an evicted inode simply reports its next
/// open again. Repeat opens of the same files dominate a busy
/// host's open traffic (shared libraries of every exec, build inputs,
/// mail and package stores); filtering them in the kernel is what keeps
/// the finite queue from overflowing under ordinary churn. Best effort:
/// a refused mark (mark limit, permission) leaves the user-space cache
/// deciding repeat opens as before.
fn ignore_negative_inode(group: std::os::unix::io::RawFd, file: &std::fs::File) -> bool {
    // SAFETY: libc call; the group and the held event fd are valid,
    // and a NULL pathname marks the held fd's inode.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_ADD | libc::FAN_MARK_IGNORED_MASK | libc::FAN_MARK_EVICTABLE,
            libc::FAN_OPEN,
            file.as_raw_fd(),
            std::ptr::null(),
        )
    };
    rc == 0
}

/// Removes one file's inode ignore mark again: the undo for a mark
/// that raced a writer between the proof reads and the mark syscall.
/// Best effort: a refused removal still leaves the periodic flush to
/// clear it within one re-mark period.
fn remove_ignore_mark(group: std::os::unix::io::RawFd, file: &std::fs::File) -> bool {
    // SAFETY: libc call; the group and the held event fd are valid,
    // and a NULL pathname addresses the held fd's inode.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_REMOVE | libc::FAN_MARK_IGNORED_MASK,
            libc::FAN_OPEN,
            file.as_raw_fd(),
            std::ptr::null(),
        )
    };
    rc == 0
}

/// What placing one ignore mark did: `Marked` means a mark is newly in
/// place for an unchanged file, `Refused` that the kernel took none
/// (mark limit, permission, or the cap — the user-space cache still
/// decides), and `Changed` that the file moved under the proof so its
/// mark was removed again and nothing may be cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IgnoreMarkOutcome {
    Marked,
    Refused,
    Changed,
}

/// Removes every filesystem mark of the group (inode ignore marks
/// stay): flushing filesystem marks needs `CAP_SYS_ADMIN`, so it runs
/// only where the startup grant is still held — the arming-timeout
/// cleanup below. Best effort.
fn flush_filesystem_marks(group: std::os::unix::io::RawFd) -> bool {
    // SAFETY: libc call on the live group; flush takes no path.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_FLUSH | libc::FAN_MARK_FILESYSTEM,
            0,
            libc::AT_FDCWD,
            std::ptr::null(),
        )
    };
    rc == 0
}

/// Clears the period ignore-mark state after the periodic flush —
/// but only when the flush succeeded. A failed flush leaves the marks
/// installed, so the counter and the per-period set stay: the cap
/// keeps bounding new marks instead of undercounting past it.
fn reset_marks_after_flush(ctx: &mut DrainCtx<'_>, flushed: bool) {
    if flushed {
        ctx.ignore_marks = 0;
        ctx.marked_this_period.clear();
    }
}

/// Removes every inode ignore mark of the group (the filesystem marks
/// stay): `FAN_MARK_FLUSH` of inode marks needs no capability, so it
/// works after the post-setup shed. Best effort.
fn flush_ignore_marks(group: std::os::unix::io::RawFd) -> bool {
    // SAFETY: libc call on the live group; flush takes no path.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_FLUSH,
            0,
            libc::AT_FDCWD,
            std::ptr::null(),
        )
    };
    rc == 0
}

impl DrainCtx<'_> {
    /// Records a certain negative: cached in user space, and filtered
    /// in the kernel while the ignore-mark budget lasts. A file that
    /// moved under its proof is neither cached nor left marked: its
    /// next open re-proves the new content, and the churn strikes
    /// toward the torn-read gap like every other unsettled path.
    fn note_negative(
        &mut self,
        generation: FileGeneration,
        outcome: IgnoreMarkOutcome,
        window: SendWindow,
    ) {
        match outcome {
            IgnoreMarkOutcome::Marked | IgnoreMarkOutcome::Refused => {
                self.cache.note_decided(generation, false);
            }
            IgnoreMarkOutcome::Changed => self.note_unsettled(generation, window),
        }
    }

    /// Records a proof the file moved under: no verdict from torn
    /// bytes is acted on or cached, and the next open retries. At
    /// [`LEARN_UNSETTLED_STRIKES`] the churn files its one torn-read
    /// gap for the episode — a proof that stays unstable surfaces
    /// instead of retrying silently for the whole capture. The send
    /// is best-effort like the settled park.
    fn note_unsettled(&mut self, generation: FileGeneration, window: SendWindow) {
        self.stats.unreadable = self.stats.unreadable.saturating_add(1);
        if self.cache.strike_unstable((generation.0, generation.1)) {
            self.send(
                LearnMsg::ProofGap {
                    reason: p11scope_manifest::identity::ProofGapReason::Refused,
                },
                window,
            );
        }
    }

    /// Places the kernel ignore mark for one proved-negative
    /// generation, at most once per flush period. After marking, the
    /// file's size and ctime are re-checked: a writer between the
    /// proof reads and the mark would otherwise leave the new content
    /// suppressed, so a changed file has its mark removed again and
    /// reports `Changed` (the caller must not cache it).
    fn mark_ignored_for(
        &mut self,
        generation: FileGeneration,
        file: &std::fs::File,
    ) -> IgnoreMarkOutcome {
        if self.ignore_marks >= LEARN_IGNORE_MARK_CAP {
            return IgnoreMarkOutcome::Refused;
        }
        if !self.marked_this_period.insert(generation) {
            return IgnoreMarkOutcome::Refused;
        }
        if !ignore_negative_inode(self.group, file) {
            self.marked_this_period.remove(&generation);
            return IgnoreMarkOutcome::Refused;
        }
        let unchanged = match file_generation(file) {
            Ok(fresh) => {
                fresh.2 == generation.2 && fresh.3 == generation.3 && fresh.4 == generation.4
            }
            Err(_) => false,
        };
        if !unchanged {
            remove_ignore_mark(self.group, file);
            self.marked_this_period.remove(&generation);
            return IgnoreMarkOutcome::Changed;
        }
        self.ignore_marks += 1;
        IgnoreMarkOutcome::Marked
    }

    /// Decides every event in one read buffer. Returns whether the
    /// drain continues, and how many records were parsed: the tail
    /// owes `snapshot / unit` events and subtracts one per parsed
    /// record, so the count — not the bytes — drives it. A send
    /// failure (`false`) leaves the unread rest closed with the loss
    /// already marked; an unparseable record closes the tail's fds,
    /// marks the lost tail, and still continues (`true`).
    fn process_read(&mut self, buf: &[u8], window: SendWindow) -> (bool, usize) {
        let len = buf.len();
        let mut offset = 0usize;
        let mut parsed = 0usize;
        while offset < len {
            let event = match parse_fanotify_event(&buf[offset..len]) {
                Ok(event) => event,
                Err(_) => {
                    // Unparseable tail: best-effort close of the fds
                    // its length fields still describe, then stop.
                    close_unread_tail(buf, offset, len);
                    self.state.lost_tail.store(true, Ordering::Release);
                    self.state.loss_other.fetch_add(1, Ordering::Relaxed);
                    return (true, parsed);
                }
            };
            offset += event.total_len;
            parsed += 1;
            if !self.process_event(event, window) {
                close_unread_tail(buf, offset, len);
                return (false, parsed);
            }
        }
        (true, parsed)
    }

    fn send(&self, msg: LearnMsg, window: SendWindow) -> bool {
        send_learn_in(self.tx, self.state, msg, window)
    }

    /// Files one group read error with the shared live/tail meaning:
    /// the failed read's head event is unproven, so it is counted in
    /// telemetry (`unreadable` plus the read-error loss counter) and in
    /// the report (`lost_tail`), then the drain continues — a lone
    /// error never abandons the queue. The 1 ms pacing keeps a
    /// persistently failing fd from hot-spinning the drain.
    fn note_read_error(&mut self) {
        self.stats.unreadable = self.stats.unreadable.saturating_add(1);
        self.state.loss_read_error.fetch_add(1, Ordering::Relaxed);
        self.state.lost_tail.store(true, Ordering::Release);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }

    /// Counts one device-node miss (`EBUSY`/`ENXIO`/`ENODEV`) as
    /// unreadable without filing it: the head event named a file the
    /// observer could never open (a single-open device held by its
    /// owner, a vanished node), not a lost learning event. No pacing:
    /// each miss consumes a head, so it cannot spin, and a 1 ms sleep
    /// per miss would turn a burst of device events into a tail-deadline
    /// loss.
    fn note_unreadable_without_filing(&mut self) {
        self.stats.unreadable = self.stats.unreadable.saturating_add(1);
    }

    fn process_event(&mut self, event: ParsedFanotifyEvent, window: SendWindow) -> bool {
        self.process_event_inner(event, window, None)
    }

    /// Test seam: `proved_hook` runs after the proof, before the
    /// positive generation bracket — the deterministic mid-proof race
    /// a live writer wins only by timing.
    #[cfg(test)]
    fn process_event_with_proved_hook(
        &mut self,
        event: ParsedFanotifyEvent,
        window: SendWindow,
        proved_hook: &mut dyn FnMut(&std::fs::File),
    ) -> bool {
        self.process_event_inner(event, window, Some(proved_hook))
    }

    fn process_event_inner(
        &mut self,
        event: ParsedFanotifyEvent,
        window: SendWindow,
        proved_hook: Option<&mut dyn FnMut(&std::fs::File)>,
    ) -> bool {
        self.stats.events = self.stats.events.saturating_add(1);
        // Take ownership of the pidfd first: every path below closes.
        // SAFETY: the kernel sent an owned pidfd; negatives are not fds.
        let pidfd = match event.pidfd {
            Some(fd) if fd >= 0 => {
                set_cloexec(fd);
                Some(unsafe { OwnedFd::from_raw_fd(fd) })
            }
            _ => None,
        };
        if event.overflow {
            // Marks survive a queue overflow, so no re-mark here: the
            // periodic pass covers new mounts, and re-opening every
            // mount per overflow record would slow the drain exactly
            // when it is already behind.
            self.stats.overflows = self.stats.overflows.saturating_add(1);
            return self.send(LearnMsg::QueueOverflow, window);
        }
        if event.fd < 0 {
            return true;
        }
        set_cloexec(event.fd);
        // SAFETY: the kernel sent an owned event fd.
        let file = unsafe { std::fs::File::from_raw_fd(event.fd) };
        if event.pid as u32 == self.self_pid {
            return true;
        }
        let generation = match file_generation(&file) {
            Ok(generation) => generation,
            Err(_) => return true,
        };
        if !self.cache.needs_check(generation) {
            if self.cache.decided_provider(generation) != Some(true) {
                // A known negative that still reports opens (its mark was
                // flushed, refused or evicted): mark it again, at most
                // once per flush period.
                let _ = self.mark_ignored_for(generation, &file);
                return true;
            }
            // A later open of a sent file: tally the load. The pid
            // falls back to the metadata capture when the loader is
            // already gone (lower-bound-correct for counts).
            let Some(pid) = tally_pid(&event, pidfd.as_ref()) else {
                return true;
            };
            let (dev, ino) = (generation.0, generation.1);
            if !self.send(LearnMsg::Load { dev, ino, pid }, window) {
                return false;
            }
            self.stats.sent_loads = self.stats.sent_loads.saturating_add(1);
            return true;
        }
        // A parked stable doubt: the same bytes doubted before, so
        // skip the re-read without suppressing anything — a new
        // generation still proves.
        if self.cache.doubted_reason(generation).is_some() {
            self.stats.doubted_hits = self.stats.doubted_hits.saturating_add(1);
            return true;
        }
        self.stats.checked = self.stats.checked.saturating_add(1);
        // The loader is named inside the proof, after the cheap byte
        // tests admitted the file and before the full parse, bracketed
        // by pidfd liveness.
        let naming = || match pidfd.as_ref() {
            Some(pidfd) => loader_exe_for_pidfd(pidfd.as_fd()),
            None => (None, Some(LOADER_EXE_UNREADABLE_REASON)),
        };
        let (proved, _) = p11scope_manifest::elf::ProofMeter::run(&mut self.stats.proof, |m| {
            prove_with_loader(&file, naming, m)
        });
        if let Some(hook) = proved_hook {
            hook(&file);
        }
        let (loader_exe, loader_unknown_reason) = match proved {
            Ok(Some(loader)) => loader,
            Ok(None) => {
                let outcome = self.mark_ignored_for(generation, &file);
                self.note_negative(generation, outcome, window);
                return true;
            }
            Err(reason) => {
                // Unprovable: park the doubt when the file sat still
                // under its proof (the same bytes would doubt again),
                // else retry on the next open like a transient stall.
                let settled = file_generation(&file)
                    .map(|fresh| generation_unchanged(generation, fresh))
                    .unwrap_or(false);
                if settled {
                    // The park files the capture-visible gap, once
                    // per generation; the send is best-effort (a
                    // disconnected engine is ending the capture
                    // anyway, and telemetry keeps the count).
                    let gap = p11scope_manifest::identity::proof_gap_reason(&reason);
                    self.cache.note_doubted(generation, &reason);
                    self.stats.doubted = self.stats.doubted.saturating_add(1);
                    self.send(LearnMsg::ProofGap { reason: gap }, window);
                } else {
                    self.note_unsettled(generation, window);
                }
                return true;
            }
        };
        // The positive generation bracket: the negative arm rechecks
        // in `mark_ignored_for` and the doubt arm parks only settled
        // generations — a positive proved from bytes the file no
        // longer holds sends and caches nothing, and retries on the
        // next open like a transient stall.
        let settled = file_generation(&file)
            .map(|fresh| generation_unchanged(generation, fresh))
            .unwrap_or(false);
        if !settled {
            self.note_unsettled(generation, window);
            return true;
        }
        self.stats.proved = self.stats.proved.saturating_add(1);
        // Provider-positive: tally this first run and send Load ahead
        // of the candidate so the staged note counts it.
        let tally = tally_pid(&event, pidfd.as_ref());
        let Some(display_path) = display_path_for(&file) else {
            // Not cached: a later open retries instead of losing
            // this proved provider for the whole capture.
            self.stats.unreadable = self.stats.unreadable.saturating_add(1);
            return true;
        };
        let (dev, ino) = (generation.0, generation.1);
        if let Some(pid) = tally {
            if !self.send(LearnMsg::Load { dev, ino, pid }, window) {
                return false;
            }
            self.stats.sent_loads = self.stats.sent_loads.saturating_add(1);
        }
        let candidate = LearnedCandidate {
            file,
            dev,
            ino,
            display_path,
            loader_exe,
            loader_unknown_reason,
            loader_pid: pidfd
                .as_ref()
                .and_then(|pidfd| capture_loader_mount_pin(pidfd.as_fd())),
            run_learned: false,
            proving_retained: false,
        };
        if !self.send(LearnMsg::Candidate(candidate), window) {
            return false;
        }
        // Only a sent candidate settles the generation: caching a
        // positive before the send would lose the file silently
        // if the send (or the display read above) failed.
        self.cache.note_decided(generation, true);
        self.stats.sent_candidates = self.stats.sent_candidates.saturating_add(1);
        true
    }
}

/// What the kernel reports for the events queued on the group right
/// now: `FIONREAD` sums the queued records — but the unit differs by
/// kernel. Before upstream `68615158c12d` ("fanotify: report full event
/// length for FIONREAD", mainline v7.3, backported to 6.6.157+,
/// 6.12.110+, 6.18.52+ and 7.2.6+) it counts only the 24-byte event
/// header per event; after it the full event, 32 bytes with the pidfd
/// info record. Callers divide by the measured unit
/// (`measure_fionread_unit`) to count events. `None` when the kernel
/// cannot say.
fn queued_event_bytes(raw: std::os::unix::io::RawFd) -> Option<usize> {
    let mut queued: libc::c_int = 0;
    // SAFETY: FIONREAD on a valid fd writes one int.
    let rc = unsafe { libc::ioctl(raw, libc::FIONREAD, &mut queued as *mut libc::c_int) };
    if rc != 0 {
        return None;
    }
    usize::try_from(queued).ok()
}

/// Measures this kernel's `FIONREAD` unit for the learning group: how
/// many bytes one queued event reports. Before upstream `68615158c12d`
/// ("fanotify: report full event length for FIONREAD", mainline v7.3,
/// backported to 6.6.157+, 6.12.110+, 6.18.52+ and 7.2.6+) the kernel
/// counts only the 24-byte event header; after it the full event, 32
/// bytes with the pidfd info record. Runs in `start()` before the
/// filesystem marks, while a private probe inode is the only marked
/// object: one open queues exactly one event, so the snapshot is the
/// unit. Never fails `start()`: any measurement doubt falls back to
/// the 24-byte header, the smaller unit, which only ever over-counts
/// the owed events — and over-draining ends at `EAGAIN` instead of
/// abandoning a tail. Returns the unit and whether it was exactly
/// measured (`true`) or fell back (`false`): with an exact unit the
/// snapshot divides evenly, so leftover owed with an empty queue is a
/// lease-blocked head, not over-count.
fn measure_fionread_unit(group: &OwnedFd) -> (usize, bool) {
    // A probe file nobody else opens: created unmarked (so no event),
    // unlinked at once (no pathname left to swap for a FIFO or to go
    // stale on SIGKILL), inode-marked, opened once through
    // `/proc/self/fd` (exactly one event), drained, unmarked.
    // `tempfile` is a dev-dependency, so plain stdio it is.
    static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut probe = None;
    for _ in 0..8 {
        let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!("p11scope-learn-probe-{}-{id}", std::process::id()));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                probe = Some((file, path));
                break;
            }
            Err(_) => continue,
        }
    }
    let Some((probe, path)) = probe else {
        return (FANOTIFY_META_LEN, false);
    };
    // Unlink while open: the inode stays alive behind the fd for the
    // mark and the fd reopen below, but no pathname remains. Unlinked
    // once, with no guard: a second unlink could delete a file someone
    // else created at that name since.
    let _ = std::fs::remove_file(&path);
    // SAFETY: libc call; the group and probe descriptors are valid, and
    // a NULL pathname marks the probe's inode (the default mark type).
    let marked = 0
        == unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD,
                libc::FAN_OPEN,
                probe.as_raw_fd(),
                std::ptr::null(),
            )
        };
    if !marked {
        return (FANOTIFY_META_LEN, false);
    }
    // Reopen through the fd, never the pathname: a pathname reopen in a
    // caller-owned TMPDIR could be swapped for a FIFO (blocking `start`)
    // or hang on a hung mount. `O_NONBLOCK` is defense in depth (a
    // regular file ignores it).
    let proc_fd = format!("/proc/self/fd/{}", probe.as_raw_fd());
    let _opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&proc_fd)
        .ok();
    let snapshot = queued_event_bytes(group.as_raw_fd());
    let mut buf = [0u8; 4096];
    // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
    let got = unsafe {
        libc::read(
            group.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if got > 0 {
        close_unread_tail(&buf, 0, got as usize);
    }
    // SAFETY: as above; removes the probe mark again. Best effort: the
    // probe file is deleted either way, so a stuck mark watches nothing.
    unsafe {
        libc::fanotify_mark(
            group.as_raw_fd(),
            libc::FAN_MARK_REMOVE,
            libc::FAN_OPEN,
            probe.as_raw_fd(),
            std::ptr::null(),
        );
    }
    fionread_unit_from_probe(snapshot, got, &buf)
}

/// Decides the `FIONREAD` unit from one probe round: the snapshot is
/// accepted only when the drain read back exactly one record and the
/// snapshot is exactly the 24-byte header or exactly the read size
/// (24-in-32 on an old kernel, 32-in-32 on a new one). Anything else —
/// no snapshot, no record, several records, a near-miss or oversized
/// snapshot — falls back to the 24-byte header (over-counts, safe).
/// Returns the unit and whether it was exactly measured (`true`) or
/// fell back (`false`).
fn fionread_unit_from_probe(
    snapshot: Option<usize>,
    got: libc::ssize_t,
    buf: &[u8],
) -> (usize, bool) {
    let Ok(got) = usize::try_from(got) else {
        return (FANOTIFY_META_LEN, false);
    };
    let Some(snapshot) = snapshot else {
        return (FANOTIFY_META_LEN, false);
    };
    if snapshot != FANOTIFY_META_LEN && snapshot != got {
        return (FANOTIFY_META_LEN, false);
    }
    if buf.len() < got {
        return (FANOTIFY_META_LEN, false);
    }
    if count_parsed_records(&buf[..got]) != 1 {
        return (FANOTIFY_META_LEN, false);
    }
    (snapshot, true)
}

/// One meaning for group reads in the live loop and the tail: data to
/// decide, an empty queue (`EAGAIN`, or a zero read, which a fanotify
/// group never returns), an interrupted call to retry at once, a
/// device-node read that found no openable file (`EBUSY`/`ENXIO`/`ENODEV`
/// from a single-open or vanished device — counted as unreadable, never
/// filed), or a failed read whose head event is unproven — counted and
/// filed (see `note_read_error`), then the drain continues with the rest
/// of the queue instead of abandoning it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupReadOutcome {
    Data(usize),
    Empty,
    Interrupted,
    Unreadable,
    Failed,
}

fn classify_group_read(got: libc::ssize_t) -> GroupReadOutcome {
    if got > 0 {
        return GroupReadOutcome::Data(got as usize);
    }
    if got == 0 {
        return GroupReadOutcome::Empty;
    }
    // Raw errnos, not `ErrorKind`: several distinct fanotify failures
    // share one kind (`EBUSY` and `EACCES` are both `Other`/`PermissionDenied`
    // on some mappings), but only device-node misses are unreadable without
    // filing. `EWOULDBLOCK` equals `EAGAIN` on Linux, so one arm covers the
    // empty queue; a conflicting lease can also surface here (see the tail's
    // `Empty`-with-owed re-check).
    match std::io::Error::last_os_error().raw_os_error() {
        Some(errno) if errno == libc::EINTR => GroupReadOutcome::Interrupted,
        Some(errno) if errno == libc::EAGAIN => GroupReadOutcome::Empty,
        Some(errno) if errno == libc::EBUSY || errno == libc::ENXIO || errno == libc::ENODEV => {
            GroupReadOutcome::Unreadable
        }
        _ => GroupReadOutcome::Failed,
    }
}

/// User-space bound on the unlimited kernel queue: queued events past
/// `cap_bytes` of records (about 262,000 events at 32 `FIONREAD` bytes
/// per event, about 349,000 at 24 — the unit differs by kernel, see
/// `measure_fionread_unit` — a few tens of MiB of kernel memory either
/// way) are shed. 16 times the default finite queue, so only a drain
/// that truly cannot keep up reaches it.
const LEARN_BACKLOG_CAP_BYTES: usize = 8 << 20;

/// Sheds a backlog past `cap_bytes` (production passes
/// `LEARN_BACKLOG_CAP_BYTES`): reads and closes queued events undecided
/// down to half of `cap_bytes` and files the named overflow once for
/// the episode — the finite-queue overflow, at a bound the drain
/// chooses. Counts events, not bytes: the shed owes `snapshot / unit`
/// events minus one per parsed record, so a 24-byte-unit kernel sheds
/// the same backlog as a 32-byte one. Returns false when the overflow
/// could not be sent (the drain must exit).
fn shed_backlog_past_cap(
    raw: std::os::unix::io::RawFd,
    ctx: &mut DrainCtx<'_>,
    buf: &mut [u8],
    cap_bytes: usize,
) -> bool {
    let Some(queued) = queued_event_bytes(raw) else {
        return true;
    };
    if queued <= cap_bytes {
        return true;
    }
    let unit = ctx.fionread_unit.max(1);
    let mut owed = queued.div_ceil(unit).saturating_sub(cap_bytes / unit / 2);
    let mut consecutive_errors = 0usize;
    while owed > 0 {
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        let read = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if read < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(errno) if errno == libc::EINTR => continue,
                Some(errno) if errno == libc::EAGAIN => break,
                _ => {
                    // A failed head was consumed: account it and continue
                    // past it instead of pinning the rest behind it,
                    // bounded so a persistently failing fd ends the shed.
                    owed = owed.saturating_sub(1);
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors > 1024 {
                        break;
                    }
                    continue;
                }
            }
        }
        consecutive_errors = 0;
        if read == 0 {
            break;
        }
        let read = read as usize;
        close_unread_tail(buf, 0, read);
        let shed = count_parsed_records(&buf[..read]);
        if shed == 0 {
            // Unaccountable bytes (no parseable record): stop instead
            // of spinning without progress — the backlog is still past
            // the cap, so the next check re-sheds.
            break;
        }
        owed = owed.saturating_sub(shed);
    }
    ctx.stats.overflows = ctx.stats.overflows.saturating_add(1);
    ctx.state.loss_shed.fetch_add(1, Ordering::Relaxed);
    ctx.send(LearnMsg::QueueOverflow, SendWindow::Live)
}

/// The end-of-capture tail: every event queued when the stop landed
/// happened inside the capture, so it is drained and decided like any
/// other — a busy host never has an empty queue at the stop, and
/// counting that queue as lost would file a learned-loss gap on every
/// busy desktop. Events queued after the snapshot are opens after the
/// capture ended (post-scope, like the engine's own end flush).
/// Returns true when the tail was fully decided; false (and the lost
/// tail marked) when it could not be within the bound.
fn drain_final_tail(raw: std::os::unix::io::RawFd, ctx: &mut DrainCtx<'_>, buf: &mut [u8]) -> bool {
    drain_final_tail_with(raw, ctx, buf, |fd, buf| {
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
    })
}

/// The tail drain with an injectable read: production passes the
/// blocking-safe `read(2)` above, tests simulate read errors without
/// a group. A read error is counted and filed (`note_read_error`)
/// and the tail continues with the rest of the snapshot instead of
/// abandoning the whole tail as lost.
fn drain_final_tail_with(
    raw: std::os::unix::io::RawFd,
    ctx: &mut DrainCtx<'_>,
    buf: &mut [u8],
    mut read: impl FnMut(std::os::unix::io::RawFd, &mut [u8]) -> libc::ssize_t,
) -> bool {
    let deadline = tail_deadline_from(ctx.state);
    let window = SendWindow::Final(deadline);
    let Some(snapshot) = queued_event_bytes(raw) else {
        ctx.state.loss_other.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    // Events, not bytes: on a 24-byte-unit kernel a byte count stops
    // after 75% of the snapshot (each record reads back 32 bytes),
    // silently dropping the rest — so the tail owes `snapshot / unit`
    // events minus one per parsed record. The ceiling over-counts by
    // less than one event, which ends at `EAGAIN` instead of
    // abandoning a tail.
    let mut owed = snapshot.div_ceil(ctx.fionread_unit.max(1));
    while owed > 0 {
        if std::time::Instant::now() >= deadline {
            ctx.state.loss_tail_deadline.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let got = read(raw, buf);
        match classify_group_read(got) {
            GroupReadOutcome::Data(got) => {
                let (cont, decided) = ctx.process_read(&buf[..got], window);
                owed = owed.saturating_sub(decided);
                if !cont {
                    return false;
                }
            }
            GroupReadOutcome::Empty => {
                // Owed events remain but the read says empty: the empty
                // could be a conflicting-lease `EWOULDBLOCK` (the same
                // errno as `EAGAIN`) that consumed the head with more
                // queued behind it. Re-check the queue: more bytes means
                // continue, and an unreadable queue gives up. An empty
                // queue with an exact unit means the tail events were
                // lease-blocked (the snapshot divides evenly, so leftover
                // owed is the consumed-head count): count them, decided.
                // An empty queue after a fallback is the ceiling over-count
                // (harmless, decided).
                match queued_event_bytes(raw) {
                    Some(0) => {
                        if ctx.fionread_exact {
                            ctx.stats.unreadable = ctx.stats.unreadable.saturating_add(owed as u64);
                        }
                        return true;
                    }
                    Some(_) => continue,
                    None => {
                        ctx.state.loss_other.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                }
            }
            GroupReadOutcome::Interrupted => continue,
            GroupReadOutcome::Unreadable => {
                // The head named an unopenable device node and was
                // consumed: account it without filing.
                owed = owed.saturating_sub(1);
                ctx.note_unreadable_without_filing();
                continue;
            }
            GroupReadOutcome::Failed => {
                // The head was consumed unproven: account it, file it,
                // and continue with the rest.
                owed = owed.saturating_sub(1);
                ctx.note_read_error();
                continue;
            }
        }
    }
    true
}

/// Starts one periodic re-mark pass on a helper thread and returns
/// at once — the drain never waits for it, not even bounded: a wait
/// here would eat the stop-tail budget before the drain sees the stop.
/// The helper holds no group fd of its own, only the shared slot,
/// which it locks solely around each `fanotify_mark`, so a helper hung
/// in a mount open pins nothing. `pending` carries the in-flight
/// pass's receiver across ticks. Returns false when no pass could start
/// (spawn failure) or when a pass is still pending from the previous
/// period — both leave coverage unproven, which files the
/// unavailable-learning gap at once. A pending pass starts nothing
/// (never stacks another thread), but the tick is a gap, not a silent
/// skip.
fn spawn_remark_pass(
    shared: &Arc<Mutex<Option<OwnedFd>>>,
    previous: &BTreeSet<MountIdentity>,
    pending: &mut Option<Receiver<MarkPassOutcome>>,
    mark: impl FnOnce(Arc<Mutex<Option<OwnedFd>>>, BTreeSet<MountIdentity>) -> MarkPassOutcome
    + Send
    + 'static,
) -> bool {
    if pending.is_some() {
        return false;
    }
    let helper_shared = Arc::clone(shared);
    let prev = previous.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let helper = std::thread::Builder::new()
        .name("p11scope-learn-remark".to_string())
        .spawn(move || {
            let _ = tx.send(mark(helper_shared, prev));
        });
    let helper = match helper {
        Ok(helper) => helper,
        Err(_) => return false,
    };
    // Dropping the handle detaches the helper; forgetting it would
    // leave the thread joinable (leaked) instead. Its receiver stays
    // pending so a later tick adopts its result.
    drop(helper);
    *pending = Some(rx);
    true
}

/// Adopts a landed re-mark result without blocking: `Some` when a pass
/// finished (adopt its coverage) or died (keep the previous set with
/// one uncovered — coverage unproven — and the rotation restarted),
/// `None` when a pass is still running or none is in flight. Called
/// every drain tick so a result lands promptly; only spawning waits
/// for the 30 s period.
fn adopt_remark_result(
    previous: &BTreeSet<MountIdentity>,
    pending: &mut Option<Receiver<MarkPassOutcome>>,
) -> Option<MarkPassOutcome> {
    let rx = pending.as_ref()?;
    match rx.try_recv() {
        Ok(result) => {
            *pending = None;
            Some(result)
        }
        Err(std::sync::mpsc::TryRecvError::Empty) => None,
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            *pending = None;
            Some(MarkPassOutcome {
                covered: previous.clone(),
                uncovered: 1,
                attempted: 0,
                spent: false,
                resume_after: None,
                table_gap: false,
            })
        }
    }
}

/// Prints the drain's `-v` telemetry line: progress counts plus the
/// per-source loss counters. Counts only, never paths, pids or bytes.
fn print_drain_telemetry(ctx: &DrainCtx<'_>, state: &LearnShutdownState) {
    let stats = &ctx.stats;
    eprintln!(
        "p11scope: file learning: {} events, {} checked, {} providers, {} staged, {} loads, {} overflows, {} unreadable, {} doubted, {} doubt_hits, shed {}, tail_deadline {}, read_error {}, send_deadline {}, join_timeout {}, other {}, proof_bytes {}, proof_steps {}",
        stats.events,
        stats.checked,
        stats.proved,
        stats.sent_candidates,
        stats.sent_loads,
        stats.overflows,
        stats.unreadable,
        stats.doubted,
        stats.doubted_hits,
        state.loss_shed.load(Ordering::Relaxed),
        state.loss_tail_deadline.load(Ordering::Relaxed),
        state.loss_read_error.load(Ordering::Relaxed),
        state.loss_send_deadline.load(Ordering::Relaxed),
        state.loss_join_timeout.load(Ordering::Relaxed),
        state.loss_other.load(Ordering::Relaxed),
        stats.proof.bytes,
        stats.proof.steps,
    );
}

/// Prints the final learner `-v` line after the join: the drain's last
/// stored counters plus the current loss totals, so post-drain bumps
/// (panic, join timeout) appear. A poisoned or missing store prints
/// zeros for progress (the loss counters are still live atomics).
fn print_final_telemetry(state: &LearnShutdownState) {
    let stats = state
        .final_stats
        .lock()
        .ok()
        .map(|guard| *guard)
        .unwrap_or_default();
    eprintln!(
        "p11scope: file learning: {} events, {} checked, {} providers, {} staged, {} loads, {} overflows, {} unreadable, {} doubted, {} doubt_hits, shed {}, tail_deadline {}, read_error {}, send_deadline {}, join_timeout {}, other {}, proof_bytes {}, proof_steps {}",
        stats.events,
        stats.checked,
        stats.proved,
        stats.sent_candidates,
        stats.sent_loads,
        stats.overflows,
        stats.unreadable,
        stats.doubted,
        stats.doubted_hits,
        state.loss_shed.load(Ordering::Relaxed),
        state.loss_tail_deadline.load(Ordering::Relaxed),
        state.loss_read_error.load(Ordering::Relaxed),
        state.loss_send_deadline.load(Ordering::Relaxed),
        state.loss_join_timeout.load(Ordering::Relaxed),
        state.loss_other.load(Ordering::Relaxed),
        stats.proof.bytes,
        stats.proof.steps,
    );
}

/// Stores the drain's counters for the join's final line: called at
/// every telemetry tick and at drain exit, so a drain that panics still
/// leaves its last tick behind. Poison is harmless (the store is
/// best-effort; the final line falls back to zeros).
fn store_final_stats(state: &LearnShutdownState, stats: &DrainStats) {
    if let Ok(mut guard) = state.final_stats.lock() {
        *guard = *stats;
    }
}

/// The drain: poll/read the group, decide each opened file at most once
/// per generation, hold provider fds, and forward candidates, load
/// tallies and overflow. Never blocks the engine; the engine never
/// blocks it past the bounded channel (then the kernel queue absorbs,
/// then overflow names the loss). Remark coverage is adopted through
/// [`RemarkState`] and every gap send is driven by its sticky
/// `gap_owed` flag (send-once via `unavailable_sent`); the drain twins
/// drive this real loop with injected [`DrainDeps`].
fn drain_loop(
    group: OwnedFd,
    tx: SyncSender<LearnMsg>,
    state: Arc<LearnShutdownState>,
    mut remark: RemarkState,
    fionread: FionreadUnit,
    deps: DrainDeps,
) {
    // Scheduling note: loader processes live ~15 ms, so the drain
    // wants prompt scheduling to name them (files still stage via
    // the unknown-loader reason when it loses the race). The observer
    // sheds CAP_SYS_NICE at startup (caps least privilege), so no
    // setpriority here could help; the drain inherits the observer's
    // nice, and an invoker-niced observer degrades naming latency
    // honestly instead of misnaming.
    let raw = group.as_raw_fd();
    // The group lives in the mutex from now on: `raw` borrows it for
    // the whole loop (poll, read, ignore marks), re-mark helpers lock
    // it only around each `fanotify_mark`, and drain exit takes and
    // drops it — killing the group even while a helper is still stuck
    // in a mount open. The take below is the last fd use.
    let shared_group = Arc::new(Mutex::new(Some(group)));
    let mut ctx = DrainCtx {
        group: raw,
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: fionread.bytes,
        fionread_exact: fionread.exact,
        cache: LearnCache::new(),
        stats: DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_remark = std::time::Instant::now();
    let mut last_backlog_check = std::time::Instant::now();
    let mut unavailable_sent = false;
    let mut pending_remark: Option<Receiver<MarkPassOutcome>> = None;
    // The startup pass already left a visible filesystem uncovered:
    // name that partial coverage now, once (data-always), instead of
    // letting traffic on the covered filesystems stand in for it.
    if remark.gap_owed {
        unavailable_sent = true;
        if !send_learn(&tx, &state, LearnMsg::Unavailable) {
            return;
        }
    }
    // Whether the loop ended on an orderly stop (then the queued tail
    // is drained) rather than a failed send or poll.
    let mut stopped = false;
    'drain: loop {
        if state.shutdown.load(Ordering::Acquire) {
            stopped = true;
            break 'drain;
        }
        // A landed re-mark result is adopted on the tick it lands (the
        // spawn never waits for it), so coverage stays fresh without
        // the drain ever blocking on a mount.
        if let Some(outcome) = adopt_remark_result(&remark.covered, &mut pending_remark) {
            remark.adopt(outcome);
            if remark.gap_owed && !unavailable_sent {
                unavailable_sent = true;
                if !send_learn(&tx, &state, LearnMsg::Unavailable) {
                    break 'drain;
                }
            }
        }
        let mut polled = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: libc poll on one valid fd with the injected timeout.
        let ready = unsafe { libc::poll(&mut polled, 1, deps.poll_timeout_ms) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if last_remark.elapsed() >= deps.remark_period {
            last_remark = std::time::Instant::now();
            // Ignore marks live one re-mark period at most: a change the
            // kernel never reports as a modification (a write through a
            // shared writable mapping) still moves the file's ctime, so
            // after the flush its next open is a new generation and is
            // re-proved. The flush costs one re-queued open per marked
            // file, then the marks come back.
            let flushed = flush_ignore_marks(raw);
            reset_marks_after_flush(&mut ctx, flushed);
            // Coverage is the retained-mark set, never event traffic:
            // a failed re-mark of a retained filesystem is harmless
            // (its startup mark still delivers), but a visible
            // filesystem that no pass ever covered — a new mount the
            // post-shed drain cannot mark — files the finite
            // unavailable-learning gap once, however busy the covered
            // filesystems are. The capture continues (data-always).
            // The pass runs on a detached helper sharing the group: a
            // hung mount must never stall the drain, because the
            // unlimited queue would grow behind it. The spawn never
            // waits — the result lands through the pending receiver on
            // a later tick — and a pass still running from the previous
            // period, or one that cannot start, leaves coverage
            // unproven, which files the unavailable-learning gap. A
            // pending pass starts nothing (never stacks another), but
            // the tick is a gap, not a silent skip.
            // A pass that finished between this iteration's adopt above
            // and the tick would otherwise file a false gap (the spawn
            // sees it still pending): adopt again before spawning, so
            // only a pass still running after a full period is unproven.
            if let Some(outcome) = adopt_remark_result(&remark.covered, &mut pending_remark) {
                remark.adopt(outcome);
                if remark.gap_owed && !unavailable_sent {
                    unavailable_sent = true;
                    if !send_learn(&tx, &state, LearnMsg::Unavailable) {
                        break 'drain;
                    }
                }
            }
            let snapshot = remark.clone();
            let mountinfo = deps.mountinfo.clone();
            let job: BoxedRemarkJob = Box::new(move |shared, prev| {
                snapshot.run_slice_for_prev(&mountinfo, &prev, |point, mounts| {
                    try_mark_filesystem_shared(&shared, point, mounts)
                })
            });
            if !(deps.spawner)(&shared_group, &remark.covered, &mut pending_remark, job) {
                remark.note_spawn_failure();
                if remark.gap_owed && !unavailable_sent {
                    unavailable_sent = true;
                    if !send_learn(&tx, &state, LearnMsg::Unavailable) {
                        break 'drain;
                    }
                }
            }
            // The join prints the final line from the last store, so
            // store every period even when diagnostics are off now.
            store_final_stats(&state, &ctx.stats);
            if crate::run::capture_diagnostics_on() {
                print_drain_telemetry(&ctx, &state);
            }
        }
        if ready == 0 {
            continue;
        }
        if last_backlog_check.elapsed() >= std::time::Duration::from_secs(1) {
            last_backlog_check = std::time::Instant::now();
            if !shed_backlog_past_cap(raw, &mut ctx, &mut buf, LEARN_BACKLOG_CAP_BYTES) {
                break 'drain;
            }
        }
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        let read = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        match classify_group_read(read) {
            GroupReadOutcome::Data(got) => {
                if !ctx.process_read(&buf[..got], SendWindow::Live).0 {
                    // The engine is gone or a send hit the tail bound (the
                    // loss is marked): nothing more can be delivered.
                    break 'drain;
                }
            }
            GroupReadOutcome::Empty | GroupReadOutcome::Interrupted => continue,
            GroupReadOutcome::Unreadable => {
                ctx.note_unreadable_without_filing();
                continue;
            }
            GroupReadOutcome::Failed => {
                ctx.note_read_error();
                continue;
            }
        }
    }
    if stopped {
        if !drain_final_tail(raw, &mut ctx, &mut buf) {
            state.lost_tail.store(true, Ordering::Release);
        }
    } else {
        // Exiting with a readable queue means unprocessed events are lost
        // with the group fd: mark the tail so the engine files it loudly.
        let mut final_poll = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: libc poll on one valid fd with a zero timeout.
        let ready = unsafe { libc::poll(&mut final_poll, 1, 0) };
        if ready > 0 {
            state.lost_tail.store(true, Ordering::Release);
            state.loss_other.fetch_add(1, Ordering::Relaxed);
        }
    }
    // The group dies here even when a re-mark helper is still stuck in
    // a mount open: taking the shared fd drops the last reference
    // (helpers lock it only around each mark, never across the open),
    // so no filesystem marks and no unread unlimited queue survive the
    // drain. A stuck helper that later finishes finds no group and
    // skips its marks; its result is unadopted. The take never blocks
    // on a mount — a helper mid-mark holds the lock only for the
    // syscall — and poison is benign (no invariant on the value).
    drop(
        shared_group
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take(),
    );
    // The join prints the final line (after reaping, so its panic and
    // timeout bumps appear): store the exit counters for it. A drain
    // that exits past the join bound stores late — the join already
    // printed from the last tick — which is harmless.
    store_final_stats(&state, &ctx.stats);
}

#[cfg(test)]
mod tests;
