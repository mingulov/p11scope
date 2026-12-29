//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/uretprobe_hazard.rs

use super::*;

/// Turns a reaped child's raw wait status into a verdict.
pub(super) fn classify_probe_child(status: i32) -> KernelVerdict {
    if libc::WIFSIGNALED(status) {
        return match libc::WTERMSIG(status) {
            libc::SIGSYS => KernelVerdict::Affected("the probe child was killed by SIGSYS"),
            // The `SECCOMP_RET_ERRNO` shape: the syscall is stubbed out, so the
            // trampoline never restores the return address and the child jumps
            // into nothing. Measured on 6.11.0-17.
            libc::SIGSEGV => KernelVerdict::Affected(
                "the probe child was killed by SIGSEGV, the trampoline never returning",
            ),
            other => KernelVerdict::Unknown(format!("the probe child died of signal {other}")),
        };
    }
    if libc::WIFEXITED(status) {
        return match libc::WEXITSTATUS(status) {
            0 => KernelVerdict::Clean,
            code => KernelVerdict::Unknown(format!("the probe child exited {code}")),
        };
    }
    KernelVerdict::Unknown(format!("the probe child ended with raw status {status}"))
}

/// The attach point for the self-probe, and nothing else.
///
/// It must be a real call that really returns, in this executable's own text,
/// so `#[inline(never)]` and the `black_box` are both load-bearing: without a
/// return there is no trampoline and the probe would report every kernel clean.
#[inline(never)]
pub(crate) extern "C" fn probe_point(seed: u64) -> u64 {
    std::hint::black_box(seed).wrapping_add(1)
}

/// The hazard for one capture, cheapest check first.
///
/// `target` is the single pid a `--pid` capture probes. `None` means the scope
/// installs probes process-wide (`--cgroup` attaches `AllProcesses` and filters
/// in BPF), so the set of processes that would run the trampoline cannot be
/// enumerated and must be treated as possibly confined — or an owned `run`
/// child, which may confine itself after attach.
pub(crate) fn evaluate(target: Option<u32>, overridden: bool) -> Action {
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        return Action::FlavorMismatch(format!("{error:#}"));
    }
    let mode = target.and_then(target_seccomp_mode);
    static CLEAN: AssessmentCache = AssessmentCache(std::sync::Mutex::new(None));
    let context = AssessmentContext::current();
    evaluate_mode(mode, overridden, || CLEAN.assess(&context, probe_kernel))
}

/// The policy half of [`evaluate`], with the kernel verdict injected so the
/// verdict/target matrix is testable without forking a self-probe — `run`
/// reaches it as `evaluate_mode(None, …)`, the shape an owned child that
/// may confine itself after attach requires.
pub(super) fn evaluate_mode(
    mode: Option<SeccompMode>,
    overridden: bool,
    probe: impl FnOnce() -> KernelVerdict,
) -> Action {
    decide(&probe(), mode, overridden)
}

/// Runs the self-probe: fork a child, have it refuse the uretprobe syscall,
/// attach a real uretprobe to it, and see whether it survives its own return.
///
/// The victim is a child of ours, so no target process is ever at risk of
/// answering this question. The probe program is `SELF_PROBE_PROGRAM`,
/// the cheapest-to-verify `uretprobe` program in the capture object: which bytecode
/// runs cannot move the verdict — the signal is the kernel's return
/// trampoline issuing the uretprobe syscall in the child's context, and any
/// attached return probe exercises that path — while `p11_return` would
/// cost a second full verification the session repeats seconds later. With
/// no entry ever recorded for the child it takes its export-state miss and
/// returns 0, so the probe emits nothing into the ring.
///
/// Every failure is `Unknown`, never `Clean`: this exists to prevent an
/// irreversible harm to someone else's process, so silence is not consent.
/// Loads its own copy of the BPF object rather than borrowing the capture's.
/// The probe then needs nothing from the attach path, runs before a session
/// exists, and cannot leave a link or a stray event behind in one.
pub(crate) fn probe_kernel() -> KernelVerdict {
    // The flavor gate first, as its own verdict: a stale or mismatched
    // embedded object is a broken observer build, not an unknown kernel.
    // The load is still refused; only the report changes.
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        return KernelVerdict::FlavorMismatch(format!("{error:#}"));
    }
    match probe_kernel_inner() {
        Ok(verdict) => verdict,
        Err(error) => classify_probe_error(&error),
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub(super) fn probe_kernel_inner() -> Result<KernelVerdict> {
    Ok(KernelVerdict::Unknown(
        "the self-probe knows the uretprobe syscall number for x86-64 only".to_string(),
    ))
}

#[cfg(target_arch = "x86_64")]
pub(super) fn probe_kernel_inner() -> Result<KernelVerdict> {
    // The self-probe attaches, so it holds the embedded-flavor gate itself
    // (one cached read) instead of trusting every caller to check first; a
    // stale or mismatched object refuses here, before any load.
    crate::attach::checked_embedded_flavor()?;
    // Loaded exactly as a capture loads it (J-DOSSIER#28), at the default
    // ring sizes of a `--pid` capture.
    let btf = crate::attach::host_btf::shared()
        .context("loading required vmlinux BTF")?
        .btf();
    let mut ebpf = crate::attach::load_capture_object(
        btf,
        crate::run::resolve_ring_bytes(None),
        p11scope_ebpf_common::DISCOVERY_BYTES,
    )
    .context("loading the BPF object")?;
    {
        let program: &mut UProbe = ebpf
            .program_mut(SELF_PROBE_PROGRAM)
            .with_context(|| format!("program {SELF_PROBE_PROGRAM} missing from the BPF object"))?
            .try_into()
            .map_err(|error: aya::programs::ProgramError| anyhow!("{error}"))?;
        // Multi-capable load: the probe attaches through an uprobe-multi
        // link, which the paranoid sysctl does not gate.
        program
            .load_multi()
            .with_context(|| format!("loading {SELF_PROBE_PROGRAM} for multi attach"))?;
    }
    let ebpf = &mut ebpf;
    crate::attach::host_btf::tell_whether_links_keep_their_file();
    let mut point = probe_point as extern "C" fn(u64) -> u64;
    let mut path = std::path::PathBuf::from("/proc/self/exe");
    let mut offset = own_text_file_offset(point as usize as u64)
        .context("locating the self-probe attach point in this executable")?;
    if let Some(code) = scopekit_uprobe_multi::OwnCode::instead_of(&path)
        .context("looking for a self-probe attach point")?
    {
        (point, path, offset) = (code.function(), code.path(), 0);
    }
    let (ready_read, ready_write) = pipe_pair().context("self-probe readiness pipe")?;
    let (release_read, release_write) = pipe_pair().context("self-probe release pipe")?;

    // SAFETY: nothing below the fork allocates, locks, or touches libc state
    // that a forked child may not: prctl, seccomp, read, write and `_exit` are
    // async-signal-safe, and `point` is arithmetic.
    let child = unsafe { crate::process::child::fork_helper() };
    if child < 0 {
        return Err(anyhow!(
            "fork for the uretprobe self-probe: {}",
            std::io::Error::last_os_error()
        ));
    }
    if child == 0 {
        unsafe {
            libc::close(ready_read.as_raw_fd());
            libc::close(release_write.as_raw_fd());
            if arm_deny_uretprobe().is_err() {
                crate::process::child::exit_child(90);
            }
            let byte = 1u8;
            if libc::write(ready_write.as_raw_fd(), (&raw const byte).cast(), 1) != 1 {
                crate::process::child::exit_child(91);
            }
            let mut go = 0u8;
            loop {
                let read = libc::read(release_read.as_raw_fd(), (&raw mut go).cast(), 1);
                // The parent releases by closing its end, so EOF (0) is the
                // signal, not a failure; a byte would do just as well.
                if read >= 0 {
                    break;
                }
                if last_errno() != libc::EINTR {
                    crate::process::child::exit_child(92);
                }
            }
            // The measured moment: this call returns, the kernel runs the
            // trampoline, and the child's own filter sees a syscall it never
            // made. On an affected kernel the process dies here.
            std::hint::black_box(std::hint::black_box(point)(1));
            crate::process::child::exit_child(0);
        }
    }

    drop(ready_write);
    drop(release_read);
    let child = child as u32;
    let verdict = probe_parent(ebpf, child, (&path, offset), &ready_read, release_write);
    // The child is unreaped and its pid cannot have been reused, so this is a
    // safe cleanup rather than a general signal fallback.
    if verdict.is_err() {
        crate::process::child::kill(child as libc::pid_t, libc::SIGKILL);
        let _ = reap(child, Duration::from_secs(2));
    }
    verdict
}

#[cfg(target_arch = "x86_64")]
pub(super) fn probe_parent(
    ebpf: &mut Ebpf,
    child: u32,
    (path, offset): (&std::path::Path, u64),
    ready_read: &OwnedFd,
    release_write: OwnedFd,
) -> Result<KernelVerdict> {
    let mut byte = 0u8;
    // SAFETY: `ready_read` is an open fd this process owns, and one byte fits.
    let read = unsafe { libc::read(ready_read.as_raw_fd(), (&raw mut byte).cast(), 1) };
    if read != 1 {
        return Err(anyhow!("the self-probe child never armed its filter"));
    }

    let program: &mut UProbe = ebpf
        .program_mut(SELF_PROBE_PROGRAM)
        .with_context(|| format!("program {SELF_PROBE_PROGRAM} missing from the BPF object"))?
        .try_into()
        .map_err(|error: aya::programs::ProgramError| anyhow!("{error}"))?;
    // A BPF link, not a perf_event_open uprobe: the paranoid sysctl gates
    // per-probe uprobes (CAP_SYS_ADMIN at 3+) but not uprobe-multi links,
    // so the probe needs only CAP_BPF. The child is single-threaded, so
    // the pid filter is exact even on kernels with the 6.9.x thread bug.
    let is_return = matches!(program.kind(), ProbeKind::Return);
    let prog_fd = program
        .fd()
        .map_err(|error: aya::programs::ProgramError| anyhow!("{error}"))?
        .as_fd()
        .as_raw_fd();
    if child == 0 {
        return Err(anyhow!("the self-probe child pid must be non-zero"));
    }
    let link = scopekit_uprobe_multi::attach_group(
        prog_fd,
        child,
        path,
        std::slice::from_ref(&offset),
        &[0],
        is_return,
    )
    .context(SELF_PROBE_ATTACH_CONTEXT)?;

    drop(release_write); // the child's blocking read returns 0 -> it proceeds
    let status = reap(child, Duration::from_secs(10));
    // Detached before the verdict is returned: this link must never outlive the
    // probe and reach the real capture's accounting. Link detach is drop.
    drop(link);
    let status = status.context("waiting for the self-probe child")?;
    Ok(classify_probe_child(status))
}

/// The child releases on EOF, so the write end is closed rather than written.
#[cfg(target_arch = "x86_64")]
pub(super) fn pipe_pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a two-element array, which is what `pipe2` writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `pipe2` returned two fresh owned descriptors.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

pub(super) fn last_errno() -> libc::c_int {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// Bounded reap. A child that will not die within the deadline is killed and
/// its status reported as unknown rather than blocking a capture forever.
pub(super) fn reap(pid: u32, deadline: Duration) -> Result<i32> {
    let end = crate::clock::now() + deadline;
    crate::process::child::poll_until(end, Duration::from_millis(2), || {
        let mut status = 0;
        // SAFETY: this process is the parent of that exact unreaped child.
        let waited = unsafe {
            crate::process::child::waitpid(pid as libc::pid_t, &raw mut status, libc::WNOHANG)
        };
        if waited == pid as libc::pid_t {
            return Some(Ok(status));
        }
        if waited < 0 && last_errno() != libc::EINTR {
            return Some(Err(anyhow!(
                "waitpid on the self-probe child: {}",
                std::io::Error::last_os_error()
            )));
        }
        None
    })
    .unwrap_or_else(|| {
        // Still unreaped, so the pid cannot have been reused.
        crate::process::child::kill(pid as libc::pid_t, libc::SIGKILL);
        let mut status = 0;
        // SAFETY: same child, now certain to be reapable.
        unsafe { crate::process::child::waitpid(pid as libc::pid_t, &raw mut status, 0) };
        Err(anyhow!("the self-probe child did not finish in time"))
    })
}

/// Converts a runtime code address into the file offset a uprobe wants, using
/// the same `/proc/self/maps` parser the rest of the tool reads targets with.
/// Deriving it from the mapping rather than an ELF symbol keeps the probe
/// working in a stripped release build.
pub(super) fn own_text_file_offset(address: u64) -> Result<u64> {
    let entries =
        scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").context("/proc/self/maps")?;
    entries
        .into_iter()
        .find(|entry| entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&address))
        .map(|entry| entry.file_offset + (address - entry.start))
        .context("no executable mapping contains the self-probe attach point")
}

/// Denies exactly one syscall and allows everything else.
///
/// A denylist of one is the whole filter: the child must keep working normally
/// right up to the return being probed, and an allowlist would risk killing it
/// for an unrelated syscall and reporting that as this defect.
#[cfg(target_arch = "x86_64")]
#[allow(clippy::disallowed_methods, reason = "seccomp calls, not pidfd ones")]
pub(super) unsafe fn arm_deny_uretprobe() -> std::result::Result<(), ()> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    // `struct seccomp_data` field offsets.
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;

    let stmt = |code: u16, k: u32| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };
    // Jump targets are relative to the *next* instruction.
    let mut filter = [
        stmt(BPF_LD | BPF_W | BPF_ABS, ARCH),
        // A foreign personality cannot be running our x86-64 trampoline.
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 2),
        stmt(BPF_LD | BPF_W | BPF_ABS, NR),
        jump(BPF_JMP | BPF_JEQ | BPF_K, NR_URETPROBE, 1, 0),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: caller is the forked child; both calls take only the arguments
    // constructed above, and `program` outlives the seccomp call.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(());
        }
        if libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0,
            (&raw const program).cast::<libc::c_void>(),
        ) != 0
        {
            return Err(());
        }
    }
    Ok(())
}
