//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/uretprobe_hazard.rs

use super::*;

/// The shell convention `run` reports the child with: 128 + N when a signal
/// ended it. `None` for an ordinary exit.
pub(super) fn signal_from_shell_status(exit_code: i32) -> Option<i32> {
    (exit_code > 128 && exit_code <= 128 + 64).then_some(exit_code - 128)
}

pub(super) fn signal_name(signal: i32) -> &'static str {
    match signal {
        libc::SIGSYS => "SIGSYS",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGKILL => "SIGKILL",
        libc::SIGTERM => "SIGTERM",
        libc::SIGINT => "SIGINT",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGILL => "SIGILL",
        _ => "an unnamed signal",
    }
}

/// The two deaths this defect produces, measured: `SECCOMP_RET_KILL_*` gives
/// SIGSYS, and `SECCOMP_RET_ERRNO` gives SIGSEGV because the trampoline never
/// restores the return address.
pub(super) fn is_trampoline_death_shape(signal: i32) -> bool {
    signal == libc::SIGSYS || signal == libc::SIGSEGV
}

/// Names how the owned child died, so a capture never reports a signalled
/// death as an ordinary exit code.
///
/// `probe` supplies the kernel verdict, and is only consulted for the two
/// signals this defect produces — a normal capture never pays for it. Split
/// out from [`describe_owned_child_death`] so the wording is testable without
/// forking anything.
pub(super) fn describe_owned_child_death_with(
    exit_code: i32,
    attached_probes: usize,
    manifest_hooks: bool,
    probe: impl FnOnce() -> KernelVerdict,
) -> Option<String> {
    let signal = signal_from_shell_status(exit_code)?;
    let named = signal_name(signal);
    let mut message =
        format!("the target was killed by {named} ({signal}) during capture, not exited");
    // A hook at a wrong place can end a program in any of these ways, and a
    // manifest is where places come from that nothing but this check saw.
    let doubtful_hooks = manifest_hooks
        && attached_probes > 0
        && [
            libc::SIGSEGV,
            libc::SIGSYS,
            libc::SIGILL,
            libc::SIGBUS,
            libc::SIGTRAP,
            libc::SIGABRT,
            libc::SIGFPE,
        ]
        .contains(&signal);
    if doubtful_hooks {
        message.push_str(
            ". p11scope set hooks at places that a manifest gave; a hook at a wrong place \
             can end a program, so p11scope cannot be ruled out",
        );
    }
    if is_trampoline_death_shape(signal) {
        // Blaming ourselves for a death we could not have caused would be the
        // same dishonesty as hiding one we did: with no probe installed there
        // is no trampoline in that process, whatever the kernel does.
        if attached_probes == 0 {
            message.push_str(
                ". p11scope had no probe attached to it, so its uretprobes are not the cause",
            );
            return Some(message);
        }
        match probe() {
            KernelVerdict::Affected(how) => message.push_str(&format!(
                ". This kernel filters the uretprobe trampoline's syscall through seccomp \
                 (self-probe: {how}), so if the target confined syscalls, p11scope's own \
                 uretprobes are the likely cause and the capture will be missing its returns"
            )),
            KernelVerdict::Clean if doubtful_hooks => {}
            KernelVerdict::Clean => message.push_str(
                ". This kernel exempts the uretprobe trampoline from seccomp, so p11scope's \
                 uretprobes are not the cause",
            ),
            // A broken build never assessed the kernel either (unreachable: a
            // mismatch attaches nothing, so this arm only keeps the match total).
            KernelVerdict::Unknown(why)
            | KernelVerdict::NotPermitted(why)
            | KernelVerdict::FlavorMismatch(why) => message.push_str(&format!(
                ". Whether this kernel filters the uretprobe trampoline could not be \
                     established ({why}), so p11scope's uretprobes cannot be ruled out"
            )),
        }
    }
    Some(message)
}

/// Production wiring for [`describe_owned_child_death_with`].
pub(crate) fn describe_owned_child_death(
    exit_code: i32,
    attached_probes: usize,
    manifest_hooks: bool,
) -> Option<String> {
    describe_owned_child_death_with(exit_code, attached_probes, manifest_hooks, probe_kernel)
}
