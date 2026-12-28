//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/load.rs

use super::*;

/// Whether the running kernel's uprobe_multi pid filter covers every
/// thread of the named process, proven once per run by a functional probe
/// (`scopekit_uprobe_multi::probe_pid_filter_hits`: a counting link with
/// `pid` = self, called from this thread and a fresh sibling, which must
/// both fire, and from a forked child process, which must not). A version
/// check would be wrong both ways: 6.6-6.9 shipped a thread-exact filter
/// (`current != link->task`), fixed by "bpf: fix multi-uprobe PID
/// filtering logic" in 6.10 and backported to 6.9.12 and 6.6.y, and
/// distribution kernels carry their own backports. Fixed kernels bind the
/// link to the target's task (`get_pid_task(..., PIDTYPE_TGID)`, then
/// `current->mm != link->task->mm`, `same_thread_group` from 6.12), so a
/// later process reusing the PID never fires it.
pub(crate) fn kernel_multi_pid_filter() -> std::result::Result<(), String> {
    static VERDICT: std::sync::OnceLock<std::result::Result<(), String>> =
        std::sync::OnceLock::new();
    VERDICT
        .get_or_init(|| match pid_filter_hits() {
            Ok(hits) if hits.proves_pid_scope() => Ok(()),
            Ok(hits) if hits.other_process > 0 => Err(format!(
                "the kernel uprobe-multi pid filter also fired for another process \
                 ({} hit(s)): it does not exclude other processes",
                hits.other_process
            )),
            Ok(hits) => Err(format!(
                "the kernel uprobe-multi pid filter fired for {} of 2 threads of the \
                 named process",
                hits.own_threads
            )),
            Err(error) => Err(format!("the uprobe-multi pid filter probe failed: {error}")),
        })
        .clone()
}

/// The probe forks a helper of p11scope.
fn pid_filter_hits() -> std::io::Result<scopekit_uprobe_multi::PidFilterHits> {
    use crate::process::child;
    scopekit_uprobe_multi::probe_pid_filter_hits(
        // SAFETY: the probe keeps its child to async-signal-safe calls.
        || unsafe { child::fork_helper() },
        // SAFETY: `status` is valid for the write.
        |pid, status| unsafe { child::waitpid(pid, status, 0) },
    )
}

/// The production functional probe: a mapless no-op program linked as a
/// one-offset uprobe-multi probe at the observer's own anchor (the doctor
/// row's self-link), dropped at once. It never fires a capture program.
pub(crate) fn multi_functional_probe() -> std::result::Result<(), String> {
    require_multi_capable_host()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Verdict of the functional bpf_loop (helper 181) probe that gates counter
/// preparation: the 8192 owner cleanup calls helper 181, first shipped in
/// Linux 5.17. Proven by the verifier's words on a minimal program that
/// calls it, never by the errno alone and never by the kernel version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BpfLoopVerdict {
    /// The probe program loaded: counter bank objects can load here.
    Available,
    /// A control program loaded but the verifier named an unknown helper
    /// 181: this kernel cannot run counter bank objects.
    Unavailable(String),
    /// Neither outcome was proven (no BPF privilege, unexpected errors):
    /// preparation proceeds and the real load reports its own failure.
    Unknown(String),
}

/// Minimal bpf_loop probe: `call 181; exit`, two instructions, never
/// attached. A callback-carrying probe cannot load anywhere: the pseudo-func
/// callback load demands BTF func_info on every kernel, so errno-only
/// classification would refuse counter modes everywhere. The bare call is
/// instead classified by the verifier's own words (see
/// [`classify_bpf_loop_probe_with_log`]): kernels that know the helper name
/// `bpf_loop#181` before rejecting the uninitialized registers, kernels
/// without it report `invalid func unknown#181`.
pub(in crate::attach) static BPF_LOOP_PROBE_INSNS: [u8; 16] = [
    0x85, 0x00, 0x00, 0x00, 0xb5, 0x00, 0x00, 0x00, // call 181 (bpf_loop)
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
];

/// Control load: `r0 = 0; exit`, the same two-instruction shape as the
/// multi scratch control. Plain kprobe type with no attach type, so it
/// loads on every kernel back to the 5.15 floor when BPF privilege holds
/// (the multi scratch's attach type 48 is itself rejected there).
pub(in crate::attach) static BPF_LOOP_CONTROL_INSNS: [u8; 16] = [
    0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
];

/// Kernel-visible probe names (bpftool inventory). Underscores, not dashes:
/// the kernel rejects `-` in object names with a logless EINVAL.
pub(in crate::attach) const BPF_LOOP_PROBE_NAME: &str = "p11scope_bpf181";

pub(in crate::attach) const BPF_LOOP_CONTROL_NAME: &str = "p11scope_bpfctl";

/// `BPF_PROG_LOAD` attr, the same 152-byte shape as the multi scratch
/// loader (field offsets verified against `linux/bpf.h` there). Duplicated
/// rather than shared: that loader is multi-typed and cannot serve as the
/// 5.15-floor control.
#[repr(C)]
pub(in crate::attach) struct BpfLoopProgAttr {
    pub(in crate::attach) prog_type: u32,
    pub(in crate::attach) insn_cnt: u32,
    pub(in crate::attach) insns: u64,
    pub(in crate::attach) license: u64,
    pub(in crate::attach) log_level: u32,
    pub(in crate::attach) log_size: u32,
    pub(in crate::attach) log_buf: u64,
    pub(in crate::attach) kern_version: u32,
    pub(in crate::attach) prog_flags: u32,
    pub(in crate::attach) prog_name: [u8; 16],
    pub(in crate::attach) prog_ifindex: u32,
    pub(in crate::attach) expected_attach_type: u32,
    pub(in crate::attach) prog_btf_fd: u32,
    pub(in crate::attach) func_info_rec_size: u32,
    pub(in crate::attach) func_info: u64,
    pub(in crate::attach) func_info_cnt: u32,
    pub(in crate::attach) line_info_rec_size: u32,
    pub(in crate::attach) line_info: u64,
    pub(in crate::attach) line_info_cnt: u32,
    pub(in crate::attach) attach_btf_id: u32,
    pub(in crate::attach) attach_prog_fd: u32,
    pub(in crate::attach) core_relo_cnt: u32,
    pub(in crate::attach) fd_array: u64,
    pub(in crate::attach) core_relos: u64,
    pub(in crate::attach) core_relo_rec_size: u32,
    pub(in crate::attach) log_true_size: u32,
    pub(in crate::attach) prog_token_fd: i32,
    pub(in crate::attach) fd_array_cnt: u32,
}

/// Load one logless probe program (plain kprobe type, never attached): the
/// fd drops at the caller, unloading it. Serves the control load, whose
/// verdict needs no verifier words; the helper-identity probe loads through
/// [`bpf_loop_prog_load_with_log`].
pub(in crate::attach) fn bpf_loop_prog_load(insns: &[u8], name: &str) -> io::Result<OwnedFd> {
    let mut attr: BpfLoopProgAttr = unsafe { std::mem::zeroed() };
    attr.prog_type = BPF_PROG_TYPE_KPROBE;
    attr.insn_cnt = (insns.len() / 8) as u32;
    attr.insns = insns.as_ptr() as u64;
    attr.license = c"GPL".as_ptr() as u64;
    let bytes = name.as_bytes();
    attr.prog_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe {
        crate::attach::bpf_sys::bpf_raw(
            BPF_PROG_LOAD,
            std::ptr::addr_of_mut!(attr).cast::<libc::c_void>(),
            size_of::<BpfLoopProgAttr>(),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: bpf() returned a fresh owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
    }
}

/// Helper-identity probe load: the same kprobe-type, never-attached load as
/// [`bpf_loop_prog_load`], but with `log_level = 1` and a bounded local
/// 4096-byte verifier log so the classifier reads the kernel's own words.
/// The fd drops at the caller, unloading the program; the log is cut at the
/// first NUL and never printed to the user.
pub(in crate::attach) fn bpf_loop_prog_load_with_log(
    insns: &[u8],
    name: &str,
) -> (io::Result<OwnedFd>, String) {
    let mut log = [0u8; 4096];
    let mut attr: BpfLoopProgAttr = unsafe { std::mem::zeroed() };
    attr.prog_type = BPF_PROG_TYPE_KPROBE;
    attr.insn_cnt = (insns.len() / 8) as u32;
    attr.insns = insns.as_ptr() as u64;
    attr.license = c"GPL".as_ptr() as u64;
    attr.log_level = 1;
    attr.log_size = log.len() as u32;
    attr.log_buf = log.as_mut_ptr() as u64;
    let bytes = name.as_bytes();
    attr.prog_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe {
        crate::attach::bpf_sys::bpf_raw(
            BPF_PROG_LOAD,
            std::ptr::addr_of_mut!(attr).cast::<libc::c_void>(),
            size_of::<BpfLoopProgAttr>(),
        )
    };
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    let text = String::from_utf8_lossy(&log[..end]).into_owned();
    if ret < 0 {
        (Err(io::Error::last_os_error()), text)
    } else {
        // SAFETY: bpf() returned a fresh owned fd.
        (Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) }), text)
    }
}

/// Pure helper-identity verdict over the control result, the probe result
/// and the probe's verifier log, so the word rules are unit-testable: a
/// loaded probe proves availability outright; `invalid func` in the log
/// proves absence, but only when the control loaded (otherwise privilege or
/// the environment, not the kernel, refused); a log that names `bpf_loop#181`
/// with none of the `unknown func`, `cannot use helper` or `not allowed`
/// refusal wordings treats the helper as usable even though the bare call
/// itself is rejected (the name comes from the kernel's static helper
/// table, printed before the program-type check, so a refusal wording in
/// the same log means this program type cannot use the helper and defers
/// instead); anything else (empty or truncated log, failed control,
/// unrecognized words) defers to the real load instead of claiming absence.
/// Verdict details stay finite sentences (errno allowed); the raw log is
/// never surfaced.
pub(crate) fn classify_bpf_loop_probe_with_log(
    control: &io::Result<()>,
    probe: &io::Result<()>,
    log: &str,
) -> BpfLoopVerdict {
    if probe.is_ok() {
        return BpfLoopVerdict::Available;
    }
    let probe_error = probe.as_ref().unwrap_err();
    if log.contains("invalid func") {
        if control.is_ok() {
            return BpfLoopVerdict::Unavailable(format!(
                "the kernel loads BPF programs but rejects the bpf_loop (helper 181) \
                 probe ({probe_error}); counter bank objects need Linux 5.17+"
            ));
        }
        let control_error = control.as_ref().unwrap_err();
        return BpfLoopVerdict::Unknown(format!(
            "bpf_loop (helper 181) support is unproven (control load: {control_error}; \
             probe load: {probe_error})"
        ));
    }
    if log.contains("bpf_loop#181")
        && !log.contains("unknown func")
        && !log.contains("cannot use helper")
        && !log.contains("not allowed")
    {
        return BpfLoopVerdict::Available;
    }
    match control {
        Ok(()) => BpfLoopVerdict::Unknown(format!(
            "the bpf_loop (helper 181) probe failed unexpectedly ({probe_error}) \
             while the control load succeeded"
        )),
        Err(control_error) => BpfLoopVerdict::Unknown(format!(
            "bpf_loop (helper 181) support is unproven (control load: {control_error}; \
             probe load: {probe_error})"
        )),
    }
}

/// Functional bpf_loop (helper 181) probe: a control no-op load plus the
/// helper-identity `call 181` load with its verifier log. Neither program
/// is ever attached; both fds drop before return, unloading them. Helper
/// presence is read from the verifier's own words, never from the errno
/// alone and never from the kernel version.
pub(crate) fn kernel_bpf_loop_probe() -> BpfLoopVerdict {
    let control = bpf_loop_prog_load(&BPF_LOOP_CONTROL_INSNS, BPF_LOOP_CONTROL_NAME).map(|_| ());
    let (probe, log) = bpf_loop_prog_load_with_log(&BPF_LOOP_PROBE_INSNS, BPF_LOOP_PROBE_NAME);
    classify_bpf_loop_probe_with_log(&control, &probe.map(|_| ()), &log)
}

/// First backend attempted for a classic session, decided by functional
/// probes, never by the kernel version (owner directive "kernel tiers").
/// Public live callers establish required host eligibility before this
/// separate scoped backend decision, including for explicit Singles.
///
/// - `singles`: per-offset links, never probed.
/// - PID scope (`pid_scope`): uprobe-multi only where `pid_probe` proves
///   the kernel pid filter covers every thread of the named process and
///   no other process (`kernel_multi_pid_filter`); the links then name the
///   target, so no other process mapping the provider carries a
///   breakpoint, and the in-BPF PID guard stays as a second check. Where
///   it is not proven, `auto` runs per-offset links bound to the target
///   with the probe's reason, and forced `multi` is refused: a PID-scoped
///   uprobe-multi link never names pid 0.
/// - Cgroup and system scope: links name pid 0 and the in-BPF scope gate
///   decides. `auto` takes uprobe-multi where `multi_probe` links one,
///   else per-offset links with its reason; forced `multi` attempts
///   regardless.
///
/// An auto uprobe-multi session that the kernel still refuses is rebuilt
/// on per-offset links at session granularity (see [`Session::start`]).
pub(crate) fn select_session_backend(
    selection: BackendSelection,
    pid_scope: bool,
    multi_probe: impl FnOnce() -> std::result::Result<(), String>,
    pid_probe: impl FnOnce() -> std::result::Result<(), String>,
) -> Result<SessionBackend> {
    let chosen = |backend, fallback| SessionBackend { backend, fallback };
    Ok(match (selection, pid_scope) {
        (BackendSelection::Singles, _) => chosen(AttachBackend::Singles, None),
        (BackendSelection::Multi, false) => chosen(AttachBackend::Multi, None),
        (BackendSelection::Multi, true) => {
            pid_probe().map_err(|reason| {
                anyhow!(
                    "--attach-backend multi under --pid needs a proven kernel uprobe-multi pid \
                     filter (links never name pid 0): {reason}"
                )
            })?;
            chosen(AttachBackend::Multi, None)
        }
        (BackendSelection::Auto, true) => match pid_probe() {
            Ok(()) => chosen(AttachBackend::Multi, None),
            Err(reason) => chosen(
                AttachBackend::Singles,
                Some(format!(
                    "uprobe-multi under --pid needs a proven kernel pid filter: {reason}"
                )),
            ),
        },
        (BackendSelection::Auto, false) => match multi_probe() {
            Ok(()) => chosen(AttachBackend::Multi, None),
            Err(reason) => chosen(
                AttachBackend::Singles,
                Some(format!(
                    "the uprobe-multi functional probe failed: {reason}"
                )),
            ),
        },
    })
}

/// Whether a session whose attach on `backend` failed with `error` is rebuilt
/// on per-offset links: an `auto` session whose uprobe-multi attach the kernel
/// refused. A forced backend surfaces the refusal. Only the kernel's typed
/// refusal counts, never the context chain (which names the provider path);
/// it is returned so the caller can name it.
pub(in crate::attach) fn refusal_for_singles_retry(
    selection: BackendSelection,
    backend: AttachBackend,
    error: &anyhow::Error,
) -> Option<&BackendFallbackRequired> {
    if selection != BackendSelection::Auto || backend != AttachBackend::Multi {
        return None;
    }
    error.downcast_ref::<BackendFallbackRequired>()
}

/// The static endpoint twins (every program `static_probe_side` routes)
/// load with `expected_attach_type=48` under multi so one program can own
/// the group's return/entry links, and the template-second continuation loads
/// with its caller's attach type (multi under multi, plain under singles):
/// it is the tail-call target the pair installs into PAIR_CALLS, and since
/// CVE-2025-40123 a program array accepts only programs with its owner's
/// expected attach type. The continuation is never attached
/// (`static_probe_side` stays `None` for it). Dynamic probes load multi
/// when `dynamic_multi` says their attach goes through links, and the
/// interface worker follows them (shared TAIL_CALLS); everything else
/// (diagnostic, lifecycle) loads plain under both backends.
pub(crate) fn loads_with_multi_flag(
    backend: AttachBackend,
    program: &str,
    dynamic_multi: bool,
) -> bool {
    backend == AttachBackend::Multi
        && (static_probe_side(program).is_some()
            || program == MULTI_LOADED_TAIL_TARGET
            || (dynamic_multi && uses_dynamic_load_flag(program)))
}

/// Programs that load with the dynamic flag: the seven live-discovery
/// hooks plus the interface worker they tail-call. The worker is never
/// attached, but it shares TAIL_CALLS with the hooks, and since
/// CVE-2025-40123 every program referencing one array must load with one
/// expected attach type — so the worker follows the hooks' flag. No other
/// program references TAIL_CALLS (the static endpoints use STACK_GUARD,
/// lifecycle programs use no array).
pub(in crate::attach) fn uses_dynamic_load_flag(program: &str) -> bool {
    matches!(
        program,
        "dl_debug_state"
            | "function_list_entry"
            | "function_list_return"
            | "interface_list_entry"
            | "interface_list_return"
            | "interface_entry"
            | "interface_return"
            | "interface_list_worker"
    )
}

/// Dynamic (loader/export) probes attach through uprobe-multi links only
/// where the session backend is multi AND the kernel pid filter is proven:
/// dynamic probes filter by target pid, and the 6.9.x thread bug would
/// silently miss sibling threads. Everywhere else they stay on per-probe
/// perf attach (which paranoid 3+ gates). Pure over the probe verdict so
/// tests script it; preparation passes the live probe.
pub(in crate::attach) fn dynamic_multi_links(
    backend: AttachBackend,
    pid_filter_proven: bool,
) -> bool {
    backend == AttachBackend::Multi && pid_filter_proven
}

/// The one tail-call target that loads for uprobe-multi: never attached, only
/// installed into PAIR_CALLS.
pub(in crate::attach) const MULTI_LOADED_TAIL_TARGET: &str = "p11_entry_template_second";

pub(in crate::attach) fn process_creation_capture_enabled(
    scope: &Scope,
    policy: CapturePolicy,
) -> bool {
    let _ = (scope, policy);
    true
}

/// The live-attach identity gate: every object the targets lie in must still
/// match its pin right now (held-fd `fstat`). Another pinned file that changed
/// gets no hook here and refuses nothing. Shared by the session preflight
/// and the engine's scripted test session, so engine seams judge the same
/// gate production applies.
pub(crate) fn preflight_pinned_identity(targets: &[Slot], objects: &PinnedObjects) -> Result<()> {
    let hooked: BTreeSet<_> = targets.iter().map(|slot| slot.object).collect();
    let changed = objects.changed_among(hooked).map_err(anyhow::Error::msg)?;
    if !changed.is_empty() {
        bail!("a pinned provider object changed before live attachment");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttachPreflight {
    pub(crate) lifecycle: bool,
    pub(crate) scope: bool,
}

pub(in crate::attach) fn validate_runtime_map(
    ebpf: &Ebpf,
    name: &str,
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> Result<()> {
    use crate::bpf_maps::Variant;
    let map = ebpf.shape(name).with_context(|| format!("{name} map"))?;
    if !matches!(
        map.variant(),
        Variant::HashMap | Variant::PerCpuArray | Variant::RingBuf
    ) {
        bail!("refusing unexpected {name} runtime map variant {map:?}");
    }
    validate_shape(
        name,
        map,
        map_metadata(map_type, key_size, value_size, max_entries, 0),
    )
}
