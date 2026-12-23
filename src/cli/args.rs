//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/cli.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Profile,
    Trace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeArg {
    Pid(u32),
    Cgroup(PathBuf),
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureArgs {
    pub kind: Kind,
    /// `--module` hints; empty ⇒ discover every PKCS#11-looking object in scope.
    pub modules: Vec<PathBuf>,
    /// `--exclude-module` inputs; empty ⇒ exclude nothing. Repeatable.
    /// A full path (contains `/`) excludes exactly that file by identity;
    /// a bare name excludes every file with that basename or ELF soname.
    pub exclude_modules: Vec<PathBuf>,
    /// `--manifest` inputs; empty ⇒ scan only. Repeatable (spec §4.6).
    pub manifests: Vec<PathBuf>,
    /// `--prearm-module` inputs (packet 6.13): provider files to pin and
    /// pre-arm before any mapping. Repeatable; empty ⇒ no pre-arming.
    /// Never a scan filter (that is `--module`) and never function claims
    /// (that is `--manifest`).
    pub prearm_modules: Vec<PathBuf>,
    /// `--module-only` inputs (profile/trace/run): provider files to
    /// pin and observe with no automatic process scanning. Repeatable;
    /// empty ⇒ ordinary discovery scanning. Exclusive with `--module`,
    /// `--prearm-module`, `--manifest`, `--max-scan-pids` and
    /// `--track-short-lived`.
    pub module_only: Vec<PathBuf>,
    /// `--forwarding-module` inputs. Accepted with their values and without
    /// effect; see [`Command::option_note`].
    pub forwarding_modules: Vec<PathBuf>,
    pub hooks: HookRegistry,
    pub scope: ScopeArg,
    /// `--mode metrics` (profile only).
    pub metrics: bool,
    /// Explicit metrics measurement request; omission keeps legacy behavior.
    pub counter_mode: Option<CounterMode>,
    /// `--select-endpoint` (6.15): one endpoint function name to detail
    /// while aggregate counters continue; None ⇒ aggregate-only capture.
    pub select_endpoint: Option<String>,
    pub duration: Option<Duration>,
    pub out: Option<PathBuf>,
    /// `-o -` on a trace: stdout takes the file's role as the complete
    /// sink, so the terminal EVIDENCE stays on stdout at default.
    pub out_is_stdout: bool,
    /// `--output-owner UID[:GID]`: trust output directories owned by
    /// UID and hand the report to UID:GID (GID defaults to UID). Root
    /// only, refused without a file sink. None ⇒ the sudo handover
    /// alone decides.
    pub output_owner: Option<(u32, u32)>,
    pub max_events: Option<u64>,
    /// `--max-scan-pids`: scope members scanned per pass; None ⇒ 1024 default.
    pub max_scan_pids: Option<usize>,
    /// `--ring-bytes`: EVENTS ringbuf size override; None ⇒ 32 MiB default.
    pub ring_bytes: Option<u32>,
    /// `--drain-interval-ms`: capture-loop tick override; None ⇒ per-mode default.
    pub drain_interval: Option<Duration>,
    pub unsafe_requested: bool,
    /// `--allow-uretprobe-on-confined-target`: attach uretprobes even when this
    /// kernel is measured to kill a seccomp-confined target for doing so.
    pub allow_confined_uretprobe: bool,
    /// `--attach-backend`: static attach backend; Auto follows the policy.
    pub attach_backend: BackendSelection,
    /// `--track-short-lived`: extensive mode (6.14 Option B, widened
    /// by 7.10b). The kernel records exec-time exe identity; the
    /// engine classifies novel unmatched exits into static-linkage
    /// hints on cgroup/system scopes and validated target execs on
    /// exact-PID scope. Default off.
    pub track_short_lived: bool,
    /// `-v`/`--verbose`: full text detail plus informational stderr
    /// notes. Default off; refused beside `--quiet`.
    pub verbose: bool,
    /// `--quiet`: summary head only, for scripts. Default off; refused
    /// beside `--verbose`.
    pub quiet: bool,
    /// `--count-internal-calls`: also show suppressed same-provider
    /// calls as a separate per-function count. Default off; profile
    /// only (refused for trace).
    pub count_internal_calls: bool,
}

/// What `run` is allowed to do to its own child to keep loader discovery from
/// racing an unobserved `dlopen`. `Auto` is the omission default: a first run
/// holds the child at loader hits until its probes attach, so early calls are
/// counted. `Never` stays available for runs that must not delay the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PausePolicy {
    Never,
    #[default]
    Auto,
    Always,
}

/// `p11scope run`: the capture options above, plus the child this observer
/// starts and owns. There is no scope flag — the scope *is* the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    /// `--trace` selects `Kind::Trace`; otherwise this is a profile capture.
    pub kind: Kind,
    pub modules: Vec<PathBuf>,
    pub exclude_modules: Vec<PathBuf>,
    pub manifests: Vec<PathBuf>,
    /// `--prearm-module` inputs (packet 6.13); see `CaptureArgs`.
    pub prearm_modules: Vec<PathBuf>,
    /// `--module-only` inputs; see `CaptureArgs`. The listed files pin
    /// before the child is released; no mapping scan runs.
    pub module_only: Vec<PathBuf>,
    /// `--forwarding-module` inputs; see `CaptureArgs`.
    pub forwarding_modules: Vec<PathBuf>,
    pub hooks: HookRegistry,
    /// `--mode metrics` (rejected beside `--trace`).
    pub metrics: bool,
    /// Explicit metrics measurement request; omission keeps legacy behavior.
    pub counter_mode: Option<CounterMode>,
    /// `--select-endpoint` (6.15): one endpoint function name to detail
    /// while aggregate counters continue; None ⇒ aggregate-only capture.
    pub select_endpoint: Option<String>,
    pub duration: Option<Duration>,
    pub out: Option<PathBuf>,
    /// `-o -` on a `--trace` run: stdout takes the file's role as the
    /// complete sink, so the terminal EVIDENCE stays on stdout at default.
    pub out_is_stdout: bool,
    /// `--output-owner UID[:GID]`: trust output directories owned by
    /// UID and hand the report to UID:GID (GID defaults to UID). Root
    /// only, refused without a file sink. None ⇒ the sudo handover
    /// alone decides.
    pub output_owner: Option<(u32, u32)>,
    pub max_events: Option<u64>,
    /// `--max-scan-pids`: scope members scanned per pass; None ⇒ 1024 default.
    pub max_scan_pids: Option<usize>,
    /// `--ring-bytes`: EVENTS ringbuf size override; None ⇒ 32 MiB default.
    pub ring_bytes: Option<u32>,
    /// `--drain-interval-ms`: capture-loop tick override; None ⇒ per-mode default.
    pub drain_interval: Option<Duration>,
    pub unsafe_requested: bool,
    /// `--allow-uretprobe-on-confined-target`: attach uretprobes even when this
    /// kernel is measured to kill a seccomp-confined target for doing so.
    pub allow_confined_uretprobe: bool,
    pub pause: PausePolicy,
    /// `--attach-backend`: static attach backend; Auto follows the policy.
    pub attach_backend: BackendSelection,
    /// `--kill-on-timeout`: `--duration` expiry ends the child too, instead of
    /// handing it back still running.
    pub kill_on_timeout: bool,
    /// `--track-short-lived`: extensive mode (6.14 Option B, widened
    /// by 7.10b), same as profile: an owned run arms the PID
    /// target-exec consumer for its child. Default off.
    pub track_short_lived: bool,
    /// `-v`/`--verbose`: full text detail plus informational stderr
    /// notes. Default off; refused beside `--quiet`.
    pub verbose: bool,
    /// `--quiet`: summary head only, for scripts. Default off; refused
    /// beside `--verbose`.
    pub quiet: bool,
    /// `--count-internal-calls`: also show suppressed same-provider
    /// calls as a separate per-function count. Default off; refused
    /// beside `--trace`.
    pub count_internal_calls: bool,
    /// `--user <name|uid>`: start the command as that account (root
    /// only, like `strace -u`), with its groups and home environment
    /// from the passwd entry. `None` keeps the default: under sudo
    /// the invoker, otherwise the observer itself.
    pub user: Option<OsString>,
    /// Everything after `--`, verbatim — bytes, not text: Linux arguments
    /// need not be UTF-8 (M-9). Never empty.
    pub command: Vec<OsString>,
}

/// What `p11scope inspect` scans: one named process, or every process on
/// the machine. System scope reuses the capture two-phase scan (enumerate,
/// sweep, rarity-selected deep scans) with a published cap record, but stays
/// scan-only: no live capture, no manifest reads, no capture state. It loads
/// a short-lived kernel identity check for overlay/9p original-file proofs;
/// without `CAP_BPF`/`CAP_PERFMON` those providers become named gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectScope {
    Pid(u32),
    System,
}

impl From<InspectScope> for ScopeArg {
    fn from(scope: InspectScope) -> Self {
        match scope {
            InspectScope::Pid(pid) => Self::Pid(pid),
            InspectScope::System => Self::System,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectArgs {
    pub scope: InspectScope,
    pub modules: Vec<PathBuf>,
    pub exclude_modules: Vec<PathBuf>,
    pub hooks: HookRegistry,
    pub json: bool,
    /// `--max-scan-pids`: members deep-scanned per pass; None ⇒ 1024 default.
    /// Only `--system` scans more than one member, so only it reads this.
    pub max_scan_pids: Option<usize>,
    /// `-v`/`--verbose`: full text detail plus informational stderr
    /// notes. Default off; refused beside `--quiet`.
    pub verbose: bool,
    /// `--quiet`: summary head only, for scripts. Default off; refused
    /// beside `--verbose`.
    pub quiet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorArgs {
    pub pid: Option<u32>,
    pub cgroup: Option<PathBuf>,
    pub extra_strict: bool,
    pub verbose: bool,
    pub quiet: bool,
}

/// What `p11scope inventory` observes: one process, a retained cgroup and
/// its descendants, or every process, for one snapshot or across `--duration`.
/// The scan lane loads a short-lived kernel identity check for overlay/9p
/// original-file proofs; the native usage lane (`--capture`) adds the
/// Inventory BPF object's witnesses. Usage columns read unknown unless
/// a feed observed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryArgs {
    pub scope: ScopeArg,
    pub modules: Vec<PathBuf>,
    pub exclude_modules: Vec<PathBuf>,
    /// Explicit operator inputs for the optional Detailed subset; repeatable.
    pub manifests: Vec<PathBuf>,
    /// `--prearm-module` inputs (packet 6.13); see `CaptureArgs`. Refused
    /// under `--capture scan`, like `--manifest`.
    pub prearm_modules: Vec<PathBuf>,
    /// `--forwarding-module` inputs; see `CaptureArgs`.
    pub forwarding_modules: Vec<PathBuf>,
    /// `--key-operations`: opt-in per-key tracking (linked journal lane).
    /// Default off; refused under `--capture scan`, like `--manifest`.
    pub key_operations: bool,
    /// `--key-sizes`: also infer key sizes from operation lengths
    /// (v0.8.0 keymeta, spec §10.5). Valid only with
    /// `--key-operations`; refused under P0 builds. Default off.
    pub key_sizes: bool,
    /// `--provider-info`: also capture provider, token and mechanism
    /// info (v0.8.0 keymeta Task 7, spec §17). Standalone (needs no
    /// other flag); refused under `--capture scan` and P0 builds.
    /// Default off.
    pub provider_info: bool,
    pub hooks: HookRegistry,
    pub json: bool,
    /// `--max-scan-pids`: members deep-scanned per pass; None ⇒ 1024 default.
    /// System and cgroup scopes may scan multiple members; this is not a tree cap.
    pub max_scan_pids: Option<usize>,
    /// `--max-gaps`: retained gap history bound; None ⇒ 8192 default.
    pub max_gaps: Option<usize>,
    /// `--max-endpoints`: capture-lifetime physical endpoint IDs; None ⇒ 32768.
    pub max_endpoints: Option<u64>,
    /// `--duration`: keep observing (rescanning) until the deadline;
    /// None ⇒ a single snapshot pass (or, with `--dashboard`, until quit).
    pub duration: Option<Duration>,
    /// `-o`: write the JSON inventory document to this file (atomic).
    pub out: Option<PathBuf>,
    /// `--output-owner UID[:GID]`: trust output directories owned by
    /// UID and hand the report to UID:GID (GID defaults to UID). Root
    /// only, refused without a file sink. None ⇒ the sudo handover
    /// alone decides.
    pub output_owner: Option<(u32, u32)>,
    /// `--dashboard`: live dashboard on stdout when it is a terminal
    /// (scrollable edge table, coverage header, log tail; `d` requests
    /// Detailed capture for the selected pair, `x` cancels); degraded
    /// honestly to snapshots/JSON on a pipe, never ANSI.
    pub dashboard: bool,
    /// `--event-log`: append the JSONL observation-event stream
    /// (`p11scope/inventory-events/v1`) to this file, with rotation;
    /// `-` streams it to stdout instead (never rotated, never beside
    /// `--json`/`--dashboard`/rotation options).
    pub event_log: Option<PathBuf>,
    /// `--event-rotate-bytes`: rotation threshold; None ⇒ 1 MiB default.
    pub event_rotate_bytes: Option<u64>,
    /// `--event-max-files`: live file plus retained rotations;
    /// None ⇒ 5 default.
    pub event_max_files: Option<usize>,
    /// `--event-interval`: cadence of periodic `totals` events on the
    /// stream; None ⇒ off.
    pub event_interval: Option<Duration>,
    /// `--diagnostics`: write bounded native count decisions as JSONL after stop.
    pub diagnostics: Option<PathBuf>,
    /// `--diagnostics-pid`: select one PID's diagnostics without narrowing capture.
    pub diagnostics_pid: Option<u32>,
    /// `--quiet`: print only the summary head (totals plus
    /// application/module edges) and silence scan progress. `--json`,
    /// `-o`, and logs are unchanged. Refused beside `--verbose`.
    pub quiet: bool,
    /// `-v`/`--verbose`: full text detail plus informational stderr
    /// notes. Default off; refused beside `--quiet`.
    pub verbose: bool,
    /// `--capture`: which usage lane runs; `auto` by default.
    pub capture: CaptureMode,
    /// Opt-in finite display hints; never changes capture or scope.
    pub caller_metadata: CallerMetadataMode,
    /// `--attach-backend`: how the native lane attaches its usage entries
    /// (C5.11); `auto` by default. The scan lane attaches nothing.
    pub attach_backend: BackendSelection,
    /// `--identity-backend`: the system sweep identity proof backend
    /// (D3d); `auto` by default. System scope only.
    pub identity_backend: IdentityBackendSelection,
    /// Whether `--identity-backend` was given explicitly. An explicit
    /// selection outside `--system` is a usage error; the implicit
    /// default under `--pid`/`--cgroup` loads nothing and emits no field.
    pub identity_backend_explicit: bool,
}

/// `inventory --caller-metadata`: local finite display hints only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallerMetadataMode {
    #[default]
    None,
    Cgroup,
}
impl CallerMetadataMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cgroup => "cgroup",
        }
    }
    pub(super) fn from_cli(value: &str) -> Result<Self, CliError> {
        match value {
            "none" => Ok(Self::None),
            "cgroup" => Ok(Self::Cgroup),
            _ => Err(usage_err(format!(
                "--caller-metadata: invalid value {value:?}: expected none or cgroup"
            ))),
        }
    }
}

/// `inventory --capture`: the usage lane (Task 6 C5.1, plan §10 ruling D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    /// Native when it can start; otherwise the scan lane plus a named gap
    /// (`native usage feed unavailable`).
    Auto,
    /// The scan lane only: usage stays `unknown (scan only)`. It loads a
    /// short-lived kernel identity check for overlay/9p original-file
    /// proofs; without `CAP_BPF`/`CAP_PERFMON` those providers become
    /// named gaps.
    Scan,
    /// The native usage lane or a hard error (exit 1) naming why not.
    Native,
}

impl CaptureMode {
    pub fn label(self) -> &'static str {
        match self {
            CaptureMode::Auto => "auto",
            CaptureMode::Scan => "scan",
            CaptureMode::Native => "native",
        }
    }
}

/// `inventory --identity-backend` (D3d): the system sweep identity proof
/// backend. `auto` (default) defers any identity load until the first
/// nonempty proof plan, then uses kernel proof when eligible; `userspace`
/// never loads identity BPF; `kernel` validates numbering/BTF, strict
/// load and functional probe before capture starts, or refuses with a
/// named nonzero error. System scope only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdentityBackendSelection {
    #[default]
    Auto,
    Userspace,
    Kernel,
}

impl IdentityBackendSelection {
    pub fn from_cli(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "userspace" => Ok(Self::Userspace),
            "kernel" => Ok(Self::Kernel),
            _ => Err(format!(
                "--identity-backend: invalid value {value:?} (expected auto|userspace|kernel)"
            )),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryDiffArgs {
    pub before: PathBuf,
    pub after: PathBuf,
    pub json: bool,
    pub out: Option<PathBuf>,
    /// `--output-owner UID[:GID]`: trust output directories owned by
    /// UID and hand the report to UID:GID (GID defaults to UID). Root
    /// only, refused without a file sink. None ⇒ the sudo handover
    /// alone decides.
    pub output_owner: Option<(u32, u32)>,
    /// `-v`/`--verbose`: full text detail. Default off; refused beside
    /// `--quiet`.
    pub verbose: bool,
    /// `--quiet`: the concise summary without the detail hint. Default
    /// off; refused beside `--verbose`.
    pub quiet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryCbomArgs {
    pub input: PathBuf,
    pub json: bool,
    pub out: Option<PathBuf>,
    /// `--output-owner UID[:GID]`: trust output directories owned by
    /// UID and hand the report to UID:GID (GID defaults to UID). Root
    /// only, refused without a file sink. None ⇒ the sudo handover
    /// alone decides.
    pub output_owner: Option<(u32, u32)>,
    /// `-v`/`--verbose`: full text detail. Default off; refused beside
    /// `--quiet`.
    pub verbose: bool,
    /// `--quiet`: the concise summary without the detail hint. Default
    /// off; refused beside `--verbose`.
    pub quiet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Version,
    Profile(CaptureArgs),
    Trace(CaptureArgs),
    Run(RunArgs),
    Inspect(InspectArgs),
    Doctor(DoctorArgs),
    Inventory(InventoryArgs),
    InventoryDiff(InventoryDiffArgs),
    InventoryCbom(InventoryCbomArgs),
}

impl Command {
    /// The line a command prints at startup about an option that is still
    /// accepted but does nothing.
    pub fn option_note(&self) -> Option<&'static str> {
        let forwarding = match self {
            Command::Profile(a) | Command::Trace(a) => &a.forwarding_modules,
            Command::Run(a) => &a.forwarding_modules,
            Command::Inventory(a) => &a.forwarding_modules,
            _ => return None,
        };
        (!forwarding.is_empty()).then_some(super::FORWARDING_MODULE_NOTE)
    }
}

/// Which help text `--help` asked for: global usage or task-oriented scoped guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpTopic {
    Global,
    Profile,
    Trace,
    Run,
    Inspect,
    Doctor,
    Inventory,
    InventoryDiff,
    InventoryCbom,
}

impl HelpTopic {
    pub fn hint(self) -> &'static str {
        match self {
            Self::Global => "Try 'p11scope --help'.",
            Self::Profile => "Try 'p11scope profile --help'.",
            Self::Trace => "Try 'p11scope trace --help'.",
            Self::Run => "Try 'p11scope run --help'.",
            Self::Inspect => "Try 'p11scope inspect --help'.",
            Self::Doctor => "Try 'p11scope doctor --help'.",
            Self::Inventory => "Try 'p11scope inventory --help'.",
            Self::InventoryDiff => "Try 'p11scope inventory diff --help'.",
            Self::InventoryCbom => "Try 'p11scope inventory cbom --help'.",
        }
    }

    pub fn text(self) -> String {
        match self {
            HelpTopic::Global => USAGE.to_string(),
            HelpTopic::Profile => PROFILE_HELP.to_string(),
            HelpTopic::Trace => trace_help(),
            HelpTopic::Run => RUN_HELP.to_string(),
            HelpTopic::Inspect => INSPECT_HELP.to_string(),
            HelpTopic::Doctor => DOCTOR_HELP.to_string(),
            HelpTopic::Inventory => inventory_help(),
            HelpTopic::InventoryDiff => inventory_diff_help(),
            HelpTopic::InventoryCbom => inventory_cbom_help(),
        }
    }
}

impl Kind {
    pub(super) fn help_topic(self) -> HelpTopic {
        match self {
            Kind::Profile => HelpTopic::Profile,
            Kind::Trace => HelpTopic::Trace,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    Usage { message: String, topic: HelpTopic },
    Help(HelpTopic),
}

impl CliError {
    /// Scope a usage refusal without changing successful help routing.
    pub fn with_topic(self, topic: HelpTopic) -> Self {
        match self {
            Self::Usage { message, .. } => Self::Usage { message, topic },
            error @ Self::Help(_) => error,
        }
    }
}

pub const USAGE: &str = "p11scope observes PKCS#11 provider use without changing the target.

Choose a task:
  doctor: check host and target readiness before capture.
  inspect: list mapped providers; mapping is not evidence of calls.
  profile: summarize aggregate completed calls and latency.
  trace: show completed call events.
  run: start and observe your own command after --.
  inventory: separate mapped modules from observed usage entries.
  inventory diff: compare two saved inventory files offline.
  inventory cbom: export a saved file as CycloneDX CBOM offline.
Use p11scope <command> --help for examples and mode-specific guidance.

usage:
  p11scope --version
  p11scope help [command]
  p11scope profile [--pid <n> | --cgroup <path> | --system] [--mode profile|metrics] [--duration <...>] [-o <out.json>] [-v] [--quiet]
  p11scope trace [--pid <n> | --cgroup <path> | --system] [--duration <...>] [--max-events <n>] [-o <out.file>] [-v] [--quiet]
  p11scope run [--mode profile|metrics | --trace] [--pause never|auto|always] [--user <name|uid>] [-o <out>] [-v] [--quiet] -- CMD [ARGS...]
  p11scope inspect --pid <n> [--json] [-v] [--quiet]
  p11scope inspect --system [--json] [-v] [--quiet]
  p11scope inventory --pid <n> [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
  p11scope inventory --cgroup <path> [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
  p11scope inventory --system [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
  p11scope inventory diff BEFORE.json AFTER.json [--json] [-o DIFF.json] [-v] [--quiet]
  p11scope inventory cbom INPUT.json [--json] [-o OUT.cdx.json] [-v] [--quiet]
  p11scope doctor [--pid <n>] [--cgroup <path>] [--extra-strict] [-v] [--quiet]
  p11scope-discover --module <provider.so> [-o <manifest.json>] [--isolation trusted|isolated]   (offline helper; executes provider code)

discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file.
Live capture needs root; inspect, inventory diff, inventory cbom and inventory --capture scan do not.
Default text output is concise: the main results, one coverage line, and a hint. -v, --verbose shows full detail; --quiet prints only the summary head.
Complete output: --json on inspect/inventory (incl. inventory diff, cbom); -o FILE on profile/run/inventory; trace streams text to -o FILE or -o -; inventory streams --event-log; doctor is text-only.
--help and --version also answer to -h and -V.
Environment (advanced; normally unset): P11SCOPE_BROAD_ADMIT, P11SCOPE_LOADER_ENV_SANITIZED, P11SCOPE_DISABLE_FILE_LEARNING; docs/usage.md documents every P11SCOPE_* input.

examples:
  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L
  sudo p11scope profile --pid 4242 --duration 30s -o profile.json
  sudo p11scope inventory --system --duration 30s

exit codes: 0 ok; 1 the command failed; 2 wrong arguments. run exits with its command's status (130 when a second Ctrl-C abandoned observer cleanup).
";

pub(super) const REMOVED_FLAG_HINT: &str = "removed in productization slice 1a: the observer pins provider \
identity by SHA-256 and fstat; see docs/usage.md";
