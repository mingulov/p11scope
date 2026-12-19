//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/artifact_contracts.rs

use super::KeyopsHelpRow;

pub(super) const KEYOPS_HELP: &[KeyopsHelpRow] = &[
    KeyopsHelpRow { id: "H-top", argv: &["--help"], evidence: "top-level help",
        expected_stdout: concat!(
            "p11scope observes PKCS#11 provider use without changing the target.
",
            "
",
            "Choose a task:
",
            "  doctor: check host and target readiness before capture.
",
            "  inspect: list mapped providers; mapping is not evidence of calls.
",
            "  profile: summarize aggregate completed calls and latency.
",
            "  trace: show completed call events.
",
            "  run: start and observe your own command after --.
",
            "  inventory: separate mapped modules from observed usage entries.
",
            "  inventory diff: compare two saved inventory files offline.
",
            "  inventory cbom: export a saved file as CycloneDX CBOM offline.
",
            "Use p11scope <command> --help for examples and mode-specific guidance.
",
            "
",
            "usage:
",
            "  p11scope --version
",
            "  p11scope help [command]
",
            "  p11scope profile [--pid <n> | --cgroup <path> | --system] [--mode profile|metrics] [--duration <...>] [-o <out.json>] [-v] [--quiet]
",
            "  p11scope trace [--pid <n> | --cgroup <path> | --system] [--duration <...>] [--max-events <n>] [-o <out.file>] [-v] [--quiet]
",
            "  p11scope run [--mode profile|metrics | --trace] [--pause never|auto|always] [--user <name|uid>] [-o <out>] [-v] [--quiet] -- CMD [ARGS...]
",
            "  p11scope inspect --pid <n> [--json] [-v] [--quiet]
",
            "  p11scope inspect --system [--json] [-v] [--quiet]
",
            "  p11scope inventory --pid <n> [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
",
            "  p11scope inventory --cgroup <path> [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
",
            "  p11scope inventory --system [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
",
            "  p11scope inventory diff BEFORE.json AFTER.json [--json] [-o DIFF.json] [-v] [--quiet]
",
            "  p11scope inventory cbom INPUT.json [--json] [-o OUT.cdx.json] [-v] [--quiet]
",
            "  p11scope doctor [--pid <n>] [--cgroup <path>] [--extra-strict] [-v] [--quiet]
",
            "  p11scope-discover --module <provider.so> [-o <manifest.json>] [--isolation trusted|isolated]   (offline helper; executes provider code)
",
            "
",
            "discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file.
",
            "Live capture needs root; inspect, inventory diff, inventory cbom and inventory --capture scan do not.
",
            "Default text output is concise: the main results, one coverage line, and a hint. -v, --verbose shows full detail; --quiet prints only the summary head.
",
            "Complete output: --json on inspect/inventory (incl. inventory diff, cbom); -o FILE on profile/run/inventory; trace streams text to -o FILE or -o -; inventory streams --event-log; doctor is text-only.
",
            "--help and --version also answer to -h and -V.
",
            "Environment (advanced; normally unset): P11SCOPE_BROAD_ADMIT, P11SCOPE_LOADER_ENV_SANITIZED, P11SCOPE_DISABLE_FILE_LEARNING; docs/usage.md documents every P11SCOPE_* input.
",
            "
",
            "examples:
",
            "  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L
",
            "  sudo p11scope profile --pid 4242 --duration 30s -o profile.json
",
            "  sudo p11scope inventory --system --duration 30s
",
            "
",
            "exit codes: 0 ok; 1 the command failed; 2 wrong arguments. run exits with its command's status (130 when a second Ctrl-C abandoned observer cleanup).
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-profile", argv: &["profile", "--help"], evidence: "profile help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope profile [--pid <n> | --cgroup <path> | --system] [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--mode profile|metrics] [--counter-mode counts|timestamps|latency] [--select-endpoint <FUNCTION>] [--duration <30|30s|5m|1h>] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--hook-symbol <NAME[:functionlist|interfacelist|interface]>]...
",
            "                   [--unsafe-unvalidated-metadata]
",
            "                   [--allow-uretprobe-on-confined-target]
",
            "                   [--track-short-lived]
",
            "                   [--count-internal-calls]\n",
            "                   [--ring-bytes <n[K|M]>] [--drain-interval-ms <n>]
",
            "                   [--attach-backend auto|multi|singles]
",
            "                   [--max-scan-pids <n>]
",
            "                   [-v] [--quiet]
",
            "
",
            "examples (4242 is an example PID, not a detected target):
",
            "  p11scope profile --pid 4242 --duration 30s -o profile.json
",
            "  p11scope profile --system --mode metrics --duration 30s -o metrics.json
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--ring-bytes <n[K|M]> sizes the capture's EVENTS ring (default 32M, 4M with --mode metrics, which writes no per-call records; 4K..64M, a power of two; one ring per capture, held as locked kernel memory). If a report counts lost events under very heavy call rates, raise it up to 64M.
",
            "--manifest is explicit operator attestation of exact accepted function-name/offset claims; matching a digest is not attestation. Claims are checked against the scan when possible.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads, using offsets already proven from the file or a manifest. It is not a scan filter (that is --module) and carries no function claims (that is --manifest).
",
            "--module-only <provider.so> is repeatable and exclusive: it pins exactly the listed provider files and runs no process scan; new processes that load a listed file are covered, unlisted providers are not observed. Profile/trace/run.
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "scan-only discovery names functions from the standard table without confirming them; aggregate counts/RVs/latency remain available. Scanning continues for the life of the capture, not just at attach.
",
            "Provider identity is pinned by SHA-256 at attach and checked for in-place change during capture.
",
            "Aggregate across the selected scope; counts are not per application.
",
            "Each application call counts once, at the outermost entry it called: nested same-provider calls (an NSS FIPS wrapper calling its implementation, a tail-jump target) are internal and excluded from totals. --count-internal-calls additionally shows them as a separate per-function count, in text and JSON, never added into totals.\n",
            "--mode metrics is the lighter maps-only profile mode; metrics is not a subcommand.
",
            "--counter-mode counts|timestamps|latency selects the metrics measurement for profile or run with --mode metrics.
",
            "counts reports calls and errors without timing; timestamps adds total and max call time; latency adds a latency histogram.
",
            "Omit --counter-mode to keep existing metrics behavior. Selections can refuse with a named reason, including on kernels without bpf_loop helper support, on builds without counter objects, past the mode's endpoint ceiling, and where the kernel verifier rejects the counter programs.
",
            "--select-endpoint <FUNCTION> with --mode metrics and --counter-mode names one endpoint for full
",
            "detail while aggregate counters continue; the name must match exactly one watched function (narrow with --module if it matches several), once at
",
            "start (a provider loaded after start needs --prearm-module <provider.so>). The detail is the function's
",
            "own counter values between selection and close; an exec of the watched process in between withholds it with a named
",
            "reason, a leader exit that is the last lifecycle record ends the window cleanly, and
",
            "--cgroup/--system refuse by name.
",
            "The selection attempt is recorded in the report; aggregate and detail counts are never summed.
",
            "Exactly one of --pid, --cgroup, or --system is required; --cgroup includes descendants.
",
            "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time
",
            "executable identity for grouping by linkage.
",
            "Refused beside --counter-mode: it arms Detailed captures only.
",
            "On --cgroup/--system captures it groups unmatched exits by linkage; on --pid it groups the target's own execs.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture needs root and usable uprobe_multi host capability (normally Linux 6.6+).
",
            "Ctrl-C or SIGTERM ends capture cleanly and writes the final -o report.
",
            "--output-owner UID[:GID] trusts -o directories owned by UID and hands the report to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o.
",
            "Default text output is concise: totals, coverage, and the function and mechanism tables. -v, --verbose adds every gap and reason, Evidence, and timing plus informational stderr notes. --quiet prints only the totals and coverage. Evidence counts probes: one entry and one return probe per watched function, so probes run at twice functions.
",
            "exit codes: 0 ok (partial results still exit 0); 1 the capture, its report, or probe detach failed; 2 wrong arguments; 130 a second Ctrl-C abandoned cleanup.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-trace", argv: &["trace", "--help"], evidence: "trace help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope trace   [same scope and discovery options] [--duration <...>] [--max-events <n>] [-o <out.file>] [--output-owner <UID[:GID]>]
",
            "                   [--ring-bytes <n[K|M]>] [--drain-interval-ms <n>]
",
            "                   [--attach-backend auto|multi|singles]
",
            "                   [--hook-symbol <NAME[:functionlist|interfacelist|interface]>]...
",
            "                   [--unsafe-unvalidated-metadata]
",
            "                   [--allow-uretprobe-on-confined-target]
",
            "                   [--track-short-lived]
",
            "                   [--max-scan-pids <n>]
",
            "                   [-v] [--quiet]
",
            "
",
            "example (4242 is an example PID, not a detected target):
",
            "  p11scope trace --pid 4242 --duration 10s --max-events 1000
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--ring-bytes <n[K|M]> sizes the capture's EVENTS ring (default 32M; 4K..64M, a power of two; one ring per capture, held as locked kernel memory). If a report counts lost events under very heavy call rates, raise it up to 64M.
",
            "--manifest is explicit operator attestation of exact accepted function-name/offset claims; matching a digest is not attestation. Claims are checked against the scan when possible.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads, using offsets already proven from the file or a manifest. It is not a scan filter (that is --module) and carries no function claims (that is --manifest).
",
            "--module-only <provider.so> is repeatable and exclusive: it pins exactly the listed provider files and runs no process scan; new processes that load a listed file are covered, unlisted providers are not observed. Profile/trace/run.
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "scan-only discovery names functions from the standard table without confirming them; aggregate counts/RVs/latency remain available. Scanning continues for the life of the capture, not just at attach.
",
            "Provider identity is pinned by SHA-256 at attach and checked for in-place change during capture.
",
            "Trace reports completed call events; PID/TID are diagnostic identifiers.
",
            "Executable names require verified event-image evidence; missing identity stays unknown.
",
            "Exactly one of --pid, --cgroup, or --system is required; --cgroup includes descendants.
",
            "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time
",
            "executable identity for grouping by linkage.
",
            "On --cgroup/--system captures it groups unmatched exits by linkage; on --pid it groups the target's own execs.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture needs root and usable uprobe_multi host capability (normally Linux 6.6+).
",
            "Without --max-events, trace stops at a 10,000,000-event default cap; TRUNCATED names the effective cap.
",
            "-o copies the trace to a file; -o - uses stdout only.
",
            "--output-owner UID[:GID] trusts -o directories owned by UID and hands the report to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o.
",
            "Ctrl-C or SIGTERM ends capture cleanly.
",
            "Trace events print the same at every verbosity; -v, --verbose additionally shows informational stderr notes (discovery, timing) and restores the EVIDENCE record on stdout.
",
            "exit codes: 0 ok (partial results still exit 0); 1 the capture, its report, or probe detach failed; 2 wrong arguments; 130 a second Ctrl-C abandoned cleanup.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-run", argv: &["run", "--help"], evidence: "run help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope run     [same discovery options] [--mode profile|metrics | --trace [--max-events <n>]] [--counter-mode counts|timestamps|latency] [--select-endpoint <FUNCTION>] [--duration <...>]
",
            "                   [-o <out>] [--output-owner <UID[:GID]>] [--pause never|auto|always] [--kill-on-timeout] [--user <name|uid>]
",
            "                   [--hook-symbol <NAME[:functionlist|interfacelist|interface]>]...
",
            "                   [--unsafe-unvalidated-metadata]
",
            "                   [--allow-uretprobe-on-confined-target]
",
            "                   [--max-scan-pids <n>]
",
            "                   [--attach-backend auto|multi|singles]
",
            "                   [--track-short-lived]
",
            "                   [--count-internal-calls]\n",
            "                   [--ring-bytes <n[K|M]>] [--drain-interval-ms <n>] [-v] [--quiet] -- CMD [ARGS...]
",
            "
",
            "example:
",
            "  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L  # Debian/Ubuntu
",
            "  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so -L  # Fedora/RHEL
",
            "  sudo p11scope run --pause auto --user alice -- pkcs11-tool --module ... -L
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--ring-bytes <n[K|M]> sizes the capture's EVENTS ring (default 32M, 4M with --mode metrics, which writes no per-call records; 4K..64M, a power of two; one ring per capture, held as locked kernel memory). If a report counts lost events under very heavy call rates, raise it up to 64M.
",
            "--manifest is explicit operator attestation of exact accepted function-name/offset claims; matching a digest is not attestation. Claims are checked against the scan when possible.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads, using offsets already proven from the file or a manifest. It is not a scan filter (that is --module) and carries no function claims (that is --manifest).
",
            "--module-only <provider.so> is repeatable and exclusive: it pins exactly the listed provider files before the command runs and runs no mapping scan; the command is released only after those files attach. Unlisted providers are not observed.
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "scan-only discovery names functions from the standard table without confirming them; aggregate counts/RVs/latency remain available. Scanning continues for the life of the capture, not just at attach.
",
            "Provider identity is pinned by SHA-256 at attach and checked for in-place change during capture.
",
            "Each application call counts once, at the outermost entry it called: nested same-provider calls (an NSS FIPS wrapper calling its implementation, a tail-jump target) are internal and excluded from totals. --count-internal-calls additionally shows them as a separate per-function count, in text and JSON, never added into totals.\n",
            "run starts CMD itself and captures the command with its child processes; it takes no --pid/--cgroup/--system.
",
            "Without permission to create its cgroup, run observes only CMD itself and names the gap in the report.
",
            "Everything after -- belongs to CMD, including its flags and non-UTF-8 arguments.
",
            "CMD inherits the observer's environment unchanged, except SUDO_* and P11SCOPE_* (named on stderr under -v when withheld).
",
            "Under sudo the child runs as the invoker with the invoker's groups and HOME/USER/LOGNAME/SHELL from the passwd entry (plus XDG_RUNTIME_DIR when /run/user/<uid> is the invoker's own); -v prints the restored identity.
",
            "Profile and metrics counts are aggregate, not per application; --trace selects completed events.
",
            "--max-events <n> caps the streamed events with --trace (TRUNCATED names the effective cap); profile and metrics runs refuse it.
",
            "--counter-mode counts|timestamps|latency selects the metrics measurement for profile or run with --mode metrics.
",
            "counts reports calls and errors without timing; timestamps adds total and max call time; latency adds a latency histogram.
",
            "Omit --counter-mode to keep existing metrics behavior. Selections can refuse with a named reason, including on kernels without bpf_loop helper support, on builds without counter objects, past the mode's endpoint ceiling, and where the kernel verifier rejects the counter programs.
",
            "--select-endpoint <FUNCTION> with --mode metrics and --counter-mode names one endpoint for full
",
            "detail while aggregate counters continue; the name must match exactly one watched function (narrow with --module if it matches several), once at
",
            "start (a provider loaded after start needs --prearm-module <provider.so>; with run it is usually
",
            "required). The detail is the function's own counter values between selection and close; an exec of the owned child in between withholds it with a named reason
",
            "while a leader exit that is the last lifecycle record ends the window cleanly.
",
            "The selection attempt is recorded in the report; aggregate and detail counts are never summed.
",
            "--pause auto (default) pauses only when the child would load unobserved; never does not pause the child (for runs that must not delay it) though its descendants still stop at their first map of an unseen executable; always pauses on every load.
",
            "--kill-on-timeout ends the child when --duration expires instead of leaving it running.
",
            "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time
",
            "executable identity and the child's own execs are grouped by linkage.
",
            "Refused beside --counter-mode: it arms Detailed captures only.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture needs root and usable uprobe_multi host capability (normally Linux 6.6+).
",
            "Ctrl-C or SIGTERM ends the capture cleanly.
",
            "Default text output is concise: totals, coverage, and the function and mechanism tables. -v, --verbose adds every gap and reason, Evidence, and timing plus informational stderr notes. --quiet prints only the totals and coverage. Evidence counts probes: one entry and one return probe per watched function, so probes run at twice functions. Under --trace, events print the same at every level; -v adds stderr notes.
",
            "-v/--verbose prints one line naming the run-as identity (running CMD as USER (uid N); the sudo-drop path adds (groups and home restored)).
",
            "--user <name|uid> (root only, like strace -u) starts CMD as that account with its groups and home environment; --user root stays root on purpose.
",
            "--output-owner UID[:GID] trusts -o directories owned by UID and hands the report to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o.
",
            "exit codes: the command's exit status; 1 if observing, the report, or probe detach failed; 2 for wrong arguments; 130 a second Ctrl-C abandoned observer cleanup.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-inspect", argv: &["inspect", "--help"], evidence: "inspect help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope inspect --pid <n> [--module <provider.so>]... [--exclude-module <path-or-name>]... [--hook-symbol <...>]... [--json]
",
            "                   [-v] [--quiet]
",
            "  p11scope inspect --system [--module <provider.so>]... [--exclude-module <path-or-name>]... [--hook-symbol <...>]... [--json] [--max-scan-pids <n>]
",
            "                   [-v] [--quiet]
",
            "
",
            "example (4242 is an example PID, not a detected target):
",
            "  p11scope inspect --pid 4242 --json
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "Inspect reports mapped providers and discovery evidence; a mapping does not prove a call.
",
            "Choose --pid or --system. --json preserves the same discovery facts for scripts.
",
            "Unreadable or unexamined identities remain unknown.
",
            "Inspect reads mappings without live capture; it loads a short-lived kernel identity check for overlay/9p original-file proofs, and without CAP_BPF/CAP_PERFMON those providers become named gaps.
",
            "Default text output is concise: the mapped providers, one coverage line, and a hint. -v, --verbose shows every gap and reason with per-table data. --quiet prints only the summary head.
",
            "exit codes: 0 ok (partial results still exit 0); 1 the target could not be read or the report could not be written; 2 wrong arguments.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-inventory", argv: &["inventory", "--help"], evidence: "inventory help incl key-ops lines",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope inventory --pid <n> [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--key-operations] [--key-sizes] [--provider-info] [--hook-symbol <...>]... [--duration <...>] [--json] [--quiet] [-v] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--max-gaps <n>] [--max-endpoints <n>] [--capture auto|scan|native] [--caller-metadata none|cgroup]
",
            "                   [--attach-backend auto|multi|singles] [--dashboard]
",
            "                   [--event-log <f.jsonl|-> [--event-rotate-bytes <n[K|M]>] [--event-max-files <n>] [--event-interval <dur>]]
",
            "                   [--diagnostics <f.jsonl> [--diagnostics-pid <n>]]
",
            "  p11scope inventory --cgroup <path> [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--key-operations] [--key-sizes] [--provider-info] [--hook-symbol <...>]... [--duration <...>] [--json] [--quiet] [-v] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--max-scan-pids <n>] [--max-gaps <n>] [--max-endpoints <n>] [--capture auto|scan|native] [--caller-metadata none|cgroup]
",
            "                   [--attach-backend auto|multi|singles] [--dashboard]
",
            "                   [--event-log <f.jsonl|-> [--event-rotate-bytes <n[K|M]>] [--event-max-files <n>] [--event-interval <dur>]]
",
            "                   [--diagnostics <f.jsonl> [--diagnostics-pid <n>]]
",
            "  p11scope inventory --system [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--key-operations] [--key-sizes] [--provider-info] [--hook-symbol <...>]... [--duration <...>] [--json] [--quiet] [-v] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--max-scan-pids <n>] [--max-gaps <n>] [--max-endpoints <n>] [--capture auto|scan|native] [--caller-metadata none|cgroup]
",
            "                   [--attach-backend auto|multi|singles] [--identity-backend auto|userspace|kernel] [--dashboard]
",
            "                   [--event-log <f.jsonl|-> [--event-rotate-bytes <n[K|M]>] [--event-max-files <n>] [--event-interval <dur>]]
",
            "                   [--diagnostics <f.jsonl> [--diagnostics-pid <n>]]
",
            "  p11scope inventory diff BEFORE.json AFTER.json [--json] [-o DIFF.json] [--output-owner <UID[:GID]>] [-v] [--quiet]
",
            "  p11scope inventory cbom INPUT.json [--json] [-o OUT.cdx.json] [--output-owner <UID[:GID]>] [-v] [--quiet]
",
            "
",
            "example (4242 is an example PID, not a detected target):
",
            "  p11scope inventory --pid 4242 --capture scan --json -o inventory.json
",
            "  p11scope inventory --cgroup <path> --capture native --duration 30s --diagnostics inventory-debug.jsonl --diagnostics-pid 4242 -o inventory.json
",
            "  sudo p11scope inventory --system --duration 30s
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "Choose exactly one of --pid, --cgroup, or --system; --cgroup includes descendants.
",
            "Idle cgroup usage remains unknown: endpoint samples do not prove continuous membership.
",
            "Cgroup discovery is bounded and cooperative; --max-scan-pids limits deep scans, not the cgroup tree.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--manifest is repeatable explicit operator attestation for the optional Detailed subset; requires auto or native.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads through the inventory lane, with one interval row per input; requires auto or native.
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "--key-operations also tracks which key each operation used (needs --capture auto or native; start the observer before the application for best coverage). Without it you still get per-provider function and mechanism counts.
",
            "--key-sizes also infers key sizes from operation lengths (needs --key-operations; off by default - token-reported and creation-template sizes and inferred families are still shown without it).
",
            "--provider-info also captures provider, token and mechanism info (needs --capture auto or native; off by default - without it provider_observations stays absent).
",
            "Per-key results appear under object_observations in --json and in the key operations: line.
",
            "Inventory separates mapped modules from observed usage entries; entries are not completed calls.
",
            "--max-endpoints selects capture-lifetime physical endpoint IDs: 1-131072, default 32768; unloading does not refund IDs.
",
            "--capture scan disables usage BPF and leaves usage unknown. auto prefers native and falls back to scan with a named gap (needs root for live capture; without root a PID capture still reports its scan). native fails if unavailable.
",
            "Inventory rescans in passes; a process that starts after its last pass is reported, not scanned (system and pid scopes).
",
            "System inventory selects its identity backend separately; --identity-backend auto may load identity BPF even with --capture scan.
",
            "For system inventory that loads no BPF, use: p11scope inventory --system --capture scan --identity-backend userspace
",
            "--identity-backend selects the system sweep identity proof backend: auto (default) defers any
",
            "identity load until the first nonempty proof plan, userspace never loads identity BPF, kernel
",
            "validates numbering/BTF, strict load and functional probe before capture starts. System scope
",
            "only; explicit use under --pid/--cgroup is refused.
",
            "--quiet prints only the summary head (totals plus application/module edges) and silences scan progress; --json, -o and logs are unchanged.
",
            "Default text output is concise: the summary head plus the limits line. -v, --verbose shows full detail (every gap and reason, per-caller/module/edge data, budgets, timing) plus informational stderr notes.
",
            "--json and -o contain the same inventory facts; --event-log appends bounded JSONL history with rotation.
",
            "--output-owner UID[:GID] trusts output directories owned by UID and hands files to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o, --event-log or --diagnostics.
",
            "--event-log - streams that history to stdout instead (no rotation; refused beside --json and --dashboard; the text summary moves to stderr). --event-interval <dur> adds periodic totals events to either sink.
",
            "--diagnostics writes bounded native count decisions after capture stops; requires auto or native and a separate regular file.
",
            "--diagnostics-pid selects that PID's diagnostics without changing capture scope; global health records remain included.
",
            "A missing observation or incomplete retained history does not establish zero activity.
",
            "Compare saved files offline with inventory diff, and export one saved file as CycloneDX CBOM with inventory cbom; see docs/usage.md.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture (auto/native) needs root and usable uprobe_multi host capability (normally Linux 6.6+); --capture scan does not.
",
            "exit codes: 0 ok (partial results still exit 0); 1 inventory, output or diagnostics failed; 2 wrong arguments; 128+signal a further stop during the detach.
",
            "
",
        ), },
];
