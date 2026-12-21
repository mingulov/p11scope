//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Display-only app hints for interpreter-run callers.
//!
//! The caller label stays the exe basename; beside it the observer may show
//! a short hint (`python3 [pkcs11-check]`) from narrowly-read facts: one
//! grammar-proven argv token, comm, or the cgroup leaf. Hints are labels
//! only — never identity, admission, or join keys. See the allowlist-v3
//! "App identity hints" rows and the Phase A design spec.

/// Where an app hint came from. Rendered in `-v`/JSON, never in concise text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppHintSource {
    Argv,
    Comm,
    Unit,
    Snap,
}

impl AppHintSource {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Argv => "argv",
            Self::Comm => "comm",
            Self::Unit => "unit",
            Self::Snap => "snap",
        }
    }
}

/// One display hint: a short value plus its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppHint {
    pub value: String,
    pub source: AppHintSource,
}

/// Bounded `/proc/<pid>/cmdline` prefix: script tokens sit at argv[0..2].
pub(crate) const CMDLINE_PREFIX_BYTES: usize = 4096;
/// Hint values are basenames or identifiers, never longer than `NAME_MAX`.
pub(crate) const HINT_VALUE_MAX_BYTES: usize = 255;

/// Which interpreter grammar gates the argv/comm/cgroup reads: only
/// runtimes that load the PKCS#11 provider into their own process
/// (owner ruling 2026-11-08; shells and native exes get no labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interpreter {
    Python,
    Java,
    Node,
    Perl,
    Ruby,
}

/// Whether `comm` may source a hint for `interpreter` at all. One
/// predicate gates both the `/proc/<pid>/comm` read and the comm hint
/// below: java and node get no comm read, since their task names are
/// not script names (node's main task is `MainThread`, measured).
fn comm_eligible(interpreter: Interpreter) -> bool {
    matches!(
        interpreter,
        Interpreter::Python | Interpreter::Perl | Interpreter::Ruby
    )
}

/// Last nonempty `/`-separated component, if any.
fn basename_of(path: &str) -> Option<&str> {
    path.rsplit('/').find(|part| !part.is_empty())
}

/// Exact interpreter table (final ruling 2026-11-08): extension needs
/// a reviewed allowlist change. `python3.<N>` is digits-only; anything
/// else (`python3.13t`, `python2`, wrappers, versioned `ruby3.x`) is
/// not an interpreter. Shells are excluded: a shell cannot load a
/// provider, so sh/bash/dash get no label at all.
fn classify_interpreter(basename: &str) -> Option<Interpreter> {
    match basename {
        "python" | "python3" => Some(Interpreter::Python),
        "java" => Some(Interpreter::Java),
        "node" | "nodejs" => Some(Interpreter::Node),
        "perl" => Some(Interpreter::Perl),
        "ruby" => Some(Interpreter::Ruby),
        _ => {
            if let Some(rest) = basename.strip_prefix("python3.")
                && !rest.is_empty()
                && rest.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Some(Interpreter::Python);
            }
            None
        }
    }
}

/// Split a bounded cmdline prefix into complete NUL-terminated tokens.
/// The final piece is always dropped: either the empty tail after the
/// last NUL, or an unterminated truncation cut (unusable).
fn complete_tokens(cmdline: &[u8]) -> Vec<&[u8]> {
    let mut pieces: Vec<&[u8]> = cmdline.split(|byte| *byte == 0).collect();
    pieces.pop();
    pieces
}

/// Basename of a path token: lossy, last component, 1..=255 bytes,
/// never all whitespace (title padding), never starting with `-` (a
/// value in disguise).
fn capture_basename(token: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(token);
    let base = basename_of(&text)?;
    if base.trim().is_empty() || base.len() > HINT_VALUE_MAX_BYTES || base.starts_with('-') {
        return None;
    }
    Some(base.to_string())
}

/// Dotted module/class identifier: `^[A-Za-z_][A-Za-z0-9_.]*$`, ≤255 bytes.
/// Digits-first tokens are values, not identifiers.
fn capture_dotted_ident(token: &[u8]) -> Option<String> {
    if token.is_empty() || token.len() > HINT_VALUE_MAX_BYTES {
        return None;
    }
    let mut bytes = token.iter();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() && *first != b'_' {
        return None;
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'.') {
        return None;
    }
    Some(String::from_utf8_lossy(token).into_owned())
}

/// CPython option walker over complete tokens (argv[0] already skipped).
/// `-c` aborts (program text is never captured); `-m` captures the
/// module; `-W`/`-X` consume their value; unknown shapes bail.
/// `-V`/`-h`/`-?` print and exit, so any bundle holding one bails —
/// the trailing token never runs. `-v` is verbose mode and runs the
/// script, so it stays skippable.
fn python_token(tokens: &[&[u8]]) -> Option<String> {
    const NO_ARG: &[u8] = b"BbdEiIOPRqsSuvx";
    let mut index = 0;
    loop {
        let token = *tokens.get(index)?;
        if token == b"--" {
            let script = tokens.get(index + 1)?;
            return capture_basename(script);
        }
        if token == b"-" || token.is_empty() {
            return None;
        }
        if let Some(long) = token.strip_prefix(b"--") {
            if long == b"check-hash-based-pycs" {
                index = index.checked_add(2)?;
                continue;
            }
            return None;
        }
        if token[0] == b'-' && token.len() > 1 {
            let mut advanced = false;
            for at in 1..token.len() {
                let flag = token[at];
                if flag == b'c' {
                    return None;
                }
                if flag == b'm' {
                    let rest = &token[at + 1..];
                    if !rest.is_empty() {
                        return capture_dotted_ident(rest);
                    }
                    return capture_dotted_ident(tokens.get(index + 1)?);
                }
                if flag == b'W' || flag == b'X' {
                    if token.len() > at + 1 {
                        index = index.checked_add(1)?;
                    } else {
                        tokens.get(index + 1)?;
                        index = index.checked_add(2)?;
                    }
                    advanced = true;
                    break;
                }
                if !NO_ARG.contains(&flag) {
                    return None;
                }
            }
            if !advanced {
                index = index.checked_add(1)?;
            }
            continue;
        }
        return capture_basename(token);
    }
}

/// Direct-shape walker for perl/ruby: only `perl script …` /
/// `ruby script …` (argv[1] without a leading `-`). Every flag shape —
/// `-e`/`-E` program text, `-w`, `-c`, … — bails to a safe miss; comm
/// and cgroup still apply. Flagged argv grammars are a documented
/// later step, not a guess.
fn direct_script_token(tokens: &[&[u8]]) -> Option<String> {
    let script = tokens.first()?;
    if script.starts_with(b"-") {
        return None;
    }
    capture_basename(script)
}

/// Documented separate-value `java` launcher flags: skipped with their
/// value so a classpath is never mistaken for the main class.
const JAVA_VALUE_FLAGS: &[&[u8]] = &[
    b"-cp",
    b"-classpath",
    b"--class-path",
    b"-p",
    b"--module-path",
    b"--upgrade-module-path",
    b"--add-modules",
    b"--add-exports",
    b"--add-opens",
    b"--add-reads",
    b"--patch-module",
];

/// Exit-without-running `java` flags, matched exactly: the launcher
/// prints and exits, so a trailing token never runs and never labels.
/// Bare `-X` prints the `-X` help and exits; every longer `-X...`
/// form continues and stays in the skip table below.
fn java_exits(token: &[u8]) -> bool {
    matches!(
        token,
        b"-version" | b"-fullversion" | b"-help" | b"-?" | b"-X"
    )
}

/// Attached (self-contained) single-dash `java` flags: skipped whole.
/// `-showversion` prints and continues, so the main class still runs
/// and still labels; it stays here, not in the exit set above.
fn java_attached(token: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"-D",
        b"-X",
        b"-agent",
        b"-javaagent",
        b"-splash",
        b"-ea",
        b"-da",
        b"-esa",
        b"-dsa",
        b"-verbose",
        b"-server",
        b"-client",
        b"-showversion",
    ];
    PREFIXES.iter().any(|prefix| token.starts_with(prefix))
}

/// Self-contained `--name=value` java launcher forms (the JDK
/// whitespace-option lists): the value rides the token, so the whole
/// token skips. Every other `--*=*` bails — notably
/// `--module=<m>/<class>`, after which the launcher hands every later
/// token to the application: skipping it would capture the first
/// application argument as the "main class".
const JAVA_EQ_FLAGS: &[&[u8]] = &[
    b"--class-path",
    b"--module-path",
    b"--upgrade-module-path",
    b"--add-modules",
    b"--enable-native-access",
    b"--limit-modules",
    b"--add-exports",
    b"--add-opens",
    b"--add-reads",
    b"--patch-module",
    b"--enable-final-field-mutation",
    b"--illegal-native-access",
    b"--illegal-final-field-mutation",
    b"--sun-misc-unsafe-memory-access",
    b"--finalization",
    b"--source",
];

/// `java` walker: `-jar` captures the jar basename; otherwise the first
/// non-flag token must be a dotted main class. Exit-without-running
/// flags bail; unknown flags bail.
fn java_token(tokens: &[&[u8]]) -> Option<String> {
    let mut index = 0;
    loop {
        let token = *tokens.get(index)?;
        if token == b"-jar" {
            let jar = tokens.get(index + 1)?;
            if jar.starts_with(b"-") || !jar.ends_with(b".jar") {
                return None;
            }
            return capture_basename(jar);
        }
        if JAVA_VALUE_FLAGS.contains(&token) {
            tokens.get(index + 1)?;
            index = index.checked_add(2)?;
            continue;
        }
        if token.starts_with(b"--") {
            if let Some(eq) = token.iter().position(|byte| *byte == b'=') {
                let name = &token[..eq];
                if JAVA_EQ_FLAGS.contains(&name) {
                    index = index.checked_add(1)?;
                    continue;
                }
            }
            return None;
        }
        if token.first() == Some(&b'-') {
            if java_exits(token) {
                return None;
            }
            if token.len() > 1 && java_attached(token) {
                index = index.checked_add(1)?;
                continue;
            }
            return None;
        }
        if token.is_empty() {
            return None;
        }
        return capture_dotted_ident(token);
    }
}

/// `node` flags taking a separate value: skipped with it.
const NODE_VALUE_FLAGS: &[&[u8]] = &[
    b"-r",
    b"--require",
    b"--import",
    b"--loader",
    b"--experimental-loader",
    b"--test-reporter",
    b"--test-reporter-destination",
    b"--env-file",
    b"--openssl-config",
    b"--redirect-warnings",
];

/// Curated known-boolean `node` flags (from `node --help`). Unknown bare
/// `--*` bails: a future value-taking flag must never leak its value.
const NODE_BOOL_FLAGS: &[&[u8]] = &[
    b"--inspect",
    b"--inspect-brk",
    b"--no-warnings",
    b"--no-deprecation",
    b"--pending-deprecation",
    b"--enable-source-maps",
    b"--test",
    b"--watch",
    b"--preserve-symlinks",
    b"--preserve-symlinks-main",
    b"--no-experimental-require-module",
    b"--experimental-vm-modules",
    b"--experimental-strip-types",
    b"--no-strip-types",
    b"--permission",
    b"--allow-addons",
    b"--allow-child-process",
    b"--allow-worker",
    b"--cpu-prof",
    b"--heap-prof",
];

/// Self-contained `--name=value` node forms: every `--name=...`
/// spelling `node --help` documents (v24; the `--inspect*` family takes
/// `[=...]`), except `--eval` (evaluated text, bails above) and `--run`
/// (package-script entry: later tokens are that script's arguments, not
/// node scripts), plus `--loader` (`=` acceptance probe-verified,
/// probe-r3). Each carries an attached value and leaves positional
/// parsing unchanged, so the whole token skips. Anything unlisted — V8
/// tuning flags, future options — bails to a safe miss.
const NODE_EQ_FLAGS: &[&[u8]] = &[
    b"--allow-fs-read",
    b"--allow-fs-write",
    b"--build-snapshot-config",
    b"--conditions",
    b"--cpu-prof-dir",
    b"--cpu-prof-interval",
    b"--cpu-prof-name",
    b"--diagnostic-dir",
    b"--disable-proto",
    b"--disable-warning",
    b"--dns-result-order",
    b"--env-file",
    b"--env-file-if-exists",
    b"--experimental-config-file",
    b"--experimental-loader",
    b"--experimental-package-map",
    b"--experimental-sea-config",
    b"--experimental-test-tag-filter",
    b"--heap-prof-dir",
    b"--heap-prof-interval",
    b"--heap-prof-name",
    b"--heapsnapshot-near-heap-limit",
    b"--heapsnapshot-signal",
    b"--icu-data-dir",
    b"--import",
    b"--input-type",
    b"--inspect",
    b"--inspect-brk",
    b"--inspect-port",
    b"--inspect-publish-uid",
    b"--inspect-wait",
    b"--loader",
    b"--localstorage-file",
    b"--max-http-header-size",
    b"--max-old-space-size-percentage",
    b"--network-family-autoselection-attempt-timeout",
    b"--openssl-config",
    b"--redirect-warnings",
    b"--report-dir",
    b"--report-filename",
    b"--report-signal",
    b"--require",
    b"--secure-heap",
    b"--secure-heap-min",
    b"--snapshot-blob",
    b"--test-concurrency",
    b"--test-coverage-branches",
    b"--test-coverage-exclude",
    b"--test-coverage-functions",
    b"--test-coverage-include",
    b"--test-coverage-lines",
    b"--test-global-setup",
    b"--test-isolation",
    b"--test-name-pattern",
    b"--test-random-seed",
    b"--test-reporter",
    b"--test-reporter-destination",
    b"--test-rerun-failures",
    b"--test-shard",
    b"--test-skip-pattern",
    b"--test-timeout",
    b"--title",
];

/// A node script token must look like a path: a script suffix or a `/`.
/// Bare extensionless names are indistinguishable from an unknown
/// value-taking flag's value, so they yield no hint.
fn node_scriptish(token: &[u8]) -> bool {
    const SUFFIXES: &[&[u8]] = &[b".js", b".mjs", b".cjs", b".ts", b".mts", b".cts"];
    SUFFIXES.iter().any(|suffix| token.ends_with(suffix)) || token.contains(&b'/')
}

/// `node` walker. `-e`/`--eval`/`-p`/`--print` abort: evaluated text is
/// never captured. `-h`/`-v` print and exit, so they bail too.
fn node_token(tokens: &[&[u8]]) -> Option<String> {
    let mut index = 0;
    loop {
        let token = *tokens.get(index)?;
        if token == b"--" {
            let script = tokens.get(index + 1)?;
            if !node_scriptish(script) {
                return None;
            }
            return capture_basename(script);
        }
        if token == b"-" || token.is_empty() {
            return None;
        }
        if token == b"-e" || token == b"-p" || token == b"--eval" || token == b"--print" {
            return None;
        }
        if NODE_VALUE_FLAGS.contains(&token) {
            tokens.get(index + 1)?;
            index = index.checked_add(2)?;
            continue;
        }
        if token.starts_with(b"--") {
            if let Some(eq) = token.iter().position(|byte| *byte == b'=') {
                // `--eval=<code>` / `--print=<expr>` evaluate inline
                // text: no script runs (after `--print=` the next token
                // is itself evaluated as code), so bail before the
                // tabled self-contained skip.
                let name = &token[..eq];
                if name == b"--eval" || name == b"--print" {
                    return None;
                }
                if NODE_EQ_FLAGS.contains(&name) {
                    index = index.checked_add(1)?;
                    continue;
                }
                return None;
            }
            if NODE_BOOL_FLAGS.contains(&token) {
                index = index.checked_add(1)?;
                continue;
            }
            return None;
        }
        if token[0] == b'-' && token.len() > 1 {
            // `-h`/`-v` print and exit: the trailing token never runs.
            // `-c` names the checked file and `-i` runs the script
            // before the REPL, so both keep the hint.
            if matches!(token, b"-h" | b"-v") {
                return None;
            }
            if matches!(token, b"-c" | b"-i") {
                index = index.checked_add(1)?;
                continue;
            }
            return None;
        }
        if !node_scriptish(token) {
            return None;
        }
        return capture_basename(token);
    }
}

/// One grammar-proven argv token for a tabled interpreter, if any.
fn argv_token(interpreter: Interpreter, cmdline: &[u8]) -> Option<String> {
    let tokens = complete_tokens(cmdline);
    let args = tokens.get(1..)?;
    match interpreter {
        Interpreter::Python => python_token(args),
        Interpreter::Java => java_token(args),
        Interpreter::Node => node_token(args),
        Interpreter::Perl | Interpreter::Ruby => direct_script_token(args),
    }
}

/// Whether a cgroup path component is container/pod-shaped (DR04 owns
/// that display under its opt-in): never a default-on hint source.
/// Every component of the `0::` path is screened, not just the leaf: a
/// container running its own systemd nests services under container
/// scopes, and those service names stay behind the opt-in too.
fn cgroup_container_shaped(component: &str) -> bool {
    component.contains("kubepods")
        || component.contains("libpod")
        || component.contains("podman")
        || component.contains("lxc.payload.")
        || component.contains("systemd-nspawn@")
        || component.starts_with("docker-")
        || component.starts_with("crio-")
        || component.starts_with("cri-")
        || component.starts_with("containerd-")
}

/// Whether `text` is a snap/scope name word (`[a-z0-9-]+`, nonempty).
fn is_name_word(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Compose a hint, enforcing the `NAME_MAX` bound on the final value:
/// composed values such as `snap <snap>` are longer than the leaf they
/// parse from, so the bound is checked here, not just at the leaf.
fn bounded_hint(value: String, source: AppHintSource) -> Option<AppHint> {
    if value.len() > HINT_VALUE_MAX_BYTES {
        return None;
    }
    Some(AppHint { value, source })
}

/// Whether a `0::` path component is the user-manager service,
/// exactly `user@<digits>.service`.
fn is_user_manager_service(component: &str) -> bool {
    component
        .strip_prefix("user@")
        .and_then(|rest| rest.strip_suffix(".service"))
        .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Leaf-of-`0::` cgroup hint: `snap <snap>` for snap scopes, the unit
/// name for services, the opaque leaf for `app-*.scope`. Generic
/// sessions, slices, and container shapes yield nothing.
fn cgroup_hint(cgroup: &str) -> Option<AppHint> {
    let line = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    if line
        .split('/')
        .any(|component| cgroup_container_shaped(component.trim_end()))
    {
        return None;
    }
    let mut parts = line.rsplit('/').filter(|part| !part.is_empty());
    let leaf = parts.next()?;
    // Structural rule: the leaf is accepted only when every ancestor
    // is a plain host nesting level — ending in `.slice`, except at
    // most one `user@<digits>.service`. Container scopes, container
    // services and cgroupfs directories refuse the leaf no matter
    // what the name list above knows.
    let mut user_managers = 0;
    for ancestor in parts {
        let ancestor = ancestor.trim_end();
        if is_user_manager_service(ancestor) {
            user_managers += 1;
        } else if !ancestor.ends_with(".slice") {
            return None;
        }
    }
    if user_managers > 1 {
        return None;
    }
    let leaf = leaf.trim_end();
    if leaf.is_empty() || leaf.len() > HINT_VALUE_MAX_BYTES {
        return None;
    }
    if let Some(scope) = leaf.strip_suffix(".scope") {
        if let Some(rest) = scope.strip_prefix("snap.") {
            let (snap, app_id) = rest.split_once('.')?;
            // Only the snap name is displayed; the app/instance part is
            // validated, never published.
            let (app, _id) = app_id.split_once('-')?;
            if !is_name_word(snap) || !is_name_word(app) {
                return None;
            }
            return bounded_hint(format!("snap {snap}"), AppHintSource::Snap);
        }
        if leaf.starts_with("app-") {
            return bounded_hint(scope.to_string(), AppHintSource::Unit);
        }
        return None;
    }
    if let Some(unit) = leaf.strip_suffix(".service") {
        if unit.is_empty() || unit.starts_with("user@") {
            return None;
        }
        // Template instances take the instance id as an argument
        // (`job@tenant.service`): publish the template name only.
        let unit = match unit.split_once('@') {
            Some((prefix, _)) if !prefix.is_empty() => format!("{prefix}@"),
            Some(_) => return None,
            None => unit.to_string(),
        };
        return bounded_hint(unit, AppHintSource::Unit);
    }
    None
}

/// Script-position token for the comm cross-check: `argv[1]`, or
/// `argv[2]` when `argv[1]` is a single dash-led shebang argument (the
/// kernel passes at most one: `perl -w` / `ruby -w` shebangs put the
/// script at `argv[2]`).
fn comm_script_token<'a>(args: &[&'a [u8]]) -> Option<&'a [u8]> {
    let first = *args.first()?;
    if first.len() > 1 && first.starts_with(b"-") {
        args.get(1).copied()
    } else {
        Some(first)
    }
}

/// Whether `comm` is the name the kernel set at exec: it must equal the
/// first 15 bytes (`TASK_COMM_LEN`) of the basename of the
/// script-position token from the same cmdline sample. comm is writable
/// by the process (`$0`, prctl), and a rewritten title leaves no
/// script-position token whose basename matches — so an unmatched comm
/// is never published.
fn comm_matches_script(comm: &str, cmdline: &[u8]) -> bool {
    let tokens = complete_tokens(cmdline);
    let args = match tokens.get(1..) {
        Some(args) => args,
        None => return false,
    };
    let script = match comm_script_token(args) {
        Some(script) => script,
        None => return false,
    };
    let text = String::from_utf8_lossy(script);
    let base = match basename_of(&text) {
        Some(base) => base,
        None => return false,
    };
    let bytes = base.as_bytes();
    comm.as_bytes() == &bytes[..bytes.len().min(15)]
}

/// Pure selection over already-read facts.
///
/// Only a tabled runtime gets any hint: shells and native exes keep
/// the plain name (owner ruling 2026-11-08). Precedence: grammar-proven
/// argv token, then comm (python/perl/ruby, only when it matches the
/// script-position token of the same cmdline sample), then the cgroup
/// leaf of an admitted runtime. A hint equal to the exe basename
/// carries no information and is dropped. `None` (missing/unreadable)
/// inputs yield `None`: the bare label as today.
pub(crate) fn app_hint_for(
    exe_path: Option<&str>,
    comm: Option<&str>,
    cmdline: Option<&[u8]>,
    cgroup: Option<&str>,
) -> Option<AppHint> {
    let basename = exe_path.and_then(basename_of)?;
    let interpreter = classify_interpreter(basename)?;
    if let Some(cmdline) = cmdline
        && let Some(value) = argv_token(interpreter, cmdline)
        && value != basename
    {
        return Some(AppHint {
            value,
            source: AppHintSource::Argv,
        });
    }
    if comm_eligible(interpreter)
        && let Some(comm) = comm
        && let Some(cmdline) = cmdline
    {
        let comm = comm.trim_end_matches(['\n', '\0']);
        if !comm.is_empty()
            && comm != basename
            && comm.len() <= HINT_VALUE_MAX_BYTES
            && comm_matches_script(comm, cmdline)
        {
            return Some(AppHint {
                value: comm.to_string(),
                source: AppHintSource::Comm,
            });
        }
    }
    let hint = cgroup_hint(cgroup?)?;
    if hint.value == basename {
        return None;
    }
    Some(hint)
}

/// `comm` of `pid` without its trailing newline, if readable.
pub(crate) fn read_comm(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(text.trim_end_matches(['\n', '\0']).to_string())
}

/// One bounded `/proc/<pid>/cmdline` prefix read (at most
/// `CMDLINE_PREFIX_BYTES` plus one probe byte). The whole file is never
/// loaded: argv can approach `ARG_MAX`.
fn read_cmdline_once(pid: u32) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
    let mut prefix = Vec::new();
    file.take((CMDLINE_PREFIX_BYTES + 1) as u64)
        .read_to_end(&mut prefix)
        .ok()?;
    prefix.truncate(CMDLINE_PREFIX_BYTES);
    Some(prefix)
}

/// Agreeing pair of cmdline reads, else nothing: one sample is
/// several `read()` calls, so a title rewrite landing mid-sample can
/// tear original argv bytes and title bytes into one token. Two
/// byte-equal samples prove the title was stable across the reads.
fn stable_cmdline_sample(first: Option<Vec<u8>>, second: Option<Vec<u8>>) -> Option<Vec<u8>> {
    match (first, second) {
        (Some(first), Some(second)) if first == second => Some(first),
        _ => None,
    }
}

/// Bounded prefix of `/proc/<pid>/cmdline`, sampled twice: the two
/// samples must agree byte for byte, else there is no usable sample.
pub(crate) fn read_cmdline_prefix(pid: u32) -> Option<Vec<u8>> {
    stable_cmdline_sample(read_cmdline_once(pid), read_cmdline_once(pid))
}

/// `/proc/<pid>/cgroup` text, defensively bounded (the file is a few
/// lines; anything larger is not parsed).
pub(crate) fn read_cgroup_text(pid: u32) -> Option<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(format!("/proc/{pid}/cgroup")).ok()?;
    let mut text = String::new();
    file.take(65536).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Whether the sampled process generation is intact: the start time
/// read before the comm/cmdline/cgroup reads must equal the one read
/// after. Both must be present — an unreadable generation is dropped,
/// like an unreadable exe. (A same-binary re-exec inside the window
/// keeps both, so the label stays a point sample; see below.)
fn sampled_generation_intact(before: Option<u64>, after: Option<u64>) -> bool {
    matches!((before, after), (Some(t0), Some(t1)) if t0 == t1)
}

/// Sample one admission hint for `pid` beside its already-read `exe`,
/// under the held admission pin.
///
/// A fallback pin without a pidfd samples nothing: the start-time
/// check below is tick-granular and cannot exclude a same-tick reuse.
/// The retained pidfd must also poll live before the reads and after
/// the final validation — holding it preserves the old reference,
/// not the numeric PID's allocation. Without a readable exe there is
/// no hint and no read. cmdline and the
/// cgroup text are read only for a tabled runtime, comm only for
/// python/perl/ruby; shells and native exes get no read at all. The exe
/// identity and the process start time are re-read after sampling and
/// must match `admitted_start_time` — the generation admission pinned
/// — so an exec or pid reuse under the reads drops the hint instead of
/// attributing one image's or generation's facts to another.
/// The label is sampled once: a same-binary re-exec inside the sample
/// window keeps a stale label.
pub(crate) fn sample_for_pid(
    pid: u32,
    exe: Option<&crate::discovery::caller_registry::ExeIdentity>,
    admitted_start_time: Option<u64>,
    pin: &crate::process::PidPin,
) -> Option<AppHint> {
    sample_for_pid_with_proc(pid, exe, admitted_start_time, pin, pid)
}

/// Sample one admission hint, reading the numeric `/proc` entries of
/// `proc_pid` while the admission pin still names `pid`. Production
/// always passes `proc_pid == pid`; tests redirect the numeric reads
/// to a live replacement to model numeric PID reuse after the
/// original exits.
fn sample_for_pid_with_proc(
    pid: u32,
    exe: Option<&crate::discovery::caller_registry::ExeIdentity>,
    admitted_start_time: Option<u64>,
    pin: &crate::process::PidPin,
    proc_pid: u32,
) -> Option<AppHint> {
    sample_for_pid_with_proc_hook(pid, exe, admitted_start_time, pin, proc_pid, || {})
}

/// Sample one admission hint, running the one-shot
/// `after_pre_read_poll` hook after the pre-read liveness poll and
/// before the numeric reads. Production passes a no-op; tests kill and
/// reap the original there to model death inside the sample window.
fn sample_for_pid_with_proc_hook(
    pid: u32,
    exe: Option<&crate::discovery::caller_registry::ExeIdentity>,
    admitted_start_time: Option<u64>,
    pin: &crate::process::PidPin,
    proc_pid: u32,
    mut after_pre_read_poll: impl FnMut(),
) -> Option<AppHint> {
    // Without the admission pidfd there is no exact reuse check: the
    // start-time comparison below is tick-granular and would accept a
    // same-tick same-binary reuse inside the sample window. Refuse the
    // label — and read nothing — instead of risking another
    // generation's facts.
    if pin.pidfd().is_err() {
        return None;
    }
    // The pin must name the sampled pid, and the original must still
    // be alive: holding the old pidfd preserves its reference, not
    // the numeric PID's allocation, so a same-exe same-tick
    // replacement would pass every numeric comparison below. Poll
    // errors fail closed (`still_the_same` is false unless the poll
    // reports live).
    if pin.pid() != pid {
        return None;
    }
    if !pin.still_the_same() {
        return None;
    }
    after_pre_read_poll();
    let exe = exe?;
    let basename = exe.path.as_deref().and_then(basename_of);
    let interpreter = basename.and_then(classify_interpreter);
    let start_before = crate::process::process_start_time(proc_pid).ok();
    let comm = match interpreter {
        Some(interpreter) if comm_eligible(interpreter) => read_comm(proc_pid),
        _ => None,
    };
    let (cmdline, cgroup) = match interpreter {
        Some(_) => (read_cmdline_prefix(proc_pid), read_cgroup_text(proc_pid)),
        None => (None, None),
    };
    let hint = app_hint_for(
        exe.path.as_deref(),
        comm.as_deref(),
        cmdline.as_deref(),
        cgroup.as_deref(),
    )?;
    // TOCTOU close: the sampled facts belong to the admitted image and
    // generation only if neither changed under the reads.
    let current = crate::discovery::caller_registry::read_exe_identity(proc_pid)?;
    if current != *exe {
        return None;
    }
    // The generation admission pinned must be the generation sampled:
    // with the intact check below this requires
    // before == after == admitted.
    if admitted_start_time != start_before {
        return None;
    }
    if !sampled_generation_intact(
        start_before,
        crate::process::process_start_time(proc_pid).ok(),
    ) {
        return None;
    }
    // Liveness close: the original may have exited under the numeric
    // reads and the pid been reused since the pre-read poll, so the
    // retained pidfd must still be live after the final validation.
    if !pin.still_the_same() {
        return None;
    }
    Some(hint)
}

#[cfg(test)]
mod tests;
