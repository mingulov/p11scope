
#[test]
fn discover_input_v1_candidate_only_rejects_final_review_gaps() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = repo.join("scripts/receipt-build-subject.py");
    let driver = r##"
import hashlib
import importlib.util
import os
import stat
import sys
import tempfile

spec = importlib.util.spec_from_file_location("receipt_build_subject", sys.argv[1])
if spec is None or spec.loader is None:
    raise SystemExit("could not import receipt build-subject script")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

labels = [
    "alias-map-direct-read",
    "alias-read-direct-exec",
    "odirectory-regular",
    "odirectory-rdwr",
    "getdents-nonreadable-directory",
    "mmap-directory",
    "trace-separator-fs",
    "trace-separator-gs",
    "trace-separator-rs",
    "trace-separator-us",
    "read-malformed-escape",
    "read-raw-control",
    "read-empty-payload",
    "read-valid-escape-control",
    "write-malformed-escape",
    "write-raw-control",
    "write-empty-payload",
    "write-valid-escape-control",
    "surrogate-encoder",
    "surrogate-root",
    "surrogate-vendor",
    "open-create-mode",
    "openat-create-mode",
    "openat2-create-mode",
    "open-create-missing-mode",
    "openat-create-missing-mode",
    "openat2-create-missing-mode",
    "open-no-create-mode",
    "openat-no-create-mode",
    "openat2-no-create-mode",
    "structural-ancestor-sibling-churn",
    "vendor-anchor-pre-evidence-churn",
    "unobserved-anchor-sibling-churn",
    "build-root-ephemeral-churn",
    "build-provisional-enoent-ephemeral-churn",
    "build-root-final-nonempty",
    "cached-enotdir-blocker-replacement",
    "cached-enoent-parent-replacement",
    "absent-symlink-two-reads",
    "absent-symlink-final-metadata",
    "build-enoent-before-create",
    "build-enoent-after-create",
    "present-regular-final-metadata",
    "created-output-probe",
    "build-success-probe-unowned",
    "hardlinked-symlink-chain",
    "symlink-dotdot-decoy",
    "dirfd-fchdir-held-target",
    "open-only-probe-read-control",
    "same-locator-symlink-repetition",
    "symlink-depth-40-success",
    "absent-enoent-dotdot-floor",
    "absent-enoent-dotdot-above-floor",
    "absent-enotdir-dotdot-floor",
    "absent-enotdir-dotdot-above-floor",
    "event-time-evidence-baseline",
    "ledger-symlink-size-zero",
    "ledger-symlink-size-4097",
    "ledger-directory-size-4194305",
    "root-enoent-parent-full-identity",
    "absent-final-boundary",
    "absent-final-boundary-replaced",
    "relation-open-replacement",
    "external-post-s2-full-identity",
]
failures = {label: [] for label in labels}
deferred = {"external-post-s2-full-identity": "formal-review-only: no deterministic public seam without ptrace"}


def failure(label, reason):
    failures[label].append(reason)


def tree(root):
    entries = []

    def visit(path):
        value = os.lstat(path)
        mode = stat.S_IMODE(value.st_mode)
        if stat.S_ISDIR(value.st_mode):
            kind, content = "directory", None
        elif stat.S_ISREG(value.st_mode):
            kind, content = "regular", open(path, "rb").read()
        elif stat.S_ISLNK(value.st_mode):
            kind, content = "symlink", os.fsencode(os.readlink(path))
        else:
            kind, content = "other", None
        entries.append((
            os.fsencode(os.path.relpath(path, root)),
            kind,
            mode,
            value.st_dev,
            value.st_ino,
            value.st_uid,
            value.st_gid,
            value.st_nlink,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
            content,
        ))
        if kind == "directory":
            for child in sorted(os.scandir(path), key=lambda entry: os.fsencode(entry.name)):
                visit(child.path)

    visit(root)
    return tuple(entries)


def fixture(root):
    os.chmod(root, 0o700)
    repo = os.path.join(root, "repo")
    vendor = os.path.join(repo, "vendor")
    build = os.path.join(root, "build")
    stable = os.path.join(root, "stable")
    nightly = os.path.join(root, "nightly")
    for path in (repo, vendor, build, stable, nightly):
        os.mkdir(path)
        os.chmod(path, 0o700 if path == build else 0o755)
    directory = os.path.join(repo, "directory")
    os.mkdir(directory)
    os.chmod(directory, 0o755)

    def write(path, data, mode=0o644):
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, mode)

    write(os.path.join(repo, "input"), b"data")
    write(os.path.join(directory, "entry"), b"entry")
    dynamic = os.path.join(root, "dynamic")
    tool = os.path.join(root, "tool")
    write(dynamic, b"data")
    write(tool, b"data", 0o755)
    write(os.path.join(stable, "stable"), b"data")
    write(os.path.join(nightly, "nightly"), b"data")
    return {
        "root": root,
        "repo": repo,
        "vendor": vendor,
        "build": build,
        "stable": stable,
        "nightly": nightly,
        "directory": directory,
        "input": os.path.join(repo, "input"),
        "dynamic": dynamic,
        "tool": tool,
    }


def values(paths, **overrides):
    result = dict(
        root_pid=100,
        initial_cwd=paths["repo"],
        repo_root=paths["repo"],
        vendor_relative="vendor",
        build_root=paths["build"],
        stable_sysroot_root=paths["stable"],
        nightly_sysroot_root=paths["nightly"],
    )
    result.update(overrides)
    return result


def discover(paths, trace, **overrides):
    return module.discover_input_v1(trace, **values(paths, **overrides))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def locator(path, namespace):
    if namespace == "external":
        return f"external:{path}"
    return f"{namespace}:/{os.path.basename(path)}"


def regular_row(path, klass, access, namespace):
    value = os.stat(path, follow_symlinks=False)
    data = open(path, "rb").read()
    return (klass, access, "present", f"{stat.S_IMODE(value.st_mode):04o}", str(len(data)), digest(data), locator(path, namespace))


def symlink_row(path, namespace):
    value = os.lstat(path)
    data = os.fsencode(os.readlink(path))
    return ("symlink", "probe", "present", f"{stat.S_IMODE(value.st_mode):04o}", str(len(data)), digest(data), locator(path, namespace))


def ledger(rows):
    rows = sorted(rows, key=lambda row: row[-1].encode("utf-8"))
    return b"".join(
        ("\t".join(("input-v1", str(index), *row)) + "\n").encode("utf-8")
        for index, row in enumerate(rows)
    )


def exit_trace(pid=100):
    return f"{pid} +++ exited with 0 +++\n".encode("ascii")


def read_trace(paths, payload, count, result=None):
    if result is None:
        result = count
    return (
        f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 3\n'.encode("ascii")
        + b'100 read(3, "' + payload + f'", {count}) = {result}\n'.encode("ascii")
        + b"100 close(3) = 0\n100 +++ exited with 0 +++\n"
    )


def write_trace(paths, payload, count, result=None):
    if result is None:
        result = count
    return (
        f'100 openat(AT_FDCWD, "{paths["build"]}/generated", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 3\n'.encode("ascii")
        + b'100 write(3, "' + payload + f'", {count}) = {result}\n'.encode("ascii")
        + b"100 close(3) = 0\n"
        + f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'.encode("ascii")
        + b'100 read(4, "data", 4) = 4\n100 close(4) = 0\n100 +++ exited with 0 +++\n'
    )


def run_trace(label, build_trace, *, expected=None, expected_error=None, **overrides):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        before = tree(root)
        try:
            actual = discover(paths, build_trace(paths), **overrides)
        except BaseException as exc:
            if expected_error is None:
                failure(label, f"expected success, got {type(exc).__name__}: {exc}")
            elif type(exc) is not expected_error:
                failure(label, f"expected {expected_error.__name__}, got {type(exc).__name__}: {exc}")
        else:
            if expected_error is not None:
                failure(label, f"accepted invalid input, expected {expected_error.__name__}")
            elif actual != expected:
                failure(label, f"ledger mismatch: {actual!r}")
        if tree(root) != before:
            failure(label, "fixture changed")


def run_operation(label, operation, *, expected_error):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        before = tree(root)
        try:
            operation(paths)
        except BaseException as exc:
            if type(exc) is not expected_error:
                failure(label, f"expected {expected_error.__name__}, got {type(exc).__name__}: {exc}")
        else:
            failure(label, f"accepted invalid input, expected {expected_error.__name__}")
        if tree(root) != before:
            failure(label, "fixture changed")


# Resolved aliases combine access by the resolved target, while retaining one
# symlink probe row per alias.
def map_alias_trace(paths):
    alias = os.path.join(paths["repo"], "map-link")
    return (
        f'100 openat(AT_FDCWD, "{alias}", O_RDONLY|O_CLOEXEC) = 3\n'
        "100 mmap(NULL, 4, PROT_READ, MAP_PRIVATE, 3, 0) = 0\n"
        "100 munmap(0, 4) = 0\n"
        "100 close(3) = 0\n"
        f'100 openat(AT_FDCWD, "{paths["dynamic"]}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "data", 4) = 4\n'
        "100 close(4) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii")


def map_alias_expected(paths):
    alias = os.path.join(paths["repo"], "map-link")
    return ledger([
        regular_row(paths["dynamic"], "dynamic", "read", "external"),
        symlink_row(alias, "repo"),
    ])


with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-alias-map-") as root:
    paths = fixture(root)
    alias = os.path.join(paths["repo"], "map-link")
    os.symlink(paths["dynamic"], alias)
    before = tree(root)
    try:
        actual = discover(paths, map_alias_trace(paths))
    except BaseException as exc:
        failure("alias-map-direct-read", f"expected success, got {type(exc).__name__}: {exc}")
    else:
        expected = map_alias_expected(paths)
        if actual != expected:
            failure("alias-map-direct-read", f"ledger mismatch: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("alias-map-direct-read", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            if len(records) != 2 or sum(record.klass == "symlink" for record in records) != 1:
                failure("alias-map-direct-read", "resolved alias emitted duplicate or missing rows")
    if tree(root) != before:
        failure("alias-map-direct-read", "fixture changed")


def exec_alias_trace(paths):
    alias = os.path.join(paths["repo"], "exec-link")
    return (
        f'100 openat(AT_FDCWD, "{alias}", O_RDONLY|O_CLOEXEC) = 3\n'
        '100 read(3, "data", 4) = 4\n'
        "100 close(3) = 0\n"
        f'100 execve("{paths["tool"]}", ["tool"], []) = 0\n'
        "100 +++ exited with 0 +++\n"
    ).encode("ascii")


with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-alias-exec-") as root:
    paths = fixture(root)
    alias = os.path.join(paths["repo"], "exec-link")
    os.symlink(paths["tool"], alias)
    before = tree(root)
    try:
        actual = discover(paths, exec_alias_trace(paths))
    except BaseException as exc:
        failure("alias-read-direct-exec", f"expected success, got {type(exc).__name__}: {exc}")
    else:
        expected = ledger([
            regular_row(paths["tool"], "tool", "read-execute", "external"),
            symlink_row(alias, "repo"),
        ])
        if actual != expected:
            failure("alias-read-direct-exec", f"ledger mismatch: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("alias-read-direct-exec", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            if len(records) != 2 or sum(record.klass == "symlink" for record in records) != 1:
                failure("alias-read-direct-exec", "resolved alias emitted duplicate or missing rows")
    if tree(root) != before:
        failure("alias-read-direct-exec", "fixture changed")


# Classification and descriptor state errors are public errors, not successful
# ledger rows.
run_trace(
    "odirectory-regular",
    lambda p: (
        f'100 openat(AT_FDCWD, "{p["input"]}", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 3\n'
        "100 close(3) = 0\n"
        f'100 openat(AT_FDCWD, "{p["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "data", 4) = 4\n'
        "100 close(4) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii"),
    expected_error=module.MutationError,
)
run_trace(
    "getdents-nonreadable-directory",
    lambda p: (
        f'100 openat(AT_FDCWD, "{p["directory"]}", O_WRONLY|O_DIRECTORY|O_CLOEXEC) = 3\n'
        "100 getdents64(3, 0x7f, 32768) = 0\n100 close(3) = 0\n"
        f'100 openat(AT_FDCWD, "{p["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "data", 4) = 4\n'
        "100 close(4) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii"),
    expected_error=module.FormatError,
)
run_trace(
    "odirectory-rdwr",
    lambda p: (
        f'100 openat(AT_FDCWD, "{p["directory"]}", O_RDWR|O_DIRECTORY|O_CLOEXEC) = 3\n'
        "100 getdents64(3, 0x7f, 32768) = 0\n100 close(3) = 0\n"
        f'100 openat(AT_FDCWD, "{p["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "data", 4) = 4\n100 close(4) = 0\n100 +++ exited with 0 +++\n'
    ).encode("ascii"),
    expected_error=module.FormatError,
)
run_trace(
    "mmap-directory",
    lambda p: (
        f'100 openat(AT_FDCWD, "{p["directory"]}", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 3\n'
        "100 mmap(NULL, 1, PROT_READ, MAP_PRIVATE, 3, 0) = 0\n"
        "100 munmap(0, 1) = 0\n100 close(3) = 0\n"
        f'100 openat(AT_FDCWD, "{p["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "data", 4) = 4\n'
        "100 close(4) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii"),
    expected_error=module.FormatError,
)


base_read_trace = lambda p: read_trace(p, b"data", 4)
for name, separator in (("fs", 0x1C), ("gs", 0x1D), ("rs", 0x1E), ("us", 0x1F)):
    run_trace(
        f"trace-separator-{name}",
        lambda p, separator=separator: base_read_trace(p).replace(b"\n", bytes((separator,)), 1),
        expected_error=module.FormatError,
    )


run_trace("read-malformed-escape", lambda p: read_trace(p, b"bad\\q", 4), expected_error=module.FormatError)
run_trace("read-raw-control", lambda p: read_trace(p, b"bad\x01", 4), expected_error=module.FormatError)


def read_expected_for(paths):
    return ledger([regular_row(paths["input"], "repo", "read", "repo")])


def run_read_success(label, payload, count):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        before = tree(root)
        try:
            actual = discover(paths, read_trace(paths, payload, count))
        except BaseException as exc:
            failure(label, f"expected success, got {type(exc).__name__}: {exc}")
        else:
            expected = read_expected_for(paths)
            if actual != expected:
                failure(label, f"ledger mismatch: {actual!r}")
        if tree(root) != before:
            failure(label, "fixture changed")


run_read_success("read-empty-payload", b"", 0)
run_read_success("read-valid-escape-control", b"\\x01\\x1f", 2)
run_trace("write-malformed-escape", lambda p: write_trace(p, b"\\q", 1), expected_error=module.FormatError)
run_trace("write-raw-control", lambda p: write_trace(p, b"bad\x01", 4), expected_error=module.FormatError)


def write_expected_for(paths):
    return ledger([regular_row(paths["input"], "repo", "read", "repo")])


for label, payload, count in (
    ("write-empty-payload", b"", 0),
    ("write-valid-escape-control", b"\\x01\\x1f", 2),
):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        before = tree(root)
        try:
            actual = discover(paths, write_trace(paths, payload, count))
        except BaseException as exc:
            failure(label, f"expected success, got {type(exc).__name__}: {exc}")
        else:
            expected = write_expected_for(paths)
            if actual != expected:
                failure(label, f"ledger mismatch: {actual!r}")
        if tree(root) != before:
            failure(label, "fixture changed")


def surrogate_encoder(paths):
    module.encode_ledger([
        module.InputRecord(0, "repo", "read", "present", 0o644, 4, digest(b"data"), "repo:/\ud800")
    ])


run_operation("surrogate-encoder", surrogate_encoder, expected_error=module.FormatError)
run_operation(
    "surrogate-root",
    lambda p: discover(p, exit_trace(), repo_root=os.path.join(p["root"], "\ud800")),
    expected_error=module.FormatError,
)
run_operation("surrogate-vendor", lambda p: discover(p, exit_trace(), vendor_relative="\ud800"), expected_error=module.FormatError)


def input_tail(paths, fd=4):
    return (
        f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = {fd}\n'
        f'100 read({fd}, "data", 4) = 4\n'
        f"100 close({fd}) = 0\n100 +++ exited with 0 +++\n"
    )


def mode_trace(paths, syscall, *, create, mode_present):
    flags = "O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC" if create else "O_RDONLY|O_CLOEXEC"
    if create:
        path = os.path.join(paths["build"], "mode-output")
    else:
        path = paths["input"]
    mode = ", 0600" if mode_present and syscall != "openat2" else ""
    if syscall == "open":
        call = f'100 open("{path}", {flags}{mode}) = 3\n'
    elif syscall == "openat":
        call = f'100 openat(AT_FDCWD, "{path}", {flags}{mode}) = 3\n'
    else:
        struct_mode = ", mode=0600" if mode_present else ""
        call = f'100 openat2(AT_FDCWD, "{path}", {{ flags={flags}{struct_mode}, resolve=0 }}, 24) = 3\n'
    if create:
        return (call + "100 close(3) = 0\n" + input_tail(paths)).encode("ascii")
    return (call + '100 read(3, "data", 4) = 4\n100 close(3) = 0\n100 +++ exited with 0 +++\n').encode("ascii")


def mode_expected(paths):
    return ledger([regular_row(paths["input"], "repo", "read", "repo")])


def run_mode_success(label, syscall):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        before = tree(root)
        try:
            actual = discover(paths, mode_trace(paths, syscall, create=True, mode_present=True))
        except BaseException as exc:
            failure(label, f"expected success, got {type(exc).__name__}: {exc}")
        else:
            if actual != mode_expected(paths):
                failure(label, f"ledger mismatch: {actual!r}")
        if tree(root) != before:
            failure(label, "fixture changed")


for syscall in ("open", "openat", "openat2"):
    run_mode_success(f"{syscall}-create-mode", syscall)

for syscall in ("open", "openat", "openat2"):
    run_trace(
        f"{syscall}-create-missing-mode",
        lambda p, syscall=syscall: mode_trace(p, syscall, create=True, mode_present=False),
        expected_error=module.FormatError,
    )
    run_trace(
        f"{syscall}-no-create-mode",
        lambda p, syscall=syscall: mode_trace(p, syscall, create=False, mode_present=True),
        expected_error=module.FormatError,
    )


# Sibling churn changes structural-directory metadata without replacing its
# edge. Exercise it once between lstat and open, and once before the final edge
# walk; a valid external read still has a literal one-row ledger.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-structural-ancestor-sibling-churn-") as root:
    paths = fixture(root)
    expected = ledger([regular_row(paths["dynamic"], "tool", "read", "external")])
    markers = [
        os.path.join(root, "structural-churn-during-custody"),
        os.path.join(root, "structural-churn-after-custody"),
    ]
    seams = {"acquire": False, "post_custody": False}
    active = [True]

    def churn(path):
        os.mkdir(path)
        os.rmdir(path)

    def audit_structural(event, args):
        if not active[0] or event != "open" or not args:
            return
        try:
            path = os.fsdecode(args[0])
        except (TypeError, ValueError):
            return
        if not seams["acquire"] and path == os.path.basename(root):
            seams["acquire"] = True
            churn(markers[0])
        elif seams["acquire"] and not seams["post_custody"] and path == "dynamic":
            seams["post_custody"] = True
            churn(markers[1])

    sys.addaudithook(audit_structural)
    try:
        try:
            actual = discover(paths, (
                f'100 openat(AT_FDCWD, "{paths["dynamic"]}", O_RDONLY|O_CLOEXEC) = 3\n'
                '100 read(3, "data", 4) = 4\n'
                "100 close(3) = 0\n100 +++ exited with 0 +++\n"
            ).encode("ascii"))
        except BaseException as exc:
            failure("structural-ancestor-sibling-churn", f"expected success, got {type(exc).__name__}: {exc}")
        else:
            if actual != expected:
                failure("structural-ancestor-sibling-churn", f"ledger mismatch: {actual!r}")
    finally:
        active[0] = False
        for marker in markers:
            if os.path.isdir(marker):
                os.rmdir(marker)
    if not seams["acquire"]:
        failure("structural-ancestor-sibling-churn", "acquisition churn seam was not reached")
    if not seams["post_custody"]:
        failure("structural-ancestor-sibling-churn", "post-custody churn seam was not reached")
    if any(os.path.exists(marker) for marker in markers):
        failure("structural-ancestor-sibling-churn", "churn marker was not cleaned up")


# The vendor anchor is structural-only until its exact directory probe. A
# create/remove cycle after anchor custody but before trace evidence must not
# make that valid empty-directory probe fail.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-vendor-anchor-pre-evidence-churn-") as root:
    paths = fixture(root)
    expected = ledger([("directory", "probe", "present", "0755", "0", digest(b""), "vendor:/")])
    marker = os.path.join(paths["vendor"], "pre-evidence-churn")
    seam = [False]
    real_listdir = os.listdir
    build_identity = os.stat(paths["build"], follow_symlinks=False)
    before = tuple((*entry[:9], entry[11]) for entry in tree(root))

    def listdir_vendor_anchor(target):
        result = real_listdir(target)
        if not seam[0] and isinstance(target, int):
            value = os.fstat(target)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                if result:
                    raise AssertionError("build root was not initially empty")
                os.mkdir(marker)
                os.rmdir(marker)
                seam[0] = True
        return result

    module.os.listdir = listdir_vendor_anchor
    try:
        try:
            actual = discover(paths, (
                f'100 openat(AT_FDCWD, "{paths["vendor"]}", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 3\n'
                "100 close(3) = 0\n100 +++ exited with 0 +++\n"
            ).encode("ascii"))
        except BaseException as exc:
            failure("vendor-anchor-pre-evidence-churn", f"expected success, got {type(exc).__name__}: {exc}")
        else:
            if actual != expected:
                failure("vendor-anchor-pre-evidence-churn", f"ledger mismatch: {actual!r}")
    finally:
        module.os.listdir = real_listdir
        if os.path.isdir(marker):
            os.rmdir(marker)
    if not seam[0]:
        failure("vendor-anchor-pre-evidence-churn", "vendor pre-evidence churn seam was not reached")
    if module.os.listdir is not real_listdir:
        failure("vendor-anchor-pre-evidence-churn", "vendor churn seam was not restored")
    if os.path.exists(marker):
        failure("vendor-anchor-pre-evidence-churn", "vendor churn marker was not cleaned up")
    if tuple((*entry[:9], entry[11]) for entry in tree(root)) != before:
        failure("vendor-anchor-pre-evidence-churn", "fixture content or mode changed")


# An unobserved repo sibling must not become an input row. The audit hook fires
# while the observed input is being acquired, after all named anchors are held.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-unobserved-anchor-sibling-churn-") as root:
    paths = fixture(root)
    expected = ledger([regular_row(paths["input"], "repo", "read", "repo")])
    marker = os.path.join(paths["repo"], "unobserved-sibling")
    seam = [False]
    active = [True]

    def audit_unobserved(event, args):
        if not active[0]:
            return
        try:
            path = os.fsdecode(args[0]) if args else None
        except (TypeError, ValueError):
            return
        if event == "open" and not seam[0] and path == "input":
            seam[0] = True
            os.mkdir(marker)
            os.rmdir(marker)

    sys.addaudithook(audit_unobserved)
    try:
        try:
            actual = discover(paths, (
                f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 3\n'
                '100 read(3, "data", 4) = 4\n'
                "100 close(3) = 0\n100 +++ exited with 0 +++\n"
            ).encode("ascii"))
        except BaseException as exc:
            failure("unobserved-anchor-sibling-churn", f"expected success, got {type(exc).__name__}: {exc}")
        else:
            if actual != expected:
                failure("unobserved-anchor-sibling-churn", f"ledger mismatch: {actual!r}")
    finally:
        active[0] = False
        if os.path.isdir(marker):
            os.rmdir(marker)
    if not seam[0]:
        failure("unobserved-anchor-sibling-churn", "unobserved sibling seam was not reached")
    if os.path.exists(marker):
        failure("unobserved-anchor-sibling-churn", "unobserved sibling marker was not cleaned up")


# A create/remove cycle leaves the build root empty and must not be rejected by
# directory timestamp changes used as an emptiness proxy.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-build-root-ephemeral-churn-") as root:
    paths = fixture(root)
    expected = ledger([regular_row(paths["dynamic"], "tool", "read", "external")])
    marker = os.path.join(paths["build"], "ephemeral-entry")
    seam = [False]
    real_listdir = os.listdir
    build_identity = os.stat(paths["build"], follow_symlinks=False)

    def listdir_ephemeral(target):
        result = real_listdir(target)
        if not seam[0] and isinstance(target, int):
            value = os.fstat(target)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                if result:
                    raise AssertionError("build root was not initially empty")
                seam[0] = True
                os.mkdir(marker)
                os.rmdir(marker)
        return result

    module.os.listdir = listdir_ephemeral
    try:
        try:
            actual = discover(paths, (
                f'100 openat(AT_FDCWD, "{paths["dynamic"]}", O_RDONLY|O_CLOEXEC) = 3\n'
                '100 read(3, "data", 4) = 4\n'
                "100 close(3) = 0\n100 +++ exited with 0 +++\n"
            ).encode("ascii"))
        except BaseException as exc:
            failure("build-root-ephemeral-churn", f"expected success, got {type(exc).__name__}: {exc}")
        else:
            if actual != expected:
                failure("build-root-ephemeral-churn", f"ledger mismatch: {actual!r}")
    finally:
        module.os.listdir = real_listdir
        if os.path.isdir(marker):
            os.rmdir(marker)
    if not seam[0]:
        failure("build-root-ephemeral-churn", "ephemeral build-root seam was not reached")
    if module.os.listdir is not real_listdir:
        failure("build-root-ephemeral-churn", "listdir seam was not restored")
    if os.path.exists(marker):
        failure("build-root-ephemeral-churn", "ephemeral build-root marker was not cleaned up")


# A provisional build-root ENOENT is suppressed by the later exact output
# create. Churn immediately before the semantic final listdir must not reject
# the otherwise empty build root.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-build-provisional-enoent-ephemeral-churn-") as root:
    paths = fixture(root)
    expected = ledger([regular_row(paths["input"], "repo", "read", "repo")])
    marker = os.path.join(paths["build"], "provisional-ephemeral-entry")
    seam = [False]
    absent_seen = [False]
    real_stat = os.stat
    real_listdir = os.listdir
    build_identity = real_stat(paths["build"], follow_symlinks=False)
    before = tuple((*entry[:9], entry[11]) for entry in tree(root))

    def is_build_output(target, dir_fd):
        if not isinstance(dir_fd, int) or os.fsdecode(target) != "generated.o":
            return False
        value = os.fstat(dir_fd)
        return (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino)

    def stat_provisional(target, *, dir_fd=None, follow_symlinks=True):
        try:
            return real_stat(target, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        except FileNotFoundError:
            if is_build_output(target, dir_fd):
                absent_seen[0] = True
            raise

    def listdir_provisional(target):
        result = real_listdir(target)
        if not seam[0] and absent_seen[0] and isinstance(target, int):
            value = os.fstat(target)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                if result:
                    raise AssertionError("build root was not initially empty")
                os.mkdir(marker)
                os.rmdir(marker)
                seam[0] = True
        return result

    module.os.stat = stat_provisional
    module.os.listdir = listdir_provisional
    try:
        try:
            missing = f'{paths["build"]}/generated.o'
            trace = (
                f'100 newfstatat(AT_FDCWD, "{missing}", 0x7f, 0) = -1 ENOENT (No such file or directory)\n'
                f'100 openat(AT_FDCWD, "{missing}", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 3\n'
                '100 write(3, "object", 6) = 6\n'
                '100 close(3) = 0\n'
                f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
                '100 read(4, "data", 4) = 4\n'
                '100 close(4) = 0\n100 +++ exited with 0 +++\n'
            ).encode("ascii")
            actual = discover(paths, trace)
        except BaseException as exc:
            failure("build-provisional-enoent-ephemeral-churn", f"expected success, got {type(exc).__name__}: {exc}")
        else:
            if actual != expected:
                failure("build-provisional-enoent-ephemeral-churn", f"ledger mismatch: {actual!r}")
    finally:
        module.os.stat = real_stat
        module.os.listdir = real_listdir
        if os.path.isdir(marker):
            os.rmdir(marker)
    if not absent_seen[0]:
        failure("build-provisional-enoent-ephemeral-churn", "provisional build ENOENT seam was not reached")
    if not seam[0]:
        failure("build-provisional-enoent-ephemeral-churn", "final build-root listdir seam was not reached")
    if module.os.stat is not real_stat or module.os.listdir is not real_listdir:
        failure("build-provisional-enoent-ephemeral-churn", "provisional churn seams were not restored")
    if os.path.exists(marker):
        failure("build-provisional-enoent-ephemeral-churn", "provisional churn marker was not cleaned up")
    if tuple((*entry[:9], entry[11]) for entry in tree(root)) != before:
        failure("build-provisional-enoent-ephemeral-churn", "fixture content or mode changed")


# The build root is checked empty once, then an unrelated late entry must be
# rejected by a direct final emptiness check and cleaned up by this test.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-build-root-final-nonempty-") as root:
    paths = fixture(root)
    marker = os.path.join(paths["build"], "late-entry")
    seam = [False]
    real_listdir = os.listdir
    build_identity = os.stat(paths["build"], follow_symlinks=False)

    def listdir_build(target):
        result = real_listdir(target)
        if not seam[0] and isinstance(target, int):
            value = os.fstat(target)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                if result:
                    raise AssertionError("build root was not initially empty")
                seam[0] = True
                os.mkdir(marker)
        return result

    module.os.listdir = listdir_build
    try:
        try:
            discover(paths, (
                f'100 openat(AT_FDCWD, "{paths["dynamic"]}", O_RDONLY|O_CLOEXEC) = 3\n'
                '100 read(3, "data", 4) = 4\n'
                "100 close(3) = 0\n100 +++ exited with 0 +++\n"
            ).encode("ascii"))
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("build-root-final-nonempty", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("build-root-final-nonempty", "accepted late build-root entry")
    finally:
        module.os.listdir = real_listdir
        if os.path.isdir(marker):
            os.rmdir(marker)
    if not seam[0]:
        failure("build-root-final-nonempty", "late build-root seam was not reached")
    if module.os.listdir is not real_listdir:
        failure("build-root-final-nonempty", "listdir seam was not restored")
    if os.path.exists(marker):
        failure("build-root-final-nonempty", "late build-root marker was not cleaned up")


# After the parent evidence and final edge/fstat comparison both succeed,
# create either the exact missing leaf or only its missing prefix. The latter
# preserves ENOENT and the canonical locator, so boundary identity must also
# be reproduced by the final absent replay.
def absent_final_case(label, requested_tail, first_missing):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        marker = os.path.join(paths["repo"], first_missing)
        state = {
            "absent": False,
            "repo_fstats": 0,
            "final_edge": False,
            "repo_final_observed": False,
            "created": False,
        }
        real_stat = os.stat
        real_fstat = os.fstat
        repo_identity = real_stat(paths["repo"], follow_symlinks=False)

        def stat_absent(target, *, dir_fd=None, follow_symlinks=True):
            if state["repo_final_observed"] and not state["created"]:
                state["created"] = True
                os.mkdir(marker)
            try:
                value = real_stat(target, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
            except FileNotFoundError:
                if not state["absent"] and os.fsdecode(target) == first_missing:
                    state["absent"] = True
                raise
            if (
                state["absent"]
                and state["repo_fstats"] >= 3
                and os.fsdecode(target) == "repo"
                and isinstance(dir_fd, int)
            ):
                state["final_edge"] = True
            return value

        def fstat_absent(fd):
            value = real_fstat(fd)
            if (value.st_dev, value.st_ino) == (repo_identity.st_dev, repo_identity.st_ino) and state["absent"]:
                state["repo_fstats"] += 1
                if state["final_edge"]:
                    state["repo_final_observed"] = True
            return value

        module.os.stat = stat_absent
        module.os.fstat = fstat_absent
        try:
            try:
                discover(paths, (
                    f'100 newfstatat(AT_FDCWD, "{paths["repo"]}/{requested_tail}", 0x7f, 0) = -1 ENOENT (No such file or directory)\n'
                    f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 3\n'
                    '100 read(3, "data", 4) = 4\n'
                    "100 close(3) = 0\n100 +++ exited with 0 +++\n"
                ).encode("ascii"))
            except BaseException as exc:
                if type(exc) is not module.MutationError:
                    failure(label, f"expected MutationError, got {type(exc).__name__}: {exc}")
            else:
                failure(label, "accepted changed final absent boundary")
        finally:
            module.os.stat = real_stat
            module.os.fstat = real_fstat
            if os.path.isdir(marker):
                os.rmdir(marker)
        if not state["absent"]:
            failure(label, "initial absent seam was not reached")
        if (
            state["repo_fstats"] < 4
            or not state["final_edge"]
            or not state["repo_final_observed"]
            or not state["created"]
        ):
            failure(label, f"final boundary seam was incomplete: {state!r}")
        if module.os.stat is not real_stat or module.os.fstat is not real_fstat:
            failure(label, "stat/fstat seams were not restored")
        if os.path.exists(marker):
            failure(label, "absent-final marker was not cleaned up")


absent_final_case("absent-final-boundary", "absent-final-leaf", "absent-final-leaf")
absent_final_case(
    "absent-final-boundary-replaced",
    "absent-final-prefix/leaf",
    "absent-final-prefix",
)


# Mutation caught: replacing the cached ENOTDIR blocker after the production
# final-edge loop must invalidate the final absent replay.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-cached-enotdir-") as root:
    paths = fixture(root)
    blocker = os.path.join(paths["repo"], "blocker")
    backup = blocker + ".held"
    with open(blocker, "wb") as handle:
        handle.write(b"blocker")
    os.chmod(blocker, 0o644)
    original = os.lstat(blocker)
    repo_identity = os.stat(paths["repo"], follow_symlinks=False)
    real_stat = os.stat
    real_fstat = os.fstat
    real_read = os.read
    stat_calls = [0]
    fstat_calls = [0]
    collection_read = [False]
    pending_final_edge = [False]
    final_edge_observed = [False]
    replaced = [False]

    def stat_cached_enotdir(target, *, dir_fd=None, follow_symlinks=True):
        result = real_stat(target, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if isinstance(dir_fd, int) and os.fsdecode(target) == "blocker" and (
            real_fstat(dir_fd).st_dev,
            real_fstat(dir_fd).st_ino,
        ) == (repo_identity.st_dev, repo_identity.st_ino):
            stat_calls[0] += 1
            if collection_read[0]:
                pending_final_edge[0] = True
        return result

    def fstat_cached_enotdir(target):
        result = real_fstat(target)
        if (result.st_dev, result.st_ino) == (original.st_dev, original.st_ino):
            fstat_calls[0] += 1
            if pending_final_edge[0] and collection_read[0] and not replaced[0]:
                final_edge_observed[0] = True
                os.rename(blocker, backup)
                with open(blocker, "wb") as handle:
                    handle.write(b"replacement")
                os.chmod(blocker, 0o644)
                replaced[0] = True
            pending_final_edge[0] = False
        return result

    def read_cached_enotdir(fd, size):
        result = real_read(fd, size)
        try:
            value = real_fstat(fd)
        except OSError:
            return result
        if (value.st_dev, value.st_ino) == (original.st_dev, original.st_ino):
            collection_read[0] = True
        return result

    module.os.stat = stat_cached_enotdir
    module.os.fstat = fstat_cached_enotdir
    module.os.read = read_cached_enotdir
    try:
        trace = (
            f'100 newfstatat(AT_FDCWD, "{paths["repo"]}/blocker/child", 0x7f, 0) = -1 ENOTDIR (Not a directory)\n'
            f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("cached-enotdir-blocker-replacement", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("cached-enotdir-blocker-replacement", "accepted replaced cached ENOTDIR blocker")
    finally:
        module.os.stat = real_stat
        module.os.fstat = real_fstat
        module.os.read = real_read
        if os.path.exists(backup):
            if os.path.exists(blocker):
                os.unlink(blocker)
            os.rename(backup, blocker)
    if stat_calls[0] == 0 or fstat_calls[0] == 0 or not final_edge_observed[0]:
        failure("cached-enotdir-blocker-replacement", f"blocker final edge observations were stat={stat_calls[0]}, fstat={fstat_calls[0]}, final={final_edge_observed[0]}")
    if not replaced[0]:
        failure("cached-enotdir-blocker-replacement", "cached ENOTDIR replacement seam was not reached")
    if module.os.stat is not real_stat or module.os.fstat is not real_fstat or module.os.read is not real_read:
        failure("cached-enotdir-blocker-replacement", "stat/fstat seams were not restored")
    if not os.path.exists(blocker) or os.lstat(blocker).st_ino != original.st_ino:
        failure("cached-enotdir-blocker-replacement", "original blocker was not restored")
    with open(blocker, "rb") as handle:
        if handle.read() != b"blocker":
            failure("cached-enotdir-blocker-replacement", "restored blocker content changed")
    if os.path.exists(backup):
        failure("cached-enotdir-blocker-replacement", "cached ENOTDIR backup was not cleaned up")


# Mutation caught: replacing the cached nearest existing ENOENT parent after
# its final edge stat/fstat observation must invalidate absent replay.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-cached-enoent-") as root:
    paths = fixture(root)
    parent = os.path.join(paths["repo"], "missing-parent")
    backup = parent + ".held"
    os.mkdir(parent)
    os.chmod(parent, 0o755)
    original = os.lstat(parent)
    repo_identity = os.stat(paths["repo"], follow_symlinks=False)
    real_stat = os.stat
    real_fstat = os.fstat
    real_open = os.open
    stat_calls = [0]
    fstat_calls = [0]
    collection_scan = [False]
    pending_final_edge = [False]
    final_edge_observed = [False]
    replaced = [False]

    def stat_cached_enoent(target, *, dir_fd=None, follow_symlinks=True):
        result = real_stat(target, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if isinstance(dir_fd, int) and os.fsdecode(target) == "missing-parent" and (
            real_fstat(dir_fd).st_dev,
            real_fstat(dir_fd).st_ino,
        ) == (repo_identity.st_dev, repo_identity.st_ino):
            stat_calls[0] += 1
            if collection_scan[0]:
                pending_final_edge[0] = True
        return result

    def fstat_cached_enoent(target):
        result = real_fstat(target)
        if (result.st_dev, result.st_ino) == (original.st_dev, original.st_ino):
            fstat_calls[0] += 1
            if pending_final_edge[0] and collection_scan[0] and not replaced[0]:
                final_edge_observed[0] = True
                os.rename(parent, backup)
                os.mkdir(parent)
                os.chmod(parent, 0o755)
                replaced[0] = True
            pending_final_edge[0] = False
        return result

    def open_cached_enoent(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path, flags, mode)
        if os.fsdecode(path) == "." and isinstance(dir_fd, int):
            value = real_fstat(dir_fd)
            if (value.st_dev, value.st_ino) == (original.st_dev, original.st_ino):
                collection_scan[0] = True
        return fd

    module.os.stat = stat_cached_enoent
    module.os.fstat = fstat_cached_enoent
    module.os.open = open_cached_enoent
    try:
        trace = (
            f'100 newfstatat(AT_FDCWD, "{paths["repo"]}/missing-parent/missing-leaf", 0x7f, 0) = -1 ENOENT (No such file or directory)\n'
            f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("cached-enoent-parent-replacement", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("cached-enoent-parent-replacement", "accepted replaced cached ENOENT parent")
    finally:
        module.os.stat = real_stat
        module.os.fstat = real_fstat
        module.os.open = real_open
        if os.path.exists(backup):
            if os.path.exists(parent):
                os.rmdir(parent)
            os.rename(backup, parent)
    if stat_calls[0] == 0 or fstat_calls[0] == 0 or not final_edge_observed[0]:
        failure("cached-enoent-parent-replacement", f"parent final edge observations were stat={stat_calls[0]}, fstat={fstat_calls[0]}, final={final_edge_observed[0]}")
    if not replaced[0]:
        failure("cached-enoent-parent-replacement", "cached ENOENT replacement seam was not reached")
    if module.os.stat is not real_stat or module.os.fstat is not real_fstat or module.os.open is not real_open:
        failure("cached-enoent-parent-replacement", "stat/fstat seams were not restored")
    if not os.path.exists(parent) or os.lstat(parent).st_ino != original.st_ino:
        failure("cached-enoent-parent-replacement", "original ENOENT parent was not restored")
    if os.path.exists(backup):
        failure("cached-enoent-parent-replacement", "cached ENOENT backup was not cleaned up")


# Mutation caught: replaying an absent path through one symlink must reuse its
# first target observation, producing exactly two total target reads.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-absent-symlink-") as root:
    paths = fixture(root)
    link = os.path.join(paths["repo"], "absent-link")
    os.symlink("missing-target", link)
    before = tree(root)
    real_readlink = os.readlink
    reads = []

    def readlink_absent(target, *, dir_fd=None):
        reads.append((target, dir_fd))
        return real_readlink(target, dir_fd=dir_fd)

    module.os.readlink = readlink_absent
    actual = None
    try:
        trace = (
            f'100 newfstatat(AT_FDCWD, "{paths["repo"]}/absent-link/missing-leaf", 0x7f, 0) = -1 ENOENT (No such file or directory)\n'
            "100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            actual = discover(paths, trace)
        except BaseException as exc:
            failure("absent-symlink-two-reads", f"expected success, got {type(exc).__name__}: {exc}")
    finally:
        module.os.readlink = real_readlink
    if len(reads) != 2:
        failure("absent-symlink-two-reads", f"symlink target was read {len(reads)} times, expected 2")
    if any(os.fsdecode(target) != "absent-link" or not isinstance(dir_fd, int) for target, dir_fd in reads):
        failure("absent-symlink-two-reads", f"symlink reads were not descriptor-relative: {reads!r}")
    if actual is not None:
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("absent-symlink-two-reads", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            keys = {(record.klass, record.locator) for record in records}
            expected = {
                ("directory", "repo:/"),
                ("symlink", "repo:/absent-link"),
                ("absent", "repo:/missing-target/missing-leaf"),
            }
            if keys != expected:
                failure("absent-symlink-two-reads", f"absent symlink ledger keys were {keys!r}")
    if module.os.readlink is not real_readlink:
        failure("absent-symlink-two-reads", "readlink seam was not restored")
    if tree(root) != before:
        failure("absent-symlink-two-reads", "absent symlink fixture was not cleaned up")


# Mutation caught: a symlink metadata-only change at final listdir must fail
# before final replay reads the cached target again.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-absent-symlink-metadata-") as root:
    paths = fixture(root)
    link = os.path.join(paths["repo"], "absent-link")
    os.symlink("missing-target", link)
    original = os.lstat(link)
    real_readlink = os.readlink
    real_listdir = os.listdir
    real_fstat = os.fstat
    build_identity = os.stat(paths["build"], follow_symlinks=False)
    reads = []
    listdir_calls = [0]
    mutated = [False]
    reads_at_mutation = [None]

    def readlink_metadata(target, *, dir_fd=None):
        reads.append((target, dir_fd))
        return real_readlink(target, dir_fd=dir_fd)

    def listdir_metadata(target):
        result = real_listdir(target)
        if isinstance(target, int):
            value = real_fstat(target)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                listdir_calls[0] += 1
                if listdir_calls[0] == 2:
                    reads_at_mutation[0] = len(reads)
                    current = os.lstat(link)
                    os.utime(
                        link,
                        ns=(current.st_atime_ns, current.st_mtime_ns + 1),
                        follow_symlinks=False,
                    )
                    mutated[0] = True
        return result

    module.os.readlink = readlink_metadata
    module.os.listdir = listdir_metadata
    try:
        trace = (
            f'100 newfstatat(AT_FDCWD, "{paths["repo"]}/absent-link/missing-leaf", 0x7f, 0) = -1 ENOENT (No such file or directory)\n'
            "100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("absent-symlink-final-metadata", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("absent-symlink-final-metadata", "accepted symlink metadata change")
    finally:
        module.os.readlink = real_readlink
        module.os.listdir = real_listdir
        try:
            os.utime(
                link,
                ns=(original.st_atime_ns, original.st_mtime_ns),
                follow_symlinks=False,
            )
        except OSError as exc:
            failure("absent-symlink-final-metadata", f"could not restore symlink metadata: {exc}")
    if listdir_calls[0] != 2:
        failure("absent-symlink-final-metadata", f"held build-root listdir calls were {listdir_calls[0]}, expected 2")
    if not mutated[0]:
        failure("absent-symlink-final-metadata", "symlink metadata seam was not reached")
    if reads_at_mutation[0] != 2:
        failure("absent-symlink-final-metadata", f"initial symlink reads before final listdir were {reads_at_mutation[0]}, expected 2")
    if len(reads) != 2:
        failure("absent-symlink-final-metadata", f"symlink target was read {len(reads)} times, expected no reads after metadata mutation")
    if module.os.readlink is not real_readlink or module.os.listdir is not real_listdir:
        failure("absent-symlink-final-metadata", "symlink metadata seams were not restored")
    if not os.path.islink(link) or os.readlink(link) != "missing-target":
        failure("absent-symlink-final-metadata", "symlink target was not cleaned up")


# Mutation caught: an ENOENT observation of exact build/generated is ignored
# only when the later exclusive create proves it was a logical output.
def build_enoent_case(label, *, after_create):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        before = tree(root)
        missing = f'{paths["build"]}/generated'
        absent = f'100 newfstatat(AT_FDCWD, "{missing}", 0x7f, 0) = -1 ENOENT (No such file or directory)\n'
        create = f'100 openat(AT_FDCWD, "{missing}", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 3\n100 close(3) = 0\n'
        input_trace = (
            f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
            '100 read(4, "data", 4) = 4\n'
            "100 close(4) = 0\n100 +++ exited with 0 +++\n"
        )
        trace = (create + absent if after_create else absent + create) + input_trace
        try:
            actual = discover(paths, trace.encode("ascii"))
        except BaseException as exc:
            if after_create:
                if type(exc) is not module.FormatError:
                    failure(label, f"expected FormatError, got {type(exc).__name__}: {exc}")
            else:
                failure(label, f"expected repo-only success, got {type(exc).__name__}: {exc}")
        else:
            if after_create:
                failure(label, "accepted ENOENT after logical creation")
            else:
                expected = ledger([regular_row(paths["input"], "repo", "read", "repo")])
                if actual != expected:
                    failure(label, f"build ENOENT before create emitted more than repo input: {actual!r}")
                try:
                    records = module.parse_ledger(actual)
                except BaseException as exc:
                    failure(label, f"public ledger parse failed: {type(exc).__name__}: {exc}")
                else:
                    if len(records) != 1 or records[0].locator != "repo:/input":
                        failure(label, f"build ENOENT before create records were {records!r}")
        if tree(root) != before:
            failure(label, "build ENOENT fixture was not cleaned up")


build_enoent_case("build-enoent-before-create", after_create=False)
build_enoent_case("build-enoent-after-create", after_create=True)


# Mutation caught: present-regular metadata changed at the second held
# build-root listdir must be rejected by final binding validation.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-present-regular-metadata-") as root:
    paths = fixture(root)
    target = paths["dynamic"]
    original = os.stat(target, follow_symlinks=False)
    with open(target, "rb") as handle:
        original_data = handle.read()
    real_listdir = os.listdir
    real_fstat = os.fstat
    build_identity = os.stat(paths["build"], follow_symlinks=False)
    listdir_calls = [0]
    mutated = [False]

    def listdir_present_metadata(target_fd):
        result = real_listdir(target_fd)
        if isinstance(target_fd, int):
            value = real_fstat(target_fd)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                listdir_calls[0] += 1
                if listdir_calls[0] == 2:
                    os.chmod(target, 0o600)
                    mutated[0] = True
        return result

    module.os.listdir = listdir_present_metadata
    try:
        trace = (
            f'100 openat(AT_FDCWD, "{target}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("present-regular-final-metadata", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("present-regular-final-metadata", "accepted present-regular metadata change")
    finally:
        module.os.listdir = real_listdir
        os.chmod(target, original.st_mode & 0o7777)
        os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns), follow_symlinks=False)
    if listdir_calls[0] != 2:
        failure("present-regular-final-metadata", f"held build-root listdir calls were {listdir_calls[0]}, expected 2")
    if not mutated[0]:
        failure("present-regular-final-metadata", "present-regular metadata seam was not reached")
    if module.os.listdir is not real_listdir:
        failure("present-regular-final-metadata", "listdir seam was not restored")
    restored = os.stat(target, follow_symlinks=False)
    if (
        (restored.st_dev, restored.st_ino, restored.st_mode & 0o7777, restored.st_size, restored.st_mtime_ns)
        != (original.st_dev, original.st_ino, original.st_mode & 0o7777, original.st_size, original.st_mtime_ns)
    ):
        failure("present-regular-final-metadata", "present-regular metadata was not restored")
    with open(target, "rb") as handle:
        if handle.read() != original_data:
            failure("present-regular-final-metadata", "present-regular content was not restored")


# Mutation caught: a successful probe of a physically present but unowned
# build-root input must be rejected before it can become a ledger row.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-build-success-probe-") as root:
    paths = fixture(root)
    target = os.path.join(paths["build"], "unowned")
    build_identity = os.stat(paths["build"], follow_symlinks=False)
    real_listdir = os.listdir
    real_fstat = os.fstat
    listdir_calls = [0]
    created = [False]

    def listdir_unowned_probe(target_fd):
        if isinstance(target_fd, int):
            value = real_fstat(target_fd)
            if (value.st_dev, value.st_ino) == (build_identity.st_dev, build_identity.st_ino):
                listdir_calls[0] += 1
                if listdir_calls[0] == 2 and os.path.exists(target):
                    os.unlink(target)
        result = real_listdir(target_fd)
        if listdir_calls[0] == 1:
            with open(target, "wb") as handle:
                handle.write(b"data")
            os.chmod(target, 0o600)
            created[0] = True
        return result

    module.os.listdir = listdir_unowned_probe
    try:
        trace = (
            f'100 newfstatat(AT_FDCWD, "{target}", 0x7f, 0) = 0\n'
            f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.FormatError:
                failure("build-success-probe-unowned", f"expected FormatError, got {type(exc).__name__}: {exc}")
        else:
            failure("build-success-probe-unowned", "accepted successful unowned build probe")
    finally:
        module.os.listdir = real_listdir
        if os.path.exists(target):
            os.unlink(target)
    if listdir_calls[0] != 1:
        failure("build-success-probe-unowned", f"held build-root listdir calls were {listdir_calls[0]}, expected trace-time rejection after first call")
    if not created[0]:
        failure("build-success-probe-unowned", "unowned build probe fixture was not activated")
    if module.os.listdir is not real_listdir:
        failure("build-success-probe-unowned", "listdir seam was not restored")
    if os.path.exists(target):
        failure("build-success-probe-unowned", "unowned build probe file was not cleaned up")


# Mutation caught: a successful probe of a logically created build output is
# evidence of the output event, not an emitted absent or build-root row.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-created-output-probe-") as root:
    paths = fixture(root)
    before = tree(root)
    target = os.path.join(paths["build"], "generated")
    trace = (
        f'100 openat(AT_FDCWD, "{target}", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 3\n'
        "100 close(3) = 0\n"
        f'100 newfstatat(AT_FDCWD, "{target}", 0x7f, 0) = 0\n'
        f'100 openat(AT_FDCWD, "{paths["input"]}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "data", 4) = 4\n'
        "100 close(4) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii")
    try:
        actual = discover(paths, trace)
    except BaseException as exc:
        failure("created-output-probe", f"created output probe was not omitted: {type(exc).__name__}: {exc}")
    else:
        expected = ledger([regular_row(paths["input"], "repo", "read", "repo")])
        if actual != expected:
            failure("created-output-probe", f"created output probe emitted non-repo rows: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("created-output-probe", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            if len(records) != 1 or records[0].locator != "repo:/input":
                failure("created-output-probe", f"created output probe records were {records!r}")
    if tree(root) != before:
        failure("created-output-probe", "created output probe fixture was not cleaned up")


# Mutation caught: distinct hardlinked symlink locators in one resolution
# chain must not be mistaken for an inode cycle.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-hardlinked-symlink-") as root:
    paths = fixture(root)
    directory_a = os.path.join(paths["repo"], "a")
    directory_b = os.path.join(directory_a, "b")
    target = os.path.join(paths["repo"], "link")
    link_a = os.path.join(directory_a, "link")
    link_b = os.path.join(directory_b, "link")
    os.mkdir(directory_a)
    os.mkdir(directory_b)
    os.chmod(directory_a, 0o755)
    os.chmod(directory_b, 0o755)
    with open(target, "wb") as handle:
        handle.write(b"target")
    os.chmod(target, 0o644)
    os.symlink("../link", link_a)
    os.link(link_a, link_b, follow_symlinks=False)
    before = tree(root)
    original_a = os.lstat(link_a)
    original_b = os.lstat(link_b)
    if original_a.st_ino != original_b.st_ino:
        failure("hardlinked-symlink-chain", "hardlinked symlink setup did not share an inode")
    real_readlink = os.readlink
    real_fstat = os.fstat
    parent_labels = {
        (os.stat(directory_a, follow_symlinks=False).st_dev, os.stat(directory_a, follow_symlinks=False).st_ino): "repo/a",
        (os.stat(directory_b, follow_symlinks=False).st_dev, os.stat(directory_b, follow_symlinks=False).st_ino): "repo/a/b",
    }
    reads = []
    violations = []

    def readlink_chain(target_name, *, dir_fd=None):
        if not isinstance(dir_fd, int) or os.fsdecode(target_name) != "link":
            violations.append("symlink read was not descriptor-relative to link")
        else:
            parent = real_fstat(dir_fd)
            label = parent_labels.get((parent.st_dev, parent.st_ino))
            if label is None:
                violations.append("symlink read used an unexpected parent")
            else:
                reads.append(label)
        return real_readlink(target_name, dir_fd=dir_fd)

    module.os.readlink = readlink_chain
    actual = None
    try:
        trace = (
            f'100 newfstatat(AT_FDCWD, "{link_b}", 0x7f, 0) = 0\n'
            "100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            actual = discover(paths, trace)
        except BaseException as exc:
            failure("hardlinked-symlink-chain", f"hardlinked symlink chain was not accepted: {type(exc).__name__}: {exc}")
    finally:
        module.os.readlink = real_readlink
    if violations:
        failure("hardlinked-symlink-chain", f"symlink chain seam violations: {violations!r}")
    if reads.count("repo/a") != 2 or reads.count("repo/a/b") != 2 or len(reads) != 4:
        failure("hardlinked-symlink-chain", f"symlink reads were {reads!r}, expected two per locator")
    if actual is not None:
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("hardlinked-symlink-chain", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            keys = {(record.klass, record.locator) for record in records}
            expected = {
                ("symlink", "repo:/a/link"),
                ("symlink", "repo:/a/b/link"),
                ("repo", "repo:/link"),
            }
            if keys != expected:
                failure("hardlinked-symlink-chain", f"hardlinked symlink ledger keys were {keys!r}")
    if module.os.readlink is not real_readlink:
        failure("hardlinked-symlink-chain", "readlink seam was not restored")
    if tree(root) != before:
        failure("hardlinked-symlink-chain", "hardlinked symlink fixture was not cleaned up")


# Mutation caught: repeated traversal of one symlink locator is not an inode
# cycle; the target may be read again while the symlink row stays singular.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-same-locator-") as root:
    paths = fixture(root)
    link = os.path.join(paths["repo"], "again")
    os.symlink(".", link)
    before = tree(root)
    real_readlink = os.readlink
    reads = []

    def readlink_same_locator(target, *, dir_fd=None):
        if os.fsdecode(target) != "again" or not isinstance(dir_fd, int):
            failure("same-locator-symlink-repetition", f"symlink read was not repo-relative: {target!r}, {dir_fd!r}")
        reads.append((target, dir_fd))
        return real_readlink(target, dir_fd=dir_fd)

    module.os.readlink = readlink_same_locator
    actual = None
    try:
        trace = (
            f'100 openat(AT_FDCWD, "{paths["repo"]}/again/again/input", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            actual = discover(paths, trace)
        except BaseException as exc:
            failure("same-locator-symlink-repetition", f"expected success, got {type(exc).__name__}: {exc}")
    finally:
        module.os.readlink = real_readlink
    if len(reads) != 2:
        failure("same-locator-symlink-repetition", f"same symlink target was read {len(reads)} times, expected 2")
    if actual is not None:
        expected = ledger([
            symlink_row(link, "repo"),
            regular_row(paths["input"], "repo", "read", "repo"),
        ])
        if actual != expected:
            failure("same-locator-symlink-repetition", f"same-locator ledger mismatch: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("same-locator-symlink-repetition", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            if sum(record.klass == "symlink" for record in records) != 1:
                failure("same-locator-symlink-repetition", "same locator emitted more than one symlink row")
    if module.os.readlink is not real_readlink:
        failure("same-locator-symlink-repetition", "same-locator readlink seam was not restored")
    if tree(root) != before:
        failure("same-locator-symlink-repetition", "same-locator fixture changed")


# Mutation caught: the depth boundary permits exactly forty distinct symlink
# links, while the existing forty-one-link case remains a rejection.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-depth-40-") as root:
    paths = fixture(root)
    names = [f"chain{index}" for index in range(40)]
    for index, name in enumerate(names):
        target = names[index + 1] if index + 1 < len(names) else "input"
        os.symlink(target, os.path.join(paths["repo"], name))
    before = tree(root)
    real_readlink = os.readlink
    reads = []

    def readlink_depth_40(target, *, dir_fd=None):
        if os.fsdecode(target) not in names or not isinstance(dir_fd, int):
            failure("symlink-depth-40-success", f"depth read was not repo-relative: {target!r}, {dir_fd!r}")
        reads.append(os.fsdecode(target))
        return real_readlink(target, dir_fd=dir_fd)

    module.os.readlink = readlink_depth_40
    actual = None
    try:
        requested = os.path.join(paths["repo"], names[0])
        trace = (
            f'100 openat(AT_FDCWD, "{requested}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            actual = discover(paths, trace)
        except BaseException as exc:
            failure("symlink-depth-40-success", f"expected forty-link success, got {type(exc).__name__}: {exc}")
    finally:
        module.os.readlink = real_readlink
    if len(reads) != 80:
        failure("symlink-depth-40-success", f"forty-link target reads were {len(reads)}, expected 80 total link-follow reads")
    if actual is not None:
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("symlink-depth-40-success", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            symlink_records = [record for record in records if record.klass == "symlink"]
            expected_locators = {f"repo:/{name}" for name in names}
            if {record.locator for record in symlink_records} != expected_locators:
                failure("symlink-depth-40-success", "forty-link success did not emit exactly the chain rows")
            if not any(record.locator == "repo:/input" and record.access == "read" for record in records):
                failure("symlink-depth-40-success", "forty-link success omitted the resolved input read")
    if module.os.readlink is not real_readlink:
        failure("symlink-depth-40-success", "forty-link readlink seam was not restored")
    if tree(root) != before:
        failure("symlink-depth-40-success", "forty-link fixture changed")


# Mutation caught: an ENOENT suffix must remain below its missing floor;
# missing/.. must not be normalized into the existing repo anchor.
def absent_dotdot_case(label, requested_tail, errno, setup, expected_rows=None, expect_error=None):
    with tempfile.TemporaryDirectory(prefix=f"receipt-bs2a-final-{label}-") as root:
        paths = fixture(root)
        setup(paths)
        before = tree(root)
        trace = (
            f'100 newfstatat(AT_FDCWD, "{paths["repo"]}/{requested_tail}", 0x7f, 0) = -1 {errno} ({"No such file or directory" if errno == "ENOENT" else "Not a directory"})\n'
            "100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            actual = discover(paths, trace)
        except BaseException as exc:
            if expect_error is None:
                failure(label, f"expected success, got {type(exc).__name__}: {exc}")
            elif type(exc) is not expect_error:
                failure(label, f"expected {expect_error.__name__}, got {type(exc).__name__}: {exc}")
        else:
            if expect_error is not None:
                failure(label, f"accepted invalid suffix, expected {expect_error.__name__}")
            else:
                ordered = sorted(expected_rows, key=lambda row: row[-1].encode("utf-8"))
                expected = b"".join(
                    (
                        "\t".join((
                            "input-v1",
                            str(index),
                            row[0],
                            row[1],
                            errno if row[0] == "absent" else row[2],
                            row[3] if row[3] is not None else "-",
                            row[4] if row[4] is not None else "-",
                            row[5] if row[5] is not None else "-",
                            row[6],
                        )) + "\n"
                    ).encode("utf-8")
                    for index, row in enumerate(ordered)
                )
                if actual != expected:
                    failure(label, f"absent suffix ledger mismatch: {actual!r}")
        if tree(root) != before:
            failure(label, "absent suffix fixture changed")


absent_dotdot_case(
    "absent-enoent-dotdot-floor",
    "missing/a/../b",
    "ENOENT",
    lambda paths: None,
    expected_rows=[
        ("directory", "probe", "present", "0755", "29", digest(b"D\x00\tdirectoryF\x00\x05inputD\x00\x06vendor"), "repo:/"),
        ("absent", "probe", None, None, None, None, "repo:/missing/b"),
    ],
)
absent_dotdot_case(
    "absent-enoent-dotdot-above-floor",
    "missing/..",
    "ENOENT",
    lambda paths: None,
    expect_error=module.FormatError,
)


def setup_blocker(paths):
    blocker = os.path.join(paths["repo"], "blocker")
    with open(blocker, "wb") as handle:
        handle.write(b"blocker")
    os.chmod(blocker, 0o644)


absent_dotdot_case(
    "absent-enotdir-dotdot-floor",
    "blocker/a/../b",
    "ENOTDIR",
    setup_blocker,
    expected_rows=[
        ("repo", "probe", "present", "0644", "7", digest(b"blocker"), "repo:/blocker"),
        ("absent", "probe", None, None, None, None, "repo:/blocker/b"),
    ],
)
absent_dotdot_case(
    "absent-enotdir-dotdot-above-floor",
    "blocker/child/..",
    "ENOTDIR",
    setup_blocker,
    expect_error=module.FormatError,
)


# Mutation caught: mutating a resolved regular object's full identity after
# its first held-fd observation must be rejected, not baseline-captured later.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-event-time-baseline-") as root:
    paths = fixture(root)
    target = paths["dynamic"]
    original = os.stat(target, follow_symlinks=False)
    target_identity = (original.st_dev, original.st_ino)
    real_open = os.open
    real_fstat = os.fstat
    target_fd = [None]
    resolved = [False]
    mutated = [False]

    def open_event(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path, flags, mode)
        value = real_fstat(fd)
        if (value.st_dev, value.st_ino) == target_identity:
            target_fd[0] = fd
        return fd

    def fstat_event(fd):
        value = real_fstat(fd)
        if fd == target_fd[0] and not resolved[0]:
            resolved[0] = True
            os.chmod(target, 0o600)
            mutated[0] = True
        return value

    module.os.open = open_event
    module.os.fstat = fstat_event
    try:
        trace = (
            f'100 openat(AT_FDCWD, "{target}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n'
            "100 close(3) = 0\n100 +++ exited with 0 +++\n"
        ).encode("ascii")
        try:
            discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("event-time-evidence-baseline", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("event-time-evidence-baseline", "accepted post-resolution identity mutation")
    finally:
        module.os.open = real_open
        module.os.fstat = real_fstat
        os.chmod(target, original.st_mode & 0o7777)
        os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns), follow_symlinks=False)
    if not resolved[0] or not mutated[0]:
        failure("event-time-evidence-baseline", "event-time identity seam was not activated")
    if module.os.open is not real_open or module.os.fstat is not real_fstat:
        failure("event-time-evidence-baseline", "event-time seams were not restored")
    restored = os.stat(target, follow_symlinks=False)
    if (
        restored.st_dev,
        restored.st_ino,
        restored.st_mode & 0o7777,
        restored.st_size,
        restored.st_mtime_ns,
    ) != (
        original.st_dev,
        original.st_ino,
        original.st_mode & 0o7777,
        original.st_size,
        original.st_mtime_ns,
    ):
        failure("event-time-evidence-baseline", "event-time identity metadata was not restored")


# Mutation caught: public ledger validation must reject class-specific size
# bounds even when every other field is a literal valid record.
def ledger_size_case(label, klass, size, mode, locator_value, digest_value):
    record = module.InputRecord(0, klass, "probe", "present", mode, size, digest_value, locator_value)
    try:
        module.encode_ledger([record])
    except module.FormatError:
        pass
    else:
        failure(label, "encoder accepted invalid class-specific size")
    literal = (
        f"input-v1\\t0\\t{klass}\\tprobe\\tpresent\\t{mode:04o}\\t{size}\\t{digest_value}\\t{locator_value}\\n"
    ).encode("ascii")
    try:
        module.parse_ledger(literal)
    except module.FormatError:
        pass
    else:
        failure(label, "parser accepted invalid class-specific size")


ledger_size_case("ledger-symlink-size-zero", "symlink", 0, 0o777, "repo:/size-link", digest(b"target"))
ledger_size_case("ledger-symlink-size-4097", "symlink", 4097, 0o777, "repo:/size-link-4097", digest(b"target"))
ledger_size_case("ledger-directory-size-4194305", "directory", 4194305, 0o755, "repo:/size-directory", digest(b""))


# Mutation caught: a final root full-identity-only change must invalidate an
# emitted external:/ ENOENT-parent directory evidence row.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-root-identity-") as root:
    paths = fixture(root)
    before = tree(root)
    real_fstat = os.fstat
    root_stat = os.stat("/", follow_symlinks=False)
    root_identity = (root_stat.st_dev, root_stat.st_ino)
    fake_root = os.stat_result(
        (
            root_stat.st_mode,
            root_stat.st_ino,
            root_stat.st_dev,
            root_stat.st_nlink,
            root_stat.st_uid,
            root_stat.st_gid,
            root_stat.st_size,
            root_stat.st_atime,
            root_stat.st_mtime + 1.0,
            root_stat.st_ctime,
        )
    )
    root_fstat_calls = [0]
    mutated = [False]
    mocked = [0]

    def fstat_root_identity(target):
        value = real_fstat(target)
        if (value.st_dev, value.st_ino) == root_identity:
            root_fstat_calls[0] += 1
            if root_fstat_calls[0] == 6:
                mutated[0] = True
                mocked[0] += 1
                return fake_root
        return value

    module.os.fstat = fstat_root_identity
    actual = None
    try:
        trace = b'100 newfstatat(AT_FDCWD, "/missing", 0x7f, 0) = -1 ENOENT (No such file or directory)\n100 +++ exited with 0 +++\n'
        try:
            actual = discover(paths, trace)
        except BaseException as exc:
            if type(exc) is not module.MutationError:
                failure("root-enoent-parent-full-identity", f"expected MutationError, got {type(exc).__name__}: {exc}")
        else:
            failure("root-enoent-parent-full-identity", "accepted root evidence full-identity change")
            try:
                records = module.parse_ledger(actual)
            except BaseException as exc:
                failure("root-enoent-parent-full-identity", f"public ledger parse failed: {type(exc).__name__}: {exc}")
            else:
                keys = {(record.klass, record.locator) for record in records}
                expected = {("directory", "external:/"), ("absent", "external:/missing")}
                if keys != expected:
                    failure("root-enoent-parent-full-identity", f"root ENOENT ledger keys were {keys!r}")
    finally:
        module.os.fstat = real_fstat
    if root_fstat_calls[0] != 6 or not mutated[0] or mocked[0] != 1:
        failure("root-enoent-parent-full-identity", f"required root fstat call6 was not activated: calls={root_fstat_calls[0]}, mock_calls={mocked[0]}")
    if module.os.fstat is not real_fstat:
        failure("root-enoent-parent-full-identity", "root identity seams were not restored")
    if tree(root) != before:
        failure("root-enoent-parent-full-identity", "root identity fixture was not cleaned up")


# Mutation caught: a symlink must resolve before a later dotdot component;
# lexically collapsing hop/.. would consume the repo decoy instead.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-symlink-dotdot-") as root:
    paths = fixture(root)
    outside = os.path.join(root, "outside")
    outside_dir = os.path.join(outside, "dir")
    os.mkdir(outside)
    os.mkdir(outside_dir)
    secret = os.path.join(outside, "secret")
    with open(secret, "wb") as handle:
        handle.write(b"actual")
    os.chmod(secret, 0o644)
    decoy = os.path.join(paths["repo"], "secret")
    with open(decoy, "wb") as handle:
        handle.write(b"decoy")
    os.chmod(decoy, 0o644)
    hop = os.path.join(paths["repo"], "hop")
    os.symlink("../outside/dir", hop)
    before = tree(root)
    trace = (
        f'100 openat(AT_FDCWD, "{paths["repo"]}/hop/../secret", O_RDONLY|O_CLOEXEC) = 3\n'
        '100 read(3, "actual", 6) = 6\n'
        "100 close(3) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii")
    try:
        actual = discover(paths, trace)
    except BaseException as exc:
        failure("symlink-dotdot-decoy", f"expected success, got {type(exc).__name__}: {exc}")
    else:
        expected = ledger([
            symlink_row(hop, "repo"),
            regular_row(secret, "tool", "read", "external"),
        ])
        if actual != expected:
            failure("symlink-dotdot-decoy", f"symlink-before-dotdot ledger mismatch: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("symlink-dotdot-decoy", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            if "repo:/secret" in {record.locator for record in records}:
                failure("symlink-dotdot-decoy", "resolved repo decoy instead of external secret")
    if tree(root) != before:
        failure("symlink-dotdot-decoy", "symlink-before-dotdot fixture changed")


# Mutation caught: a directory symlink held as a dirfd must anchor both
# relative openat and post-fchdir AT_FDCWD paths at its resolved target.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-dirfd-fchdir-") as root:
    paths = fixture(root)
    left = os.path.join(paths["repo"], "left")
    right = os.path.join(paths["repo"], "right")
    right_inner = os.path.join(right, "inner")
    os.mkdir(left)
    os.mkdir(right)
    os.mkdir(right_inner)
    for directory in (left, right, right_inner):
        os.chmod(directory, 0o755)
    left_decoy = os.path.join(left, "sibling")
    right_sibling = os.path.join(right, "sibling")
    for path, data in ((left_decoy, b"left"), (right_sibling, b"right")):
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, 0o644)
    directory_link = os.path.join(left, "dir")
    os.symlink("../right/inner", directory_link)
    before = tree(root)
    trace = (
        f'100 openat(AT_FDCWD, "{directory_link}", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 3\n'
        '100 openat(3, "../sibling", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "right", 5) = 5\n'
        "100 close(4) = 0\n"
        '100 fchdir(3) = 0\n'
        '100 openat(AT_FDCWD, "../sibling", O_RDONLY|O_CLOEXEC) = 5\n'
        '100 read(5, "right", 5) = 5\n'
        "100 close(5) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii")
    try:
        actual = discover(paths, trace)
    except BaseException as exc:
        failure("dirfd-fchdir-held-target", f"expected success, got {type(exc).__name__}: {exc}")
    else:
        expected = ledger([
            ("directory", "probe", "present", "0755", "0", digest(b""), "repo:/right/inner"),
            ("repo", "read", "present", "0644", "5", digest(b"right"), "repo:/right/sibling"),
            (*symlink_row(directory_link, "repo")[:-1], "repo:/left/dir"),
        ])
        if actual != expected:
            failure("dirfd-fchdir-held-target", f"dirfd/fchdir ledger mismatch: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("dirfd-fchdir-held-target", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            by_locator = {record.locator: record for record in records}
            if by_locator.get("repo:/right/sibling") is None or by_locator["repo:/right/sibling"].sha256 != digest(b"right"):
                failure("dirfd-fchdir-held-target", "resolved right sibling was not combined")
            if "repo:/left/sibling" in by_locator:
                failure("dirfd-fchdir-held-target", "resolved left decoy through stale dirfd path")
    if tree(root) != before:
        failure("dirfd-fchdir-held-target", "dirfd/fchdir fixture changed")


# Mutation caught: an open/close-only descriptor is a probe, while a positive
# read is read access; open-time readability must not invent a read event.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-open-only-probe-") as root:
    paths = fixture(root)
    probe = os.path.join(paths["repo"], "probe")
    readable = os.path.join(paths["repo"], "read")
    for path, data in ((probe, b"probe"), (readable, b"read")):
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, 0o644)
    before = tree(root)
    trace = (
        f'100 openat(AT_FDCWD, "{probe}", O_RDONLY|O_CLOEXEC) = 3\n'
        "100 close(3) = 0\n"
        f'100 openat(AT_FDCWD, "{readable}", O_RDONLY|O_CLOEXEC) = 4\n'
        '100 read(4, "read", 4) = 4\n'
        "100 close(4) = 0\n100 +++ exited with 0 +++\n"
    ).encode("ascii")
    try:
        actual = discover(paths, trace)
    except BaseException as exc:
        failure("open-only-probe-read-control", f"expected success, got {type(exc).__name__}: {exc}")
    else:
        expected = ledger([
            regular_row(probe, "repo", "probe", "repo"),
            regular_row(readable, "repo", "read", "repo"),
        ])
        if actual != expected:
            failure("open-only-probe-read-control", f"probe/read access ledger mismatch: {actual!r}")
        try:
            records = module.parse_ledger(actual)
        except BaseException as exc:
            failure("open-only-probe-read-control", f"public ledger parse failed: {type(exc).__name__}: {exc}")
        else:
            access = {record.locator: record.access for record in records}
            if access.get("repo:/probe") != "probe" or access.get("repo:/read") != "read":
                failure("open-only-probe-read-control", f"probe/read access was {access!r}")
    if tree(root) != before:
        failure("open-only-probe-read-control", "probe/read fixture changed")


# A relation that changes between the initial lstat and the one authorized
# open must be rejected; a stable replacement must not become a retry target.
with tempfile.TemporaryDirectory(prefix="receipt-bs2a-final-relation-open-") as root:
    paths = fixture(root)
    original = paths["dynamic"]
    held = original + ".original"
    replacement = original + ".replacement"
    with open(replacement, "wb") as handle:
        handle.write(b"replacement")
    os.chmod(replacement, 0o644)
    armed = [True]

    def replace_before_open(event, args):
        if event != "open" or not armed[0] or args[0] not in ("dynamic", b"dynamic"):
            return
        armed[0] = False
        os.rename(original, held)
        os.rename(replacement, original)

    sys.addaudithook(replace_before_open)
    try:
        trace = (
            f'100 openat(AT_FDCWD, "{paths["dynamic"]}", O_RDONLY|O_CLOEXEC) = 3\n'
            '100 read(3, "data", 4) = 4\n100 close(3) = 0\n100 +++ exited with 0 +++\n'
        ).encode("ascii")
        discover(paths, trace)
    except BaseException as exc:
        if type(exc) is not module.MutationError:
            failure("relation-open-replacement", f"expected MutationError, got {type(exc).__name__}: {exc}")
    else:
        failure("relation-open-replacement", "accepted stable replacement after open-time mismatch")
    finally:
        if os.path.exists(held):
            if os.path.exists(original):
                os.rename(original, replacement)
            os.rename(held, original)
    if armed[0]:
        failure("relation-open-replacement", "open-time replacement seam was not reached")


if deferred:
    # No racy post-S2 oracle is installed: a public discovery call has no
    # deterministic pause between its second hash and final edge check.
    pass

if any(failures[label] for label in labels if label not in deferred):
    for label in labels:
        if label in deferred:
            print(f"{label}: FORMAL_REVIEW_ONLY ({deferred[label]})")
        else:
            print(f"{label}: {'PASS' if not failures[label] else 'FAIL'}")
    for label in labels:
        for reason in failures[label]:
            print(f"{label}: {reason}")
    raise SystemExit(1)
print("bs2a-final-gap-red-ok")
"##;
    let output = Command::new("/usr/bin/python3")
        .args(["-c", driver, script.to_str().expect("script path is UTF-8")])
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run BS2a final review-gap regression driver");
    assert!(
        output.status.success()
            && output.stderr.is_empty()
            && output.stdout == b"bs2a-final-gap-red-ok\n",
        "BS2a final review-gap RED diagnostics:\n{}\nstderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
