
#[test]
fn live_discovery_gates_freeze_the_exact_command_inputs_and_fixture_flags() {
    let preflight = read("scripts/verify-live-discovery-preflight.sh");
    // The plan's frozen inputs, defined in exactly one place and never guessed.
    for input in [
        "printf 'BPF_OBJECT=%s/frozen/p11scope-ebpf\\n'",
        "printf 'BPF_INVENTORY=%s/frozen/bpf-inventory.json\\n'",
        "printf 'CAMPAIGN_ROOT=%s/campaign\\n'",
        "printf 'EXECUTION_MANIFEST=%s/execution-manifest.json\\n'",
    ] {
        assert!(preflight.contains(input), "frozen input missing: {input}");
    }
    assert!(
        preflight.contains("mode is $rfi_mode, want 700"),
        "the private root must be required to be mode 0700"
    );

    let stdout = run_ok(
        "bash",
        &["scripts/verify-live-discovery-preflight.sh", "--self-test"],
    );
    assert!(
        stdout.contains("live discovery preflight input mutations rejected: OK"),
        "preflight self-test misses its mutation lane: {stdout}"
    );

    // Frozen fixture build flags, verbatim.
    let validator = read("scripts/check-live-discovery-evidence.py");
    for flags in [
        "CFLAGS = \"-std=c11 -O2 -Wall -Wextra -Werror -fPIC\"",
        "SHARED_LDFLAGS = \"-shared -Wl,-z,defs\"",
        "DRIVER_LDFLAGS = \"-ldl -pthread\"",
    ] {
        assert!(
            validator.contains(flags),
            "frozen fixture flags differ: {flags}"
        );
    }
}

#[test]
fn live_discovery_provider_macro_covers_all_104_table_slots() {
    let provider = read("tests/fixtures/live-discovery-provider.c");
    let macro_body = between(
        &provider,
        "#define PROVIDER_FUNCTIONS(X) \\",
        "\n\nstatic P11ScopeTable",
    );
    let names = macro_body
        .split("X(")
        .skip(1)
        .map(|entry| entry.split(')').next().expect("macro entry name"))
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        104,
        "provider function macro slot count changed"
    );
    assert_eq!(names[3], "P11ScopeSlot3");
    assert_eq!(names[103], "P11ScopeSlot103");
}

#[test]
fn live_discovery_fixtures_have_two_byte_identities_and_three_surfaces() {
    let provider = read("tests/fixtures/live-discovery-provider.c");
    let driver = read("tests/fixtures/live-discovery-driver.c");
    let validator = read("scripts/check-live-discovery-evidence.py");
    let first_include = provider
        .find("#include")
        .expect("provider includes system headers");
    assert!(
        provider[..first_include].contains("#define _GNU_SOURCE"),
        "provider must define _GNU_SOURCE before its first include"
    );
    assert!(
        provider.contains("#if P11SCOPE_EXPORT_TABLES")
            && provider.contains("#define TABLE_FN static"),
        "one provider source must compile into exported and hidden table identities"
    );
    assert!(
        provider.contains("P11SCOPE_FIXTURE_INTERFACES")
            && provider.contains("P11SCOPE_FIXTURE_MAX_INTERFACES 17")
            && provider.contains("CK_INTERFACE interfaces[P11SCOPE_FIXTURE_MAX_INTERFACES]"),
        "provider must bind the exact four-value interface-count knob with a fixed bound"
    );
    assert!(
        driver.contains("P11SCOPE_FIXTURE_INTERFACES")
            && driver.contains("P11SCOPE_FIXTURE_MAX_INTERFACES 17")
            && driver.contains("CK_INTERFACE interfaces[P11SCOPE_FIXTURE_MAX_INTERFACES]"),
        "driver must validate interface counts with a fixed bound"
    );
    assert!(
        validator.contains("    \"P11SCOPE_FIXTURE_INTERFACES\","),
        "the interface-count knob must be manifest-declared"
    );
    for value in ["0", "1", "16", "17"] {
        let accepted = format!("strcmp(value, \"{value}\") == 0");
        assert_eq!(
            provider.matches(&accepted).count(),
            1,
            "provider accepted-count vocabulary changed for {value}"
        );
        assert_eq!(
            driver.matches(&accepted).count(),
            1,
            "driver accepted-count vocabulary changed for {value}"
        );
    }
    for source in [&provider, &driver] {
        assert!(
            !source.contains("strcmp(value, \"2\")"),
            "unsupported interface count entered the fixture vocabulary"
        );
    }
    for surface in ["C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface"] {
        assert!(
            provider.contains(&format!("{surface}(")),
            "the provider must implement {surface}"
        );
        assert!(
            driver.contains(surface),
            "both drivers must exercise {surface}"
        );
    }
    // Per-surface constructor and application markers, never inferred timing.
    assert!(
        provider.contains("return provider_application_phase ? \"app\" : \"ctor\";"),
        "constructor and application markers must be distinguished by phase, not timing"
    );
    assert!(
        provider.contains("static CK_INTERFACE provider_interface;")
            && provider.contains("provider_interface.pFunctionList = published_table();"),
        "C_GetInterface storage must not look like a discovered interface before the call"
    );
    // One driver source, both load kinds, and the frozen lane modes.
    assert!(
        driver.contains("#if defined(P11SCOPE_DRIVER_NEEDED)"),
        "one driver source must serve DT_NEEDED and dlopen load kinds"
    );

    let directory = tempfile::tempdir().expect("temporary fixture build directory");
    let provider_output = directory.path().join("provider-exported.so");
    let driver_output = directory.path().join("driver-dlopen");
    let provider_build = Command::new("gcc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC"])
        .arg("-DP11SCOPE_EXPORT_TABLES=1")
        .args(["-shared", "-Wl,-z,defs", "-o"])
        .arg(&provider_output)
        .arg("tests/fixtures/live-discovery-provider.c")
        .output()
        .expect("compile exported live-discovery provider");
    assert!(
        provider_build.status.success(),
        "provider build failed: {}",
        String::from_utf8_lossy(&provider_build.stderr)
    );
    let driver_build = Command::new("gcc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC"])
        .args(["-o"])
        .arg(&driver_output)
        .arg("tests/fixtures/live-discovery-driver.c")
        .args(["-ldl", "-pthread"])
        .output()
        .expect("compile live-discovery dlopen driver");
    assert!(
        driver_build.status.success(),
        "driver build failed: {}",
        String::from_utf8_lossy(&driver_build.stderr)
    );
    let provider_path = provider_output.to_str().expect("provider path is UTF-8");
    for requested in ["0", "1", "16", "17"] {
        let output = Command::new(&driver_output)
            .args(["dlopen", provider_path])
            .env("P11SCOPE_FIXTURE_INTERFACES", requested)
            .output()
            .expect("execute interface-count fixture row");
        assert!(
            output.status.success(),
            "interface count {requested} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    for mode in [
        "needed",
        "dlopen",
        "pause-partial",
        "exec-fail",
        "zero-modules",
    ] {
        assert!(driver.contains(mode), "driver lane mode missing: {mode}");
    }
}

#[test]
fn live_discovery_post_gate_reads_after_done_marker() {
    let driver = read("tests/fixtures/live-discovery-driver.c");
    let done = driver
        .find("emit(\"P11SCOPE_FIXTURE driver done\\n\");")
        .expect("driver must emit its existing done marker");
    let post_gate = driver
        .find("const char *post_gate = getenv(\"P11SCOPE_FIXTURE_POST_GATE\");")
        .expect("driver must expose the optional post-call gate");
    let post_read = post_gate
        + driver[post_gate..]
            .find("read(STDIN_FILENO, &byte, 1)")
            .expect("post-call gate must read exactly one byte");
    assert!(
        done < post_read,
        "post-call gate must read only after the successful-call done marker"
    );
}

#[test]
fn lane13_cleanup_never_removes_unowned_collision_paths() {
    // Break caught: an early collision used to flow into the EXIT trap, which
    // unlinked the caller's kubeconfig although this run never created it.
    let gate = read("scripts/matrix/verify-knative.sh");
    let cleanup = between(&gate, "cleanup() {", "\n. scripts/cleanup-traps.sh");
    let directory = tempfile::tempdir().expect("temporary lane-13 collision directory");
    let script = directory.path().join("cleanup.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -u
. scripts/lib.sh
WORK={work}/work
KUBECONFIG=$WORK/kubeconfig
mkdir "$WORK"
: > "$KUBECONFIG"
PF_PID= PF_STARTTIME= PF_PGID= PF_SID= PF_GROUP_SNAPSHOT= PF_SESSION_EMPTY=1
LANE13_BODY_PID= LANE13_BODY_STARTTIME= LANE13_BODY_PGID= LANE13_BODY_SID=
LANE13_BODY_SIGNAL= LANE13_BODY_SIGNAL_STATUS=0
SPID= SUPERVISOR_PID= SUPERVISOR_STARTTIME=
ROOT_LAUNCH_PID= ROOT_PROCESS_PID= ROOT_PROCESS_STARTTIME=
CLUSTER_CREATED= IMAGE_CREATED= KUBECONFIG_CREATED=
IMAGE_ID= CLUSTER_NODE= CLUSTER_NODE_ID=
cleanup() {{{cleanup}
false
cleanup
"#,
            work = directory.path().display(),
            cleanup = cleanup,
        ),
    )
    .expect("write collision-cleanup script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise collision cleanup");
    assert_eq!(
        output.status.code(),
        Some(1),
        "cleanup output: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        directory.path().join("work/kubeconfig").exists(),
        "cleanup removed a pre-existing kubeconfig: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_preflight_and_release_reject_tool_error_redirect_and_cap_before_apply() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let preflight = between(&gate, "lane13_preflight() {", "\nlane13_image_facts() {");
    let require_curl = between(
        &gate,
        "lane13_require_curl() {",
        "\nlane13_record_inputs() {",
    );
    let fetch = between(&gate, "lane13_fetch_release() {", "\nlane13_sha256() {");
    let sha256 = between(&gate, "lane13_sha256() {", "\nterminate_port_forward() {");
    let directory = tempfile::tempdir().expect("temporary lane-13 negative fixture");
    let script = directory.path().join("negative.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}/work
KUBECONFIG=$WORK/kubeconfig
IMAGE=kind.local/test:unique
CLUSTER=test-unique
KNATIVE_VERSION=knative-v1.23.0
EVIDENCE={work}/evidence
FACTS=$EVIDENCE/facts.log
mkdir -p "$EVIDENCE"
: > "$FACTS"
docker() {{ case "$1 ${{2-}}" in 'image inspect') return 1;; 'image ls') return 9;; *) return 9;; esac; }}
kind() {{ case "$1 ${{2-}}" in 'get clusters') return 0;; *) return 9;; esac; }}
lane13_fact() {{ printf '%s\n' "$1" >> "$FACTS"; }}
lane13_preflight() {{{preflight}
set +e
lane13_preflight
preflight_status=$?
set -e
[ "$preflight_status" -ne 0 ]
[ ! -e "$WORK/kubeconfig" ]
mkdir -p "$WORK/releases"
curl() {{
  if [ "$1" = --version ]; then printf 'curl 8.4.0\n'; return; fi
  out=; while [ "$#" -gt 0 ]; do case "$1" in --output) out=$2; shift 2;; --write-out) shift 2;; *) shift;; esac; done
  case ${{CURL_MODE-redirect}} in
    redirect) printf release > "$out"; printf 'https://release-assets.githubusercontent.com:444/asset\n2\n' ;;
    cap) truncate -s 16777217 "$out"; printf 'https://release-assets.githubusercontent.com/asset\n0\n' ;;
    unsorted|sorted|duplicate|malformed|empty|nofinal|blank|control|nonascii|failure) /bin/cp -- "$D2_RELEASE_FIXTURES/${{out##*/}}" "$out"; printf 'https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml\n0\n' ;;
  esac
}}
kubectl() {{
  : > {work}/kubectl.called
  case $CURL_MODE in
    unsorted) printf 'service/z\nservice/a\n' ;;
    sorted) printf 'service/a\nservice/z\n' ;;
    duplicate) printf 'service/a\nservice/a\n' ;;
    malformed) printf 'service/a\nservice/Bad\n' ;;
    empty) return 0 ;;
    nofinal) printf 'service/a' ;;
    blank) printf 'service/a\n\n' ;;
    control) printf 'service/a\nservice/b\001\n' ;;
    nonascii) printf 'service/a\nservice/\303\251\n' ;;
    failure) return 1 ;;
    *) exit 99 ;;
  esac
}}
timeout() {{ while [ "$#" -gt 0 ]; do case "$1" in --signal=*|--kill-after=*) shift;; --signal|--kill-after) shift 2;; *s) shift; break;; *) break;; esac; done; "$@"; }}
lane13_require_curl() {{{require_curl}
lane13_fetch_release() {{{fetch}
lane13_sha256() {{{sha256}
for curl_version in 8.4 8.4.0.1 8.x.0; do
    if lane13_require_curl "$curl_version"; then exit 91; fi
done
lane13_require_curl 8.4.0
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ ! -e {work}/kubectl.called ]
rm -f "$WORK/releases/serving-crds.yaml"
CURL_MODE=cap
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ ! -e {work}/kubectl.called ]
rm -f "$WORK/releases/serving-crds.yaml"
CURL_MODE=unsorted
FACTS=$EVIDENCE/unsorted.facts
: > "$FACTS"
rm -f {work}/kubectl.called
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
[ -e {work}/kubectl.called ]
unsorted_projection=$(grep '^release_apply_serving-crds.yaml=' "$FACTS")
[ "$unsorted_projection" = "release_apply_serving-crds.yaml=service/a
release_apply_serving-crds.yaml=service/z" ]
[ "$(grep -Ec '^release_pre_sha256=.+$' "$FACTS")" -eq 1 ]
[ "$(grep -Ec '^release_post_sha256=.+$' "$FACTS")" -eq 1 ]
[ "$(sed -n 's/^release_pre_sha256=//p' "$FACTS")" = "$(sed -n 's/^release_post_sha256=//p' "$FACTS")" ]
[ "$(grep -Fxc 'release_apply_success_serving-crds.yaml=1' "$FACTS")" -eq 1 ]
[ ! -e "$WORK/releases/serving-crds.yaml" ] && [ ! -L "$WORK/releases/serving-crds.yaml" ]

CURL_MODE=sorted
FACTS=$EVIDENCE/sorted.facts
: > "$FACTS"
rm -f {work}/kubectl.called
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
[ -e {work}/kubectl.called ]
cmp "$EVIDENCE/unsorted.facts" "$FACTS"

CURL_MODE=duplicate
FACTS=$EVIDENCE/duplicate.facts
: > "$FACTS"
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ -e {work}/kubectl.called ]
[ -e "$WORK/releases/serving-crds.yaml" ]
! grep -Fq 'release_apply_serving-crds.yaml=' "$FACTS"
! grep -Fq 'release_apply_success_serving-crds.yaml=' "$FACTS"
rm -f "$WORK/releases/serving-crds.yaml"

CURL_MODE=malformed
FACTS=$EVIDENCE/malformed.facts
: > "$FACTS"
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ -e {work}/kubectl.called ]
[ -e "$WORK/releases/serving-crds.yaml" ]
! grep -Fq 'release_apply_serving-crds.yaml=' "$FACTS"
! grep -Fq 'release_apply_success_serving-crds.yaml=' "$FACTS"
rm -f "$WORK/releases/serving-crds.yaml"
for invalid_mode in empty nofinal blank control nonascii failure; do
    CURL_MODE=$invalid_mode
    FACTS=$EVIDENCE/$invalid_mode.facts
    : > "$FACTS"
    rm -f {work}/kubectl.called
    set +e
    lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
    release_status=$?
    set -e
    [ "$release_status" -ne 0 ]
    [ -e {work}/kubectl.called ]
    [ -e "$WORK/releases/serving-crds.yaml" ]
    ! grep -Fq 'release_apply_serving-crds.yaml=' "$FACTS"
    ! grep -Fq 'release_apply_success_serving-crds.yaml=' "$FACTS"
    rm -f "$WORK/releases/serving-crds.yaml"
done
"#,
            work = directory.path().display(),
            preflight = preflight,
            require_curl = require_curl,
            fetch = fetch,
            sha256 = sha256,
        ),
    )
    .expect("write lane-13 negative script");
    let output = Command::new("sh")
        .arg(&script)
        .env(
            "D2_RELEASE_FIXTURES",
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/lane13-evidence/releases"),
        )
        .output()
        .expect("exercise lane-13 negative controls");
    assert!(
        output.status.success(),
        "lane-13 negative controls failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_generated_bpf_requires_real_elf_and_rejects_text() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let generated = between(
        &gate,
        "lane13_record_generated_bpf()",
        "\nlane13_record_pod_identity() {",
    );
    let directory = tempfile::tempdir().expect("temporary generated-BPF directory");
    let bpf = directory
        .path()
        .join("product/release/build/p11scope-1/out/p11scope-ebpf");
    fs::create_dir_all(bpf.parent().unwrap()).expect("create generated-BPF directory");
    fs::write(&bpf, p11scope::EBPF_OBJECT).expect("write real embedded eBPF object");
    let source = directory.path().join("ebpf-source");
    fs::write(&source, p11scope::EBPF_OBJECT).expect("write eBPF source copy");
    let facts = directory.path().join("facts.log");
    let script = directory.path().join("generated-bpf.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={root}
PRODUCT=$WORK/product
FACTS=$WORK/facts.log
BPF=$PRODUCT/release/build/p11scope-1/out/p11scope-ebpf
SOURCE={source}
failure=0
lane13_fact() {{ printf '%s\n' "$1" >> "$FACTS"; }}
lane13_sha256() {{ /usr/bin/sha256sum "$1" | awk '{{ print $1 }}'; }}
lane13_record_generated_bpf(){generated}
if lane13_record_generated_bpf; then real_status=0; else real_status=$?; fi
printf 'real_status=%s\n' "$real_status"
[ "$real_status" -eq 0 ] || failure=1
[ "$real_status" -ne 0 ] || [ "$(wc -l < "$FACTS")" -eq 8 ] || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx "generated_bpf_path=$BPF" "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx "generated_bpf_size=$(stat -Lc %s "$BPF")" "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx "generated_bpf_sha256=$(/usr/bin/sha256sum "$BPF" | awk '{{ print $1 }}')" "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_build_id=absent "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_class=ELF64 "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_data=LSB "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_type=ET_REL "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_machine=EM_BPF "$FACTS" || failure=1
: > "$FACTS"
printf 'arbitrary text\n' > "$BPF"
if lane13_record_generated_bpf; then text_status=0; else text_status=$?; fi
printf 'text_status=%s\n' "$text_status"
[ "$text_status" -ne 0 ] || failure=1
[ ! -s "$FACTS" ] || failure=1
/bin/cp "$SOURCE" "$BPF"
readelf() {{ [ "$1" = -n ] && return 42; /usr/bin/readelf "$@"; }}
: > "$FACTS"
if lane13_record_generated_bpf; then readelf_status=0; else readelf_status=$?; fi
printf 'readelf_status=%s\n' "$readelf_status"
[ "$readelf_status" -ne 0 ] || failure=1
[ ! -s "$FACTS" ] || failure=1
exit "$failure"
"#,
            root = directory.path().display(),
            source = source.display(),
            generated = generated,
        ),
    )
    .expect("write generated-BPF contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise generated-BPF contract");
    assert!(
        output.status.success(),
        "generated-BPF contract failed: stdout={} stderr={} facts={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&facts).unwrap_or_else(|error| error.to_string())
    );
}

#[test]
fn lane13_generated_bpf_rejects_path_swap_at_final_identity() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let generated = between(
        &gate,
        "lane13_record_generated_bpf()",
        "\nlane13_record_pod_identity() {",
    );
    let directory = tempfile::tempdir().expect("temporary generated-BPF ABA directory");
    let bpf = directory
        .path()
        .join("product/release/build/p11scope-1/out/p11scope-ebpf");
    fs::create_dir_all(bpf.parent().unwrap()).expect("create generated-BPF ABA directory");
    fs::write(&bpf, p11scope::EBPF_OBJECT).expect("write original embedded eBPF object");
    let replacement = directory.path().join("replacement-ebpf");
    fs::write(&replacement, p11scope::EBPF_OBJECT).expect("write replacement eBPF object");
    let facts = directory.path().join("facts.log");
    let script = directory.path().join("generated-bpf-aba.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={root}
PRODUCT=$WORK/product
FACTS=$WORK/facts.log
BPF={bpf}
REPLACEMENT={replacement}
failure=0
STAT_CALLS=$WORK/stat-fd-calls
printf '0\n' > "$STAT_CALLS"
lane13_fact() {{ printf '%s\n' "$1" >> "$FACTS"; }}
lane13_sha256() {{ /usr/bin/sha256sum "$1" | awk '{{ print $1 }}'; }}
readelf() {{ [ "$1" = -n ] && printf '    Build ID: deadbeef\n' || /usr/bin/readelf "$@"; }}
stat() {{
    lane13_stat_target=
    for lane13_stat_arg do lane13_stat_target=$lane13_stat_arg; done
    if [ "$lane13_stat_target" = /proc/self/fd/9 ]; then
        lane13_stat_fd_calls=$(cat "$STAT_CALLS")
        lane13_stat_fd_calls=$((lane13_stat_fd_calls + 1))
        printf '%s\n' "$lane13_stat_fd_calls" > "$STAT_CALLS"
        if [ "$lane13_stat_fd_calls" -eq 3 ]; then
            /bin/mv -- "$BPF" "$BPF.aba-original"
            /bin/mv -- "$REPLACEMENT" "$BPF"
        fi
    fi
    exec /usr/bin/stat "$@"
}}
lane13_record_generated_bpf(){generated}
if lane13_record_generated_bpf; then
    aba_status=0
else
    aba_status=$?
fi
printf 'aba_status=%s\n' "$aba_status"
lane13_stat_fd_calls=$(cat "$STAT_CALLS")
printf 'pinned_fd_stat_calls=%s\n' "$lane13_stat_fd_calls"
[ "$aba_status" -ne 0 ] || failure=1
[ ! -s "$FACTS" ] || failure=1
[ "$lane13_stat_fd_calls" -eq 3 ] || failure=1
[ -f "$BPF.aba-original" ] || failure=1
[ -f "$BPF.aba-original" ] && /bin/mv -- "$BPF.aba-original" "$BPF"
exit "$failure"
"#,
            root = directory.path().display(),
            bpf = bpf.display(),
            replacement = replacement.display(),
            generated = generated,
        ),
    )
    .expect("write generated-BPF ABA contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise generated-BPF ABA contract");
    assert!(
        output.status.success(),
        "generated-BPF ABA contract failed: stdout={} stderr={} facts={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&facts).unwrap_or_else(|error| error.to_string())
    );
}

#[test]
fn lane13_failed_queries_remove_their_private_projections() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let image_state = between(
        &gate,
        "lane13_image_state() {",
        "\n\nlane13_image_facts() {",
    );
    let container_absent = between(
        &gate,
        "lane13_container_absent() {",
        "\n\nlane13_delete_owned_cluster() {",
    );
    let directory = tempfile::tempdir().expect("temporary projection directory");
    let script = directory.path().join("projection.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
EVIDENCE={evidence}
docker() {{ return 1; }}
lane13_image_state() {{{image_state}
lane13_container_absent() {{{container_absent}
lane13_image_state example.invalid/test:token || :
[ ! -e "$EVIDENCE/.lane13-image-projection" ]
lane13_container_absent node identifier || :
[ ! -e "$EVIDENCE/.lane13-container-projection" ]
"#,
            evidence = directory.path().display(),
            image_state = image_state,
            container_absent = container_absent,
        ),
    )
    .expect("write projection cleanup regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise failed projection cleanup");
    assert!(
        output.status.success(),
        "failed query retained scratch state: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_diagnostics_refuse_a_replaced_work_directory() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let preserve = between(
        &gate,
        "lane13_preserve_diagnostics() {",
        "\nterminate_port_forward() {",
    );
    let directory = tempfile::tempdir().expect("temporary diagnostic directory");
    let script = directory.path().join("diagnostics.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={root}/work
EVIDENCE={root}/evidence
BODY_STATUS=1
mkdir "$WORK" "$EVIDENCE"
WORK_CREATED=1
WORK_DEV_INO=$(stat -Lc '%d:%i' "$WORK")
mv "$WORK" "$WORK-old"
mkdir "$WORK"
: > "$WORK/profile.log"
reclaim_root_output() {{ : > {root}/reclaimed; }}
lane13_preserve_diagnostics() {{{preserve}
set +e
lane13_preserve_diagnostics
status=$?
set -e
[ "$status" -ne 0 ]
[ ! -e {root}/reclaimed ]
[ ! -e "$EVIDENCE/profile.log" ]
"#,
            root = directory.path().display(),
            preserve = preserve,
        ),
    )
    .expect("write diagnostic identity regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise diagnostic work identity");
    assert!(
        output.status.success(),
        "diagnostics consumed a replaced work directory: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn unbounded_gate_match_accepts_a_live_only_capability_fixture() {
    let deceptive = [
        "for gate in scripts/verify-inspect-doctor.sh; do",
        "    \"$gate\" --self-test",
        "done",
        "echo \"=== scripts/verify-capability-tier.sh ===\"",
        "scripts/verify-capability-tier.sh",
    ]
    .join("\n");
    assert!(deceptive.contains("scripts/verify-capability-tier.sh"));
    let self_test_loop = between(&deceptive, "for gate in ", "done");
    assert!(!self_test_loop.contains("scripts/verify-capability-tier.sh"));
}

#[test]
fn previous_gate_contract_accepts_live_loop_and_ci_substring_mutations() {
    let duplicate_live = [
        "for gate in scripts/verify-inspect-doctor.sh scripts/verify-capability-tier.sh; do",
        "    \"$gate\"",
        "done",
        "echo \"=== scripts/verify-capability-tier.sh ===\"",
        "scripts/verify-capability-tier.sh",
        "echo \"=== gates: ALL OK ===\"",
    ]
    .join("\n");
    let old_live_section = between(
        &duplicate_live,
        "    \"$gate\"\ndone\n",
        "echo \"=== gates: ALL OK ===\"",
    );
    assert_eq!(
        duplicate_live
            .lines()
            .filter(|line| *line == "scripts/verify-capability-tier.sh")
            .count(),
        1
    );
    assert_eq!(
        old_live_section
            .lines()
            .filter(|line| *line == "scripts/verify-capability-tier.sh")
            .count(),
        1
    );
    let live_loop = between(&duplicate_live, "for gate in ", "done");
    assert!(live_loop.contains("scripts/verify-capability-tier.sh"));

    let deceptive_ci = [
        "      # - run: scripts/verify-capability-tier.sh --self-test",
        "      - run: scripts/verify-capability-tier.sh --self-test-extra",
    ]
    .join("\n");
    let marker = "      - run: scripts/verify-capability-tier.sh --self-test";
    assert!(deceptive_ci.contains(marker));
    assert_eq!(
        deceptive_ci
            .lines()
            .map(str::trim)
            .filter(|line| *line == "- run: scripts/verify-capability-tier.sh --self-test")
            .count(),
        0
    );
}
