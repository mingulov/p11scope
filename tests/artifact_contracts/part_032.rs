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
