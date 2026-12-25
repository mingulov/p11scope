#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Release-asset container publish at the extracted workflow seams.

container-publish.yml downloads the published release tarball, SHA256SUMS
and RELEASE.json for the tag, verifies the checksums and the RELEASE tree,
head ancestry and version,
builds the reconciled observer-release Dockerfile with --network=none,
smokes it (including the permanent cell on the built bytes), and publishes
:<version> (and :latest only when the tag is the newest stable) on final
vX.Y.Z tags. Ordinary push CI never holds packages:write; only the push
job does. Tag classification runs against a stub docker; no registry is
touched.
"""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/container-publish.yml"
RELEASE_DOCKERFILE = ROOT / "deploy/Dockerfile.observer-release"
RUNBOOK = ROOT / "RELEASING.md"
IMAGE_ID = "sha256:" + "ab12" * 16
VERSION_DIGEST = "sha256:" + "11" * 32


def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def step(name, job):
    return next(item for item in workflow()["jobs"][job]["steps"] if item.get("name") == name)


class ContainerPublishTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="p11scope-container-publish-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.env = {key: value for key, value in os.environ.items()}
        self.env["PATH"] = os.defpath

    def test_workflow_triggers_on_release_published_and_scopes_publish_rights(self):
        self.assertTrue(WORKFLOW.is_file(), "the release publish workflow is missing")
        document = workflow()
        trigger = document.get("on", document.get(True))
        self.assertEqual(set(trigger), {"release", "workflow_dispatch"},
                         "publish runs on release publication (plus a gated tag retry), nothing else")
        self.assertEqual(trigger["release"], {"types": ["published"]})
        self.assertEqual(document["permissions"], {"contents": "read"},
                         "the top level stays read-only; only the push job writes packages")
        self.assertEqual(document.get("concurrency"),
                         {"group": "container-publish", "cancel-in-progress": False},
                         "concurrent publishes must serialize, never cancel")
        self.assertEqual(set(document["jobs"]), {"build", "push"})
        pins = {item["uses"]
                for path in (ROOT / ".github/workflows").glob("*.yml") if path != WORKFLOW
                for job in yaml.safe_load(path.read_text())["jobs"].values()
                for item in job.get("steps", ()) if "uses" in item}
        # The provenance attestation is publish-only (no check workflow
        # attests); its pin is allowlisted here, pinned by full commit
        # SHA, the same pin package-preview.yml attests files with.
        pins.add("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8")
        text = WORKFLOW.read_text()
        self.assertIn("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2",
                      text, "the attest pin must carry its version comment")
        for name, job in document["jobs"].items():
            self.assertEqual(job["runs-on"], "ubuntu-26.04")
            for item in job["steps"]:
                if "uses" in item:
                    self.assertIn(item["uses"], pins, f"unreviewed action in {name}")
        build_steps = document["jobs"]["build"]["steps"]
        self.assertEqual(build_steps[0]["with"]["fetch-depth"], 0)
        self.assertNotIn("permissions", document["jobs"]["build"],
                         "build must inherit the read-only top-level permissions")
        self.assertEqual(document["jobs"]["push"]["permissions"],
                         {"packages": "write", "id-token": "write",
                          "attestations": "write"},
                         "push holds the registry write plus attestation only; "
                         "no checkout, no contents")
        for item in document["jobs"]["push"]["steps"]:
            self.assertNotIn("checkout", item.get("uses", ""),
                             "push must not check out: it re-identifies the build tarball")
        self.assertEqual(document["jobs"]["push"]["needs"], "build")
        self.assertNotIn("needs", document["jobs"]["build"])

    def test_build_publishes_from_the_verified_release_tarball(self):
        self.assertTrue(WORKFLOW.is_file(), "the release publish workflow is missing")
        build = workflow()["jobs"]["build"]
        gate = build.get("if", "")
        for marker in ("github.ref_type == 'tag'", "refs/tags/v",
                       "github.repository == 'mingulov/p11scope'"):
            self.assertIn(marker, gate, f"build must gate on {marker}")
        self.assertIn("github.event_name", gate, "build must distinguish release from dispatch")
        bodies = "\n".join(item.get("run", "") for item in build["steps"])
        for marker in ("gh release download", "SHA256SUMS", "RELEASE.json",
                       "sha256sum --check", "deploy/Dockerfile.observer-release",
                       "TARBALL_SHA256", "docker pull",
                       "docker build --network=none",
                       "SOURCE_DATE_EPOCH", "rewrite-timestamp=true,unpack=false",
                       "--provenance=false",
                       "scratch"):
            self.assertIn(marker, bodies, f"build must {marker}")
        self.assertIn("GITHUB_SHA", bodies, "build must bind the RELEASE check to the tag commit")
        for marker in ("^{tree}", "merge-base --is-ancestor", "GITHUB_REF_NAME#v"):
            self.assertIn(marker, bodies,
                          f"build must check {marker} (tree, ancestry, version)")
        self.assertIn("tag_version%%-*}", bodies,
                      "build must strip the RC suffix for the version check")
        self.assertIn("$release_head^{tree}", bodies,
                      "build must bind the packaged head to the RELEASE tree, not just the tag commit")
        self.assertIn("release_vars=$(python3", bodies,
                      "build must capture the RELEASE parse so a Python failure fails the step")
        self.assertIn('eval "$release_vars"', bodies,
                      "build must eval the captured RELEASE assignments")
        self.assertNotIn('eval "$(python3', bodies,
                         "eval must not hide a Python failure behind its own zero exit")
        self.assertLess(bodies.index('$2 == "RELEASE.json"'),
                        bodies.index("python3 -I - RELEASE.json"),
                        "the RELEASE.json checksum must verify before the file is parsed")
        self.assertIn("--pattern", bodies, "build must download only the needed assets")
        self.assertIn('$2 == "RELEASE.json"', bodies,
                      "build must verify the RELEASE.json line explicitly")
        for marker in ("GNU tar", "tar -tzf", "tarball-members", "unsafe members"):
            self.assertIn(marker, bodies,
                          f"build must list raw tarball members with GNU tar ({marker})")
        self.assertNotIn("sha256sum --check SHA256SUMS", bodies,
                         "SHA256SUMS covers files not downloaded; verify the needed lines only")
        self.assertNotIn("cargo build", bodies,
                         "the published image holds release bytes, never a rebuild")
        self.assertNotIn("--target x86_64-unknown-linux-musl --bin p11scope", bodies,
                         "the published image holds release bytes, never a rebuild")
        self.assertIn("FROM", bodies)
        self.assertNotIn("docker push", bodies, "only the push job may push")
        self.assertNotIn("ghcr.io", bodies, "only the push job may name the registry")
        for marker in ("git rev-parse HEAD", "git status --porcelain",
                       "verify-container-image.sh --image",
                       "check-cell-results.py",
                       "--require host-exact", "--require container-exact",
                       "--require refusal-pidns", "--require refusal-cap",
                       "--require five-cap-exact", "--require recovery-var-tmp"):
            self.assertIn(marker, bodies, f"build must {marker}")
        for marker in ("docker run", "--version", "doctor", "inventory --system",
                       "inventory_code=$?", 'test "$inventory_code" -eq 0',
                       "softhsm", "p11scope/inventory/v1"):
            self.assertIn(marker, bodies, f"build smoke must {marker}")
        self.assertIn("GITHUB_REF_NAME", bodies, "smoke must assert --version matches the tag")
        uploads = [item for item in build["steps"] if "upload-artifact" in item.get("uses", "")]
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0]["with"].get("name"), "container-publish-tarball")
        self.assertEqual(uploads[0]["with"].get("if-no-files-found"), "error")
        self.assertIn("image-id", bodies)
        self.assertIn("is-latest", bodies, "build must record whether the tag is newest stable")

    def test_smoke_version_matches_tag_and_build_flavor(self):
        # The release image is the full build, and --version names the
        # build flavour in parentheses; the smoke must expect exactly
        # that. Both sides are parsed, not hardcoded, so editing either
        # the smoke string or build_flavor() without the other fails here
        # instead of on the release tag.
        body = step("Smoke-test the image", "build").get("run", "")
        expected_lines = [line.strip() for line in body.splitlines()
                          if line.strip().startswith("expected=")]
        self.assertEqual(len(expected_lines), 1,
                         f"smoke must set one expected version line: {expected_lines}")
        match = re.fullmatch(
            r'expected="p11scope \$\{v%%-\*\} \(([^)]+)\)"', expected_lines[0])
        self.assertIsNotNone(
            match,
            f"smoke must expect the stripped tag plus the flavour: {expected_lines[0]}")
        lib = (ROOT / "src/lib.rs").read_text(encoding="utf-8")
        start = lib.index("pub fn build_flavor()")
        end = lib.index("\n}\n", start)
        before, _, after = lib[start:end].partition("} else {")

        def literals(segment):
            # Statement-position string literals; the cfg!(feature = ...)
            # line names the feature, not a flavour.
            return [found for line in segment.splitlines() if "cfg!" not in line
                    for found in re.findall(r'"([^"]+)"', line)]

        limited = literals(before)
        full = literals(after)
        self.assertEqual(len(limited), 1, f"one limited flavour literal: {limited}")
        self.assertEqual(len(full), 1, f"one full flavour literal: {full}")
        self.assertIn("limited", limited[0])
        self.assertEqual(match.group(1), full[0],
                         "smoke flavour must equal build_flavor()'s full value")

    def test_release_dockerfile_defers_member_check_to_the_gnu_tar_step(self):
        self.assertTrue(RELEASE_DOCKERFILE.is_file(), "the release Dockerfile is missing")
        release = RELEASE_DOCKERFILE.read_text()
        self.assertNotIn("tar -tzf /tmp/release.tar.gz | grep", release,
                         "busybox tar strips unsafe members in the listing, "
                         "so the in-image grep never fires")
        self.assertIn("GNU tar", release,
                      "the Dockerfile must point at the workflow download step "
                      "that lists raw member names")

    def test_runbook_latest_recovery_and_tag_identity(self):
        self.assertTrue(RUNBOOK.is_file(), "the release runbook is missing")
        runbook = RUNBOOK.read_text()
        for marker in ("--prefer-index=false", "{{.Manifest.Digest}}",
                       "write:packages", "delete the GHCR package version",
                       "removes every tag on that digest",
                       "record its digest by hand",
                       "the build step's image ID",
                       "line from `docker push`"):
            self.assertIn(marker, runbook, f"the runbook recovery must say {marker}")
        self.assertNotIn("delete the version tag", runbook,
                         "recovery deletes the GHCR package version, not one tag")
        for marker in ("tag commit's tree equals",
                       "is an ancestor of the tag commit"):
            self.assertIn(marker, runbook, f"step 7.1 must say {marker}")
        self.assertNotIn("`git rev-parse HEAD` equals the `head` fact", runbook,
                         "step 7.1 must not require HEAD to equal the packaged head")

    def test_push_logs_in_from_step_env_and_names_tags_behind_the_final_gate(self):
        self.assertTrue(WORKFLOW.is_file(), "the release publish workflow is missing")
        push = workflow()["jobs"]["push"]
        gate = push.get("if", "")
        for marker in ("github.ref_type == 'tag'", "refs/tags/v",
                       "github.repository == 'mingulov/p11scope'"):
            self.assertIn(marker, gate, f"push must gate on {marker}")
        downloads = [item for item in push["steps"] if "download-artifact" in item.get("uses", "")]
        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0]["with"].get("name"), "container-publish-tarball")
        bodies = "\n".join(item.get("run", "") for item in push["steps"])
        for marker in ("docker load", "docker tag", "docker login ghcr.io",
                       "ghcr.io/mingulov/p11scope", "docker push",
                       "ghcr.io/mingulov/p11scope:latest",
                       "buildx imagetools inspect", "is-latest"):
            self.assertIn(marker, bodies, f"push must {marker}")
        self.assertIn("{{.Manifest.Digest}}", bodies,
                      "digest queries must use the Go field name")
        self.assertNotIn("{{.Manifest.digest}}", bodies,
                         "JSON tags do not apply to Go templates")
        self.assertIn(": not found", bodies,
                      "only a not-found probe may be treated as absent")
        self.assertIn("REGISTRY_TOKEN", bodies, "login must use the step env token")
        self.assertIn("REGISTRY_USER", bodies, "login must use the step env user")
        self.assertNotIn("GITHUB_TOKEN", bodies, "login must not use the unset default variable")
        for item in push["steps"]:
            self.assertNotIn("${{", item.get("run", ""),
                             "no expression interpolation inside a run script")
        push_step = step("Push the exact built image on the release tag", "push")
        env = push_step.get("env", {})
        self.assertEqual(env.get("REGISTRY_TOKEN"), "${{ secrets.GITHUB_TOKEN }}")
        self.assertEqual(env.get("REGISTRY_USER"), "${{ github.actor }}")
        self.assertEqual(push_step.get("id"), "push",
                         "the attest step reads the digest from the push step id")
        self.assertIn("GITHUB_REF_NAME", bodies)
        self.assertIn(r'[[ "$GITHUB_REF_NAME" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]', bodies)
        self.assertIn(r'[[ "$GITHUB_REF_NAME" =~ ^v[0-9]+\.[0-9]+\.[0-9]+- ]]', bodies)
        self.assertIn("not publishing", bodies)
        self.assertIn("not a version tag", bodies)
        self.assertIn('echo "digest=$version_digest" >>"$GITHUB_OUTPUT"', bodies,
                      "the final-tag path must report the pushed digest as a step output")
        load_at = bodies.index("docker load")
        classify_at = bodies.index(r'[[ "$GITHUB_REF_NAME" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]')
        self.assertLess(load_at, classify_at,
                        "load and image-ID check must precede tag classification")
        digest_at = bodies.index('echo "digest=$version_digest" >>"$GITHUB_OUTPUT"')
        self.assertLess(classify_at, digest_at,
                        "the digest output must sit behind the final-tag gate, "
                        "so prereleases and refusals report no digest")
        self.assertLess(bodies.index("not publishing"), digest_at,
                        "the prerelease exit must precede the digest output")
        uploads = [item for item in push["steps"] if "upload-artifact" in item.get("uses", "")]
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0]["with"].get("name"), "container-publish-receipt")
        self.assertEqual(uploads[0]["with"].get("if-no-files-found"), "error")

    def test_attest_covers_the_pushed_digest_only_on_final_tags(self):
        self.assertTrue(WORKFLOW.is_file(), "the release publish workflow is missing")
        push = workflow()["jobs"]["push"]
        subjects = [item for item in push["steps"]
                    if "attest-build-provenance" in item.get("uses", "")]
        self.assertEqual(len(subjects), 1, "push must attest the published digest once")
        attest = subjects[0]
        self.assertEqual(attest["uses"],
                         "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
                         "the attest step must use the reviewed file-attestation pin")
        self.assertEqual(attest.get("if"), "${{ steps.push.outputs.digest != '' }}",
                         "attest must run only when the push reported a digest, "
                         "never on the prerelease or refusal paths")
        self.assertEqual(attest["with"].get("subject-name"), "ghcr.io/mingulov/p11scope")
        self.assertEqual(attest["with"].get("subject-digest"),
                         "${{ steps.push.outputs.digest }}")
        self.assertIs(attest["with"].get("push-to-registry"), True,
                      "the attestation must land in the registry beside the image")
        self.assertNotIn("subject-path", attest["with"],
                         "the image attestation names a digest, not a file path")
        order = [item.get("name", item.get("uses", "")) for item in push["steps"]]
        push_at = order.index("Push the exact built image on the release tag")
        attest_at = order.index(attest.get("name"))
        self.assertLess(push_at, attest_at, "attest must run after the push")

    def run_push(self, ref, *, version_digest=VERSION_DIGEST, latest_digest=None,
                 is_latest="true", existing_digest="", probe_error=""):
        if latest_digest is None:
            latest_digest = version_digest
        self.assertTrue(WORKFLOW.is_file(), "the release publish workflow is missing")
        push_step = step("Push the exact built image on the release tag", "push")
        body = push_step["run"]
        # The runner substitutes the step env expressions before the shell
        # sees them; the test builds the same environment from the step's
        # own env map instead of injecting a token.
        env_map = dict(push_step.get("env", {}))
        token = env_map.get("REGISTRY_TOKEN", "").replace(
            "${{ secrets.GITHUB_TOKEN }}", "test-token")
        user = env_map.get("REGISTRY_USER", "").replace(
            "${{ github.actor }}", "test-actor")
        fixture = self.base / ref.replace("/", "_")
        incoming = fixture / "publish-in"
        incoming.mkdir(parents=True)
        (incoming / "observer.tar").write_bytes(b"stub-image-bytes")
        (incoming / "image-id.txt").write_text(IMAGE_ID + "\n")
        (incoming / "is-latest.txt").write_text(is_latest + "\n")
        tools = fixture / "bin"
        tools.mkdir()
        (tools / "docker").write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'echo "docker $*" >>"$FAKE_CALLS"\n'
            'cmd="$1"; shift\n'
            'case "$cmd" in\n'
            "  load) exit 0 ;;\n"
            '  inspect) printf \'%s\\n\' "$FAKE_IMAGE_ID" ;;\n'
            "  tag) exit 0 ;;\n"
            "  login)\n"
            "    data=$(cat)\n"
            '    if [ -z "$data" ]; then echo "login: empty password" >&2; exit 1; fi\n'
            "    ;;\n"
            "  push)\n"
            '    case "$1" in\n'
            '      *:latest) digest="$FAKE_DIGEST_LATEST" ;;\n'
            '      *) digest="$FAKE_DIGEST_VERSION" ;;\n'
            "    esac\n"
            '    echo "$1: digest: $digest size: 1234"\n'
            "    ;;\n"
            "  buildx)\n"
            "    format=\"\"; prev=\"\"\n"
            '    for arg in \"$@\"; do\n'
            '      case \"$prev\" in --format) format=\"$arg\" ;; esac\n'
            '      case \"$arg\" in --format=*) format=\"${arg#--format=}\" ;; esac\n'
            '      prev=\"$arg\"\n'
            "    done\n"
            "    if [ -n \"$format\" ] && [ \"$format\" != '{{.Manifest.Digest}}' ]; then\n"
            '      echo \"unexpected --format: $format\" >&2; exit 1\n'
            "    fi\n"
            '    image="${@: -1}"\n'
            '    if grep -q "^docker push " "$FAKE_CALLS" 2>/dev/null; then\n'
            '      case "$image" in\n'
            '        *:latest) printf \'%s\\n\' "$FAKE_DIGEST_LATEST" ;;\n'
            '        *) printf \'%s\\n\' "$FAKE_DIGEST_VERSION" ;;\n'
            "      esac\n"
            "      exit 0\n"
            "    fi\n"
            '    if [ -n \"${FAKE_PROBE_ERROR:-}\" ]; then\n'
            '      printf \'%s\\n\' \"$FAKE_PROBE_ERROR\" >&2\n'
            "      exit 1\n"
            "    fi\n"
            '    if [ -n "${FAKE_EXISTING_DIGEST:-}" ]; then\n'
            '      printf \'%s\\n\' "$FAKE_EXISTING_DIGEST"\n'
            "      exit 0\n"
            "    fi\n"
            '    printf \'ERROR: %s: not found\\n\' \"$image\" >&2; exit 1\n'
            "    ;;\n"
            '  *) echo "unexpected docker $cmd" >&2; exit 99 ;;\n'
            "esac\n"
        )
        (tools / "docker").chmod(0o700)
        calls = fixture / "calls.log"
        summary = fixture / "summary.md"
        outputs_path = fixture / "github-output.txt"
        env = {**self.env, "PATH": f"{tools}:/usr/bin:/bin",
               "GITHUB_REF_NAME": ref, "GITHUB_SHA": "c" * 40,
               "REGISTRY_TOKEN": token, "REGISTRY_USER": user,
               "GITHUB_STEP_SUMMARY": str(summary),
               "GITHUB_OUTPUT": str(outputs_path),
               "FAKE_CALLS": str(calls), "FAKE_IMAGE_ID": IMAGE_ID,
               "FAKE_DIGEST_VERSION": version_digest,
               "FAKE_DIGEST_LATEST": latest_digest,
               "FAKE_EXISTING_DIGEST": existing_digest,
               "FAKE_PROBE_ERROR": probe_error}
        env.pop("GITHUB_TOKEN", None)
        result = subprocess.run(["bash", "--noprofile", "--norc", "-c", body],
                                cwd=fixture, env=env, text=True,
                                capture_output=True, timeout=30)
        logged = calls.read_text().splitlines() if calls.exists() else []
        receipt = incoming / "receipt.txt"
        outputs = {}
        if outputs_path.exists():
            for line in outputs_path.read_text().splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    outputs[key] = value
        return result, logged, receipt, summary, outputs

    def test_final_tag_publishes_the_version_and_latest_tags(self):
        result, logged, receipt, summary, outputs = self.run_push("v0.7.0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        pushes = [line for line in logged if line.startswith("docker push ")]
        self.assertEqual(pushes, ["docker push ghcr.io/mingulov/p11scope:0.7.0",
                                  "docker push ghcr.io/mingulov/p11scope:latest"])
        text = receipt.read_text()
        self.assertIn("ghcr.io/mingulov/p11scope:0.7.0", text)
        self.assertIn("ghcr.io/mingulov/p11scope:latest", text)
        self.assertIn(VERSION_DIGEST, text)
        self.assertIn("c" * 40, text)
        self.assertIn("published", summary.read_text())
        self.assertEqual(outputs, {"digest": VERSION_DIGEST},
                         "the final-tag path must report the pushed digest for attest")

    def test_final_tag_skips_latest_when_a_newer_stable_exists(self):
        result, logged, receipt, summary, outputs = self.run_push("v0.7.0", is_latest="false")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        pushes = [line for line in logged if line.startswith("docker push ")]
        self.assertEqual(pushes, ["docker push ghcr.io/mingulov/p11scope:0.7.0"])
        text = receipt.read_text()
        self.assertIn("ghcr.io/mingulov/p11scope:0.7.0", text)
        self.assertNotIn(":latest", text)
        self.assertIn(VERSION_DIGEST, text)
        self.assertEqual(outputs, {"digest": VERSION_DIGEST},
                         "the version-only path still reports the digest for attest")

    def test_prerelease_tag_logs_in_without_publishing(self):
        result, logged, receipt, summary, outputs = self.run_push("v0.7.0-rc1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(any(line.startswith("docker load ") for line in logged),
                        "prereleases must still load the tarball")
        self.assertTrue(any(line.startswith("docker inspect ") for line in logged),
                        "prereleases must still check the image ID")
        self.assertTrue(any("docker login" in line for line in logged),
                        "prereleases must still prove the login")
        self.assertEqual([line for line in logged if "docker push " in line], [])
        self.assertIn("not published", receipt.read_text())
        self.assertIn("not published", summary.read_text())
        self.assertEqual(outputs, {}, "a prerelease must report no digest, so attest skips")

    def test_non_version_tag_refuses_without_publishing(self):
        result, logged, receipt, _, outputs = self.run_push("vfoo")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([line for line in logged if "docker push " in line], [])
        self.assertFalse(receipt.exists(), "a refused tag must leave no receipt")
        self.assertEqual(outputs, {}, "a refused tag must report no digest")

    def test_mismatched_push_digests_refuse(self):
        result, logged, receipt, _, outputs = self.run_push("v0.7.0", latest_digest="sha256:" + "33" * 32)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(receipt.exists(), "mismatched digests must leave no receipt")
        self.assertEqual(outputs, {}, "mismatched digests must report no digest")

    def test_existing_version_tag_refuses_before_pushing(self):
        result, logged, receipt, _, outputs = self.run_push(
            "v0.7.0", existing_digest="sha256:" + "44" * 32)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([line for line in logged if "docker push " in line], [],
                         "an existing tag must be refused before any push")
        self.assertFalse(receipt.exists(), "a refused overwrite must leave no receipt")
        self.assertEqual(outputs, {}, "a refused overwrite must report no digest")

    def test_probe_error_fails_closed_without_pushing(self):
        result, logged, receipt, _, outputs = self.run_push(
            "v0.7.0", probe_error="ERROR: denied: permission_denied: access forbidden")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([line for line in logged if "docker push " in line], [],
                         "a failed probe must not be treated as absent")
        self.assertFalse(receipt.exists(), "a failed probe must leave no receipt")
        self.assertEqual(outputs, {}, "a failed probe must report no digest")

    def test_missing_registry_env_fails_the_login(self):
        # Deleting the step env key must fail the test: with no token the
        # stub login (which refuses empty stdin) fails the push body.
        push_step = step("Push the exact built image on the release tag", "push")
        self.assertIn("REGISTRY_TOKEN", push_step.get("env", {}),
                      "the push step must carry its registry token in env")
        result, logged, _, _, _ = self.run_push("v0.7.0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(any("docker login" in line for line in logged))
        # Re-run with the token removed: the same body must now fail at login.
        fixture = self.base / "notoken"
        incoming = fixture / "publish-in"
        incoming.mkdir(parents=True)
        (incoming / "observer.tar").write_bytes(b"stub-image-bytes")
        (incoming / "image-id.txt").write_text(IMAGE_ID + "\n")
        (incoming / "is-latest.txt").write_text("true\n")
        tools = fixture / "bin"
        tools.mkdir()
        (tools / "docker").write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\necho \"docker $*\" >>\"$FAKE_CALLS\"\n"
            'cmd="$1"; shift\ncase "$cmd" in\nload) exit 0 ;;\n'
            'inspect) printf \'%s\\n\' "$FAKE_IMAGE_ID" ;;\ntag) exit 0 ;;\n'
            'login) data=$(cat); if [ -z "$data" ]; then exit 1; fi ;;\n'
            "push) exit 0 ;;\n"
            'buildx) echo "not found" >&2; exit 1 ;;\n*) exit 99 ;;\nesac\n')
        (tools / "docker").chmod(0o700)
        calls = fixture / "calls.log"
        env = {**self.env, "PATH": f"{tools}:/usr/bin:/bin",
               "GITHUB_REF_NAME": "v0.7.0", "GITHUB_SHA": "c" * 40,
               "REGISTRY_TOKEN": "", "REGISTRY_USER": "test-actor",
               "GITHUB_STEP_SUMMARY": str(fixture / "summary.md"),
               "GITHUB_OUTPUT": str(fixture / "github-output.txt"),
               "FAKE_CALLS": str(calls), "FAKE_IMAGE_ID": IMAGE_ID}
        result = subprocess.run(["bash", "--noprofile", "--norc", "-c", push_step["run"]],
                                cwd=fixture, env=env, text=True,
                                capture_output=True, timeout=30)
        self.assertNotEqual(result.returncode, 0, "empty login stdin must fail")


if __name__ == "__main__":
    unittest.main()
