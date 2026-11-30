#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Typed public matrix: schema-checked uploads, never raw stderr/stdout.

The gated cells' full records (observer argv, module paths, refused
reasons, notes, artifact paths) stay runner-local in matrix.json. Only
public-matrix.json is uploaded, and it must carry typed records only:
enumerated keys, fixed reason codes, booleans, counters, digests.

These tests pin that contract: the reason/gate code tables, the
projection fidelity on real measurement output, every refusal shape,
the output schema validator (including a full key-enumeration pin),
and the end-to-end byte search — a fake PIN, a path and an env-like
string through the real measurement + assembly CLI, asserting zero
planted bytes in the upload while the local matrix still carries them
(the non-vacuity half: a plant that never flowed proves nothing).
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.dont_write_bytecode = True
from _loader import load_path

audit_oracle = load_path(ROOT / "tests/python/test_audit_oracle.py",
                         "public_matrix_audit_oracle")
canary_checker = load_path(ROOT / "scripts/check-canary-evidence.py",
                           "public_matrix_canary")
assemble = load_path(ROOT / "scripts/assemble-system-scope-matrix.py",
                     "public_matrix_assemble")

PIN = canary_checker.fixture_sentinels()["PIN"]
PATH_MARK = b"/private/tainted/PATH_MARK_9f8e/owned.so"
ENV_MARK = b"TAINTED_ENV_B2c4=tainted-env-value"
GIT_REV = "0" * 40
IDENTITY = {"path": "/work/observer/p11scope", "dev": [8, 1], "ino": 99,
            "size": 1234, "sha256": "ab" * 32}

# Every key the public schema may emit inside one cell record. Cell
# keys at matrix level are scope/mode pairs, pinned separately. A
# renderer change that adds a key must update this pin explicitly
# (contract bump).
PUBLIC_KEYS = frozenset({
    "schema",
    "condition", "scope", "mode", "duration_s", "n_calls", "pace_us",
    "seed", "map_early", "ring_bytes", "drain_interval_ms", "sink",
    "sink_rate_kbps", "gate", "mapping_gate", "has_manifest",
    "build_profile", "detailed_profile",
    "host", "ncpu", "possible_cpus", "loadavg_1m", "loadavg_5m",
    "loadavg_15m",
    "harness", "name", "git_rev", "git_clean", "git_tracked_clean",
    "observer_exit", "observer_timed_out", "observer_signal",
    "verdict", "report_schema",
    "capture_block",
    "phases", "discovery_s", "load_s", "attach_s", "capture_measured_s",
    "capture_requested_s", "drain_s", "detach_s", "publish_s", "wall_s",
    "attach_fd_estimate_s", "capture_proven_lower_bound_s", "fd_baseline",
    "fd_max", "burst_outside_window", "burst_window_relation",
    "attach_boundary_source", "capture_boundary_source", "loop_end_source",
    "loop_end_reason", "method_warning_count",
    "window", "gate_strength", "window_valid",
    "event_path", "generated_total", "kernel_observed_total",
    "kernel_loss_event", "ring_capacity_records", "predicted_burst_loss",
    "burst_wall_s", "burst_rate_per_s", "delivered_derived",
    "lines_vs_raw_calls_match",
    "scheduling", "check_ok", "attribution_status",
    "cancel_probe", "pass", "marker_signal", "marker_ticks",
    "evidence", "scan_ms", "counters_source", "counters",
    "attach_failure_count", "attached_probes", "slots_allocated",
    "slots_active_derived", "table_entries", "admitted_module_count",
    "admitted_tables_total", "refused_module_count", "refused_reasons",
    "modules_skipped_count", "tables_admitted", "tables_refused",
    "surfaces_total", "spill_uncorroborated_candidates",
    "in_flight_at_end", "attach_mechanism_count",
    "truth_vs_observed", "truth_total", "truth_prego_total",
    "observed_total", "observed_source", "owned_observed_total",
    "counts_match",
    "observer", "samples", "sample_wall_s", "cpu_user_s", "cpu_sys_s",
    "cpu_total_s", "cpu_pct_of_wall", "rss_max_bytes", "rss_first_bytes",
    "rss_last_bytes", "fds_max", "threads_max",
    "trace_stream", "call_lines_total", "qualified_lines",
    "mechanism_lines", "lost_total", "truncated", "count_evidence",
    "stats_entered", "stats_returned", "raw_calls", "crosscheck_holds",
    "detailed_resources", "profile", "component_payload_bytes",
    "static_singles_links",
})


def base_record(tmp, **overrides):
    """One real system/profile measurement with default synthetic inputs."""
    params = dict(scope="system", mode="profile",
                  workload_argv=["controlled-owned.so"],
                  report_text=audit_oracle.profile_report(
                      functions=[], discovery=[]),
                  truth={"C_GenerateRandom": 1})
    params.update(overrides)
    return audit_oracle.run_measure(Path(tmp), **params)


def render(record, rev=GIT_REV):
    return assemble.render_public_record(
        record, rev, assemble.load_allowed_counters())


class ReasonCodeTests(unittest.TestCase):
    def test_whole_capacity_refusal_maps_to_capacity(self):
        # plan.rs whole_refusal_needed_count: "module needs N more;".
        self.assertEqual(assemble.classify_refusal_reason(
            "module needs 3 more; only 8 slots are available"), "capacity")

    def test_slot_binding_losses_map_to_attach_slot(self):
        # engine.rs slot_binding_loss_skip, slot number interpolated.
        self.assertEqual(assemble.classify_refusal_reason(
            "slot 2 dropped: its provider exited before binding; calls "
            "through it are not counted"), "attach-slot")
        self.assertEqual(assemble.classify_refusal_reason(
            "slot 2 lost a vanished provider owner; calls remain counted "
            "under survivors"), "attach-slot")

    def test_unreadable_fd_guard_maps_to_unreadable(self):
        # fd_budget.rs UNREADABLE_REASON, verbatim.
        self.assertEqual(assemble.classify_refusal_reason(
            "the capture's open file count could not be read "
            "(/proc/self/fd), so the file-descriptor reserve guard is "
            "blind; views proceed without it"), "unreadable")

    def test_matching_ignores_case(self):
        self.assertEqual(assemble.classify_refusal_reason(
            "CAPACITY crunch on slots"), "capacity")

    def test_novel_and_planted_reasons_map_to_unknown(self):
        for reason in ("a brand new benign reason",
                       PIN.decode("ascii"),
                       PATH_MARK.decode("ascii"),
                       ENV_MARK.decode("ascii"),
                       "", None, 0, ["capacity"]):
            with self.subTest(reason=repr(reason)[:40]):
                self.assertEqual(
                    assemble.classify_refusal_reason(reason), "unknown")


class GateCodeTests(unittest.TestCase):
    def test_known_gates_map_to_codes(self):
        self.assertEqual(assemble.classify_gate("frame"), "frame")
        self.assertEqual(assemble.classify_gate("marker+settle:10s"),
                         "marker-settle")
        self.assertEqual(assemble.classify_gate(
            "marker+plateau(fds=7)+settle:20s"), "marker-plateau-settle")

    def test_malformed_and_foreign_gates_map_to_unknown(self):
        for gate in ("marker+plateau(fds=x)+settle:20s",
                     "marker+plateau(fds=7)+settle:21s",
                     PIN.decode("ascii"), "", None, 7):
            with self.subTest(gate=repr(gate)[:40]):
                self.assertEqual(assemble.classify_gate(gate), "unknown")


class RenderProjectionTests(unittest.TestCase):
    def test_real_record_projects_with_fidelity(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(
                raw, stderr_lines=["p11scope: module refused: owned.so - "
                                   "module needs 3 more; only 8 slots work"])
            public = render(record)
        condition = public["condition"]
        self.assertEqual(
            (condition["scope"], condition["mode"], condition["n_calls"],
             condition["gate"], condition["sink"], condition["map_early"],
             condition["mapping_gate"], condition["has_manifest"]),
            ("system", "profile", 1, "frame", "file", 1, "pre-observer",
             False))
        self.assertIsNone(condition["ring_bytes"])
        self.assertIsNone(condition["detailed_profile"])
        evidence = public["evidence"]
        self.assertEqual(evidence["refused_reasons"], ["capacity"])
        self.assertEqual(evidence["refused_module_count"], 1)
        self.assertEqual(evidence["counters_source"], "oracle")
        self.assertEqual(public["truth_vs_observed"]["truth_total"], 1)
        self.assertEqual(public["truth_vs_observed"]["counts_match"],
                         record["truth_vs_observed"]["counts_match"])
        self.assertEqual(public["window"]["window_valid"],
                         record["window"]["window_valid"])
        self.assertEqual(public["harness"]["git_rev"], GIT_REV)

    def test_free_text_sections_are_dropped_not_copied(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
            public = render(record)
        self.assertNotIn("artifacts", public)
        self.assertNotIn("limitations", public)
        self.assertNotIn("discovery_line", public)
        self.assertIsNone(public["detailed_resources"])
        self.assertNotIn("observer_argv", public["condition"])
        self.assertNotIn("workload_argv", public["condition"])
        self.assertNotIn("binary", public["condition"])
        self.assertNotIn("match_note", public["truth_vs_observed"])
        self.assertNotIn("window_note", public["window"])
        text = json.dumps(public, sort_keys=True)
        self.assertNotIn("controlled-owned.so", text)
        self.assertNotIn(record["truth_vs_observed"]["match_note"], text)
        self.assertNotIn(record["window"]["window_note"], text)
        self.assertNotIn(" ".join(record["condition"]["observer_argv"]),
                         text)

    def test_owned_totals_sum_without_names(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        record["truth_vs_observed"]["owned_observed"] = {
            "C_GenerateRandom": 4, "C_Login": 2}
        public = render(record)
        self.assertEqual(
            public["truth_vs_observed"]["owned_observed_total"], 6)
        self.assertNotIn("C_Login", json.dumps(public))

    def test_present_cancel_probe_renders_signal_and_ticks(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        record["cancel_probe"] = {
            "marker": {"ts_ns": 5, "signal": 2, "ticks": 11},
            "verdict": {"pass": True, "detail": "acked"},
            "note": "free text stays local",
        }
        public = render(record)
        self.assertEqual(public["cancel_probe"],
                         {"pass": True, "marker_signal": 2,
                          "marker_ticks": 11})

    def test_absent_cancel_probe_renders_null(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        self.assertIsNone(record["cancel_probe"])
        self.assertIsNone(render(record)["cancel_probe"])

    def test_present_trace_stream_renders_counts(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        record["trace_stream"] = {
            "call_lines_total": 9, "qualified_lines": 8,
            "mechanism_lines": 1, "lost_values": [2], "lost_total": 2,
            "truncated": False,
            "count_evidence": {"stats_entered": 9, "stats_returned": 8,
                               "raw_calls": 9},
            "evidence": {"free": "local"},
            "crosscheck_holds": True, "crosscheck_detail": "local note",
        }
        public = render(record)["trace_stream"]
        self.assertEqual(public["lost_total"], 2)
        self.assertFalse(public["truncated"])
        self.assertEqual(public["count_evidence"]["raw_calls"], 9)
        self.assertNotIn("crosscheck_detail", public)

    def test_present_detailed_resources_renders_typed_subset(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        record["condition"]["detailed_profile"] = "default"
        record["detailed_resources"] = {
            "schema": "p11scope-detailed-resources-v1", "profile": "default",
            "inputs": {"possible_cpus": 8}, "abi_sizes": {},
            "resources": {"component_payload_bytes": 10,
                          "static_singles_links": 4},
            "accounting": "free text stays local",
            "omitted_costs": ["local"],
        }
        public = render(record)["detailed_resources"]
        self.assertEqual(public, {"profile": "default", "possible_cpus": 8,
                                  "component_payload_bytes": 10,
                                  "static_singles_links": 4})


class RenderRefusalTests(unittest.TestCase):
    def render_mutated(self, mutate):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        mutate(record)
        with self.assertRaises(assemble.PublicRenderError) as caught:
            render(record)
        return str(caught.exception)

    def test_foreign_record_schema_refuses(self):
        message = self.render_mutated(lambda record: record.update(
            schema="p11scope/system-scope-measurement/v9"))
        self.assertIn("want p11scope/system-scope-measurement/v1", message)

    def test_missing_required_key_refuses(self):
        message = self.render_mutated(lambda record: record.pop("window"))
        self.assertIn("required key 'window'", message)

    def test_mistyped_counter_refuses(self):
        def mutate(record):
            record["evidence"]["counters"]["event_loss"] = "3"
        message = self.render_mutated(mutate)
        self.assertIn("want int or null", message)

    def test_float_counter_refuses(self):
        def mutate(record):
            record["evidence"]["counters"]["event_loss"] = 3.0
        message = self.render_mutated(mutate)
        self.assertIn("want int or null", message)

    def test_unenumerated_counter_name_refuses(self):
        def mutate(record):
            record["evidence"]["counters"]["EVIL_" + PIN.decode("ascii")] = 1
        message = self.render_mutated(mutate)
        self.assertIn("known counter names only", message)

    def test_int_verdict_bool_refuses(self):
        def mutate(record):
            record["truth_vs_observed"]["counts_match"] = 1
        message = self.render_mutated(mutate)
        self.assertIn("want bool", message)

    def test_bool_as_map_early_refuses(self):
        def mutate(record):
            record["condition"]["map_early"] = True
        message = self.render_mutated(mutate)
        self.assertIn("want one of 0,1", message)

    def test_nonfinite_timing_refuses(self):
        def mutate(record):
            record["phases"]["wall_s"] = float("inf")
        message = self.render_mutated(mutate)
        self.assertIn("want finite number or null", message)

    def test_mixed_revision_matrix_refuses(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
            record["harness"]["git_rev"] = "1" * 40
            with self.assertRaises(assemble.PublicRenderError) as caught:
                render(record)
        self.assertIn("mixed-rev matrix", str(caught.exception))

    def test_malformed_refused_entry_refuses(self):
        def mutate(record):
            record["evidence"]["refused_modules"].append("owned.so - x")
        message = self.render_mutated(mutate)
        self.assertIn("want object", message)

    def test_string_attach_mechanisms_refuse(self):
        def mutate(record):
            record["evidence"]["attach_mechanisms"] = "uprobe-multi"
        message = self.render_mutated(mutate)
        self.assertIn("want list or null", message)

    def test_numeric_manifest_refuses(self):
        def mutate(record):
            record["condition"]["manifest"] = 123
        message = self.render_mutated(mutate)
        self.assertIn("want path string or null", message)

    def test_float_truth_refuses(self):
        def mutate(record):
            record["truth_vs_observed"]["truth"] = {"C_GenerateRandom": 1.5}
        message = self.render_mutated(mutate)
        self.assertIn("want int", message)


class SchemaValidationTests(unittest.TestCase):
    def validated_public(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        allowed = assemble.load_allowed_counters()
        public = assemble.validate_public_record(render(record), allowed)
        return public, allowed

    def test_rendered_record_validates(self):
        public, _ = self.validated_public()
        self.assertEqual(public["schema"],
                         assemble.PUBLIC_RECORD_SCHEMA)

    def test_extra_key_refuses(self):
        public, allowed = self.validated_public()
        public["evidence"]["note"] = "unenumerated"
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.validate_public_record(public, allowed)
        self.assertIn("exactly the schema keys", str(caught.exception))

    def test_missing_key_refuses(self):
        public, allowed = self.validated_public()
        del public["window"]
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.validate_public_record(public, allowed)
        self.assertIn("exactly the schema keys", str(caught.exception))

    def test_free_text_code_refuses(self):
        public, allowed = self.validated_public()
        public["evidence"]["refused_reasons"] = ["capacity crunch, see ops"]
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.validate_public_record(public, allowed)
        self.assertIn("want one of", str(caught.exception))

    def test_mistyped_public_counter_refuses(self):
        public, allowed = self.validated_public()
        public["evidence"]["counters"]["event_loss"] = "0"
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.validate_public_record(public, allowed)
        self.assertIn("want int or null", str(caught.exception))

    def test_bad_public_digest_refuses(self):
        _, allowed = self.validated_public()
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        _, public = assemble.assemble_matrices(
            {"system/profile": record}, harness_git_rev=GIT_REV,
            observer_identity=IDENTITY, allowed_counters=allowed)
        public["observer_binary_digest"] = "sha256:" + "zz" * 32
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.validate_public_matrix(public, allowed)
        self.assertIn("want 64 lowercase hex", str(caught.exception))

    def test_key_mismatch_refuses(self):
        _, allowed = self.validated_public()
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
        _, public = assemble.assemble_matrices(
            {"system/profile": record}, harness_git_rev=GIT_REV,
            observer_identity=IDENTITY, allowed_counters=allowed)
        public["records"]["pid/metrics"] = public["records"].pop(
            "system/profile")
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.validate_public_matrix(public, allowed)
        self.assertIn("want scope/mode identity", str(caught.exception))

    def test_output_keys_are_exactly_the_enumerated_set(self):
        # The upload contract pins every key: collect the keys the
        # renderer emits (over records with and without the nullable
        # subtrees) and require the exact pinned set — no more, no less.
        with tempfile.TemporaryDirectory() as raw:
            plain = base_record(raw, scope="pid", mode="metrics")
            record = base_record(raw)
            record["cancel_probe"] = {
                "marker": {"ts_ns": 5, "signal": 2, "ticks": 11},
                "verdict": {"pass": True, "detail": "x"},
            }
            record["trace_stream"] = {
                "call_lines_total": 9, "qualified_lines": 8,
                "mechanism_lines": 1, "lost_values": [], "lost_total": 0,
                "truncated": False,
                "count_evidence": {"stats_entered": 9,
                                   "stats_returned": 8, "raw_calls": 9},
                "evidence": {}, "crosscheck_holds": True,
                "crosscheck_detail": "x",
            }
            record["condition"]["detailed_profile"] = "default"
            record["detailed_resources"] = {
                "schema": "s", "profile": "default",
                "inputs": {"possible_cpus": 8}, "abi_sizes": {},
                "resources": {"component_payload_bytes": 10,
                              "static_singles_links": 4},
                "accounting": "x", "omitted_costs": [],
            }
            _, public = assemble.assemble_matrices(
                {"system/profile": record, "pid/metrics": plain},
                harness_git_rev=GIT_REV, observer_identity=IDENTITY,
                allowed_counters=assemble.load_allowed_counters())

        def collect(node, keys):
            if isinstance(node, dict):
                for key, value in node.items():
                    keys.add(key)
                    collect(value, keys)
            elif isinstance(node, list):
                for value in node:
                    collect(value, keys)

        self.assertEqual(set(public),
                         {"schema", "harness_git_rev",
                          "observer_binary_digest", "records"})
        keys = set()
        for cell in public["records"].values():
            collect(cell, keys)
        # Counter names are enumerated separately (oracle + embedded).
        keys -= set(assemble.load_allowed_counters())
        self.assertEqual(keys, PUBLIC_KEYS)

    def test_output_strings_are_codes_shas_or_digests(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
            _, public = assemble.assemble_matrices(
                {"system/profile": record}, harness_git_rev=GIT_REV,
                observer_identity=IDENTITY,
                allowed_counters=assemble.load_allowed_counters())

        codes = set(assemble.VERDICT_CODES.values())
        codes.update(assemble.REPORT_SCHEMA_CODES.values())
        codes.update(assemble.COUNTERS_SOURCE_CODES.values())
        codes.update(assemble.OBSERVED_SOURCE_CODES.values())
        codes.update(assemble.SCOPES | assemble.MODES | assemble.SINKS
                     | assemble.MAPPING_GATES | assemble.DETAILED_PROFILES
                     | assemble.BUILD_PROFILE_CODES | assemble.GATE_CODES
                     | assemble.ATTACH_SOURCE_CODES
                     | assemble.CAPTURE_SOURCE_CODES
                     | assemble.LOOP_END_SOURCE_CODES
                     | assemble.LOOP_END_REASON_CODES
                     | assemble.BURST_RELATION_CODES
                     | assemble.ATTRIBUTION_CODES
                     | assemble.GATE_STRENGTH_CODES
                     | assemble.REFUSAL_CODES)
        codes.update({"unknown", assemble.PUBLIC_MATRIX_SCHEMA,
                      assemble.PUBLIC_RECORD_SCHEMA, assemble.HARNESS_NAME,
                      "system/profile"})
        codes.update(assemble.load_allowed_counters())

        def check(node):
            if isinstance(node, dict):
                for value in node.values():
                    check(value)
            elif isinstance(node, list):
                for value in node:
                    check(value)
            elif isinstance(node, str):
                self.assertTrue(
                    node in codes
                    or assemble._SHA_RE.fullmatch(node) is not None
                    or (node.startswith("sha256:") and
                        assemble._DIGEST_RE.fullmatch(node[7:]) is not None),
                    f"unenumerated string in upload: {node!r}")

        check(public)


class ByteSearchTests(unittest.TestCase):
    """Planted PIN/path/env bytes through the real CLI: zero in uploads."""

    def tainted_cells(self, work):
        pin = PIN.decode("ascii")
        path_mark = PATH_MARK.decode("ascii")
        env_mark = ENV_MARK.decode("ascii")
        for scope in ("pid", "system"):
            for mode in ("metrics", "profile"):
                with tempfile.TemporaryDirectory() as raw:
                    record = audit_oracle.run_measure(
                        Path(raw), scope=scope, mode=mode,
                        workload_argv=["workload", path_mark, env_mark,
                                       pin],
                        report_text=audit_oracle.profile_report(
                            functions=[],
                            discovery=[{
                                "path": path_mark, "dev": [8, 1],
                                "ino": 12, "sha256": "bb", "tables": [{}]}],
                            skipped=[{"name": "x.so",
                                      "reason": env_mark + " " + pin}]),
                        stderr_lines=[
                            f"p11scope: module refused: owned-pin.so - {pin}",
                            "p11scope: module refused: owned-path.so - "
                            f"{path_mark}",
                            f"p11scope: module refused: owned-env.so - {env_mark}",
                        ],
                        truth={"C_GenerateRandom": 3})
                cell = work / f"cell-{scope}-{mode}"
                cell.mkdir()
                (cell / "record.json").write_text(json.dumps(record))

    def test_tainted_cells_publish_zero_planted_bytes(self):
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw) / "hosted-system-e2e"
            work.mkdir()
            self.tainted_cells(work)
            (work / "observer.identity.json").write_text(
                json.dumps(IDENTITY))
            result = subprocess.run(
                [sys.executable, "-I",
                 str(ROOT / "scripts/assemble-system-scope-matrix.py"),
                 "--work", str(work), "--harness-git-rev", GIT_REV],
                text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("matrix: ", result.stdout)
            self.assertIn("public-matrix: ", result.stdout)
            public_bytes = (work / "public-matrix.json").read_bytes()
            local_text = (work / "matrix.json").read_text()
            # Non-vacuity: every plant reached the local matrix through
            # the real measurement path.
            for mark in (PIN, PATH_MARK, ENV_MARK):
                with self.subTest(mark=mark[:20]):
                    self.assertIn(mark.decode("ascii"), local_text)
            # The upload carries zero planted bytes.
            for mark in (PIN, PATH_MARK, ENV_MARK, b"owned-pin.so",
                         b"owned-path.so", b"owned-env.so",
                         b"workload_argv", b"observer_argv", b"match_note",
                         b"window_note", b"module refused", b"artifacts"):
                with self.subTest(mark=mark[:20]):
                    self.assertNotIn(mark, public_bytes)
            public = json.loads(public_bytes)
            assemble.validate_public_matrix(
                public, assemble.load_allowed_counters())
            self.assertEqual(set(public["records"]),
                             {"pid/metrics", "pid/profile",
                              "system/metrics", "system/profile"})
            for key, cell in public["records"].items():
                with self.subTest(cell=key):
                    self.assertEqual(cell["evidence"]["refused_reasons"],
                                     ["unknown", "unknown", "unknown"])
                    self.assertEqual(
                        cell["evidence"]["admitted_module_count"], 1)
                    self.assertEqual(
                        cell["evidence"]["admitted_tables_total"], 1)
                    self.assertEqual(
                        cell["evidence"]["modules_skipped_count"], 1)
                    self.assertEqual(
                        cell["truth_vs_observed"]["truth_total"], 3)


class AssemblyTests(unittest.TestCase):
    def test_local_matrix_shape_is_preserved(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
            local, _ = assemble.assemble_matrices(
                {"system/profile": record}, harness_git_rev=GIT_REV,
                observer_identity=IDENTITY,
                allowed_counters=assemble.load_allowed_counters())
        self.assertEqual(local["schema"], assemble.LOCAL_MATRIX_SCHEMA)
        self.assertEqual(local["harness_git_rev"], GIT_REV)
        self.assertIsNone(local["observer_source_revision"])
        self.assertEqual(local["observer_binary_identity"], IDENTITY)
        self.assertEqual(local["records"]["system/profile"], record)

    def test_public_matrix_carries_digest_not_identity(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
            _, public = assemble.assemble_matrices(
                {"system/profile": record}, harness_git_rev=GIT_REV,
                observer_identity=IDENTITY,
                allowed_counters=assemble.load_allowed_counters())
        self.assertEqual(public["observer_binary_digest"],
                         "sha256:" + "ab" * 32)
        self.assertNotIn("/work/observer/p11scope", json.dumps(public))

    def test_empty_workdir_refuses(self):
        with self.assertRaises(assemble.PublicRenderError) as caught:
            assemble.assemble_matrices(
                {}, harness_git_rev=GIT_REV,
                observer_identity=IDENTITY,
                allowed_counters=assemble.load_allowed_counters())
        self.assertIn("refusing an empty matrix", str(caught.exception))

    def test_bad_revision_and_digest_refuse(self):
        with tempfile.TemporaryDirectory() as raw:
            record = base_record(raw)
            allowed = assemble.load_allowed_counters()
            with self.assertRaises(assemble.PublicRenderError) as caught:
                assemble.assemble_matrices(
                    {"system/profile": record}, harness_git_rev="xyz",
                    observer_identity=IDENTITY, allowed_counters=allowed)
            self.assertIn("want 40 lowercase hex", str(caught.exception))
            bad_identity = dict(IDENTITY, sha256="zz")
            with self.assertRaises(assemble.PublicRenderError) as caught:
                assemble.assemble_matrices(
                    {"system/profile": record}, harness_git_rev=GIT_REV,
                    observer_identity=bad_identity,
                    allowed_counters=allowed)
            self.assertIn("want 64 lowercase hex", str(caught.exception))

    def test_cli_refusal_writes_neither_matrix(self):
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            (work / "cell").mkdir()
            (work / "cell" / "record.json").write_text("{}")
            (work / "observer.identity.json").write_text(
                json.dumps(IDENTITY))
            result = subprocess.run(
                [sys.executable, "-I",
                 str(ROOT / "scripts/assemble-system-scope-matrix.py"),
                 "--work", str(work), "--harness-git-rev", GIT_REV],
                text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn("refusing:", result.stderr)
            self.assertFalse((work / "matrix.json").exists())
            self.assertFalse((work / "public-matrix.json").exists())


if __name__ == "__main__":
    unittest.main()
