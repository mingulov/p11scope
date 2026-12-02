#!/usr/bin/env python3
# cell5.py — browser client-cert sign under `p11scope run` (default flags).
# Outer: workdir, client credential, TLS server (require_client_cert), spawn
#   `sudo p11scope run -o report.json -- /usr/bin/env HOME=.. TMPDIR=.. <venv-python>
#   cell5.py --inner ...`; then one-run comparison of server/flow ground truth
#   vs observed C_Sign* rows on the browser softokn module.
# Inner (observer child): Playwright persistent context, one client-cert visit.
# Usage: cell5.py BROWSER RUNIDX   (BROWSER=firefox|chromium)
# Env: TASKDIR, P11, FIXDIR (mirrored tests/fixtures/browser), VENV (browser venv),
#   PWBPATH (playwright browsers). No p11scope capture flags anywhere.
# SPDX-License-Identifier: GPL-3.0-or-later
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Vendored into scripts/basic-matrix from tmp/controller/basic-matrix/cell5.py
# (workspace rev 8fac54c65) for gate-20 host-matrix rows. Query modes below
# (--list-cells, --judge-path, --verdict-vocabulary, --judge) and the typed
# verdict record are new; live driver/judge behavior is unchanged.
_QUERY_MODES = {"--list-cells", "--judge-path", "--verdict-vocabulary", "--judge"}
if _QUERY_MODES.isdisjoint(sys.argv):
    TASKDIR = Path(os.environ["TASKDIR"])
    P11 = os.environ["P11"]
    FIXDIR = Path(os.environ["FIXDIR"])
    VENV = Path(os.environ["VENV"])
    PWBPATH = os.environ["PWBPATH"]
    VPY = str(VENV / "bin" / "python")
    sys.path.insert(0, str(FIXDIR))
else:
    TASKDIR = P11 = PWBPATH = None
    FIXDIR = VENV = None
    VPY = "python3"

FIREFOX_STABLE_PREFS = {
    "app.update.disabledForTesting": True,
    "app.normandy.enabled": False,
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.enabled": False,
    "extensions.update.enabled": False,
    "network.prefetch-next": False,
}
CHROMIUM_STABLE_ARGS = (
    "--no-first-run", "--no-default-browser-check", "--disable-sync",
    "--disable-background-networking", "--disable-component-update",
    "--disable-default-apps", "--no-service-autorun",
)

#: Host-matrix cell ids this driver defines (basic-matrix browsers).
HOST_CELLS = ("cell5-firefox", "cell5-chromium")

#: Verdict tokens this judge emits. Rows must use them verbatim.
VERDICTS = frozenset({"EXACT", "MISMATCH"})

#: Typed --verdict-json record fields, in emission order. `verdict` carries
#: the token; row signatures use `branch` for it plus a stable subset of
#: the detail fields below.
VERDICT_FIELDS = (
    "verdict", "init", "single", "final", "update", "bundled", "sys",
    "other_signs", "hs_ok", "flow_loaded", "event_loss", "zero_coverage",
)


def inner(browser, workdir, flow_url, key_pem, cert_pem):
    import cells
    import flows
    from playwright.sync_api import sync_playwright
    from types import SimpleNamespace
    workdir = Path(workdir)
    cred = SimpleNamespace(key_pem=Path(key_pem), cert_pem=Path(cert_pem))
    facts = {}
    ff_prefs = dict(FIREFOX_STABLE_PREFS)
    # One TLS connection per run: no resumption (every handshake is full,
    # so signs == handshakes), no favicon second request.
    ff_prefs["security.ssl.disable_session_identifiers"] = True
    if os.environ.get("CELL5_NOSOCKET") == "1":
        # Experiment: run socket/TLS in the main process (no network
        # process) to test the socket-process attach-gap theory.
        ff_prefs["network.process.enabled"] = False
    with sync_playwright() as pw:
        if browser == "firefox":
            context, match, _p = cells.launch_browser_context(
                pw, browser, workdir, register_module=None,
                extra_prefs=ff_prefs, flow_url=flow_url,
                nss_credential=cred)
        else:
            # The observer sets NO_NEW_PRIVS on the owned tree, so sudo
            # cannot elevate inside: the outer installs the managed
            # auto-select policy before spawning; the inner must not try.
            context, match, _p = cells.launch_browser_context(
                pw, browser, workdir, register_module=None,
                extra_browser_args=CHROMIUM_STABLE_ARGS, flow_url=flow_url,
                auto_select_cert=False, nss_credential=cred)
        # Record the main browser PID (+start) while running, so --system
        # captures can attribute folded rows to this browser exactly.
        try:
            bpid = cells.main_browser_pid(match, browser)
            with open(f"/proc/{bpid}/stat") as fh:
                bst = fh.read().split()[21]
            facts["browser_pid"] = bpid
            facts["browser_start"] = int(bst)
            facts["browser_match"] = match
        except Exception as exc:  # noqa: BLE001 - best effort
            facts["browser_pid_error"] = str(exc)[:120]
        try:
            context.route("**/favicon.ico", lambda route: route.abort())
            page = context.pages[0] if context.pages else context.new_page()
            try:
                facts.update(flows.make_client_cert_visit(flow_url)(page, context))
            except Exception as exc:  # noqa: BLE001 - flow failure is evidence
                facts.update({"flow": "client_cert_visit", "loaded": False,
                              "error": f"{type(exc).__name__}: {exc}"[:200]})
            if os.environ.get("CELL5_DOUBLE") == "1" and facts.get("loaded"):
                # Second sequential navigation (fresh page): with HTTP/1.0
                # close-per-request and no resumption, this is a second full
                # handshake. Tests whether sign ops scale with handshakes.
                try:
                    page2 = context.new_page()
                    facts2 = flows.make_client_cert_visit(flow_url)(page2, context)
                    facts["second"] = facts2
                except Exception as exc:  # noqa: BLE001 - evidence
                    facts["second"] = {"loaded": False,
                                       "error": f"{type(exc).__name__}: {exc}"[:200]}
        finally:
            context.close()
    (workdir / "flow.json").write_text(json.dumps(facts))
    print(f"INNER flow={facts}")
    return 0


def evaluate_judge(report_path, server_facts, flow, browser):
    """Judge one browser run, returning (record, lines, rc).

    `lines` is the exact legacy stdout; `record` is the typed verdict
    record (None for PLAIN control runs, which have no verdict); `rc` is
    0 iff EXACT (PLAIN controls also return 0 with no record).
    """
    lines = []
    r = json.load(open(report_path, encoding="utf-8"))
    mods = r["capture"].get("modules", [])
    soft = [m for m in mods if "softokn" in (m.get("path") or "")]
    lines.append(f"modules: {[m.get('path') for m in mods]}")
    shas = {m["sha256"] for m in soft}
    by_sha = {m["sha256"]: (m.get("path") or "?") for m in mods}
    sign_obs = {}
    sign_bymod = {}
    sign_other = []
    for f in r.get("functions", []):
        if f.get("calls", 0) <= 0:
            continue
        names = f.get("names") or []
        if not any(n.startswith("C_Sign") for n in names):
            continue
        m = f.get("module") or {}
        if m.get("sha256") in shas:
            sign_obs[names[0]] = sign_obs.get(names[0], 0) + f["calls"]
            key = by_sha.get(m.get("sha256"), "?")
            d = sign_bymod.setdefault(key, {})
            d[names[0]] = d.get(names[0], 0) + f["calls"]
        else:
            sign_other.append((names, f["calls"], m))
    lines.append(f"server: {server_facts}")
    lines.append(f"handshake details: {server_facts.get('details')}")
    lines.append(f"flow: {flow}")
    if os.environ.get("CELL5_PLAIN") == "1":
        lines.append("CONTROL run (plain server): no verdict; background sign "
              "traffic above is the baseline.")
        return None, lines, 0
    lines.append(f"softokn signs: {sign_obs}")
    lines.append(f"signs by module: {sign_bymod}")
    lines.append(f"non-softokn signs: {sign_other}")
    # Gate-1 zero-coverage guard (D13): the deterministic seeding op lands
    # on SYSTEM softokn (/usr or /lib); the browser's own op must land on
    # its BUNDLED copy. A run with zero sign calls outside system paths
    # captured no browser coverage at all and is never EXACT, even when
    # the bare op shape matches (the seeding op alone is Init 1 + Final 1).
    bundled_signs = sum(n for modpath, d in sign_bymod.items()
                        if not modpath.startswith(("/usr/", "/lib/"))
                        for n in d.values())
    sys_signs = sum(n for modpath, d in sign_bymod.items()
                    if modpath.startswith(("/usr/", "/lib/"))
                    for n in d.values())
    lines.append(f"bundled softokn sign calls: {bundled_signs}")
    ev = r.get("evidence", {})
    lines.append(f"completeness={ev.get('completeness')} verdict_detail={ev.get('verdict_detail')} "
          f"event_loss={ev.get('event_loss')} pause={ev.get('pause')} "
          f"pause_partial={ev.get('pause_partial')}")
    ok_handshake = (server_facts["handshakes_ok"] == 1
                    and server_facts["client_certs_presented"] == 1
                    and server_facts["requests_served"] == 1)
    ok_flow = flow.get("loaded") is True
    # One full client-cert handshake performs exactly one TLS sign operation.
    # NSS uses multipart (C_SignInit + C_SignUpdate* + C_SignFinal) or
    # single-part (C_SignInit + C_Sign): exactly one Init and exactly one
    # completion, no other sign calls, none off-softokn.
    n_init = sign_obs.get("C_SignInit", 0)
    n_single = sign_obs.get("C_Sign", 0)
    n_final = sign_obs.get("C_SignFinal", 0)
    n_update = sign_obs.get("C_SignUpdate", 0)
    other_signs = sum(calls for _names, calls, _mod in sign_other)
    if browser == "chromium" and os.environ.get("CELL5_EC") != "1":
        # Chromium/BoringSSL: the cc sign is single-part (Init+Sign, PSS);
        # the seeding P12 import adds one deterministic multipart op
        # (Init+Update*+Final, HMAC, mechanism row missing — known gap).
        # Identification is deductive (unique single-part shape present
        # iff cc, plain control lacks it); the PSS row only corroborates
        # (mechanism extraction is racy: r2 keeps the op, loses the row).
        has_pss = any("PSS" in str(m.get("name"))
                      for m in r.get("mechanisms", []))
        lines.append(f"chromium PSS row present: {has_pss} (corroboration only)")
        ok_sign = (n_init == 2 and n_single == 1 and n_final == 1
                   and not sign_other)
        lines.append(f"judge: handshake111={ok_handshake} loaded={ok_flow} "
              f"cc_single={ok_sign}")
    else:
        one_op = (n_init == 1 and ((n_single == 1 and n_final == 0)
                                   or (n_final == 1 and n_single == 0)))
        # SignUpdate counts are informational (transcript chunking); only the
        # Init+completion shape and the absence of off-softokn signs are strict.
        ok_sign = one_op and not sign_other
        lines.append(f"judge: handshake111={ok_handshake} loaded={ok_flow} one_sign_op={ok_sign}")
    if os.environ.get("CELL5_EC") == "1":
        lines.append("EC run: the client-cert sign must be an ECDSA-mechanism op on "
              "the bundled softokn; RSA background ops are informational here.")
    # Chromium uses the system NSS (its only softokn module is /usr/lib64),
    # so the guard is Firefox-only: there the browser must show signs on
    # its bundled copy. A seeding-only chromium run already fails the
    # deductive shape (it needs Init 2 + single 1 + final 1).
    zero_coverage = browser == "firefox" and bundled_signs == 0
    if zero_coverage:
        lines.append("VERDICT: MISMATCH (ZERO-COVERAGE: no sign calls on bundled softokn)")
        verdict = "MISMATCH"
        rc = 1
    elif ok_handshake and ok_flow and ok_sign and ev.get("event_loss") == 0:
        lines.append("VERDICT: EXACT")
        verdict = "EXACT"
        rc = 0
    else:
        lines.append("VERDICT: MISMATCH")
        verdict = "MISMATCH"
        rc = 1
    record = {
        "verdict": verdict,
        "init": n_init,
        "single": n_single,
        "final": n_final,
        "update": n_update,
        "bundled": bundled_signs,
        "sys": sys_signs,
        "other_signs": other_signs,
        "hs_ok": bool(ok_handshake),
        "flow_loaded": bool(ok_flow),
        "event_loss": ev.get("event_loss"),
        "zero_coverage": bool(zero_coverage),
    }
    return record, lines, rc


def judge(report_path, server_facts, flow, browser):
    """Legacy stdout judge (kept for existing judge tests)."""
    _record, lines, rc = evaluate_judge(report_path, server_facts, flow, browser)
    for line in lines:
        print(line)
    return rc


class WrapServer:
    """FlowServer recording per-handshake (version, cipher, reused, cert)."""

    def __init__(self, *args, **kwargs):
        import tls_server
        self._srv = tls_server.FlowServer(*args, **kwargs)
        self.details = []
        orig = self._srv.note_handshake_ok

        def note(*args, **kwargs):
            # Compatible with fixture signatures old (tls_conn) and new
            # (tls_conn, *, cert_request_seen=...): forward everything.
            tls_conn = args[0] if args else kwargs.get("tls_conn")
            try:
                peer = tls_conn.getpeercert(binary_form=True)
            except Exception:
                peer = None
            try:
                reused = tls_conn.session_reused
            except Exception:
                reused = None
            self.details.append({
                "version": tls_conn.version(),
                "cipher": (tls_conn.cipher() or [None])[0],
                "reused": reused,
                "cert": bool(peer),
            })
            return orig(*args, **kwargs)

        self._srv.note_handshake_ok = note

    def __enter__(self):
        self._srv.__enter__()
        return self

    def __exit__(self, *a):
        return self._srv.__exit__(*a)

    def __getattr__(self, name):
        return getattr(self._srv, name)


def gen_ec_credential(workdir):
    """Self-signed P-256 client credential (openssl)."""
    import subprocess
    from types import SimpleNamespace
    workdir.mkdir(parents=True, exist_ok=True)
    key_pem = workdir / "ec-client-key.pem"
    cert_pem = workdir / "ec-client-cert.pem"
    proc = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-keyout", str(key_pem), "-out", str(cert_pem),
         "-days", "2", "-subj", "/CN=g33-ec-client"],
        capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl ec req failed: {proc.stderr.strip()}")
    return SimpleNamespace(key_pem=key_pem, cert_pem=cert_pem)


def outer(browser, idx):
    import cells  # noqa: F401 - preflight import check
    import softhsm
    import tls_server
    work = TASKDIR / f"cell5-{browser}-r{idx}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    inner_work = work / "inner"
    inner_work.mkdir()
    home = inner_work / "home"
    home.mkdir()
    short_tmp = Path(tempfile.mkdtemp(prefix="p11c5-", dir="/var/tmp"))
    os.chmod(short_tmp, 0o700)
    try:
        if os.environ.get("CELL5_EC") == "1":
            cred = gen_ec_credential(work / "cred")
        else:
            cred = softhsm.generate_client_credential(work / "cred")
        key, cert = tls_server.make_server_credential(work / "srv")
        plain = os.environ.get("CELL5_PLAIN") == "1"
        if plain:
            server_ctx = WrapServer(cert=cert, key=key)
        else:
            server_ctx = WrapServer(cert=cert, key=key, require_client_cert=True,
                                    client_ca=cred.cert_pem)
        with server_ctx as cc:
            policy_target = None
            if browser == "chromium" and not plain:
                # Managed auto-select policy (outer only: see inner note).
                # Exact-URL pattern only (this run's random port): no
                # loopback wildcard, so concurrent lanes are unaffected.
                from profiles import (install_chrome_auto_select_policy,
                                      remove_chrome_auto_select_policy)
                policy_target = install_chrome_auto_select_policy(
                    [cc.url], f"v080bm-{os.getpid()}-{idx}", work)
                import atexit
                atexit.register(remove_chrome_auto_select_policy,
                                policy_target)
            argv = ["sudo", "-n", f"PLAYWRIGHT_BROWSERS_PATH={PWBPATH}",
                   f"PYTHONPATH={FIXDIR}",
                   f"PATH={VENV}/bin:/usr/local/bin:/usr/bin:/bin",
                   f"TASKDIR={TASKDIR}", f"P11={P11}", f"FIXDIR={FIXDIR}",
                   f"VENV={VENV}", f"PWBPATH={PWBPATH}"]
            for flag in ("CELL5_DOUBLE", "CELL5_PLAIN", "CELL5_EC",
                         "CELL5_NOSOCKET"):
                if flag in os.environ:
                    argv.append(f"{flag}={os.environ[flag]}")
            if os.environ.get("CELL5_TRACE") == "1":
                argv += [P11, "run", "--trace", "--max-events", "500000",
                        "-o", str(work / "trace.txt"), "--"]
            else:
                argv += [P11, "run", "-o", str(work / "report.json"), "--"]
            argv += ["/usr/bin/env", f"HOME={home}", f"TMPDIR={short_tmp}",
                     VPY, str(Path(__file__).resolve()), "--inner",
                     browser, str(inner_work), cc.url,
                     str(cred.key_pem), str(cred.cert_pem)]
            print(f"SPAWN: {' '.join(argv)}")
            try:
                try:
                    proc = subprocess.run(argv, capture_output=True, text=True,
                                          timeout=240)
                except subprocess.TimeoutExpired:
                    print("OBSERVER TIMEOUT")
                    return 2
            finally:
                if policy_target is not None:
                    from profiles import remove_chrome_auto_select_policy
                    remove_chrome_auto_select_policy(policy_target)
            print(f"observer rc={proc.returncode}")
            (work / "observer.out").write_text(proc.stdout or "")
            (work / "observer.err").write_text(proc.stderr or "")
            print(f"--- observer stdout tail:\n{proc.stdout[-1500:]}")
            print(f"--- observer stderr tail:\n{proc.stderr[-1500:]}")
            server_facts = {
                "handshakes_ok": cc.handshakes_ok,
                "client_certs_presented": cc.client_certs_presented,
                "requests_served": cc.requests_served,
                "cert_refusals": cc.cert_refusals,
                "handshake_errors": list(getattr(cc, "handshake_errors", [])),
                "details": list(cc.details),
            }
        flow = {}
        fp = inner_work / "flow.json"
        if fp.exists():
            flow = json.loads(fp.read_text())
        else:
            print("NO flow.json (inner never finished the visit)")
        (work / "server.json").write_text(json.dumps(server_facts, indent=1))
        if os.environ.get("CELL5_TRACE") == "1":
            print("TRACE run: no profile verdict; see trace.txt.")
            return 0
        return judge(work / "report.json", server_facts, flow, browser)
    finally:
        shutil.rmtree(short_tmp, ignore_errors=True)


def bare(browser, idx, tag="cell5bare"):
    """Bare-browser flow (no observer): same setup as outer, inner runs directly."""
    work = TASKDIR / f"{tag}-{browser}-r{idx}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    inner_work = work / "inner"
    inner_work.mkdir()
    short_tmp = Path(tempfile.mkdtemp(prefix="p11c5b-", dir="/var/tmp"))
    os.chmod(short_tmp, 0o700)
    os.environ["TMPDIR"] = str(short_tmp)
    try:
        return _bare_inner(browser, idx, work, inner_work)
    finally:
        shutil.rmtree(short_tmp, ignore_errors=True)


def _bare_inner(browser, idx, work, inner_work):
    import softhsm
    import tls_server
    cred = softhsm.generate_client_credential(work / "cred")
    key, cert = tls_server.make_server_credential(work / "srv")
    with tls_server.FlowServer(cert=cert, key=key, require_client_cert=True,
                               client_ca=cred.cert_pem) as cc:
        policy_target = None
        if browser == "chromium":
            from profiles import (install_chrome_auto_select_policy,
                                  remove_chrome_auto_select_policy)
            policy_target = install_chrome_auto_select_policy(
                [cc.url], f"v080bm-bare-{os.getpid()}-{idx}", work)
        try:
            rc = inner(browser, str(inner_work), cc.url,
                       str(cred.key_pem), str(cred.cert_pem))
            server_facts = {
                "handshakes_ok": cc.handshakes_ok,
                "client_certs_presented": cc.client_certs_presented,
                "requests_served": cc.requests_served,
                "cert_refusals": cc.cert_refusals,
                "handshake_errors": list(getattr(cc, "handshake_errors", [])),
            }
        finally:
            if policy_target is not None:
                from profiles import remove_chrome_auto_select_policy
                remove_chrome_auto_select_policy(policy_target)
    (work / "server.json").write_text(json.dumps(server_facts, indent=1))
    print(f"BARE {browser} r{idx}: rc={rc} server={server_facts}")
    return rc


if __name__ == "__main__":
    if sys.argv[1] == "--list-cells":
        print("\n".join(HOST_CELLS))
        sys.exit(0)
    if sys.argv[1] == "--judge-path":
        print("scripts/basic-matrix/cell5.py")
        sys.exit(0)
    if sys.argv[1] == "--verdict-vocabulary":
        details = [name for name in VERDICT_FIELDS if name != "verdict"]
        print(json.dumps({"branch_values": sorted(VERDICTS),
                          "field_names": ["cell", "branch", *details]}))
        sys.exit(0)
    if sys.argv[1] == "--judge":
        # Replay: cell5.py --judge BROWSER REPORT SERVER FLOW --verdict-json OUT
        # (FLOW holds {"loaded": ...}; --verdict-json is required).
        _browser, _report, _server, _flow = sys.argv[2:6]
        _out = None
        _rest = sys.argv[6:]
        if "--verdict-json" in _rest:
            _at = _rest.index("--verdict-json")
            _out = _rest[_at + 1]
        if _out is None:
            print("cell5.py --judge needs --verdict-json OUT", file=sys.stderr)
            sys.exit(2)
        _server_facts = json.loads(Path(_server).read_text(encoding="utf-8"))
        _flow = json.loads(Path(_flow).read_text(encoding="utf-8"))
        _record, _lines, _rc = evaluate_judge(_report, _server_facts, _flow, _browser)
        for _line in _lines:
            print(_line)
        if _record is not None:
            Path(_out).write_text(json.dumps(_record, sort_keys=True) + "\n", encoding="utf-8")
        sys.exit(_rc)
    if sys.argv[1] == "--inner":
        sys.exit(inner(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]))
    if sys.argv[1] == "--bare":
        sys.exit(bare(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "cell5bare"))
    sys.exit(outer(sys.argv[1], sys.argv[2]))
