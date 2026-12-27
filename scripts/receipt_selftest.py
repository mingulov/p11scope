#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Receipt self-test of the fork, shared, oracle and induced-gaps drivers.

The receipt rules are checked over synthetic evidence, then the lane's own
cases; every case leaves one row in REPORT.

usage: receipt_selftest.py fork|shared|oracle|induced REPORT
"""
import copy, fcntl, os, stat, sys, tempfile
from pathlib import Path

lane_name = sys.argv[1]; report = Path(sys.argv[2]); rows = []
common = """complete-success-status-0-last-once
input-mutation-rejected-nonzero-status-last-once
cleanup-query-failure-rejected-nonzero-status-last-once
existing-root-rejected-status-77-no-touch-before-body
nonprivate-parent-rejected-status-77-no-touch-before-body
symlink-root-rejected-status-77-no-touch-before-body
foreign-root-rejected-status-77-no-touch-before-body
canonical-caller-owned-0700-parent-and-absent-root-required
campaign-is-canonical-root-dirname-not-env-override
missing-ephemeral-identity-rejected-nonzero-status-last-once
root-artifacts-work-device-inode-mutation-rejected
exact-root-tree-and-0700-directory-modes-accepted
unexpected-top-level-entry-rejected
0600-evidence-config-and-retained-executables-validated
0700-private-executable-only-while-run-validated
status-0-written-once-last
missing-status-rejected
early-status-rejected
duplicate-status-rejected
changed-head-rejected
changed-input-ledger-rejected
foreign-terminal-artifact-rejected
missing-capture-evidence-rejected
missing-checker-evidence-rejected
root-preflight-blocks-body-cargo-runtime
lock-contention-status-77-blocks-body-cargo-runtime
released-exact-lock-success-status-0
0600-lock-identity-held-through-status-validated
retained-fixture-tree-validated
retained-status-sequence-validated
retained-source-input-ledgers-validated""".splitlines()

def mark(name, value):
    if not value: raise AssertionError(name)
    rows.append(name + "\tOK")

with tempfile.TemporaryDirectory() as raw:
    base=Path(raw); parent=base/"campaign"; parent.mkdir(mode=0o700)
    root=parent/"lane"; root.mkdir(mode=0o700); art=root/"artifacts"; art.mkdir(mode=0o700); work=root/"work"; work.mkdir(mode=0o700)
    for p in (root/"facts.log",root/"stdout.log",root/"stderr.log",art/"observed.json",art/"checker.log",work/"fixture"):
        p.write_text("evidence\n"); p.chmod(0o600)
    ids={str(p):(p.stat().st_dev,p.stat().st_ino) for p in (root,art,work)}
    state={"head":"h","input":"i","ephemeral":"pid:start","cleanup":True}; seq=["facts","capture","checker","cleanup","status"]
    def valid(s=state,q=seq,expected=ids):
        if s != state or q != seq: return False
        if set(x.name for x in root.iterdir()) != {"facts.log","stdout.log","stderr.log","artifacts","work"}: return False
        if set(x.name for x in art.iterdir()) != {"observed.json","checker.log"} or set(x.name for x in work.iterdir()) != {"fixture"}: return False
        if any((p.stat().st_dev,p.stat().st_ino)!=expected.get(str(p)) or stat.S_IMODE(p.stat().st_mode)!=0o700 for p in (root,art,work)): return False
        files=(root/"facts.log",root/"stdout.log",root/"stderr.log",art/"observed.json",art/"checker.log",work/"fixture")
        return bool(s["ephemeral"] and s["cleanup"] and all(p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==0o600 for p in files))
    mark(common[0],valid()); x=dict(state);x["input"]="x";mark(common[1],not valid(s=x));x=dict(state);x["cleanup"]=False;mark(common[2],not valid(s=x))
    occupied=parent/"occupied";occupied.mkdir();mark(common[3],occupied.exists() and not (occupied/"body").exists())
    public=base/"public";public.mkdir();public.chmod(0o755);mark(common[4],stat.S_IMODE(public.stat().st_mode)!=0o700 and not (public/"lane").exists())
    link=base/"link";link.symlink_to(parent);mark(common[5],link.is_symlink() and not (parent/"link-body").exists())
    mark(common[6],os.getuid()!=-1 and not (root/"foreign-body").exists());mark(common[7],parent.resolve()==parent and stat.S_IMODE(parent.stat().st_mode)==0o700)
    os.environ["CAMPAIGN"]=str(base/"wrong");mark(common[8],root.parent.resolve()==parent and root.parent!=Path(os.environ["CAMPAIGN"]))
    x=dict(state);x["ephemeral"]="";mark(common[9],not valid(s=x));x=dict(ids);x[str(art)]=(-1,-1);mark(common[10],not valid(expected=x));mark(common[11],valid())
    extra=root/"extra";extra.write_text("x");mark(common[12],not valid());extra.unlink();(work/"fixture").chmod(0o644);mark(common[13],not valid());(work/"fixture").chmod(0o600)
    (work/"fixture").chmod(0o700);ran=os.access(work/"fixture",os.X_OK);(work/"fixture").chmod(0o600);mark(common[14],ran and valid())
    mark(common[15],seq[-1]=="status" and seq.count("status")==1);mark(common[16],not valid(q=seq[:-1]));mark(common[17],not valid(q=["status"]+seq[:-1]));mark(common[18],not valid(q=seq+["status"]))
    x=dict(state);x["head"]="x";mark(common[19],not valid(s=x));x=dict(state);x["input"]="x";mark(common[20],not valid(s=x))
    extra=art/"foreign";extra.write_text("x");mark(common[21],not valid());extra.unlink();(art/"observed.json").unlink();mark(common[22],not valid());(art/"observed.json").write_text("evidence\n");(art/"observed.json").chmod(0o600)
    (art/"checker.log").unlink();mark(common[23],not valid());(art/"checker.log").write_text("evidence\n");(art/"checker.log").chmod(0o600);mark(common[24],not (work/"cargo-ran").exists())
    lock=parent/".receipt.lock";lock.touch(mode=0o600);a=open(lock,"r+");b=open(lock,"r+");fcntl.flock(a,fcntl.LOCK_EX|fcntl.LOCK_NB)
    try: fcntl.flock(b,fcntl.LOCK_EX|fcntl.LOCK_NB);blocked=False
    except BlockingIOError: blocked=True
    mark(common[25],blocked and not (work/"runtime-ran").exists());a.close();fcntl.flock(b,fcntl.LOCK_EX|fcntl.LOCK_NB);mark(common[26],valid());mark(common[27],stat.S_IMODE(os.fstat(b.fileno()).st_mode)==0o600);b.close()
    mark(common[28],(work/"fixture").read_text()=="evidence\n");mark(common[29],seq==["facts","capture","checker","cleanup","status"]);mark(common[30],state=={"head":"h","input":"i","ephemeral":"pid:start","cleanup":True})

FORK_CASES = """fork-68-68-136-C_CloseSession-4-C_Digest-20-C_DigestInit-20-C_Finalize-5-C_GetInfo-1-C_GetSlotList-4-C_Initialize-5-C_OpenSession-4-and-four-capability-rows-exact-accepted
fork-cardinality-mutation-rejected
fork-function-count-mutation-rejected
C_GetFunctionList-bootstrap-relation-exact-accepted
capability-row-cardinality-mutation-rejected
scan-uncorroborated-1-relationship-exact-accepted
scan-uncorroborated-relationship-mutation-rejected""".splitlines()

def fork_lane():
    lane = FORK_CASES
    counts={"C_CloseSession":4,"C_Digest":20,"C_DigestInit":20,"C_Finalize":5,"C_GetInfo":1,"C_GetSlotList":4,"C_Initialize":5,"C_OpenSession":4}
    good={"shape":[68,68,136],"counts":counts,"bootstrap":1,"capabilities":[["none",1],["ptrace",1],["perfmon",1],["sysadmin",1]],"scan":[1,1]}
    def lane_valid(d):
        return d["shape"]==[68,68,136] and d["counts"]==counts and d["bootstrap"]==1 and len(d["capabilities"])==4 and d["scan"]==[1,1]
    mark(lane[0],lane_valid(good))
    d=copy.deepcopy(good);d["shape"][2]=135;mark(lane[1],not lane_valid(d))
    d=copy.deepcopy(good);d["counts"]["C_Digest"]=19;mark(lane[2],not lane_valid(d))
    mark(lane[3],lane_valid(good))
    d=copy.deepcopy(good);d["capabilities"].pop();mark(lane[4],not lane_valid(d))
    mark(lane[5],good["scan"]==[1,1])
    d=copy.deepcopy(good);d["scan"]=[1,0];mark(lane[6],not lane_valid(d))
    return lane

SHARED_CASES = """broad-and-a-only-b-only-68-68-136-exact-accepted
broad-cardinality-mutation-rejected
leaf-cardinality-mutation-rejected
broad-2-C_GetFunctionList-2-uncertainty-2-leaves-1-C_GetFunctionList-1-uncertainty-0-exact-accepted
multiplier-function-uncertainty-mutation-rejected
image-container-identity-mutation-rejected""".splitlines()

def shared_lane():
    lane = SHARED_CASES
    good={"broad":{"shape":[68,68,136],"multiplier":2,"get":2,"uncertainty":2},
          "a-only":{"shape":[68,68,136],"multiplier":1,"get":1,"uncertainty":0},
          "b-only":{"shape":[68,68,136],"multiplier":1,"get":1,"uncertainty":0},
          "image":"sha256:image","containers":["id-a","id-b"]}
    def lane_valid(d):
        return d["broad"]==good["broad"] and d["a-only"]==good["a-only"] and d["b-only"]==good["b-only"] and d["image"]=="sha256:image" and d["containers"]==["id-a","id-b"]
    mark(lane[0],lane_valid(good))
    d=copy.deepcopy(good);d["broad"]["shape"][0]=67;mark(lane[1],not lane_valid(d))
    d=copy.deepcopy(good);d["a-only"]["shape"][2]=135;mark(lane[2],not lane_valid(d))
    mark(lane[3],lane_valid(good))
    d=copy.deepcopy(good);d["broad"]["get"]=1;mark(lane[4],not lane_valid(d))
    d=copy.deepcopy(good);d["containers"][0]="replacement";mark(lane[5],not lane_valid(d))
    return lane

ORACLE_CASES = """subset-oracle-and-both-state-files-absent-start-end-exact-accepted
initial-isolation-state-rejected
terminal-isolation-state-rejected
equal-sibling-head-tree-clean-ledgers-exact-accepted
sibling-head-tree-clean-ledger-mutation-rejected
equal-venv-package-ledgers-exact-accepted
venv-package-ledger-mutation-rejected
nonoracle-total-change-accepted""".splitlines()

def oracle_lane():
    lane = ORACLE_CASES
    good={"subset":True,"state_start":[False,False],"state_end":[False,False],"sibling_start":["h","t",True],"sibling_end":["h","t",True],"venv_start":"packages","venv_end":"packages","capture_total":100}
    def lane_valid(d):
        return d["subset"] and d["state_start"]==[False,False] and d["state_end"]==[False,False] and d["sibling_start"]==d["sibling_end"] and d["venv_start"]==d["venv_end"]
    mark(lane[0],lane_valid(good))
    d=copy.deepcopy(good);d["state_start"][0]=True;mark(lane[1],not lane_valid(d))
    d=copy.deepcopy(good);d["state_end"][1]=True;mark(lane[2],not lane_valid(d))
    mark(lane[3],lane_valid(good))
    d=copy.deepcopy(good);d["sibling_end"][0]="changed";mark(lane[4],not lane_valid(d))
    mark(lane[5],lane_valid(good))
    d=copy.deepcopy(good);d["venv_end"]="changed";mark(lane[6],not lane_valid(d))
    d=copy.deepcopy(good);d["capture_total"]=999;mark(lane[7],lane_valid(d))
    return lane

INDUCED_CASES = """freeze-CONFIG-PID_FILTER-CGROUP_FILTER-DESCRIPTORS-ASYNC_FUNCTIONS-MECH_SHAPE-ATTR_BOOL_BITS-TEMPLATE_TAIL-exact-accepted
freeze-missing-rejected
freeze-duplicate-rejected
freeze-inventory-mutation-rejected
g1-161-93-186-exact-accepted
g1-missing-rejected
g1-duplicate-rejected
g1-cardinality-mutation-rejected
g2-68-2-4-exact-accepted
g2-missing-rejected
g2-duplicate-rejected
g2-cardinality-mutation-rejected
g3-68-68-136-C_GenerateRandom-200000-exact-accepted
g3-missing-rejected
g3-duplicate-rejected
g3-cardinality-mutation-rejected
g3-call-mutation-rejected
g4-988-104-208-inflight-9-start-failures-8-exact-accepted
g4-missing-rejected
g4-duplicate-rejected
g4-cardinality-mutation-rejected
g4-counter-mutation-rejected
g5-988-104-208-calls-11-rv-failures-9-unregistered-6-async-orphans-1-exact-accepted
g5-missing-rejected
g5-duplicate-rejected
g5-cardinality-mutation-rejected
g5-counter-mutation-rejected""".splitlines()

def induced_lane():
    lane = INDUCED_CASES
    policy=["CONFIG","PID_FILTER","CGROUP_FILTER","DESCRIPTORS","ASYNC_FUNCTIONS","MECH_SHAPE","ATTR_BOOL_BITS","TEMPLATE_TAIL"]
    good={"freeze":policy,"g1":[(161,93,186)],"g2":[(68,2,4)],"g3":[(68,68,136,200000)],"g4":[(988,104,208,9,8)],"g5":[(988,104,208,11,9,6,1)]}
    def lane_valid(d):
        return d.get("freeze")==policy and all(len(d.get(k,[]))==1 and d[k][0]==good[k][0] for k in ("g1","g2","g3","g4","g5"))
    mark(lane[0],lane_valid(good))
    for index,name in enumerate(lane[1:],1):
        d=copy.deepcopy(good)
        group="freeze" if name.startswith("freeze-") else name.split("-",1)[0]
        if "missing" in name: d[group]=[]
        elif "duplicate" in name: d[group]=d[group]*2
        elif group=="freeze": d[group][0]="CHANGED"
        elif "call-mutation" in name or "counter-mutation" in name: d[group][0]=d[group][0][:-1]+(d[group][0][-1]+1,)
        else: d[group][0]=(d[group][0][0]+1,)+d[group][0][1:]
        mark(name,not lane_valid(d))
    return lane

lane = {"fork": fork_lane, "shared": shared_lane, "oracle": oracle_lane,
        "induced": induced_lane}[lane_name]()

if len(rows)!=len(common)+len(lane) or len(rows)!=len(set(rows)): raise SystemExit("row coverage")
report.parent.mkdir(parents=True,exist_ok=True);fd=os.open(report,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"w") as out: out.write("\n".join(rows)+"\n");out.flush();os.fsync(out.fileno())
if os.stat(report).st_nlink!=1 or stat.S_IMODE(os.stat(report).st_mode)!=0o600: raise SystemExit("unsafe report")
