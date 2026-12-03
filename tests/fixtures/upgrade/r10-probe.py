# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Provenance: round-10 stop-branch probe, kept verbatim below the header.
# Scenario B1 is lifted as UpgradeGate6ActivationTests.test_run_gate_vanished_children_with_held_totals_fail_admission.

"""Round-10 stop-branch probe (scratch, uncommitted).

Builds a scratch restored-gate copy (base 1b wiring incl. admission_parity
call) and runs:
  A. live tg-F-live pair through admission_parity (expect False)
  B1. reconstructed Devin absent-child scenario through the RESTORED gate
      (expect rc=1 on admission_parity, usage 480/480 passing)
  B2. same scenario through the TIP gate (expect rc=0: Devin's false green)
  C. default healthy fixture pair through the RESTORED gate (expect rc=0)
"""
import copy
import importlib.util
import json
import sys
from pathlib import Path

WT = Path('/home/user/src/m/p11scope-ws/p11scope/.worktrees/v072-c16')
sys.path.insert(0, str(WT / 'tests/python'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- build scratch restored copy (base 1b block, byte-verbatim) ---
base = Path('/tmp/base-gate6.py').read_text()
tip_src = (WT / 'scripts/upgrade-gate6.py').read_text()


def block(src, start, end):
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


base_1b = block(base, '    # 1b. Ledger validation, then admission parity',
                '    # 1c. Attribution-aware')
tip_1b = block(tip_src, '    # 1b. Ledger validation for ground-truth',
               '    # 1c. Attribution-aware')
probe_src = tip_src.replace(tip_1b, base_1b)
assert probe_src.count('parity_extra = admission_parity(') == 1
probe_path = WT / 'scripts/upgrade-gate6-r10probe.py'
probe_path.write_text(probe_src)
# byte check: probe 1b block == base 1b block
assert block(probe_src, '    # 1b. Ledger validation, then admission parity',
             '    # 1c. Attribution-aware') == base_1b
print('probe copy 1b block == base 1b block: True')

tip = load('upgrade_gate6_tip', WT / 'scripts/upgrade-gate6.py')
probe = load('upgrade_gate6_r10probe', probe_path)
t = load('test_upgrade_cells_r10', WT / 'tests/python/test_upgrade_cells.py')
Harness = t.UpgradeGate6Harness

# --- Probe A: live pair ---
d = Path('/var/tmp/p11scope-ws-tmp/tg-F-live/gate6-inv')
old = json.loads((d / 'v071-inventory.json').read_text())
new = json.loads((d / 'v072-inventory.json').read_text())
_, old_l, _ = probe.validate_ledger(d / 'churn-ledger-v071-inventory', 'old')
_, new_l, _ = probe.validate_ledger(d / 'churn-ledger-v072-inventory', 'new')
ok, detail, extra = probe.admission_parity(old, new, old_l, new_l,
                                           post_stop=True)
print('A live admission_parity:', ok)
print('A detail:', detail)
print('A usage:', probe.report_usage_totals(old),
      probe.report_usage_totals(new))

# --- Probe B: reconstructed Devin absent-child scenario ---
harness_probe = Harness(probe)
harness_tip = Harness(tip)
old_doc = Harness.good_old_doc()
good_pids = [row['pid'] for row in old_doc['callers']]
new_doc = Harness.good_new_doc()
del new_doc['callers'][1:]
del new_doc['edges'][1:]
new_doc['edges'][0]['entries']['count'] = 480
fold_id = new_doc['modules'][0]['departed_use']['identities']
print('B synthetic folded identities kept:', len(fold_id),
      'pids:', [i.get('pid') for i in fold_id])
spec = {'pids': list(good_pids)}

code, result = harness_probe.execute(old_doc=old_doc, new_doc=new_doc,
                                     new_ledger_spec=spec)
print('B1 restored-gate rc:', code,
      'fail_reason:', result.get('fail_reason'))
for name, c in result['checks'].items():
    print(f'  B1 {name}: pass={c["pass"]} detail={c["detail"][:120]}')
print('  B1 scenario usage old/new:',
      probe.report_usage_totals(old_doc), probe.report_usage_totals(new_doc))

code2, result2 = harness_tip.execute(old_doc=old_doc, new_doc=new_doc,
                                     new_ledger_spec=spec)
print('B2 tip-gate rc:', code2, 'fail_reason:', result2.get('fail_reason'))
print('  B2 usage notes:', result2['notes']['usage_totals'])

# --- Probe C: healthy fixture pair through restored gate ---
code3, result3 = harness_probe.execute()
print('C restored-gate healthy rc:', code3,
      'fail_reason:', result3.get('fail_reason'))
if code3 != 0:
    for name, c in result3['checks'].items():
        if not c['ok']:
            print(f'  C FAILED {name}: {c["detail"][:200]}')
