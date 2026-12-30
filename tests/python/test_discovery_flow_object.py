#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Decoded production-object mutation tests; objects must be supplied explicitly."""
import argparse
import copy
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.dont_write_bytecode = True
from _loader import load_path

C = load_path(ROOT / 'scripts/check-discovery-flow-object.py', 'flow_contract')
OBJECTS = []


def instruction_site(lines, sequence, offset=0):
    """Select one instruction by a short, function-local decoded neighborhood."""
    insns = C.D.instructions(lines)
    starts = [i for i in range(len(insns) - len(sequence) + 1)
              if tuple(op for _, op in insns[i:i + len(sequence)]) == sequence]
    assert len(starts) == 1, (sequence, starts)
    return insns[starts[0] + offset]


def early_class_site(lines, offset=0):
    return instruction_site(lines, ('r9 = 0x40000', 'r5 = 0x0', 'r6 = 0x0'), offset)


def instruction_change(lines, instruction, new):
    pc, old = instruction
    raw = [line for line in lines if C.D.line_pc(line) == pc]
    assert len(raw) == 1, (pc, raw)
    assert raw[0].count(old) == 1, (pc, old)
    return raw[0], raw[0].replace(old, new)


def change_function(disassembly, suffix, old, new):
    matches = list(re.finditer(r'(?m)^\s*[0-9a-f]+ <([^>]+)>:\s*$', disassembly))
    selected = [(m.end(), matches[i + 1].start() if i + 1 < len(matches) else len(disassembly))
                for i, m in enumerate(matches) if m.group(1).endswith(suffix)]
    assert len(selected) == 1, (suffix, selected)
    start, end = selected[0]
    body = disassembly[start:end]
    assert body.count(old) == 1, (suffix, old, body.count(old))
    mutated = disassembly[:start] + body.replace(old, new) + disassembly[end:]
    assert mutated != disassembly
    assert len(mutated.splitlines()) == len(disassembly.splitlines())
    assert sum(a != b for a, b in zip(mutated.splitlines(), disassembly.splitlines())) == 1
    return mutated


class DiscoveryFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not OBJECTS:
            raise RuntimeError('explicit --default-object and --unsafe-object are required')
        cls.objects = [(v, *C.load_object(p)) for v, p in OBJECTS]

    def reject(self, elf, disassembly, contract, reason):
        with self.assertRaisesRegex(RuntimeError, re.escape(contract + ':' + reason)):
            C.check_decoded(elf, disassembly, contract)

    def reject_and_restore(self, elf, disassembly, function, old, new, contract, reason):
        bad = change_function(disassembly, function, old, new)
        self.reject(elf, bad, contract, reason)
        (original, changed), = [(a, b) for a, b in zip(disassembly.splitlines(), bad.splitlines()) if a != b]
        restored = change_function(bad, function, changed, original)
        self.assertEqual(restored, disassembly)
        self.assertTrue(C.check_decoded(elf, restored, contract))

    def test_untouched_objects(self):
        for variant, elf, disassembly in self.objects:
            for contract in ('typed-birth', 'interface-name', 'all'):
                with self.subTest(variant=variant, contract=contract):
                    self.assertTrue(C.check_decoded(elf, disassembly, contract))

    def test_narrow_word_load_disassembler_spelling(self):
        # LLVM 18 prints the same u32 LDX destination as rN; LLVM 21 uses wN.
        # The instruction width, source slot and all downstream guards must hold.
        for variant, elf, disassembly in self.objects:
            self.assertTrue(C.check_decoded(elf, disassembly, 'interface-name'))
            sections = C.sections(disassembly)
            for function, register, offset, section in (
                ('interface_list_return', '1', '58', 'uretprobe'),
                ('classify_direct_interface', '6', '38', '.text'),
            ):
                _, lines = C.function(sections[section], function, 'fixture')
                loads = [(pc, op) for pc, op in C.D.instructions(lines)
                         if re.fullmatch(rf'[rw]{register} = \*\(u32 \*\)\(r10 - 0x{offset}\)', op)]
                self.assertEqual(len(loads), 1)
                site, = loads
                alternate = ('w' if site[1].startswith('r') else 'r') + site[1][1:]
                old, new = instruction_change(lines, site, alternate)
                equivalent = change_function(disassembly, function, old, new)
                with self.subTest(variant=variant, function=function, control='register spelling'):
                    self.assertTrue(C.check_decoded(elf, equivalent, 'interface-name'))
                wider = f'r{register} = *(u64 *)(r10 - 0x{offset})'
                old, new = instruction_change(lines, site, wider)
                changed_width = change_function(disassembly, function, old, new)
                with self.subTest(variant=variant, function=function, mutation='full-width read'):
                    self.reject(elf, changed_width, 'interface-name',
                                'tail' if function == 'interface_list_return' else 'flags')

    def test_typed_section_metadata(self):
        for variant, elf, disassembly in self.objects:
            for mutation in ('removed', 'renamed', 'nonexec', 'legacy', 'undefined'):
                with self.subTest(variant=variant, mutation=mutation):
                    bad = copy.deepcopy(elf)
                    name = 'tp_btf/task_newtask'
                    if mutation == 'removed':
                        del bad.sections[name]
                    elif mutation == 'renamed':
                        bad.sections['tp_btf/not_task_newtask'] = bad.sections.pop(name)
                    elif mutation == 'nonexec':
                        row, body = bad.sections[name]
                        row = list(row); row[2] &= ~4
                        bad.sections[name] = (tuple(row), body)
                    elif mutation == 'legacy':
                        bad.sections['tracepoint/task/task_newtask'] = bad.sections[name]
                    else:
                        bad.symbols = [(*s[:3], 0, *s[4:]) if s[0] == 'task_newtask' else s for s in bad.symbols]
                    self.reject(bad, disassembly, 'typed-birth', 'section')
                    print(f'verified {variant} typed-birth:section {mutation}')

    def test_admission_key_store_aliases(self):
        # LLVM versions spell the same u32 STX source as r7 or w7. Check
        # both spellings against the complete compiled-object contract.
        for variant, elf, disassembly in self.objects:
            _, lines = C.function(C.sections(disassembly)['tp_btf/task_newtask'],
                                  'task_newtask', 'fixture')
            site = instruction_site(lines, ('r6 = r1', 'r7 = 0x0'), 2)
            for register in ('r7', 'w7'):
                replacement = f'*(u32 *)(r10 - 0x18) = {register}'
                with self.subTest(variant=variant, source=register):
                    if site[1] == replacement:
                        accepted = disassembly
                    else:
                        old, new = instruction_change(lines, site, replacement)
                        accepted = change_function(disassembly, 'task_newtask', old, new)
                    self.assertTrue(C.check_decoded(elf, accepted, 'typed-birth'))
            for label, replacement in (
                ('wider', '*(u64 *)(r10 - 0x18) = r7'),
                ('narrower', '*(u16 *)(r10 - 0x18) = w7'),
                ('register', '*(u32 *)(r10 - 0x18) = w6'),
                ('slot', '*(u32 *)(r10 - 0x10) = w7'),
                ('base', '*(u32 *)(r9 - 0x18) = w7'),
            ):
                with self.subTest(variant=variant, mutation=label):
                    old, new = instruction_change(lines, site, replacement)
                    self.reject_and_restore(elf, disassembly, 'task_newtask', old, new,
                                            'typed-birth', 'admission')

    def test_typed_mutations(self):
        cases = [
            ('redirect-propagation', 'task_newtask', '@propagation-call', 'call 0x0', 'link'),
            ('admission-entry-move', 'task_newtask', '\tr6 = r1', '\tr6 = r2', 'admission'),
            ('admission-cas-removed', 'task_newtask', 'r0 = cmpxchg_64(r1 + 0x0, r0, r7)', 'r0 = 0x0', 'admission'),
            ('admission-refund-delta', 'task_newtask', '\tr2 = -0x1', '\tr2 = -0x2', 'admission'),
            ('parent-null', 'p11_link_emit_fork', 'if r3 == 0x0 goto', 'if r3 != 0x0 goto', 'classification'),
            ('child-null', 'p11_link_emit_fork', 'if r4 == 0x0 goto', 'if r4 != 0x0 goto', 'classification'),
            ('context-child-width', 'task_newtask', 'r7 = *(u64 *)(r6 + 0x0)', 'r7 = *(u32 *)(r6 + 0x0)', 'context'),
            ('context-flags-width', 'task_newtask', 'r6 = *(u64 *)(r6 + 0x8)', 'r6 = *(u32 *)(r6 + 0x8)', 'context'),
            ('flags-restore', 'task_newtask', '@flags-restore', 'w2 = w6', 'flags'),
            ('redirect-allowed', 'task_newtask', 'R_BPF_64_32\tp11_link_fork_allowed', 'R_BPF_64_32\tp11_link_emit_fork', 'link'),
            ('omit-emit', 'task_newtask', 'R_BPF_64_32\tp11_link_emit_fork', 'R_BPF_64_32\tmissing_bridge', 'link'),
            ('scope-bypass', 'task_newtask', '@scope-gate', 'if r0 == 0x1 goto', 'scope'),
            ('scope-result', 'p11_link_fork_allowed', 'if r1 != 0x1 goto', 'if r1 == 0x1 goto', 'scope'),
            ('mask-bypass', 'p11_link_fork_allowed', 'r2 &= 0x42', 'r2 &= 0x0', 'scope'),
            ('system-bit-cleared', 'p11_link_fork_allowed', 'r2 &= 0x42', 'r2 &= 0x2', 'scope'),
            ('pid-bit-added', 'p11_link_fork_allowed', 'r2 &= 0x42', 'r2 &= 0x43', 'scope'),
            ('aggregate-bypass', 'p11_link_fork_allowed', 'r1 &= 0x10', 'r1 &= 0x0', 'scope'),
            ('thread-bypass', 'p11_link_emit_fork', 'r1 &= 0x10000', 'r1 &= 0x0', 'classification'),
            ('child-zero', 'p11_link_emit_fork', '@pid-zero', 'if r1 != 0x0 goto', 'classification'),
            ('parent-identity', 'p11_link_emit_fork', 'if r8 == 0x0 goto', 'if r8 != 0x0 goto', 'classification'),
            ('child-identity', 'p11_link_emit_fork', 'if r5 == 0x0 goto', 'if r5 != 0x0 goto', 'classification'),
            ('reserve-too-early', 'p11_link_emit_fork', '\tr1 = r2', '\tcall 0x83', 'classification'),
            ('pid-preservation', 'p11_link_emit_fork', '\tr6 = r1', '\tr6 = r2', 'classification'),
            ('pid-low-word', 'p11_link_emit_fork', 'r1 >>= 0x20', 'r1 >>= 0x10', 'classification'),
            ('clone-class', 'p11_link_emit_fork', '\tr0 = 0x2', '\tr0 = 0x1', 'classification'),
        ]
        self.mutations(cases, 'typed-birth')

    def test_name_mutations(self):
        cases = [
            ('exact-wrong-bits', 'classify_direct_interface', 'r9 = 0x10000', 'r9 = 0x100', 'classification'),
            ('length-nine', 'classify_direct_interface', '\tr2 = 0x9', '\tr2 = 0x8', 'read'),
            ('result-eight', 'classify_direct_interface', 'if r0 != 0x8 goto', 'if r0 != 0x7 goto', 'classification'),
            ('byte-constant', 'classify_direct_interface', '0x31312053434b50 ll', '0x31312053434b51 ll', 'classification'),
            ('nul-constant', 'classify_direct_interface', '0x31312053434b50 ll', '0x131312053434b50 ll', 'classification'),
            ('wrong-destination', 'classify_direct_interface', '@name-read-destination', 'r1 = r8', 'read'),
            ('wrong-source', 'classify_direct_interface', '\tr3 = *(u64 *)(r10 - 0x48)', '\tr3 = *(u64 *)(r10 - 0x50)', 'read'),
            ('wrong-readback', 'classify_direct_interface', '\tr1 = *(u64 *)(r10 - 0x40)', '\tr1 = *(u64 *)(r10 - 0x38)', 'classification'),
            ('inverted-length', 'classify_direct_interface', 'if r0 != 0x8 goto', 'if r0 == 0x8 goto', 'classification'),
            ('inverted-bytes', 'classify_direct_interface', 'if r1 != r2 goto', 'if r1 == r2 goto', 'classification'),
            ('unconditional-exact', 'classify_direct_interface', 'if r1 != r2 goto +0x1', 'goto +0x0', 'classification'),
            ('negative-as-other', 'classify_direct_interface', 'if r1 s> r0 goto', 'if r1 s< r0 goto', 'classification'),
            ('null-as-exact', 'classify_direct_interface', 'r9 = 0x30000', 'r9 = 0x10000', 'null'),
            ('flags-clamp-removed', 'classify_direct_interface', '\tr6 = 0x2', '\tr6 = r6', 'flags'),
            ('flags-clamp-inverted', 'classify_direct_interface', 'if r1 > r6 goto', 'if r1 < r6 goto', 'flags'),
            ('flags-clamp-bound', 'classify_direct_interface', '@flags-bound', 'r1 = -0x1', 'flags'),
            ('other-as-exact', 'classify_direct_interface', 'r9 = 0x20000', 'r9 = 0x10000', 'classification'),
            ('wrong-class-field', 'classify_direct_interface', '*(u64 *)(r10 - 0x40) = r9', '*(u64 *)(r10 - 0x38) = r9', 'metadata'),
            ('metadata-width', 'classify_direct_interface', '@metadata-u32-store', '*(u64 *)(r10 - 0x8) = r1', 'metadata'),
            ('metadata-destination', 'classify_direct_interface', '@metadata-u32-store', '*(u32 *)(r10 - 0x10) = r1', 'metadata'),
            ('metadata-source', 'classify_direct_interface', '@metadata-u32-store', '*(u32 *)(r10 - 0x8) = r2', 'metadata'),
            ('dead-class', 'classify_direct_interface', 'r9 |= r8', 'r9 = r8', 'metadata'),
            ('old-class-retained', 'classify_direct_interface', '0xffffff0000ffff ll', '0xffffffffffffffff ll', 'metadata'),
        ]
        self.mutations(cases, 'interface-name')

    def test_returned_flags_reach_payload_only_as_finite_class(self):
        for variant, elf, disassembly in self.objects:
            _, lines = C.function(C.sections(disassembly)['.text'], 'classify_direct_interface', 'fixture')
            site = early_class_site(lines, 2)
            self.assertEqual(site[1], 'r6 = 0x0')
            for value in ('0x3', '0x100000000', 'r8'):
                with self.subTest(variant=variant, value=value):
                    old, new = instruction_change(lines, site, 'r6 = ' + value)
                    self.reject_and_restore(elf, disassembly, 'classify_direct_interface', old, new,
                                            'interface-name', 'flags')

    def test_tail_count_span_and_continuation_mutations(self):
        # The tuple locates a real dataflow neighborhood; branch targets are
        # derived from decoded publications, independently of absolute PCs.
        cases = [
            ('count-pointer', 'interface_list_return',
             ('r3 = *(u64 *)(r10 - 0x30)', 'r4 = *(u64 *)(r10 - 0x50)'),
             0, 'r3 = *(u64 *)(r10 - 0x38)'),
            ('count32-width', 'interface_list_return',
             ('r2 = 0x4', '*(u64 *)(r10 - 0x80) = r7', 'r7 = r4', 'call 0x70'),
             0, 'r2 = 0x8'),
            ('count64-width', 'interface_list_return',
             ('r2 = 0x8', 'call 0x70'), 0, 'r2 = 0x4'),
            ('count64-result-width', 'interface_list_return',
             ('r1 = *(u64 *)(r10 - 0x58)', 'r5 = *(u64 *)(r10 - 0x80)'),
             0, 'w1 = *(u32 *)(r10 - 0x58)'),
            ('count64-failure-edge', 'interface_list_return',
             ('r2 = 0x8', 'call 0x70'), 10, '@count-join'),
            ('count32-failure-edge', 'interface_list_return',
             ('r2 = 0x4', '*(u64 *)(r10 - 0x80) = r7', 'r7 = r4', 'call 0x70',
              'r5 = r7', 'r7 = *(u64 *)(r10 - 0x80)'), 6, '@publish'),
            ('base-null-edge', 'interface_list_return',
             ('r9 = *(u64 *)(r10 - 0x38)', 'r7 = *(u64 *)(r10 - 0x48)'),
             2, '@invert'),
            ('count-zero-edge', 'interface_list_return',
             ('r1 = *(u64 *)(r10 - 0x58)', 'r5 = *(u64 *)(r10 - 0x80)'),
             2, '@publish'),
            ('active-count-limit', 'interface_list_return',
             ('r3 = 0x10', 'r3 += -0x1', 'r3 *= r2'), 0, 'r3 = 0x11'),
            ('span-stride', 'interface_list_return', ('r2 = 0xc',), 0, 'r2 = 0x8'),
            ('span-base', 'interface_list_return', ('r2 += r9',), 0, 'r2 += r8'),
            ('span-wrap-edge', 'interface_list_return',
             ('r4 = 0x0', 'r4 &= 0x1'), 2, '@publish'),
            ('last-word-width', 'interface_list_return', ('r4 = 0x8',), 0, 'r4 = 0x4'),
            ('last-word-wrap-edge', 'interface_list_return',
             ('r2 = 0x0', 'r2 &= 0x1'), 2, '@publish'),
            ('last-word32-end', 'interface_list_return',
             ('r2 = 0xfffffffd ll',), 0, 'r2 = 0xffffffff ll'),
            ('publish-base', 'interface_list_return',
             ('*(u64 *)(r10 - 0x58) = r9', 'r2 = 0xffffffff ll'),
             0, '*(u64 *)(r10 - 0x58) = r8'),
            ('publish-count', 'interface_list_return', ('r1 <<= 0x8',), 0, 'r1 <<= 0x10'),
            ('publish-symbol', 'interface_list_return', ('r7 <<= 0x28',), 0, 'r7 <<= 0x20'),
            ('worker-packed-source', 'interface_list_worker',
             ('r4 = *(u64 *)(r0 + 0x8)', 'r9 = r4'), 0, 'r4 = *(u64 *)(r0 + 0x0)'),
            ('worker-symbol-width', 'interface_list_worker', ('r9 >>= 0x28',), 0, 'r9 >>= 0x20'),
            ('worker-symbol-store', 'interface_list_worker', ('r9 <<= 0x20',), 0, 'r9 <<= 0x10'),
            ('worker-symbol-null-edge', 'interface_list_worker',
             ('r9 = r4', 'r9 >>= 0x28'), 2, '@classifier'),
            ('worker-count-width', 'interface_list_worker',
             ('r7 >>= 0x8', 'r2 = r7', 'r2 <<= 0x20', 'r2 >>= 0x20'), 3, 'r2 >>= 0x10'),
            ('worker-index-mask', 'interface_list_worker', ('r2 &= 0xff',), 0, 'r2 &= 0xffff'),
            ('worker-index-limit', 'interface_list_worker', ('r2 &= 0xff',), 1, '@classifier'),
            ('worker-count-limit', 'interface_list_worker',
             ('r1 = 0x10', 'r2 = r4', 'r2 &= 0xff'), 6, '@classifier'),
        ]
        for variant, elf, disassembly in self.objects:
            split = C.sections(disassembly)
            text = split['uretprobe'] + split['.text']
            for label, function, sequence, offset, replacement in cases:
                with self.subTest(variant=variant, mutation=label):
                    name, lines = C.function(text, function, 'fixture')
                    site = instruction_site(lines, sequence, offset)
                    if replacement == '@publish':
                        target = instruction_site(lines, ('r2 = r7', 'r2 &= 0xffffff'))[0]
                        replacement = site[1].split('goto ')[0] + f'goto {target - site[0] - 1:+#x}'
                    elif replacement == '@invert':
                        self.assertIn('!=', site[1])
                        replacement = site[1].replace('!=', '==')
                    elif replacement == '@count-join':
                        self.assertTrue(site[1].startswith('goto '))
                        target = instruction_site(lines, (
                            'r1 = *(u64 *)(r10 - 0x58)', 'r5 = *(u64 *)(r10 - 0x80)'))[0]
                        replacement = f'goto {target - site[0] - 1:+#x}'
                    elif replacement == '@classifier':
                        links = C.D.internal_call_targets(C.joined(split, 'uretprobe', '.text'))
                        targets = [pc for caller, _, pc, target in links
                                   if caller == name and target is not None and target.endswith('classify_direct_interface')]
                        self.assertEqual(len(targets), 1)
                        replacement = site[1].split('goto ')[0] + f'goto {targets[0] - site[0] - 1:+#x}'
                    old, new = instruction_change(lines, site, replacement)
                    self.reject_and_restore(elf, disassembly, function, old, new, 'interface-name', 'tail')
                    print(f'verified {variant} interface-name:tail {label}')

    def test_worker_masked_index_survives_spill_and_reload(self):
        cases = [
            ('spill-source', 'interface_list_worker',
             ('r1 = r4', 'r1 &= 0xff', '*(u64 *)(r10 - 0x60) = r1'),
             2, '*(u64 *)(r10 - 0x60) = r4'),
            ('index-mask-removed', 'interface_list_worker',
             ('r1 = r4', 'r1 &= 0xff'), 1, 'r1 = r1'),
            ('index-mask-widened', 'interface_list_worker',
             ('r1 = r4', 'r1 &= 0xff'), 1, 'r1 &= 0xffff'),
            ('index-source', 'interface_list_worker',
             ('r1 = r4', 'r1 &= 0xff'), 0, 'r1 = r7'),
            ('spill-width', 'interface_list_worker',
             ('r1 = r4', 'r1 &= 0xff', '*(u64 *)(r10 - 0x60) = r1'),
             2, '*(u32 *)(r10 - 0x60) = w1'),
            ('later-overlap', 'interface_list_worker',
             ('*(u64 *)(r10 - 0x80) = r0', '*(u64 *)(r10 - 0x88) = r5'),
             0, '*(u32 *)(r10 - 0x5c) = w4'),
            ('later-alias', 'interface_list_worker',
             ('r1 = r10', 'r1 += -0x28', '*(u64 *)(r10 - 0x78) = r1'),
             2, '*(u64 *)(r1 - 0x38) = r4'),
            ('unknown-atomic-writer', 'interface_list_worker',
             ('*(u64 *)(r10 - 0x80) = r0', '*(u64 *)(r10 - 0x88) = r5'),
             0, 'r0 = cmpxchg_64(r10 - 0x60, r0, r4)'),
            ('helper-destination', 'interface_list_worker',
             ('r1 = r10', 'r1 += -0x28', '*(u64 *)(r10 - 0x78) = r1'),
             1, 'r1 += -0x60'),
            ('helper-writer-body', 'memset',
             ('r5 = r1', 'r5 += r4'), 1, 'r5 += -0x38'),
            ('first-index-reload', 'interface_list_worker',
             ('r1 = *(u64 *)(r10 - 0x60)', '*(u64 *)(r10 - 0x80) = r0'),
             0, 'r1 = *(u64 *)(r10 - 0x68)'),
            ('metadata-index-reload', 'interface_list_worker',
             ('r9 <<= 0x20', 'r1 = *(u64 *)(r10 - 0x60)', 'r1 <<= 0x8'),
             1, 'r1 = *(u64 *)(r10 - 0x68)'),
        ]
        for variant, elf, disassembly in self.objects:
            secs = C.sections(disassembly)
            text = secs['uretprobe'] + secs['.text']
            for label, function, sequence, offset, replacement in cases:
                with self.subTest(variant=variant, mutation=label):
                    _, lines = C.function(text, function, 'fixture')
                    old, new = instruction_change(lines, instruction_site(lines, sequence, offset), replacement)
                    self.reject_and_restore(elf, disassembly, function, old, new, 'interface-name', 'tail')
                    print(f'verified {variant} interface-name:tail {label}')

    def test_worker_index_slot_uses_current_stack_facts(self):
        # The real lowering calls memset with a disjoint -0x28 destination.
        # A direct rN store is understood by call_argument_facts; a partial
        # wN store to a saved pointer is not and must not leave stale facts.
        before = (
            '*(u64 *)(r10 - 0x88) = r5',
            '*(u64 *)(r10 - 0x68) = r4',
            'r1 = r10',
            'r1 += -0x28',
            '*(u64 *)(r10 - 0x78) = r1',
            'r2 = 0x0',
            'r3 = 0x1a',
        )
        clobber = (
            'r3 = 0x1a',
            'r1 = r10',
            'r1 += -0x28',
            '*(u64 *)(r10 - 0x78) = r1',
            'r1 += -0x38',
            '*(u32 *)(r10 - 0x78) = w1',
            'r1 = *(u64 *)(r10 - 0x78)',
        )
        for variant, elf, disassembly in self.objects:
            with self.subTest(variant=variant, control='disjoint-memset'):
                self.assertTrue(C.check_decoded(elf, disassembly, 'interface-name'))
            text = C.sections(disassembly)
            _, lines = C.function(text['uretprobe'] + text['.text'], 'interface_list_worker', 'fixture')
            site = instruction_site(lines, before)
            insns = C.D.instructions(lines)
            start = insns.index(site)
            direct_site = insns[start + 5]
            old, new = instruction_change(lines, direct_site, '*(u32 *)(r10 - 0x78) = r1')
            direct = change_function(disassembly, 'interface_list_worker', old, new)
            with self.subTest(variant=variant, control='supported-direct-store'):
                self.assertTrue(C.check_decoded(elf, direct, 'interface-name'))
            bad = disassembly
            for old_site, replacement in zip(insns[start:start + len(clobber)], clobber):
                old, new = instruction_change(lines, old_site, replacement)
                bad = change_function(bad, 'interface_list_worker', old, new)
            with self.subTest(variant=variant, mutation='partial-pointer-clobber'):
                self.reject(elf, bad, 'interface-name', 'tail')

    def test_worker_pre_slice_saved_pointer_lifetime(self):
        # Save -0x28 before the masked-index slice, then replace its low word
        # with -0x60 before the later reload used as memset's destination.
        changes = {
            495: 'r1 = r10',
            496: 'r1 += -0x28',
            497: '*(u64 *)(r10 - 0x78) = r1',
            498: 'r1 = r10',
            499: 'r1 += -0x60',
            500: '*(u32 *)(r10 - 0x78) = w1',
            624: 'r1 = *(u64 *)(r10 - 0x78)',
            625: 'r2 = 0x0',
            626: 'r3 = 0x1a',
        }
        for variant, elf, disassembly in self.objects:
            text = C.sections(disassembly)
            _, lines = C.function(text['uretprobe'] + text['.text'], 'interface_list_worker', 'fixture')
            ops = dict(C.D.instructions(lines))
            self.assertTrue(C.check_decoded(elf, disassembly, 'interface-name'))
            changed = disassembly
            for pc, replacement in changes.items():
                old, new = instruction_change(lines, (pc, ops[pc]), replacement)
                changed = change_function(changed, 'interface_list_worker', old, new)
            partial_line = next(line for line in changed.splitlines()
                                if C.D.line_pc(line) == 500 and '*(u32 *)(r10 - 0x78) = w1' in line)
            with self.subTest(variant=variant, control='no-overwrite'):
                no_store = change_function(changed, 'interface_list_worker', partial_line,
                                           partial_line.replace('*(u32 *)(r10 - 0x78) = w1', 'r1 = r1'))
                self.assertTrue(C.check_decoded(elf, no_store, 'interface-name'))
            with self.subTest(variant=variant, control='recognized-direct-store'):
                direct = change_function(changed, 'interface_list_worker', partial_line,
                                         partial_line.replace('= w1', '= r1'))
                self.reject(elf, direct, 'interface-name', 'tail')
            with self.subTest(variant=variant, mutation='canonical-exchange-write'):
                exchange = change_function(changed, 'interface_list_worker', partial_line,
                                           partial_line.replace('*(u32 *)(r10 - 0x78) = w1',
                                                                'r1 = xchg_64(r10 - 0x78, r1)'))
                self.reject(elf, exchange, 'interface-name', 'tail')
            with self.subTest(variant=variant, mutation='pre-slice-partial-write'):
                self.reject(elf, changed, 'interface-name', 'tail')

    def test_legacy_bound_follows_loaded_field(self):
        good = C.D._owned_disassembly()
        self.assertTrue(C.D.interface_tail_contract(good))
        lines = C.D.function_blocks(good)['interface_list_worker']
        insns = C.D.instructions(lines)
        first_pc = insns[0][0]
        exit_pc = insns[-1][0]
        first_line, = [line for line in lines if C.D.line_pc(line) == first_pc]
        pre_get = ''.join(
            f'{pc:8}:\t{guard} goto +0x{exit_pc - pc - 1:x}\n'
            for pc, guard in ((first_pc - 2, 'if r8 == 0x0'),
                              (first_pc - 1, 'if r8 > 0xffffff'))
        )
        self.assertEqual(good.count(first_line), 1)
        with_pre_get = good.replace(first_line, pre_get + first_line, 1)
        bound = instruction_site(lines, ('r8 = *(u64 *)(r0 + 0x8)',
                                         'if r8 == 0x0 goto +0x1e',
                                         'if r1 > r2 goto +0x1d',
                                         'if r8 > 0xffffff goto +0x1c'), 3)
        old, new = instruction_change(lines, bound, 'if r8 > 0x1000000 goto +0x1c')
        bad = change_function(with_pre_get, 'interface_list_worker', old, new)
        self.assertFalse(C.D.interface_tail_contract(bad))
        self.assertTrue(C.D.interface_tail_contract(with_pre_get))

    def test_legacy_rhs_saved_constant_lifetime(self):
        good = C.D._owned_disassembly()
        self.assertTrue(C.D.interface_tail_contract(good))
        lines = C.D.function_blocks(good)['interface_list_worker']
        first, = [line for line in lines if C.D.line_pc(line) == 700]
        prologue = ''.join(f'{pc:8}:\t{op}\n' for pc, op in (
            (695, 'r2 = 0xffffff'),
            (696, '*(u64 *)(r10 - 0x40) = r2'),
            (697, 'r2 = 0xffffffff'),
            (698, '*(u32 *)(r10 - 0x40) = w2'),
            (699, 'r9 = *(u64 *)(r10 - 0x40)'),
        ))
        self.assertEqual(good.count(first), 1)
        bad = good.replace(first, prologue + first, 1)
        bad = change_function(bad, 'interface_list_worker',
                              '     716:\tif r8 > 0xffffff goto +0x1c',
                              '     716:\tif r8 > r9 goto +0x1c')
        self.assertEqual(bad.count('*(u32 *)(r10 - 0x40) = w2'), 1)
        with self.subTest(control='no-overwrite'):
            no_store = bad.replace('*(u32 *)(r10 - 0x40) = w2', 'r2 = r2', 1)
            self.assertTrue(C.D.interface_tail_contract(no_store))
        with self.subTest(control='recognized-direct-store'):
            direct = bad.replace('*(u32 *)(r10 - 0x40) = w2',
                                 '*(u32 *)(r10 - 0x40) = r2', 1)
            self.assertFalse(C.D.interface_tail_contract(direct))
        with self.subTest(mutation='canonical-exchange-write'):
            exchange = bad.replace('*(u32 *)(r10 - 0x40) = w2',
                                   'r2 = xchg_64(r10 - 0x40, r2)', 1)
            self.assertFalse(C.D.interface_tail_contract(exchange))
        with self.subTest(mutation='partial-rhs-write'):
            self.assertFalse(C.D.interface_tail_contract(bad))

    def test_tail_consumed_fact_memory_effects(self):
        _, _, disassembly = self.objects[0]
        memset = C.D.function_blocks(C.sections(disassembly)['.text'])['memset']

        def facts(destination, writer='call 0x0', target='memset', observed='r9'):
            lines = [f'{pc:8}:\t{op}' for pc, op in enumerate((
                'r2 = 0xffffff',
                '*(u64 *)(r10 - 0x40) = r2',
                'r1 = r10',
                f'r1 += {destination}',
                'r3 = 0x8',
                'r8 = 0xffffff',
                writer,
                'r9 = *(u64 *)(r10 - 0x40)',
                'exit',
            ))]
            calls = [('fixture', 0, 6, target)] if target else []
            return C.D._tail_trusted_facts(lines, calls, {'memset': memset})[8].get(observed)

        self.assertEqual(facts('-0x20'), ('constant', 0xffffff))
        self.assertIsNone(facts('-0x40'))
        self.assertEqual(facts('-0x20', writer='r2 &= 0xff', target=None), ('constant', 0xffffff))
        self.assertEqual(facts('-0x20', writer='r2 = *(u32 *)(r10 - 0x20)', target=None),
                         ('constant', 0xffffff))
        self.assertEqual(facts('-0x20', writer='if r2 > 0x0 goto +0x0', target=None),
                         ('constant', 0xffffff))
        self.assertEqual(facts('-0x20', writer='*(u64 *)(r10 - 0x20) = r2', target=None),
                         ('constant', 0xffffff))
        self.assertEqual(facts('-0x20', writer='*(u64 *)(r10 - 0x40) = r3', target=None),
                         ('constant', 0x8))
        self.assertIsNone(facts('-0x20', writer='*(u32 *)(r10 - 0x40) = w2', target=None))
        self.assertEqual(facts('-0x20', writer='call 0x1', target=None),
                         ('constant', 0xffffff))
        self.assertIsNone(facts('-0x20', writer='call 0x7f', target=None))
        self.assertIsNone(facts('-0x20', writer='*(u32 *)(r7 - 0x0) = w2', target=None))
        self.assertIsNone(facts('-0x20', writer='r2 = xchg_64(r10 - 0x40, r2)', target=None))
        self.assertIsNone(facts('-0x20', writer='r2 = opaque_effect(r1)', target=None,
                                observed='r8'))

    def test_current_tail_cannot_select_legacy_with_unrelated_markers(self):
        for variant, elf, disassembly in self.objects:
            marked = change_function(disassembly, 'interface_list_return',
                                     'r2 = *(u64 *)(r6 + 0x50)', 'r2 = *(u64 *)(r6 + 0x8)')
            marked = change_function(marked, 'interface_list_worker',
                                     'r3 = 0xfffffffd ll', 'r3 = 0xffffff ll')
            secs = C.sections(marked)
            for function, sequence, offset, replacement in [
                ('interface_list_return', ('r2 = 0x4', '*(u64 *)(r10 - 0x80) = r7', 'r7 = r4', 'call 0x70'),
                 0, 'r2 = 0x8'),
                ('interface_list_worker', ('r1 = r4', 'r1 &= 0xff', '*(u64 *)(r10 - 0x60) = r1'),
                 2, '*(u64 *)(r10 - 0x60) = r4'),
            ]:
                with self.subTest(variant=variant, mutation=function):
                    _, lines = C.function(secs['uretprobe'] + secs['.text'], function, 'fixture')
                    old, new = instruction_change(lines, instruction_site(lines, sequence, offset), replacement)
                    bad = change_function(marked, function, old, new)
                    with self.assertRaisesRegex(RuntimeError, 'interface-name:tail'):
                        C.check_decoded(elf, bad, 'all')
                    restored = change_function(bad, function, new, old)
                    restored = change_function(restored, 'interface_list_worker',
                                               'r3 = 0xffffff ll', 'r3 = 0xfffffffd ll')
                    restored = change_function(restored, 'interface_list_return',
                                               'r2 = *(u64 *)(r6 + 0x8)', 'r2 = *(u64 *)(r6 + 0x50)')
                    self.assertEqual(restored, disassembly)
                    self.assertTrue(C.check_decoded(elf, restored, 'all'))

    def test_all_payload_predecessors(self):
        # Single decoded instructions, including the independent BN-R1 control.
        cases = [
            ('BN-R1-early-w9-exact', 'early-class', 'w9 = 0x10000'),
            ('early-copy', 'early-class', 'r9 = r1'),
            ('early-alias-copy', 'early-class', 'w9 = w1'),
            ('early-arithmetic', 'early-class', 'r9 += 0x10000'),
            ('early-bitwise', 'early-class', 'w9 |= 0x10000'),
            ('early-unknown-load', 'early-class', 'w9 = *(u32 *)(r10 - 0x40)'),
            ('early-wrong-finite-class', 'early-class', 'w9 = 0x20000'),
            ('later-clobber', 'early-r5', 'w9 = 0x10000'),
            ('later-unconditional-exact', 'early-r6', 'r9 = 0x10000'),
            ('flag-class-contamination', 'flag-init', 'r2 = 0x10000'),
            ('flag-slot-clobber', 'early-r5', '*(u64 *)(r10 - 0x48) = r8'),
            ('unknown-atomic-flag-write', 'early-r5', 'r0 = cmpxchg_64(r10 - 0x48, r0, r8)'),
            ('unknown-lock-flag-write', 'early-r5', 'lock *(u64 *)(r10 - 0x48) += r8'),
            ('builder-bypass', 'early-null', None),
        ]
        for variant, elf, disassembly in self.objects:
            _, lines = C.function(C.sections(disassembly)['.text'], 'classify_direct_interface', 'fixture')
            sites = {name: early_class_site(lines, offset) for offset, name in enumerate(
                ('early-class', 'early-r5', 'early-r6', 'early-null'))}
            sites['flag-init'] = instruction_site(lines, ('r2 = 0x1000000', '*(u64 *)(r10 - 0x50) = r2'))
            branch_pc, branch = sites['early-null']
            self.assertTrue(branch.startswith('if r3 == 0x0 goto '))
            insns = C.D.instructions(lines)
            builder = instruction_site(lines, ('r1 = 0xffffff0000ffff ll', 'r8 &= r1'))
            self.assertEqual(C.D.relative_target(branch_pc, branch), builder[0])
            # Enter at the next decoded instruction, skipping the mask initializer.
            target = insns[insns.index(builder) + 1][0]
            bypass = f'if r3 == 0x0 goto {target - branch_pc - 1:+#x}'
            for label, site, new in cases:
                with self.subTest(variant=variant, mutation=label):
                    old, new = instruction_change(lines, sites[site], bypass if new is None else new)
                    self.reject_and_restore(elf, disassembly, 'classify_direct_interface', old, new,
                                            'interface-name', 'provenance')
                    print(f'verified {variant} interface-name:provenance {label}')

    def test_equivalent_class_alias(self):
        for variant, elf, disassembly in self.objects:
            _, lines = C.function(C.sections(disassembly)['.text'], 'classify_direct_interface', 'fixture')
            old, new = instruction_change(lines, early_class_site(lines), 'w9 = 0x40000')
            bad = change_function(disassembly, 'classify_direct_interface', old, new)
            with self.subTest(variant=variant):
                self.assertTrue(C.check_decoded(elf, bad, 'interface-name'))
                restored = change_function(bad, 'classify_direct_interface', new, old)
                self.assertEqual(restored, disassembly)
                self.assertTrue(C.check_decoded(elf, restored, 'interface-name'))

    def mutations(self, cases, contract):
        for variant, elf, disassembly in self.objects:
            for label, function, old, new, reason in cases:
                with self.subTest(variant=variant, mutation=label):
                    if old == '@propagation-call':
                        secs = C.sections(disassembly)
                        links = C.D.internal_call_targets(C.joined(secs, 'tp_btf/task_newtask', '.text'))
                        targets = [c for c in links if c[0] == 'task_newtask' and c[3] == 'p11_root_propagate_thread']
                        self.assertEqual(len(targets), 1)
                        hook = C.D.function_blocks(secs['tp_btf/task_newtask'])['task_newtask']
                        old = dict(C.D.instructions(hook))[targets[0][2]]
                    elif old == '@scope-gate':
                        # The refusal branch on the scope bridge's result,
                        # located by the call, not by a code-size-dependent
                        # branch displacement.
                        secs = C.sections(disassembly)
                        links = C.D.internal_call_targets(C.joined(secs, 'tp_btf/task_newtask', '.text'))
                        targets = [c for c in links if c[0] == 'task_newtask' and c[3] == 'p11_link_fork_allowed']
                        self.assertEqual(len(targets), 1)
                        _, lines = C.function(secs['tp_btf/task_newtask'], function, 'fixture')
                        insns = C.D.instructions(lines)
                        call_index = [i for i, (pc, _) in enumerate(insns) if pc == targets[0][2]]
                        self.assertEqual(len(call_index), 1)
                        gates = [(pc, text) for pc, text in insns[call_index[0] + 1:call_index[0] + 4]
                                 if re.fullmatch(r'if r0 == 0x0 goto \+0x[0-9a-f]+', text)]
                        self.assertEqual(len(gates), 1)
                        old, new = instruction_change(lines, gates[0], gates[0][1].replace(
                            'if r0 == 0x0 goto', new))
                    elif old == '@flags-restore':
                        secs = C.sections(disassembly)
                        links = C.D.internal_call_targets(C.joined(secs, 'tp_btf/task_newtask', '.text'))
                        targets = [c for c in links if c[0] == 'task_newtask' and c[3] == 'p11_link_emit_fork']
                        self.assertEqual(len(targets), 1)
                        _, lines = C.function(secs['tp_btf/task_newtask'], function, 'fixture')
                        insns = C.D.instructions(lines)
                        call_index = [i for i, (pc, _) in enumerate(insns) if pc == targets[0][2]]
                        self.assertEqual(len(call_index), 1)
                        self.assertGreater(call_index[0], 0)
                        site = insns[call_index[0] - 1]
                        self.assertEqual(site[1], 'r2 = r6')
                        old, new = instruction_change(lines, site, new)
                    elif old == '@flags-bound':
                        _, lines = C.function(C.sections(disassembly)['.text'], function, 'fixture')
                        site = instruction_site(lines, ('r1 = 0x2', 'r4 = *(u64 *)(r10 - 0x60)',
                                                       'if r1 > r6 goto +0x1', 'r6 = 0x2'))
                        old, new = instruction_change(lines, site, new)
                    elif old == '@pid-zero':
                        _, lines = C.function(C.sections(disassembly)['.text'], function, 'fixture')
                        insns = C.D.instructions(lines)
                        sites = [insns[i + 3] for i in range(len(insns) - 3)
                                 if tuple(op for _, op in insns[i:i + 3]) ==
                                 ('r1 = r6', 'r1 <<= 0x20', 'r1 >>= 0x20')
                                 and insns[i + 3][1].startswith('if r1 == 0x0 goto ')]
                        self.assertEqual(len(sites), 1)
                        old, new = instruction_change(lines, sites[0], sites[0][1].replace(
                            'if r1 == 0x0 goto', new))
                    elif old == '@name-read-destination':
                        _, lines = C.function(C.sections(disassembly)['.text'], function, 'fixture')
                        site = instruction_site(lines, ('r1 = r9', 'r2 = 0x9',
                                                       'r3 = *(u64 *)(r10 - 0x48)', 'call 0x72'))
                        old, new = instruction_change(lines, site, new)
                    elif old == '@metadata-u32-store':
                        _, lines = C.function(C.sections(disassembly)['.text'], function, 'fixture')
                        matches = [(pc, text) for pc, text in C.D.instructions(lines)
                                   if re.fullmatch(r'\*\(u32 \*\)\(r10 - 0x8\) = [rw]1', text)]
                        self.assertEqual(len(matches), 1)
                        mutation = re.sub(r' = r1$', ' = ' + matches[0][1].rsplit(' = ', 1)[1], new)
                        old, new = instruction_change(lines, matches[0], mutation)
                    self.reject_and_restore(elf, disassembly, function, old, new, contract, reason)
                    print(f'verified {variant} {contract}:{reason} {label}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--object', type=Path, help='test the current Cargo build object')
    parser.add_argument('--variant', choices=('default', 'unsafe'))
    parser.add_argument('--default-object', type=Path)
    parser.add_argument('--unsafe-object', type=Path)
    parser.add_argument('--disable-contract', action='store_true', help='test-only acceptance control; negative tests must fail')
    args, rest = parser.parse_known_args()
    usage = 'use --object with --variant, or both --default-object and --unsafe-object'
    if args.object is not None or args.variant is not None:
        if (args.object is None or args.variant is None
                or args.default_object is not None or args.unsafe_object is not None):
            parser.error(usage)
        OBJECTS = [(args.variant, args.object)]
    else:
        if args.default_object is None or args.unsafe_object is None:
            parser.error(usage)
        OBJECTS = [('default', args.default_object), ('unsafe', args.unsafe_object)]
    if args.disable_contract:
        C.check_decoded = lambda *_: {'disabled': True}
    unittest.main(argv=[sys.argv[0], *rest])
