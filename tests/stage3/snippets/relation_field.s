@ r2 = r1 + 1 with r1 any value, and only r2's low byte reaches the output (strb): r2 itself has no range or known bit, and its low byte takes every value; the output-sensitive probe is the relation on that byte, ((r1 + 1) ^ r2) & 0xff = 0, with r1 (read by nothing after the adds) as the reference. A write-back flip of bits 8-31 of r2 leaves the output right: the original relation (sub, cmp #1) flags it, a false alarm; the projected one does not
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"out": {"size": 1, "align": 1}}, "registers": {"r0": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}}
@ invariant: 0x08000000 r2 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r2 = r1 + 1
@ json: [(p['family'], p['what'], p['lines']) for p in d['probes'] if p['kind'] == 'relation'] == [('original', 'r2 = r1 + 1', ['sub.w r3, r2, r1', 'cmp r3, #1']), ('projected', 'r2 = r1 + 1 on (r2 << 24)', ['mov r3, r1', 'add.w r3, r3, #1', 'eor.w r3, r3, r2', 'tst r3, #0xff'])]
@ json: [x[2] for x in d['dropped_probes'] if x[1] == '(r2 << 24) (output-sensitive probes)'] == ['the projected value takes every value: nothing to check']
@ campaign: [(b['original']['tpr'], b['projected']['tpr'], b['original']['fp'] > 0, b['projected']['fp']) for b in (c['summary']['by_family'] for c in d['campaigns'])] == [(1.0, 1.0, True, 0)]
@ campaign: all(v['faulty'] == 0 for k, v in d['campaigns'][0]['summary']['per_fault'].items() if k.startswith('r2 flip bit') and int(k.split()[-1]) >= 8)

adds   r2, r1, #1
strb   r2, [r0]
bx     lr
