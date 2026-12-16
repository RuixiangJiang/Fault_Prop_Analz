@ the fault site is the last slot of an IT block and is converted to adds.w: after the block r2 = r1 + 1 (r1 < 5) or its entry value 0; flipping a flag the slot writes changes nothing a probe reads, and the flags are dead, so those runs are right and undetected; computation corruption of bit 31 is caught by the range
@ stage1: --fault 0x08000008 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf", "r2": 0}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --inputs 40 --fault-models flag,computation
@ invariant: 0x08000008 r2 0 5 0x0 0x5 0x0=0x0
@ campaign: [c['targets'] for c in d['campaigns'] if c['model'] == 'flag'] == [['N', 'Z', 'C', 'V']]
@ campaign: [(s['faulty'], s['fp'], s['activated'] == s['correct_output'] > 0) for s in (c['summary'] for c in d['campaigns'] if c['model'] == 'flag')] == [(0, 0, True)]
@ campaign: [c['summary']['per_fault']['r2 flip bit 31']['tp'] == c['summary']['per_fault']['r2 flip bit 31']['runs'] > 0 for c in d['campaigns'] if c['model'] == 'computation'] == [True]

ldr    r1, [r0]
cmp    r1, #5
itt    lt
movlt  r3, #1
addlt.w r2, r1, #1
str    r2, [r0, #4]
bx     lr
