@ the fault site is the last slot of an IT block and is converted to adds.w: after the block r2 = r1 + 1 (r1 < 5) or its entry value 0, and the flags are nzcv (the slot ran), nzCv (r1 > 5) or nZCv (r1 = 5); a flipped N, Z or V gives flags no fault-free run shows after the block, but nothing reads those flags (the output is right): the original passive probe flags them, all false alarms, and the output-sensitive set has no passive probe there, so no flag fault is a false alarm for it; computation corruption of bit 31 is caught by the range
@ stage1: --fault 0x08000008 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf", "r2": 0}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --inputs 40 --fault-models flag,computation
@ invariant: 0x08000008 r2 0 5 0x0 0x5 0x0=0x0
@ json: {p['family'] for p in d['probes'] if p['kind'] == 'flags'} == {'original'} and [x[2] for x in d['dropped_probes'] if 'passive' in x[1]] == ['no flag can reach the outputs after it']
@ campaign: [c['targets'] for c in d['campaigns'] if c['model'] == 'flag'] == [['N', 'Z', 'C', 'V']]
@ campaign: [(s['faulty'], s['tp'], [(k, v['fp'] == v['runs'] > 0) for k, v in s['per_fault'].items()]) for s in (c['summary'] for c in d['campaigns'] if c['model'] == 'flag')] == [(0, 0, [('flip N', True), ('flip Z', True), ('flip C', False), ('flip V', True)])]
@ campaign: [c['summary']['by_family']['projected']['fp'] for c in d['campaigns'] if c['model'] == 'flag'] == [0]
@ campaign: [c['summary']['per_fault']['r2 flip bit 31']['tp'] == c['summary']['per_fault']['r2 flip bit 31']['runs'] > 0 for c in d['campaigns'] if c['model'] == 'computation'] == [True]

ldr    r1, [r0]
cmp    r1, #5
itt    lt
movlt  r3, #1
addlt.w r2, r1, #1
str    r2, [r0, #4]
bx     lr
