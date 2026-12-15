@ the fault site is the last slot of an IT block and is converted to adds.w: the flag model flips each flag it writes (detected at the site itself, but the flags are dead, so the output is right and every detection is a false positive), computation corruption also sets N and Z from the wrong result
@ stage1: --fault 0x08000008 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --inputs 40 --fault-models flag,computation
@ benign: 0x08000002 Nzcv,nZCv,nzCv
@ benign: 0x08000008 nzcv
@ campaign: [c['targets'] for c in d['campaigns'] if c['model'] == 'flag'] == [['N', 'Z', 'C', 'V']]
@ campaign: [(s['faulty'], s['fp'] == s['activated'] == s['correct_output'] > 0, s['fpr']) for s in (c['summary'] for c in d['campaigns'] if c['model'] == 'flag')] == [(0, True, 1.0)]
@ campaign: [c['summary']['per_fault']['r2 flip bit 31']['tp'] == c['summary']['per_fault']['r2 flip bit 31']['runs'] for c in d['campaigns'] if c['model'] == 'computation'] == [True]

ldr    r1, [r0]
cmp    r1, #5
itt    lt
movlt  r3, #1
addlt.w r2, r1, #1
str    r2, [r0, #4]
bx     lr
