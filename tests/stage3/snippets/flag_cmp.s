@ the review's example: r0 is always 0, so cmp r0, #0 always leaves nZCv; a flag fault that only flips Z sends bne to the wrong path, and the program's own flags right after the cmp (a passive probe, no instruction) show it
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"out": {"size": 4, "align": 4}}, "registers": {"r0": 0, "r2": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}}
@ stage3: --fault-models flag
@ invariant: 0x08000004 r1 1 1 0x1 0x1 0x0=0x0
@ json: [(p['key'], p['regs'], p['flags']) for p in d['points']] == [(0x08000000, [], True), (0x08000004, ['r1'], True), (0x0800000a, ['r1'], True)]
@ json: [(p['benign_text'], p['check']) for p in d['probes'] if p['point'] == 0x08000000] == [(['nZCv'], 'lookup'), (['nZcv', 'nZcV', 'nZCv', 'nZCV', 'NZcv', 'NZcV', 'NZCv', 'NZCV'], 'bne')]
@ json: [u['reason'].split(' (')[0] for u in d['unobserved']] == ['a branch', 'writes only memory', 'a return', 'writes only memory', 'a return']
@ campaign: [(k, v['faulty'] == v['runs'], v['tp'] == v['runs']) for k, v in d['campaigns'][0]['summary']['per_fault'].items()] == [('flip N', False, False), ('flip Z', True, True), ('flip C', False, False), ('flip V', False, False)]
@ campaign: [d['campaigns'][0]['summary']['per_probe'][str(p['id'])]['fp'] for p in d['probes'] if p['check'] == 'bne' and p['point'] == 0x08000000] == [0]
@ campaign: d['campaigns'][0]['summary']['tpr'] == 1.0

cmp    r0, #0
bne.n  wrong
movs   r1, #1
str    r1, [r2]
bx     lr
wrong:
movs   r1, #2
str    r1, [r2]
bx     lr
