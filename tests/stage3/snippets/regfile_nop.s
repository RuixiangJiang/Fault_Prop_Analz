@ a register-file fault in r0 at a nop: the nop writes nothing, but r0 is corrupted right after it, so the site is a probe point for r0 and cmp r0, #0 there detects every corruption of the output (setting r0 to 0 changes nothing; the reg-file registers are added before deciding whether the site can be observed)
@ stage1: --fault 0x08000002 --noalias --model regs --regs r0
@ domain: {"objects": {}, "registers": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ stage3: --inputs 20 --fault-models reg-file --fault-regs r0
@ invariant: 0x08000002 r0 0 0 0x0 0x0 0x0=0x0
@ json: [(p['key'], p['regs'], p['flags']) for p in d['points']] == [(0x08000002, ['r0'], False)]
@ json: ['cmp r0, #0'] in [p['lines'] for p in d['probes'] if p['point'] == 0x08000002]
@ campaign: [(c['summary']['faulty'], c['summary']['tpr'], c['summary']['fp']) for c in d['campaigns']] == [(660, 1.0, 0)]

movs   r0, #0
nop
bx     lr
