@ r0 = sp + r1 with r1 in [256, 4096]: r0 lies above the stack object (16 + 64 bytes from sp), the solver shows it cannot reach the frame, so the analysis goes on; the fault site cmp writes only flags: its own NZCV is a passive probe, always nZCv (the local stays 0); nothing reads those flags, so every flag fault leaves the output right (--all-bits: by default the flags get no probe)
@ stage1: --fault 0x08000012 --noalias
@ domain: {"objects": {}, "registers": {"r1": {"range": [256, 4096]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ stage3: --inputs 20 --fault-models flag --all-bits
@ json: [(p['key'], p['regs'], p['flags']) for p in d['points']] == [(0x08000012, [], True)]
@ json: [(p['benign_text'], p['check']) for p in d['probes']][0] == (['nZCv'], 'lookup')
@ campaign: [s['faulty'] for s in (c['summary'] for c in d['campaigns'])] == [0]

push   {r4, lr}
sub    sp, #8
movs   r2, #0
str    r2, [sp]
add.w  r0, sp, r1
bl     0x08000800
ldr    r2, [sp]
cmp    r2, #0
add    sp, #8
pop    {r4, pc}
