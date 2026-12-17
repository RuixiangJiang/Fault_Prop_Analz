@ with one stack argument (call_stack_args 1) the callee owns the word at sp and may write it: the analysis goes on (the local read back is unknown); the fault site cmp writes only flags: its passive probe allows every result of cmp r2, #0 (nzCv, nZCv, NzCv; --all-bits: nothing reads those flags, so by default there is no such probe)
@ stage1: --fault 0x08000012 --noalias
@ domain: {"objects": {}, "registers": {"r1": {"range": [256, 4096]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "call_stack_args": 1, "outputs": {"registers": ["r2"]}}
@ stage3: --inputs 20 --fault-models flag --all-bits
@ json: [(p['key'], p['regs'], p['flags']) for p in d['points']] == [(0x08000012, [], True)]
@ json: [p['benign_text'] for p in d['probes'] if p['check'] == 'lookup'] == [['nzCv', 'nZCv', 'NzCv']]
@ json: d['domain']['call_stack_args'] == 1 and d['settings']['samples'] == 32 and d['settings']['sample_seed'] == 21 and d['settings']['timeout_ms'] == 30000 and d['ok'] and d['analysis_complete'] and d['incomplete'] == []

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
