@ r0 = sp + r1 with r1 in [256, 4096]: r0 lies above the stack object (16 + 64 bytes from sp), the solver shows it cannot reach the frame, so the analysis goes on; the fault site cmp writes no register and nothing after it does, so there is no candidate
@ stage1: --fault 0x08000012 --noalias
@ domain: {"objects": {}, "registers": {"r1": {"range": [256, 4096]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ stage3: --inputs 20 --fault-models flag
@ json: d['points'] == [] and d['probes'] == []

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
