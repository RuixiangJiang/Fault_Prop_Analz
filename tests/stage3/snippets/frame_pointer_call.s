@ the review's example: r0 = sp + r1 with r1 = 0 points at the local at [sp]; the callee may write it, so the cmp after the call could see z clear: the solver finds that r0 can point into the frame and Stage 3 stops
@ stage1: --fault 0x08000012 --noalias
@ stage3: --fault-models flag
@ domain: {"objects": {}, "registers": {"r1": 0}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16}
@ error: r0 can point into the caller's stack frame (e.g. sp + 0x0)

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
