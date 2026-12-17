@ r0 = sp + r1 with r1 any value: some r1 makes r0 point into the frame, so Stage 3 stops (the address is not base + constant)
@ stage1: --fault 0x08000012 --noalias
@ stage3: --fault-models flag
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16}
@ error: r0 can point into the caller's stack frame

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
